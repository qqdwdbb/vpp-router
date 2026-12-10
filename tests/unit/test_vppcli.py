import importlib.util
import inspect
from pathlib import Path
import socket
import sys
import tempfile
import threading
import unittest

ROOT = Path(__file__).parents[2]
sys.path.insert(0, str(ROOT / 'deploy/sync'))
from routersync import vppcli  # noqa: E402

spec = importlib.util.spec_from_file_location('source_routes', ROOT / 'deploy/policy-routing/source-routes.py')
source_routes = importlib.util.module_from_spec(spec)
sys.modules['source_routes'] = source_routes   # for inspect.getsource
spec.loader.exec_module(source_routes)

# What VPP sends first on a new CLI session (captured on a router).
NEGOTIATION = bytes.fromhex('fffc22fffe22fffb03fffd03fffb01fffe01fffd18fffa1801fff0fffd1ffffa1f01fff0')


class FakeVpp:
    """A CLI socket that answers like VPP in non-interactive mode."""

    def __init__(self, path, reply=None, drop_after=None):
        self.path, self.reply, self.drop_after = path, reply or (lambda c: f'did {c}\r\nline 2\r\n'), drop_after
        self.connections, self.commands = 0, []
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(path)
        self.server.listen()
        threading.Thread(target=self.serve, daemon=True).start()

    def serve(self):
        while True:
            try:
                conn, _ = self.server.accept()
            except OSError:
                return
            self.connections += 1
            threading.Thread(target=self.session, args=(conn,), daemon=True).start()

    def session(self, conn):
        with conn:
            conn.sendall(NEGOTIATION)
            buf = b''
            while b'vppctl' not in buf:
                data = conn.recv(4096)
                if not data:
                    return
                buf += data
            buf = buf[buf.index(bytes([255, 240])) + 2:]
            served = 0
            while True:
                while b'\n' not in buf:
                    data = conn.recv(4096)
                    if not data:
                        return
                    buf += data
                line, _, buf = buf.partition(b'\n')
                command = line.decode()
                self.commands.append(command)
                answer = self.reply(command)
                if answer is None:      # hang: never answer
                    threading.Event().wait(5)
                    return
                conn.sendall(answer.encode() + b'\0')
                served += 1
                if self.drop_after and served >= self.drop_after:
                    return              # VPP restarted

    def close(self):
        self.server.close()


class VppCliTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = str(Path(self.dir.name) / 'cli.sock')

    def tearDown(self):
        self.dir.cleanup()

    def check_many_commands_one_connection(self, cls):
        vpp = FakeVpp(self.path)
        cli = cls(self.path, timeout=2)
        self.assertEqual(cli('show version'), 'did show version\nline 2\n')
        self.assertEqual(cli('show interface'), 'did show interface\nline 2\n')
        self.assertEqual(vpp.connections, 1)
        self.assertEqual(vpp.commands, ['show version', 'show interface'])
        cli.close()
        vpp.close()

    def test_many_commands_one_connection(self):
        self.check_many_commands_one_connection(vppcli.Cli)

    def test_source_routes_copy_works_the_same(self):
        self.check_many_commands_one_connection(source_routes.Cli)

    def test_source_routes_copy_matches_module(self):
        module = inspect.getsource(vppcli.Cli) + inspect.getsource(vppcli.strip_telnet)
        copy = inspect.getsource(source_routes.Cli) + inspect.getsource(source_routes.strip_telnet)
        self.assertEqual(copy.replace('_socket.', 'socket.'), module)

    def test_command_without_output_returns_empty_text(self):
        vpp = FakeVpp(self.path, reply=lambda c: '')
        cli = vppcli.Cli(self.path, timeout=2)
        self.assertEqual(cli('set interface state lan0 up'), '')
        self.assertEqual(cli('show version'), '')
        vpp.close()

    def test_reconnects_and_resends_after_vpp_restart(self):
        vpp = FakeVpp(self.path, drop_after=1)
        cli = vppcli.Cli(self.path, timeout=2)
        self.assertEqual(cli('show version'), 'did show version\nline 2\n')
        self.assertEqual(cli('show interface'), 'did show interface\nline 2\n')
        self.assertEqual(vpp.connections, 2)
        vpp.close()

    def test_timeout_is_not_resent(self):
        vpp = FakeVpp(self.path, reply=lambda c: None if c.startswith('slow') else 'ok\r\n')
        cli = vppcli.Cli(self.path, timeout=0.3)
        self.assertEqual(cli('show version'), 'ok\n')
        with self.assertRaises(TimeoutError):
            cli('slow add')
        self.assertEqual(vpp.commands.count('slow add'), 1)
        self.assertEqual(cli('show version'), 'ok\n')
        vpp.close()

    def test_no_vpp_raises_os_error(self):
        with self.assertRaises(OSError):
            vppcli.Cli(self.path, timeout=1)('show version')

    def test_rejects_more_than_one_line(self):
        with self.assertRaises(ValueError):
            vppcli.Cli(self.path)('show version\nshow interface')

    def test_strip_telnet(self):
        self.assertEqual(vppcli.strip_telnet(NEGOTIATION + b'text\r\n'), b'text\r\n')


if __name__ == '__main__':
    unittest.main()
