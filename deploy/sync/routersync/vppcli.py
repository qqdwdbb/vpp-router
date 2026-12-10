"""One persistent VPP CLI connection for many commands, instead of a vppctl per command.

Speaks what vppctl speaks in non-interactive mode: it answers the telnet
terminal-type query with "vppctl", which puts the VPP session in line mode
with no prompt and no echo, and VPP then ends the output of each command line
with a NUL byte. Each vppctl run costs VPP's main thread a new CLI session
and this process a fork and exec; polling every 2 s that was about half of an
idle router's main-thread load. Output has its newlines normalised the way
subprocess text mode does, so callers see the same text as from vppctl.

A copy of this class lives in deploy/policy-routing/source-routes.py, which
is installed as a standalone script.
"""
import socket
import threading

IAC, SB, SE, TTYPE = 255, 250, 240, 24
TTYPE_REPLY = bytes([IAC, SB, TTYPE, 0]) + b'vppctl' + bytes([IAC, SE])


def strip_telnet(data):
    """Drop the server's telnet negotiation (sent before the first output)."""
    if IAC not in data:
        return data
    out, i = bytearray(), 0
    while i < len(data):
        if data[i] != IAC:
            out.append(data[i])
            i += 1
        elif i + 1 < len(data) and data[i + 1] == SB:
            end = data.find(bytes([IAC, SE]), i + 2)
            i = len(data) if end < 0 else end + 2
        else:
            i += 3
    return bytes(out)


class Cli:
    """Callable: cli(command) -> output text. Reconnects after VPP restarts."""

    def __init__(self, path, timeout=5):
        self.path, self.timeout = path, timeout
        self.sock = None
        self.lock = threading.Lock()

    def close(self):
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None

    def _connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        try:
            sock.connect(self.path)
            sock.sendall(TTYPE_REPLY)
        except OSError:
            sock.close()
            raise
        self.sock = sock

    def _exchange(self, line, received):
        self.sock.sendall(line)
        chunks = []
        while True:
            data = self.sock.recv(65536)
            if not data:
                raise ConnectionError('VPP closed the CLI connection')
            received[0] = True
            end = data.find(b'\0')
            if end < 0:
                chunks.append(data)
                continue
            chunks.append(data[:end])
            if data[end + 1:].strip(b'\0'):
                raise ConnectionError('unexpected data after a VPP CLI response')
            text = strip_telnet(b''.join(chunks)).decode(errors='replace')
            return text.replace('\r\n', '\n').replace('\r', '\n')

    def __call__(self, command):
        if '\n' in command or '\0' in command:
            raise ValueError('one VPP CLI command per call')
        line = command.encode() + b'\n'
        with self.lock:
            reused = self.sock is not None
            if not reused:
                self._connect()
            received = [False]
            try:
                return self._exchange(line, received)
            except OSError as exc:
                self.close()
                # A connection kept from before a VPP restart fails without
                # any response: the command never ran, so send it once more.
                # Not after a timeout: VPP may still be running it.
                if not reused or received[0] or isinstance(exc, TimeoutError):
                    raise
            self._connect()
            try:
                return self._exchange(line, [False])
            except OSError:
                self.close()
                raise
