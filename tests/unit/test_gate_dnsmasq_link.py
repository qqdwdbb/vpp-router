"""Exercise cache wiring, service failure recovery, and reversal in temporary trees."""
import importlib.util
import json
from pathlib import Path
import socket
import struct
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch
from types import SimpleNamespace


SOURCE = Path(__file__).resolve().parents[2] / 'tools/vpp-egress-gate/dnsmasq_link.py'


class GateDNSLinkTests(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location('gate_dnsmasq_link', SOURCE)
        self.link = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.link)
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.conf = self.root / 'vpp/dnsmasq.conf'
        self.conf.parent.mkdir()
        self.conf.write_text('interface=lan0\nbind-interfaces\ndhcp-range=192.0.2.10,192.0.2.20,12h\nserver=8.8.8.8\n')
        self.units = self.root / 'units'
        self.document = {'hijack_dns': True, 'hijack_interfaces': ['lan0', 'br0'],
                         'listen': [['127.0.0.1', 1153], ['192.0.2.2', 1153], ['fd00::2', 1153]]}
        self.calls = []
        self.checks = []

    def plan(self):
        return self.link.plan(self.document, self.conf, self.units)

    def command(self, *args):
        self.calls.append(args)
        return ''

    def apply(self, plan=None, run=None, check=None):
        return self.link.apply(plan or self.plan(), run or self.command, lambda unit: True,
                               self.root / 'backups', check or self.checks.append)

    def test_install_and_repeat_preserve_dhcp_and_cache_policy(self):
        included = self.conf.with_name('site.conf')
        included.write_text('server=/openai.com/192.0.2.8\nmin-cache-ttl=600\ncache-size=4000\n'
                            'local=/lan/\naddress=/nas.lan/192.0.2.20\nenable-ra\n')
        with self.conf.open('a') as stream:
            stream.write(f'conf-file={included}\n')
        before = included.read_text()
        backup = self.apply()
        snippet = self.conf.with_name('dnsmasq-gate.conf').read_text()
        self.assertIn('server=127.0.0.1#1153\n', snippet)
        self.assertIn('cache-size=4000\nmin-cache-ttl=600\ncache-rr=64,65\n', snippet)
        self.assertIn('listen-address=127.0.0.1,192.0.2.2,fd00::2\n', snippet)
        self.assertIn('interface=br0\nno-dhcp-interface=br0\n', snippet)
        self.assertIn('enable-ra\n', included.read_text())
        self.assertIn('address=/nas.lan/192.0.2.20\n', included.read_text())
        self.assertIn('dhcp-range=192.0.2.10,192.0.2.20,12h\n', self.conf.read_text())
        recovery = self.units / (self.link.GATE_UNIT + '.d') / '20-dnsmasq-cache.conf'
        self.assertIn('Wants=' + self.link.DNS_UNIT + '\n', recovery.read_text())
        self.assertEqual((backup / str(included).lstrip('/')).read_text(), before)
        first = {p: p.read_text() for p in self.plan()['files']}
        self.apply()
        self.assertEqual({p: p.read_text() for p in first}, first)
        self.assertEqual(self.checks, [('127.0.0.1', 1153), ('127.0.0.1', 53)] * 2)

    def test_service_or_health_failure_restores_config_and_dependencies(self):
        for failure in ('restart', 'health'):
            with self.subTest(failure=failure):
                original = self.conf.read_text()
                def run(*args):
                    self.command(*args)
                    if failure == 'restart' and args == ('systemctl', 'restart', self.link.GATE_UNIT, self.link.DNS_UNIT):
                        raise RuntimeError('activation failed')
                def check(endpoint):
                    raise RuntimeError('upstream unavailable')
                with self.assertRaises(RuntimeError):
                    self.apply(run=run, check=check)
                self.assertEqual(self.conf.read_text(), original)
                self.assertFalse(self.conf.with_name('dnsmasq-gate.conf').exists())
                self.assertFalse((self.units / (self.link.DNS_UNIT + '.d') / '20-gate-cache.conf').exists())
                self.assertFalse((self.units / (self.link.GATE_UNIT + '.d') / '20-dnsmasq-cache.conf').exists())
                self.assertIn(('systemctl', 'restart', self.link.DNS_UNIT), self.calls)

    def test_validation_failure_changes_no_config_or_service(self):
        original = self.conf.read_text()
        def run(*args):
            self.command(*args)
            raise RuntimeError('invalid dnsmasq config')
        with self.assertRaises(RuntimeError):
            self.apply(run=run)
        self.assertEqual(self.conf.read_text(), original)
        self.assertEqual(len(self.calls), 1)
        self.assertFalse((self.root / 'backups').exists())

    def test_rollback_does_not_start_a_previously_stopped_gate(self):
        def fail(endpoint):
            raise RuntimeError('DNS failed')
        with self.assertRaises(RuntimeError):
            self.link.apply(self.plan(), self.command, lambda unit: unit == self.link.DNS_UNIT,
                            self.root / 'backups', fail)
        self.assertIn(('systemctl', 'stop', self.link.GATE_UNIT), self.calls)
        self.assertIn(('systemctl', 'restart', self.link.DNS_UNIT), self.calls)

    def test_concurrent_edits_are_not_overwritten(self):
        plan = self.plan()
        self.conf.write_text(self.conf.read_text() + '# another edit\n')
        with self.assertRaisesRegex(RuntimeError, 'changed during installation'):
            self.apply(plan)
        self.assertTrue(self.conf.read_text().endswith('# another edit\n'))
        self.assertEqual(self.calls, [])

    def test_installer_preflight_then_activation(self):
        spec = importlib.util.spec_from_file_location('gate_install_linked', SOURCE.with_name('install.py'))
        install = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(install)
        config = self.root / 'gate.json'
        config.write_text(json.dumps(dict(self.document, upstream=['192.0.2.8', 53], routes=[])))
        binary = self.root / 'input-gate'
        binary.write_text('new program')
        install.BINARY = self.root / 'installed-gate'
        install.BINARY.write_text('old program')
        install.GENERATED_CONFIG = self.root / 'runtime.json'
        install.DEVICE_CLI = self.root / 'devices.cli'
        install.DNSMASQ_CONF = self.conf
        install.install_files = lambda service, config: {self.units / 'gate.service': install.MARKER}
        install.os = SimpleNamespace(geteuid=lambda: 0)
        install.service_active = lambda unit: False
        health_failure = False
        def health(endpoint):
            if health_failure:
                raise RuntimeError('DNS health check failed')
            self.checks.append(endpoint)
        install.dnsmasq_link = lambda: SimpleNamespace(
            DNS_UNIT=self.link.DNS_UNIT,
            plan=lambda doc, conf: self.link.plan(doc, conf, self.units), validate=self.link.validate,
            apply=lambda plan, run, active: self.link.apply(plan, run, active, self.root / 'backups', health))
        cli = self.root / 'router.vpp'
        cli.write_text('# existing VPP config\n')
        argv = ['install.py', '--config', str(config), '--binary', str(binary), '--vpp-cli-file', str(cli)]
        def reject(*args):
            if args[0] == 'dnsmasq':
                raise RuntimeError('invalid DNS config')
            return self.command(*args)
        install.run = reject
        original = self.conf.read_text()
        with patch.object(sys, 'argv', argv), self.assertRaisesRegex(RuntimeError, 'invalid DNS config'):
            install.main()
        self.assertEqual(install.BINARY.read_text(), 'old program')
        self.assertEqual(self.conf.read_text(), original)
        self.assertEqual(cli.read_text(), '# existing VPP config\n')
        self.assertFalse(self.units.exists())
        install.run = self.command
        health_failure = True
        with patch.object(sys, 'argv', argv), self.assertRaisesRegex(RuntimeError, 'DNS health'):
            install.main()
        self.assertEqual(install.BINARY.read_text(), 'old program')
        self.assertEqual(self.conf.read_text(), original)
        self.assertEqual(cli.read_text(), '# existing VPP config\n')
        health_failure = False
        with patch.object(sys, 'argv', argv):
            install.main()
        self.assertEqual(install.BINARY.read_text(), 'new program')
        self.assertIn('server=127.0.0.1#1153', self.conf.with_name('dnsmasq-gate.conf').read_text())
        self.assertEqual(self.checks, [('127.0.0.1', 1153), ('127.0.0.1', 53)])

    def test_uninstall_restores_forwarding_but_keeps_later_dhcp_edits(self):
        self.apply()
        self.conf.write_text(self.conf.read_text().replace('192.0.2.20,12h', '192.0.2.30,24h'))
        self.link.unlink(self.command, lambda unit: True, self.conf, self.units)
        self.assertIn('server=8.8.8.8\n', self.conf.read_text())
        self.assertIn('192.0.2.30,24h', self.conf.read_text())
        self.assertNotIn('dnsmasq-gate.conf', self.conf.read_text())
        self.assertFalse(self.conf.with_name('dnsmasq-gate.conf').exists())
        self.assertFalse((self.units / (self.link.GATE_UNIT + '.d') / '20-dnsmasq-cache.conf').exists())
        calls = list(self.calls)
        self.link.unlink(self.command, lambda unit: True, self.conf, self.units)
        self.assertEqual(self.calls, calls)

    def test_failed_uninstall_keeps_the_working_link_for_retry(self):
        self.apply()
        before = {p: p.read_text() for p in self.plan()['files']}
        failed = False
        def run(*args):
            nonlocal failed
            if not failed and args == ('systemctl', 'restart', self.link.DNS_UNIT):
                failed = True
                raise RuntimeError('restart failed')
        with self.assertRaises(RuntimeError):
            self.link.unlink(run, lambda unit: True, self.conf, self.units)
        self.assertEqual({p: p.read_text() for p in before}, before)

    def test_local_server_alias_is_preserved(self):
        with self.conf.open('a') as out:
            out.write('server=/lan/\naddress=/nas.lan/192.0.2.20\n')
        self.apply()
        self.assertIn('server=/lan/\n', self.conf.read_text())
        self.assertIn('server=/lan/\n', self.plan()['validation'])

    def test_conflicts_are_rejected_before_changes(self):
        for extra in ('address=/example.com/192.0.2.8\n', 'except-interface=br0\n',
                      'local=/lan/\naddress=/nas.lan/example.com/192.0.2.8\n'):
            with self.subTest(extra=extra):
                original = self.conf.read_text()
                self.conf.write_text(original + extra)
                with self.assertRaises(ValueError):
                    self.plan()
                self.assertEqual(self.conf.read_text(), original + extra)
                self.conf.write_text(original)

    def test_missing_dnsmasq_is_rejected(self):
        self.conf.unlink()
        with self.assertRaisesRegex(ValueError, 'dnsmasq'):
            self.plan()

    def test_uninstall_does_not_restore_a_dead_gate_upstream(self):
        self.conf.write_text(self.conf.read_text().replace('server=8.8.8.8', 'server=127.0.0.1#1153'))
        self.apply()
        with self.assertRaisesRegex(ValueError, 'upstream'):
            self.link.unlink_plan(self.conf, self.units)
        self.link.unlink(self.command, lambda unit: True, self.conf, self.units, ['192.0.2.8', 53])
        self.assertNotIn('server=127.0.0.1#1153', self.conf.read_text())
        self.assertIn('server=192.0.2.8#53', self.conf.read_text())

    def test_gate_port_53_is_rejected(self):
        self.document['listen'] = [['127.0.0.1', 53]]
        with self.assertRaisesRegex(ValueError, '端口'):
            self.plan()

    def test_port_upgrade_does_not_restore_an_old_gate_listener(self):
        self.conf.write_text(self.conf.read_text().replace('server=8.8.8.8', 'server=192.0.2.2#1153'))
        self.apply()
        self.document['listen'] = [['127.0.0.1', 2053], ['192.0.2.2', 2053]]
        self.apply()
        self.link.unlink(self.command, lambda unit: True, self.conf, self.units, ['192.0.2.8', 53])
        self.assertNotIn('192.0.2.2#1153', self.conf.read_text())
        self.assertIn('server=192.0.2.8#53', self.conf.read_text())

    def test_foreign_generated_file_is_not_overwritten(self):
        managed = self.conf.with_name('dnsmasq-gate.conf')
        managed.write_text('# user config\n')
        with self.assertRaisesRegex(ValueError, 'refusing to overwrite'):
            self.plan()
        self.assertEqual(managed.read_text(), '# user config\n')

    def test_foreign_recovery_dependency_is_not_overwritten(self):
        recovery = self.units / (self.link.GATE_UNIT + '.d') / '20-dnsmasq-cache.conf'
        recovery.parent.mkdir(parents=True)
        recovery.write_text('[Unit]\nWants=custom.service\n')
        with self.assertRaisesRegex(ValueError, 'refusing to overwrite'):
            self.plan()
        self.assertEqual(recovery.read_text(), '[Unit]\nWants=custom.service\n')

    def test_wildcard_gate_uses_a_reachable_loopback_endpoint(self):
        self.document['listen'] = [['::', 2053]]
        plan = self.plan()
        self.assertEqual(plan['endpoint'], ('::1', 2053))
        self.assertIn('server=::1#2053\n', plan['validation'])
        self.assertIn('listen-address=::1\n', plan['validation'])

    def test_probe_rejects_servfail_and_accepts_an_answer(self):
        for flags in (0x8180, 0x8182):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
                server.bind(('127.0.0.1', 0))
                server.settimeout(2)
                def answer():
                    query, peer = server.recvfrom(4096)
                    server.sendto(query[:2] + struct.pack('!H', flags) + query[4:], peer)
                worker = threading.Thread(target=answer)
                worker.start()
                if flags == 0x8182:
                    with self.assertRaises(RuntimeError):
                        self.link.probe(server.getsockname())
                else:
                    self.link.probe(server.getsockname())
                worker.join(timeout=2)


if __name__ == '__main__':
    unittest.main()
