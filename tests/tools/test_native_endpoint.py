"""Offline pipe-liveness tests; no SSH, RDMA, timing samples or hardware."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, call, patch

spec = importlib.util.spec_from_file_location('native_cross_host', Path(__file__).resolve().parents[2]/'validation/runners/native_cross_host.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class EndpointTests(unittest.TestCase):
    def endpoint(self, script):
        process = subprocess.Popen([sys.executable, '-u', '-c', script], stdin=subprocess.PIPE,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        log = []
        with patch.object(module.subprocess, 'Popen', return_value=process):
            endpoint = module.Endpoint('offline-child', ['unused'], log)
        self.addCleanup(lambda: process.poll() is None and process.kill())
        return endpoint, log

    def test_full_stderr_pipe_cannot_block_protocol_reply(self):
        endpoint, log = self.endpoint("import os,sys; os.write(2,b'x'*200000+b'\\n'); print('READY'); sys.stdin.readline()")
        with patch('builtins.print'):
            self.assertEqual(endpoint.line(timeout=5), 'READY')
            self.assertEqual(endpoint.stop(), 0)
        captured = ''.join(item.get('endpoint_stderr', '') for item in log)
        self.assertEqual(captured, 'x'*200000+'\n')

    def test_capture_limit_drains_but_fails_closed(self):
        endpoint, log = self.endpoint("import os,sys; os.write(2,b'x'*2200000); print('READY'); sys.stdin.readline()")
        with patch('builtins.print'):
            self.assertEqual(endpoint.line(timeout=5), 'READY')
            self.assertEqual(endpoint.stop(), -1)
        self.assertEqual(len(endpoint.stderr_data), endpoint.STDERR_LIMIT)
        self.assertTrue(any(item.get('stderr_capture_error') == 'limit exceeded' for item in log))

    def test_split_marker_survives_chunked_capture(self):
        endpoint, log = self.endpoint("import os,sys; os.write(2,b'REALMLX5_CQ_'); os.write(2,b'OBSERVER mapped=0 reason=disabled\\n'); print('READY'); sys.stdin.readline()")
        with patch('builtins.print'):
            self.assertEqual(endpoint.line(timeout=5), 'READY')
            self.assertEqual(endpoint.stop(), 0)
        self.assertFalse(module.observer_marker(log, 'offline-child', '0'))

    def test_exited_endpoint_preserves_failure_diagnostics(self):
        endpoint, log = self.endpoint("import os; os.write(2,b'firmware failure\\n')")
        with patch('builtins.print'):
            with self.assertRaisesRegex(RuntimeError, 'exited before'):
                endpoint.line(timeout=5)
            self.assertEqual(endpoint.stop(), 0)
        self.assertEqual(log[-1]['endpoint_stderr'], 'firmware failure\n')

    def mocked_endpoint(self, waits):
        endpoint = object.__new__(module.Endpoint)
        endpoint.host = 'offline-child'
        endpoint.log = []
        endpoint.pending = b''
        endpoint.stderr_data = bytearray()
        endpoint.stderr_overflow = False
        endpoint.stderr_error = None
        endpoint.stderr_stop = threading.Event()
        endpoint.stderr_thread = Mock()
        endpoint.stderr_thread.is_alive.return_value = False
        endpoint.process = Mock()
        endpoint.process.pid = 4321
        endpoint.process.wait.side_effect = waits
        return endpoint

    def test_stop_normal_exit_never_forces_kill(self):
        endpoint = self.mocked_endpoint([0])
        self.assertEqual(endpoint.stop(), 0)
        endpoint.process.wait.assert_called_once_with(timeout=15)
        endpoint.process.terminate.assert_not_called()
        endpoint.process.kill.assert_not_called()

    def test_stop_timeout_uses_sigterm_then_exits_nonzero(self):
        endpoint = self.mocked_endpoint([subprocess.TimeoutExpired('ssh', 15), 143])
        self.assertEqual(endpoint.stop(), -1)
        self.assertEqual(endpoint.process.wait.call_args_list, [call(timeout=15), call(timeout=5)])
        endpoint.process.terminate.assert_called_once_with()
        endpoint.process.kill.assert_not_called()

    def test_stop_surviving_child_reports_pid_and_never_forces_kill(self):
        endpoint = self.mocked_endpoint([
            subprocess.TimeoutExpired('ssh', 15), subprocess.TimeoutExpired('ssh', 5)])
        with self.assertRaisesRegex(module.EndpointCleanupError, 'pid 4321 survived.*SIGTERM'):
            endpoint.stop()
        self.assertEqual(endpoint.process.wait.call_args_list, [call(timeout=15), call(timeout=5)])
        endpoint.process.terminate.assert_called_once_with()
        endpoint.process.kill.assert_not_called()


class MacGidSelectionTests(unittest.TestCase):
    """macOS chooses the port's link-local address and entries can move, so the
    runner picks an address present both on the interface and in the table."""
    EUI, OWN, OTHER = 'fe80::ff:fe00:1', 'fe80::1234:5678:9abc:def0', 'fe80::77'
    ARGS = type('Args', (), {'mac_host': 'mac', 'mac_interface': 'en14', 'mac_device': 'rdma_en14'})

    def checker(self, *rows):
        return '\n'.join(['device=rdma_en14 vendor=0x15b3 part=0x1019 ports=1 cx5=1',
                          'port=1 state=4 physical=5 link_layer=2',
                          *(f'gid_index={i} error=0 address={a} type={t} ifindex=36' for i, a, t in rows),
                          'device=rdma_en15 vendor=0x15b3 part=0x1019 ports=1 cx5=1'])

    def select(self, rows, addresses, ether=('02:00:00:00:00:01',), **kw):
        text = 'en14: flags=8863<UP,RUNNING> mtu 9000\n' + ''.join(f'\tether {e}\n' for e in ether)
        text += ''.join(f'\tinet6 {a} scopeid 0x24\n' for a in addresses)
        return module.select_mac_gid(lambda host, command: text, self.ARGS, self.checker(*rows), **kw)

    def test_unassigned_default_entry_is_skipped(self):
        rows = [(0, self.EUI, 2), (1, '::ffff:192.0.2.10', 2), (3, self.OWN, 2)]
        self.assertEqual(self.select(rows, [self.OWN + '%en14 prefixlen 64 secured']),
                         (3, self.OWN, '02:00:00:00:00:01'))

    def test_explicit_index_or_address_wins_only_when_usable(self):
        rows = [(0, self.EUI, 2), (2, self.OWN, 2)]
        both = [self.EUI + '%en14 prefixlen 64', self.OWN + '%en14 prefixlen 64 secured']
        self.assertEqual(self.select(rows, both)[0], 0)
        self.assertEqual(self.select(rows, both, index=2)[1], self.OWN)
        self.assertEqual(self.select(rows, both, gid=module.ipaddress.IPv6Address(self.OWN))[0], 2)
        for kw in (dict(index=1), dict(gid=module.ipaddress.IPv6Address(self.OTHER))):
            with self.subTest(kw=kw), self.assertRaisesRegex(RuntimeError, 'live RoCE v2 GID'):
                self.select(rows, both, **kw)

    def test_unusable_foreign_or_non_roce_v2_addresses_are_refused(self):
        rows = [(2, self.OWN, 2)]
        for address in (self.OWN + '%en14 prefixlen 64 tentative', self.OWN + '%en14 prefixlen 64 detached',
                        self.OWN + '%en15 prefixlen 64', self.OTHER + '%en14 prefixlen 64'):
            with self.subTest(address=address), self.assertRaises(RuntimeError):
                self.select(rows, [address])
        with self.assertRaises(RuntimeError):
            self.select([(2, self.OWN, 1)], [self.OWN + '%en14 prefixlen 64'])
        with self.assertRaisesRegex(RuntimeError, 'hardware address'):
            self.select(rows, [self.OWN + '%en14 prefixlen 64'], ether=())

    def test_mac_descriptor_needs_link_local_but_not_mac_derived(self):
        line = 'ENDPOINT 17 1 4660 4294967296 16384 '
        self.assertEqual(module.descriptor(line + self.OWN, derived=False), ((line + self.OWN).split()[1:], None))
        with self.assertRaisesRegex(ValueError, 'MAC-derived'):
            module.descriptor(line + self.OWN)
        for bad in ('::ffff:192.0.2.10', self.OWN + '%en14'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                module.descriptor(line + bad, derived=False)


class RunnerCleanupTests(unittest.TestCase):
    def test_cleanup_failure_still_stops_both_endpoints_and_writes_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'result.json'
            argv = ['native_cross_host.py', '--output', str(output)]
            for name, value in {
                    'mac-host': 'mac.example', 'peer-host': 'peer.example',
                    'mac-client': '/opt/client', 'peer-client': '/opt/peer',
                    'mac-provider': '/opt/librealmlx5-rdmav34.so', 'mac-checker': '/opt/checker',
                    'mac-interface': 'mcrdma0', 'peer-interface': 'eth0',
                    'mac-device': 'realmlx50', 'peer-device': 'mlx5_0'}.items():
                argv.extend(['--' + name, value])
            mac, peer = Mock(), Mock()
            mac.host, peer.host = 'mac.example', 'peer.example'
            # Fail protocol setup after both endpoints exist, then simulate a
            # first endpoint that survives both bounded shutdown waits.
            mac.line.side_effect = RuntimeError('offline setup failure')
            mac.stop.side_effect = module.EndpointCleanupError('offline child survived shutdown')
            peer.stop.return_value = 0
            checks = [
                subprocess.CompletedProcess([], 0, 'device=realmlx50 vendor=0x15b3 part=0x1019 ports=1 cx5=1\nport=1 state=4 physical=5 link_layer=2\n'
                    'gid_index=2 error=0 address=fe80::1234:5678:9abc:def0 type=2 ifindex=27\n', ''),
                subprocess.CompletedProcess([], 0, 'RoCE v2\n', ''),
                subprocess.CompletedProcess([], 0, 'eth0\n', ''),
                subprocess.CompletedProcess([], 0, 'mcrdma0: flags=8863<UP,RUNNING> mtu 9000\n'
                    '\tether 02:00:00:00:00:01\n'
                    '\tinet6 fe80::1234:5678:9abc:def0%mcrdma0 prefixlen 64 secured scopeid 0x1b\n', '')]
            with patch.object(sys, 'argv', argv), \
                    patch.object(module.subprocess, 'run', side_effect=checks), \
                    patch.object(module, 'Endpoint', side_effect=[mac, peer]), \
                    patch('builtins.print'):
                self.assertEqual(module.main(), 1)
            mac.stop.assert_called_once_with()
            peer.stop.assert_called_once_with()
            result = json.loads(output.read_text())
            self.assertFalse(result['test_passed'])
            self.assertIn('offline setup failure', result['errors'])
            self.assertTrue(any('mac.example: cleanup failed: offline child survived shutdown' in error
                                for error in result['errors']))


if __name__ == '__main__':
    unittest.main()
