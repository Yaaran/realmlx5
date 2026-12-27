"""Offline checks for the bandwidth sweep runner and summariser; no SSH or hardware."""
import importlib.util
import io
import json
import os
from pathlib import Path
import signal
import tempfile
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[2]


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


run_bw = load('run_bw', 'validation/bandwidth/run_bw.py')
bw_summary = load('bw_summary', 'validation/bandwidth/bw_summary.py')

# Synthetic identifiers only: no lab host, path or address appears here.
BASE_ARGS = ['--mac-host', 'mac-test', '--peer-host', 'linux-test',
             '--mac-bw', '/opt/test/realmlx5-bw', '--peer-bw', '/opt/test/realmlx5-bw-linux',
             '--mac-provider', '/opt/test/librealmlx5-rdmav34.so', '--mac-checker', '/opt/test/cx5-native-check',
             '--mac-interface', 'mcrdma9', '--peer-interface', 'enp9s0', '--mac-device', 'rdma_mcrdma9',
             '--peer-device', 'rocep9s0', '--peer-gid-index', '3']

# What a Mac answers in preflight: macOS's own link-local address, not entry 0.
MAC_CHECKER = ('device=rdma_mcrdma9 vendor=0x15b3 part=0x1019 ports=1 cx5=1\n'
               'port=1 state=4 physical=5 link_layer=2\n'
               'gid_index=0 error=0 address=fe80::ff:fe00:1 type=2 ifindex=27\n'
               'gid_index=2 error=0 address=fe80::1234:5678:9abc:def0 type=2 ifindex=27\n')
MAC_IFCONFIG = ('mcrdma9: flags=8863<UP,RUNNING> mtu 9000\n\tether 02:00:00:00:00:01\n'
                '\tinet6 fe80::1234:5678:9abc:def0%mcrdma9 prefixlen 64 secured scopeid 0x1b\n')

CSV_HEADER = ('side,trial,warmup,op,bytes,depth,depth_effective,qps,cq_per_qp,cqe,mtu,total_bytes,wrs,seconds,gbit,'
              'completions,errors,cpu_pct,responder_seconds,responder_cpu_pct,verified_bytes,mismatches,finish,rd_atomic,'
              'post_retries,guard_ok')


def csv_row(side, trial, warmup, gbit, initiator='mac', op='write', size=65536, depth=16, qps=1, cq=0,
            cpu=50.0, rcpu=10.0, verified=4194304, mismatches=0, errors=0, finish='flag', total=67108864):
    seconds = total * 8 / gbit / 1e9 if gbit else 0
    return (f'{initiator},0,1,{side},{trial},{warmup},{op},{size},{depth},{depth},{qps},{cq},31,1024,{total},'
            f'{total // size},{seconds:.6f},{gbit:.4f},{total // size},{errors},{cpu},{seconds:.6f},{rcpu},'
            f'{verified},{mismatches},{finish},1,0,1')


class SweepTests(unittest.TestCase):
    def test_sweep_covers_both_initiators_and_alternates_order(self):
        plan = run_bw.sweep(['write', 'read'], [4096, 65536], [1, 16], [1], [0], ['mac', 'peer'], 3)
        per_round = 2 * 2 * 2 * 1 * 1 * 2
        self.assertEqual(len(plan), 3 * per_round)
        rounds = [[item for item in plan if item['round'] == r] for r in range(3)]
        strip = lambda items: [{k: v for k, v in item.items() if k != 'round'} for item in items]
        self.assertEqual(strip(rounds[1]), list(reversed(strip(rounds[0]))))
        self.assertEqual(strip(rounds[2]), strip(rounds[0]))
        self.assertEqual({item['initiator'] for item in rounds[0]}, {'mac', 'peer'})
        self.assertEqual(rounds[0][0]['initiator'], 'mac')
        self.assertEqual(rounds[0][1]['initiator'], 'peer')
        self.assertEqual(len({run_bw.config_name(item) for item in rounds[0]}), per_round)

    def test_commands_follow_initiator_role(self):
        args = run_bw.main.__globals__['argparse'].Namespace(
            mac_provider='/opt/test/librealmlx5-rdmav34.so', mac_cq_map='2', mac_user_post='1', mac_user_bf='64',
            mac_bw='/opt/test/realmlx5-bw', peer_bw='/opt/test/realmlx5-bw-linux', mac_device='rdma_mcrdma9',
            peer_device='rocep9s0', mac_gid_index=0, peer_gid_index=3, total=1 << 20, warmup=1, mtu=4096,
            finish='auto', timeout=30, verify_bytes=8192)
        config = dict(initiator='peer', op='send', bytes=4096, depth=8, qps=2, cq_per_qp=1)
        mac, peer = run_bw.build_commands(args, config)
        self.assertEqual(mac[:6], ['env', 'IBV_DRIVERS=/opt/test/librealmlx5', 'REALMLX5_CQ_MAP=2', 'REALMLX5_USER_POST=1',
                                   'REALMLX5_USER_BF=64', '/opt/test/realmlx5-bw'])
        self.assertIn('responder', mac)
        self.assertEqual(peer[0], '/opt/test/realmlx5-bw-linux')
        self.assertIn('initiator', peer)
        for command in (mac, peer):
            self.assertIn('--cq-per-qp', command)
            self.assertEqual(command[command.index('--repeats') + 1], '1')
            self.assertEqual(command[command.index('--mtu') + 1], '4096')
        self.assertEqual(mac[mac.index('--gid-index') + 1], '0')
        self.assertEqual(peer[peer.index('--gid-index') + 1], '3')

    def test_dry_run_prints_commands_and_never_uses_ssh(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'sweep'
            buffer = io.StringIO()
            with patch.object(run_bw.subprocess, 'run') as run, patch.object(run_bw.subprocess, 'Popen') as popen, \
                    patch('sys.stdout', buffer):
                code = run_bw.main(BASE_ARGS + ['--ops', 'write,read', '--sizes', '4096', '--depths', '1,4',
                                                '--qps', '1', '--repeats', '2', '--output', str(output), '--dry-run'])
            self.assertEqual(code, 0)
            run.assert_not_called()
            popen.assert_not_called()
            self.assertFalse(output.exists())
        lines = [line for line in buffer.getvalue().splitlines() if line.startswith('ssh ')]
        self.assertEqual(len(lines), 2 * 2 * 2 * 2 * 2)
        self.assertTrue(all('BatchMode=yes' in line for line in lines))
        self.assertIn('mac-test', lines[0])
        self.assertIn('linux-test', lines[1])
        self.assertIn('/opt/test/realmlx5-bw ', lines[0].replace("'", ' '))
        self.assertIn('--role initiator', lines[0])
        self.assertIn('--role responder', lines[1])

    def test_refuses_existing_output_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(run_bw.subprocess, 'run') as run, patch('sys.stderr', io.StringIO()):
                with self.assertRaises(SystemExit):
                    run_bw.main(BASE_ARGS + ['--output', directory])
            run.assert_not_called()

    def test_rejects_invalid_sweep_values(self):
        for extra in (['--sizes', '100'], ['--depths', '0'], ['--qps', '9'], ['--ops', 'atomic'],
                      ['--mac-user-post', '1'], ['--sizes', '4096,4096'], ['--total', '10', '--sizes', '4096']):
            with self.subTest(extra=extra), patch('sys.stderr', io.StringIO()), self.assertRaises(SystemExit):
                run_bw.main(BASE_ARGS + extra + ['--output', '/nonexistent/test-output', '--dry-run'])

    def run_interrupted(self, signum):
        endpoints = []

        class Endpoint:
            def __init__(self, host, _command, _log):
                self.host = host
                self.process = Mock()
                self.process.stdout.fileno.return_value = 1
                endpoints.append(self)

            def stop(self):
                self.stopped = True
                return 0

        def remote(command, **_kwargs):
            target = command[-1]
            stdout = ''
            if 'gid_attrs/types/' in target:
                stdout = 'RoCE v2\n'
            elif 'gid_attrs/ndevs/' in target:
                stdout = 'enp9s0\n'
            elif 'sha256sum ' in target or 'shasum -a 256 ' in target:
                stdout = 'a' * 64 + '  fixture\n'
            elif '--require-gid' in target:
                stdout = MAC_CHECKER
            elif target.startswith('ifconfig '):
                stdout = MAC_IFCONFIG
            return Mock(returncode=0, stdout=stdout, stderr='')

        def interrupt(_relay):
            signal.raise_signal(signum)

        with tempfile.TemporaryDirectory() as directory, \
                patch.object(run_bw.cross, 'Endpoint', Endpoint), \
                patch.object(run_bw.Relay, 'run', interrupt), \
                patch.object(run_bw.subprocess, 'run', remote), \
                patch('builtins.print'):
            code = run_bw.main(BASE_ARGS + ['--ops', 'write', '--sizes', '4096', '--depths', '1',
                                            '--qps', '1', '--initiators', 'mac', '--repeats', '1',
                                            '--output', str(Path(directory) / 'sweep')])
            manifest = json.loads((Path(directory) / 'sweep' / 'manifest.json').read_text())
        self.assertEqual(code, 1)
        self.assertEqual(len(endpoints), 2)
        self.assertTrue(all(endpoint.stopped for endpoint in endpoints))
        self.assertEqual(manifest['arguments']['mac_gid_index'], 2)
        self.assertIn(signal.Signals(signum).name, manifest['errors'][-1])

    def test_sigterm_routes_through_endpoint_cleanup(self):
        self.run_interrupted(signal.SIGTERM)

    def test_sighup_routes_through_endpoint_cleanup(self):
        self.run_interrupted(signal.SIGHUP)

    def test_surviving_endpoint_makes_run_nonzero(self):
        endpoints = []

        class Endpoint:
            def __init__(self, host, _command, _log):
                self.host = host
                self.process = Mock()
                self.process.stdout.fileno.return_value = 1
                endpoints.append(self)

            def stop(self):
                raise run_bw.cross.EndpointCleanupError(
                    f'{self.host}: endpoint pid 4321 survived stdin close, 15s wait, SIGTERM, and 5s wait')

        def remote(command, **_kwargs):
            target = command[-1]
            stdout = ''
            if 'gid_attrs/types/' in target:
                stdout = 'RoCE v2\n'
            elif 'gid_attrs/ndevs/' in target:
                stdout = 'enp9s0\n'
            elif 'sha256sum ' in target or 'shasum -a 256 ' in target:
                stdout = 'a' * 64 + '  fixture\n'
            elif '--require-gid' in target:
                stdout = MAC_CHECKER
            elif target.startswith('ifconfig '):
                stdout = MAC_IFCONFIG
            return Mock(returncode=0, stdout=stdout, stderr='')

        with tempfile.TemporaryDirectory() as directory, \
                patch.object(run_bw.cross, 'Endpoint', Endpoint), \
                patch.object(run_bw.Relay, 'run', side_effect=RuntimeError('offline stop')), \
                patch.object(run_bw.subprocess, 'run', remote), \
                patch('builtins.print'):
            output = Path(directory) / 'sweep'
            code = run_bw.main(BASE_ARGS + ['--ops', 'write', '--sizes', '4096', '--depths', '1',
                                            '--qps', '1', '--initiators', 'mac', '--repeats', '1',
                                            '--output', str(output)])
            manifest = json.loads((output / 'manifest.json').read_text())
        self.assertEqual(code, 1)
        self.assertEqual(len(endpoints), 2)
        self.assertIn('cleanup failed', ' '.join(manifest['runs'][0]['errors']))
        self.assertIn('pid 4321 survived', ' '.join(manifest['runs'][0]['errors']))

    def test_descriptor_validation(self):
        good = ('ENDPOINT v=1 nonce=7 role=initiator op=write bytes=65536 depth=16 qps=2 cqpq=0 cqe=31 total=67108864 '
                'mtu=1024 imm_recv=0 rd=1 psn=6636321 rkey=4660 addr=4294967296 length=2113536 gid=fe80::ff:fe00:1 qpn=17,18')
        fields, mac = run_bw.descriptor(good)
        self.assertEqual(mac, '02:00:00:00:00:01')
        self.assertEqual(fields['qpn'], '17,18')
        v3_fields, v3_mac = run_bw.descriptor(good.replace('v=1', 'v=3'))
        self.assertEqual(v3_fields['v'], '3')
        self.assertEqual(v3_mac, mac)
        for bad in (good.replace('qpn=17,18', 'qpn=17'), good.replace('gid=fe80::ff:fe00:1', 'gid=2001:db8::1'),
                    good.replace('rkey=4660', 'rkey=0'), good.replace('op=write', 'op=atomic'),
                    good.replace(' length=2113536', ''), good.replace('ENDPOINT', 'READY'),
                    good.replace('addr=4294967296', 'addr=18446744073709551615'), good.replace('v=1', 'v=2')):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                run_bw.descriptor(bad)

    def test_mac_mode_markers_count_queues(self):
        disabled = 'REALMLX5_CQ_OBSERVER mapped=0 reason=disabled\n'
        run_bw.mac_mode_markers(disabled * 2, '0', '0', '0', 2, 2)
        with self.assertRaises(ValueError):
            run_bw.mac_mode_markers(disabled, '0', '0', '0', 2, 2)
        consume = 'REALMLX5_CQ_OBSERVER mapped=1 bytes=16384 readonly=1 consume=user\n'
        posting = ('REALMLX5_USER_POST enabled=1 uar_bytes=16384\nREALMLX5_USER_POST qp=17 queue_mapped=1 bytes=16384\n'
                   'REALMLX5_USER_POST qp=18 queue_mapped=1 bytes=16384\n')
        run_bw.mac_mode_markers(consume + posting, '2', '1', '0', 1, 2)
        with self.assertRaises(ValueError):
            run_bw.mac_mode_markers(consume + posting, '2', '1', '0', 1, 3)
        with self.assertRaises(ValueError):
            run_bw.mac_mode_markers(consume + posting + 'REALMLX5_CQ_CONSUME retired cq=3 reason=x\n', '2', '1', '0', 1, 2)
        bf = 'REALMLX5_USER_BF mode=64 uar_wc=1\nREALMLX5_USER_BF qp=17 bank_bytes=256 bytes=64 store=neon\n'
        run_bw.mac_mode_markers(consume + posting.replace('REALMLX5_USER_POST qp=18 queue_mapped=1 bytes=16384\n', '') + bf,
                                '2', '1', '64', 1, 1)
        with self.assertRaises(ValueError):
            run_bw.mac_mode_markers(consume + posting + bf, '2', '1', '64', 1, 2)



# Two Linux hosts: the first host runs stock rdma-core, so no provider or checker.
LINUX_ARGS = ['--mac-platform', 'linux', '--mac-host', 'linux-a', '--peer-host', 'linux-b',
              '--mac-bw', '/opt/test/realmlx5-bw-a', '--peer-bw', '/opt/test/realmlx5-bw-b',
              '--mac-interface', 'enp8s0', '--peer-interface', 'enp9s0', '--mac-device', 'rocep8s0',
              '--peer-device', 'rocep9s0', '--mac-gid-index', '1', '--peer-gid-index', '1']
# Pre-change output of MACOS_ARGV --dry-run, recorded before --mac-platform existed.
MACOS_ARGV = BASE_ARGS + ['--ops', 'write,read', '--sizes', '4096', '--depths', '1,4', '--mac-cq-map', '2',
                          '--mac-user-post', '1', '--mac-user-bf', '64', '--output', '/nonexistent/x', '--dry-run']
MACOS_DRY_RUN_SHA256 = 'ff4f697756a675b2f0c12b93325db62e3317c8f892fccb77f165b490c5ddab7f'


def dry_run(argv):
    buffer = io.StringIO()
    with patch.object(run_bw.subprocess, 'run') as run, patch.object(run_bw.subprocess, 'Popen') as popen, \
            patch('sys.stdout', buffer):
        code = run_bw.main(argv)
    run.assert_not_called()
    popen.assert_not_called()
    return code, buffer.getvalue()


class LinuxPlatformTests(unittest.TestCase):
    def test_macos_dry_run_is_unchanged(self):
        code, output = dry_run(MACOS_ARGV)
        self.assertEqual(code, 0)
        self.assertEqual(run_bw.hashlib.sha256(output.encode()).hexdigest(), MACOS_DRY_RUN_SHA256)
        code, explicit = dry_run(['--mac-platform', 'macos'] + MACOS_ARGV)
        self.assertEqual((code, explicit), (0, output))

    def test_linux_dry_run_has_no_env_prefix(self):
        code, output = dry_run(LINUX_ARGS + ['--ops', 'write', '--sizes', '4096', '--depths', '1',
                                             '--output', '/nonexistent/test-output', '--dry-run'])
        self.assertEqual(code, 0)
        lines = [line for line in output.splitlines() if line.startswith('ssh ')]
        self.assertEqual(len(lines), 2 * 2 * 3)
        for line in lines:
            self.assertNotIn('env ', line)
            self.assertNotIn('IBV_DRIVERS', line)
            self.assertNotIn('REALMLX5_', line)
        self.assertIn("linux-a '/opt/test/realmlx5-bw-a --role initiator --device rocep8s0 --gid-index 1 ", lines[0])
        self.assertIn("linux-b '/opt/test/realmlx5-bw-b --role responder --device rocep9s0 --gid-index 1 ", lines[1])

    def test_linux_does_not_require_provider_or_checker(self):
        code, output = dry_run(LINUX_ARGS[:-4] + ['--mac-gid-index', '3', '--peer-gid-index', '5',
                                                  '--output', '/nonexistent/test-output', '--dry-run'])
        self.assertEqual(code, 0)
        self.assertIn('--device rocep8s0 --gid-index 3 ', output)
        self.assertIn('--device rocep9s0 --gid-index 5 ', output)
        for extra in (['--mac-provider', '/opt/test/librealmlx5-rdmav34.so'], ['--mac-checker', '/opt/test/check']):
            with self.subTest(extra=extra), patch('sys.stderr', io.StringIO()), self.assertRaises(SystemExit):
                run_bw.main(LINUX_ARGS + extra + ['--output', '/nonexistent/test-output', '--dry-run'])
        macos = [a for a in BASE_ARGS if a not in ('--mac-checker', '/opt/test/cx5-native-check')]
        with patch('sys.stderr', io.StringIO()), self.assertRaises(SystemExit):
            run_bw.main(macos + ['--output', '/nonexistent/test-output', '--dry-run'])

    def test_linux_requires_both_gid_indexes(self):
        bare = LINUX_ARGS[:-4]
        for extra in ([], ['--mac-gid-index', '3'], ['--peer-gid-index', '5']):
            stderr = io.StringIO()
            with self.subTest(extra=extra), patch('sys.stderr', stderr), self.assertRaises(SystemExit):
                run_bw.main(bare + extra + ['--output', '/nonexistent/test-output', '--dry-run'])
            self.assertIn('::ffff:<port IPv4>', stderr.getvalue())

    def test_linux_rejects_mac_provider_modes(self):
        for extra in (['--mac-cq-map', '2'], ['--mac-cq-map', '1'], ['--mac-cq-map', '2', '--mac-user-post', '1'],
                      ['--mac-cq-map', '2', '--mac-user-post', '1', '--mac-user-bf', '64']):
            with self.subTest(extra=extra), patch('sys.stderr', io.StringIO()), self.assertRaises(SystemExit):
                run_bw.main(LINUX_ARGS + extra + ['--output', '/nonexistent/test-output', '--dry-run'])
        code, _ = dry_run(LINUX_ARGS + ['--mac-cq-map', '0', '--mac-user-post', '0', '--mac-user-bf', '0',
                                        '--output', '/nonexistent/test-output', '--dry-run'])
        self.assertEqual(code, 0)

    def test_linux_mode_markers(self):
        run_bw.linux_mode_markers('')
        run_bw.linux_mode_markers('libibverbs: warning\n')
        with self.assertRaises(ValueError):
            run_bw.linux_mode_markers('REALMLX5_CQ_OBSERVER mapped=0 reason=disabled\n')

    def test_linux_neighbour_check_runs_ip_on_the_named_host(self):
        seen = []

        def run(host, command):
            seen.append((host, command))
            return 'fe80::ff:fe00:a lladdr 02:00:00:00:00:0A PERMANENT'

        self.assertTrue(run_bw.linux_has_neighbour(run, 'linux-a', 'fe80::ff:fe00:a', 'enp8s0', '02:00:00:00:00:0a'))
        self.assertFalse(run_bw.linux_has_neighbour(run, 'linux-a', 'fe80::ff:fe00:a', 'enp8s0', '02:00:00:00:00:0b'))
        self.assertEqual(seen[0], ('linux-a', ['ip', '-6', 'neigh', 'show', 'to', 'fe80::ff:fe00:a', 'dev', 'enp8s0']))

    def test_linux_preflight_uses_linux_checks_on_both_hosts(self):
        calls = []

        def fake_run(command, **kwargs):
            calls.append(command)
            host, remote = command[-2], command[-1]
            if remote.startswith('cat ') and '/types/' in remote:
                out = 'RoCE v2\n'
            elif remote.startswith('cat ') and '/ndevs/' in remote:
                out = ('enp8s0' if host == 'linux-a' else 'enp9s0') + '\n'
            elif remote.startswith('sha256sum '):
                out = 'a' * 64 + '  ' + remote.split()[-1] + '\n'
            else:
                out = ''
            return run_bw.subprocess.CompletedProcess(command, 0, out, '')

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'sweep'
            with patch.object(run_bw.subprocess, 'run', side_effect=fake_run), \
                    patch.object(run_bw.cross.subprocess, 'Popen', side_effect=OSError('no ssh in tests')), \
                    patch('sys.stdout', io.StringIO()):
                code = run_bw.main(LINUX_ARGS + ['--ops', 'write', '--sizes', '4096', '--depths', '1',
                                                 '--initiators', 'mac', '--repeats', '1', '--output', str(output)])
            manifest = run_bw.json.loads((output / 'manifest.json').read_text())
        self.assertEqual(code, 1)
        self.assertEqual(manifest['arguments']['mac_platform'], 'linux')
        self.assertEqual(set(manifest['binaries']), {'mac', 'peer'})
        remotes = [command[-1] for command in calls]
        self.assertIn('cat /sys/class/infiniband/rocep8s0/ports/1/gid_attrs/types/1', remotes)
        self.assertIn('cat /sys/class/infiniband/rocep9s0/ports/1/gid_attrs/types/1', remotes)
        self.assertIn('sha256sum /opt/test/realmlx5-bw-a', remotes)
        self.assertFalse(any(r.startswith(('shasum', 'ndp', '/opt/test/cx5')) for r in remotes))
        self.assertTrue(all(error.startswith('no ssh') for error in manifest['runs'][0]['errors']))

    def test_linux_preflight_rejects_roce_v1_first_host(self):
        def fake_run(command, **kwargs):
            out = 'IB/RoCE v1\n' if command[-2] == 'linux-a' and '/types/' in command[-1] else 'RoCE v2\n'
            return run_bw.subprocess.CompletedProcess(command, 0, out, '')

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'sweep'
            with patch.object(run_bw.subprocess, 'run', side_effect=fake_run), patch('sys.stderr', io.StringIO()):
                code = run_bw.main(LINUX_ARGS + ['--output', str(output)])
            manifest = run_bw.json.loads((output / 'manifest.json').read_text())
        self.assertEqual(code, 1)
        self.assertIn('not RoCE v2', manifest['errors'][0])

FAKE_ENDPOINT = r'''
import sys
role, gid = sys.argv[1], sys.argv[2]
def out(text):
    sys.stdout.write(text + '\n'); sys.stdout.flush()
out('BW_CONFIG role=' + role)
out('BW_MSG ENDPOINT v=1 nonce=7 role=%s op=write bytes=65536 depth=16 qps=1 cqpq=0 cqe=31 total=67108864 mtu=1024 '
    'imm_recv=0 rd=1 psn=1 rkey=4660 addr=4294967296 length=2113536 gid=%s qpn=17' % (role, gid))
peer = sys.stdin.readline().strip()
assert peer.startswith('ENDPOINT ') and ('role=responder' if role == 'initiator' else 'role=initiator') in peer, peer
out('BW_MSG READY rd=1')
assert sys.stdin.readline().strip() == 'READY rd=1'
out('BW_CSV_HEADER side,trial')
out('BW_CSV %s,0' % role)
out('BW_RESULT side=%s trial=0' % role)
out('BW_DONE trials=1 failed=0 cleanup=0')
'''


class RelayTests(unittest.TestCase):
    def fake(self, host, role, gid, log):
        process = run_bw.subprocess.Popen([os.sys.executable, '-u', '-c', FAKE_ENDPOINT, role, gid],
                                          stdin=run_bw.subprocess.PIPE, stdout=run_bw.subprocess.PIPE,
                                          stderr=run_bw.subprocess.PIPE)
        with patch.object(run_bw.cross.subprocess, 'Popen', return_value=process):
            endpoint = run_bw.cross.Endpoint(host, ['unused'], log)
        self.addCleanup(lambda: process.poll() is None and process.kill())
        return endpoint

    def test_relay_holds_endpoints_then_forwards_and_collects_rows(self):
        log, seen = [], {}
        mac = self.fake('mac-test', 'initiator', 'fe80::ff:fe00:1', log)
        peer = self.fake('linux-test', 'responder', 'fe80::ff:fe00:2', log)

        def on_endpoints(held):
            for endpoint, payload in held.items():
                seen[endpoint.host] = run_bw.descriptor(payload)[1]

        relay = run_bw.Relay([mac, peer], log, run_bw.time.monotonic() + 20, on_endpoints)
        with patch('builtins.print'):
            relay.run()
            self.assertEqual(mac.stop(), 0)
            self.assertEqual(peer.stop(), 0)
        self.assertEqual(seen, {'mac-test': '02:00:00:00:00:01', 'linux-test': '02:00:00:00:00:02'})
        self.assertEqual(relay.header, 'side,trial')
        self.assertEqual(relay.rows[mac], ['initiator,0'])
        self.assertEqual(relay.rows[peer], ['responder,0'])
        self.assertEqual(relay.errors, [])
        self.assertEqual(relay.done, {mac, peer})
        self.assertTrue(any(entry.get('response', '').startswith('BW_RESULT side=initiator') for entry in log))

    def test_v3_confirmed_is_forwarded_before_control_inputs_close(self):
        class FakeEndpoint:
            def __init__(self, host):
                self.host = host
                self.sent = []
                self.process = type('Process', (), {'stdin': io.BytesIO()})()

            def send(self, text):
                self.sent.append(text)

        mac, peer = FakeEndpoint('mac-test'), FakeEndpoint('linux-test')
        relay = run_bw.Relay([mac, peer], [], run_bw.time.monotonic() + 20, lambda _: None)

        relay.handle(peer, 'BW_MSG CONFIRMED v=3 trial=0')

        self.assertEqual(mac.sent, ['CONFIRMED v=3 trial=0'])
        self.assertTrue(mac.process.stdin.closed)
        self.assertTrue(peer.process.stdin.closed)

    def test_relay_stops_when_neighbour_check_fails(self):
        log = []
        mac = self.fake('mac-test', 'initiator', 'fe80::ff:fe00:1', log)
        peer = self.fake('linux-test', 'responder', 'fe80::ff:fe00:2', log)

        def refuse(_held):
            raise RuntimeError('Mac needs the peer static IPv6 neighbour before QP connection')

        relay = run_bw.Relay([mac, peer], log, run_bw.time.monotonic() + 20, refuse)
        with patch('builtins.print'), self.assertRaisesRegex(RuntimeError, 'neighbour'):
            relay.run()
        with patch('builtins.print'):
            mac.stop()
            peer.stop()
        self.assertEqual(relay.rows[mac], [])


V4_GIDS = {'linux-a': '::ffff:192.0.2.20', 'linux-b': '::ffff:192.0.2.11',
           'mac-test': '::ffff:192.0.2.20', 'linux-test': '::ffff:192.0.2.11'}
ARP_ROWS = {'192.0.2.11': '192.0.2.11 lladdr 02:00:00:00:00:0b STALE',
            '192.0.2.20': '192.0.2.20 lladdr 02:00:00:00:00:14 REACHABLE'}


class IPv4MappedGidTests(unittest.TestCase):
    GOOD = ('ENDPOINT v=1 nonce=7 role=initiator op=write bytes=65536 depth=16 qps=1 cqpq=0 cqe=31 total=67108864 '
            'mtu=1024 imm_recv=0 rd=1 psn=1 rkey=4660 addr=4294967296 length=2113536 gid=::ffff:192.0.2.11 qpn=17')

    def test_descriptor_accepts_ipv4_mapped_only_when_asked(self):
        fields, mac = run_bw.descriptor(self.GOOD, ipv4_mapped=True)
        self.assertEqual((fields['gid'], mac), ('::ffff:192.0.2.11', None))
        with self.assertRaisesRegex(ValueError, 'MAC-derived link-local'):
            run_bw.descriptor(self.GOOD)
        link_local = self.GOOD.replace('::ffff:192.0.2.11', 'fe80::ff:fe00:1')
        self.assertEqual(run_bw.descriptor(link_local, ipv4_mapped=True)[1], '02:00:00:00:00:01')
        for bad in ('::ffff:224.0.0.1', '::ffff:0.0.0.0', '::ffff:127.0.0.1', '::ffff:255.255.255.255', '2001:db8::1'):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                run_bw.descriptor(self.GOOD.replace('::ffff:192.0.2.11', bad), ipv4_mapped=True)

    def test_ipv4_neighbour_needs_a_resolved_row(self):
        seen = []

        def run_with(output):
            def run(host, command):
                seen.append((host, command))
                return output
            return run

        for state in ('REACHABLE', 'STALE', 'DELAY', 'PROBE', 'PERMANENT'):
            with self.subTest(state=state):
                self.assertTrue(run_bw.linux_has_ipv4_neighbour(
                    run_with(f'192.0.2.11 lladdr 02:00:00:00:00:0b {state}'), 'linux-a', '192.0.2.11', 'enp8s0'))
        self.assertEqual(seen[0], ('linux-a', ['ip', '-4', 'neigh', 'show', 'to', '192.0.2.11', 'dev', 'enp8s0']))
        for output in ('', '192.0.2.11 FAILED', '192.0.2.11 INCOMPLETE', '192.0.2.12 lladdr 02:00:00:00:00:0b STALE',
                       '192.0.2.11 lladdr (incomplete) STALE', '192.0.2.11 lladdr 02:00:00:00:00:0b NOARP'):
            with self.subTest(output=output):
                self.assertFalse(run_bw.linux_has_ipv4_neighbour(run_with(output), 'linux-a', '192.0.2.11', 'enp8s0'))

    def sweep_with_fake_hosts(self, argv, gids, arp=ARP_ROWS):
        """Runs main() end to end: fake SSH commands, FAKE_ENDPOINT processes."""
        popen = run_bw.subprocess.Popen
        calls = []

        def fake_run(command, **kwargs):
            calls.append(command)
            remote = command[-1]
            if '/types/' in remote:
                out = 'RoCE v2'
            elif '/ndevs/' in remote:
                out = {'linux-a': 'enp8s0', 'linux-b': 'enp9s0', 'linux-test': 'enp9s0'}.get(command[-2], '')
            elif remote.startswith(('sha256sum ', 'shasum ')):
                out = 'a' * 64 + '  x'
            elif remote.startswith('ip -4 neigh'):
                out = arp.get(remote.split()[5], '')
            elif '--require-gid' in remote:
                out = MAC_CHECKER
            elif remote.startswith('ifconfig '):
                out = MAC_IFCONFIG
            else:
                out = ''
            return run_bw.subprocess.CompletedProcess(command, 0, out + '\n', '')

        def fake_popen(command, **kwargs):
            host, remote = command[-2], command[-1]
            role = remote.split('--role ')[1].split()[0]
            return popen([os.sys.executable, '-u', '-c', FAKE_ENDPOINT, role, gids[host]], **kwargs)

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'sweep'
            with patch.object(run_bw.subprocess, 'run', side_effect=fake_run), \
                    patch.object(run_bw.cross.subprocess, 'Popen', side_effect=fake_popen), \
                    patch('sys.stdout', io.StringIO()):
                code = run_bw.main(argv + ['--ops', 'write', '--sizes', '65536', '--depths', '16', '--initiators', 'mac',
                                           '--repeats', '1', '--output', str(output)])
            manifest = run_bw.json.loads((output / 'manifest.json').read_text())
        return code, manifest, [command[-1] for command in calls]

    def test_linux_pair_runs_over_ipv4_mapped_gids(self):
        code, manifest, remotes = self.sweep_with_fake_hosts(LINUX_ARGS, V4_GIDS)
        self.assertEqual(manifest['runs'][0]['errors'], [])
        self.assertEqual(code, 0)
        self.assertIn('ip -4 neigh show to 192.0.2.11 dev enp8s0', remotes)
        self.assertIn('ip -4 neigh show to 192.0.2.20 dev enp9s0', remotes)
        self.assertFalse(any(r.startswith(('ip -6', 'ndp')) for r in remotes))

    def test_linux_pair_refuses_missing_arp_entry(self):
        arp = dict(ARP_ROWS, **{'192.0.2.20': '192.0.2.20 FAILED'})
        code, manifest, _ = self.sweep_with_fake_hosts(LINUX_ARGS, V4_GIDS, arp)
        self.assertEqual(code, 1)
        self.assertTrue(any('no ARP entry for 192.0.2.20' in e for e in manifest['runs'][0]['errors']))

    def test_linux_pair_refuses_mixed_gid_kinds(self):
        code, manifest, _ = self.sweep_with_fake_hosts(LINUX_ARGS, dict(V4_GIDS, **{'linux-a': 'fe80::ff:fe00:14'}))
        self.assertEqual(code, 1)
        self.assertTrue(any('both use IPv4-mapped' in e for e in manifest['runs'][0]['errors']))

    def test_macos_pair_still_rejects_ipv4_mapped_gids(self):
        code, manifest, remotes = self.sweep_with_fake_hosts(BASE_ARGS, V4_GIDS)
        self.assertEqual(code, 1)
        self.assertTrue(any('MAC-derived link-local' in e for e in manifest['runs'][0]['errors']))
        self.assertFalse(any(r.startswith('ip -4') for r in remotes))

class SummaryTests(unittest.TestCase):
    def write(self, directory, name, rows):
        path = Path(directory) / name
        path.write_text('initiator,round,mode_confirmed,' + CSV_HEADER + '\n' + '\n'.join(rows) + '\n')
        return path

    def test_median_min_max_and_efficiency(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self.write(directory, 'mac-write-b65536-d16-q1-cq1.csv', [
                csv_row('initiator', 0, 1, 99.0),          # warmup: excluded
                csv_row('responder', 0, 1, 99.0),
                csv_row('initiator', 1, 0, 10.0, cpu=40, rcpu=5, verified=4096),
                csv_row('responder', 1, 0, 10.0),
                csv_row('initiator', 1, 0, 30.0, cpu=60, rcpu=15),
                csv_row('initiator', 1, 0, 20.0, cpu=50, rcpu=10, mismatches=8),
                csv_row('initiator', 1, 0, 5.0, initiator='peer', op='read'),
            ])
            rows, sources = bw_summary.load_rows([path])
            self.assertEqual(len(sources), 1)
            self.assertEqual(len(sources[0]['sha256']), 64)
            summary = bw_summary.summarize(rows, ceiling=40.0)
        self.assertEqual([(e['initiator'], e['op']) for e in summary], [('mac', 'write'), ('peer', 'read')])
        mac = summary[0]
        self.assertEqual(mac['trials'], 3)
        self.assertAlmostEqual(mac['median_gbit'], 20.0)
        self.assertAlmostEqual(mac['min_gbit'], 10.0)
        self.assertAlmostEqual(mac['max_gbit'], 30.0)
        self.assertAlmostEqual(mac['efficiency_pct'], 50.0)
        self.assertAlmostEqual(mac['initiator_cpu_pct'], 50.0)
        self.assertAlmostEqual(mac['responder_cpu_pct'], 10.0)
        self.assertEqual(mac['verified_bytes_min'], 4096)
        self.assertEqual(mac['mismatches'], 8)
        self.assertAlmostEqual(summary[1]['efficiency_pct'], 12.5)
        self.assertIsNone(bw_summary.summarize(rows)[0]['efficiency_pct'])

    def test_markdown_only_reports_efficiency_with_ceiling(self):
        with tempfile.TemporaryDirectory() as directory:
            self.write(directory, 'a.csv', [csv_row('initiator', 1, 0, 12.5)])
            rows, _ = bw_summary.load_rows(sorted(Path(directory).glob('*.csv')))
        without = bw_summary.markdown(bw_summary.summarize(rows))
        self.assertIn('| n/a |', without)
        self.assertIn('--ceiling-gbit', without)
        self.assertNotIn('%', without.split('\n')[2])
        with_ceiling = bw_summary.markdown(bw_summary.summarize(rows, 25.0), 25.0)
        self.assertIn('| 50.0% |', with_ceiling)
        self.assertIn('| 12.500 |', with_ceiling)

    def test_missing_columns_and_bad_values_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            broken = Path(directory) / 'broken.csv'
            broken.write_text('side,gbit\ninitiator,1\n')
            with self.assertRaises(ValueError):
                bw_summary.load_rows([broken])
            bad = self.write(directory, 'bad.csv', [csv_row('initiator', 1, 0, 1.0).replace(',1.0000,', ',nan,')])
            rows, _ = bw_summary.load_rows([bad])
            with self.assertRaises(ValueError):
                bw_summary.summarize(rows)

    def test_main_writes_outputs(self):
        with tempfile.TemporaryDirectory() as directory:
            self.write(directory, 'a.csv', [csv_row('initiator', 1, 0, 8.0), csv_row('initiator', 1, 0, 16.0)])
            table = Path(directory) / 'out' / 'summary.md'
            data = Path(directory) / 'out' / 'summary.json'
            with patch('sys.stdout', io.StringIO()):
                code = bw_summary.main([directory, '--ceiling-gbit', '48', '--output', str(table), '--json', str(data)])
            self.assertEqual(code, 0)
            self.assertIn('| 25.0% |', table.read_text())
            self.assertIn('"median_gbit": 12.0', data.read_text())


# Synthetic pair evidence for the ready-to-send rendezvous tests below. The
# descriptors are MAC-derived link-local GIDs; no lab host, path or address
# appears here.
RTS_PAYLOAD_MAC = ('ENDPOINT v=1 nonce=7 role=initiator op=write bytes=65536 depth=16 qps=1 cqpq=0 cqe=31 '
                   'total=67108864 mtu=1024 imm_recv=0 rd=1 psn=1 rkey=4660 addr=4294967296 length=2113536 '
                   'gid=fe80::ff:fe00:1 qpn=17')
RTS_PAYLOAD_PEER = ('ENDPOINT v=1 nonce=7 role=responder op=write bytes=65536 depth=16 qps=1 cqpq=0 cqe=31 '
                    'total=67108864 mtu=1024 imm_recv=0 rd=1 psn=1 rkey=4660 addr=4294967296 length=2113536 '
                    'gid=fe80::ff:fe00:2 qpn=18')
RTS_CHECKING = ('device=rdma_mcrdma9 vendor=0x15b3 part=0x1019 ports=1 cx5=1\n'
                'port=1 state=4 physical=5 link_layer=2\n'
                'gid_index=0 error=0 address=fe80::ff:fe00:1 type=2 ifindex=27')
RTS_IFCONFIG = ('mcrdma9: flags=8863<UP,BROADCAST,SMART,RUNNING,MULTICAST> mtu 9000\n'
                '\tether 02:00:00:00:00:01\n'
                '\tinet6 fe80::ff:fe00:1%mcrdma9 prefixlen 64 secured scopeid 0x1b\n'
                '\tinet 10.23.45.11 netmask 0xffffff00 broadcast 10.23.45.255')
RTS_MAC_LEARNED = ('Neighbor Linklayer Address Netif Expire St Flgs Prbs\n'
                   'fe80::ff:fe00:2%mcrdma9 02:00:00:00:00:02 mcrdma9 1194s R')
RTS_MAC_PERMANENT = ('Neighbor Linklayer Address Netif Expire St Flgs Prbs\n'
                     'fe80::ff:fe00:2%mcrdma9 02:00:00:00:00:02 mcrdma9 permanent P')
RTS_MAC_MISSING = ('Neighbor Linklayer Address Netif Expire St Flgs Prbs\n'
                   'fe80::ff:fe00:2%mcrdma9 (incomplete) mcrdma9 expired N')
RTS_LINUX_LEARNED = 'fe80::ff:fe00:1 dev enp9s0 lladdr 02:00:00:00:00:01 REACHABLE'
RTS_LINUX_PERMANENT = 'fe80::ff:fe00:1 dev enp9s0 lladdr 02:00:00:00:00:01 PERMANENT'


class ReadyRendezvousGateTests(unittest.TestCase):
    """The READY rendezvous run_bw.main wires for auto and learned pairs: both
    READY payloads are held until the passive RTS binding succeeds, then each
    is forwarded byte-identical to the opposite endpoint; a binding failure
    or a connect-deadline expiry withholds both replies; nothing may overtake
    an unfinished binding; the permanent default ships no gate at all. Real
    Relay.handle/run code over in-memory fakes, with run_bw.time replaced by
    a scripted clock; no process, socket or SSH is involved."""
    READY_A = 'READY rd=1'
    READY_B = 'READY rd=2'

    class Gate:
        def __init__(self, trace, error=None):
            self.trace, self.error = trace, error

        def __call__(self):
            self.trace.append('gate')
            if self.error is not None:
                raise self.error

    class Fake:
        def __init__(self, host, trace):
            self.host, self.sent, self.trace = host, [], trace

        def send(self, text):
            self.trace.append(('forward', self.host, text))
            self.sent.append(text)

    def relay(self, trace, gate=None, error=None):
        clock = [100.0]
        time_stub = type('ScriptedClock', (), {'monotonic': staticmethod(lambda: clock[0])})
        a, b = self.Fake('mac-test', trace), self.Fake('linux-test', trace)
        on_ready = None if gate is None else self.Gate(trace, error)
        relay = run_bw.Relay([a, b], [], 200.0, lambda held: trace.append('endpoints'),
                             connect_deadline=110.0, on_ready=on_ready)
        return clock, time_stub, a, b, relay

    def exchanged(self, relay, a, b):
        relay.handle(a, 'BW_MSG ' + RTS_PAYLOAD_MAC)
        relay.handle(b, 'BW_MSG ' + RTS_PAYLOAD_PEER)

    def test_both_ready_payloads_are_forwarded_only_after_the_binding_passes(self):
        trace = []
        clock, time_stub, a, b, relay = self.relay(trace, gate=True)
        with patch.object(run_bw, 'time', time_stub):
            self.exchanged(relay, a, b)
            relay.handle(a, 'BW_MSG ' + self.READY_A)
            self.assertNotIn('gate', trace, 'one READY never releases the binding')
            relay.handle(b, 'BW_MSG ' + self.READY_B)
        self.assertEqual(trace, ['endpoints',
                                 ('forward', 'linux-test', RTS_PAYLOAD_MAC),
                                 ('forward', 'mac-test', RTS_PAYLOAD_PEER),
                                 'gate',
                                 ('forward', 'linux-test', self.READY_A),
                                 ('forward', 'mac-test', self.READY_B)],
                         'the binding runs after both READY lines and before either reply')
        self.assertEqual(a.sent, [RTS_PAYLOAD_PEER, self.READY_B])
        self.assertEqual(b.sent, [RTS_PAYLOAD_MAC, self.READY_A])

    def test_binding_failure_withholds_both_ready_replies(self):
        trace = []
        refusal = RuntimeError("Expected Mac/Linux neighbors ('learned', 'learned'); observed (None, None)")
        clock, time_stub, a, b, relay = self.relay(trace, gate=True, error=refusal)
        with patch.object(run_bw, 'time', time_stub):
            self.exchanged(relay, a, b)
            relay.handle(a, 'BW_MSG ' + self.READY_A)
            with self.assertRaises(RuntimeError) as ctx:
                relay.handle(b, 'BW_MSG ' + self.READY_B)
        self.assertIn('Expected Mac/Linux neighbors', str(ctx.exception))
        self.assertEqual([line for line in a.sent + b.sent if line.startswith('READY')], [],
                         'a refused RTS binding must not release either endpoint')
        self.assertEqual(relay.ready, {a: self.READY_A, b: self.READY_B},
                         'both READY payloads are buffered BEFORE the binding verifies; the '
                         'failed binding withholds the forwarding, not the recording')

    def test_expired_budget_suppresses_a_late_payload_and_ready(self):
        trace = []
        clock, time_stub, a, b, relay = self.relay(trace, gate=True)
        with patch.object(run_bw, 'time', time_stub):
            clock[0] = 115.0
            with self.assertRaisesRegex(RuntimeError, 'Endpoint discovery deadline expired'):
                relay.handle(a, 'BW_MSG ' + RTS_PAYLOAD_MAC)
        self.assertEqual((relay.held, a.sent, b.sent), ({}, [], []),
                         'a payload after the budget is never held or forwarded')
        self.assertNotIn('endpoints', trace, 'the connect check never ran')
        trace = []
        clock, time_stub, a, b, relay = self.relay(trace, gate=True)
        with patch.object(run_bw, 'time', time_stub):
            self.exchanged(relay, a, b)
            relay.handle(a, 'BW_MSG ' + self.READY_A)
            clock[0] = 115.0
            with self.assertRaisesRegex(RuntimeError, 'Endpoint discovery deadline expired'):
                relay.handle(b, 'BW_MSG ' + self.READY_B)
        self.assertEqual(relay.ready, {a: self.READY_A}, 'a READY after the budget is not released')
        self.assertEqual([line for line in a.sent + b.sent if line.startswith('READY')], [])
        self.assertNotIn('gate', trace, 'the binding cannot buy time past the connect deadline')

    def test_nothing_overtakes_an_unfinished_binding(self):
        trace = []
        clock, time_stub, a, b, relay = self.relay(trace, gate=True)
        with patch.object(run_bw, 'time', time_stub):
            self.exchanged(relay, a, b)
            relay.handle(a, 'BW_MSG ' + self.READY_A)
            with self.assertRaisesRegex(RuntimeError, 'Unexpected message before learned neighbor verification'):
                relay.handle(b, 'BW_MSG C2A go')
            relay.handle(b, 'BW_MSG RTR psn=5')
            with self.assertRaisesRegex(RuntimeError, 'Unexpected message before learned neighbor verification'):
                relay.handle(a, 'BW_MSG RTR psn=6')
        self.assertEqual(a.sent, [RTS_PAYLOAD_PEER, 'RTR psn=5'],
                         'pre-RTS chatter from the not-yet-ready endpoint still flows')
        self.assertNotIn('gate', trace)

    def test_ready_needs_both_descriptors_and_duplicates_are_refused(self):
        trace = []
        clock, time_stub, a, b, relay = self.relay(trace, gate=True)
        with patch.object(run_bw, 'time', time_stub):
            with self.assertRaisesRegex(RuntimeError, 'Unexpected bandwidth READY'):
                relay.handle(a, 'BW_MSG ' + self.READY_A)
            self.exchanged(relay, a, b)
            relay.handle(a, 'BW_MSG ' + self.READY_A)
            relay.handle(b, 'BW_MSG ' + self.READY_B)
            with self.assertRaisesRegex(RuntimeError, 'Unexpected bandwidth READY'):
                relay.handle(a, 'BW_MSG ' + self.READY_A)
        self.assertEqual(b.sent, [RTS_PAYLOAD_MAC, self.READY_A], 'exactly one release per endpoint')

    def test_permanent_default_ships_no_gate(self):
        trace = []
        clock, time_stub, a, b, relay = self.relay(trace, gate=None)
        with patch.object(run_bw, 'time', time_stub):
            self.exchanged(relay, a, b)
            relay.handle(a, 'BW_MSG ' + self.READY_A)
        self.assertEqual(b.sent, [RTS_PAYLOAD_MAC, self.READY_A],
                         'without a binding the relay forwards READY directly, as before')
        self.assertEqual(relay.ready, {}, 'the ungated path records no rendezvous state')

    def test_discovery_budget_governs_the_rendezvous_in_run(self):
        class Reader:
            def __init__(self, fd):
                self.fd = fd

            def fileno(self):
                return self.fd

        class Pipe:
            def __init__(self, host, read_fd, write_fd):
                self.host = host
                self.read_fd, self.write_fd = read_fd, write_fd
                self.process = type('P', (), {'stdin': io.BytesIO(), 'stdout': Reader(read_fd)})()

            def send(self, text):
                self.process.stdin.write((text + '\n').encode())

            def feed(self, text):
                os.write(self.write_fd, (text + '\n').encode())

            def close(self):
                for fd in (self.read_fd, self.write_fd):
                    try:
                        os.close(fd)
                    except OSError:
                        pass

        trace = []
        a_r, a_w = os.pipe()
        b_r, b_w = os.pipe()
        a, b = Pipe('mac-test', a_r, a_w), Pipe('linux-test', b_r, b_w)
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        a.feed('BW_MSG ' + RTS_PAYLOAD_MAC)
        a.feed('BW_MSG ' + self.READY_A)
        b.feed('BW_MSG ' + RTS_PAYLOAD_PEER)
        clock = [115.0]
        time_stub = type('ScriptedClock', (), {'monotonic': staticmethod(lambda: clock[0])})
        relay = run_bw.Relay([a, b], [], 200.0, lambda held: trace.append('endpoints'),
                             connect_deadline=110.0, on_ready=self.Gate(trace))
        with patch.object(run_bw, 'time', time_stub):
            with self.assertRaisesRegex(RuntimeError, 'Endpoint discovery deadline expired'):
                relay.run()
        self.assertEqual((a.process.stdin.getvalue(), b.process.stdin.getvalue()), (b'', b''),
                         'an expired connect budget releases nothing, even with READY buffered')
        self.assertNotIn('gate', trace, 'the binding never starts past the budget, so nothing can release')


class MacRtsWiringTests(unittest.TestCase):
    """run_bw.main() wiring for the RTS binding: --ndp-state auto (with and
    without --require-neighbors) and learned give the Relay an on_ready gate
    whose check_ready calls cross.ready_neighbors with the connect deadline
    and the recorded ifindex, end to end through the real pre-connect chain;
    the permanent default gives None. The pair evidence arrives through the
    same mocked subprocess.run the linux sweeps use, the SSH spawn seam is
    blocked with OSError, and --require-neighbors off auto exits at the
    parser before anything connects."""
    CHECKER_CALL = '/opt/test/cx5-native-check'

    def sweep(self, extra, ndp_rows, linux_rows):
        queues = {'ndp': list(ndp_rows), 'ip': list(linux_rows)}
        calls = []

        def next_row(kind):
            rows = queues[kind]
            return rows[0] if len(rows) == 1 else rows.pop(0)

        def fake_run(command, **kwargs):
            calls.append(command)
            remote = command[-1]
            if remote.startswith(self.CHECKER_CALL):
                out = RTS_CHECKING
            elif '/gid_attrs/types/' in remote:
                out = 'RoCE v2'
            elif '/gid_attrs/ndevs/' in remote:
                out = 'enp9s0'
            elif '/ports/1/gids/3' in remote:
                out = 'fe80::ff:fe00:2'
            elif remote == 'ifconfig mcrdma9':
                out = RTS_IFCONFIG
            elif remote == 'cat /sys/class/net/enp9s0/address':
                out = '02:00:00:00:00:02'
            elif remote.startswith('ndp -an'):
                out = next_row('ndp')
            elif remote.startswith('ip -6 neigh'):
                out = next_row('ip')
            elif remote.startswith(('shasum ', 'sha256sum ')):
                out = 'a' * 64 + '  x'
            else:
                raise AssertionError(f'fixture breach: unscripted remote {remote!r}')
            return run_bw.subprocess.CompletedProcess(command, 0, out + '\n', '')

        class FakeEndpoint:
            def __init__(self, host, command, log):
                self.host, self.log = host, log

            def line(self, timeout=30):
                raise AssertionError('the scripted relay drives the pair protocol directly')

            def send(self, text):
                raise AssertionError('the scripted relay drives the pair protocol directly')

            def stop(self):
                self.log.append({'host': self.host,
                                 'endpoint_stderr': run_bw.cross.OBSERVER_MARKERS['0'] + '\n'})
                return 0

        relays = []

        class StubRelay:
            def __init__(self, endpoints, log, deadline, on_endpoints, *, connect_deadline=None, on_ready=None):
                self.endpoints, self.log, self.deadline = list(endpoints), log, deadline
                self.connect_deadline, self.on_endpoints, self.on_ready = connect_deadline, on_endpoints, on_ready
                self.held, self.done, self.errors = {}, set(), []
                self.header, self.rows = None, {endpoint: [] for endpoint in endpoints}
                relays.append(self)

            def run(self):
                payloads = {self.endpoints[0]: RTS_PAYLOAD_MAC, self.endpoints[1]: RTS_PAYLOAD_PEER}
                self.on_endpoints(payloads)
                self.held = payloads
                if self.on_ready is not None:
                    self.on_ready()
                self.done = set(self.endpoints)
                self.header = 'side,trial'
                self.rows = {self.endpoints[0]: ['initiator,0'], self.endpoints[1]: ['responder,0']}

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'sweep'
            with patch.object(run_bw.subprocess, 'run', side_effect=fake_run), \
                    patch.object(run_bw.cross.subprocess, 'Popen', side_effect=OSError('no ssh in tests')), \
                    patch.object(run_bw.cross, 'Endpoint', FakeEndpoint), \
                    patch.object(run_bw, 'Relay', StubRelay), \
                    patch('sys.stdout', io.StringIO()):
                code = run_bw.main(BASE_ARGS + ['--ops', 'write', '--sizes', '65536', '--depths', '16',
                                                '--initiators', 'mac', '--repeats', '1', '--output', str(output)]
                                   + extra)
            manifest = run_bw.json.loads((output / 'manifest.json').read_text())
        checker_calls = sum(1 for command in calls if command[-1].startswith(self.CHECKER_CALL))
        breach = [command[-1] for command in calls
                  if command[-1].split()[0] in ('ping', 'ping6', 'sudo')
                  or command[-1].startswith('ndp') and not command[-1].startswith('ndp -an')
                  or command[-1].startswith('ip ') and not command[-1].startswith('ip -6 neigh show to')]
        self.assertEqual(breach, [], 'the wired pass never probes and never writes a neighbour table')
        return code, manifest, relays, checker_calls

    def test_auto_require_pair_is_enforced_before_qp_and_at_rts(self):
        code, manifest, relays, checker_calls = self.sweep(
            ['--ndp-state', 'auto', '--require-neighbors', 'learned', 'permanent'],
            [RTS_MAC_LEARNED], [RTS_LINUX_PERMANENT])
        self.assertEqual(code, 0, manifest['runs'][0]['errors'])
        record = manifest['runs'][0]
        self.assertEqual(record['errors'], [])
        self.assertIsNotNone(relays[0].on_ready, 'auto must wire the RTS gate into the relay')
        self.assertEqual(record['neighbors_before_qp'], ['learned', 'permanent'])
        self.assertEqual(record['neighbors_after_rts'], ['learned', 'permanent'],
                         'the demanded pair must still hold on the passive read after RTS')
        self.assertEqual(record['mac_ifindex'], 27, 'the RTS binding reuses the connect-time ifindex')
        self.assertEqual(checker_calls, 3, 'preflight, pre-connect binding and one RTS binding')

    def test_auto_without_require_and_learned_are_both_verified_at_rts(self):
        for extra, expected in ((['--ndp-state', 'auto'], ['learned', 'learned']),
                                (['--ndp-state', 'learned'], ['learned', 'learned'])):
            with self.subTest(args=extra):
                code, manifest, relays, checker_calls = self.sweep(
                    extra, [RTS_MAC_LEARNED], [RTS_LINUX_LEARNED])
                self.assertEqual(code, 0, manifest['runs'][0]['errors'])
                record = manifest['runs'][0]
                self.assertIsNotNone(relays[0].on_ready)
                self.assertEqual(record['neighbors_after_rts'], expected)
                self.assertEqual(checker_calls, 3)

    def test_default_permanent_wires_no_gate_and_rechecks_nothing(self):
        code, manifest, relays, checker_calls = self.sweep(
            [], [RTS_MAC_PERMANENT], [RTS_LINUX_PERMANENT])
        self.assertEqual(code, 0, manifest['runs'][0]['errors'])
        record = manifest['runs'][0]
        self.assertIsNone(relays[0].on_ready, 'the shipped permanent default keeps the old single check')
        self.assertNotIn('neighbors_after_rts', record)
        self.assertNotIn('mac_ifindex', record)
        self.assertEqual(record['neighbors_before_qp'], ['permanent', 'permanent'])
        self.assertEqual(checker_calls, 2, 'preflight plus the pre-connect binding only')

    def test_static_row_lost_at_rts_refuses_the_pair(self):
        code, manifest, _relays, _checker_calls = self.sweep(
            ['--ndp-state', 'auto', '--require-neighbors', 'permanent', 'permanent'],
            [RTS_MAC_PERMANENT, RTS_MAC_MISSING], [RTS_LINUX_PERMANENT])
        self.assertEqual(code, 1)
        record = manifest['runs'][0]
        self.assertTrue(any('Expected Mac/Linux neighbors' in error for error in record['errors']), record['errors'])
        self.assertEqual(record['neighbors_before_qp'], ['permanent', 'permanent'])
        self.assertNotIn('neighbors_after_rts', record, 'the withheld READY must not be recorded as proof')
        self.assertFalse(any('no ssh' in error for error in record['errors']),
                         'the run failed on the binding, not on a missing transport')

    def test_require_neighbors_requires_auto(self):
        with patch('sys.stderr', io.StringIO()) as err:
            with self.assertRaises(SystemExit) as ctx:
                run_bw.main(BASE_ARGS + ['--ndp-state', 'learned', '--require-neighbors', 'learned', 'permanent',
                                         '--ops', 'write', '--sizes', '65536', '--depths', '16',
                                         '--initiators', 'mac', '--repeats', '1', '--output',
                                         '/tmp/never-created-rts-wiring-test'])
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn('--require-neighbors requires --ndp-state auto', err.getvalue())


if __name__ == '__main__':
    unittest.main()
