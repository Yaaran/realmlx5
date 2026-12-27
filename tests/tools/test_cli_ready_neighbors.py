#!/usr/bin/env python3
"""Offline fixture for the CLI neighbor adapter entry point with faked processes.

This drives the REAL validation/runners/ethernet-neighbors.py main() as the CLI invokes it:
once before the QP connect lines (plain discovery, no --ready-ifindex) and
once as the read-only RTS recheck (--ready-ifindex with the captured Mac
ifindex). native_cross_host.query - the single process-launch point of the
whole identity chain - is replaced by a scripted mirror that records every
launch, enforces the same expired-budget refusal as production, and answers
from synthetic tables only. native_cross_host.time and the adapter's time
module are replaced by one scripted clock, so no wall time is ever waited.
Nothing here starts a process, opens a socket or touches SSH. Coverage: the
exact eight-command ordered evidence chain per phase, release only when both
phases pass the same Mac ifindex, the permanent pairing released passively by
default, refusals (missing rows at RTS, a foreign ifindex, an expired
budget) that print no JSON, the bounded one-echo discovery probe with
passive-only retries, and the argv validation gates. All identifiers are
synthetic. unittest progress belongs to stderr; nothing writes to stdout.
"""
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import sys
from unittest import mock
import unittest

ROOT = Path(__file__).resolve().parents[2]


def load(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


adapter = load('ethernet_neighbors_cli', 'validation/runners/ethernet-neighbors.py')
cross = adapter.cross  # validation/runners/native_cross_host.py, imported by the adapter

# Synthetic lab identities only (locally administered MACs, MAC-derived GIDs).
MAC_M = '02:00:00:00:00:01'
MAC_S = '02:00:00:00:00:02'
GID_M = 'fe80::ff:fe00:1'
GID_S = 'fe80::ff:fe00:2'
IFACE = 'mcrdma9'
DEVICE = 'rdma_' + IFACE
PEER_IFACE = 'enp9s0'
PEER_DEV = 'rocep9s0'
CHECKER = '/opt/test/cx5-native-check'
PROVIDER = '/opt/test/librealmlx5-rdmav34.so'
IFINDEX = 36
GID_BASE = f'/sys/class/infiniband/{PEER_DEV}/ports/1/gid_attrs'
TYPES_FILE = f'{GID_BASE}/types/1'
NDEVS_FILE = f'{GID_BASE}/ndevs/1'
GIDS_FILE = f'/sys/class/infiniband/{PEER_DEV}/ports/1/gids/1'
PEER_ADDR_FILE = f'/sys/class/net/{PEER_IFACE}/address'
LINUX_SHOW = ('ip', '-6', 'neigh', 'show', 'to', GID_M, 'dev', PEER_IFACE)

CHECKER_CALL = (CHECKER, '--provider', PROVIDER, '--require-gid')
PASSIVE_ORDER = [
    ('mac', CHECKER_CALL),
    ('linux-test', ('cat', TYPES_FILE)),
    ('linux-test', ('cat', NDEVS_FILE)),
    ('linux-test', ('cat', GIDS_FILE)),
    ('mac', ('ifconfig', IFACE)),
    ('linux-test', ('cat', PEER_ADDR_FILE)),
    ('mac', ('ndp', '-an')),
    ('linux-test', LINUX_SHOW),
]


def checker_text(ifindex=IFINDEX):
    return (f'device={DEVICE} vendor=0x15b3 part=0x1019 ports=1 cx5=1\n'
            'port=1 state=4 physical=5 link_layer=2\n'
            f'gid_index=0 error=0 address={GID_M} type=2 ifindex={ifindex}')


IFCONFIG = (f'{IFACE}: flags=8863<UP,BROADCAST,RUNNING,MULTICAST> mtu 9000\n'
            f'\tether {MAC_M}\n'
            f'\tinet6 {GID_M}%{IFACE} prefixlen 64 scopeid 0x{IFINDEX:x} secured\n')


def mac_table(kind):
    if kind == 'learned':
        row = f'{GID_S}%{IFACE} {MAC_S} {IFACE} 1194s R'
    elif kind == 'permanent':
        row = f'{GID_S}%{IFACE} {MAC_S} {IFACE} permanent P'
    else:
        row = f'{GID_S}%{IFACE} (incomplete) {IFACE} expired N'
    return 'Neighbor Linklayer Address Netif Expire St Flgs Prbs\n' + row


def linux_row(kind):
    state = {'learned': 'REACHABLE', 'permanent': 'PERMANENT'}.get(kind)
    if state is None:
        return f'{GID_M} dev {PEER_IFACE} FAILED'
    return f'{GID_M} dev {PEER_IFACE} lladdr {MAC_M} {state}'


class ScriptedClock:
    def __init__(self, now=1000.0):
        self.now = now

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


class FakedProcesses:
    """Mirror of native_cross_host.query: same deadline refusal, recorded
    launches, canned table answers, scripted mid-run clock moves."""

    def __init__(self, clock, mac='learned', linux='learned', ifindex=IFINDEX, advance_after=None):
        self.clock, self.mac, self.linux = clock, mac, linux
        self.ifindex, self.advance_after = ifindex, advance_after
        self.calls = []   # (label, tuple(command)) in launch order
        self.probes = 0

    def query(self, log, host, command, *, deadline=None, target=None):
        timeout = 30 if deadline is None else min(30, deadline - self.clock.monotonic())
        if timeout <= 0:
            raise RuntimeError('Endpoint discovery deadline expired')
        cmd = list(command)
        self.calls.append(('mac' if host is None else host, tuple(cmd)))
        if self.advance_after is not None and cmd[0] == self.advance_after[0]:
            self.clock.now = self.advance_after[1]
        if cmd[0] == CHECKER:
            return checker_text(self.ifindex)
        if cmd[0] == 'cat' and cmd[1] == TYPES_FILE:
            return 'RoCE v2'
        if cmd[0] == 'cat' and cmd[1] == NDEVS_FILE:
            return PEER_IFACE
        if cmd[0] == 'cat' and cmd[1] == GIDS_FILE:
            return GID_S
        if cmd[0] == 'ifconfig':
            return IFCONFIG
        if cmd[0] == 'cat' and cmd[1] == PEER_ADDR_FILE:
            return MAC_S
        if cmd[:2] == ['ndp', '-an']:
            return mac_table(self.mac)
        if cmd[0] == 'ip':
            return linux_row(self.linux)
        if cmd[0] in ('ping6', 'ping'):
            self.probes += 1
            return ''
        raise AssertionError(f'unexpected faked process launch: {cmd!r}')


class AdapterCaseBase(unittest.TestCase):
    def run_ok(self, extra=(), *, mac='learned', linux='learned', ifindex=IFINDEX,
               budget='15000'):
        clock = ScriptedClock()
        procs = FakedProcesses(clock, mac=mac, linux=linux, ifindex=ifindex)
        argv = ['ethernet-neighbors.py', '--local', '--peer-host', 'linux-test',
                '--budget-ms', budget,
                '--mac-checker', CHECKER, '--mac-provider', PROVIDER,
                '--mac-interface', IFACE, '--peer-interface', PEER_IFACE,
                '--mac-device', DEVICE, '--peer-device', PEER_DEV,
                '--mac-gid', GID_M, '--peer-gid', GID_S,
                '--mac-address', MAC_M, '--peer-address', MAC_S,
                '--peer-port', '1', '--peer-gid-index', '1', *extra]
        out = io.StringIO()
        with mock.patch.object(sys, 'argv', argv), \
                mock.patch.object(cross, 'query', procs.query), \
                mock.patch.object(cross, 'time', clock), \
                mock.patch.object(adapter, 'time', clock):
            with contextlib.redirect_stdout(out):
                adapter.main()
        return out.getvalue(), procs


class ReadyNeighborsCliPassiveTests(AdapterCaseBase):
    def test_discovery_phase_releases_the_pair_in_exact_command_order(self):
        text, procs = self.run_ok()
        payload = json.loads(text)
        self.assertEqual(text.count('\n'), 1, 'exactly one JSON line on stdout')
        self.assertEqual(payload, {'states': ['learned', 'learned'],
                                   'ifindex': IFINDEX, 'afterRts': False})
        self.assertEqual(procs.calls, PASSIVE_ORDER,
                         'the pre-QP pass is exactly the eight ordered identity reads')
        self.assertEqual(procs.probes, 0, 'a pair that is present is never chased with an echo')

    def test_ready_phase_rechecks_passively_under_the_same_mac_ifindex(self):
        text, procs = self.run_ok(['--ready-ifindex', str(IFINDEX)])
        payload = json.loads(text)
        self.assertEqual(payload['afterRts'], True, 'the RTS phase must announce itself')
        self.assertEqual(payload['ifindex'], IFINDEX, 'the same Mac ifindex is confirmed')
        self.assertEqual(payload['states'], ['learned', 'learned'])
        self.assertEqual(procs.calls, PASSIVE_ORDER,
                         'the RTS recheck replays the same ordered reads and adds nothing')
        self.assertEqual(procs.probes, 0, 'the RTS recheck never probes')

    def test_ready_phase_releases_a_permanent_pair_by_default_without_probes(self):
        text, procs = self.run_ok(['--ready-ifindex', str(IFINDEX)],
                                  mac='permanent', linux='permanent')
        payload = json.loads(text)
        self.assertEqual(payload['states'], ['permanent', 'permanent'],
                         'static rows satisfy the default policy passively')
        self.assertEqual(procs.calls, PASSIVE_ORDER)
        self.assertEqual(procs.probes, 0, 'permanent rows must not trigger any echo')


class ReadyNeighborsCliRefusalTests(AdapterCaseBase):
    def capture_failure(self, extra=(), **over):
        clock = ScriptedClock()
        procs = FakedProcesses(clock, **over)
        argv = ['ethernet-neighbors.py', '--local', '--peer-host', 'linux-test',
                '--budget-ms', '15000', '--mac-checker', CHECKER, '--mac-provider', PROVIDER,
                '--mac-interface', IFACE, '--peer-interface', PEER_IFACE,
                '--mac-device', DEVICE, '--peer-device', PEER_DEV,
                '--mac-gid', GID_M, '--peer-gid', GID_S,
                '--mac-address', MAC_M, '--peer-address', MAC_S,
                '--peer-port', '1', '--peer-gid-index', '1', *extra]
        out = io.StringIO()
        with mock.patch.object(sys, 'argv', argv), \
                mock.patch.object(cross, 'query', procs.query), \
                mock.patch.object(cross, 'time', clock), \
                mock.patch.object(adapter, 'time', clock):
            with self.assertRaises(RuntimeError) as ctx:
                with contextlib.redirect_stdout(out):
                    adapter.main()
        return ctx.exception, out.getvalue(), procs

    def test_ready_phase_refuses_missing_rows_without_any_probe(self):
        error, text, procs = self.capture_failure(['--ready-ifindex', str(IFINDEX)],
                                                  mac='missing', linux='missing')
        self.assertEqual(str(error),
                         'Expected auto neighbors; Mac/Linux states: (None, None)')
        self.assertEqual(text, '', 'a refusal never prints the release JSON')
        self.assertEqual(procs.calls, PASSIVE_ORDER,
                         'the refusal follows the same single ordered passive pass')
        self.assertEqual(procs.probes, 0, 'the RTS pass cannot recover a lost row with a probe')

    def test_ready_phase_refuses_a_foreign_ifindex_before_touching_the_tables(self):
        error, text, procs = self.capture_failure(['--ready-ifindex', str(IFINDEX)],
                                                  ifindex=IFINDEX + 1)
        self.assertEqual(str(error), 'Mac GID interface changed during QP connection')
        self.assertEqual(text, '', 'an index drift releases nothing to the caller')
        self.assertEqual([command for _host, command in procs.calls if command[0] == 'ndp'], [],
                         'the drift lands before any neighbor table is read')
        self.assertEqual([command for _host, command in procs.calls if command[0] == 'ip'], [])
        self.assertEqual(procs.probes, 0)

    def test_expired_budget_halts_the_passive_recheck_mid_chain(self):
        error, text, procs = self.capture_failure(['--ready-ifindex', str(IFINDEX)],
                                                  advance_after=('ifconfig', 1015.5))
        self.assertEqual(str(error), 'Endpoint discovery deadline expired')
        self.assertEqual(text, '', 'an expired budget prints no release')
        self.assertEqual([command for _host, command in procs.calls if command[0] == 'ifconfig'],
                         [('ifconfig', IFACE)], 'the halt lands right after the clock move')
        self.assertEqual([command for _host, command in procs.calls if command[0] == 'cat' and
                          command[1] == PEER_ADDR_FILE], [],
                         'no launch continues past the original deadline')
        self.assertEqual(procs.probes, 0)

    def test_discovery_phase_uses_one_bounded_probe_then_only_passive_rereads(self):
        error, text, procs = self.capture_failure(mac='missing', linux='permanent')
        self.assertEqual(str(error),
                         "Expected auto neighbors; Mac/Linux states: (None, 'permanent')")
        self.assertEqual(procs.probes, 1, 'exactly the one scoped Mac echo the policy allows')
        tables = [command[0] for _host, command in procs.calls]
        self.assertEqual(tables.count('ndp'), 4,
                         'initial read, post-echo readback and the two bounded cache-settle '
                         're-reads are all passive')
        self.assertEqual(tables.count('ip'), 4)
        self.assertEqual(text, '', 'a lost row is reported, never released as success')


class ReadyNeighborsCliArgumentTests(unittest.TestCase):
    def reject(self, extra, expected_error):
        argv = ['ethernet-neighbors.py', '--local', '--peer-host', 'linux-test',
                '--mac-checker', CHECKER, '--mac-provider', PROVIDER,
                '--mac-interface', IFACE, '--peer-interface', PEER_IFACE,
                '--mac-device', DEVICE, '--peer-device', PEER_DEV,
                '--mac-gid', GID_M, '--peer-gid', GID_S,
                '--mac-address', MAC_M, '--peer-address', MAC_S,
                '--peer-port', '1', '--peer-gid-index', '1', *extra]
        launched = []
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.object(sys, 'argv', argv), \
                mock.patch.object(cross, 'query',
                                  lambda *a, **k: launched.append(a)), \
                contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as ctx:
                adapter.main()
        self.assertEqual(ctx.exception.code, 2)
        self.assertEqual(out.getvalue(), '', 'a rejected argv never prints a release')
        lines = [line for line in err.getvalue().splitlines() if line.strip()]
        self.assertTrue(lines and lines[0].startswith('usage:'),
                        'the whole argparse usage block stays inside the buffer, '
                        'never leaked into the verbose run log')
        self.assertEqual(lines[-1], f'ethernet-neighbors.py: error: {expected_error}',
                         'argparse names the exact rejection as the final line')
        self.assertEqual(launched, [], 'an invalid argv never launches a process')

    def test_out_of_range_ready_ifindex_is_rejected_before_any_launch(self):
        for bad in ('0', '4294967296'):
            with self.subTest(ready_ifindex=bad):
                self.reject(['--ready-ifindex', bad], 'Invalid Ethernet endpoint')

    def test_invalid_peer_host_is_rejected_before_any_launch(self):
        self.reject(['--peer-host', 'bad host'], 'Invalid host')


if __name__ == '__main__':
    unittest.main()
