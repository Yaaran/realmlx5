"""Neighbour parsing and connection-time discovery for G6.

Locks ndp_has_neighbor's permanent and learned modes, the Linux-side row
check and the ensure_neighbors discovery contract: observe both tables,
bounded scoped probes, mandatory readback, no static writes.

Synthetic MACs, no network access. NDP rows mimic real `ndp -an` /
`ndp -n <addr>` table output (Neighbor Linklayer Address Netif Expire St
Flgs Prbs, e.g. `fe80::1%lo0 (incomplete) lo0 expired   N`); Linux rows
mimic raw `ip -6 neigh` output. The relay section locks the
validation/bandwidth/run_bw.py pair driver: endpoint descriptor validation with
Apple-vs-IPv4-mapped selection, exactly-one descriptor per process, the
two-phase connect/benchmark deadlines, and the bounded neighbor lookups.
The admission section adds the --require-neighbors pair enforcement, the
cx5-native-check identity gate, the READY rendezvous at RTS and strict
ARP row binding.
"""
import importlib.util
import io
import ipaddress
import json
import os
from pathlib import Path
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[2]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


cross = load('g6_cross', 'validation/runners/native_cross_host.py')
bw = load('g6_bw', 'validation/bandwidth/run_bw.py')

GID = 'fe80::ff:fe00:a'
IFACE = 'test0'
MAC = '02:00:00:00:00:0a'


class CurrentBehaviorTests(unittest.TestCase):
    """Exactly what validation/runners/native_cross_host.py accepts today (both loaders)."""

    def check(self, output, expected):
        for module in (cross, bw.cross):
            with self.subTest(module=module.__name__):
                self.assertEqual(module.ndp_has_neighbor(output, GID, IFACE, MAC), expected)

    def row(self, expire, state):
        return f'{GID}%{IFACE} {MAC} {IFACE} {expire} {state}'

    def test_learned_states_are_all_rejected_today(self):
        # A reachable (dynamic) neighbour is the normal learned case: rejected.
        self.check(self.row('1194s', 'R'), False)
        self.check(self.row('0s', 'S'), False)       # stale
        self.check(self.row('3s', 'D'), False)       # delayed
        self.check(self.row('2s', 'P'), False)       # probe
        self.check(self.row('999', 'R'), False)      # expire without suffix

    def test_permanent_entry_with_a_state_is_accepted(self):
        for state in ('R', 'S', 'D', 'P', 'r'):
            self.check(self.row('permanent', state), True)
        self.check(self.row('permanent', 'RS'), False)   # combined flag column
        self.check(self.row('permanent', 'I'), False)    # invalid/incomplete St
        self.check(f'{GID}%{IFACE} {MAC} {IFACE} permanent', False)  # no St column

    def test_wrong_interface_or_mac_and_malformed_rows_never_pass(self):
        self.check(f'{GID}%test1 {MAC} test1 permanent R', False)      # wrong netif
        self.check(f'{GID}%test0 {MAC} test1 permanent R', False)      # scoped for test0, row on test1
        self.check(f'{GID}%{IFACE} 02:00:00:00:00:0b {IFACE} permanent R', False)   # right addr, wrong MAC
        self.check(f'{GID}%{IFACE} 02:00:00:00:00:0a:0b {IFACE} permanent R', False)
        self.check(f'{GID}%{IFACE} (incomplete) {IFACE} 1194s R', False)
        self.check('Neighbor Linklayer Address Netif Expire St Flgs Prbs', False)
        self.check('garbage', False)
        self.check('', False)

    def test_field_confusion_probes(self):
        # G6 fix: a scope suffix that disagrees with the netif column must not
        # match, otherwise a full-table scan can bind a foreign row.
        self.check(f'{GID}%test1 {MAC} {IFACE} permanent R', False)
        # Unscoped address is fine; tabs and runs of spaces are fine.
        self.check(f'{GID} {MAC}\t{IFACE}   permanent  R', True)
        # Uppercase MAC and PERMANENT pass (mac_octets/fields[3].lower handle it).
        self.check(f'{GID}%{IFACE} 02:00:00:00:00:0A {IFACE} PERMANENT R', True)
        # But the netif field is compared case-sensitively: without the caller's
        # .lower() in native_cross_host.main(), an uppercase row would not match.
        self.check(f'{GID}%TEST0 {MAC} TEST0 permanent R', False)
        # Raw `ip -6 neigh` rows: lladdr sits at field 3 and the MAC at field 4,
        # so the ndp-format parser cannot be reused for Linux output unchanged,
        # and it never accepts one, not even PERMANENT.
        self.check(f'{GID} dev {IFACE} lladdr {MAC} REACHABLE', False)
        self.check(f'{GID} dev {IFACE} lladdr {MAC} PERMANENT', False)

    def test_first_complete_row_wins_among_siblings(self):
        self.check(f'{GID}%test1 {MAC} test1 permanent R\n'
                   f'{GID}%{IFACE} {MAC} {IFACE} permanent R', True)


class CurrentLinuxSideTests(unittest.TestCase):
    """Linux-side check shared by validation/bandwidth/run_bw.py linux_has_neighbour and
    ensure_neighbors: a lowercased match that binds the row's own address and
    dev field in addition to lladdr."""

    def check(self, output, expected):
        def run(_host, _command):
            return output
        self.assertEqual(bw.linux_has_neighbour(run, 'h', GID, IFACE, MAC), expected)

    def test_linux_side_already_tolerates_learned_entries(self):
        self.check(f'{GID} dev {IFACE} lladdr {MAC} REACHABLE', True)
        self.check(f'{GID} dev {IFACE} lladdr {MAC} STALE', True)
        self.check(f'{GID} dev {IFACE} lladdr {MAC} PERMANENT', True)
        # ndp-formatted rows never match the ip-form check, in either direction.
        self.check(f'{GID}%{IFACE} {MAC} {IFACE} 1194s R', False)

    def test_row_address_and_device_are_validated(self):
        # The row's own address and dev field are bound, so a foreign row can
        # never satisfy the lookup even when it embeds the wanted MAC.
        self.check(f'fe80::dead:beef dev {IFACE} lladdr {MAC} REACHABLE', False)
        self.check(f'{GID} dev other lladdr {MAC} REACHABLE', False)
        # No lladdr (FAILED/INCOMPLETE) is still rejected structurally.
        self.check(f'{GID} dev {IFACE} FAILED', False)
        # The whole output is lowercased first, so an uppercase source matches.
        self.check(f'{GID} dev {IFACE} LLADDR 02:00:00:00:00:0A REACHABLE', True)


class G6LearnedModeTests(unittest.TestCase):
    """The assertion set G6 satisfies: ndp_has_neighbor(output, gid, iface,
    mac, mode) with mode defaulting to 'permanent' and mode='learned'
    accepting live NDP states while still binding address, netif and MAC."""

    def call(self, output, mode):
        return cross.ndp_has_neighbor(output, GID, IFACE, MAC, mode)

    def row(self, expire, state):
        return f'{GID}%{IFACE} {MAC} {IFACE} {expire} {state}'

    def test_default_mode_preserves_permanent_only_behaviour(self):
        self.assertEqual(cross.ndp_has_neighbor(f'{GID}%{IFACE} {MAC} {IFACE} 1194s R',
                                                GID, IFACE, MAC), False)
        self.assertEqual(cross.ndp_has_neighbor(self.row('permanent', 'R'), GID, IFACE, MAC), True)

    def test_learned_mode_accepts_every_live_state(self):
        for expire, state in (('1194s', 'R'), ('0s', 'S'), ('3s', 'D'), ('2s', 'P')):
            with self.subTest(state=state):
                self.assertTrue(self.call(self.row(expire, state), 'learned'))

    def test_learned_mode_rejects_a_permanent_entry(self):
        # G6 proves the interface resolved on its own, so a planted permanent
        # row must not satisfy learned mode (review decision).
        self.assertFalse(self.call(self.row('permanent', 'R'), 'learned'))

    def test_learned_mode_still_binds_address_netif_and_mac(self):
        self.assertFalse(self.call(f'{GID}%test1 {MAC} test1 1194s R', 'learned'))
        self.assertFalse(self.call(f'{GID}%{IFACE} 02:00:00:00:00:0b {IFACE} 1194s R', 'learned'))
        self.assertFalse(self.call(f'{GID}%{IFACE} (incomplete) {IFACE} 1194s R', 'learned'))
        self.assertFalse(self.call(self.row('1194s', 'F'), 'learned'))   # failed
        self.assertFalse(self.call(self.row('1194s', 'I'), 'learned'))   # incomplete
        self.assertFalse(self.call(f'{GID} dev {IFACE} lladdr {MAC} REACHABLE', 'learned'))

    def test_learned_mode_table_scan_requires_scope_to_agree(self):
        # In learned mode the tool must scan `ndp -an`-style tables (no per-gid
        # lookup), so a row scoped to a foreign interface must not match even
        # when the netif field does. ndp_has_neighbor keeps accepting unscoped
        # rows for backward-compatible parsing only; ensure_neighbors requires
        # an exact scope on the Mac.
        self.assertFalse(self.call(f'{GID}%test1 {MAC} {IFACE} 1194s R', 'learned'))
        # A foreign-scope sibling plus one agreeing row still passes.
        self.assertTrue(self.call('Neighbor Linklayer Address Netif Expire St Flgs Prbs\n'
                                  f'{GID}%test1 {MAC} test1 1194s R\n'
                                  f'{GID}%{IFACE} {MAC} {IFACE} 1194s R', 'learned'))
        # Contradictory duplicates for the same scoped target (differing MAC)
        # are ambiguous in either row order and must be refused, never resolved
        # by "first complete row wins".
        self.assertFalse(self.call('Neighbor Linklayer Address Netif Expire St Flgs Prbs\n'
                                   f'{GID}%{IFACE} {MAC} {IFACE} 1194s R\n'
                                   f'{GID}%{IFACE} 02:00:00:00:00:0b {IFACE} 5s S', 'learned'))
        self.assertFalse(self.call('Neighbor Linklayer Address Netif Expire St Flgs Prbs\n'
                                   f'{GID}%{IFACE} 02:00:00:00:00:0b {IFACE} 5s S\n'
                                   f'{GID}%{IFACE} {MAC} {IFACE} 1194s R', 'learned'))


class ScriptedRun:
    """(host, command) -> text for cross.ensure_neighbors fixtures, with the
    full command log. A list value replays its items in order and the last one
    sticks; an unscripted command raises AssertionError, because a forbidden
    or malformed command is a fixture breach — never a policy refusal a test
    could mistake for one. Synthetic lab data only."""

    def __init__(self, table):
        self.table = {(host, tuple(command)): value for (host, command), value in table.items()}
        self.log = []

    def __call__(self, host, command):
        command = list(command)
        self.log.append((host, command))
        value = self.table.get((host, tuple(command)))
        if value is None:
            raise AssertionError(f'{host}: unscripted command {command}')
        if isinstance(value, list):
            return value[0] if len(value) == 1 else value.pop(0)
        return value


class _NeighborHarness:
    """Shared synthetic lab harness for connection-time admission: exact-shape
    host command tables on the scripted fake, ndp -an / ip -6 neigh / ifconfig /
    cx5-native-check fixtures, and the read-only assertions. Used by the
    discovery tests and by the --require-neighbors admission tests."""
    MAC_GID, MAC_ADDR = GID, MAC
    PEER_GID, PEER_ADDR, PEER_IFACE = 'fe80::ff:fe00:b', '02:00:00:00:00:0b', 'eth9'
    LINUX_SHOW = ['ip', '-6', 'neigh', 'show', 'to', GID, 'dev', PEER_IFACE]
    PING_MAC = ['ping6', '-n', '-c', '1', '-B', IFACE, f'{PEER_GID}%{IFACE}']
    PING_PEER = ['ping', '-6', '-n', '-c', '1', '-W', '2', '-I', PEER_IFACE, f'{MAC_GID}%{PEER_IFACE}']
    HEADER = 'Neighbor Linklayer Address Netif Expire St Flgs Prbs'

    def args(self, **over):
        base = dict(mac_host='mac', peer_host='spark', mac_interface=IFACE,
                    peer_interface=self.PEER_IFACE, mac_device='rdma_' + IFACE,
                    ndp_state='auto')
        base.update(over)
        return SimpleNamespace(**base)

    def peer_row(self, address, state='R', expire='1194s', scope=IFACE, netif=None):
        addr = f'{self.PEER_GID}%{scope}' if scope else self.PEER_GID
        return f'{addr} {address} {netif or (scope or IFACE)} {expire} {state}'

    def mac_table(self, *rows):
        return '\n'.join([self.HEADER, *rows]) + '\n'

    def linux_row(self, address, state='REACHABLE', dev=True):
        if dev:
            return f'{self.MAC_GID} dev {self.PEER_IFACE} lladdr {address} {state}\n'
        return f'{self.MAC_GID} lladdr {address} {state}\n'

    def fake(self, table, ether=None, peer_address=None):
        base = {
            ('mac', ('ifconfig', IFACE)):
                f'{IFACE}: flags=8863<UP,BROADCAST,SMART,RUNNING,MULTICAST> mtu 9000\n'
                f'\tether {ether or MAC}\n'
                f'\tinet6 {self.MAC_GID}%{IFACE} prefixlen 64 secured scopeid 0x24\n'
                f'\tinet 10.23.45.11 netmask 0xffffff00 broadcast 10.23.45.255\n',
            ('spark', ('cat', f'/sys/class/net/{self.PEER_IFACE}/address')):
                f'{peer_address or self.PEER_ADDR}\n',
            # the bounded probes are scripted as successful empty output; a
            # malformed ping argv would breach as an unscripted AssertionError
            ('mac', tuple(self.PING_MAC)): '',
            ('spark', tuple(self.PING_PEER)): '',
        }
        base.update(table)
        return ScriptedRun(base)

    def placeholder(self, scope=IFACE):
        # Darwin's Expire/St columns read literally "expired   N" with the
        # letter N, never a numeric expiry.
        return f'{self.PEER_GID}%{scope} (incomplete) {scope} expired   N'

    def checker(self, device=None, gid=None, ifindex=36):
        # Real cx5-native-check output: the device line must name the selected
        # device and the GID line must carry the Mac's own link-local GID with
        # the ifindex that matches the fake ifconfig inet6 scopeid (0x24).
        return (f'device={device or "rdma_" + IFACE} vendor=0x15b3 part=0x1019 ports=1 cx5=1\n'
                f'port=1 state=4 physical=5 link_layer=2\n'
                f'gid_index=0 error=0 address={gid or self.MAC_GID} type=2 ifindex={ifindex}\n')

    def settled(self):
        return {('mac', ('ndp', '-an')): self.mac_table(self.peer_row(self.PEER_ADDR)),
                ('spark', tuple(self.LINUX_SHOW)): self.linux_row(self.MAC_ADDR, state='REACHABLE')}

    def call(self, run, args=None, checker=None, after=None, deadline=None, sleep=True):
        extra = {}
        if checker is not None:
            extra['checker'] = checker
        if after is not None:
            extra['after'] = after
        if deadline is not None:
            extra['deadline'] = deadline
        if sleep:
            return cross.ensure_neighbors(run, args or self.args(), self.MAC_GID, self.MAC_ADDR,
                                          self.PEER_GID, self.PEER_ADDR, **extra)
        with mock.patch.object(cross.time, 'sleep'):
            return cross.ensure_neighbors(run, args or self.args(), self.MAC_GID, self.MAC_ADDR,
                                          self.PEER_GID, self.PEER_ADDR, **extra)

    def count(self, run, command):
        return sum(1 for _host, logged in run.log if logged == list(command))

    def pings(self, run):
        return sum(1 for _host, logged in run.log if logged[0] in ('ping', 'ping6'))

    def assert_read_only(self, run):
        # proof of no ndp -s, no neighbour delete/add/replace and no sudo
        for host, command in run.log:
            self.assertNotIn('sudo', command, f'privilege escalation on {host}: {command}')
            if command[0] == 'ndp':
                self.assertEqual(command, ['ndp', '-an'],
                                 f'Mac neighbour table must stay read-only: {command}')
            elif command[0] == 'ip':
                self.assertEqual(command, self.LINUX_SHOW,
                                 f'Linux neighbour table must stay read-only: {command}')
            elif command[0] == 'ifconfig':
                self.assertEqual(command, ['ifconfig', IFACE],
                                 f'ifconfig must stay read-only: {command}')
            else:
                self.assertIn(command[0], ('cat', 'ping', 'ping6'), f'unexpected tool {command}')


class EnsureNeighborsTests(_NeighborHarness, unittest.TestCase):
    """Connection-time discovery: cross.ensure_neighbors(run, args, mac_gid,
    mac_address, peer_gid, peer_address, checker=None, after=False) with args =
    SimpleNamespace(mac_host, peer_host, mac_interface, peer_interface,
    mac_device, ndp_state). Observe both tables first; with ndp_state='auto'
    probe a missing side with at most one bounded scoped ping (the Mac first;
    after that probe both sides are re-read and the Linux ping fires only if
    Linux is still missing) and read both back before any QP. 'auto' accepts
    a unique correctly scoped Mac row in a dynamic R/S/D/P state or permanent
    and a Linux row in REACHABLE/STALE/DELAY/PROBE/PERMANENT, both bound to
    the expected MAC; a resolved MAC mismatch is always refused and nothing is
    ever written statically. Refusals surface as RuntimeError or ValueError;
    an unscripted or malformed command is an AssertionError from the fake,
    never a policy refusal. checker=<text> carries per-device cx5-native-check
    output (device=…, port=…, gid_index=… ifindex=…) that must agree with
    args.mac_device and the ifconfig inet6 scopeid before any probing.
    ndp_state='learned' never probes: after=False asserts the pre-connect
    state (missing is allowed) and after=True the post-RTS state (missing or
    permanent fails, dynamic on both sides passes). ensure_neighbors requires
    an exact scope
    on the Mac even though ndp_has_neighbor still parses unscoped rows for
    backward compatibility. All identifiers are synthetic lab data and the
    fake run never touches the network."""

    def test_cold_start_learns_both_sides_then_reads_back(self):
        # Mac first: empty, then resolved after its ping. Linux: FAILED, still
        # FAILED on the post-Mac-ping re-read (so it earns its own probe),
        # then resolved after that probe.
        failed = f'{self.MAC_GID} dev {self.PEER_IFACE} FAILED\n'
        run = self.fake({
            ('mac', ('ndp', '-an')): [self.mac_table(),
                                      self.mac_table(self.peer_row(self.PEER_ADDR)),
                                      self.mac_table(self.peer_row(self.PEER_ADDR))],
            ('spark', tuple(self.LINUX_SHOW)): [failed, failed, self.linux_row(self.MAC_ADDR)],
        })
        self.call(run)
        self.assertEqual(self.count(run, self.PING_MAC), 1, 'one scoped ping6 for the missing Mac side')
        self.assertEqual(self.count(run, self.PING_PEER), 1, 'Linux probed only after a still-FAILED re-read')
        self.assertGreaterEqual(self.count(run, ['ndp', '-an']), 2, 'readback before QP is mandatory')
        self.assertGreaterEqual(self.count(run, self.LINUX_SHOW), 3, 'Linux is re-read after the Mac ping')
        self.assert_read_only(run)

    def test_one_mac_probe_settling_both_sides_skips_the_linux_probe(self):
        failed = f'{self.MAC_GID} dev {self.PEER_IFACE} FAILED\n'
        run = self.fake({
            ('mac', ('ndp', '-an')): [self.mac_table(), self.mac_table(self.peer_row(self.PEER_ADDR))],
            ('spark', tuple(self.LINUX_SHOW)): [failed, self.linux_row(self.MAC_ADDR, state='REACHABLE')],
        })
        self.call(run)
        self.assertEqual(self.count(run, self.PING_MAC), 1)
        self.assertEqual(self.count(run, self.PING_PEER), 0, 'the Mac probe settled Linux too')
        self.assert_read_only(run)

    def test_warm_mixed_dynamic_and_permanent_never_pings(self):
        run = self.fake({
            ('mac', ('ndp', '-an')): self.mac_table(self.peer_row(self.PEER_ADDR, state='S', expire='0s')),
            ('spark', tuple(self.LINUX_SHOW)): self.linux_row(self.MAC_ADDR, state='PERMANENT', dev=False),
        })
        self.call(run)
        self.assertEqual(self.pings(run), 0, 'a settled pair must never be probed')
        self.assert_read_only(run)

    def test_mac_placeholder_pings_mac_side_only(self):
        run = self.fake({
            ('mac', ('ndp', '-an')): [self.mac_table(self.placeholder()),
                                      self.mac_table(self.peer_row(self.PEER_ADDR, state='D', expire='3s'))],
            ('spark', tuple(self.LINUX_SHOW)): self.linux_row(self.MAC_ADDR, state='STALE'),
        })
        self.call(run)
        self.assertEqual(self.count(run, self.PING_MAC), 1)
        self.assertEqual(self.count(run, self.PING_PEER), 0, 'the Linux side was already satisfied')
        self.assert_read_only(run)

    def test_numeric_expiry_placeholder_is_malformed_not_missing(self):
        # A real expired macOS placeholder carries the literal letter N (see
        # placeholder()); a numeric expiry in that column is neither a real
        # NDP state nor a real placeholder, so the table is corrupted data.
        # It must be refused as malformed — never mistaken for a recoverable
        # missing row and probed away.
        run = self.fake({
            ('mac', ('ndp', '-an')): self.mac_table(
                f'{self.PEER_GID}%{IFACE} (incomplete) {IFACE} expired 1173'),
            ('spark', tuple(self.LINUX_SHOW)): self.linux_row(self.MAC_ADDR, state='STALE'),
        })
        with self.assertRaises((RuntimeError, ValueError)) as refusal:
            self.call(run)
        self.assertTrue(str(refusal.exception), 'refusals must name the problem')
        self.assertEqual(self.pings(run), 0, 'malformed rows never earn a probe')
        self.assert_read_only(run)

    def test_still_missing_after_ping_raises_without_static_writes(self):
        run = self.fake({
            ('mac', ('ndp', '-an')): self.mac_table(self.placeholder()),
            ('spark', tuple(self.LINUX_SHOW)): f'{self.MAC_GID} dev {self.PEER_IFACE} FAILED\n',
        })
        with self.assertRaises((RuntimeError, ValueError)):
            self.call(run)
        self.assertLessEqual(self.count(run, self.PING_MAC), 1, 'at most one ping per side')
        self.assertLessEqual(self.count(run, self.PING_PEER), 1, 'at most one ping per side')
        self.assert_read_only(run)

    def test_conflicting_duplicate_rows_refused_without_probing(self):
        run = self.fake({
            ('mac', ('ndp', '-an')): self.mac_table(self.peer_row(self.PEER_ADDR),
                                                    self.peer_row('02:00:00:00:00:0c', state='S', expire='0s')),
            ('spark', tuple(self.LINUX_SHOW)): self.linux_row(self.MAC_ADDR),
        })
        with self.assertRaises((RuntimeError, ValueError)):
            self.call(run)
        self.assertEqual(self.pings(run), 0, 'an ambiguous table is not probed away')
        self.assert_read_only(run)

    def test_foreign_or_missing_scope_never_satisfies_the_mac_side(self):
        for scope in ('test1', ''):
            with self.subTest(scope=scope or 'unscoped'):
                run = self.fake({
                    ('mac', ('ndp', '-an')): self.mac_table(self.peer_row(self.PEER_ADDR, scope=scope)),
                    ('spark', tuple(self.LINUX_SHOW)): self.linux_row(self.MAC_ADDR),
                })
                with self.assertRaises((RuntimeError, ValueError)):
                    self.call(run)
                self.assertLessEqual(self.count(run, self.PING_MAC), 1)
                self.assert_read_only(run)

    def test_resolved_mac_mismatch_refused_without_probing(self):
        run = self.fake({
            ('mac', ('ndp', '-an')): self.mac_table(self.peer_row('02:00:00:00:00:0c')),
            ('spark', tuple(self.LINUX_SHOW)): self.linux_row(self.MAC_ADDR),
        })
        with self.assertRaises((RuntimeError, ValueError)):
            self.call(run)
        self.assertEqual(self.count(run, self.PING_MAC), 0, 'a mismatched resolved peer is never pinged around')
        self.assert_read_only(run)

    def test_linux_mac_mismatch_refused_without_probing(self):
        run = self.fake({
            ('mac', ('ndp', '-an')): self.mac_table(self.peer_row(self.PEER_ADDR)),
            ('spark', tuple(self.LINUX_SHOW)): self.linux_row('02:00:00:00:00:0c'),
        })
        with self.assertRaises((RuntimeError, ValueError)):
            self.call(run)
        self.assertEqual(self.count(run, self.PING_PEER), 0)
        self.assert_read_only(run)

    def test_mac_interface_identity_mismatch_stops_before_the_tables(self):
        run = self.fake({
            ('mac', ('ndp', '-an')): self.mac_table(self.peer_row(self.PEER_ADDR)),
            ('spark', tuple(self.LINUX_SHOW)): self.linux_row(self.MAC_ADDR),
        }, ether='02:00:00:00:00:0c')
        with self.assertRaises((RuntimeError, ValueError)):
            self.call(run)
        self.assertEqual(self.count(run, ['ndp', '-an']), 0, 'wrong ether: the tables are never trusted')
        self.assert_read_only(run)

    def test_peer_interface_identity_mismatch_stops_before_the_tables(self):
        run = self.fake({
            ('mac', ('ndp', '-an')): self.mac_table(self.peer_row(self.PEER_ADDR)),
            ('spark', tuple(self.LINUX_SHOW)): self.linux_row(self.MAC_ADDR),
        }, peer_address='02:00:00:00:00:0c')
        with self.assertRaises((RuntimeError, ValueError)):
            self.call(run)
        self.assertEqual(self.count(run, ['ndp', '-an']), 0, 'wrong peer NIC: the tables are never trusted')
        self.assert_read_only(run)

    def test_checker_binding_correct_device_and_ifindex_passes(self):
        # device=rdma_test0, the Mac's own GID and ifindex 36 agree with the
        # inet6 scopeid 0x24, so the settled pair is accepted untouched.
        run = self.fake(self.settled())
        self.call(run, checker=self.checker())
        self.assertEqual(self.pings(run), 0)
        self.assert_read_only(run)

    def test_wrong_selected_device_refused_before_probing(self):
        run = self.fake(self.settled())
        with self.assertRaises((RuntimeError, ValueError)):
            self.call(run, checker=self.checker(device='rdma_test1'))
        self.assertEqual(self.pings(run), 0, 'a foreign device row is never probed around')
        self.assert_read_only(run)

    def test_wrong_gid_ifindex_refused_before_probing(self):
        run = self.fake(self.settled())
        with self.assertRaises((RuntimeError, ValueError)):
            self.call(run, checker=self.checker(ifindex=99))
        self.assertEqual(self.pings(run), 0, 'checker/ifindex disagreement is a binding error, not a gap')
        self.assert_read_only(run)

    def test_learned_before_accepts_missing_tables(self):
        # after=False asserts the pre-connect state: missing rows are allowed
        # and nothing is ever probed or planted in learned mode.
        run = self.fake({
            ('mac', ('ndp', '-an')): self.mac_table(),
            ('spark', tuple(self.LINUX_SHOW)): '',
        })
        self.call(run, self.args(ndp_state='learned'), after=False)
        self.assertEqual(self.pings(run), 0, 'learned mode never probes')
        self.assert_read_only(run)

    def test_learned_after_accepts_dynamic_rows_on_both_sides(self):
        run = self.fake({
            ('mac', ('ndp', '-an')): self.mac_table(self.peer_row(self.PEER_ADDR, state='D', expire='3s')),
            ('spark', tuple(self.LINUX_SHOW)): self.linux_row(self.MAC_ADDR, state='REACHABLE'),
        })
        self.call(run, self.args(ndp_state='learned'), after=True)
        self.assertEqual(self.pings(run), 0, 'learned mode proves self-resolution, never probes')
        self.assert_read_only(run)

    def test_learned_after_rejects_missing_rows(self):
        run = self.fake({
            ('mac', ('ndp', '-an')): self.mac_table(),
            ('spark', tuple(self.LINUX_SHOW)): f'{self.MAC_GID} dev {self.PEER_IFACE} FAILED\n',
        })
        with self.assertRaises((RuntimeError, ValueError)):
            self.call(run, self.args(ndp_state='learned'), after=True)
        self.assertEqual(self.pings(run), 0, 'learned mode never probes')
        self.assert_read_only(run)

    def test_learned_after_rejects_a_permanent_row(self):
        # PERMANENT at the post-RTS assertion point was planted, not learned:
        # it fails even though auto mode would accept it.
        run = self.fake({
            ('mac', ('ndp', '-an')): self.mac_table(self.peer_row(self.PEER_ADDR, state='R', expire='permanent')),
            ('spark', tuple(self.LINUX_SHOW)): self.linux_row(self.MAC_ADDR, state='STALE'),
        })
        with self.assertRaises((RuntimeError, ValueError)):
            self.call(run, self.args(ndp_state='learned'), after=True)
        self.assertEqual(self.pings(run), 0)
        self.assert_read_only(run)

    def test_deadline_settles_on_the_first_passive_read(self):
        # after the existing probes both sides are still missing; at most two
        # passive both-sides cache reads (0.10 s, 0.25 s) may close the gap,
        # and the first one does. Probes are never repeated.
        failed = f'{self.MAC_GID} dev {self.PEER_IFACE} FAILED\n'
        run = self.fake({
            ('mac', ('ndp', '-an')): [self.mac_table(), self.mac_table(), self.mac_table(),
                                      self.mac_table(self.peer_row(self.PEER_ADDR))],
            ('spark', tuple(self.LINUX_SHOW)): [failed, failed, failed, self.linux_row(self.MAC_ADDR)],
        })
        self.call(run, deadline=time.monotonic() + 60, sleep=False)
        self.assertEqual(self.count(run, self.PING_MAC), 1)
        self.assertEqual(self.count(run, self.PING_PEER), 1, 'passive reads never probe')
        self.assertEqual(self.count(run, ['ndp', '-an']), 4, 'stops right after the resolving passive read')
        self.assertEqual(self.count(run, self.LINUX_SHOW), 4, 'passive reads cover both sides')
        self.assert_read_only(run)

    def test_deadline_gives_up_after_two_passive_reads(self):
        failed = f'{self.MAC_GID} dev {self.PEER_IFACE} FAILED\n'
        run = self.fake({
            ('mac', ('ndp', '-an')): self.mac_table(),
            ('spark', tuple(self.LINUX_SHOW)): failed,
        })
        with self.assertRaises((RuntimeError, ValueError)):
            self.call(run, deadline=time.monotonic() + 60, sleep=False)
        self.assertEqual(self.count(run, self.PING_MAC), 1, 'at most one probe per side')
        self.assertEqual(self.count(run, self.PING_PEER), 1)
        self.assertEqual(self.count(run, ['ndp', '-an']), 5, 'at most two extra passive reads')
        self.assertEqual(self.count(run, self.LINUX_SHOW), 5, 'at most two extra passive reads')
        self.assert_read_only(run)

    def test_expired_deadline_refuses_before_any_passive_read(self):
        failed = f'{self.MAC_GID} dev {self.PEER_IFACE} FAILED\n'
        run = self.fake({
            ('mac', ('ndp', '-an')): self.mac_table(),
            ('spark', tuple(self.LINUX_SHOW)): failed,
        })
        with self.assertRaises((RuntimeError, ValueError)):
            self.call(run, deadline=time.monotonic() + 0.01, sleep=False)
        self.assertEqual(self.count(run, self.PING_MAC), 1, 'the existing probes still run')
        self.assertEqual(self.count(run, self.PING_PEER), 1)
        self.assertEqual(self.count(run, ['ndp', '-an']), 3, 'no passive read starts when expired')
        self.assertEqual(self.count(run, self.LINUX_SHOW), 3)
        self.assert_read_only(run)


class QueryTests(unittest.TestCase):
    """query(log, host, command, *, deadline=None, target=None) is the shared
    subprocess entry for connection-time discovery, tested with a mocked
    subprocess.run only: an expired deadline runs nothing, an
    ipaddress.IPv6Address target filters ndp -an tables down to the rows for
    that neighbour (conflicting duplicates and other-scope rows stay,
    unrelated GIDs go) and exactly the two documented probe exit codes are
    tolerated. Nothing here ever reaches a network or SSH."""

    PING6 = ['ping6', '-n', '-c', '1', '-B', IFACE, f'fe80::ff:fe00:b%{IFACE}']
    PING = ['ping', '-6', '-n', '-c', '1', '-W', '2', '-I', 'eth9', f'{GID}%eth9']

    def fake_run(self, code=0, stdout='', stderr=''):
        calls = []
        def run(argv, **kwargs):
            calls.append((list(argv), kwargs))
            return SimpleNamespace(returncode=code, stdout=stdout, stderr=stderr)
        return calls, mock.patch.object(cross.subprocess, 'run', side_effect=run)

    def test_expired_deadline_never_runs_the_command(self):
        calls, patcher = self.fake_run(code=1)
        with patcher:
            with self.assertRaises((RuntimeError, ValueError)):
                cross.query([], 'mac', ['ndp', '-an'], deadline=time.monotonic() - 1)
        self.assertEqual(calls, [], 'an expired deadline must not launch anything')

    def test_deadline_caps_the_subprocess_timeout(self):
        calls, patcher = self.fake_run(stdout='ok\n')
        with patcher:
            cross.query([], 'mac', ['cat', 'x'], deadline=time.monotonic() + 3)
            cross.query([], 'mac', ['cat', 'x'])
        self.assertGreater(calls[0][1]['timeout'], 2.0)
        self.assertLessEqual(calls[0][1]['timeout'], 3.0)
        self.assertEqual(calls[1][1]['timeout'], 30)

    def test_target_filter_keeps_conflicts_and_other_scopes(self):
        table = '\n'.join([
            'Neighbor Linklayer Address Netif Expire St Flgs Prbs',
            f'{GID}%test1 02:00:00:00:00:0c test1 2s P',          # target, other scope
            f'{GID} 02:00:00:00:00:0b {IFACE} 5s R',              # target, unscoped
            f'{GID}%{IFACE} 02:00:00:00:00:0d {IFACE} 3s S',      # target, conflicting MAC
            'fe80::dead:beef%test0 02:00:00:00:00:0e test0 1194s R',   # unrelated GID
            'fe80::1%lo0 02:00:00:00:00:0f lo0 permanent R',           # unrelated GID
        ]) + '\n'
        calls, patcher = self.fake_run(stdout=table)
        log = []
        with patcher:
            out = cross.query(log, 'mac', ['ndp', '-an'],
                              target=ipaddress.IPv6Address(GID))
        self.assertEqual(calls[0][0][-1], 'ndp -an')
        self.assertIn(f'{GID}%test1', out)
        self.assertIn(f'{GID} 02:00:00:00:00:0b', out)
        self.assertIn(f'{GID}%{IFACE} 02:00:00:00:00:0d', out)
        self.assertNotIn('dead:beef', out)
        self.assertNotIn('fe80::1%lo0', out)
        self.assertEqual(log[0]['host'], 'mac')
        self.assertEqual(log[0]['returncode'], 0)

    def test_probe_exit_code_tolerance_is_exact(self):
        for command, code in ((self.PING6, 2), (self.PING, 1)):
            with self.subTest(command=command[0], rc=code):
                calls, patcher = self.fake_run(code=code, stdout='1 packet loss\n')
                with patcher:
                    out = cross.query([], 'mac', command)   # tolerated: no raise
                self.assertIn('packet loss', out)
        for command, code in ((self.PING6, 1), (self.PING, 2), (['ndp', '-an'], 1),
                              (['cat', 'x'], 1)):
            with self.subTest(command=command[0], rc=code):
                calls, patcher = self.fake_run(code=code, stdout='', stderr='boom\n')
                with patcher:
                    with self.assertRaises((RuntimeError, ValueError)):
                        cross.query([], 'mac', command)


ENDPOINT_BASE = {
    'v': '1', 'nonce': '7', 'role': 'initiator', 'op': 'write', 'bytes': '1024',
    'depth': '8', 'qps': '2', 'cqpq': '1', 'cqe': '256', 'total': '8192', 'mtu': '4096',
    'imm_recv': '0', 'rd': '1', 'psn': '123', 'rkey': '3735928559', 'addr': '4096',
    'length': '1048576', 'gid': GID, 'qpn': '101,202',
}


def endpoint_payload(**over):
    fields = dict(ENDPOINT_BASE)
    fields.update(over)
    return 'ENDPOINT ' + ' '.join(f'{key}={value}' for key, value in fields.items())


class EndpointDescriptorTests(unittest.TestCase):
    """validation/bandwidth/run_bw.py descriptor(): validates one BW_MSG ENDPOINT payload
    and selects the addressing family: a MAC-derived unscoped link-local GID
    (Apple pairs and IPv6 Linux pairs) yields the endpoint MAC, while a Linux
    pair may instead carry an ::ffff:a.b.c.d RoCE v2 GID which yields no MAC
    because ARP supplies it. Mixed families and every malformed shape are
    refused; nothing here opens a socket."""

    def test_link_local_descriptor_yields_the_endpoint_mac(self):
        fields, mac = bw.descriptor(endpoint_payload())
        self.assertEqual(mac, MAC)
        self.assertEqual(fields['gid'], GID)
        self.assertEqual(fields['role'], 'initiator')

    def test_ipv4_mapped_is_accepted_only_on_the_linux_selection(self):
        payload = endpoint_payload(gid='::ffff:10.23.45.11', v='3')
        fields, mac = bw.descriptor(payload, ipv4_mapped=True)
        self.assertIsNone(mac, 'ARP, not the GID, supplies the peer MAC')
        with self.assertRaises(ValueError):
            bw.descriptor(endpoint_payload(gid='::ffff:10.23.45.11'), ipv4_mapped=False)

    def test_ipv4_mapped_requires_unicast(self):
        for ipv4 in ('224.0.0.1', '127.0.0.1', '0.0.0.0', '240.0.0.1'):
            with self.subTest(ipv4=ipv4):
                with self.assertRaises(ValueError):
                    bw.descriptor(endpoint_payload(gid=f'::ffff:{ipv4}'), ipv4_mapped=True)

    def test_gid_must_be_unscoped_link_local_and_mac_derived(self):
        for gid in (f'{GID}%{IFACE}', '2001:db8::1', 'fe80::1234'):
            with self.subTest(gid=gid):
                with self.assertRaises(ValueError):
                    bw.descriptor(endpoint_payload(gid=gid))

    def test_shape_and_bounds_are_refused(self):
        bad = [{'v': '2'}, {'qps': '3'}, {'qpn': '101'}, {'rkey': '0'}, {'psn': '16777216'},
               {'role': 'witness'}, {'op': 'fly'}, {'bytes': 'x'}]
        for over in bad:
            with self.subTest(**over):
                with self.assertRaises(ValueError):
                    bw.descriptor(endpoint_payload(**over))
        with self.assertRaises(ValueError):
            bw.descriptor(endpoint_payload() + ' bytes=2048')      # duplicate key
        with self.assertRaises(ValueError):
            bw.descriptor(endpoint_payload().replace(' qpn=101,202', ''))   # missing field
        with self.assertRaises(ValueError):
            bw.descriptor('ENDPOINTS ' + endpoint_payload()[len('ENDPOINT '):])


class FakeStream:
    def __init__(self):
        self.closes = 0

    def close(self):
        self.closes += 1


class FakeEndpoint:
    """Stand-in for cross.Endpoint: Relay only touches host, send, pending and
    process stdin/stdout; nothing here spawns a process or opens a socket."""

    def __init__(self, host, name):
        self.host, self.name = host, name
        self.pending = b''
        self.sent = []
        self.process = SimpleNamespace(stdin=FakeStream(), stdout=None)

    def send(self, text):
        self.sent.append(text)


class _Reader:
    def __init__(self, fd):
        self.fd = fd

    def fileno(self):
        return self.fd


class PipedEndpoint(FakeEndpoint):
    """FakeEndpoint whose stdout is a real pipe so Relay.run() can select()
    on in-memory bytes; feed() writes protocol lines, hangup() sends EOF."""

    def __init__(self, host, name):
        super().__init__(host, name)
        self.read_fd, self.write_fd = os.pipe()
        self.process.stdout = _Reader(self.read_fd)

    def feed(self, *lines):
        for line in lines:
            os.write(self.write_fd, (line + '\n').encode())

    def hangup(self):
        os.close(self.write_fd)

    def close(self):
        for fd in (self.read_fd, self.write_fd):
            try:
                os.close(fd)
            except OSError:
                pass


class RelayPairTests(unittest.TestCase):
    """Relay drives one benchmark pair. Descriptors bind to process objects,
    so identical SSH aliases cannot cross the wires; each endpoint supplies
    exactly one descriptor and it is forwarded exactly once; a second one is
    refused without any reissue; v3 CONFIRMED releases both stdins; the
    optional connect_deadline bounds only the discovery phase while the outer
    deadline bounds the pair afterwards. Deadlines are absolute
    time.monotonic() values, matching run_bw.py's usage."""

    def relay(self, a, b, deadline=None, connect=None, log=None):
        calls = []
        if deadline is None:
            deadline = time.monotonic() + 3600
        kwargs = {} if connect is None else {'connect_deadline': connect}
        return bw.Relay([a, b], [] if log is None else log, deadline, calls.append, **kwargs), calls

    def exchanged(self, a, b):
        r, on = self.relay(a, b)
        first, second = ('BW_MSG ' + endpoint_payload(),
                         'BW_MSG ' + endpoint_payload(role='responder', qpn='301,302'))
        r.handle(a, first)
        r.handle(b, second)
        return r, on, first[len('BW_MSG '):], second[len('BW_MSG '):]

    def test_connect_deadline_default_and_clamp(self):
        a, b = FakeEndpoint('mac', 'A'), FakeEndpoint('spark', 'B')
        r, _ = self.relay(a, b, deadline=100.0)
        self.assertEqual(r.connect_deadline, 100.0, 'omitted deadline keeps today\'s behaviour')
        r, _ = self.relay(a, b, deadline=100.0, connect=20.0)
        self.assertEqual(r.connect_deadline, 20.0, 'a tighter connect deadline is honoured')
        r, _ = self.relay(a, b, deadline=100.0, connect=500.0)
        self.assertEqual(r.connect_deadline, 100.0, 'it can never extend the pair deadline')

    def test_descriptors_bind_to_processes_not_the_ssh_alias(self):
        a = FakeEndpoint('lab-alias', 'A')     # both processes behind one alias
        b = FakeEndpoint('lab-alias', 'B')
        r, on, first, second = self.exchanged(a, b)
        self.assertEqual(len(on), 1, 'exactly one endpoint exchange callback')
        self.assertEqual(on[0][a], first, 'A\'s own bytes stayed attached to A')
        self.assertEqual(on[0][b], second)
        self.assertEqual(a.sent, [second], 'the peer payload was forwarded exactly once')
        self.assertEqual(b.sent, [first])

    def test_second_descriptor_from_one_process_is_refused(self):
        a, b = FakeEndpoint('mac', 'A'), FakeEndpoint('spark', 'B')
        r, _, first, second = self.exchanged(a, b)
        with self.assertRaises(RuntimeError) as ctx:
            r.handle(a, 'BW_MSG ' + endpoint_payload())
        self.assertIn('Duplicate bandwidth endpoint', str(ctx.exception))
        self.assertEqual(a.sent, [second], 'the refusal reissues nothing')
        self.assertEqual(b.sent, [first])
        self.assertEqual(len(r.held), 2)

    def test_discovery_deadline_gates_the_forwarding(self):
        a, b = FakeEndpoint('mac', 'A'), FakeEndpoint('spark', 'B')
        r, on = self.relay(a, b, connect=0.0)  # expired by handle time
        with self.assertRaises(RuntimeError) as ctx:
            r.handle(a, 'BW_MSG ' + endpoint_payload())
        self.assertIn('Endpoint discovery deadline expired', str(ctx.exception))
        self.assertEqual(len(r.held), 0, 'an expired discovery window admits no descriptor')
        self.assertEqual(on, [], 'the callback only sees complete fresh pairs')
        self.assertEqual((a.sent, b.sent), ([], []), 'and nothing is forwarded')

    def test_confirmed_relays_once_and_releases_both_stdins(self):
        a, b = FakeEndpoint('mac', 'A'), FakeEndpoint('spark', 'B')
        r, _ = self.relay(a, b)
        r.handle(a, 'BW_MSG CONFIRMED v=3 proof')
        self.assertEqual(b.sent, ['CONFIRMED v=3 proof'])
        self.assertGreaterEqual(a.process.stdin.closes, 1)
        self.assertGreaterEqual(b.process.stdin.closes, 1, 'both sides wait for EOF')
        r.handle(b, 'BW_MSG CONFIRMED v=3 proof')
        self.assertEqual(a.sent, ['CONFIRMED v=3 proof'], 'each confirmation crosses exactly once')

    def test_csv_header_must_agree(self):
        a, b = FakeEndpoint('mac', 'A'), FakeEndpoint('spark', 'B')
        r, _ = self.relay(a, b)
        r.handle(a, 'BW_CSV_HEADER op,gbps')
        r.handle(b, 'BW_CSV_HEADER op,gbps')
        with self.assertRaises(RuntimeError):
            r.handle(a, 'BW_CSV_HEADER role,gbps')

    def test_missing_descriptor_times_out_on_the_connect_deadline(self):
        a, b = PipedEndpoint('mac', 'A'), PipedEndpoint('spark', 'B')
        try:
            r, on = self.relay(a, b, deadline=time.monotonic() + 60,
                               connect=time.monotonic() - 1)
            with self.assertRaises(RuntimeError) as ctx:
                r.run()
            self.assertIn('Endpoint discovery deadline expired', str(ctx.exception))
            self.assertEqual(on, [], 'never reached a complete pair')
        finally:
            a.close()
            b.close()

    def test_pair_deadline_applies_after_descriptors(self):
        a, b = PipedEndpoint('mac', 'A'), PipedEndpoint('spark', 'B')
        try:
            r, _ = self.relay(a, b, deadline=time.monotonic() - 1,
                              connect=time.monotonic() + 60)
            r.held = {a: 'ENDPOINT x', b: 'ENDPOINT y'}     # connected, then stalled
            with self.assertRaises(RuntimeError) as ctx:
                r.run()
            self.assertIn('benchmark pair timeout', str(ctx.exception),
                          'post-connect waiting uses the outer deadline only')
        finally:
            a.close()
            b.close()

    def test_rows_stream_until_done_and_log_every_line(self):
        a, b = PipedEndpoint('mac', 'A'), PipedEndpoint('spark', 'B')
        try:
            log = []
            r, _ = self.relay(a, b, deadline=time.monotonic() + 60, log=log)
            a.feed('BW_CSV_HEADER op,gbps', 'BW_CSV 1,0.5,ok', 'BW_DONE mac complete')
            a.hangup()
            b.feed('BW_CSV_HEADER op,gbps', 'BW_DONE peer complete')
            r.run()
            self.assertEqual(r.header, 'op,gbps')
            self.assertEqual(r.rows[a], ['1,0.5,ok'])
            self.assertEqual(r.rows[b], [])
            self.assertEqual(len(r.done), 2)
            self.assertTrue(any(entry.get('response', '').startswith('BW_DONE') for entry in log),
                            'every protocol line lands in the run log')
        finally:
            a.close()
            b.close()


class NeighborAdmissionTests(_NeighborHarness, unittest.TestCase):
    """--require-neighbors LEARNED|PERMANENT MAC LINUX is accepted only on top
    of --ndp-state auto (argparse enforces the pairing; ensure_neighbors
    re-checks it before touching any command). The demanded state pair must
    equal the observed pair on every passive read — before the QP and again
    after RTS with after=True — except that a learned demand still tolerates
    an entry the auto path has not probed into existence yet. A refused
    demand or a wrong identity fires with zero probes. A required permanent
    never counts the real `expired   N` placeholder or a dynamic row, a
    required learned never accepts a static row, and the BSD evidence gate
    (UP+RUNNING, exactly one prefixlen 64 alias for the GID, inet6 scopeid
    equal to the cx5-native-check ifindex) still precedes everything. Only
    the fixture's own alias coexists with foreign addresses; the tables are
    never written."""

    CFG_BASE = (f'{IFACE}: flags=8863<UP,BROADCAST,SMART,RUNNING,MULTICAST> mtu 9000\n'
                f'\tether {MAC}\n'
                f'\tinet6 {GID}%{IFACE} prefixlen 64 secured scopeid 0x24\n'
                f'\tinet 10.23.45.11 netmask 0xffffff00 broadcast 10.23.45.255\n')

    def pair_run(self, ndp_row, linux_state, **table_over):
        table = {('mac', ('ndp', '-an')): self.mac_table(*ndp_row),
                 ('spark', tuple(self.LINUX_SHOW)):
                     self.linux_row(self.MAC_ADDR, state=linux_state)}
        table.update(table_over)
        return self.fake(table)

    def test_required_permanent_pair_is_accepted_without_probing(self):
        run = self.pair_run([self.peer_row(self.PEER_ADDR, expire='permanent')], 'PERMANENT')
        states = self.call(run, self.args(require_neighbors=['permanent', 'permanent']),
                           checker=self.checker())
        self.assertEqual(states, ('permanent', 'permanent'))
        self.assertEqual(self.pings(run), 0, 'a satisfied pair must not probe')
        self.assert_read_only(run)

    def test_missing_or_dynamic_refused_when_permanent_required(self):
        cases = {'mac lost to placeholder':
                 ([self.placeholder()], 'PERMANENT'),
                 'mac only dynamic':
                 ([self.peer_row(self.PEER_ADDR)], 'PERMANENT'),
                 'linux only dynamic':
                 ([self.peer_row(self.PEER_ADDR, expire='permanent')], 'REACHABLE')}
        for label, (rows, linux) in cases.items():
            with self.subTest(case=label):
                run = self.pair_run(rows, linux)
                with self.assertRaises(RuntimeError) as ctx:
                    self.call(run, self.args(require_neighbors=['permanent', 'permanent']),
                              checker=self.checker())
                self.assertIn('Expected Mac/Linux neighbors', str(ctx.exception))
                self.assertEqual(self.pings(run), 0,
                                 'a refused required pair must never be probed around')
                self.assert_read_only(run)

    def test_permanent_row_with_wrong_mac_refuses_and_writes_nothing(self):
        run = self.pair_run([self.peer_row('02:00:00:00:00:0c', expire='permanent')],
                            'PERMANENT')
        with self.assertRaises(RuntimeError) as ctx:
            self.call(run, self.args(require_neighbors=['permanent', 'permanent']),
                      checker=self.checker())
        self.assertIn('differs from the selected peer', str(ctx.exception))
        self.assertEqual(self.pings(run), 0)
        self.assert_read_only(run)

    def test_required_learned_pair_accepts_dynamic_and_refuses_static(self):
        run = self.pair_run([self.peer_row(self.PEER_ADDR)], 'REACHABLE')
        states = self.call(run, self.args(require_neighbors=['learned', 'learned']),
                           checker=self.checker())
        self.assertEqual(states, ('learned', 'learned'))
        self.assertEqual(self.pings(run), 0)
        static = self.pair_run([self.peer_row(self.PEER_ADDR, expire='permanent')], 'REACHABLE')
        with self.assertRaises(RuntimeError) as ctx:
            self.call(static, self.args(require_neighbors=['learned', 'learned']),
                      checker=self.checker())
        self.assertIn('Expected Mac/Linux neighbors', str(ctx.exception),
                      'a static mapping is never accepted as learned')

    def test_required_learned_drives_one_bounded_probe_and_readback(self):
        # learned tolerates a missing entry (the QP path drives discovery),
        # but one scoped probe and a fresh read are still mandatory.
        run = self.fake({('mac', ('ndp', '-an')):
                         [self.mac_table(self.placeholder()),
                          self.mac_table(self.peer_row(self.PEER_ADDR))],
                         ('spark', tuple(self.LINUX_SHOW)):
                             self.linux_row(self.MAC_ADDR, state='REACHABLE')})
        states = self.call(run, self.args(require_neighbors=['learned', 'learned']),
                           checker=self.checker())
        self.assertEqual(states, ('learned', 'learned'))
        self.assertEqual(self.count(run, self.PING_MAC), 1, 'one bounded scoped probe')
        self.assertEqual(self.count(run, self.PING_PEER), 0, 'resolved side is never probed')
        self.assert_read_only(run)

    def test_permanent_lost_after_rts_refuses_the_after_read(self):
        args = self.args(require_neighbors=['permanent', 'permanent'])
        held = self.pair_run([self.peer_row(self.PEER_ADDR, expire='permanent')], 'PERMANENT')
        self.assertEqual(self.call(held, args, checker=self.checker(), after=True),
                         ('permanent', 'permanent'))
        gone = self.pair_run([self.placeholder()], 'PERMANENT')
        with self.assertRaises(RuntimeError) as ctx:
            self.call(gone, args, checker=self.checker(), after=True)
        self.assertIn('Expected Mac/Linux neighbors', str(ctx.exception))
        self.assertEqual(self.pings(gone), 0, 'the post-RTS read never probes')
        self.assertEqual([cmd for _host, cmd in gone.log],
                         [['ifconfig', IFACE], ['cat', f'/sys/class/net/{self.PEER_IFACE}/address'],
                          ['ndp', '-an'], list(self.LINUX_SHOW)],
                         'exactly the two evidence reads and the two table reads')

    def test_requirement_declared_without_auto_refuses_before_first_command(self):
        run = self.fake(self.settled())
        with self.assertRaises(RuntimeError) as ctx:
            self.call(run, self.args(ndp_state='learned',
                                     require_neighbors=['learned', 'learned']))
        self.assertIn('neighbor states for automatic discovery', str(ctx.exception))
        self.assertEqual(run.log, [], 'the gate fires before the first command')

    def test_bsd_evidence_gate_precedes_admission(self):
        variants = {
            'carrier-down': self.CFG_BASE.replace('RUNNING,', ''),
            'admin-down': self.CFG_BASE.replace(
                'flags=8863<UP,BROADCAST,SMART,RUNNING,MULTICAST>',
                'flags=8822<BROADCAST,SMART,MULTICAST>'),
            'prefixlen 128': self.CFG_BASE.replace('prefixlen 64', 'prefixlen 128'),
            'alias tentative': self.CFG_BASE.replace('secured', 'tentative'),
            'second alias for the GID': self.CFG_BASE.replace(
                '\tinet 10.23.45.11',
                f'\tinet6 {GID}%{IFACE} prefixlen 64 secured scopeid 0x24\n'
                '\tinet 10.23.45.11'),
        }
        for label, text in variants.items():
            with self.subTest(case=label):
                run = self.fake({('mac', ('ifconfig', IFACE)): text, **self.settled()})
                with self.assertRaises(RuntimeError) as ctx:
                    self.call(run, self.args(require_neighbors=['learned', 'learned']),
                              checker=self.checker())
                self.assertIn('active local address', str(ctx.exception))
                self.assertEqual([cmd for _host, cmd in run.log], [['ifconfig', IFACE]],
                                 'the address plan gate fires before any table read')

    def test_foreign_aliases_coexist_with_the_required_pair(self):
        # SystemConfiguration may add ordinary addresses (privacy, DHCPv6,
        # even a second link-local in tentative DAD) on the same port; only
        # the GID's own alias is pinned, and admission still succeeds.
        text = self.CFG_BASE.replace(
            '\tinet 10.23.45.11',
            '\tinet6 2001:db8::9%test0 prefixlen 64 secured scopeid 0x24\n'
            f'\tinet6 fe80::beef:1%{IFACE} prefixlen 64 tentative\n'
            '\tinet 10.23.45.11')
        run = self.fake({('mac', ('ifconfig', IFACE)): text, **self.settled()})
        states = self.call(run, self.args(require_neighbors=['learned', 'learned']),
                           checker=self.checker())
        self.assertEqual(states, ('learned', 'learned'))
        self.assert_read_only(run)

    def test_scopeid_must_equal_the_checker_ifindex(self):
        run = self.fake(self.settled())
        with self.assertRaises(RuntimeError) as ctx:
            self.call(run, self.args(require_neighbors=['learned', 'learned']),
                      checker=self.checker(ifindex=999))
        self.assertIn('differs from the local address scope', str(ctx.exception))
        ok = self.fake(self.settled())
        self.assertEqual(self.call(ok, self.args(require_neighbors=['learned', 'learned']),
                                   checker=self.checker()), ('learned', 'learned'))
        naked = self.fake({('mac', ('ifconfig', IFACE)):
                           self.CFG_BASE.replace(' secured scopeid 0x24', ''),
                           **self.settled()})
        with self.assertRaises(RuntimeError):
            self.call(naked, self.args(require_neighbors=['learned', 'learned']),
                      checker=self.checker())
        unbound = self.fake({('mac', ('ifconfig', IFACE)):
                             self.CFG_BASE.replace(' secured scopeid 0x24', ''),
                             **self.settled()})
        self.assertEqual(self.call(unbound, self.args(require_neighbors=['learned', 'learned'])),
                         ('learned', 'learned'),
                         'without checker evidence the scope stays unproven, not mismatched')


class CheckerBindingTests(unittest.TestCase):
    """cross.mac_gid_ifindex(checker_output, device, gid) binds the endpoint to
    cx5-native-check's REAL controller identity: vendor 0x15b3 with a CX5 part
    (0x1015/0x1017/0x1019), exactly one port, cx5=1, the exact ACTIVE status
    triple 'port=1 state=4 physical=5 link_layer=2' (Ethernet link layer, not
    InfiniBand, not INIT), and a gid_index-0 type=2 entry carrying the
    endpoint GID. Anything else refuses; the printed ifindex becomes the
    scope authority for the local address."""

    SELECTED = ('device=rdma_test0 vendor=0x15b3 part=0x1019 ports=1 cx5=1',
                'port=1 state=4 physical=5 link_layer=2',
                f'gid_index=0 error=0 address={GID} type=2 ifindex=36')

    def check(self, lines, device='rdma_test0', gid=GID):
        return cross.mac_gid_ifindex('\n'.join(lines) + '\n', device, gid)

    def test_real_checker_output_selects_the_active_cx5_among_peers(self):
        lines = ['device=rdma_mcrdma0 vendor=0x15b3 part=0x1017 ports=1 cx5=1',
                 'port=1 state=4 physical=5 link_layer=2',
                 'gid_index=0 error=3 address=none type=2 ifindex=0',
                 *self.SELECTED]
        self.assertEqual(self.check(lines), 36)

    def test_every_supported_part_is_accepted(self):
        for part in ('0x1013', '0x1015', '0x1017', '0x1019', '0x101b', '0x101d', '0x101f', '0x1021'):
            with self.subTest(part=part):
                lines = list(self.SELECTED)
                lines[0] = lines[0].replace('part=0x1019', f'part={part}')
                self.assertEqual(self.check(lines), 36)

    def test_identity_and_exact_status_must_describe_an_active_supported_card(self):
        variants = {
            'wrong vendor': [self.SELECTED[0].replace('0x15b3', '0x15b4'), None, None],
            'unlisted part': [self.SELECTED[0].replace('0x1019', '0x1023'), None, None],
            'two ports': [self.SELECTED[0].replace('ports=1', 'ports=2'), None, None],
            'cx5=0': [self.SELECTED[0].replace('cx5=1', 'cx5=0'), None, None],
            'port!=1': [None, self.SELECTED[1].replace('port=1', 'port=2'), None],
            'state!=4': [None, self.SELECTED[1].replace('state=4', 'state=2'), None],
            'physical!=5': [None, self.SELECTED[1].replace('physical=5', 'physical=2'), None],
            'InfiniBand link layer': [None, self.SELECTED[1].replace('link_layer=2',
                                                                     'link_layer=1'), None],
        }
        for label, over in variants.items():
            lines = [o if o else base for o, base in zip(over, self.SELECTED)]
            with self.subTest(case=label):
                with self.assertRaises(RuntimeError) as ctx:
                    self.check(lines)
                self.assertIn('not an active supported card', str(ctx.exception))

    def test_gid_line_must_match_the_selected_endpoint(self):
        variants = {
            'gid is the peer address': self.SELECTED[2].replace(GID, 'fe80::ff:fe00:b'),
            'type 1 not RoCE v2': self.SELECTED[2].replace('type=2', 'type=1'),
            'error!=0': self.SELECTED[2].replace('error=0', 'error=2'),
            'ifindex 0': self.SELECTED[2].replace('ifindex=36', 'ifindex=0'),
        }
        for label, gid_line in variants.items():
            with self.subTest(case=label):
                with self.assertRaises(RuntimeError) as ctx:
                    self.check([*self.SELECTED[:2], gid_line])
                self.assertIn('differs from the selected RoCE v2 GID', str(ctx.exception))
        with self.assertRaises(RuntimeError):
            self.check(list(self.SELECTED[:2]), )          # truncated report

    def test_selected_device_line_must_be_unique(self):
        with self.assertRaises(RuntimeError) as ctx:
            self.check([*self.SELECTED, *self.SELECTED])
        self.assertIn('one selected Mac verbs device', str(ctx.exception))
        with self.assertRaises(RuntimeError):
            self.check(list(self.SELECTED), device='rdma_test9')   # not present at all


class EndpointBindingsTests(unittest.TestCase):
    """cross.endpoint_bindings(run, args) collects one connection's identity
    evidence through the injected run — the callers bound it with
    partial(query, ..., deadline=connect_deadline): one --require-gid checker
    call on the Mac plus the peer's gid_attrs type and ndev for the selected
    index. Evidence is collected fresh for each new connection rather than
    cached, and an expired shared deadline aborts before any further host is
    touched."""

    CHECKER = '/opt/realmlx5/bin/cx5-native-check'
    PROVIDER = 'librealmlx5-rdmav34.so'
    BASE = '/sys/class/infiniband/mlx5_3/ports/1/gid_attrs'
    TEXT = ('device=rdma_test0 vendor=0x15b3 part=0x1019 ports=1 cx5=1\n'
            'port=1 state=4 physical=5 link_layer=2\n'
            f'gid_index=0 error=0 address={GID} type=2 ifindex=36\n')

    def args(self, **over):
        base = dict(mac_host='mac', peer_host='spark', mac_checker=self.CHECKER,
                    mac_provider=self.PROVIDER, peer_device='mlx5_3', peer_gid_index='7',
                    peer_interface='eth9')
        base.update(over)
        return SimpleNamespace(**base)

    def table(self, types='RoCE v2', ndev='eth9'):
        return {('mac', (self.CHECKER, '--provider', self.PROVIDER, '--require-gid')): self.TEXT,
                ('spark', ('cat', f'{self.BASE}/types/7')): types,
                ('spark', ('cat', f'{self.BASE}/ndevs/7')): ndev}

    def test_evidence_is_three_exact_reads_and_returns_the_checker(self):
        run = ScriptedRun(self.table())
        self.assertEqual(cross.endpoint_bindings(run, self.args()), self.TEXT)
        self.assertEqual(run.log,
                         [('mac', [self.CHECKER, '--provider', self.PROVIDER, '--require-gid']),
                          ('spark', ['cat', f'{self.BASE}/types/7']),
                          ('spark', ['cat', f'{self.BASE}/ndevs/7'])])

    def test_v1_or_foreign_interface_gids_are_refused(self):
        for types, ndev in (('RoCE v1', 'eth9'), ('RoCE v2', 'eth8')):
            with self.subTest(types=types, ndev=ndev):
                run = ScriptedRun(self.table(types=types, ndev=ndev))
                with self.assertRaises(RuntimeError) as ctx:
                    cross.endpoint_bindings(run, self.args())
                self.assertIn('not RoCE v2 on the selected interface', str(ctx.exception))

    def test_each_connection_collects_fresh_evidence(self):
        run = ScriptedRun(self.table())
        for _ in range(2):                      # two connects; learned mode may
            # also collect again after RTS, but freshness belongs to each connect
            self.assertEqual(cross.endpoint_bindings(run, self.args()), self.TEXT)
        checker_calls = [cmd for _host, cmd in run.log if cmd[0] == self.CHECKER]
        self.assertEqual(len(checker_calls), 2, 'no cached bindings across connections')
        self.assertEqual(len(run.log), 6, 'all three reads repeat per collection')

    def test_expired_deadline_aborts_before_touching_the_peer(self):
        seen = []

        def expired(host, command):             # what query() does at deadline
            seen.append((host, list(command)))
            raise RuntimeError('Endpoint discovery deadline expired')

        with self.assertRaises(RuntimeError) as ctx:
            cross.endpoint_bindings(expired, self.args())
        self.assertIn('deadline expired', str(ctx.exception))
        self.assertEqual(seen, [('mac', [self.CHECKER, '--provider', self.PROVIDER,
                                         '--require-gid'])],
                         'the shared deadline stops the Mac read; the peer was never asked')


class RelayReadyTests(unittest.TestCase):
    """Relay(..., on_ready=callable): the optional zero-argument callback
    makes the pair not-connected until BOTH BW_MSG READY lines have landed.
    Each READY is held; while fewer than two have arrived, no non-RTR
    message crosses the wires; the callback fires exactly once after the
    complete pair and only then do both READYs forward exactly once. READY
    before the endpoint pair, a duplicate READY and any expiry of
    connect_deadline (on entry, or immediately after the readback callback)
    are refusals that forward nothing. Without on_ready, READY stays inert
    text forwarded like any payload. Deadlines are absolute
    time.monotonic() values."""

    def build(self, a, b, *, deadline=None, connect=None, log=None, on_ready=None):
        calls = []
        kwargs = {} if connect is None else {'connect_deadline': connect}
        if on_ready is not None:
            kwargs['on_ready'] = on_ready
        return bw.Relay([a, b], [] if log is None else log,
                        (time.monotonic() + 3600) if deadline is None else deadline,
                        calls.append, **kwargs), calls

    def exchanged(self, a, b, *, ready_log=None, **kw):
        ready = [] if ready_log is None else ready_log
        r, on = self.build(a, b, on_ready=lambda: ready.append(1), **kw)
        r.handle(a, 'BW_MSG ' + endpoint_payload())
        r.handle(b, 'BW_MSG ' + endpoint_payload(role='responder', qpn='301,302'))
        return r, on, ready

    def test_both_readys_hold_forward_and_fire_the_callback_once(self):
        a, b = FakeEndpoint('mac', 'A'), FakeEndpoint('spark', 'B')
        r, _, ready = self.exchanged(a, b)
        r.handle(a, 'BW_MSG READY rts=a')
        self.assertEqual(ready, [], 'one half of the rendezvous never fires')
        self.assertNotIn('READY rts=a', b.sent, 'a lone READY is held')
        seen_at_callback = {}

        def readback():
            ready.append(1)
            seen_at_callback['b'] = list(b.sent)      # nothing forwarded yet
        r.on_ready = readback
        r.handle(b, 'BW_MSG READY rts=b')
        self.assertEqual(len(ready), 1)
        self.assertEqual(seen_at_callback['b'], [endpoint_payload()],
                         'the callback ran before any READY was forwarded')
        self.assertEqual(b.sent[-1], 'READY rts=a')
        self.assertEqual(a.sent[-1], 'READY rts=b')

    def test_ready_before_the_endpoint_pair_is_refused(self):
        a, b = FakeEndpoint('mac', 'A'), FakeEndpoint('spark', 'B')
        fired = []
        r, _ = self.build(a, b, on_ready=lambda: fired.append(1))
        with self.assertRaises(RuntimeError) as ctx:
            r.handle(a, 'BW_MSG READY rts=a')
        self.assertIn('Unexpected bandwidth READY', str(ctx.exception))
        self.assertEqual(len(r.ready), 0)
        self.assertEqual(fired, [])

    def test_duplicate_ready_is_refused_without_reissue(self):
        a, b = FakeEndpoint('mac', 'A'), FakeEndpoint('spark', 'B')
        r, _, ready = self.exchanged(a, b)
        r.handle(a, 'BW_MSG READY rts=a')
        r.handle(b, 'BW_MSG READY rts=b')
        self.assertEqual(len(ready), 1)
        with self.assertRaises(RuntimeError) as ctx:
            r.handle(a, 'BW_MSG READY rts=a')
        self.assertIn('Unexpected bandwidth READY', str(ctx.exception))
        self.assertEqual(len(ready), 1, 'the callback never re-fires')
        self.assertEqual([m for m in b.sent if m.startswith('READY')], ['READY rts=a'])

    def test_messages_are_gated_until_both_sides_are_ready(self):
        a, b = FakeEndpoint('mac', 'A'), FakeEndpoint('spark', 'B')
        r, _, ready = self.exchanged(a, b)
        with self.assertRaises(RuntimeError) as ctx:
            r.handle(b, 'BW_MSG CONFIRMED v=3 proof')
        self.assertIn('before learned neighbor verification', str(ctx.exception))
        r.handle(a, 'BW_MSG READY rts=a')
        with self.assertRaises(RuntimeError):
            r.handle(b, 'BW_MSG CONFIRMED v=3 proof')
        r.handle(b, 'BW_MSG RTR qpn=301,302')
        self.assertIn('RTR qpn=301,302', a.sent, 'the RTS drive itself passes the gate')

    def test_expired_on_entry_admits_no_ready(self):
        a, b = FakeEndpoint('mac', 'A'), FakeEndpoint('spark', 'B')
        base = time.monotonic()
        r, _, ready = self.exchanged(a, b, connect=base + 30)
        with mock.patch('time.monotonic', return_value=base + 3600):
            with self.assertRaises(RuntimeError) as ctx:
                r.handle(a, 'BW_MSG READY rts=a')
        self.assertIn('Endpoint discovery deadline expired', str(ctx.exception))
        self.assertEqual(len(r.ready), 0)
        self.assertEqual(ready, [])

    def test_expiry_after_the_readback_callback_forwards_nothing(self):
        a, b = FakeEndpoint('mac', 'A'), FakeEndpoint('spark', 'B')
        base = time.monotonic()
        r, _, ready = self.exchanged(a, b, connect=base + 30)
        with mock.patch('time.monotonic', side_effect=[base + 1, base + 2, base + 3600]):
            r.handle(a, 'BW_MSG READY rts=a')
            with self.assertRaises(RuntimeError) as ctx:
                r.handle(b, 'BW_MSG READY rts=b')
        self.assertIn('Endpoint discovery deadline expired', str(ctx.exception))
        self.assertEqual(len(ready), 1, 'the neighbor readback did run')
        self.assertNotIn('READY rts=a', b.sent)
        self.assertNotIn('READY rts=b', a.sent)

    def test_callback_exception_forwards_no_ready(self):
        # Distinct from the expiry path: the callback itself explodes (e.g.
        # the learned-only readback refuses inside on_ready). The exception
        # must propagate untouched and neither held READY may be released —
        # releasing a half-verified pair would let RTS proceed unguarded.
        a, b = FakeEndpoint('mac', 'A'), FakeEndpoint('spark', 'B')

        def crash():
            raise ValueError('neighbor readback exploded')
        r, _ = self.build(a, b, on_ready=crash)
        r.handle(a, 'BW_MSG ' + endpoint_payload())
        r.handle(b, 'BW_MSG ' + endpoint_payload(role='responder', qpn='301,302'))
        r.handle(a, 'BW_MSG READY rts=a')
        with self.assertRaises(ValueError):
            r.handle(b, 'BW_MSG READY rts=b')
        self.assertEqual([m for m in a.sent + b.sent if m.startswith('READY')], [],
                         'a crashed readback releases neither side')
        self.assertEqual(len(r.ready), 2, 'the held pair stays held for the caller to tear down')

    def test_missing_ready_holds_the_pair_on_the_connect_deadline(self):
        a, b = PipedEndpoint('mac', 'A'), PipedEndpoint('spark', 'B')
        try:
            a.feed('BW_MSG ' + endpoint_payload())
            b.feed('BW_MSG ' + endpoint_payload(role='responder', qpn='301,302'))
            ready = []
            base = time.monotonic()
            r, on = self.build(a, b, connect=base + 5, deadline=base + 60,
                               on_ready=lambda: ready.append(1))
            # live clock while both descriptors are exchanged, then past the
            # connect deadline while the READY pair is still missing (the
            # tail sticks; still inside the pair deadline, so the discovery
            # message cannot come from the outer timeout)
            ticks = iter([base + 1] * 4 + [base + 10])
            last = [base + 10]

            def clock():
                last[0] = next(ticks, last[0])
                return last[0]
            with mock.patch('time.monotonic', clock):
                with self.assertRaises(RuntimeError) as ctx:
                    r.run()
            self.assertIn('Endpoint discovery deadline expired', str(ctx.exception),
                          'a connected but unready pair is still discovery, not pair timeout')
            self.assertEqual(len(r.held), 2, 'both descriptors were processed first')
            self.assertEqual(len(on), 1, 'the endpoint exchange itself completed')
            self.assertEqual(ready, [], 'it died waiting for the missing READY pair')
        finally:
            a.close()
            b.close()

    def test_full_run_streams_rows_after_the_rendezvous(self):
        a, b = PipedEndpoint('mac', 'A'), PipedEndpoint('spark', 'B')
        try:
            ready = []
            r, on = self.build(a, b, on_ready=lambda: ready.append(1))
            # the programs only emit READY once both descriptors crossed, so
            # the connected state is preset; run() must now hold both READYs,
            # fire the callback and keep streaming rows to completion.
            r.held = {a: endpoint_payload(), b: endpoint_payload(role='responder')}
            a.feed('BW_MSG READY rts=a', 'BW_CSV_HEADER op,gbps',
                   'BW_CSV 1,0.5,ok', 'BW_DONE mac complete')
            b.feed('BW_MSG READY rts=b', 'BW_CSV_HEADER op,gbps', 'BW_DONE spark complete')
            r.run()
            self.assertEqual(len(ready), 1)
            self.assertEqual(on, [], 'no descriptors were re-exchanged during streaming')
            self.assertEqual(r.header, 'op,gbps')
            self.assertEqual(r.rows[a], ['1,0.5,ok'])
            self.assertEqual(len(r.done), 2)
            self.assertEqual([m for m in b.sent if m.startswith('READY')], ['READY rts=a'])
        finally:
            a.close()
            b.close()

    def test_ready_is_inert_text_without_the_callback(self):
        a, b = FakeEndpoint('mac', 'A'), FakeEndpoint('spark', 'B')
        r, _ = self.build(a, b)
        r.handle(a, 'BW_MSG READY rts=a')
        self.assertEqual(b.sent, ['READY rts=a'],
                         'the default relay keeps forwarding READY untouched')


class LinuxARPv4RowTests(unittest.TestCase):
    """run_bw.linux_has_ipv4_neighbour binds the ARP row itself: exactly one
    row led by the queried IPv4; any printed device must be the queried
    interface (iproute2 may omit it under the filter); lladdr+state must be
    the canonical trailing triple with a usable unicast, non-zero MAC in a
    live state. A foreign-interface row, extra rows or a malformed layout
    never count."""

    IP = '10.23.45.12'
    IFACE4 = 'eth9'
    QUERY = ['ip', '-4', 'neigh', 'show', 'to', IP, 'dev', IFACE4]

    def accept(self, row):
        run = ScriptedRun({('spark', tuple(self.QUERY)): row})
        return bw.linux_has_ipv4_neighbour(run, 'spark', self.IP, self.IFACE4)

    def test_canonical_live_rows_count(self):
        for row in (f'{self.IP} dev {self.IFACE4} lladdr 02:00:00:00:00:0b PERMANENT',
                    f'{self.IP} dev {self.IFACE4} lladdr 02:00:00:00:00:0b STALE',
                    f'{self.IP} lladdr 02:00:00:00:00:0B REACHABLE',
                    f'{self.IP} lladdr 02:00:00:00:00:0b DELAY'):
            with self.subTest(row=row):
                self.assertTrue(self.accept(row + '\n'))

    def test_exact_bounded_query_once(self):
        run = ScriptedRun({('spark', tuple(self.QUERY)):
                           f'{self.IP} dev {self.IFACE4} lladdr 02:00:00:00:00:0b PERMANENT\n'})
        self.assertTrue(bw.linux_has_ipv4_neighbour(run, 'spark', self.IP, self.IFACE4))
        self.assertEqual(run.log, [('spark', list(self.QUERY))])

    def test_foreign_or_extra_rows_never_count(self):
        for label, row in (
                ('foreign interface', f'{self.IP} dev eth8 lladdr 02:00:00:00:00:0b PERMANENT'),
                ('two rows', f'{self.IP} lladdr 02:00:00:00:00:0b PERMANENT\n'
                             f'{self.IP} dev {self.IFACE4} lladdr 02:00:00:00:00:0c PERMANENT'),
                ('row led by another address',
                 f'10.23.45.99 dev {self.IFACE4} lladdr 02:00:00:00:00:0b PERMANENT'),
        ):
            with self.subTest(case=label):
                self.assertFalse(self.accept(row + '\n'))

    def test_malformed_layout_or_unusable_mac_never_count(self):
        for label, row in (
                ('state missing', f'{self.IP} lladdr 02:00:00:00:00:0b'),
                ('state before lladdr', f'{self.IP} FAILED lladdr 02:00:00:00:00:0b'),
                ('extra trailing field',
                 f'{self.IP} lladdr 02:00:00:00:00:0b PERMANENT ref 1'),
                ('multicast MAC', f'{self.IP} lladdr 01:00:5e:00:00:01 REACHABLE'),
                ('all-zero MAC', f'{self.IP} lladdr 00:00:00:00:00:00 PERMANENT'),
                ('no lladdr at all', f'{self.IP} PERMANENT'),
        ):
            with self.subTest(case=label):
                self.assertFalse(self.accept(row + '\n'))


class LinuxBoundedLookupsTests(unittest.TestCase):
    """The pair's neighbor checks are single scoped queries — `ip -6 neigh
    show to <gid> dev <iface>` / `ip -4 neigh show to <ipv4> dev <iface>` —
    never table dumps, and the returned row must carry the expected address
    and MAC state; ARP rows count for IPv4-mapped pairs, FAILED/INCOMPLETE
    never do."""

    def test_ipv6_lookup_is_one_scoped_query_and_row_bound(self):
        run = ScriptedRun({('spark', ('ip', '-6', 'neigh', 'show', 'to', GID, 'dev', 'eth9')):
                           f'{GID} dev eth9 lladdr {MAC} REACHABLE\n'})
        self.assertTrue(bw.linux_has_neighbour(run, 'spark', GID, 'eth9', MAC))
        self.assertEqual(run.log, [('spark', ['ip', '-6', 'neigh', 'show', 'to', GID, 'dev', 'eth9'])],
                         'exactly one bounded query, never a dump')

    def test_ipv4_arp_lookup_is_one_scoped_query_and_row_bound(self):
        base = {('spark', ('ip', '-4', 'neigh', 'show', 'to', '10.23.45.12', 'dev', 'eth9')):
                '10.23.45.12 dev eth9 lladdr 02:00:00:00:00:0b REACHABLE\n'}
        run = ScriptedRun(base)
        self.assertTrue(bw.linux_has_ipv4_neighbour(run, 'spark', '10.23.45.12', 'eth9'))
        self.assertEqual(run.log, [('spark', ['ip', '-4', 'neigh', 'show', 'to', '10.23.45.12',
                                              'dev', 'eth9'])],
                         'exactly one bounded query, never a dump')

    def test_unusable_arp_rows_never_count(self):
        for row in ('10.23.45.12 dev eth9 FAILED\n',
                    '10.23.45.12 dev eth9 INCOMPLETE\n',
                    '10.23.45.99 dev eth9 lladdr 02:00:00:00:00:0b REACHABLE\n',
                    '10.23.45.12 dev eth9 lladdr not-a-mac REACHABLE\n'):
            with self.subTest(row=row.split()[-1]):
                run = ScriptedRun({('spark', ('ip', '-4', 'neigh', 'show', 'to', '10.23.45.12',
                                              'dev', 'eth9')): row})
                self.assertFalse(bw.linux_has_ipv4_neighbour(run, 'spark', '10.23.45.12', 'eth9'))

    def test_permanent_arp_entry_counts(self):
        run = ScriptedRun({('spark', ('ip', '-4', 'neigh', 'show', 'to', '10.23.45.12',
                                      'dev', 'eth9')):
                           '10.23.45.12 dev eth9 lladdr 02:00:00:00:00:0b PERMANENT\n'})
        self.assertTrue(bw.linux_has_ipv4_neighbour(run, 'spark', '10.23.45.12', 'eth9'))


class NeighborAdmissionMixedTests(_NeighborHarness, unittest.TestCase):
    """The shipped mixed policy --require-neighbors learned permanent: the Mac
    side may still be unresolved because the QP connection itself drives
    discovery (one bounded scoped ping, then a mandatory re-read), while the
    Linux reciprocal must already be a static permanent row on EVERY read.
    A missing permanent on the first refusal-grade read is fatal with zero
    probes (a ping cannot manufacture a static entry); loss or replacement
    of the static row during the post-probe re-read refuses after exactly
    the one probe already allowed — probes are never retried around a loss."""

    REQ = ['learned', 'permanent']

    def mixed_run(self, ndp, linux):
        return self.fake({('mac', ('ndp', '-an')): ndp,
                          ('spark', tuple(self.LINUX_SHOW)): linux})

    def test_learned_mac_permanent_linux_resolves_with_one_probe(self):
        run = self.mixed_run([self.mac_table(self.placeholder()),
                              self.mac_table(self.peer_row(self.PEER_ADDR))],
                             self.linux_row(self.MAC_ADDR, state='PERMANENT'))
        states = self.call(run, self.args(require_neighbors=self.REQ), checker=self.checker())
        self.assertEqual(states, ('learned', 'permanent'))
        self.assertEqual(self.count(run, self.PING_MAC), 1, 'exactly one bounded Mac probe')
        self.assertEqual(self.count(run, self.PING_PEER), 0, 'the static side never probes')
        self.assert_read_only(run)

    def test_reciprocal_replaced_by_dynamic_on_re_read_refuses(self):
        run = self.mixed_run([self.mac_table(self.placeholder()),
                              self.mac_table(self.peer_row(self.PEER_ADDR))],
                             [self.linux_row(self.MAC_ADDR, state='PERMANENT'),
                              self.linux_row(self.MAC_ADDR, state='REACHABLE')])
        with self.assertRaises(RuntimeError) as ctx:
            self.call(run, self.args(require_neighbors=self.REQ), checker=self.checker())
        self.assertIn('Expected Mac/Linux neighbors', str(ctx.exception),
                      'a dynamic replacement is not the required permanent row')
        self.assertEqual(self.count(run, self.PING_MAC), 1, 'the refusal never re-probes')
        self.assert_read_only(run)

    def test_reciprocal_lost_on_re_read_refuses(self):
        run = self.mixed_run([self.mac_table(self.placeholder()),
                              self.mac_table(self.peer_row(self.PEER_ADDR))],
                             [self.linux_row(self.MAC_ADDR, state='PERMANENT'),
                              f'{self.MAC_GID} dev {self.PEER_IFACE} FAILED\n'])
        with self.assertRaises(RuntimeError) as ctx:
            self.call(run, self.args(require_neighbors=self.REQ), checker=self.checker())
        self.assertIn('Expected Mac/Linux neighbors', str(ctx.exception))
        self.assertEqual(self.count(run, self.PING_MAC), 1)

    def test_mac_row_replaced_with_foreign_mac_on_re_read_refuses(self):
        run = self.mixed_run([self.mac_table(self.placeholder()),
                              self.mac_table(self.peer_row('02:00:00:00:00:0c'))],
                             self.linux_row(self.MAC_ADDR, state='PERMANENT'))
        with self.assertRaises(RuntimeError) as ctx:
            self.call(run, self.args(require_neighbors=self.REQ), checker=self.checker())
        self.assertIn('differs from the selected peer', str(ctx.exception))
        self.assertEqual(self.count(run, self.PING_MAC), 1, 'refusal stops after the one probe')
        self.assert_read_only(run)

    def test_initial_linux_loss_refuses_with_zero_probes(self):
        for label, row in (('empty table', ''),
                           ('FAILED row', f'{self.MAC_GID} dev {self.PEER_IFACE} FAILED\n')):
            with self.subTest(case=label):
                run = self.mixed_run(self.mac_table(self.peer_row(self.PEER_ADDR)), row)
                with self.assertRaises(RuntimeError) as ctx:
                    self.call(run, self.args(require_neighbors=self.REQ), checker=self.checker())
                self.assertIn('Expected Mac/Linux neighbors', str(ctx.exception))
                self.assertEqual(self.pings(run), 0,
                                 'a ping cannot create a required permanent entry')
                self.assertEqual([cmd for _host, cmd in run.log],
                                 [['ifconfig', IFACE],
                                  ['cat', f'/sys/class/net/{self.PEER_IFACE}/address'],
                                  ['ndp', '-an'], list(self.LINUX_SHOW)])


class ReadyNeighborsRecheckTests(_NeighborHarness, unittest.TestCase):
    """cross.ready_neighbors(log, args, pair, ifindex, deadline) is the RTS
    recheck both runners wire once both endpoints report ready to send: it
    re-reads cx5-native-check, refuses interface drift before touching any
    table, then replays the read-only identity chain with after=True inside
    the original connection budget. Here cross.query is replaced by a
    scripted mirror that enforces the same expired-budget rule, so an
    exhausted budget launches nothing, every refusal lands before any
    release could be sent, no probe fires after RTS and nothing is ever
    written. All lab data stays synthetic and the mirror never touches a
    network or SSH."""
    PEER_DEV = 'roce9'
    CHECKER = ['/opt/test/cx5-native-check', '--provider', '/opt/test/librealmlx5-rdmav34.so', '--require-gid']
    TYPES = ['cat', f'/sys/class/infiniband/{PEER_DEV}/ports/1/gid_attrs/types/1']
    NDEVS = ['cat', f'/sys/class/infiniband/{PEER_DEV}/ports/1/gid_attrs/ndevs/1']
    GIDS = ['cat', f'/sys/class/infiniband/{PEER_DEV}/ports/1/gids/1']

    def rts_args(self, **over):
        base = dict(peer_device=self.PEER_DEV, peer_gid_index=1,
                    mac_checker='/opt/test/cx5-native-check',
                    mac_provider='/opt/test/librealmlx5-rdmav34.so')
        base.update(over)
        return self.args(**base)

    def run_for(self, ndp, linux, checker=None, gid=None, peer_mac=None):
        return self.fake({('mac', tuple(self.CHECKER)): checker or self.checker(),
                          ('spark', tuple(self.TYPES)): 'RoCE v2\n',
                          ('spark', tuple(self.NDEVS)): self.PEER_IFACE + '\n',
                          ('spark', tuple(self.GIDS)): (gid or self.PEER_GID) + '\n',
                          ('mac', ('ndp', '-an')): ndp,
                          ('spark', tuple(self.LINUX_SHOW)): linux},
                         peer_address=peer_mac)

    def order(self):
        # exactly the eight read-only commands one RTS pass may issue, in order
        return [('mac', self.CHECKER), ('spark', self.TYPES), ('spark', self.NDEVS), ('spark', self.GIDS),
                ('mac', ['ifconfig', IFACE]),
                ('spark', ['cat', f'/sys/class/net/{self.PEER_IFACE}/address']),
                ('mac', ['ndp', '-an']), ('spark', self.LINUX_SHOW)]

    def mac_rows(self, kind):
        if kind == 'permanent':
            return self.mac_table(self.peer_row(self.PEER_ADDR, state='P', expire='permanent'))
        if kind == 'learned':
            return self.mac_table(self.peer_row(self.PEER_ADDR))
        return self.mac_table(self.placeholder())

    def linux_rows(self, kind):
        if kind == 'permanent':
            return self.linux_row(self.MAC_ADDR, state='PERMANENT')
        if kind == 'learned':
            return self.linux_row(self.MAC_ADDR, state='REACHABLE')
        return f'{self.MAC_GID} dev {self.PEER_IFACE} FAILED\n'

    def mirror(self, run):
        def query(log, host, command, *, deadline=None, target=None):
            # production query refuses to launch a command once the shared
            # connect budget is gone; the mirror must refuse identically
            if deadline is not None and min(30, deadline - time.monotonic()) <= 0:
                raise RuntimeError('Endpoint discovery deadline expired')
            text = run(host, command)
            log.append({'host': host, 'command': list(command)})
            return text.strip()
        return query

    def recheck(self, run, args, ifindex=36, deadline=None):
        if deadline is None:
            deadline = time.monotonic() + 20
        with mock.patch.object(cross, 'query', self.mirror(run)):
            return cross.ready_neighbors([], args, (self.MAC_GID, self.MAC_ADDR,
                                                    self.PEER_GID, self.PEER_ADDR), ifindex, deadline)

    def assert_passive(self, run):
        self.assertEqual(self.pings(run), 0, 'the RTS recheck never probes')
        for _host, command in run.log:
            self.assertNotIn('sudo', command)
            self.assertNotIn(command[0], ('ping', 'ping6'), f'post-RTS probe {command}')
            if command[0] == 'ndp':
                self.assertEqual(command, ['ndp', '-an'], f'Mac table must stay read-only: {command}')
            elif command[0] == 'ip':
                self.assertEqual(command, self.LINUX_SHOW, f'Linux table must stay read-only: {command}')
            elif command[0] == 'ifconfig':
                self.assertEqual(command, ['ifconfig', IFACE])
            else:
                self.assertIn(command[0], ('cat', '/opt/test/cx5-native-check'))

    def test_rts_recheck_is_one_read_only_identity_pass_per_required_pair(self):
        for state in (('learned', 'learned'), ('permanent', 'permanent'),
                      ('learned', 'permanent'), ('permanent', 'learned')):
            with self.subTest(required=state):
                run = self.run_for(self.mac_rows(state[0]), self.linux_rows(state[1]))
                states = self.recheck(run, self.rts_args(require_neighbors=list(state)))
                self.assertEqual(states, state, 'the demanded pair must equal the observed pair')
                self.assertEqual(run.log, self.order(),
                                 'exactly one passive read per table and no command beyond the eight')
                self.assert_passive(run)

    def test_rts_recheck_never_probes_after_rts(self):
        for label, required in (('bare auto discovery', None), ('learned demand', ['learned', 'learned'])):
            with self.subTest(case=label):
                run = self.run_for(self.mac_rows('missing'), self.linux_rows('missing'))
                args = self.rts_args(**({} if required is None else {'require_neighbors': required}))
                # The real post-RTS contract: the after=True pass never probes
                # and never sleeps or re-reads, so missing rows are NOT the
                # pre-RTS (None, None) return - the final gate refuses loudly,
                # naming the mode and both observed states. A bare auto pair
                # and a learned demand share that gate, hence 'auto' here:
                # the learned demand matrix already tolerated the missing
                # rows, and ndp_state stayed at its default.
                with self.assertRaises(RuntimeError) as ctx:
                    self.recheck(run, args)
                self.assertEqual(str(ctx.exception),
                                 'Expected auto neighbors; Mac/Linux states: (None, None)',
                                 'a row lost after RTS is reported, never chased with a probe or a retry')
                self.assertEqual(run.log, self.order(),
                                 'the refusal lands after exactly one passive pass of the eight '
                                 'read-only commands, which is not repeated')
                self.assert_passive(run)

    def test_rts_recheck_refuses_state_drift(self):
        for mac_state, peer_state in (('learned', 'learned'), ('missing', 'learned')):
            with self.subTest(required=('permanent', 'permanent'), mac=mac_state):
                run = self.run_for(self.mac_rows(mac_state), self.linux_rows(peer_state))
                with self.assertRaises(RuntimeError) as ctx:
                    self.recheck(run, self.rts_args(require_neighbors=['permanent', 'permanent']))
                self.assertIn('Expected Mac/Linux neighbors', str(ctx.exception),
                              'a permanent demand must still match on the read after RTS')
                self.assert_passive(run)
        run = self.run_for(self.mac_rows('learned'), self.linux_rows('learned'))
        self.assertEqual(self.recheck(run, self.rts_args(ndp_state='learned')), ('learned', 'learned'))
        run = self.run_for(self.mac_rows('permanent'), self.linux_rows('learned'))
        with self.assertRaises(RuntimeError) as ctx:
            self.recheck(run, self.rts_args(ndp_state='learned'))
        self.assertIn('Expected learned neighbors', str(ctx.exception),
                      'the learned control cannot pass on a static mapping at RTS')

    def test_rts_recheck_refuses_identity_drift(self):
        cases = (
            ('peer GID moved', {'gid': 'fe80::ff:fe00:c'}, 'Peer endpoint GID differs from the selected RoCE port'),
            ('peer MAC moved', {'peer_mac': '02:00:00:00:00:0c'}, 'Peer descriptor does not match the Linux interface'),
            ('Mac row answers a different MAC', {}, 'Mac neighbor MAC differs from the selected peer'),
            ('Linux row answers a different MAC', {}, 'Linux neighbor differs from the selected interface or MAC'),
            ('checker GID moved', {'checker': self.checker(gid='fe80::ff:fe00:f')},
             'Mac endpoint differs from the selected RoCE v2 GID'),
        )
        for index, (label, over, message) in enumerate(cases):
            with self.subTest(case=label):
                ndp = (self.mac_table(self.peer_row('02:00:00:00:00:0c')) if index == 2 else self.mac_rows('learned'))
                linux = (self.linux_row('02:00:00:00:00:0c') if index == 3 else self.linux_rows('learned'))
                run = self.run_for(ndp, linux, checker=over.get('checker'),
                                   gid=over.get('gid'), peer_mac=over.get('peer_mac'))
                with self.assertRaises(RuntimeError) as ctx:
                    self.recheck(run, self.rts_args())
                self.assertIn(message, str(ctx.exception))
                self.assert_passive(run)

    def test_rts_recheck_refuses_ifindex_drift(self):
        run = self.run_for(self.mac_rows('learned'), self.linux_rows('learned'), checker=self.checker(ifindex=37))
        with self.assertRaises(RuntimeError) as ctx:
            self.recheck(run, self.rts_args(), ifindex=36)
        self.assertIn('Mac GID interface changed during QP connection', str(ctx.exception))
        self.assertEqual(run.log, self.order()[:3], 'the drift is caught before any table read')
        run = self.run_for(self.mac_rows('learned'), self.linux_rows('learned'), checker=self.checker(ifindex=37))
        with self.assertRaises(RuntimeError) as ctx:
            self.recheck(run, self.rts_args(), ifindex=37)
        self.assertIn('Mac GID ifindex differs from the local address scope', str(ctx.exception),
                      'the ifconfig scope must still agree with the re-read checker')
        self.assertEqual(run.log, self.order()[:5], 'the scope gate fires before either neighbour table is read')

    def test_expired_rts_budget_launches_nothing(self):
        run = self.run_for(self.mac_rows('learned'), self.linux_rows('learned'))
        with self.assertRaises(RuntimeError) as ctx:
            self.recheck(run, self.rts_args(), deadline=time.monotonic() - 1)
        self.assertIn('Endpoint discovery deadline expired', str(ctx.exception))
        self.assertEqual(run.log, [], 'the RTS recheck consumes the remaining budget and extends nothing')

    def test_late_resolution_is_discarded_before_any_release(self):
        run = self.run_for(self.mac_rows('learned'), self.linux_rows('learned'))
        deadline = time.monotonic() + 20
        clock = type('LateClock', (), {'monotonic': staticmethod(lambda: deadline + 1)})
        with mock.patch.object(cross, 'time', clock), mock.patch.object(cross, 'query', self.mirror(run)):
            with self.assertRaises(RuntimeError) as ctx:
                cross.ready_neighbors([], self.rts_args(require_neighbors=['learned', 'learned']),
                                      (self.MAC_GID, self.MAC_ADDR, self.PEER_GID, self.PEER_ADDR), 36, deadline)
        self.assertIn('Endpoint discovery deadline expired', str(ctx.exception),
                      'a fully resolved pair is discarded once the budget expired: it cannot buy more time')
        self.assertEqual(run.log, self.order(), 'the pass ran out its budget with single passive reads')
        self.assert_passive(run)


class NativeRunnerRtsWiringTests(_NeighborHarness, unittest.TestCase):
    """validation/runners/native_cross_host.py main() wiring for ready-to-send evidence:
    with --ndp-state auto (with or without --require-neighbors) and with
    --ndp-state learned the runner rechecks the same connection after BOTH
    endpoints print READY, using the connect-time ifindex and the remaining
    connect budget; the default permanent control never rechecks. The
    forward command leaves the runner only after that recheck passes, and
    any refusal stops the pair before the first payload. cross.Endpoint and
    cross.query are stdlib mocks: responses and host tables are scripted,
    every command is recorded, and nothing spawns or connects."""
    CHECKER = ['/opt/test/cx5-native-check', '--provider', '/opt/test/librealmlx5-rdmav34.so', '--require-gid']
    TYPES = ['cat', '/sys/class/infiniband/roce9/ports/1/gid_attrs/types/1']
    NDEVS = ['cat', '/sys/class/infiniband/roce9/ports/1/gid_attrs/ndevs/1']
    GIDS = ['cat', '/sys/class/infiniband/roce9/ports/1/gids/1']
    BASE = ['native_cross_host.py', '--mac-host', 'mac', '--peer-host', 'spark',
            '--mac-client', '/opt/test/realmlx5-native', '--peer-client', '/opt/test/realmlx5-peer',
            '--mac-provider', '/opt/test/librealmlx5-rdmav34.so',
            '--mac-checker', '/opt/test/cx5-native-check',
            '--mac-interface', IFACE, '--peer-interface', 'eth9',
            '--mac-device', 'rdma_test0', '--peer-device', 'roce9']
    MAC_DESC = 'ENDPOINT 101 1 4660 4294967296 16384 fe80::ff:fe00:a'
    PEER_DESC = 'ENDPOINT 202 1 4660 4294967296 16384 fe80::ff:fe00:b'
    OK_MAC = [MAC_DESC, 'READY', 'NATIVE_FORWARD write=1 read=1 verified=4096', 'NATIVE_REVERSE verified=4096']
    OK_PEER = [PEER_DESC, 'READY', 'PEER_RESULT forward=4096 write=1 read=1 reverse=4096']

    class FakeEndpoint:
        def __init__(self, host, responses, log, trace):
            self.host, self.responses, self.log, self.trace = host, responses, log, trace

        def line(self, timeout=30):
            text = self.responses.pop(0)
            self.trace.append((self.host, 'line', text, timeout))
            return text

        def send(self, text):
            self.trace.append((self.host, 'send', text, None))

        def stop(self):
            self.log.append({'host': self.host, 'endpoint_stderr': cross.OBSERVER_MARKERS['0'] + '\n'})
            return 0

    def run_table(self, ndp, linux):
        return self.fake({('mac', tuple(self.CHECKER)): self.checker(),
                          ('spark', tuple(self.TYPES)): 'RoCE v2\n',
                          ('spark', tuple(self.NDEVS)): 'eth9\n',
                          ('spark', tuple(self.GIDS)): self.PEER_GID + '\n',
                          ('mac', ('ndp', '-an')): ndp,
                          ('spark', tuple(self.LINUX_SHOW)): linux})

    def run_native(self, extra, ndp, linux, responses=None):
        responses = dict(mac=list(responses['mac'] if responses else self.OK_MAC),
                         spark=list(responses['spark'] if responses else self.OK_PEER))
        run = self.run_table(ndp, linux)
        trace = []

        def endpoint(host, command, log):
            return self.FakeEndpoint(host, responses[host], log, trace)

        def query(log, host, command, *, deadline=None, target=None):
            if deadline is not None and min(30, deadline - time.monotonic()) <= 0:
                raise RuntimeError('Endpoint discovery deadline expired')
            text = run(host, command)
            trace.append((host, 'query', list(command), None))
            log.append({'host': host, 'command': list(command)})
            return text.strip()

        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'native.json'
            with mock.patch.object(cross, 'Endpoint', endpoint), \
                    mock.patch.object(cross, 'query', query), \
                    mock.patch.object(sys, 'argv', self.BASE + extra + ['--output', str(output)]), \
                    mock.patch('sys.stdout', io.StringIO()):
                code = cross.main()
            result = json.loads(output.read_text())
        return code, result, trace, run

    def mac_rows(self, kind):
        if kind == 'permanent':
            return self.mac_table(self.peer_row(self.PEER_ADDR, state='P', expire='permanent'))
        if kind == 'learned':
            return self.mac_table(self.peer_row(self.PEER_ADDR))
        return self.mac_table(self.placeholder())

    def linux_rows(self, kind):
        if kind == 'permanent':
            return self.linux_row(self.MAC_ADDR, state='PERMANENT')
        if kind == 'learned':
            return self.linux_row(self.MAC_ADDR, state='REACHABLE')
        return f'{self.MAC_GID} dev {self.PEER_IFACE} FAILED\n'

    def states(self, result, key):
        return next(entry[key] for entry in result['log'] if key in entry)

    def has_key(self, result, key):
        return any(key in entry for entry in result['log'])

    def test_auto_require_gates_the_forward_command_on_the_rts_proof(self):
        code, result, trace, run = self.run_native(
            ['--ndp-state', 'auto', '--require-neighbors', 'learned', 'permanent'],
            self.mac_rows('learned'), self.linux_rows('permanent'))
        self.assertEqual(code, 0)
        self.assertTrue(result['test_passed'], result['errors'])
        self.assertEqual(result['required_neighbors'], ['learned', 'permanent'])
        self.assertEqual(self.states(result, 'neighbors_before_qp'), ['learned', 'permanent'])
        self.assertEqual(self.states(result, 'neighbors_after_rts'), ['learned', 'permanent'])
        ready = [i for i, e in enumerate(trace) if e[1] == 'line' and e[2] == 'READY']
        self.assertEqual(len(ready), 2)
        checkers = [i for i, e in enumerate(trace) if e[1] == 'query' and e[2] == self.CHECKER]
        self.assertEqual(len(checkers), 2, 'preflight binding plus exactly one RTS binding')
        self.assertGreater(checkers[1], max(ready), 'the RTS binding starts only after both READY lines')
        initiate = [i for i, e in enumerate(trace) if e[1] == 'send' and e[2].startswith('INITIATE ')]
        self.assertEqual(len(initiate), 1)
        last_query = max(i for i, e in enumerate(trace) if e[1] == 'query')
        self.assertGreater(initiate[0], last_query, 'the release command follows the finished recheck')
        self.assertEqual(self.pings(run), 0, 'the wired pass never probes')

    def test_learned_control_is_rechecked_at_rts(self):
        code, result, trace, _run = self.run_native(['--ndp-state', 'learned'],
                                                    self.mac_rows('learned'), self.linux_rows('learned'))
        self.assertEqual(code, 0)
        self.assertTrue(result['test_passed'], result['errors'])
        self.assertEqual(self.states(result, 'neighbors_after_rts'), ['learned', 'learned'])
        self.assertEqual(sum(1 for e in trace if e[1] == 'query' and e[2] == self.CHECKER), 2)

    def test_permanent_default_never_rechecks_at_rts(self):
        code, result, trace, _run = self.run_native([], self.mac_rows('permanent'), self.linux_rows('permanent'))
        self.assertEqual(code, 0)
        self.assertTrue(result['test_passed'], result['errors'])
        self.assertFalse(self.has_key(result, 'neighbors_after_rts'),
                         'the shipped permanent default keeps today\'s single pre-connect check')
        self.assertEqual(sum(1 for e in trace if e[1] == 'query' and e[2] == self.CHECKER), 1)
        self.assertEqual([e[3] for e in trace if e[1] == 'line' and e[2] == 'READY'], [30, 30],
                         'without an RTS gate the READY wait keeps its own flat timeout')

    def test_static_row_lost_at_rts_stops_before_the_first_payload(self):
        code, result, trace, _run = self.run_native(
            ['--ndp-state', 'auto', '--require-neighbors', 'permanent', 'permanent'],
            [self.mac_rows('permanent'), self.mac_rows('missing')], self.linux_rows('permanent'))
        self.assertEqual(code, 1)
        self.assertFalse(result['test_passed'])
        self.assertTrue(any('Expected Mac/Linux neighbors' in error for error in result['errors']), result['errors'])
        self.assertTrue(self.has_key(result, 'neighbors_before_qp'))
        self.assertFalse(self.has_key(result, 'neighbors_after_rts'), 'the failed recheck records no release')
        self.assertEqual([e for e in trace if e[1] == 'send' and e[2].startswith('INITIATE ')], [],
                         'a static row lost at RTS must stop the pair before any payload command')

    def test_both_ready_lines_must_arrive_before_the_recheck(self):
        code, result, trace, _run = self.run_native(
            ['--ndp-state', 'learned'], self.mac_rows('learned'), self.linux_rows('learned'),
            {'mac': self.OK_MAC, 'spark': [self.PEER_DESC, 'QP-ERROR']})
        self.assertEqual(code, 1)
        self.assertIn('Both native QPs must reach RTS', result['errors'])
        self.assertEqual(sum(1 for e in trace if e[1] == 'query' and e[2] == self.CHECKER), 1,
                         'the RTS binding must not start while an endpoint is still not at RTS')
        self.assertFalse(self.has_key(result, 'neighbors_after_rts'))

    def test_require_pairing_is_rejected_before_any_connection(self):
        with mock.patch('sys.stderr', io.StringIO()) as err:
            with self.assertRaises(SystemExit) as ctx:
                self.run_native(['--ndp-state', 'learned', '--require-neighbors', 'learned', 'learned'],
                                self.mac_rows('learned'), self.linux_rows('learned'))
        self.assertEqual(ctx.exception.code, 2)
        self.assertIn('--require-neighbors requires --ndp-state auto', err.getvalue())


if __name__ == '__main__':
    unittest.main()
