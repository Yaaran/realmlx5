#!/usr/bin/env python3
"""Native Apple verbs <-> Linux verbs, with SSH for descriptors/results only.

Requires a loaded native CX5 provider and configured link-local addresses.
The Mac endpoint uses a link-local address its interface really has.
The address-only recipe uses permanent neighbors. Ethernet can resolve them
at connection time with --ndp-state auto. Neither mode writes a neighbor.
"""
import argparse
import csv
from functools import partial
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import selectors
import shlex
import subprocess
import time
import threading


SSH = ['ssh', '-o', 'BatchMode=yes', '-o', 'ConnectTimeout=8']


def query(log, host, command, *, deadline=None, target=None):
    """Use a shared deadline for all identity checks and probes during descriptor exchange."""
    timeout = 30 if deadline is None else min(30, deadline - time.monotonic())
    if timeout <= 0:
        raise RuntimeError('Endpoint discovery deadline expired')
    argv = command if host is None else SSH + [host, shlex.join(command)]
    result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    text = result.stdout
    if command == ['ndp', '-an']:
        # Keep only rows for this destination in the private run log.
        text = '\n'.join(line for line in text.splitlines() if neighbor_gid(line) == target)
    log.append({'host': host, 'command': command, 'returncode': result.returncode,
                'stdout': text, 'stderr': result.stderr})
    # A filtered echo can still populate NDP. Readback is mandatory either way.
    if result.returncode and (command[0], result.returncode) not in (('ping6', 2), ('ping', 1)):
        raise RuntimeError(f'{host}: {command[0]} failed: {text}{result.stderr}')
    return text.strip()


def neighbor_gid(line):
    fields = line.split()
    if fields:
        try:
            return ipaddress.IPv6Address(fields[0].partition('%')[0])
        except ValueError:
            pass
    return None


def mac_octets(value):
    """Accept six complete hexadecimal octets, padded or unpadded."""
    if not re.fullmatch(r'[0-9a-fA-F]{1,2}(?::[0-9a-fA-F]{1,2}){5}', value):
        raise ValueError('Malformed link-layer address')
    return bytes(int(octet, 16) for octet in value.split(':'))


def mac_neighbor_state(output, gid, interface, address, *, scoped=True):
    """Read one scoped Darwin cache record. None means unresolved, not a conflicting identity."""
    wanted = ipaddress.IPv6Address(gid)
    rows = []
    for line in output.splitlines():
        if neighbor_gid(line) != wanted:
            continue
        fields = line.split()
        zone = fields[0].partition('%')[2]
        if zone != interface and (len(fields) < 3 or fields[2] != interface):
            continue
        if len(fields) < 5 or fields[2] != interface or (zone != interface and (scoped or zone)):
            raise RuntimeError('Inconsistent Mac neighbor scope or row')
        rows.append(fields)
    if not rows:
        return None
    if len(rows) != 1:
        raise RuntimeError('Ambiguous Mac neighbor')
    _, mac, _, expiry, state, *flags = rows[0]
    if mac == '(incomplete)':
        # Darwin prints a literal N (no state), not a lifetime or a probe
        # count, in the state column of a newly cloned "expired N" row.
        if (state in ('N', 'I') and (expiry == 'expired' or re.fullmatch(r'(?:[0-9]+[dhms])+', expiry))
                and all(f.isdigit() for f in flags)):
            return None
        raise RuntimeError('Invalid incomplete Mac neighbor')
    if mac_octets(mac) != mac_octets(address):
        raise RuntimeError('Mac neighbor MAC differs from the selected peer')
    if state.upper() not in ('R', 'S', 'D', 'P') or any(not f.isdigit() for f in flags):
        raise RuntimeError('Unusable Mac neighbor state')
    if expiry.lower() == 'permanent':
        return 'permanent'
    # A row whose lifetime ran out keeps its address until the stack looks
    # again (seen on the first run after a restart): not resolved yet.
    if expiry.lower() == 'expired':
        return None
    if not re.fullmatch(r'(?:[0-9]+[dhms])+', expiry):
        raise RuntimeError('Invalid Mac neighbor lifetime')
    return 'learned'


def ndp_has_neighbor(output, gid, interface, address, mode='permanent'):
    """Compatibility predicate for callers with single-interface or scoped output."""
    try:
        return mode in ('permanent', 'learned') and mac_neighbor_state(
            output, gid, interface, address, scoped=False) == mode
    except (RuntimeError, ValueError):
        return False


def linux_neighbor_state(output, gid, interface, address):
    """Parse `ip -6 neigh show to GID dev IF`; iproute2 can omit the filtered device."""
    rows = [line.split() for line in output.splitlines() if line.strip()]
    if not rows:
        return None
    if len(rows) != 1 or ipaddress.IPv6Address(rows[0][0]) != ipaddress.IPv6Address(gid):
        raise RuntimeError('Ambiguous or wrong Linux neighbor')
    fields = rows[0][1:]
    if fields[:2] == ['dev', interface]:
        fields = fields[2:]
    if fields in (['INCOMPLETE'], ['FAILED']):
        return None
    if len(fields) != 3 or fields[0].lower() != 'lladdr' or mac_octets(fields[1]) != mac_octets(address):
        raise RuntimeError('Linux neighbor differs from the selected interface or MAC')
    if fields[2] == 'PERMANENT':
        return 'permanent'
    if fields[2] not in ('REACHABLE', 'STALE', 'DELAY', 'PROBE'):
        raise RuntimeError('Unusable Linux neighbor state')
    return 'learned'


def endpoint_bindings(run, args):
    """Collect current port evidence for one Mac/Linux connection."""
    checker = run(args.mac_host, [args.mac_checker, '--provider', args.mac_provider, '--require-gid'])
    port = getattr(args, 'peer_port', 1)
    base = f'/sys/class/infiniband/{args.peer_device}/ports/{port}/gid_attrs'
    if (run(args.peer_host, ['cat', f'{base}/types/{args.peer_gid_index}']) != 'RoCE v2' or
            run(args.peer_host, ['cat', f'{base}/ndevs/{args.peer_gid_index}']) != args.peer_interface):
        raise RuntimeError('Peer GID is not RoCE v2 on the selected interface')
    return checker


def verify_peer_gid(run, args, gid):
    port = getattr(args, 'peer_port', 1)
    path = f'/sys/class/infiniband/{args.peer_device}/ports/{port}/gids/{args.peer_gid_index}'
    if ipaddress.IPv6Address(run(args.peer_host, ['cat', path])) != ipaddress.IPv6Address(gid):
        raise RuntimeError('Peer endpoint GID differs from the selected RoCE port')


def mac_gids(checker, device):
    """The live RoCE v2 entries {GID: (index, ifindex)} of one active card in cx5-native-check output.

    The part numbers are those of realmlx5_supported_device (driver/abi/cx5_device.h) and of
    their virtual functions (the even numbers between)."""
    lines = checker.splitlines()
    selected = [i for i, line in enumerate(lines) if line.startswith('device=' + device + ' ')]
    if len(selected) != 1:
        raise RuntimeError('Expected one selected Mac verbs device')
    i = selected[0]
    if (i + 2 >= len(lines) or
            not re.fullmatch(r'device=\S+ vendor=0x15b3 part=0x10(?:1[3-9a-f]|21) ports=1 cx5=1', lines[i]) or
            lines[i + 1] != 'port=1 state=4 physical=5 link_layer=2'):
        raise RuntimeError('Selected Mac device is not an active supported card')
    entries = {}
    for line in lines[i + 2:]:
        if not line.startswith('gid_index='):
            break
        match = re.fullmatch(r'gid_index=([0-9]{1,3}) error=0 address=(\S+) type=2 ifindex=([1-9][0-9]*)', line)
        if match:
            entries.setdefault(ipaddress.IPv6Address(match[2]), (int(match[1]), int(match[3])))
    return entries


def mac_gid_ifindex(checker, device, gid):
    """Bind this endpoint to a live entry of the active CX5, whatever its index."""
    entry = mac_gids(checker, device).get(ipaddress.IPv6Address(gid))
    if entry is None:
        raise RuntimeError('Mac endpoint differs from the selected RoCE v2 GID')
    return entry[1]


UNUSABLE = {'tentative', 'optimistic', 'duplicated', 'detached', 'deprecated'}


def select_mac_gid(run, args, checker, *, index=None, gid=None):
    """Choose a link-local address that macOS has on the interface and the card
    lists as a GID. Returns (index, GID, hardware address). Entry numbers can
    move when addresses change, so look one up for each connection."""
    interface = args.mac_interface
    rows = [line.split() for line in run(args.mac_host, ['ifconfig', interface]).splitlines()]
    ether = [row[1] for row in rows if len(row) == 2 and row[0] == 'ether']
    if len(ether) != 1:
        raise RuntimeError('Mac interface has no single hardware address')
    owned = {ipaddress.IPv6Address(row[1].partition('%')[0]) for row in rows
             if row[:1] == ['inet6'] and len(row) >= 4 and row[1].endswith('%' + interface)
             and row[2:4] == ['prefixlen', '64'] and not set(row) & UNUSABLE}
    choices = sorted((entry[0], address) for address, entry in mac_gids(checker, args.mac_device).items()
                     if address in owned and address.is_link_local and
                     index in (None, entry[0]) and gid in (None, address))
    if not choices:
        raise RuntimeError(f'No selected link-local address of {interface} is a live RoCE v2 GID')
    return choices[0][0], str(choices[0][1]), ':'.join(f'{x:02x}' for x in mac_octets(ether[0]))


def ensure_neighbors(run, args, mac_gid, mac_address, peer_gid, peer_address, *, after=False, checker=None,
                     deadline=None):
    """Bind the two descriptors to the actual ports before handing addresses to verbs."""
    mi, pi = args.mac_interface, args.peer_interface
    mode = args.ndp_state
    required = getattr(args, 'require_neighbors', None)
    # An aggregate's RDMA device is the first port's and takes its addresses from the bond.
    aggregate = getattr(args, 'mac_aggregate', False)
    if mode not in ('auto', 'learned', 'permanent') or (args.mac_device != 'rdma_' + mi and not aggregate):
        raise RuntimeError('Invalid neighbor policy or Mac RDMA interface')
    if required is not None and (mode != 'auto' or len(required) != 2 or
                                 any(s not in ('permanent', 'learned') for s in required)):
        raise RuntimeError('Expected Mac and Linux neighbor states for automatic discovery')
    # macOS chooses its own link-local address; the interface readback below
    # binds it to the hardware address. The Linux GID must be MAC-derived.
    for gid, address, derived in ((mac_gid, mac_address, False), (peer_gid, peer_address, True)):
        mac = mac_octets(address)
        eui = bytes([mac[0] ^ 2]) + mac[1:3] + b'\xff\xfe' + mac[3:]
        packed = b'' if '%' in gid else ipaddress.IPv6Address(gid).packed
        if (not any(mac) or mac[0] & 1 or packed[:8] != b'\xfe\x80' + bytes(6) or not any(packed[8:]) or
                (derived and packed[8:] != eui)):
            raise RuntimeError('Expected an unscoped MAC-derived link-local GID' if derived else
                               'Expected an unscoped link-local GID')
    if mac_octets(mac_address) == mac_octets(peer_address):
        raise RuntimeError('Same local and remote MAC')
    mac_gid = str(ipaddress.IPv6Address(mac_gid))
    peer_gid = str(ipaddress.IPv6Address(peer_gid))
    config = [line.split() for line in run(args.mac_host, ['ifconfig', mi]).splitlines()]
    addresses = [row[1] for row in config if len(row) == 2 and row[0] == 'ether']
    matches = [row for row in config if row[:2] == ['inet6', mac_gid + '%' + mi]]
    flags = re.fullmatch(r'flags=[0-9a-fA-F]+<([^>]+)>', config[0][1]) if config and len(config[0]) > 1 else None
    if (not flags or config[0][0] != mi + ':' or not {'UP', 'RUNNING'} <= set(flags[1].split(',')) or
            len(addresses) != 1 or mac_octets(addresses[0]) != mac_octets(mac_address) or
            len(matches) != 1 or matches[0][2:4] != ['prefixlen', '64'] or
            set(matches[0]) & (UNUSABLE - {'deprecated'})):
        raise RuntimeError('Mac descriptor does not match the active local address')
    if checker is not None:
        index = mac_gid_ifindex(checker, args.mac_device, mac_gid)
        scopes = [value for key, value in zip(matches[0], matches[0][1:]) if key == 'scopeid']
        if not aggregate and (len(scopes) != 1 or int(scopes[0], 0) != index):
            raise RuntimeError('Mac GID ifindex differs from the local address scope')
    peer_mac = run(args.peer_host, ['cat', f'/sys/class/net/{pi}/address'])
    if mac_octets(peer_mac.strip()) != mac_octets(peer_address):
        raise RuntimeError('Peer descriptor does not match the Linux interface')

    def read_pair():
        # A per-address lookup exits nonzero on an empty Darwin cache.
        local = run(args.mac_host, ['ndp', '-an'])
        remote = run(args.peer_host, ['ip', '-6', 'neigh', 'show', 'to', mac_gid, 'dev', pi])
        states = (mac_neighbor_state(local, peer_gid, mi, peer_address),
                  linux_neighbor_state(remote, mac_gid, pi, mac_address))
        # A qualification run can require an existing static reciprocal.
        # Do not probe through its loss or accept a static entry as learned.
        if required is not None:
            for actual, expected in zip(states, required):
                if actual != expected and not (expected == 'learned' and actual is None):
                    raise RuntimeError(f'Expected Mac/Linux neighbors {required}; observed {states}')
        return states

    states = read_pair()
    if mode == 'auto' and not after:
        if states[0] is None:
            run(args.mac_host, ['ping6', '-n', '-c', '1', '-B', mi, peer_gid + '%' + mi])
            states = read_pair()
        if states[1] is None:
            run(args.peer_host, ['ping', '-6', '-n', '-c', '1', '-W', '2', '-I', pi, mac_gid + '%' + pi])
            states = read_pair()
        # A cache update can trail the echo process. Only repeat passive
        # reads, within the original endpoint budget; never retry a probe.
        if deadline is not None:
            for delay in (0.10, 0.25):
                if None not in states:
                    break
                if time.monotonic() + delay >= deadline:
                    raise RuntimeError('Endpoint discovery deadline expired')
                time.sleep(delay)
                states = read_pair()
    # Learned-only qualification lets the QP connection itself drive discovery.
    # It never pre-warms the cache and cannot pass on a permanent mapping.
    if mode == 'learned' and not after and 'permanent' not in states:
        return states
    if None in states or (mode != 'auto' and states != (mode, mode)):
        raise RuntimeError(f'Expected {mode} neighbors; Mac/Linux states: {states}')
    return states


def connection_neighbors(log, args, pair, checker, deadline, *, after=False):
    run = partial(query, log, deadline=deadline, target=ipaddress.IPv6Address(pair[2]))
    verify_peer_gid(run, args, pair[2])
    states = ensure_neighbors(run, args, *pair, after=after, checker=checker, deadline=deadline)
    if time.monotonic() >= deadline:
        raise RuntimeError('Endpoint discovery deadline expired')
    return states


def ready_neighbors(log, args, pair, ifindex, deadline):
    """Recheck the same connection at RTS, without probing or extending its budget."""
    checker = endpoint_bindings(partial(query, log, deadline=deadline), args)
    if mac_gid_ifindex(checker, args.mac_device, pair[0]) != ifindex:
        raise RuntimeError('Mac GID interface changed during QP connection')
    return connection_neighbors(log, args, pair, checker, deadline, after=True)


class EndpointCleanupError(RuntimeError):
    """An endpoint survived every permitted bounded cleanup step."""


class Endpoint:
    STDERR_LIMIT = 1024 * 1024

    def __init__(self, host, command, log):
        self.host, self.log, self.pending = host, log, b''
        self.process = subprocess.Popen(
            SSH + [host, shlex.join(command)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)

        self.stderr_data = bytearray()
        self.stderr_overflow = False
        self.stderr_error = None
        self.stderr_stop = threading.Event()
        os.set_blocking(self.process.stderr.fileno(), False)
        self.stderr_thread = threading.Thread(target=self._drain_stderr, daemon=True)
        self.stderr_thread.start()

    def _drain_stderr(self):
        # Drain throughout descriptor exchange and peer work, not just shutdown:
        # a full diagnostic pipe must never stop an endpoint before its reply.
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(self.process.stderr, selectors.EVENT_READ)
                while True:
                    events = selector.select(0.1)
                    if not events:
                        if self.stderr_stop.is_set():
                            return
                        continue
                    try:
                        data = os.read(self.process.stderr.fileno(), 4096)
                    except BlockingIOError:
                        continue
                    if not data:
                        return
                    available = self.STDERR_LIMIT - len(self.stderr_data)
                    self.stderr_data.extend(data[:available])
                    self.stderr_overflow |= len(data) > available
        except (OSError, ValueError) as error:
            self.stderr_error = str(error)

    def line(self, timeout=30):
        deadline = time.monotonic() + timeout
        with selectors.DefaultSelector() as selector:
            selector.register(self.process.stdout, selectors.EVENT_READ)
            while b'\n' not in self.pending:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not selector.select(remaining):
                    raise RuntimeError(f'{self.host}: response timeout')
                data = os.read(self.process.stdout.fileno(), 4096)
                if not data:
                    raise RuntimeError(f'{self.host}: endpoint exited before a complete response')
                self.pending += data
                if len(self.pending) > 65536:
                    raise RuntimeError('Endpoint line exceeds protocol limit')
        line, self.pending = self.pending.split(b'\n', 1)
        text = line.decode().strip()
        self.log.append({'host': self.host, 'response': text})
        print(f'{self.host}: {text}', flush=True)
        return text

    def send(self, text):
        self.process.stdin.write((text+'\n').encode())
        self.process.stdin.flush()

    def stop(self):
        cleanup_error = None
        try:
            self.process.stdin.close()
        except BrokenPipeError:
            pass
        try:
            code = self.process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                cleanup_error = EndpointCleanupError(
                    f'{self.host}: endpoint pid {self.process.pid} survived stdin close, '
                    '15s wait, SIGTERM, and 5s wait')
            code = -1
        # Preserve CQ/posting diagnostics even when the endpoint returned a
        # well-formed failure response before exiting.
        self.stderr_stop.set()
        self.stderr_thread.join(timeout=2)
        if self.stderr_thread.is_alive() or self.stderr_error or self.stderr_overflow:
            self.log.append({'host': self.host, 'stderr_capture_error':
                             self.stderr_error or ('limit exceeded' if self.stderr_overflow else 'reader did not stop')})
            code = -1
        stderr = bytes(self.stderr_data).decode(errors='replace')
        if not self.stderr_thread.is_alive():
            self.process.stderr.close()
        self.process.stdout.close()
        if stderr:
            self.log.append({'host': self.host, 'endpoint_stderr': stderr})
            print(f'{self.host}: {stderr.strip()}', flush=True)
        if cleanup_error is not None:
            raise cleanup_error
        return code


OBSERVER_MARKERS = {
    '0': 'REALMLX5_CQ_OBSERVER mapped=0 reason=disabled',
    '1': 'REALMLX5_CQ_OBSERVER mapped=1 bytes=16384 readonly=1',
    '2': 'REALMLX5_CQ_OBSERVER mapped=1 bytes=16384 readonly=1 consume=user',
}


def observer_marker(log, host, requested):
    # This protocol creates exactly one Mac CQ. Reject fallback, a missing or
    # duplicate marker, and contradictory modes instead of relabelling a run.
    # In consume mode the provider must also never have retired the CQ back to
    # kernel polling, or the run measured a different mechanism than claimed.
    lines = [line for entry in log if entry.get('host') == host
             for line in entry.get('endpoint_stderr', '').splitlines()]
    markers = [line for line in lines if line.startswith('REALMLX5_CQ_OBSERVER ')]
    if requested not in OBSERVER_MARKERS or markers != [OBSERVER_MARKERS[requested]]:
        raise ValueError('CQ observer mode was not uniquely confirmed by the provider: '
                         + repr(markers))
    retired = [line for line in lines if line.startswith('REALMLX5_CQ_CONSUME retired')]
    if retired:
        raise ValueError('userspace completion reporting was retired during the run: ' + repr(retired))
    return requested in ('1', '2')


def user_post_marker(log, host, requested):
    lines = [line for item in log if item.get('host') == host
             for line in item.get('endpoint_stderr', '').splitlines()
             if 'REALMLX5_USER_POST' in line]
    if requested == '0':
        if lines:
            raise ValueError('Unexpected userspace posting in the kernel-posting arm')
        return False
    enabled = 'REALMLX5_USER_POST enabled=1 uar_bytes=16384'
    # The queue's mapping is whole 16 KiB pages; how many follows from the
    # send queue's size, which is the provider's to choose.
    queues = [line for line in lines
              for found in [re.fullmatch(r'REALMLX5_USER_POST qp=[1-9][0-9]* queue_mapped=1 bytes=([1-9][0-9]*)', line)]
              if found and int(found.group(1)) % 16384 == 0]
    # This runner opens one context and one QP. Fallback, duplicate markers,
    # or success reported by the other host cannot certify this test arm.
    if lines.count(enabled) != 1 or len(queues) != 1 or len(lines) != 2:
        raise ValueError('Userspace posting was requested but not uniquely confirmed')
    return True


BF_ARMS = {'64': (64, 'neon'), '128': (128, 'scalar'), '64s': (64, 'scalar'), 'db': (0, 'doorbell')}


def user_bf_marker(log, host, requested):
    lines = [line for item in log if item.get('host') == host
             for line in item.get('endpoint_stderr', '').splitlines()
             if 'REALMLX5_USER_BF' in line]
    if requested == '0':
        if lines:
            raise ValueError('Unexpected userspace BlueFlame in an arm without it')
        return False
    if requested not in BF_ARMS:
        raise ValueError('Unknown userspace BlueFlame arm')
    bytes_, store = BF_ARMS[requested]
    context = f'REALMLX5_USER_BF mode={requested} uar_wc=1'
    queues = []
    for line in lines:
        match = re.fullmatch(r'REALMLX5_USER_BF qp=([1-9][0-9]*) bank_bytes=([0-9]+) bytes=([0-9]+) store=(neon|scalar|doorbell)', line)
        if not match:
            continue
        bank = int(match.group(2))
        # The kernel publishes a bank only for a write-combined page; a push
        # arm needs a bank at least as large as its write, a doorbell arm none.
        if (bank not in (128, 256, 512, 1024) or int(match.group(3)) != bytes_ or match.group(4) != store or
                (store != 'doorbell' and bank < bytes_)):
            continue
        queues.append(line)
    # One context, one QP: the write-combined page and the exact arm must be
    # confirmed exactly once each, with no fallback or foreign line.
    if lines.count(context) != 1 or len(queues) != 1 or len(lines) != 2:
        raise ValueError('Userspace BlueFlame arm was requested but not uniquely confirmed: ' + repr(lines))
    return True


def descriptor(line, derived=True):
    """Parse one endpoint. A Linux GID also supplies its MAC; a Mac GID need not."""
    words = line.split()
    if len(words) != 7 or words[0] != 'ENDPOINT' or not all(re.fullmatch('[0-9]{1,20}', w) for w in words[1:6]):
        raise ValueError('Missing native verbs endpoint')
    qpn, psn, rkey, address, length = map(int, words[1:6])
    gid = ipaddress.IPv6Address(words[6])
    if not (0 < qpn <= 0xffffff and 0 <= psn <= 0xffffff and 0 < rkey <= 0xffffffff
            and 0 < address < (1 << 64)-length and length == 16384 and gid.is_link_local):
        raise ValueError('Invalid native verbs endpoint bounds')
    raw = gid.packed
    if '%' in words[6]:
        raise ValueError('Expected an unscoped link-local GID')
    if not derived:
        return words[1:], None
    if raw[11:13] != b'\xff\xfe':
        raise ValueError('Expected a MAC-derived link-local GID')
    mac = ':'.join(f'{x:02x}' for x in bytes([raw[8]^2])+raw[9:11]+raw[13:16])
    return words[1:], mac


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['mac-host', 'peer-host', 'mac-client', 'peer-client', 'mac-provider',
                 'mac-checker', 'mac-interface', 'peer-interface', 'mac-device', 'peer-device']:
        parser.add_argument('--'+name, required=True)
    parser.add_argument('--mac-aggregate', action='store_true',
                        help='the Mac RDMA device is an aggregate: its addresses are those of --mac-interface, a bond')
    parser.add_argument('--mac-gid-index', type=int,
                        help='Mac GID entry; by default the first link-local address of the interface')
    parser.add_argument('--peer-gid-index', type=int, default=1)
    parser.add_argument('--reverse-only', action='store_true',
                        help='Isolate Linux peer WRITE/READ while the native Mac application waits idle')
    parser.add_argument('--mac-latency', action='store_true',
                        help='After Mac WRITE/READ pass, time 1000 Mac WRITEs and READs each')
    parser.add_argument('--peer-latency', action='store_true',
                        help='After both directions pass, time 1000 Linux peer WRITEs and READs each')
    parser.add_argument('--mac-qos', choices=['inherit', 'initiated', 'interactive'], default='inherit',
                        help='Request a QoS class only for the Mac benchmark thread')
    parser.add_argument('--mac-profile', action='store_true',
                        help='Add post/wait durations and poll counts to the Mac CSV; adds one timestamp per sample')
    parser.add_argument('--payload-bytes', type=int, choices=[1024,4096], default=4096)
    parser.add_argument('--mac-cq-map', choices=['0','1','2'], default='0',
                        help='Enable candidate CQ observation; requires an explicit successful mapping marker')
    parser.add_argument('--mac-user-post', choices=['0','1'], default='0',
                        help='Require direct userspace posting; mode 1 requires --mac-cq-map 2')
    parser.add_argument('--mac-user-bf', choices=['0','64','128','64s','db'], default='0',
                        help='Require a userspace BlueFlame arm (write-combined UAR page); requires --mac-user-post 1')
    parser.add_argument('--path-mtu', type=int, choices=[1024,4096], default=1024)
    parser.add_argument('--ndp-state', choices=['permanent', 'auto', 'learned'], default='permanent',
                        help='address-only static entries (default), scoped discovery on demand, or learned-only proof')
    parser.add_argument('--require-neighbors', nargs=2, choices=['learned', 'permanent'], metavar=('MAC', 'LINUX'),
                        help='with auto, require these states before connecting and at RTS; static entries must exist')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.require_neighbors and args.ndp_state != 'auto':
        parser.error('--require-neighbors requires --ndp-state auto')
    if args.mac_user_post == '1' and args.mac_cq_map != '2':
        parser.error('--mac-user-post 1 requires --mac-cq-map 2')
    if args.mac_user_bf != '0' and args.mac_user_post != '1':
        parser.error('--mac-user-bf requires --mac-user-post 1')
    if (args.peer_latency or args.mac_latency) and args.reverse_only:
        parser.error('Latency measurement requires the full bidirectional test')
    if args.mac_profile and not args.mac_latency:
        parser.error('Mac profiling requires --mac-latency')
    for value in [args.mac_interface, args.peer_interface, args.mac_device, args.peer_device]:
        if not re.fullmatch(r'[A-Za-z0-9_.:-]{1,64}', value):
            parser.error('Invalid interface/device identifier')
    if not args.mac_provider.startswith('/') or not args.mac_provider.endswith('-rdmav34.so'):
        parser.error('Use the absolute path to librealmlx5-rdmav34.so')
    if not 0 <= args.peer_gid_index <= 255 or not 0 <= (args.mac_gid_index or 0) <= 255:
        parser.error('Invalid GID index')
    log, endpoints, errors = [], [], []
    passed = False

    run = partial(query, log)

    def capture_latency(endpoint, host, label):
        for operation in ['write', 'read']:
            if not endpoint.line().startswith('LATENCY op='+operation+' '):
                raise RuntimeError('Missing peer latency summary')
        trace = endpoint.line()
        if not re.fullmatch(r'LATENCY_TRACE /tmp/realmlx5-cx5-latency-[A-Za-z0-9]+', trace):
            raise RuntimeError('Invalid peer latency trace path')
        contents = run(host, ['cat', trace.split()[1]])+'\n'
        rows = list(csv.DictReader(io.StringIO(contents)))
        if len(rows) != 2000:
            raise RuntimeError('Incomplete peer latency trace')
        for index, row in enumerate(rows):
            operation = 'write' if index < 1000 else 'read'
            if (row.get('operation') != operation or row.get('bytes') != str(args.payload_bytes) or
                    row.get('sample') != str(index % 1000) or
                    not row.get('completion_ns', '').isdigit() or int(row['completion_ns']) <= 0):
                raise RuntimeError('Malformed peer latency sample')
            if label == 'mac' and args.mac_profile:
                if (not all(row.get(k, '').isdigit() for k in ['post_ns', 'completion_wait_ns', 'poll_calls']) or
                        int(row['post_ns']) + int(row['completion_wait_ns']) != int(row['completion_ns']) or
                        int(row['poll_calls']) < 1):
                    raise RuntimeError('Malformed Mac timing decomposition')
        destination = args.output.with_suffix('.'+label+'-latency.csv')
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(contents)
        log.append({'latency_trace': str(destination),
                    'sha256': hashlib.sha256(contents.encode()).hexdigest(),
                    'measurement': label+' submission-to-local-CQ completion; qd=1; 100 warmup per operation; not one-way time'})

    try:
        # A physical ACTIVE port can still have no usable Apple GID cache entry.
        deadline = time.monotonic() + 30
        preflight = partial(run, deadline=deadline)
        checker = endpoint_bindings(preflight, args)
        mac_index, mac_gid, mac_address = select_mac_gid(preflight, args, checker, index=args.mac_gid_index)
        log.append({'mac_gid': {'index': mac_index, 'address': mac_gid}})
        mac = Endpoint(args.mac_host, ['env', 'IBV_DRIVERS='+args.mac_provider[:-len('-rdmav34.so')],
                                      'REALMLX5_PAYLOAD_BYTES='+str(args.payload_bytes),
                                      'REALMLX5_PATH_MTU='+str(args.path_mtu),
                                      'REALMLX5_QOS='+args.mac_qos,
                                      'REALMLX5_CQ_MAP='+args.mac_cq_map,
                                      'REALMLX5_USER_POST='+args.mac_user_post,
                                      'REALMLX5_USER_BF='+args.mac_user_bf,
                                      'REALMLX5_LATENCY_PROFILE='+('1' if args.mac_profile else '0'),
                                      args.mac_client, args.mac_device, str(mac_index),
                                      'responder' if args.reverse_only else 'initiator'], log)
        endpoints.append(mac)
        spark = Endpoint(args.peer_host, ['env', 'REALMLX5_PAYLOAD_BYTES='+str(args.payload_bytes),
                                         'REALMLX5_PATH_MTU='+str(args.path_mtu),
                                         args.peer_client, args.peer_device, str(args.peer_gid_index)], log)
        endpoints.append(spark)
        local, _ = descriptor(mac.line(deadline - time.monotonic()), derived=False)
        if ipaddress.IPv6Address(local[5]) != ipaddress.IPv6Address(mac_gid):
            raise RuntimeError('Mac GID entry changed while the endpoint started')
        remote, spark_address = descriptor(spark.line(deadline - time.monotonic()))
        pair = (local[5], mac_address, remote[5], spark_address)
        log.append({'neighbors_before_qp': connection_neighbors(log, args, pair, checker, deadline)})
        verify_at_rts = args.ndp_state in ('auto', 'learned')
        if verify_at_rts:
            ifindex = mac_gid_ifindex(checker, args.mac_device, pair[0])
        mac.send(' '.join([remote[0], remote[1], remote[5]]))
        spark.send(' '.join([local[0], local[1], local[5]]))
        for endpoint in (mac, spark):
            if endpoint.line(deadline - time.monotonic() if verify_at_rts else 30) != 'READY':
                raise RuntimeError('Both native QPs must reach RTS')
        if verify_at_rts:
            log.append({'neighbors_after_rts': ready_neighbors(log, args, pair, ifindex, deadline)})
        if not args.reverse_only:
            mac.send(('INITIATEBENCH ' if args.mac_latency else 'INITIATE ')+' '.join(remote[2:5]))
            if mac.line() != f'NATIVE_FORWARD write=1 read=1 verified={args.payload_bytes}':
                # Diagnose actual delivery independently of a Mac CQ failure;
                # a matching remote buffer never turns this into a pass.
                spark.send('VERIFY')
                spark.line()
                raise RuntimeError('Native Mac-initiated WRITE/READ failed')
            if args.mac_latency:
                capture_latency(mac, args.mac_host, 'mac')
        mode = 'REVERSE' if args.reverse_only else 'ROUNDTRIPBENCH' if args.peer_latency else 'ROUNDTRIP'
        spark.send(mode+' '+' '.join(local[2:5]))
        expected_forward = 0 if args.reverse_only else args.payload_bytes
        if spark.line() != f'PEER_RESULT forward={expected_forward} write=1 read=1 reverse={args.payload_bytes}':
            raise RuntimeError('Linux peer-initiated WRITE/READ or payload verification failed')
        if args.peer_latency:
            capture_latency(spark, args.peer_host, 'spark')
        mac.send('CHECKREVERSE')
        if mac.line() != f'NATIVE_REVERSE verified={args.payload_bytes}':
            raise RuntimeError('Mac did not observe the Linux peer payload')
        passed = True
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
        errors.append(str(error))
    finally:
        mac_diagnostics = []
        for endpoint in endpoints:
            first = len(log)
            try:
                code = endpoint.stop()
                if code:
                    errors.append(f'{endpoint.host}: endpoint cleanup exit {code}')
            except (OSError, EndpointCleanupError, subprocess.SubprocessError) as error:
                errors.append(f'{endpoint.host}: cleanup failed: {error}')
            # Each stop appends that process's captured stderr. SSH aliases
            # alone do not identify the process that produced a mode marker.
            if endpoint is mac:
                mac_diagnostics = log[first:]
        observed_mapping = False
        confirmed_marker = None
        confirmed_user_post = False
        confirmed_user_bf = False
        try:
            observed_mapping = observer_marker(mac_diagnostics, args.mac_host, args.mac_cq_map)
            confirmed_marker = OBSERVER_MARKERS[args.mac_cq_map]
            confirmed_user_post = user_post_marker(mac_diagnostics, args.mac_host, args.mac_user_post)
            confirmed_user_bf = user_bf_marker(mac_diagnostics, args.mac_host, args.mac_user_bf)
        except ValueError as error:
            errors.append(str(error))
        result = {'native_verbs': True, 'ndp_state': args.ndp_state, 'required_neighbors': args.require_neighbors,
                  'payload_bytes_each_operation': args.payload_bytes,
                  'path_mtu_bytes': args.path_mtu, 'mac_cq_map_requested': args.mac_cq_map,
                  'mac_cq_mapping_observed': observed_mapping,
                  'mac_cq_observer_marker': confirmed_marker,
                  'mac_user_post_requested': args.mac_user_post,
                  'mac_user_post_confirmed': confirmed_user_post,
                  'mac_user_bf_requested': args.mac_user_bf,
                  'mac_user_bf_confirmed': confirmed_user_bf,
                  'mac_qos_request': args.mac_qos, 'mac_latency_profile': args.mac_profile,
                  'operations': (['spark_write', 'spark_read'] if args.reverse_only else
                                 ['mac_write', 'mac_read', 'spark_write', 'spark_read']),
                  'test_passed': passed and not errors, 'errors': errors, 'log': log}
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(result, indent=2)+'\n')
        print(json.dumps({k: v for k, v in result.items() if k != 'log'}))
    return 0 if result['test_passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
