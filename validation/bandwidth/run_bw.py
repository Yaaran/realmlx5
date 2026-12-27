#!/usr/bin/env python3
"""Cross-host sustained-bandwidth sweep for validation/bandwidth/realmlx5_bw.c.

SSH carries the control protocol and results only: the two realmlx5-bw processes
exchange "BW_MSG" lines through this relay, and the payload moves over the
RDMA link. Requires a loaded native CX5 provider (or --mac-platform linux,
where the first host is a second Linux RDMA host on stock rdma-core),
configured link-local addresses and usable neighbors on both spare QSFP
interfaces. Mac Ethernet can resolve neighbors on demand. Every host, path, interface and
device is an explicit argument, so no private lab value is built in.
"""
import argparse
import datetime
from functools import partial
import hashlib
import importlib.util
import ipaddress
import itertools
import json
import os
from pathlib import Path
import re
import selectors
import shlex
import signal
import subprocess
import sys
import time

_source = Path(__file__).resolve().parents[2] / 'validation/runners/native_cross_host.py'
_spec = importlib.util.spec_from_file_location('native_cross_host', _source)
cross = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(cross)

SSH = cross.SSH
DEFAULT_SSH = SSH.copy()
OPS = ('write', 'read', 'send')
INITIATORS = ('mac', 'peer')
CSV_PREFIX = ['initiator', 'round', 'mode_confirmed']


class CleanupSignals:
    """Turn external termination into the same cleanup path as interruption."""

    SIGNALS = (signal.SIGTERM, signal.SIGHUP)

    def install(self):
        self.previous = {signum: signal.getsignal(signum) for signum in self.SIGNALS}
        for signum in self.SIGNALS:
            signal.signal(signum, self._interrupt)

    def restore(self):
        for signum, handler in self.previous.items():
            signal.signal(signum, handler)

    @staticmethod
    def _interrupt(signum, _frame):
        raise KeyboardInterrupt(signal.Signals(signum).name)


def parse_list(text, kind, allowed=None, low=None, high=None):
    items = [item.strip() for item in text.split(',') if item.strip()]
    if not items:
        raise argparse.ArgumentTypeError(f'empty {kind} list')
    values = []
    for item in items:
        if allowed is not None:
            if item not in allowed:
                raise argparse.ArgumentTypeError(f'{kind} must be one of {",".join(allowed)}')
            values.append(item)
            continue
        if not re.fullmatch(r'[0-9]+', item):
            raise argparse.ArgumentTypeError(f'{kind} values must be decimal integers')
        value = int(item)
        if (low is not None and value < low) or (high is not None and value > high):
            raise argparse.ArgumentTypeError(f'{kind} value {value} outside {low}..{high}')
        values.append(value)
    if len(set(values)) != len(values):
        raise argparse.ArgumentTypeError(f'duplicate {kind} value')
    return values


def sweep(ops, sizes, depths, qps, cq_modes, initiators, rounds):
    """Every configuration for both initiators, once per round. Odd rounds run
    the reversed order so drift affects each configuration from both ends."""
    configs = [dict(initiator=initiator, op=op, bytes=size, depth=depth, qps=q, cq_per_qp=cq)
               for op, size, depth, q, cq, initiator in itertools.product(ops, sizes, depths, qps, cq_modes, initiators)]
    plan = []
    for round_index in range(rounds):
        ordered = configs if round_index % 2 == 0 else list(reversed(configs))
        plan.extend(dict(config, round=round_index) for config in ordered)
    return plan


def config_name(config):
    return (f"{config['initiator']}-{config['op']}-b{config['bytes']}-d{config['depth']}-q{config['qps']}-"
            f"{'cqpq' if config['cq_per_qp'] else 'cq1'}")


def program_arguments(config, role, device, gid_index, args, side=''):
    argv = ['--role', role, '--device', device, '--gid-index', str(gid_index),
            '--op', config['op'], '--bytes', str(config['bytes']), '--depth', str(config['depth']),
            '--qps', str(config['qps']), '--total', str(args.total), '--repeats', '1',
            '--warmup', str(args.warmup), '--mtu', str(args.mtu), '--finish', args.finish,
            '--timeout', str(args.timeout), '--verify-bytes', str(args.verify_bytes)]
    if getattr(args, 'signal_every', 1) != 1:
        argv += ['--signal-every', str(args.signal_every)]
    if getattr(args, 'srq', 'none') in ('both', side):
        argv.append('--srq')
    if getattr(args, 'events', 'none') in ('both', side):
        argv.append('--events')
    if config['cq_per_qp']:
        argv.append('--cq-per-qp')
    if getattr(args, 'payload', None):
        source = (role == 'responder') if config['op'] == 'read' else (role == 'initiator')
        argv += ['--payload', args.payload] if source else ['--dump', args.dump]
    return argv


def build_commands(args, config):
    """Return the exact (mac_command, peer_command) argument vectors that run
    on each host; the initiator role follows config['initiator']."""
    mac_role = 'initiator' if config['initiator'] == 'mac' else 'responder'
    peer_role = 'responder' if mac_role == 'initiator' else 'initiator'
    if getattr(args, 'mac_platform', 'macos') == 'linux':
        mac = [args.mac_bw]
    else:
        mac = ['env', 'IBV_DRIVERS=' + args.mac_provider[:-len('-rdmav34.so')],
               'REALMLX5_CQ_MAP=' + args.mac_cq_map, 'REALMLX5_USER_POST=' + args.mac_user_post,
               'REALMLX5_USER_BF=' + args.mac_user_bf, args.mac_bw]
    mac += program_arguments(config, mac_role, args.mac_device, args.mac_gid_index, args, 'mac')
    peer = [args.peer_bw] + program_arguments(config, peer_role, args.peer_device, args.peer_gid_index, args, 'peer')
    return mac, peer


def ssh_line(host, command):
    return shlex.join(SSH + [host, shlex.join(command)])


def descriptor(payload, ipv4_mapped=False, derived=True):
    """Validate an ENDPOINT payload; returns (fields, mac_address). With
    ipv4_mapped (Linux pairs only) a ::ffff:a.b.c.d RoCE v2 GID is also
    accepted; its mac_address is None because ARP, not the GID, supplies it.
    macOS chooses its own link-local address, so a Mac endpoint is parsed with
    derived=False: its interface, not its GID, supplies the MAC."""
    words = payload.split()
    if not words or words[0] != 'ENDPOINT':
        raise ValueError('Missing bandwidth endpoint')
    fields = {}
    for word in words[1:]:
        key, sep, value = word.partition('=')
        if not sep or not re.fullmatch(r'[a-z_]+', key) or key in fields:
            raise ValueError('Malformed endpoint field')
        fields[key] = value
    required = ['v', 'nonce', 'role', 'op', 'bytes', 'depth', 'qps', 'cqpq', 'cqe', 'total', 'mtu',
                'imm_recv', 'rd', 'psn', 'rkey', 'addr', 'length', 'gid', 'qpn']
    if any(key not in fields for key in required):
        raise ValueError('Incomplete endpoint')
    numbers = {key: fields[key] for key in required if key not in ('role', 'op', 'gid', 'qpn')}
    if any(not re.fullmatch(r'[0-9]+', value) for value in numbers.values()):
        raise ValueError('Non-numeric endpoint field')
    numbers = {key: int(value) for key, value in numbers.items()}
    qpns = fields['qpn'].split(',')
    if (numbers['v'] not in (1, 3) or fields['role'] not in ('initiator', 'responder') or fields['op'] not in OPS or
            not 0 < numbers['rkey'] <= 0xffffffff or not 0 < numbers['length'] <= 1 << 40 or
            not 0 < numbers['addr'] <= (1 << 64) - numbers['length'] or not 1 <= numbers['qps'] <= 8 or
            len(qpns) != numbers['qps'] or numbers['psn'] > 0xffffff or
            any(not re.fullmatch(r'[0-9]+', q) or not 0 < int(q) <= 0xffffff for q in qpns)):
        raise ValueError('Invalid endpoint bounds')
    gid = ipaddress.IPv6Address(fields['gid'])
    if '%' in fields['gid']:
        raise ValueError('Expected an unscoped endpoint GID')
    if ipv4_mapped and gid.ipv4_mapped is not None:
        ipv4 = gid.ipv4_mapped
        if ipv4.is_multicast or ipv4.is_unspecified or ipv4.is_loopback or ipv4.is_reserved:
            raise ValueError('Expected a unicast IPv4-mapped GID')
        return fields, None
    raw = gid.packed
    if not derived and gid.is_link_local:
        return fields, None
    if not gid.is_link_local or raw[11:13] != b'\xff\xfe':
        raise ValueError('Expected a MAC-derived link-local GID')
    mac = ':'.join(f'{x:02x}' for x in bytes([raw[8] ^ 2]) + raw[9:11] + raw[13:16])
    return fields, mac


def mac_mode_markers(stderr, cq_map, user_post, user_bf, cqs, qps):
    """Confirm the provider ran the requested Mac mode for every CQ and QP.
    Raises ValueError when a mode was requested but not uniquely confirmed."""
    lines = stderr.splitlines()
    # A mapping covers its whole queue: whole 16 KiB pages, more for a deep one.
    def whole_pages(line):
        return re.sub(r' bytes=([1-9][0-9]*)\b',
                      lambda m: ' bytes=16384' if int(m.group(1)) % 16384 == 0 else m.group(0), line)
    observers = [whole_pages(line) for line in lines if line.startswith('REALMLX5_CQ_OBSERVER ')]
    if cq_map not in cross.OBSERVER_MARKERS or observers != [cross.OBSERVER_MARKERS[cq_map]] * cqs:
        raise ValueError('CQ observer mode was not confirmed for every CQ: ' + repr(observers))
    if any(line.startswith('REALMLX5_CQ_CONSUME retired') for line in lines):
        raise ValueError('userspace completion reporting was retired during the run')
    posts = [line for line in lines if 'REALMLX5_USER_POST' in line]
    if user_post == '0':
        if posts:
            raise ValueError('Unexpected userspace posting in the kernel-posting arm')
    else:
        queues = [line for line in posts
                  if re.fullmatch(r'REALMLX5_USER_POST qp=[1-9][0-9]* queue_mapped=1 bytes=16384', whole_pages(line))]
        if posts.count('REALMLX5_USER_POST enabled=1 uar_bytes=16384') != 1 or len(queues) != qps or len(posts) != qps + 1:
            raise ValueError('Userspace posting was requested but not confirmed for every QP')
    bfs = [line for line in lines if 'REALMLX5_USER_BF' in line]
    if user_bf == '0':
        if bfs:
            raise ValueError('Unexpected userspace BlueFlame in an arm without it')
        return
    bytes_, store = cross.BF_ARMS[user_bf]
    queues = []
    for line in bfs:
        match = re.fullmatch(r'REALMLX5_USER_BF qp=([1-9][0-9]*) bank_bytes=([0-9]+) bytes=([0-9]+) store=(neon|scalar|doorbell)', line)
        if not match:
            continue
        bank = int(match.group(2))
        if (bank not in (128, 256, 512, 1024) or int(match.group(3)) != bytes_ or match.group(4) != store or
                (store != 'doorbell' and bank < bytes_)):
            continue
        queues.append(line)
    if bfs.count(f'REALMLX5_USER_BF mode={user_bf} uar_wc=1') != 1 or len(queues) != qps or len(bfs) != qps + 1:
        raise ValueError('Userspace BlueFlame arm was requested but not confirmed for every QP: ' + repr(bfs))


def linux_mode_markers(stderr):
    """A Linux first host runs stock rdma-core: no realmlx5 provider mode exists
    to confirm, so any realmlx5 provider marker means the wrong provider loaded."""
    markers = [line for line in stderr.splitlines() if line.startswith('REALMLX5_')]
    if markers:
        raise ValueError('Unexpected realmlx5 provider markers on a Linux host: ' + repr(markers))


def check_linux_gid(run, host, device, gid_index, interface):
    base = f'/sys/class/infiniband/{device}/ports/1/gid_attrs'
    return (run(host, ['cat', f'{base}/types/{gid_index}']) == 'RoCE v2' and
            run(host, ['cat', f'{base}/ndevs/{gid_index}']) == interface)


def linux_has_neighbour(run, host, gid, interface, address):
    output = run(host, ['ip', '-6', 'neigh', 'show', 'to', gid, 'dev', interface])
    try:
        return cross.linux_neighbor_state(output, gid, interface, address) is not None
    except (RuntimeError, ValueError):
        return False


ARP_STATES = ('REACHABLE', 'STALE', 'DELAY', 'PROBE', 'PERMANENT')


def linux_has_ipv4_neighbour(run, host, ipv4, interface):
    """IPv4-mapped GIDs use ARP. iproute2 may omit the filtered device."""
    output = run(host, ['ip', '-4', 'neigh', 'show', 'to', ipv4, 'dev', interface])
    rows = [line.split() for line in output.splitlines() if line.strip()]
    if len(rows) != 1 or rows[0][0] != ipv4:
        return False
    fields = rows[0][1:]
    if fields[:2] == ['dev', interface]:
        fields = fields[2:]
    if len(fields) != 3 or fields[0] != 'lladdr' or fields[2] not in ARP_STATES:
        return False
    if not re.fullmatch(r'[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}', fields[1]):
        return False
    mac = cross.mac_octets(fields[1])
    return any(mac) and not mac[0] & 1


class Relay:
    """Drives one benchmark pair: forwards BW_MSG payloads, collects rows."""

    def __init__(self, endpoints, log, deadline, on_endpoints, *, connect_deadline=None, on_ready=None):
        self.endpoints, self.log, self.deadline, self.on_endpoints = endpoints, log, deadline, on_endpoints
        self.connect_deadline = deadline if connect_deadline is None else min(connect_deadline, deadline)
        self.on_ready = on_ready
        self.ready = {}
        self.header = None
        self.rows = {endpoint: [] for endpoint in endpoints}
        self.errors = []
        self.done = set()
        self.exited = set()
        self.held = {}
        self.results = []

    def other(self, endpoint):
        return self.endpoints[1] if endpoint is self.endpoints[0] else self.endpoints[0]

    def handle(self, endpoint, text):
        self.log.append({'host': endpoint.host, 'response': text})
        if text.startswith('BW_MSG '):
            payload = text[len('BW_MSG '):]
            if payload.startswith('ENDPOINT '):
                if time.monotonic() >= self.connect_deadline:
                    raise RuntimeError('Endpoint discovery deadline expired')
                if endpoint in self.held:
                    raise RuntimeError('Duplicate bandwidth endpoint')
                self.held[endpoint] = payload
                if len(self.held) == 2:
                    self.on_endpoints(self.held)
                    if time.monotonic() >= self.connect_deadline:
                        raise RuntimeError('Endpoint discovery deadline expired')
                    for source, held in list(self.held.items()):
                        self.other(source).send(held)
                return
            if self.on_ready is not None:
                # Both programs emit READY at RTS and block on the matching
                # reply. Hold both until the passive readback succeeds.
                if payload.startswith('READY '):
                    if len(self.held) != 2 or endpoint in self.ready:
                        raise RuntimeError('Unexpected bandwidth READY')
                    if time.monotonic() >= self.connect_deadline:
                        raise RuntimeError('Endpoint discovery deadline expired')
                    self.ready[endpoint] = payload
                    if len(self.ready) == 2:
                        self.on_ready()
                        if time.monotonic() >= self.connect_deadline:
                            raise RuntimeError('Endpoint discovery deadline expired')
                        for source, held in self.ready.items():
                            self.other(source).send(held)
                    return
                if len(self.ready) < 2 and (len(self.held) != 2 or endpoint in self.ready or
                                            not payload.startswith('RTR ')):
                    raise RuntimeError('Unexpected message before learned neighbor verification')
            self.other(endpoint).send(payload)
            if payload.startswith('CONFIRMED v=3 '):
                # Protocol v3 finishes its proof exchange with CONFIRMED. Both
                # endpoints then wait for EOF from the relay before exiting.
                for peer in self.endpoints:
                    try:
                        peer.process.stdin.close()
                    except (OSError, ValueError):
                        pass
        elif text.startswith('BW_CSV_HEADER '):
            header = text[len('BW_CSV_HEADER '):]
            if self.header not in (None, header):
                raise RuntimeError('Endpoints disagree on the CSV header')
            self.header = header
        elif text.startswith('BW_CSV '):
            self.rows[endpoint].append(text[len('BW_CSV '):])
        elif text.startswith(('BW_RESULT ','BW_CLAMP ','BW_FINISH ','BW_PAYLOAD ','BW_DUMP ')):
            self.results.append(f'{endpoint.host}: {text}')
            print(f'{endpoint.host}: {text}', flush=True)
        elif text.startswith('BW_ERROR '):
            self.errors.append(f'{endpoint.host}: {text}')
            print(f'{endpoint.host}: {text}', flush=True)
        elif text.startswith('BW_DONE '):
            self.done.add(endpoint)
            print(f'{endpoint.host}: {text}', flush=True)

    def run(self):
        with selectors.DefaultSelector() as selector:
            for endpoint in self.endpoints:
                selector.register(endpoint.process.stdout, selectors.EVENT_READ, endpoint)
            while len(self.done | self.exited) < 2:
                connecting = len(self.held) < 2 or (self.on_ready is not None and len(self.ready) < 2)
                remaining = (self.connect_deadline if connecting else self.deadline) - time.monotonic()
                if remaining <= 0:
                    raise RuntimeError('Endpoint discovery deadline expired' if connecting else 'benchmark pair timeout')
                for key, _ in selector.select(min(remaining, 1.0)):
                    endpoint = key.data
                    data = os.read(endpoint.process.stdout.fileno(), 65536)
                    if not data:
                        selector.unregister(endpoint.process.stdout)
                        self.exited.add(endpoint)
                        continue
                    endpoint.pending += data
                    if len(endpoint.pending) > 1 << 20:
                        raise RuntimeError('Endpoint output exceeds protocol limit')
                    while b'\n' in endpoint.pending:
                        line, endpoint.pending = endpoint.pending.split(b'\n', 1)
                        self.handle(endpoint, line.decode(errors='replace').strip())
                if self.errors and len(self.done | self.exited) < 2:
                    # A failed side cannot recover; let the other see EOF.
                    for endpoint in self.endpoints:
                        if endpoint not in self.exited:
                            try:
                                endpoint.process.stdin.close()
                            except (OSError, ValueError):
                                pass


def sha256_file(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def remote_sha256(run, host, path, linux):
    output = run(host, ['sha256sum', path] if linux else ['shasum', '-a', '256', path])
    digest = output.split()[0] if output.split() else ''
    if not re.fullmatch(r'[0-9a-f]{64}', digest):
        raise RuntimeError(f'{host}: cannot hash {path}')
    return digest


def selected_endpoints(args):
    """Bind a CLI-selected link across a sweep, even when device names are reused."""
    selected = ((args.expected_mac_gid, args.expected_mac_address),
                (args.expected_peer_gid, args.expected_peer_address))
    if all(gid is None and mac is None for gid, mac in selected):
        return None
    if args.mac_platform != 'macos' or any(not gid or not mac for gid, mac in selected):
        raise ValueError('Provide both expected MAC addresses and GIDs for a Mac/Linux link')
    result = []
    for (value, address), derived in zip(selected, (False, True)):
        mac = cross.mac_octets(address)
        gid = ipaddress.IPv6Address(value)
        eui = bytes([mac[0] ^ 2]) + mac[1:3] + b'\xff\xfe' + mac[3:]
        if ('%' in value or not any(mac) or mac[0] & 1 or gid.packed[:8] != b'\xfe\x80' + bytes(6) or
                (derived and gid.packed[8:] != eui)):
            raise ValueError('Expected a link-local Mac GID and a MAC-derived link-local peer GID')
        result.append((gid, mac))
    if result[0] == result[1]:
        raise ValueError('Expected distinct endpoints')
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name in ['mac-host', 'peer-host', 'mac-bw', 'peer-bw',
                 'mac-interface', 'peer-interface', 'mac-device', 'peer-device']:
        parser.add_argument('--' + name, required=True)
    parser.add_argument('--mac-platform', choices=['macos', 'linux'], default='macos',
                        help='first host OS; linux runs stock rdma-core with no realmlx5 provider or checker')
    parser.add_argument('--mac-provider', help='required with --mac-platform macos')
    parser.add_argument('--ssh-config', type=Path, help='same SSH configuration used to discover both hosts')
    for name in ('mac-address', 'mac-gid', 'peer-address', 'peer-gid'):
        parser.add_argument('--expected-' + name, help='selected hardware identity; supply all four values together')
    parser.add_argument('--mac-checker', help='required with --mac-platform macos')
    parser.add_argument('--mac-gid-index', type=int, help='default on macos: the first link-local address of the interface; required on linux')
    parser.add_argument('--peer-gid-index', type=int, help='default 1 on macos; required on linux')
    parser.add_argument('--ndp-state', choices=['permanent', 'auto', 'learned'],
                        help='Mac only: permanent (default), scoped discovery on demand, or learned-only proof')
    parser.add_argument('--require-neighbors', nargs=2, choices=['learned', 'permanent'], metavar=('MAC', 'LINUX'),
                        help='with auto, require these states before connecting and at RTS; static entries must exist')
    parser.add_argument('--ops', type=lambda t: parse_list(t, 'op', allowed=OPS), default=list(OPS))
    parser.add_argument('--sizes', type=lambda t: parse_list(t, 'size', low=4096, high=16 << 20),
                        default=[4096, 65536, 1 << 20, 16 << 20], help='bytes per request, 4096..16777216')
    parser.add_argument('--depths', type=lambda t: parse_list(t, 'depth', low=1, high=1023), default=[1, 16])
    parser.add_argument('--qps', type=lambda t: parse_list(t, 'qps', low=1, high=8), default=[1])
    parser.add_argument('--cq-modes', type=lambda t: parse_list(t, 'cq mode', allowed=('shared', 'per-qp')), default=['shared'])
    parser.add_argument('--initiators', type=lambda t: parse_list(t, 'initiator', allowed=INITIATORS), default=list(INITIATORS))
    parser.add_argument('--total', type=int, default=64 << 20, help='bytes per trial')
    parser.add_argument('--repeats', type=int, default=3, help='rounds; each round runs every configuration once')
    parser.add_argument('--warmup', type=int, default=1, help='unmeasured trials before each measured trial')
    parser.add_argument('--mtu', type=int, choices=[1024, 2048, 4096], default=1024)
    parser.add_argument('--finish', choices=['auto', 'flag', 'imm'], default='auto')
    parser.add_argument('--srq', choices=['none', 'mac', 'peer', 'both'], default='none',
                        help='SEND only: which end takes its receives from one shared receive queue')
    parser.add_argument('--events', choices=['none', 'mac', 'peer', 'both'], default='none',
                        help='which end sleeps on a completion channel when its queues are empty')
    parser.add_argument('--signal-every', type=int, default=1,
                        help='ask for one completion per this many data requests (1: every request)')
    parser.add_argument('--timeout', type=int, default=30, help='seconds per trial phase inside realmlx5-bw')
    parser.add_argument('--verify-bytes', type=int, default=4 << 20)
    parser.add_argument('--mac-cq-map', choices=['0', '1', '2'], default='0')
    parser.add_argument('--mac-user-post', choices=['0', '1'], default='0')
    parser.add_argument('--mac-user-bf', choices=['0', '64', '128', '64s', 'db'], default='0')
    parser.add_argument('--payload', help='source-host file for one bounded resident transfer (READ source is responder)')
    parser.add_argument('--dump', help='new receiver-host file; written only after full CRC64 verification')
    parser.add_argument('--output', type=Path, required=True, help='new directory for CSVs, logs and the manifest')
    parser.add_argument('--dry-run', action='store_true', help='print every command line; no SSH, no output directory')
    args = parser.parse_args(argv)
    SSH[:] = DEFAULT_SSH
    try:
        expected = selected_endpoints(args)
    except ValueError as error:
        parser.error(str(error))
    if expected:
        SSH[0] = '/usr/bin/ssh'
    if args.ssh_config is not None:
        if not args.ssh_config.is_file():
            parser.error('SSH configuration must be a file')
        SSH[1:1] = ['-F', str(args.ssh_config.resolve())]
    linux = args.mac_platform == 'linux'
    if linux:
        if args.ndp_state is not None:
            parser.error('--ndp-state applies only to --mac-platform macos')
        if args.mac_provider or args.mac_checker:
            parser.error('--mac-provider and --mac-checker apply only to --mac-platform macos')
        if (args.mac_cq_map, args.mac_user_post, args.mac_user_bf) != ('0', '0', '0'):
            parser.error('--mac-cq-map, --mac-user-post and --mac-user-bf require --mac-platform macos')
    elif not (args.mac_provider and args.mac_checker):
        parser.error('--mac-platform macos requires --mac-provider and --mac-checker')
    elif args.ndp_state is None:
        args.ndp_state = 'permanent'
    if args.require_neighbors and args.ndp_state != 'auto':
        parser.error('--require-neighbors requires --ndp-state auto')
    verify_at_rts = args.ndp_state in ('auto', 'learned')
    if linux and (args.mac_gid_index is None or args.peer_gid_index is None):
        parser.error('--mac-platform linux requires --mac-gid-index and --peer-gid-index: pick the RoCE v2 entry '
                     'whose GID is ::ffff:<port IPv4> (or the link-local RoCE v2 entry)')
    if args.peer_gid_index is None:
        args.peer_gid_index = 1
    if args.mac_user_post == '1' and args.mac_cq_map != '2':
        parser.error('--mac-user-post 1 requires --mac-cq-map 2')
    if args.mac_user_bf != '0' and args.mac_user_post != '1':
        parser.error('--mac-user-bf requires --mac-user-post 1')
    for value in [args.mac_interface, args.peer_interface, args.mac_device, args.peer_device]:
        if not re.fullmatch(r'[A-Za-z0-9_.:-]{1,64}', value):
            parser.error('Invalid interface/device identifier')
    if not linux and (not args.mac_provider.startswith('/') or not args.mac_provider.endswith('-rdmav34.so')):
        parser.error('Use the absolute path to librealmlx5-rdmav34.so')
    if not (0 <= (args.mac_gid_index or 0) <= 255 and 0 <= args.peer_gid_index <= 255):
        parser.error('Invalid GID index')
    if args.total < max(args.sizes) or args.repeats < 1 or args.warmup < 0 or args.timeout < 1 or args.verify_bytes < 8:
        parser.error('total must cover the largest request; repeats >= 1; warmup >= 0; timeout >= 1')
    if bool(args.payload) != bool(args.dump):
        parser.error('--payload and --dump must be supplied together')
    if args.payload and (args.ops not in (['write'], ['read']) or args.qps != [1] or
                         len(args.sizes) != 1 or len(args.depths) != 1 or len(args.initiators) != 1 or
                         len(args.cq_modes) != 1 or args.repeats != 1 or args.warmup != 0):
        parser.error('payload mode requires one WRITE or READ configuration, one QP, one repeat and no warmup')
    if args.output.exists():
        parser.error(f'refusing to overwrite existing output directory {args.output}')
    cq_modes = [1 if mode == 'per-qp' else 0 for mode in args.cq_modes]
    plan = sweep(args.ops, args.sizes, args.depths, args.qps, cq_modes, args.initiators, args.repeats)

    if args.dry_run:
        if args.mac_gid_index is None:
            print('# the Mac GID index is looked up at run time; 0 stands in for it here', file=sys.stderr)
            args.mac_gid_index = 0
        print(f'# dry run: {len(plan)} benchmark pairs, output {args.output} (not created)')
        for item in plan:
            mac, peer = build_commands(args, item)
            print(f"# round {item['round']} {config_name(item)}")
            print(ssh_line(args.mac_host, mac))
            print(ssh_line(args.peer_host, peer))
        return 0

    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / 'logs').mkdir()
    manifest = {'started': datetime.datetime.now(datetime.timezone.utc).isoformat(),
                'arguments': {k: (str(v) if isinstance(v, Path) else v) for k, v in vars(args).items()},
                'plan': [dict(item, name=config_name(item)) for item in plan],
                'runs': [], 'csv_sha256': {}, 'binaries': {}, 'errors': []}
    preflight_log = []

    run = partial(cross.query, preflight_log)

    def write_manifest():
        manifest['preflight'] = preflight_log
        manifest['finished'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
        (args.output / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')

    try:
        if linux:
            if not check_linux_gid(run, args.mac_host, args.mac_device, args.mac_gid_index, args.mac_interface):
                raise RuntimeError('Mac-side Linux GID is not RoCE v2 on the selected spare interface')
        else:
            checker = run(args.mac_host, [args.mac_checker, '--provider', args.mac_provider, '--require-gid'])
            args.mac_gid_index, _, mac_hardware = cross.select_mac_gid(
                run, args, checker, index=args.mac_gid_index, gid=expected[0][0] if expected else None)
            manifest['arguments']['mac_gid_index'] = args.mac_gid_index
        if not check_linux_gid(run, args.peer_host, args.peer_device, args.peer_gid_index, args.peer_interface):
            raise RuntimeError('Peer GID is not RoCE v2 on the selected spare interface')
        manifest['binaries'] = {
            'mac': {'path': args.mac_bw, 'sha256': remote_sha256(run, args.mac_host, args.mac_bw, linux=linux)},
            'peer': {'path': args.peer_bw, 'sha256': remote_sha256(run, args.peer_host, args.peer_bw, linux=True)}}
        if not linux:
            manifest['binaries']['mac_provider'] = {
                'path': args.mac_provider, 'sha256': remote_sha256(run, args.mac_host, args.mac_provider, linux=False)}
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        manifest['errors'].append(f'preflight: {error}')
        write_manifest()
        print(f'preflight failed: {error}', file=sys.stderr)
        return 1

    def check_endpoints(held):
        # Bind each descriptor to its process, including when SSH aliases coincide.
        local, mac_address = descriptor(held[mac], ipv4_mapped=linux, derived=linux)
        if not linux:
            mac_address = mac_hardware
        remote, peer_address = descriptor(held[peer], ipv4_mapped=linux)
        mac_gid, peer_gid = local['gid'], remote['gid']
        if expected and expected != [(ipaddress.IPv6Address(mac_gid), cross.mac_octets(mac_address)),
                                     (ipaddress.IPv6Address(peer_gid), cross.mac_octets(peer_address))]:
            raise RuntimeError('Bandwidth endpoint differs from the selected MAC or GID')
        lookup = partial(run, deadline=connect_deadline)
        if (mac_address is None) != (peer_address is None):
            raise RuntimeError('Endpoints must both use IPv4-mapped or both use link-local GIDs')
        if mac_address is None:
            mac_ipv4 = str(ipaddress.IPv6Address(mac_gid).ipv4_mapped)
            peer_ipv4 = str(ipaddress.IPv6Address(peer_gid).ipv4_mapped)
            if not linux_has_ipv4_neighbour(lookup, args.mac_host, peer_ipv4, args.mac_interface):
                raise RuntimeError(f'Mac-side Linux host has no ARP entry for {peer_ipv4}; ping it over the RDMA port first')
            if not linux_has_ipv4_neighbour(lookup, args.peer_host, mac_ipv4, args.peer_interface):
                raise RuntimeError(f'Linux peer has no ARP entry for {mac_ipv4}; ping it over the RDMA port first')
            return
        if linux:
            if not linux_has_neighbour(lookup, args.mac_host, peer_gid, args.mac_interface, peer_address):
                raise RuntimeError('Mac-side Linux host needs a usable IPv6 neighbor before QP connection')
            if not linux_has_neighbour(lookup, args.peer_host, mac_gid, args.peer_interface, mac_address):
                raise RuntimeError('Linux peer needs a usable IPv6 neighbor before QP connection')
        else:
            pair = (mac_gid, mac_address, peer_gid, peer_address)
            checker = cross.endpoint_bindings(lookup, args)
            record['neighbors_before_qp'] = cross.connection_neighbors(
                preflight_log, args, pair, checker, connect_deadline)
            record['link_local_endpoints'] = pair
            if verify_at_rts:
                record['mac_ifindex'] = cross.mac_gid_ifindex(checker, args.mac_device, mac_gid)

    def check_ready():
        record['neighbors_after_rts'] = cross.ready_neighbors(
            preflight_log, args, record['link_local_endpoints'], record['mac_ifindex'], connect_deadline)

    exit_code = 0
    cleanup_signals = CleanupSignals()
    cleanup_signals.install()
    try:
        for item in plan:
            name = config_name(item)
            mac_command, peer_command = build_commands(args, item)
            log, endpoints, errors, rows = [], [], [], {}
            record = {'name': name, 'round': item['round'], 'config': item, 'mac_command': mac_command,
                      'peer_command': peer_command, 'errors': errors, 'mode_confirmed': False}
            deadline = time.monotonic() + (args.warmup + 1) * args.timeout * 3 + 60
            print(f'=== round {item["round"]} {name}', flush=True)
            try:
                connect_deadline = time.monotonic() + args.timeout
                mac = cross.Endpoint(args.mac_host, mac_command, log)
                endpoints.append(mac)
                peer = cross.Endpoint(args.peer_host, peer_command, log)
                endpoints.append(peer)
                relay = Relay([mac, peer], log, deadline, check_endpoints, connect_deadline=connect_deadline,
                              on_ready=check_ready if verify_at_rts else None)
                relay.run()
                if len(relay.held) != 2 and not relay.errors:
                    raise RuntimeError('Missing bandwidth endpoint exchange')
                if verify_at_rts and not relay.errors and 'neighbors_after_rts' not in record:
                    raise RuntimeError('Missing neighbor verification at RTS')
                errors.extend(relay.errors)
                rows = {('mac' if endpoint is mac else 'peer'): relay.rows[endpoint] for endpoint in endpoints}
                header = relay.header
            except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as error:
                errors.append(str(error))
                header = None
            finally:
                stderr = ''
                for endpoint in endpoints:
                    first = len(log)
                    try:
                        code = endpoint.stop()
                        record[f'{"mac" if endpoint is mac else "peer"}_returncode'] = code
                        if code:
                            errors.append(f'{endpoint.host}: exit {code}')
                    except (OSError, cross.EndpointCleanupError, subprocess.SubprocessError) as error:
                        errors.append(f'{endpoint.host}: cleanup failed: {error}')
                    if endpoint is mac:
                        stderr = ''.join(entry.get('endpoint_stderr', '') for entry in log[first:])
            cqs = item['qps'] if item['cq_per_qp'] else 1
            try:
                if linux:
                    linux_mode_markers(stderr)
                else:
                    mac_mode_markers(stderr, args.mac_cq_map, args.mac_user_post, args.mac_user_bf, cqs, item['qps'])
                record['mode_confirmed'] = True
            except ValueError as error:
                errors.append(f'mac mode: {error}')
            log_path = args.output / 'logs' / f'{name}-r{item["round"]}.json'
            log_path.write_text(json.dumps({'record': record, 'log': log}, indent=2) + '\n')
            record['log'] = str(log_path)
            if header and any(rows.values()):
                csv_path = args.output / f'{name}.csv'
                new = not csv_path.exists()
                with csv_path.open('a') as handle:
                    if new:
                        handle.write(','.join(CSV_PREFIX) + ',' + header + '\n')
                    for side in ('mac', 'peer'):
                        for row in rows.get(side, []):
                            handle.write(f"{item['initiator']},{item['round']},{int(record['mode_confirmed'])},{row}\n")
                record['csv'] = str(csv_path)
            if errors:
                exit_code = 1
                print(f'--- {name} round {item["round"]} errors: {errors}', flush=True)
            manifest['runs'].append(record)
            if errors:
                break
    except KeyboardInterrupt as error:
        detail = str(error)
        manifest['errors'].append('interrupted' + (f': {detail}' if detail else ''))
        exit_code = 1
    finally:
        cleanup_signals.restore()
    for csv_path in sorted(args.output.glob('*.csv')):
        manifest['csv_sha256'][csv_path.name] = sha256_file(csv_path)
    write_manifest()
    print(json.dumps({'runs': len(manifest['runs']), 'failed': sum(1 for r in manifest['runs'] if r['errors']),
                      'csv_files': len(manifest['csv_sha256']), 'output': str(args.output)}))
    return exit_code


if __name__ == '__main__':
    raise SystemExit(main())
