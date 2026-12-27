#!/usr/bin/env python3
"""CLI adapter: verify the selected Ethernet endpoints with the native runner's NDP policy."""
import argparse
from functools import partial
import json
from pathlib import Path
import re
import subprocess
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
import native_cross_host as cross


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mac = parser.add_mutually_exclusive_group(required=True)
    mac.add_argument('--mac-host')
    mac.add_argument('--local', action='store_true')
    parser.add_argument('--ssh-config')
    parser.add_argument('--budget-ms', type=int, default=30000)
    parser.add_argument('--ready-ifindex', type=int,
                        help='after both READY messages, recheck this Mac ifindex without probing')
    for key in ('peer-host', 'mac-checker', 'mac-provider', 'mac-interface', 'peer-interface',
                'mac-device', 'peer-device', 'mac-gid', 'peer-gid', 'mac-address', 'peer-address'):
        parser.add_argument('--' + key, required=True)
    parser.add_argument('--peer-port', type=int, required=True)
    parser.add_argument('--peer-gid-index', type=int, required=True)
    args = parser.parse_args()
    args.ndp_state = 'auto'
    for host in (args.mac_host, args.peer_host):
        if host is not None and (not host or host.startswith('-') or re.search(r'\s', host)):
            parser.error('Invalid host')
    if (not 1 <= args.budget_ms <= 30000 or not 1 <= args.peer_port <= 255 or not 0 <= args.peer_gid_index <= 255 or
            (args.ready_ifindex is not None and not 1 <= args.ready_ifindex <= 0xffffffff) or
            not re.fullmatch(r'(mcrdma|en)[0-9]{1,3}', args.mac_interface) or
            not all(re.fullmatch(r'[a-zA-Z0-9_][a-zA-Z0-9_.:-]{0,63}', s)
                    for s in (args.peer_interface, args.peer_device)) or
            not all(Path(p).is_absolute() for p in (args.mac_checker, args.mac_provider))):
        parser.error('Invalid Ethernet endpoint')
    cross.SSH[0] = '/usr/bin/ssh'
    if args.ssh_config:
        cross.SSH[1:1] = ['-F', args.ssh_config]
    log = []
    deadline = time.monotonic() + min(25, args.budget_ms / 1000)
    pair = args.mac_gid, args.mac_address, args.peer_gid, args.peer_address
    ifindex = args.ready_ifindex
    if ifindex is None:
        checker = cross.endpoint_bindings(partial(cross.query, log, deadline=deadline), args)
        ifindex = cross.mac_gid_ifindex(checker, args.mac_device, args.mac_gid)
        if not 1 <= ifindex <= 0xffffffff:
            raise RuntimeError('Invalid Mac GID interface index')
        states = cross.connection_neighbors(log, args, pair, checker, deadline)
    else:
        states = cross.ready_neighbors(log, args, pair, ifindex, deadline)
    print(json.dumps(dict(states=states, ifindex=ifindex, afterRts=args.ready_ifindex is not None)))


if __name__ == '__main__':
    try:
        main()
    except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as error:
        raise SystemExit(str(error))
