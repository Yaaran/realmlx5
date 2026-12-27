# realmlx5-dr

rdma-core's mlx5 software steering engine (`mlx5dv_dr`) for macOS, on top of the realmlx5 DevX shim.
It lets a process own flow tables on a ConnectX port and write their entries itself, which is what
DPDK's mlx5 flow engine needs for groups, priorities, header rewriting and encapsulation.

Status: the engine's sources compile unchanged on macOS against `compat/`; `src/os/` backs them with the
shim in `../devx`. It has been run on one ConnectX-5 Ex only (the hairpin tool below and DPDK's flow engine).

The engine is rdma-core's, used under its OpenIB.org BSD license; see `PROVENANCE` and `licenses/`.

## realmlx5 hairpin

`build/realmlx5 hairpin` forwards inside the card without DPDK, as a Linux
`tc` redirect between two mlx5 ports does: frames that arrive on one port
and match are sent out of a port by the card, the host never seeing them,
for as long as the program runs.

    realmlx5 hairpin en15 en14 --vlan 100 --pop-vlan --set-dst-mac 4c:bb:47:00:00:01 --set-src-mac ec:0d:9a:00:00:02 --stats 5

Matches: `--all`, `--vlan`, `--dst-mac`, `--src-mac`, `--ethertype`, `--ipv4`,
`--ipv6`, `--udp-dst`, `--tcp-dst`. Actions before the frame leaves:
`--set-dst-mac`, `--set-src-mac`, `--pop-vlan`. It needs an account that may
open the port and a driver that lets a process make hairpin queues. Checked
on one ConnectX-5 Ex: 1000 of 1000 frames on one port and from one port to
the other, with the addresses rewritten, and the same with frames tagged
VLAN 100 matched and untagged; `--ipv6` and `--all` have not been run. On a switched network a frame sent out
unchanged comes back and goes round: rewrite the addresses.
