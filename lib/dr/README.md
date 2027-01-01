# realmlx5-dr

rdma-core's mlx5 software steering engine (`mlx5dv_dr`) for macOS, on top of the realmlx5 DevX shim.
It lets a process own flow tables on a ConnectX port and write their entries itself, which is what
DPDK's mlx5 flow engine needs for groups, priorities, header rewriting and encapsulation.

Status: the engine's sources compile on macOS against `compat/` with one condition changed (`PROVENANCE`);
`src/os/` backs them with the shim in `../devx`. It has been run on one ConnectX-5 Ex only (the hairpin tool
below and DPDK's flow engine).

## Cards with steering format 1 and later

A ConnectX-5 has steering format 0. ConnectX-6 Dx reports format 1, ConnectX-7 format 2 and ConnectX-8
format 3; the engine's code for them (`dr_ste_v1.c` to `dr_ste_v3.c`, `dr_ptrn.c`, `dr_arg.c`) is rdma-core's
and is built in, and the engine chooses by what the card reports. None of it has been run on a card here:
offline tests only (`tests/test_os.c`, a stand-in for the driver).

On these cards the engine keeps a header rewrite in two parts where the card has argument objects: the
pattern, in a third kind of steering memory, and the values, in an argument object (a general object of type
0x23). `src/os/os.c` asks the driver for one block of pattern memory when the engine first asks what the card
can do, and gives it back:

- with a driver that hands pattern memory out (`RMX_ICM_PATTERN`), the engine is told what the card said;
- with an older driver, or a device without that memory, the engine is told the card has no argument objects.
  It then writes each rewrite whole into the rewrite memory, as on a ConnectX-5 and as rdma-core did on these
  cards before it had patterns. `REALMLX5_DR_NO_PATTERN=1` chooses this without asking.

`REALMLX5_DR_DEBUG=1` prints which it was, and every command firmware or the driver refused. Memory for
encapsulation headers, which newer firmware reports, is not handed out: the engine is told there is none and
makes a packet reformat context for each header, as on a card without it. DPDK's hardware steering
(`dv_flow_en=2`) is another engine and is not here.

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
