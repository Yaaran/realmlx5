# realmlx5

realmlx5 started from the [MCDMA](https://github.com/ashhart/MCDMA) driver by Ash Hart, which gave it the core of its RDMA support (MCDMA's commit c07ca4e was the starting point). It is under the same Apache-2.0 license. See [NOTICE](NOTICE) and [PROVENANCE.md](PROVENANCE.md).

realmlx5 is a native macOS driver for Mellanox ConnectX cards in Ethernet mode: a kernel extension, a userspace verbs provider for Apple's RDMA stack, and the libraries a poll-mode driver links. Each port is an ordinary macOS network service (`enN`) that carries TCP/IP and RoCE v2 at once. The aim is that software written for Linux's mlx5 driver and rdma-core (UCX, DPDK, NCCL and the like) can be ported to macOS without a driver of its own.

It is a development build: ad-hoc signed, not notarized, and installed only on a Mac whose security settings have been lowered for it (see [install.md](docs/install.md)). This is experimental software: a kernel driver can crash the Mac, so know how to remove the extension in Safe Mode before installing it.

## What it provides

- **Ethernet.** Each port registers with macOS as an Ethernet interface with checksum and segmentation offload, receive-side scaling over several queues, VLANs, a settable speed, MTU up to 9000, and bonding of the card's two ports. See [macOS network services](docs/macos-ethernet.md), [offloads](docs/ethernet-offload.md), [queue scaling](docs/ethernet-queue-scaling.md) and [link aggregation](docs/link-aggregation.md).
- **RDMA verbs** through Apple's `librdma`: reliable connected, unreliable connected, unreliable datagram, XRC and DC queue pairs; shared receive queues; memory windows; atomics where the card has them; completion channels and async events; registration of pinned memory and, as an option, on-demand paging. A process posts and polls its own queues without a system call, as on Linux.
- **A command channel for processes** (`driver/abi/realmlx5_devx.h`), modelled on DevX, through which a process creates its own queues and flow rules. `lib/devx` is the library a port of DPDK's mlx5 driver links against it, and `lib/dr` is rdma-core's software steering engine over that library.
- **Tools.** `realmlx5` shows and changes port settings (pause, priority flow control, speed, congestion control, bonding, hairpin, recovery of a failed port); `realmlx5 stats` prints per-queue counters, `realmlx5 rdma` shows each function's RDMA rate and `realmlx5 rdma qp` each RDMA queue pair with the process that owns it, `realmlx5 sriov` reports whether a port could have virtual functions (it reads only; none is made, see `docs/sriov.md`), and `realmlx5 check` confirms that macOS's RDMA stack sees the card with an address.

[architecture.md](docs/architecture.md) describes how each of these works and what was checked on hardware.

## Hardware

One card has been run. The driver also attaches to ConnectX-4, 4 Lx, 5, 6, 6 Dx, 6 Lx and 7 in Ethernet mode; all of those are untested.

| Part | The lab's setup |
|---|---|
| Mac | Mac Studio (Mac17,15), Apple M5 Ultra, 256 GB, macOS 27.3.1 build `26C91` |
| Enclosure | OWC Helios 5S, Thunderbolt 5 |
| Card | Mellanox ConnectX-5 Ex MCX516A-CDAT, two QSFP28 ports, PCI `15b3:1019`, firmware 16.28.2006 |
| Switch | MikroTik CRS804-4DDQ; both ports of the card and every peer are on it |
| Link | 100GBASE-CR4 on each port, Ethernet MTU 9000 |
| Peers | Four NVIDIA DGX Sparks (ConnectX-7), running Linux's mlx5 driver |

The driver runs on any macOS 27 build. The builds whose RDMA structures were compared are listed in `driver/abi/apple_build_ids.h`, with a note for each in [docs/builds](docs/builds); on any other build the registry shows `RealMLX5BuildAudited = No`, and a kernel structure that moved would show as a kernel panic. Another major version of macOS is refused.

The Thunderbolt PCIe tunnel, not the 100 Gb/s port, bounds throughput, and the two ports share it. Measured on this setup: about 50 Gbit/s of RDMA into the Mac and 39 to 48 Gbit/s out, and TCP at MTU 9000 with eight streams at about 50 Gbit/s sending and 56 Gbit/s receiving. The conditions of each figure are in [architecture.md](docs/architecture.md).

## Build

```sh
brew install cmake ninja
cmake -B build -G Ninja
cmake --build build                  # kernel extension, provider, libraries, tools
cmake --build build --target check   # offline tests; no hardware needed
```

`python3 tools/build.py test` and `python3 tools/build.py native` run the same steps. The build needs Xcode with the macOS 27 SDK. `cmake --build build --target format` and `--target lint` apply the project's formatting and static checks.

## Install and verify

The required steps, in order:

1. **In Recovery** (shut down, hold the power button until startup options appear, choose Options): in Startup Security Utility choose **Reduced Security** and tick **Allow user management of kernel extensions from identified developers**; then in Terminal run `rdma_ctl enable` and `csrutil disable`. Restart.
2. **Install** the package, or run `sudo /bin/bash tools/install-native.sh --install` from a checkout. The package is unsigned: if macOS refuses to open a downloaded copy, allow it under System Settings → Privacy & Security, or install it with `sudo installer -pkg realmlx5-1.0rc.pkg -target /`.
3. **Approve** the extension in System Settings → Privacy & Security when macOS asks.
4. **Restart.** The driver runs only after the restart. Each port then appears in System Settings → Network.

The checkbox in step 1 carries Apple's wording; this build is ad-hoc signed, not from an identified developer, and disabling System Integrity Protection is what lets macOS load it. A build signed with a Developer ID would not need that step. Disabling it lowers the Mac's protection, and [install.md](docs/install.md) says how to put it back. Leave authenticated-root protection enabled.

[install.md](docs/install.md) is the full procedure: the Recovery settings, preparing a signed copy, installing, approving the extension, and the byte-verified RDMA check to run before relying on a port. [AGENTS.md](AGENTS.md) is the same procedure written for an AI agent that prepares everything it can before asking the owner to act.

A loaded driver or a green link is not a transfer test. Verify with the four-way byte-verifying check in kernel, direct and BlueFlame-64 modes first; measure only after that.

## Repository layout

| Directory | Contents |
|---|---|
| `driver/kext/` | The kernel extension. |
| `driver/common/` | Device logic shared by the kernel extension and its offline tests. |
| `driver/provider/` | The userspace RDMA verbs provider. |
| `driver/abi/` | C headers shared by the kernel extension, the provider and the test programs. |
| `lib/devx/` | The DevX library that DPDK's mlx5 code links on macOS, over the driver's command channel. BSD-3-Clause. |
| `lib/dr/` | rdma-core's mlx5 software steering engine (`mlx5dv_dr`) over that library, and the source of `realmlx5 hairpin`. rdma-core's code with one condition changed, under its OpenIB.org BSD license; see `lib/dr/PROVENANCE`. |
| `validation/` | Programs that exercise an installed driver on real hardware: `mac/` and `linux/` clients, `verbs_peer.c` (built for both ends), `bandwidth/`, and the Python `runners/`. |
| `tests/` | Offline tests that need no hardware: `unit/`, the extract-and-compile `fixtures/`, `tools/` (tests of the Python runners) and `fakes/`. |
| `tools/` | The `realmlx5` tool (`realmlx5.c`, with `realmlx5_set.c` and `bondcfg.c` built into it), and the build, candidate, install and package scripts. The build itself is CMake: `CMakeLists.txt` here and in `driver/`, `lib/`, `tools/`, `validation/` and `tests/`. |
| `docs/` | Guides at the top; per-build notes in `builds/` and superseded designs in `history/`. |

## Status and limits

- The tree builds version 1.0rc2, which is what the lab Mac runs.
- Installation on a Mac with no earlier realmlx5 has not been checked for the current installer or package.
- Removing the enclosure and sleep and wake were run a few times on the lab Mac (`docs/hardware-validation.md`). RDMA queues do not survive a sleep, and the lab card offers no wake on LAN. Shut programs down before disconnecting.
- A single registration of pinned memory is limited by the Thunderbolt function's IOMMU window, about 2 GiB of device addresses per port; on-demand paging is the way to register more.
- Raw test output can contain hostnames, addresses and memory keys. Keep it in the ignored `local/` or `results/` directories.

See [hardware validation](docs/hardware-validation.md) for how a result is qualified. realmlx5 is licensed under [Apache 2.0](LICENSE).
