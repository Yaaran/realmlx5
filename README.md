# realmlx5

A native macOS driver for NVIDIA/Mellanox ConnectX cards in Ethernet mode.

realmlx5 started from the [MCDMA](https://github.com/ashhart/MCDMA) driver by Ash Hart, which gave it the core of its RDMA support (MCDMA's commit c07ca4e was the starting point). It is under the same Apache-2.0 license. See [NOTICE](NOTICE) and [PROVENANCE.md](PROVENANCE.md).

> **Experimental software.** This is a development build: ad-hoc signed, not notarized, and installed only on a Mac whose security settings have been lowered for it. A kernel driver can crash the Mac. Know how to [remove it](#removing-it) before you install it.

## Contents

- [Overview](#overview)
- [Motivation](#motivation)
- [Features](#features)
- [Architecture](#architecture)
- [The `realmlx5` tool](#the-realmlx5-tool)
- [Every program and script](#every-program-and-script)
- [Installing](#installing)
- [Installing in a virtual machine](#installing-in-a-virtual-machine)
- [Configuration and settings](#configuration-and-settings)
- [Releases](#releases)
- [What has been run](#what-has-been-run)
- [Limits and known bugs](#limits-and-known-bugs)
- [Building from source](#building-from-source)
- [Repository layout](#repository-layout)

## Overview

macOS has no driver that exposes a ConnectX card's RDMA, its virtual functions or its queues to applications. realmlx5 is that driver. It takes the card from Apple's built-in Ethernet driver and gives macOS three things:

| Part | What it is | Where it is installed |
|---|---|---|
| Kernel extension | Owns the card's PCI functions. Makes each port an ordinary macOS network service (`enN`) that carries TCP/IP and RoCE v2 at the same time. | `/Library/Extensions/RealMLX5CX5Native.kext` |
| Verbs provider | Plugs the card into Apple's RDMA library, so a program written for `libibverbs` runs against it. | `/usr/local/lib/rdma/librealmlx5-rdmav34.so` |
| Libraries and tool | `lib/devx` and `lib/dr` for poll-mode drivers that build their own queues and flow rules, and the `realmlx5` command. | `/usr/local/lib`, `/usr/local/include`, `/usr/local/bin/realmlx5` |

The aim is that software written for Linux's mlx5 driver and rdma-core (UCX, DPDK, NCCL and the like) can be ported to macOS without a driver of its own.

The same driver runs in three places, and chooses what to do from what it finds:

- **On a Mac**, on the card's physical functions.
- **On a virtual function of its own card**, as one more interface of the same Mac.
- **In a macOS virtual machine**, on a function passed through to the guest. Passing a function to a virtual machine needs software that is not part of this repository.

[architecture.md](docs/architecture.md) describes how each part works and what was checked on hardware.

## Motivation

A ConnectX card in a Thunderbolt enclosure puts a 100 Gb/s RoCE port on an Apple Silicon Mac, which is what it takes to put a Mac on the same RDMA fabric as Linux machines. Two things existed before this project, and neither was enough.

### Apple's built-in driver

macOS ships a driver for these cards, `AppleEthernetMLX5`. It makes each port a network interface. As far as this project has seen, that is all it does with the card:

- **No RDMA.** macOS has an RDMA stack (`IORDMAFamily` and `librdma`), but Apple connects it only to its own RDMA over Thunderbolt between Macs. The ConnectX card, which is an RDMA card first, is not given to it: the RDMA devices macOS lists are the Thunderbolt ones.
- **No access for programs.** A poll-mode driver such as DPDK's needs to send the card commands and own queues and flow rules. Apple's driver offers no such interface.
- **No virtual functions.** The card can present itself as several PCI functions, so that virtual machines each get a real one. Apple's driver does not enable them, and macOS has no notion of them.
- **Little control of the card.** macOS has no command for the card's priority flow control, traffic classes, RoCE congestion control, per-queue counters or registers.

The card's hardware is the same one a Linux server uses for all of this. On a Mac, with Apple's driver, it is an Ethernet port.

### MCDMA

[MCDMA](https://github.com/ashhart/MCDMA), by Ash Hart, proved the hard part: that a third-party kernel extension can take the card from Apple's driver and register it with Apple's own RDMA stack, so that programs use Apple's `librdma` with no substitute library, and that data then moves correctly, verified byte for byte, between a Mac and a Linux peer. It also showed that a process can post to its own queues from userspace on macOS. realmlx5 began from that driver and would not exist without it.

MCDMA was built for one purpose, moving tensors between a Mac and a Linux machine for inference, and its driver covered what that needed. At the commit this project started from (by its own comparison page):

| Area | MCDMA at that commit |
|---|---|
| Networking | Its `mcrdmaN` interfaces gave RDMA an address and carried no ordinary TCP/IP: a Mac needed another connection for everything else |
| Queue pair types | Reliable connected only. No shared receive queues, UC, UD, XRC or DC |
| Operations | Write, read and send. No atomics |
| Completions | Queues of at most 31 entries, every request signalled, polling only: no completion channel and no async events |
| Memory | Pinned registrations only, within the IOMMU window |
| Programs with their own queues | No command channel |
| Virtual functions and guests | None |
| macOS builds | Refused any build it had not been checked on |

Its own documentation said the provider was not yet a general-purpose verbs implementation.

### What realmlx5 set out to do

Make the card on a Mac what it is on Linux: one driver under which the port is an ordinary network service *and* a complete RDMA device *and* something a program or a virtual machine can be given, so that UCX, DPDK, NCCL, Open MPI and software like them can be ported to macOS by porting the software, not by writing a driver. Each row of the table above is a section of [Features](#features) below.

## Features

### Ethernet

Each port registers with macOS as an Ethernet interface and is configured in System Settings → Network like any other.

| Feature | Notes | Details |
|---|---|---|
| Checksum and TCP segmentation offload | Transmit and receive, IPv4 and IPv6 | [ethernet-offload.md](docs/ethernet-offload.md) |
| Receive-side scaling | Up to 32 queues; 16 queues and workers in the performance profile | [ethernet-queue-scaling.md](docs/ethernet-queue-scaling.md) |
| Receive channels | A vector, an event queue and a thread per receive worker; the default | [ethernet-queue-scaling.md](docs/ethernet-queue-scaling.md) |
| Direct sending | A sending thread posts its own frame; the default | [ethernet-queue-scaling.md](docs/ethernet-queue-scaling.md) |
| Copy-free receive | For large frames; the default | [ethernet-queue-scaling.md](docs/ethernet-queue-scaling.md) |
| Copy-free send | The default where there is no IOMMU for the card | [ethernet-queue-scaling.md](docs/ethernet-queue-scaling.md) |
| Receive merging (LRO) | In software by default; the card's own on request | [ethernet-offload.md](docs/ethernet-offload.md) |
| MTU up to 9000 | Changeable while the port is in use, and while virtual functions exist | [macos-ethernet.md](docs/macos-ethernet.md) |
| VLANs | The ports are VLAN parents | [macos-ethernet.md](docs/macos-ethernet.md) |
| Speed, autonegotiation, error correction | From System Settings or the tool | [macos-ethernet.md](docs/macos-ethernet.md) |
| Pause and priority flow control | Whole-link pause or per priority, traffic classes and shares | `realmlx5 pause`, `pfc`, `prio`, `ets` |
| Link aggregation | A bond over the card's two ports, with one RDMA device for the pair; off in the build | [link-aggregation.md](docs/link-aggregation.md) |
| Wake on LAN | Where the card offers it | `realmlx5 wol` |

### RDMA

RoCE v2 through Apple's `librdma`. A process posts and polls its own queues without a system call, as on Linux.

| Feature | Notes |
|---|---|
| Queue pair types | Reliable connected (RC), unreliable connected (UC), unreliable datagram (UD), XRC and DC |
| Posting modes | By the kernel, by the process (the default), and BlueFlame from the process |
| Shared receive queues | Basic and XRC, as a ring where the card has it |
| Memory windows and atomics | Atomics where the card has them |
| Completion channels | A process can sleep until a completion arrives, and watch the channel with `poll`, `select` or `kqueue` |
| Async events | Queue pair errors, completion queue overflow, port up and down |
| Pinned registrations | Up to the platform's IOMMU window: about 2 GiB of device addresses per port behind Thunderbolt |
| On-demand paging | Registrations that are mapped as they are used, with no size limit of the driver's; on by default |
| Multicast | `ibv_attach_mcast` for UD |
| Congestion control | DCQCN settings readable and settable; the notification interval settable at every start |

Apple's `<infiniband/verbs.h>` leaves some types and functions out. The headers in [`driver/abi/`](driver/abi) declare them: shared receive queues, DC, async events, a descriptor for completion channels, connection-establishment options and completion moderation.

### A command channel for poll-mode drivers

A process that drives its own Ethernet queues, such as DPDK's mlx5 driver, builds firmware commands itself. The driver gives it a connection for that, modelled on DevX (`driver/abi/realmlx5_devx.h`). The port stays in ordinary use while a process holds one.

- **`lib/devx`** is the library a port of DPDK's mlx5 driver links against that channel. BSD-3-Clause.
- **`lib/dr`** is rdma-core's software steering engine (`mlx5dv_dr`) over that library, under rdma-core's OpenIB.org BSD license.
- Any account may open a connection and make RDMA objects. The Ethernet objects, the port's rules and steering are for root and administrators.

### Virtual functions (SR-IOV)

`realmlx5 sriov` makes up to six virtual functions on the card's first port. The card's embedded switch forwards between the wire and each function by address.

- **Three kinds of owner.** `host`: another interface of this Mac, run by this driver. `guest`: a virtual machine, through the driver that passes it there. `reserved`: nobody.
- **Per-function settings.** Address, port state, VLAN, address check (spoof check, off unless asked) and rate.
- **Made at start.** A setting kept in the Mac's non-volatile variables makes them each time the driver starts; see [boot settings](#boot-settings).
- **Why six.** Behind the Thunderbolt enclosure only functions 0 to 7 of the card can be reached, and the two ports take two.

[sriov.md](docs/sriov.md) has the design, what Linux does, and everything that was seen on the card.

### In a virtual machine

Installed in a macOS guest, the same driver runs a function passed through to it as an Ethernet service with RoCE v2. Nothing is switched on for this; it follows from what the driver finds.

- It maps through the guest's IOMMU driver (class `VFIOGuestIommu`, from the vfio project, not part of this repository) and waits for that driver before it starts.
- It takes MSI where the function has no MSI-X, and runs on one, two or three interrupts, whichever the machine is given. Apple's virtual machine service passes one.
- With fewer than three interrupts, RDMA completion events share the first with Ethernet, so a process can wait on a completion channel in every case.
- It does no function-level reset from inside a guest.

A Linux guest on a virtual function uses Linux's own mlx5 driver. This repository's part there is the physical function.

### Bookkeeping and recovery

- **Who is using RDMA.** `realmlx5 rdma` shows the rate through each function, guests included. `realmlx5 rdma qp` lists every queue pair with its process, peer, state and rate. `realmlx5 rdma procs` lists every process that holds a port's RDMA device and how much memory its registrations keep wired.
- **Per-queue Ethernet counters.** `realmlx5 stats`.
- **Quarantine.** When the driver can no longer say what the card holds, it stops sending the card anything and releases nothing, so a card in an unknown state cannot write into memory that has been given back.
- **Recovery without a restart.** `realmlx5 recover enN` resets one function and starts it again; the other port keeps running.

## Architecture

This is the short form. [architecture.md](docs/architecture.md) is the full account, with what was checked on hardware for each part.

```mermaid
flowchart TB
  subgraph user [Processes]
    app[Verbs application]
    pmd[Poll-mode driver: DPDK, TRex]
    tool[realmlx5 tool]
    prov[Verbs provider<br/>librealmlx5-rdmav34.so]
    devx[lib/devx and lib/dr]
    app --> prov
    pmd --> devx
  end
  subgraph kernel [macOS kernel]
    stack[Network stack<br/>enN service]
    family[Apple IORDMAFamily]
    subgraph kext [RealMLX5CX5Native.kext]
      eth[Ethernet controller<br/>and engine]
      ap[Apple provider<br/>verbs callbacks]
      uc[User client<br/>command channel]
      hca[HCA: objects, queues,<br/>steering, SR-IOV switch]
      tr[Command transport<br/>and firmware pages]
      eth --> hca
      ap --> hca
      uc --> hca
      hca --> tr
    end
    stack <--> eth
    family <--> ap
  end
  prov -- ibv calls --> family
  prov -. mapped queues and doorbells .-> card
  devx --> uc
  tool --> uc
  tr --> card[(ConnectX function<br/>BAR 0, DMA through the IOMMU)]
```

### The parts

| Part | Source | What it does |
|---|---|---|
| Driver object | `driver/kext/RealMLX5CX5Native.cpp` | One instance per PCI function. Matches the card, starts it, owns its interrupts, holds the settings and publishes the registry properties. Also makes and removes virtual functions |
| Command transport | `driver/kext/kernel_transport.cpp` | The card's command queue: sends firmware commands, waits for answers, gives the card the memory pages it asks for and takes them back |
| HCA | `driver/kext/kernel_hca.cpp`, `driver/common/cx5_protocol.*` | Everything built from firmware commands: event and completion queues, queue pairs, memory keys, Ethernet queues, flow tables, the embedded switch for virtual functions |
| Ethernet controller | `driver/kext/ethernet_controller.cpp`, `rdma_network.cpp`, `driver/common/cx5_ethernet*.cpp` | Registers the port with macOS as `IOEthernetController` and `IOEthernetInterface`, and runs the send and receive paths |
| Apple provider | `driver/kext/apple_provider.cpp`, `apple_data_verbs.cpp`, `apple_registration.cpp` | Registers an RDMA device with Apple's `IORDMAFamily` and supplies the callbacks the family calls for each verb |
| Memory registration | `driver/kext/apple_umem.cpp`, `registered_memory.cpp` | Wires a process's memory, maps it for the card through the IOMMU and programs the memory key; on-demand paging |
| User client | `driver/kext/RealMLX5UserClient.cpp`, `driver/common/cx5_user_command.hpp` | The command channel: a process's own firmware commands, checked against a list, with every object recorded and destroyed when the connection closes |
| Verbs provider | `driver/provider/user_provider.c` | The userspace half of verbs: posts to mapped queues, rings doorbells, reads completions |
| Shared layouts | `driver/abi/` | The C headers both halves compile: where the queues, doorbell record and capability block sit in each mapped buffer |
| DevX and steering libraries | `lib/devx`, `lib/dr` | What a port of DPDK's mlx5 driver links: DevX calls over the command channel, and rdma-core's software steering over that |

### Starting a function

1. macOS matches the extension to the card by PCI id. The driver takes it only when its personality is enabled and macOS is version 27; otherwise the card goes to Apple's Ethernet driver.
2. The PCIe maximum payload size is raised along the path where every device supports it.
3. The command transport brings the firmware up and gives it the pages it asks for.
4. The driver asks macOS for interrupt vectors: three or more on a Mac, whatever it is given elsewhere. It creates the event queues on them.
5. The Apple provider registers the RDMA device with `IORDMAFamily`, and the Ethernet controller registers the interface. macOS names it `enN` and binds the RDMA device to the same interface.
6. macOS enables the interface when its service is configured, and the Ethernet engine starts.

### Interrupts and event queues

| Vectors the function has | Vector 0 | Vector 1 | Vector 2 and up |
|---|---|---|---|
| Three or more (a Mac) | Commands, page requests, Ethernet's first event queue | Ethernet's second | RDMA completion events on one; a receive channel on each of the rest |
| Two | Commands, page requests, Ethernet's first, RDMA completion events | Ethernet's second | |
| One (a guest on Apple's virtual machine service) | Everything | | |

### The data paths

**Ethernet.** The stack hands a frame to the driver on the sending thread, which posts it to a send queue chosen by the flow's hash and rings the doorbell itself (direct sending). Received frames arrive on receive queues spread by the card (RSS); each receive worker has its own vector, event queue and thread (a channel), merges TCP segments, and hands the stack large frames in the buffer they arrived in.

**RDMA, by the process (the default).** The kernel creates a queue pair and maps its buffer and a page of the card's registers into the process. The provider then writes send requests and rings the doorbell without a system call, and reads completions from the mapped completion queue. The kernel verifies what the process reports.

**RDMA, by the kernel.** With `REALMLX5_USER_POST=0` each post and poll is a call into the kernel, which validates every scatter entry against its memory region.

**Memory.** Registering memory wires the pages, maps them for the card through the platform's IOMMU and programs a memory key with the largest page size that fits. Behind Thunderbolt each function has a window of about 2 GiB of device addresses, which is what limits pinned registrations. A paged registration maps nothing until the card reports a fault.

**Command channel.** A process sends its own firmware commands through an IOKit user client. The kernel passes only the opcodes on its list, writes the process's identity into each, records every object made and destroys what is left when the connection closes.

### Virtual functions

macOS makes no PCI device for a virtual function, so the driver does the work an operating system would:

1. It builds the card's forwarding table (one table, entries by destination address) and enters the port's own traffic first.
2. It enables each function in firmware and in the card's SR-IOV capability.
3. It gives macOS's PCI family a record for each function, so the family builds a device with memory and an IOMMU stream of its own.
4. Each device is named for its owner. A function for the host is matched by this driver's second personality; one for a guest is left to the driver that passes it through; a reserved one is held by nothing.
5. It supplies each function's firmware pages through the physical function, and takes them back when the function goes.

The record's layout is private to a macOS build, so this part refuses builds it does not know.

### In a guest

The guest sees a PCI function with no MSI-X and an IOMMU that belongs to the machine. The driver waits for the guest's IOMMU driver, maps memory through it in pieces that driver accepts, takes MSI, and shares what interrupts it has as in the table above. It never resets the function from inside the guest.

### Safety rules the driver keeps

- **Quarantine.** When a command gets no answer or the driver's own tables disagree, the port is quarantined: nothing more is sent to the card and nothing is released, so the card cannot write into memory that was given back.
- **Ownership.** Every object a process makes is recorded. When the process exits, whatever it left is destroyed or kept as an orphan until it can be.
- **Isolation.** A process cannot name another process's objects, another function of the card, or raw device addresses.
- **Build check.** Apple's RDMA family has no public interface for a third-party device, so the driver reads its structures at fixed offsets. Builds on which those were compared are listed in `driver/abi/apple_build_ids.h`.

## The `realmlx5` tool

One command, installed in `/usr/local/bin` with a manual page (`man realmlx5`) and zsh completion. Reading needs an administrator's account; changing needs root. Changes last until the driver next starts: nothing is stored on the card.

### General

| Command | What it does |
|---|---|
| `realmlx5 help` | The list of commands |
| `realmlx5 version` | The tool, the driver installed and the driver loaded, and whether they are the same build. A restart is pending when they are not |
| `realmlx5 ports` | The names of the ports this driver runs, one to a line |
| `realmlx5 show enN` | Link, error correction, flow control, priorities, temperature, RoCE congestion |
| `realmlx5 check [--require-gid]` | What Apple's RDMA library sees of the card. With `--require-gid`, fails unless a port is active with a RoCE v2 address |
| `realmlx5 stats [enN] [--all]` | Per-queue counts of the system's own traffic |
| `realmlx5 caps enN TYPE [max] [steering]` | One page of the card's capabilities, as hex |
| `realmlx5 reg enN ID [BYTES [HEX]]` | One register as the card returns it. Only the registers on the driver's list |

### Link and flow control

| Command | What it does |
|---|---|
| `realmlx5 link enN down\|up` | The port's administrative state |
| `realmlx5 speed enN auto\|400G\|200G\|100G\|50G\|40G\|25G\|10G\|1G` | The speeds offered. The link goes down and up |
| `realmlx5 autoneg enN on\|off` | The link goes down and up |
| `realmlx5 fec enN auto\|rs\|fc\|off` | Error correction for the speed running |
| `realmlx5 pause enN on\|off\|send\|obey` | Pause frames for the whole link |
| `realmlx5 pfc enN off\|P[,P...]` | Flow control for these priorities, 0 to 7 |
| `realmlx5 prio enN P=TC ...` | Which traffic class a priority uses |
| `realmlx5 ets enN S0,...,S7` | Each traffic class's share in percent, or `s` for strict |
| `realmlx5 wol [off\|magic\|0xNN]` | Wake on LAN for every port |
| `realmlx5 bond up\|down ...` | A link aggregate in the system's network configuration |

### RDMA

| Command | What it does |
|---|---|
| `realmlx5 rdma [SECONDS [COUNT]]` | How fast RDMA, and everything, moves in and out of each function |
| `realmlx5 rdma qp [SECONDS [COUNT]]` | Every queue pair: its process, peer, state and rate. Repeats until interrupted |
| `realmlx5 rdma procs` | Every process holding a port's RDMA device, what it has made and the memory it keeps wired |
| `realmlx5 cc enN rp\|np P on\|off` | RoCE congestion control for a priority |
| `realmlx5 dcqcn [enN]` | The card's congestion settings (DCQCN) |
| `realmlx5 dcqcn enN np\|rp NAME=VALUE ...` | Change them, for queue pairs made from then on |
| `realmlx5 pin driver\|apple` | Who wires and maps memory registered with `ibv_reg_mr` from now on |
| `realmlx5 odp ...` | On-demand paging: what the card offers, and the settings in [the table below](#on-demand-paging) |
| `realmlx5 hairpin IN OUT MATCH... [ACTION...]` | Forwarding inside the card |

### Virtual functions

| Command | What it does |
|---|---|
| `realmlx5 sriov [enN]` | Whether a port could have virtual functions. Reads only |
| `realmlx5 sriov list` | The ones made: number, PCI function, owner, address, port state |
| `realmlx5 sriov create enN COUNT [OWNER...] [vectors=N]` | Make 1 to 6. `OWNER` is `host`, `guest` or `reserved`, one for each; the last repeats, and it is `host` when none is given. `vectors=N`: interrupt vectors each asks for, 2 to 8 (3 unless set), or 0 for polled queues only |
| `realmlx5 sriov remove enN` | Take them all away |
| `realmlx5 sriov mac enN VF aa:bb:cc:dd:ee:ff` | A function's address. Its driver reads it at its next start |
| `realmlx5 sriov link enN VF up\|down\|auto` | Its port in the card's switch; `auto` follows the wire |
| `realmlx5 sriov vlan enN VF ID\|off [PRIORITY]` | A VLAN the switch puts on all it sends. See [known bugs](#limits-and-known-bugs) |
| `realmlx5 sriov spoofcheck enN VF on\|off` | Only frames from its own address are passed |
| `realmlx5 sriov rate enN VF MBIT\|off [SHARE]` | The most it may send. **Do not use**: see [known bugs](#limits-and-known-bugs) |

### Recovery and settings

| Command | What it does |
|---|---|
| `realmlx5 recover` | Each port: quarantined or not, what faulted and when |
| `realmlx5 recover enN` | Reset that port's function and start it again. Its open queue pairs die |
| `realmlx5 recover auto on\|off` | Have the driver do that by itself, at most three times between restarts. Off at start |
| `realmlx5 set [--interface enN] [KEY VALUE]` | The driver's [runtime settings](#runtime-settings) |
| `realmlx5 set --boot [KEY [VALUE\|default]]` | The [boot settings](#boot-settings) |

## Every program and script

Only the `realmlx5` tool, the provider and the libraries are installed by the package. Everything else here is used from a source checkout.

### Build and packaging (`tools/`)

| File | What it does |
|---|---|
| `build.py` | `test` runs the offline tests, `native` builds everything. `--debug` makes a debug build; `--no-sriov` builds without the virtual-function code, to tell a fault apart |
| `kext_bundle.py` | Links the kernel extension's objects into its bundle and writes its `Info.plist`. Called by the build. The bundle it writes is disabled |
| `candidate.sh` | Makes the enabled, ad-hoc signed copy in `local/install/` and writes `manifest.json`. Keeps an earlier candidate. Installs nothing |
| `install-native.sh` | `--check` inspects the candidate; `--install` installs the extension, provider, configuration and tool, keeping the previous installation |
| `make-pkg.sh` | Builds the installer package from the candidate. Installs nothing |
| `release.sh` | Configure, build, test, candidate and package in one command |
| `kpicheck.py` | Fails when the extension imports a kernel symbol that none of its declared libraries exports |
| `compare-apple-build.py` | Compares Apple's RDMA and PCI families between two macOS builds, before a build is added to the audited list |
| `help_embed.py` | Turns `realmlx5-help.txt` into the text `realmlx5 help` prints and the manual page |
| `source-revision.cmake` | Writes the source revision into the build |
| `format.sh`, `lint.sh`, `lint-known.txt` | The project's formatting and static checks |
| `comment-gap.py` | Counts functions with no comment |
| `_realmlx5` | The tool's zsh completion |

### The tool's sources (`tools/`)

| File | What it is |
|---|---|
| `realmlx5.c` | The tool |
| `realmlx5_set.c` | `realmlx5 set` |
| `realmlx5_sriov_report.c` | The conclusions of `realmlx5 sriov` |
| `bondcfg.c` | `realmlx5 bond` |
| `lib/dr/tools/hairpin.c` | `realmlx5 hairpin` |
| `realmlx5-help.txt` | The command list, the one source of `realmlx5 help` and `man realmlx5` |

### Checks on hardware (`validation/`)

Each is a program that needs an installed driver and, where it says so, a Linux peer.

| Program | What it checks |
|---|---|
| `mac/cx5_native_check.c` | That Apple's RDMA library sees the card; the program behind `realmlx5 check` |
| `verbs_peer.c` | One side of the byte-verifying transfer. The same source builds on the Mac (`native-verbs-peer`) and on Linux (`verbs-peer`) |
| `mac/user_queue_check.c` | That a process can map its queues. No traffic |
| `mac/cq_map_check.c` | The read-only mapping of a completion queue. No traffic |
| `mac/object_limit_check.c` | How many completion queues, queue pairs and memory regions one context may make |
| `mac/qp_isolation_check.c` | That one process cannot reach another's queue pair by its number |
| `mac/lifecycle_client.c`, `linux/lifecycle_peer.c` | A client killed at random points of a queue pair's life, and its responder |
| `mac/verbs_extras_check.c` | Sends and receives with no buffer, `ibv_query_qp`, async events, the error state |
| `mac/verbs_window_check.c` | Large requests, memory windows of both kinds, re-registration |
| `mac/verbs_raw_check.c` | A queue pair driven directly, the way an mlx5 "direct verbs" program drives it |
| `mac/verbs_wait_check.c` | A completion channel waited on with `poll` |
| `mac/verbs_uc_check.c` | Unreliable connected queue pairs, used as MLX's JACCL uses them |
| `mac/verbs_ud_check.c` | Unreliable datagrams and multicast, both ways |
| `mac/verbs_xrc_check.c` | XRC, both ways |
| `mac/verbs_dc_check.c` | DC, both ways |
| `mac/verbs_devx_move_check.c` | A verbs queue pair moved with the card's own commands, as UCX does |
| `mac/devx_check.c` | A process's command channel |
| `mac/devx_frame.c` | Ethernet frames sent from a process's own send queue |
| `linux/corrupt_udp.c` | Sends UDP with a wrong checksum, for the receive-checksum check |
| `bandwidth/realmlx5_bw.c` | Sustained RDMA throughput with sampled data verification (`realmlx5-bw`) |

### Runners (`validation/`)

| Script | What it does |
|---|---|
| `runners/native_cross_host.py` | The four-way byte-verifying check between a Mac and a Linux peer, and the latency measurement |
| `runners/latency_summary.py` | Median, p95, p99 and maximum of a latency run |
| `runners/lifecycle_torture.py` | Thousands of killed-client cycles. Its abort mode belongs on Linux: on a Mac each abort raises a crash dialog |
| `runners/ethernet-neighbors.py` | Verifies the two endpoints' neighbour entries |
| `bandwidth/run_bw.py` | A throughput sweep, relaying the two ends' control messages over SSH |
| `bandwidth/bw_summary.py` | Summarises those runs into a table |

### Offline tests (`tests/`)

`cmake --build build --target check` runs 48 tests that need no hardware: the protocol encoders against Linux's layouts, the queue and completion logic, the Ethernet paths, the virtual-function planning, the command transport's lifetime rules, and the Python runners themselves.

## Installing

[install.md](docs/install.md) is the full procedure. In short:

1. **In Recovery** (shut down, hold the power button until startup options appear, choose Options): in Startup Security Utility choose **Reduced Security** and tick **Allow user management of kernel extensions from identified developers**. Then in Terminal run `rdma_ctl enable` and `csrutil disable`. Restart.
2. **Install** the package: right-click it in Finder and choose Open, or `sudo installer -pkg realmlx5-1.0rc2.pkg -target /`.
3. **Approve** the extension in System Settings → Privacy & Security when macOS asks. Do this before restarting.
4. **Restart.** The driver runs only after the restart. Each port then appears in System Settings → Network.
5. **Check:** `realmlx5 version` should say the installed and loaded drivers are the same build, and `realmlx5 check --require-gid` should pass once a port has link.

The checkbox in step 1 carries Apple's wording. This build is ad-hoc signed, and disabling System Integrity Protection is what lets macOS load it; a build signed with a Developer ID would not need that step. Leave authenticated-root protection enabled. [install.md](docs/install.md) says how to put the settings back.

### What the package installs

| Path | Contents |
|---|---|
| `/Library/Extensions/RealMLX5CX5Native.kext` | The kernel extension, `org.pancakes.realmlx5` |
| `/usr/local/lib/rdma/librealmlx5-rdmav34.so` | The verbs provider |
| `/etc/libibverbs.d/realmlx5.driver` | Tells Apple's RDMA library where the provider is |
| `/usr/local/bin/realmlx5` | The tool |
| `/usr/local/share/man/man8/realmlx5.8` | Its manual page |
| `/usr/local/share/zsh/site-functions/_realmlx5` | Its zsh completion |
| `/usr/local/lib/librealmlx5devx.a`, `librealmlx5dr.a` | The libraries a poll-mode driver links |
| `/usr/local/include/` | Their headers |
| `/usr/local/lib/pkgconfig/realmlx5-devx.pc`, `realmlx5-dr.pc` | Their pkg-config files |
| `/usr/local/share/doc/realmlx5/` | Their license texts |
| `/usr/local/libexec/realmlx5/uninstall.sh` | The uninstaller |

Before writing anything the package refuses another architecture or a macOS version other than 27, and warns on a macOS 27 build that is not in the audited list. It backs up an existing installation to `/Library/Application Support/realmlx5-backup.*`. It changes no Recovery setting and does not restart the Mac.

### The two ways to install

| Route | Command | Installs |
|---|---|---|
| Package | `sudo installer -pkg realmlx5-1.0rc2.pkg -target /` | Everything in the table above |
| Script, from a checkout | `sudo /bin/bash tools/install-native.sh --install` | The extension, the provider, its configuration and the tool. Not the libraries |

`bash tools/install-native.sh --check` inspects a prepared build without installing it.

### Removing it

```sh
sudo /usr/local/libexec/realmlx5/uninstall.sh
```

Approve the change macOS asks about, then restart. If the driver still loads after the restart, run `sudo kmutil rebuild`, approve, and restart again. If normal startup fails, power down, disconnect the enclosure and remove the installation from Safe Mode or Recovery.

## Installing in a virtual machine

The guest gets **the same package** as a Mac. There is no separate guest installer, and the files land in the same places inside the guest as in [the table above](#what-the-package-installs).

What a guest needs before the driver can run there:

| Requirement | Why | Whose it is |
|---|---|---|
| The guest's own security settings lowered | As on a Mac: the extension is ad-hoc signed. In the guest's Recovery: user-managed kernel extensions allowed, `csrutil disable`, `rdma_ctl enable` | The guest's owner |
| Apple's `IORDMAFamily` loaded in the guest | The driver depends on it. This package does not install it | Apple's |
| The guest IOMMU extension (`VFIOGuestIommu`) | The driver maps through it and waits for it before it starts | The vfio project |
| A function passed through to the guest | A virtual function made with `realmlx5 sriov create enN N guest`, or a whole card | The host |

The vfio project's guest package, not this repository, provides the guest IOMMU extension. In the lab's guests that package also installs a tool and an NVMe family extension (`VFIONVMeFamily.kext`); realmlx5 uses neither.

The order that has been run:

1. Prepare the guest's security settings and install the vfio project's guest package. Approve it and restart the guest.
2. Copy `realmlx5-1.0rc2.pkg` into the guest and install it: `sudo installer -pkg realmlx5-1.0rc2.pkg -target /`.
3. Approve `org.pancakes.realmlx5` in the guest's System Settings → Privacy & Security.
4. Restart the guest.
5. Attach the function if it is not attached, give the new interface an address in the guest's System Settings → Network, and check with `realmlx5 version` and `realmlx5 check --require-gid`.

Things to know:

- **The approval restart.** On 2026-12-30 a guest that restarted to take a newly approved extension stopped when the function was attached, three times. On 2027-01-01, with later passthrough software, six guests restarted with their functions attached and loaded the new driver. If a guest stops at that restart, detach the function, restart, then attach it.
- **An address set by hand** with `ifconfig` does not survive a guest restart or the function being taken away and given back. One configured in System Settings does.
- **Interrupts.** Apple's virtual machine service passes one interrupt to the function. The driver runs on it, with everything sharing it. On a service changed to pass two, the second carries half of Ethernet's work.
- **Upgrading** is the same as installing: install over the old one, approve, restart the guest.

## Configuration and settings

There are four kinds, each with its own lifetime.

| Kind | Set with | Takes effect | Lasts |
|---|---|---|---|
| [Build settings](#build-settings) | Editing the prepared extension before signing | At the driver's next start | Until another build is installed |
| [Boot settings](#boot-settings) | `realmlx5 set --boot` | At the next restart | Until changed; kept in non-volatile variables |
| [Runtime settings](#runtime-settings) | `realmlx5 set`, or another `realmlx5` command | At once, or when the interface next goes down and up | Until the driver next starts |
| [Library settings](#library-settings) | Environment or a configuration file | When a program opens the device | Per program |

### Build settings

These are keys of the extension's personality in its `Info.plist`. `tools/candidate.sh` sets them on the copy that is signed and installed (`bash tools/candidate.sh build NAME=VALUE ...`); with none named it sets the first three to `true`, which is what the released package carries.

| Key | Default in the build | Meaning |
|---|---|---|
| `RealMLX5LabEnabled` | `false` | The driver takes the card only when this is `true`. Otherwise the card goes to Apple's driver, and the card's registry entry says `RealMLX5NativeDeclined` |
| `RealMLX5UserQueues` | `false` | Lets a process post to its own queues. Needed for shared receive queues, XRC, DC and UD |
| `RealMLX5UserBlueFlame` | `false` | Lets such a process map its register page write-combined for BlueFlame |
| `RealMLX5UserSteering` | `true` | Lets a command-channel connection of root or an administrator make flow tables and rules |
| `RealMLX5OnDemandPaging` | `true` | Switches the card's paging capabilities on at each port's start |
| `RealMLX5WireCredit` | `true` | Credits the interface's counters with traffic that bypasses the system, from the port's own counters |
| `RealMLX5LinkAggregation` | `false` | Creates the firmware aggregate when both ports are given one address by a bond |
| `RealMLX5MaxReadRequestBytes` | `4096` | PCIe maximum read request size for the function. `0` leaves the platform's |
| `RealMLX5MaxPayloadBytes` | `1` | PCIe maximum payload size. `1` asks for the largest the whole path supports, `0` leaves the platform's, a power of two asks for that size |
| `RealMLX5RelaxedOrdering` | `false` | PCIe relaxed ordering |
| `RealMLX5AckRequestEveryPacket` | `false` | Ask the peer to acknowledge every RDMA packet |
| `RealMLX5CnpIntervalMicroseconds` | `0` | The least time between congestion notifications to one sender, set at every start. `0` leaves the card's own value (2 on a ConnectX-5 Ex) |
| `RealMLX5WakeOnLan` | `0` | Wake-on-LAN modes, as the card's bits. `4` is the magic packet |
| `RealMLX5SriovVfs` | `4` | How many virtual functions to plan interrupt vectors for |
| `RealMLX5SriovVfVectors` | `3` | Interrupt vectors each virtual function asks for |
| `RealMLX5SriovPfVectors` | `0` | Interrupt vectors for a physical function. `0` works it out from the pool |

### Boot settings

Kept in the Mac's non-volatile variables and read once when the driver starts. Root sets them; they apply from the next restart.

```sh
sudo realmlx5 set --boot RealMLX5SriovAtStart 6 guest   # set
sudo realmlx5 set --boot RealMLX5SriovAtStart default   # back to the build's value
realmlx5 set --boot                                     # show all
```

| Key | Values | Meaning |
|---|---|---|
| `RealMLX5SriovAtStart` | The arguments of `sriov create` after the port, such as `6 guest` or `4 host host guest` | Virtual functions made each time the driver starts on the first port. Not set: none |
| `RealMLX5SriovVfs` | 0 to 6 | Overrides the build setting of the same name |
| `RealMLX5SriovVfVectors` | 0 to 64 | Overrides the build setting of the same name |
| `RealMLX5SriovPfVectors` | 0 to 64 | Overrides the build setting of the same name |

The setting only decides what exists after the next start. Once the system is up, root still removes and makes virtual functions by hand.

### Runtime settings

`realmlx5 set [--interface enN] KEY VALUE` changes one; with no key it prints them. With two ports the interface must be named. All of them are forgotten when the driver next starts.

**Device-wide**

| Key | Values | Meaning |
|---|---|---|
| `RealMLX5MaxReadRequestBytes` | 0, 128 to 4096 | PCIe maximum read request size. Affects every user of the function |
| `RealMLX5RelaxedOrdering` | 0, 1 | PCIe relaxed ordering |
| `RealMLX5AckRequestEveryPacket` | 0, 1 | Ask for an acknowledgement of every RDMA packet |

**Ethernet receive**

| Key | Values | Meaning |
|---|---|---|
| `RealMLX5EthRssQueues` | 1 to 32 | Receive queues. Set with the Ethernet stage off |
| `RealMLX5EthRxWorkers` | 1 to 16 | Receive worker threads, at most the receive queue count |
| `RealMLX5EthChannels` | 0, 1 (default 1) | Each receive worker beyond the first has its own vector, event queue and thread |
| `RealMLX5EthChannelSpare0` | 0, 1 (default 0) | TCP and UDP are steered only to the channels' queues |
| `RealMLX5EthRxOwnInput` | 0, 1 (default 0) | A channel hands its frames to the stack on its own thread |
| `RealMLX5EthRxLoanMinBytes` | bytes (default 32768) | Frames at least this large are given to the stack without a second copy |
| `RealMLX5EthRxLoanPieceBytes` | bytes (default 16384) | The largest piece of such a frame |
| `RealMLX5EthRxCqPeriodMicroseconds`, `RealMLX5EthRxCqCount` | 0 to 4095, 0 to 65535 (default 0) | Interrupt moderation for receive: an event after N microseconds or N completions |
| `RealMLX5EthLroHardware` | 0, 1 (default 0) | The card merges received TCP segments itself, beside the driver's own merging |
| `RealMLX5EthCqeCompression` | 0, 1, 2 (default 2) | Compressed receive completions: none, the layout the card prefers, the basic layout. Taken when the interface next goes down and up |

**Ethernet send**

| Key | Values | Meaning |
|---|---|---|
| `RealMLX5EthTssQueues` | 1 to 32 | Send queues. Set with the Ethernet stage off |
| `RealMLX5EthTxDirect` | 0, 1 (default 1) | A sending thread posts its own frame |
| `RealMLX5EthTxWorkers` | 0 to 8 | Threads that take send completions and post queued frames |
| `RealMLX5EthTxSingleCopy` | 0, 1 (default 1) | A sender that finds its queue free copies straight into the card's buffer |
| `RealMLX5EthTxNoCopy` | 0, 1 | A segmented TCP send leaves its payload in the stack's buffers. Default 1 where there is no IOMMU for the card |
| `RealMLX5EthTxHandoff` | 0, 1 (default 0) | The sending thread stages a frame and wakes the channel that owns the queue |
| `RealMLX5EthTxFlowSpread` | 0, 1 (default 0) | A new flow takes the next send queue in turn instead of the one its hash names |
| `RealMLX5EthTxSlotReuse` | 0, 1 (default 1) | An idle send queue starts again at its first slot |
| `RealMLX5EthTxFullQuiet` | 0, 1 (default 0) | A frame refused for want of room is not reported to the stack |
| `RealMLX5EthTxWaitMicroseconds` | 0 to 5000 | How long a sender whose queue is full is held before the frame is refused |
| `RealMLX5EthTxPollMicroseconds` | 0 to 5000 (default 5000) | How long such a sender stays on its queue taking completions |
| `RealMLX5EthTxCqPeriodMicroseconds`, `RealMLX5EthTxCqCount` | 0 to 4095, 0 to 65535 (default 0) | Interrupt moderation for send |

**Profiles and samples**

| Command | Meaning |
|---|---|
| `realmlx5 set --interface enN RealMLX5EthernetProfile performance\|none` | Apply the measured queue and worker counts, or go back |
| `realmlx5 set --interface enN --queues` | One sample of the receive, send and worker counters |
| `realmlx5 set --interface enN --rx-prep` | One sample of receive work and timings |

**More tuning**

| Key | Values | Meaning |
|---|---|---|
| `RealMLX5EthProfileQueues` | 8, 16 | The performance profile's size: that many receive queues, send queues and receive workers. Taken at the profile's next start |
| `RealMLX5KernelBlueFlameBytes` | 0, 64, 128 | The form of the kernel's own BlueFlame write. `0` chooses by the processor |
| `RealMLX5EthRxOutOfBufferRead` | 1 | Asks the card how many packets it dropped for want of a posted receive buffer, and publishes the answer |
| `RealMLX5EthRxTicketRounds` | 1 to 64 | Receive worker scheduling, for experiments; it has no description beyond the source |
| `RealMLX5EthRxWakePending` | 0, 1 | Receive worker scheduling, for experiments; it has no description beyond the source |
| `RealMLX5EthTxNoCopyMapMegabytes` | | No longer used |

**Staged bring-up (a port macOS does not manage)**

A port that is an ordinary network service is started by macOS, and on it only the settings above are writable. These keys belong to the manual, stage-by-stage bring-up used to qualify the Ethernet path. [ethernet-offload.md](docs/ethernet-offload.md) and [ethernet-queue-scaling.md](docs/ethernet-queue-scaling.md) describe each stage.

| Key | Values | Meaning |
|---|---|---|
| `RealMLX5EthernetStage` | `off`, `probe`, `queues`, `rx-test`, `frame-test`, `ip` | How far the Ethernet path is brought up. It starts off and is admitted one stage at a time |
| `RealMLX5EthRun`, `RealMLX5EthSequence`, `RealMLX5EthFrameBytes`, `RealMLX5EthFrameCount`, `RealMLX5EthPeerMac` | | Parameters of the receive and frame test stages |
| `RealMLX5EthIPv6` | 0, 1 | Whether the IPv6 steering rules are made at the `ip` stage |
| `RealMLX5EthRss`, `RealMLX5EthTss` | 0, 1 | The earlier on/off form of the receive and send queue counts |
| `RealMLX5EthLro`, `RealMLX5EthLroGeneral`, `RealMLX5EthLroSoftware` | 0, 1 | Receive merging: the isolated experiment, the card's merging for all IPv4 TCP, and the driver's own |
| `RealMLX5EthLroExperimental`, `RealMLX5EthLroRawKpi`, `RealMLX5EthLroLocal`, `RealMLX5EthLroPeer`, `RealMLX5EthLroPort`, `RealMLX5EthLroPeerPort` | | The one connection (addresses and ports) the isolated merging experiment applies to |
| `RealMLX5EthRxPrepareMode` | 0 to 3 | Experimental: bit 0 times receive work, bit 1 spreads buffer preparation |

**Debug builds only**

A production build's tool refuses these and its driver answers unsupported.

| Key | Meaning |
|---|---|
| `RealMLX5SriovRaw`, `realmlx5 sriov raw` | One command sent to the card as the driver |
| `RealMLX5SriovProbeTest` | The first hardware test of virtual functions |
| `RealMLX5EthTxNoCopyPieces` (1 to 40), `RealMLX5EthTxNoCopySingleMin` (bytes) | The most pieces a copy-free send carries, and the least payload that goes by pieces |
| `RealMLX5EthLroTestFaultOnce` | Makes one receive-merging fault, to test the handling |

#### On-demand paging

| Command | Default | Meaning |
|---|---|---|
| `realmlx5 odp on\|off` | on | Switch the card's paging capabilities on at each port's next start |
| `realmlx5 odp above MiB\|all` | 0 | Page registrations of that size or more. `0`: only when the program asks |
| `realmlx5 odp budget MiB` | 1024 | How much of paged registrations stays mapped at once |
| `realmlx5 odp table MiB` | 256 | Host memory for the card's tables of paged registrations: 2 GiB of them a MiB |
| `realmlx5 odp chunk MiB` | 16 | Chunk size of paged registrations made from now on, a power of two from 1 to 256 |
| `realmlx5 odp ahead MiB` | 128 | How far ahead of faults chunks are mapped. `0` for never |
| `realmlx5 odp prefault on\|off` | off | Map a paged registration when it is made |
| `realmlx5 odp log` | | The last chunks mapped |

### Library settings

Read by the verbs provider from the environment, then from `~/.config/realmlx5.conf`, then from `/usr/local/etc/realmlx5.conf` (lines of `NAME=VALUE`), so a program that something else starts can be given them without being changed.

| Name | Values | Meaning |
|---|---|---|
| `REALMLX5_USER_POST` | `1` (default), `0` | The process posts to its own queues, or the kernel posts. Inline data, atomics, UD, XRC and DC need `1` |
| `REALMLX5_CQ_MAP` | `0`, `1` (default), `2` | Completions: polled by the kernel; observed by the process to skip empty polls; reported early by the process with a kernel-verified mirror |
| `REALMLX5_USER_BF` | `0` (default), `64`, `128`, `64s`, `db` | The BlueFlame arm; `0` is off. Needs direct posting |
| `REALMLX5_UC_HOLD` | 1 to 1024 (not set: off) | Gives every unreliable connected queue pair N receives of the library's own, so a message that arrives before the application's receive is kept |
| `REALMLX5_UC_HOLD_BYTES` | bytes (default 524288) | The size of each such buffer |
| `REALMLX5_UC_HOLD_CREDIT` | `1` (default), `0` | Whether a sender waits for the other end to report buffers free |
| `REALMLX5_QUIET` | `1` | Stops the library's lines on standard error that say which path a queue took |

`lib/devx` and `lib/dr` read a few of their own for debugging: `REALMLX5_DEVX_AHEAD`, `REALMLX5_DEVX_SHARED`, `REALMLX5_DR_DEBUG`, `REALMLX5_DR_NO_PATTERN` and `REALMLX5_DR_PIECE_LOG`.

### What the registry shows

`ioreg -r -c RealMLX5CX5Native -l` prints the driver's state for each function. The ones worth knowing first:

| Property | Meaning |
|---|---|
| `RealMLX5NativeVersion` | The version running |
| `RealMLX5DebugBuild` | Whether this is a debug build |
| `RealMLX5BuildAudited` | Whether this macOS build is one whose RDMA structures were compared |
| `RealMLX5Quarantined` | Whether the port has been quarantined |
| `RealMLX5FirmwareVersion` | The card's firmware |
| `RealMLX5AddressInterface` | The port's `enN` name |
| `RealMLX5CompletionEvents`, `RealMLX5CompletionShared` | Whether completion channels work, and whether their events share Ethernet's interrupt |
| `RealMLX5EthernetRefusal` | Why Ethernet could not start, when it could not |
| `RealMLX5SriovStatus`, `RealMLX5SriovAtStartResult` | What the last virtual-function request did |

## Releases

Two have been published. There was no 1.0rc1: the version after 1.0rc is 1.0rc2.

### 1.0rc (2026-12-27)

The first release: the driver on a Mac's physical functions.

| Area | What it has |
|---|---|
| Ethernet | Each port a macOS network service: checksum and segmentation offload, receive-side scaling and transmit scaling by flow, receive merging, VLANs, MTU up to 9000 with a change while in use, speed, autonegotiation and error correction, pause and priority flow control, wake on LAN |
| Link aggregation | A bond over the two ports with the firmware aggregate following it and one RDMA device for the pair; off in the build |
| RDMA | RC, UC, UD, XRC and DC queue pairs; posting by the kernel, by the process and with BlueFlame; shared receive queues; memory windows; atomics; completion channels with a pollable descriptor; async events; multicast; connection-establishment options; 128-byte completion entries |
| Memory | Pinned registrations up to the IOMMU window, long page lists, and on-demand paging with its budget, read-ahead and table limit |
| Command channel | A process's own firmware commands, queues, doorbell page, receive and transmit steering, counters and events; `lib/devx` and `lib/dr` |
| Recovery | Quarantine, `realmlx5 recover` of one function, and automatic recovery on request |
| Counters | Interface counters credited with traffic that bypasses the system; PCIe counters; `realmlx5 stats` |
| Tool | `show`, `reg`, `pause`, `pfc`, `prio`, `ets`, `speed`, `autoneg`, `fec`, `link`, `cc`, `dcqcn`, `pin`, `odp`, `wol`, `recover`, `set`, `stats`, `bond`, `check`, `hairpin` |
| Packaging | The installer package with its uninstaller, and the install script |
| macOS builds | Any macOS 27 build; `26A5425a`, `26A428`, `26A434`, `26B5101f`, `26B131`, `26C62` and `26C91` audited |

### 1.0rc2 (2027-01-01)

Everything in 1.0rc, and:

| Area | What is new |
|---|---|
| Virtual functions | `realmlx5 sriov create`, `remove`, `list`, `mac`, `link`, `vlan`, `spoofcheck`, `rate`; up to six on the first port, for the host, a guest or reserved; made at start from `RealMLX5SriovAtStart`; the port's MTU changeable while they exist |
| The driver on a virtual function | The same driver runs one of its own card's virtual functions on the host as another interface |
| The driver in a guest | The same driver in a macOS virtual machine, behind the machine's IOMMU, on MSI, with one, two or three interrupts; completion channels in each case; a function can be taken from a running guest and given back |
| Ethernet | Receive channels and direct sending as the defaults; copy-free receive for large frames; copy-free send where there is no IOMMU; per-queue send locks; compressed receive completions, in the basic layout at start and the enhanced layout on request; up to 16 queues and workers in the performance profile; interrupt moderation on request |
| RDMA bookkeeping | `realmlx5 rdma`, `rdma qp` and `rdma procs`; the interface's counters levelled with the wire ten times a second |
| Tool | Installed in `/usr/local/bin` with a manual page and zsh completion; `help`, `version`, `ports`, `caps`, and `sriov` with no further word as a read-only report |
| Builds | Production and debug builds; the extension is now `org.pancakes.realmlx5`; SPDX identifiers on the driver's and tools' sources; imports checked against the kernel's export lists |

## What has been run

| Part | The lab's setup |
|---|---|
| Mac | Mac Studio (Mac17,15), Apple M5 Ultra, 256 GB, macOS 27.3.1 build `26C91` |
| Enclosure | OWC Helios 5S, Thunderbolt 5 |
| Card | Mellanox ConnectX-5 Ex MCX516A-CDAT, two QSFP28 ports, PCI `15b3:1019`, firmware 16.28.2006 |
| Switch | MikroTik CRS804-4DDQ; both ports of the card and every peer are on it |
| Link | 100GBASE-CR4 on each port, Ethernet MTU 9000 |
| Peers | Four NVIDIA DGX Sparks (ConnectX-7), running Linux's mlx5 driver |

- **The ConnectX-5 Ex** has been run on the host and, by its virtual functions, in macOS and Linux guests, six macOS guests at once included.
- **A ConnectX-7** was passed through to a macOS virtual machine for one check: an MTU change under TCP load.
- **Every other card** the driver attaches to (ConnectX-4, 4 Lx, 5, 6, 6 Dx, 6 Lx) is untested.

The driver runs on any macOS 27 build. The builds whose RDMA structures were compared are listed in `driver/abi/apple_build_ids.h`, with a note for each in [docs/builds](docs/builds). On any other build the registry shows `RealMLX5BuildAudited = No`, and a kernel structure that moved would show as a kernel panic. Another major version of macOS is refused.

**Throughput.** The Thunderbolt PCIe tunnel, not the 100 Gb/s port, bounds everything, and the two ports share it.

| Measurement | Result |
|---|---|
| RDMA on the host | About 50 Gbit/s into the Mac, 39 to 48 out |
| TCP on the host, MTU 9000, eight streams | About 50 Gbit/s sending, 56 receiving |
| Six macOS guests at once, each on a virtual function (2027-01-01) | TCP 53 Gbit/s out and 55 in together; RDMA writes out 55 together |

The conditions of the host figures are in [architecture.md](docs/architecture.md). A loaded driver or a green link is not a transfer test: verify with the byte-verifying check in kernel, direct and BlueFlame-64 modes first, and measure only after that. See [hardware-validation.md](docs/hardware-validation.md).

## Limits and known bugs

- **Installation on a Mac with no earlier realmlx5.** The 1.0rc package was run once on such a Mac (2026-12-27) and passed the byte-verified checks on both ports. The 1.0rc2 package and the install script have not had that check.
- **Pinned registrations** are limited by the Thunderbolt function's IOMMU window, about 2 GiB of device addresses per port. On-demand paging is the way to register more.
- **Sleep, wake and unplugging** were run a few times on the lab Mac. RDMA queues do not survive a sleep. Shut programs down before disconnecting.
- **`realmlx5 sriov rate` stops the function sending.** Do not use it until the cause is found.
- **`realmlx5 sriov vlan` did not reach a tagged peer** on the host's own port.
- **A process that holds the RDMA device through a removal** (a function taken from a guest, or an unplug) and keeps calling after errors can panic the kernel in Apple's RDMA family.
- **No RDMA error or retransmit counters** on the Mac side yet.
- Raw test output can contain hostnames, addresses and memory keys. Keep it in the ignored `local/` or `results/` directories.

[sriov.md](docs/sriov.md) has the full account of each bug.

## Building from source

```sh
brew install cmake ninja
cmake -B build -G Ninja
cmake --build build                  # kernel extension, provider, libraries, tools
cmake --build build --target check   # offline tests; no hardware needed
```

`python3 tools/build.py test` and `python3 tools/build.py native` run the same steps. The build needs Xcode with the macOS 27 SDK.

| Command | What it makes |
|---|---|
| `python3 tools/build.py native` | A production build. The extension it makes is disabled |
| `python3 tools/build.py native --debug` | A debug build: test settings, a raw command to the card, timing readouts. Not for release |
| `cmake --build build --target candidate` | The enabled, ad-hoc signed copy in `local/install/`, with `manifest.json` recording its identity |
| `bash tools/make-pkg.sh` | The installer package, from that copy |
| `bash tools/release.sh` | All of the above in one command |
| `cmake --build build --target format`, `--target lint` | The project's formatting and static checks |

[AGENTS.md](AGENTS.md) is the install procedure written for an AI agent that prepares everything it can before asking the owner to act.

## Repository layout

| Directory | Contents |
|---|---|
| `driver/kext/` | The kernel extension |
| `driver/common/` | Device logic shared by the kernel extension and its offline tests |
| `driver/provider/` | The userspace RDMA verbs provider |
| `driver/abi/` | C headers shared by the kernel extension, the provider and the test programs |
| `lib/devx/` | The DevX library that DPDK's mlx5 code links on macOS. BSD-3-Clause |
| `lib/dr/` | rdma-core's mlx5 software steering engine over that library, under its OpenIB.org BSD license; see `lib/dr/PROVENANCE` |
| `validation/` | Programs that exercise an installed driver on real hardware |
| `tests/` | Offline tests that need no hardware |
| `tools/` | The `realmlx5` tool and the build, candidate, install and package scripts |
| `docs/` | Guides at the top; per-build notes in `builds/` and superseded designs in `history/` |

realmlx5 is licensed under [Apache 2.0](LICENSE).
