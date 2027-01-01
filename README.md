# realmlx5

A native macOS driver for NVIDIA/Mellanox ConnectX cards in Ethernet mode.

realmlx5 started from the [MCDMA](https://github.com/ashhart/MCDMA) driver by Ash Hart, which gave it the core of its RDMA support (MCDMA's commit c07ca4e was the starting point). It is under the same Apache-2.0 license. See [NOTICE](NOTICE) and [PROVENANCE.md](PROVENANCE.md).

> **Experimental software.** This is a development build: ad-hoc signed, not notarized, and installed only on a Mac whose security settings have been lowered for it. A kernel driver can crash the Mac. Know how to [remove it](#removing-it) before you install it.

## Contents

- [Overview](#overview)
- [Features](#features)
- [The `realmlx5` tool](#the-realmlx5-tool)
- [Installing](#installing)
- [Installing in a virtual machine](#installing-in-a-virtual-machine)
- [Configuration and settings](#configuration-and-settings)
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
| `realmlx5 sriov create enN COUNT [OWNER...] [vectors=N]` | Make 1 to 6. `OWNER` is `host`, `guest` or `reserved`, one for each; the last repeats |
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

### Other programs

These are built in `build/` from a source checkout and are not installed by the package.

| Program | Purpose |
|---|---|
| `cx5-native-check` | The program behind `realmlx5 check` |
| `native-verbs-peer`, `verbs-peer` (Linux) | The two ends of the byte-verifying transfer check |
| `realmlx5-bw` | Sustained RDMA throughput between a Mac and a Linux peer |
| `validation/runners/*.py` | The cross-host runners that drive those over SSH |
| `tools/compare-apple-build.py` | Compares Apple's RDMA family between two macOS builds before a build is listed as audited |
| `tools/kpicheck.py` | Checks the extension's imports against the kernel's export lists |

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
| `RealMLX5EthCqeCompression` | 0, 1, 2 | Compressed receive completions: none, the layout the card prefers, the basic layout |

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

The tool accepts a few more keys that are for tests and experiments. They are listed in `tools/realmlx5_set.c`, and [ethernet-queue-scaling.md](docs/ethernet-queue-scaling.md) explains the ones that matter for tuning. A production build refuses the test-only ones.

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
| `REALMLX5_CQ_MAP` | `0`, `1`, `2` | Completions: polled by the kernel; observed by the process to skip empty polls; reported early by the process with a kernel-verified mirror |
| `REALMLX5_USER_BF` | `64`, `128`, `64s`, `db` | The BlueFlame arm. Needs direct posting |
| `REALMLX5_UC_HOLD` | N | Gives every unreliable connected queue pair N receives of the library's own, so a message that arrives before the application's receive is kept |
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

- **Installation on a Mac with no earlier realmlx5** has not been checked for the current package or script.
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
