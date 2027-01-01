# Architecture

How each part of the driver works, and what was checked on hardware. The [README](../README.md#architecture) has the short form with a diagram.

Unless a section says otherwise, "the lab card" is a ConnectX-5 Ex MCX516A-CDAT with firmware 16.28.2006 on macOS build `26C91`, and the peer is a ConnectX-7 under Linux's mlx5 driver.

## Overview

**The driver object.** `RealMLX5CX5Native` owns the selected PCI function and starts the card through the project's command transport. It runs on any macOS 27 build and refuses another major version.

**Apple's RDMA family.** `IORDMAFamily` has no public interface for a third-party device, so the driver reads its structures at fixed offsets.

- The builds on which those offsets were compared are listed in `driver/abi/apple_build_ids.h`.
- On any other build the registry shows `RealMLX5BuildAudited = No`.
- The Apple provider registers the RDMA device with the family, binds it to the port's Ethernet interface and supplies the callbacks the family calls.

**Userspace.** The provider loads through the verbs provider mechanism. Registered host buffers use the driver's DMA mapping path. The Linux peer uses libibverbs, and the cross-host runner uses SSH only for setup, control and results.

**Ethernet.** Each port is a [macOS Ethernet service](macos-ethernet.md).

- It registers through `IOEthernetController` and `IOEthernetInterface` under the existing PCI owner.
- The network stack assigns `enN` asynchronously, and the RDMA device binds to that same interface.
- macOS owns the service's IP configuration and starts the Ethernet engine when it enables the interface.
- Ethernet uses its own completion and event queues. Changing the queue layout requires the Ethernet stage to be `off` and all earlier Ethernet queues and rules released. See the [queue configuration guide](ethernet-queue-scaling.md).
- The earlier `mcrdmaN` address-only interface has been removed; the [same-port Ethernet and RoCE v2 plan](history/ethernet-roce-plan.md) records that design.

**Firmware version.** The driver reads it from the card and shows it in the registry as `RealMLX5FirmwareVersion`.

**Lifetimes.** Service settings, device-wide `realmlx5 set` controls and the verbs resources an application owns have separate lifetimes. The driver does not choose an RDMA destination; applications select peers when connecting.

## Submission and completion paths

| Setting | Submission | Completion behavior |
|---|---|---|
| `REALMLX5_USER_POST=0` | Kernel posts to the card | Selected CQ mode |
| `REALMLX5_USER_POST=1`, or unset | Process writes its mapped work queue and register page | Userspace reports completions; kernel consumption and checking stay batched |
| `REALMLX5_CQ_MAP=0` | Unchanged | Kernel polling |
| `REALMLX5_CQ_MAP=1` | Unchanged | Read-only observation skips many empty kernel polls |
| `REALMLX5_CQ_MAP=2` | Unchanged | Early userspace completion reporting with a kernel-verified mirror |

**Posting.** A process posts for itself unless `REALMLX5_USER_POST=0` is set, as a process on Linux does. Inline data, atomics, and UD, XRC and DC queue pairs exist only there. With `0`, or where the register page cannot be mapped, the kernel posts and those are refused.

**BlueFlame.** `REALMLX5_USER_BF` selects an arm: `64`, `128`, `64s` or `db`.

- Each needs direct posting and a register mapping the driver grants as write-combined.
- Pushes and multi-request doorbells share bank advancement under the context lock.
- All four arms passed transfer checks on upstream's 0.1.16. The lab's routine check runs `64`.
- Not verified: the final effective mapping attribute, and isolation and removal behaviour.

## Send requests and registrations

### A send request

A basic request is one 64-byte block:

1. The control segment, with the immediate and the fence and solicited bits when requested.
2. The RDMA segment, for WRITE and READ.
3. Either up to two scatter entries (three for a plain SEND), or an inline payload of up to 28 bytes (44 for SEND).

The kernel encoder and the userspace encoder produce identical bytes, and the offline suite checks that.

- Kernel posting validates every scatter entry against its memory region and never inlines, because the bytes live in the posting process.
- The userspace path gathers inline bytes itself.
- With kernel posting every request is signalled. A completion with an immediate carries the raw bits and wc flag 2.

### Larger requests

A queue pair whose owner posts for itself may ask for up to 16 scatter entries and up to 512 inline bytes. Such a request takes as many consecutive 64-byte blocks as it needs, wrapping at the end of the queue; the control segment states the count.

### Memory windows

The same path carries the requests that manage memory windows:

- A bind is a UMR request that points the window's key at a range of a registered region.
- A local invalidate frees a window of the second kind.
- A SEND with invalidate asks the peer to free one of its own. The window's key must allow release by the peer (`en_rinval`).

### Re-registration

`ibv_rereg_mr` builds the new registration first and releases the old one only when that succeeded. A failure leaves the old registration as it was. The region's keys change.

### Requests and receives with no buffer

- A send with no scatter entry, or only entries of no length, is the control segment alone (plus the RDMA segment for a WRITE or READ): a zero-length SEND, or a WRITE with immediate that delivers only its immediate. It touches no remote memory, so it needs no remote key.
- A receive with no buffer names the key the hardware reads as "no memory here". It takes a zero-length SEND, or the immediate of a WRITE of any length. A SEND with bytes cannot succeed into it.
- Message libraries use this pair to signal "the data has been written" without a second buffer. The same holds on a shared receive queue.

### Pinned registrations

A registration wires the caller's range and maps it for the device.

- **Who pins.** The driver, by default. `realmlx5 pin apple` (root) hands pinning to Apple's `ib_umem_get` for registrations made from then on; `realmlx5 pin driver` returns it. The registry shows `RealMLX5ApplePin`.
- **Page size.** The driver walks the IOMMU mapping as device segments and programs the memory key with the largest page size for which every segment is whole pages and the device address shares the process address's page offset.
- **Short lists.** Up to 990 translation entries fit the ordinary command.
- **Long lists.** Up to about two million entries (32 GiB at 16 KiB pages) go as a long command. Its input travels in a chain of command blocks allocated for that command alone. It is given 60 seconds, not 5. After a timeout the chain stays mapped, because firmware may still read it.
- **Sizing.** The page list is sized from the region's length, so alignment in the IOMMU does not decide whether a region can be registered. A mapping more fragmented than the walk allows is refused, not described wrongly.

### The platform's limit

On the lab Mac each Thunderbolt PCIe function has an IOMMU window of about 2 GiB of device addresses (`vm-size` on the `dart-apciec` nodes). It is shared with the driver's own queues and Ethernet buffers. The two ports have separate windows.

Measured on 2026-12-22:

- Single regions up to 1.5 GiB register reliably, at about 30 ms per GiB.
- About 1.7 GiB can be registered at once per port across all processes. After that, registration returns `ENOMEM`.
- Registering the same pages twice consumes the window twice.

| Registry property | Meaning |
|---|---|
| `RealMLX5RegionBytes` | What registrations have put in the window |
| `RealMLX5OwnMappedBytes` | The driver's own memory there: command queue, firmware pages, queue and packet buffers |
| `RealMLX5RegionOverlaps`, `RealMLX5RegionOverlapBytes` | Registrations that covered memory the same context already had registered on the port |
| `RealMLX5RegionSharedBytes`, `RealMLX5RegionSharedPeakBytes` | How much of that is held now, and the most at once |
| `RealMLX5PinFailures`, `RealMLX5PinFailureLast` | Registrations the system refused to pin or map, and the last one's step (1 Apple's `ib_umem_get`, 2 wiring, 3 mapping) and `IOReturn` |

## On-demand paging

A paged registration wires and maps nothing when it is made. Chunks are mapped when the card reports a fault, and given up when room is needed.

### Switching it on

- Paging is on by default: the personality value `RealMLX5OnDemandPaging`. `realmlx5 odp off` or `on` (root) changes it for each port from its next start or `realmlx5 recover`.
- With it on, each port switches on the card's paging capabilities for the transports the card leaves off (XRC, DC, receives from a shared queue), as Linux does, and asks for page-fault events on the completion event queue (`RealMLX5Paging`, `RealMLX5PagingEvents`).
- `RealMLX5CapOdp` is the card's own account of what it can do (`realmlx5 odp`).

### The key-update queue pair

With paging on, the driver makes the queue pair that rewrites a memory key's translation entries while traffic runs. This is Linux's UMR queue pair: service type 0xc, a send queue only, its own domain and completion queue.

The driver tries it once at start on a key of its own: made free with `pg_access`, brought to life with eight entries, emptied, destroyed.

| Registry property | Meaning |
|---|---|
| `RealMLX5PagingUmr` | The trial worked |
| `RealMLX5UmrStage` | How far it got; 10 is all of it |
| `RealMLX5UmrLastError` | What the card answered, if it failed |

### Which registrations are paged

A registration is paged when its port has paging on and either:

- its process asks with `IBV_ACCESS_ON_DEMAND`, or
- it is at least `realmlx5 odp above MiB` long. The default is 0: only when asked.

A registration that asks for `IBV_ACCESS_ON_DEMAND` on a port without paging is refused with `EOPNOTSUPP`. The provider library passes the flag, and the device carries the kernel capability the core checks before it calls the driver (`IBK_ON_DEMAND_PAGING`, bit 2 of `kernel_cap_flags`).

What a process can read of the card's paging capabilities stays empty, on the command channel too, so that no library takes the device for one that pages its whole address space.

### At registration

The key is made, and every one of its entries is then written as absent through the key-update queue pair. The card does not empty a new key's table: without this it would use what an earlier key left there, with no fault. This was seen on the card, as whole chunks written to memory that was no longer the key's.

### Handling a fault

When the card reports a fault (`RealMLX5PageFaults`), a thread takes it under the provider's command lock and reads it as Linux's `mlx5_ib_pfault` does.

1. **Find the request.** A remote read or write names the key and address. A send or receive names its queue and index, and the scatter list is read from the queue's own storage.
2. **Map the chunks.** The region's chunks that the request touches are wired and mapped one by one, up to 128 MiB or half the budget ahead. Each chunk is a whole number of 16 KiB pages.
3. **Write the entries** through the key-update queue pair.
4. **Answer the fault.**

A region keeps the chunk size set when it was registered: `realmlx5 odp chunk MiB`, a power of two from 1 to 256, 16 by default.

A request whose pieces name no paged region of the port is failed. Resumed, the card would report it again without end.

### Reading ahead

After the answer, while the transfer goes on, the same thread reads ahead.

- A fault that begins inside or at the end of what the region's last fault left mapped "follows on". The chunks after it are mapped before the card asks.
- It maps one chunk the first time and twice as many each time, up to `realmlx5 odp ahead MiB`: 128 by default, a quarter of the budget at most, 0 for never.
- It then gives up chunks until there is room for the next fault and what would be read ahead after it, so that a fault does not wait for that.
- Both stop as soon as another fault waits.

`realmlx5 odp` shows what each step cost (`RealMLX5PagedTimes`).

### Giving chunks up

- When more than `realmlx5 odp budget MiB` (1024 by default) of paged regions would be mapped, or the system says the mapping window is full, the chunk used longest ago has its entries taken away. Once the card has answered that, it is unmapped and unwired.
- macOS gives no notice that a process's pages are going away. So the driver holds what it mapped until it gives it up itself or the region is unregistered.
- Pinned memory that finds the window full takes room from paged chunks, which come back on a fault. Pinned memory cannot be taken that way. Linux has neither rule, having no such window.

### Size limits

A paged region has no size limit of the driver's, as on Linux where the card takes long translation offsets (this one does). The key's pages are the system's 16 KiB.

What bounds paged regions is the card's table:

- 8 bytes a page, half a MiB a GiB.
- It is kept in host memory the card asks for when the key is made, mapped through the same window as everything else.
- A port's paged regions may take `realmlx5 odp table MiB` of it together: 256 by default, which is 512 GiB of regions. One that would pass that is refused before the card is asked.

The card asks the host for that memory while the command that makes the key waits.

- Those requests are answered whole, in one command each, as Linux answers them. Answered 256 pages at a time, the card asked again for the rest, and a key of 16 GiB or more was never made.
- Pages the card wants to give back are taken one command to a request, for the same reason. Taken in a run, each command brought a new request that nobody read, and a 32 GiB key's table overflowed the event queue.

### Reads that fault

A read that faults at the Mac is asked of the peer again from its beginning. So the whole destination of a read is mapped in one answer, past the budget if need be. One the window cannot hold fails.

After a read, what is mapped ahead is one whole read of the same size or nothing. A read that finds only its first part mapped faults in the middle and starts again.

### Queues made on the command channel

A fault on a work request is read from the queue's own storage. For a queue pair or receive pool that a process made on the command channel, that storage is the process's registered memory.

- When the object is made, the driver records which memory holds its queues and how they are laid out (`create_qp_in`, `create_rmp_in`).
- It reads the request through its own wiring of that memory, never by the process's address.
- Not recorded: receive queues made as XRC or tag-matching objects.

Linux does not do this for the card's transport fault scheme, and UCX there gives up its command-channel queues when paging is in use.

### Read-only memory

A region registered with write access over memory its process may not write (a `PROT_READ` mapping, constant data) has each such chunk mapped for reading alone when the access that faults only reads it: a send or a write taken from it, or a read served from it (`RealMLX5PagedReadOnlyChunks`). A receive, a read or a remote write into such a chunk is answered as failed.

Linux asks for writable pages whenever the region is writable. Pinned, such a registration is refused outright.

### What paging cannot do

- The card reports no fault for a datagram receive, for an atomic, or on an unreliable connection. Paged memory must not be used for those.
- A paged region cannot be re-registered.

### Counters

| Registry property | Meaning |
|---|---|
| `RealMLX5PagedRegions`, `RealMLX5PagedMappedBytes` | Paged regions, and how much of them is mapped |
| `RealMLX5PagedChunksIn`, `RealMLX5PagedChunksOut` | Chunks mapped and given up |
| `RealMLX5PageFaultsResolved`, `RealMLX5PageFaultsFailed` | Faults answered each way |
| `RealMLX5PageFaultFailure` | The failing step in the top four bits: 1 no such paged key, 2 a kind not handled, 3 the queue or request not found, 4 wiring or mapping refused, 5 the window full with nothing to give up |
| `RealMLX5PageFaultLast` | The last fault as reported |

### Measured

All on the lab card, one port, byte-verified.

| Date | Case | Result |
|---|---|---|
| 2026-12-26 | 256 MiB regions, 16 MiB requests, once mapped | 48 to 56 Gbit/s in all four directions |
| 2026-12-26 | The same through a 64 MiB budget | 25 to 33 Gbit/s |
| 2026-12-26 | A 2.5 GiB region (more than the window holds), default budget, no reading ahead | 22 to 30 Gbit/s |
| 2026-12-26 | The same with reading ahead | 41 to 45 Gbit/s; chunks of 16, 32 and 64 MiB differed little |
| 2026-12-27 | The 2.5 GiB sweep, 16 KiB pages | 45 to 53 Gbit/s |
| 2026-12-27 | Registering 32, 128 and 500 GiB | 0.1, 0.4 and 1.7 s; 512 GiB refused at once |
| 2026-12-27 | UCX port, reads of 128, 256, 512 MiB and 1 GiB into a paged buffer | 6,560, 6,590, 6,410 and 6,200 MB/s |
| 2026-12-27 | UCX port's tests with paged buffers, queues made on the command channel | 805 of 805 for RC and again for DC; about 11,600 faults each, none failed |

A chunk cost about 0.5 ms to wire and 1.2 ms for each of its two key updates. Nearly all of the latter was a sleep while waiting for the card's answer, since replaced by a short busy wait.

## Queue sizes

### Kernel-posted queue pairs

- Send and receive queues have 32 to 1024 slots each, the next power of two above the request. One slot always stays free, so the limits are 1023 requests each way.
- A completion queue has 32 to 16384 slots, one of them free.
- At the smallest size the layout is the original single 16 KiB page.
- The kernel keeps one record per outstanding request, and the provider mirrors them. Both allocate the records with the queue.
- The kernel counts outstanding requests against the completion queue and refuses a post the queue could not complete.

### The shared layout

`driver/abi/cx5_user_post.h` and `driver/abi/cx5_cq_observer.h` define where the queues, the doorbell record and the kernel's capability block (or, for a completion queue, the live word) sit in each buffer, for the kernel and the provider alike.

- A userspace mapping covers an object's whole buffer or is refused.
- The capability block names the queue sizes, so a provider with a different layout refuses the queue.
- The kernel and the provider carry the same interface number (3) and never pair across numbers.

### Queue pairs the process posts to

These are sized as rdma-core's mlx5 provider sizes them, because applications built for Linux depend on it.

- **Send queue.** Counted in 64-byte blocks. A request is given the blocks its largest form needs (`realmlx5_request_blocks`: the sizes of Linux's `sq_overhead` plus the data segments or inline bytes asked for). The queue is the next power of two of requests times blocks, up to 32768 blocks. The reported `max_send_wr` is the queue divided by the blocks of one request. Up to 8191 requests may be asked for.
- **Receive queue.** The request rounded up to a power of two, 32 to 8192 entries, every entry usable and that count reported. An application sizes its completion queue from what it asked for.
- **Scattered receives.** Up to 16 pieces. A queue entry is 16 bytes for each piece the queue pair was created for, rounded up to a power of two (rdma-core's `mlx5_calc_rcv_wqe`). The device is told the entry's size (`log_rq_stride`). A receive with fewer pieces ends with an entry of no length that names the "no memory here" key. `mlx5dv_init_obj` reports the entry's size as the queue's stride.
- **Completion queue.** Up to 16383 entries.
- **Not counted.** The kernel does not count such a queue pair's requests against its completion queue. The application sizes its completion queue for what it keeps outstanding.

The device reports 16 pieces for sends, receives and reads, and 8191 requests.

Provider and kernel compute these from the same header, and the provider refuses a queue pair whose granted size differs from its own computation. A provider and a kernel extension from different builds may therefore refuse every such queue pair: install both together and restart.

Checked on hardware on 2026-12-25: `validation/mac/verbs_ud_check.c` receives into a header piece and a payload piece.

## Unsignalled sends

A send request without `IBV_SEND_SIGNALED` produces no completion when it succeeds.

- A send queue completes in order, so the completion of a later request releases every unsignalled request posted before it. The kernel's work queue and the provider's mirror both release them that way.
- Both treat a completion that would skip a signalled request still waiting as one the queue cannot have produced.
- An unsignalled request that fails completes itself, and the requests flushed after it complete one by one.

**Kernel-posted queue pairs.** Every request, signalled or not, holds a send-queue slot and a completion-queue credit until a completion releases it, because a failure would need the entry.

- An unsignalled request is refused (`ENOMEM`) when it would take the last slot or the last credit, so a signalled request can always follow.
- Memory referenced by unsignalled requests that nothing has released yet cannot be deregistered until a later completion, a reset or the queue pair's destruction.

**Userspace-posted queue pairs** have neither check, as on Linux: the application signals often enough to keep its queue moving.

Checked on hardware on 2026-12-22 (build `4CFE4723`): byte-verified WRITE, READ and SEND at depths 31, 64, 256 and 1023 in the kernel-posted, userspace-posted and BlueFlame modes, with either side initiating.

## Shared receive queues

A shared receive queue (SRQ) holds receives that any queue pair created on it may consume.

- It needs userspace posting (`RealMLX5UserQueues`). The process maps the queue's buffer, writes receives into it and publishes the count posted. The kernel creates and destroys it and nothing more.
- In firmware it is a receive memory pool (`CREATE_RMP`) of 32-byte entries: a 16-byte header, then one scatter entry.

### Two forms

The kernel names the form it created in a byte beside the doorbell record.

| Form | When | How it works |
|---|---|---|
| Ring | Firmware reports `basic_cyclic_rcv_wqe` (registry: `RealMLX5CyclicReceivePool`) | The hardware takes entries in index order. The process writes receive number n to entry n modulo the size, and may not reuse an entry until its own completion has been read. A completion names its receive number modulo 65536. UCX uses this form by default |
| Linked list | Otherwise | The form Linux's mlx5 uses for a basic SRQ. Each header names the next free entry, the process keeps the free list, and a completed entry is linked back after the tail |

**Why the ring exists.** With a list the hardware reads each entry's link from host memory to find the next one. Across the Thunderbolt tunnel that held two or more queue pairs sharing an SRQ to about 520,000 messages a second in total (17 Gbit/s at 4 KiB), whatever their number or depth, with no retransmission on the wire. The same runs on a ring reach the link's rate.

### Rules

- **Size.** 31 to 4095 receives: the next power of two above the request, less one. One scatter entry per receive. Up to 64 per process and 256 per device.
- **Limit event.** `ibv_modify_srq` with `IBV_SRQ_LIMIT` asks for one `IBV_EVENT_SRQ_LIMIT_REACHED` once fewer receives than the limit are left (`MODIFY_RMP` for a basic queue, `ARM_XRC_SRQ` for an XRC one). `ibv_query_srq` reads the limit as 0 again after the event. The limit named at creation means nothing, and the size does not change. All as with Linux's mlx5.
- **A queue pair on an SRQ** has no receive queue of its own. Its buffer starts with the send queue, and `ibv_post_recv` on it is refused. As in Linux it names an XRC domain, which the driver holds while any SRQ exists.
- **Completion queue room.** The completion queue a queue pair receives on holds back room for the whole SRQ, once for each SRQ it serves, so shared receives can never overflow it. A queue pair is refused if its completion queue is too small for that.
- **Kernel-polled completion queues** pass SRQ receive completions through with the entry number, and the provider turns that into the receive's identity.
- **Destroying a queue pair** discards its receives that are complete but unread. The provider returns their entries to the SRQ if the completion queue is mapped. With an unmapped completion queue those entries stay taken until the SRQ is destroyed, and on a ring a taken entry stops posting when the ring comes round to it.
- **Header.** Apple's `<infiniband/verbs.h>` omits the SRQ types and functions although `librdma` exports them; `driver/abi/cx5_srq_verbs.h` declares them.

### Measured

On the lab link, 4 KiB SENDs received on the Mac through a ring, payload verified with one queue pair, no errors:

| Case | Rate |
|---|---|
| One queue pair, depth 129 | 48 Gbit/s |
| One queue pair, depth 512 | 50 Gbit/s |
| 2, 4 and 8 queue pairs sharing the SRQ | 50 Gbit/s |
| The Mac sending, from queue pairs with or without an SRQ | 39 to 48 Gbit/s |

The limit event was checked on 2026-12-25 with `validation/mac/verbs_dc_check.c`. The linked-list form was measured on the same card before the ring existed and is no longer exercised on it.

## XRC

XRC lets one connection between two hosts serve many receive queues: the sender names the receive queue in each request.

| Object | What it is |
|---|---|
| XRC domain (`ALLOC_XRCD`) | Groups the receive queues and targets that may be combined |
| XRC receive queue (`CREATE_XRC_SRQ`) | Belongs to a domain; completes on the completion queue named when it was made |
| Target queue pair | Has neither queue of its own. Belongs to the domain, not to a process: Apple's core creates it without a process context, as Linux does |
| Initiator | A send queue only. Must be posted by its owner, so XRC needs `RealMLX5UserQueues` and directly read completion queues |

- **Placeholders.** Firmware requires every queue pair to name a protection domain, completion queues and a receive pool even where it has none of its own. So while any XRC object exists the driver holds a second domain, a protection domain, a completion queue nobody reads and an XRC receive queue nobody fills. Linux's mlx5 keeps the same defaults.
- **Sending.** A send carries a 16-byte XRC segment after the control segment, with the remote receive queue's number.
- **Receiving.** A completion names the receive queue it used and the target it arrived on. The provider finds the receive by the queue's number.
- **Reset and destroy.** Resetting a target discards its completions on every XRC receive queue's completion queue. Destroying an XRC receive queue discards those that name it.
- **Not accepted.** Memory-window requests on an initiator.

## DC

A DC (dynamically connected) initiator is connected to nobody. Every request names its destination, a DC target on some host, and the card connects and disconnects as needed. The sequences and layouts are those of Linux's mlx5 driver and rdma-core's mlx5 provider.

### How an application asks

Both kinds are created as the verbs driver queue-pair type. Which kind, and a target's 64-bit access key, travel in the driver's own part of the create request. Records there are tagged and searched for, so neither side depends on the size of the library's own part.

Applications use `driver/abi/apple_verbs_dc.h`:

- `mlx5dv_create_qp` with the DC attribute, as on Linux.
- `ibv_create_ah`.
- `realmlx5_dc_address`, which sets the destination (address handle, target number, key) for the requests posted after it. Linux sets it per request through its extended posting interface, which this provider does not have.

### The objects

- **Initiator.** A queue pair of service type 5 with a send queue only. Like an XRC initiator it names placeholders for the receive side. Its state changes name no peer: the move to ready-to-receive gives only the path MTU and the source address. Each request carries a 48-byte address segment after the control segment, so a request takes at least two 64-byte blocks. It needs userspace posting.
- **Target.** Receives on a basic shared receive queue and reports on that queue's completion queue; the driver holds both while the target exists. Nothing exists in firmware until the target is moved to ready-to-receive, when `CREATE_DCT` is issued. The provider then learns the target's number by querying it. Destroying it issues `DRAIN_DCT`, reads `QUERY_DCT` until the card reports it drained (Linux waits for an event), then `DESTROY_DCT`.
- **Address handle.** The process's own. The kernel resolves the destination's Ethernet address, and the provider builds the address segment from it. RoCE v2 only.

### Checked

Against Linux mlx5 on the lab link, 2026-12-24: each side's initiator sent four messages (one inline, one gathered from three pieces) to the other's target, wrote a block into the other's memory and read it back. `validation/mac/verbs_dc_check.c` builds on both systems.

Not covered: more than one target per initiator in one run, error and retry paths, throughput.

## Unreliable datagrams

A UD queue pair is connected to nobody. Each send names an address handle, the destination's queue pair number and a key. It exists only where the process posts for itself, which is the default.

- **States.** Created as service type 2. The move to INIT takes the port, the partition index and the key; to ready-to-receive nothing; to ready-to-send the first send sequence number. `ibv_query_qp` returns the state and the key.
- **Sending.** A send carries a 48-byte address segment after the control segment (the key, the destination queue pair, the address handle's route), then the data. Only SEND and SEND with immediate exist.
- **Receiving.** A datagram has 40 bytes of network header in front of the payload. Its completion carries the sender's queue pair number and `IBV_WC_GRH`. The library reads both from the completion entry. The kernel's copy of the entry has no header flag, so the library's cross-check leaves that flag out.
- **To itself.** An address handle to the port's own address is built by the library and never reaches macOS's resolver. The card loops such a datagram back.
- **Multicast.** `ibv_attach_mcast` and `ibv_detach_mcast` add a queue pair to a group's receivers and take it out (`ATTACH_TO_MCG`, `DETACH_FROM_MCG`). An address handle may name a group. Apple's core computes a group's hardware address from its address, so nothing is looked up. A sender that is in the group may be handed its own datagram, as on Linux. A group still attached when the queue pair is destroyed is given up first.
- **Not built.** The sender and header flag on a shared receive queue, and UD where the kernel posts.

Checked on hardware on 2026-12-25 with `validation/mac/verbs_ud_check.c`, which builds on both systems:

- Plain, inline and immediate datagrams of up to 4000 bytes each way, checking the sender, the header flag and the immediate on receipt.
- Both sides join a group, each sends to it and the other receives. After both leave, nothing arrives.

## Connection-establishment options and wide completion entries

- **ECE.** Apple's verbs library exports `ibv_set_ece` and `ibv_query_ece` without declaring them; `driver/abi/apple_verbs_ece.h` declares them. Every queue pair is created with version 1 and no option, as rdma-core creates one, and the device's offer is returned. Options named before a move are written with it, and the device's answer is readable afterwards. Two unlike cards offer different options; an application that sets what it was offered without negotiating may stall, as it would on Linux.
- **128-byte completion entries.** `mlx5dv_create_cq` with a 128-byte entry size gives a queue the process reads itself, in twice the buffer, with or without a completion channel. With it the device can place small received payloads in the completion entry (scatter to CQE), which the library copies out.

## Completion channels

A process can sleep until a completion queue has something to read. It creates a completion channel, creates the completion queue on it, asks the queue to notify (`ibv_req_notify_cq`), and blocks in `ibv_get_cq_event`. Apple's kernel core and verbs library carry the channel itself; the driver supplies the events.

### Where the events come from

The driver asks macOS for a third MSI-X vector, used for nothing else, and creates an event queue of 1024 entries on it. The registry shows `RealMLX5CompletionEvents`.

| Vectors the function has | Where the completion event queue goes |
|---|---|
| Three or more | Its own vector |
| One or two (a virtual function in a macOS guest is given one MSI message; it may have two) | Vector 0, beside Ethernet's. That interrupt serves both whether or not the interface is up. Registry: `RealMLX5CompletionShared` |
| Neither possible, or the event queue is not granted | Creating a completion queue with a channel is refused. Everything else works as before |

**In a virtual machine** the same interrupt can also be another machine's ring: the doorbell of the VFIO project's shared memory between machines. The driver tells the machine's IOMMU driver of each interrupt by a named call, `VFIOGuestXvmKick`, for as long as that driver answers it (`RealMLX5GuestRing`). It does nothing of the kind on a Mac.

### How it works

- **With and without a channel.** A completion queue created with a channel reports to that event queue and can be armed. One created without a channel is created exactly as before and refuses the request.
- **Arming.** One call into the kernel. The kernel arms from the consumer index in the queue's record, so the provider first lets the kernel consume whatever the process has read ahead of it. Otherwise those entries would raise the event at once.
- **On the interrupt** the driver reads the event queue, calls the core's handler for each completion queue named, and arms the event queue again. This runs under a lock of its own that is never held across a firmware command.
- **Allowed commands.** Apple's core leaves the notify command out of the commands it allows a device by default. The driver adds it, as it does poll, post-send and post-receive.
- **Blocking.** On macOS `ibv_get_cq_event` is a blocking call into the kernel, and the channel is not a file descriptor. A process exits cleanly with a thread blocked in it.
- **Register page.** A queue is armed only through the register page it was made on. Where the process has its own page (the default) a queue with a channel is made on that page: the kernel writes the arm word in the queue's record and the library rings the page. An application that arms its queue itself, as rdma-core's `mlx5_arm_cq` does, reaches the card.
- **Joined to a command channel.** A completion queue of a context joined to a command channel is made under that process's identity, and the device refuses such a queue on the kernel's event queue (`CREATE_CQ` status 5, syndrome 0xc43f4). It is made on the event queue of the shared identity instead, which reports on the same vector.
- **Moderation and resize.** `ibv_modify_cq` sets event moderation (`MODIFY_CQ`: a count of completions, or a period of up to 4095 microseconds). `ibv_resize_cq` succeeds for a size the queue already holds; a queue is not made larger. Apple's header leaves the moderation types out: `driver/abi/apple_verbs_more.h`.
- **Limits.** One completion vector. No solicited-only testing beyond the request being accepted.

### A descriptor for event loops

`realmlx5_comp_channel_fd` (`driver/abi/apple_verbs_wait.h`) gives a channel a descriptor that `poll`, `select` or `kqueue` can watch. It is readable while the channel has an event to take.

- It is a kqueue on the event port of a command connection the library opens for the channel.
- The kernel tells that connection about each completion queue of the channel just before it calls the core's handler. So the descriptor is readable a moment before the event can be taken, and never after.
- Take events with `realmlx5_get_cq_event`. It returns `EAGAIN` when there is none, as a non-blocking channel does on Linux.
- Apple's `ibv_get_cq_event` does not call the provider, so an event taken with it leaves the descriptor readable.
- A connection may watch only queues of its own process. Each channel uses one connection, and it covers queues made on the channel before or after the call.

Checked on hardware on 2026-12-25 with `validation/mac/verbs_wait_check.c`, along with the own-page and joined-context cases.

### Measured

On the lab link, 4 KiB messages, no errors, no wait reaching the test's 50 ms cap:

| Case | With events | Polling |
|---|---|---|
| One request at a time from the Mac | 32,000 a second at 35% of a core | 83,000 a second at 100% |
| Depth 256, Mac sending | 43.5 Gbit/s | The same |
| Depth 256, Mac receiving | 50 Gbit/s | The same |
| Depth 32, Mac receiving | 0.5 Gbit/s, 1,921 receiver-not-ready replies | 26 Gbit/s, 10 replies |

A sleep and wake costs about 19 microseconds. At depth 256 events cost nothing because the queues are rarely empty.

The depth-32 result is the protocol's behaviour, not a fault: a receiver that sleeps with a shallow queue runs out of receives while it wakes, and the sender is told to wait and retry. A sleeping receiver needs a deep queue or a shared one.

## Unreliable connected queue pairs and MLX's JACCL

`IBV_QPT_UC` is offered where the device reports the type: service type 1 in creation and in each move, sends and writes only. The moves take what Linux's mlx5 names for the type: no acknowledgement, retry or read value, and of the rights only remote write. `validation/mac/verbs_uc_check.c` makes the calls MLX's JACCL backend makes, with its values, and builds on Linux as well.

### Why JACCL needs more

JACCL posts each receive only as it enters an operation, whatever its peer has sent by then.

- Apple's Thunderbolt RDMA device holds a message until a receive is posted, and lets a sender send only what the other end has room for.
- A RoCE card drops a message that finds no receive. JACCL then takes its peer's next message for the lost one.

### The hold

The library can do what the Thunderbolt device does, between two ends that both use it.

- `REALMLX5_UC_HOLD=N` gives every unreliable connected queue pair N receives of the library's own, into buffers of `REALMLX5_UC_HOLD_BYTES` (524288 unless named). A message that arrives is kept; the application's next receive is given it, copied.
- Each end may have N messages sent and not yet taken. A send beyond that waits in the library, and is posted when the other end reports buffers free. That report is a send of no bytes with an immediate value that the library takes for itself.
- `REALMLX5_UC_HOLD_CREDIT=0` turns the waiting off, for a peer that does not hold. Then more than N messages ahead of the application are lost.
- A message larger than a buffer puts the queue pair into error.
- A message handed over as its receive is posted raises no completion event: the queue is to be polled. The library acts only inside the application's own calls.

### Library settings

Settings are read from the environment, then from `~/.config/realmlx5.conf`, then from `/usr/local/etc/realmlx5.conf` (lines of `NAME=VALUE`). So a program that something else starts can be given them without being changed.

`REALMLX5_QUIET=1` stops the library's lines on standard error that say which path a queue took (`REALMLX5_USER_POST ...`, `REALMLX5_CQ_OBSERVER ...`). The test runners require those lines, so they are on by default.

### Checked

On hardware on 2026-12-25 with MLX 0.33.0, unmodified, two ranks on one Mac: both on one port, and one on each port through the switch.

- Without the hold, one rank ends a message behind and stops.
- With `REALMLX5_UC_HOLD=8`, sums of 64 bytes to 64 MiB and twenty of 16 MiB are right on both ranks, also with either rank entering each operation 0.3 s late.
- Not checked: two Macs, more than two ranks, JACCL's ring.

Through the lab switch a 100 Gb/s Linux sender still loses unreliable connected messages towards the Mac, because the switch drops and does not pause the sender. Nothing here changes that.

## Object events and queue pair state

### The first connection to a new address

macOS resolves a neighbour's hardware address when it sends something there itself. The core's lookup for a queue pair or an address handle sends nothing. So towards an address nothing has talked to (typically a link-local one after a restart), the move to ready-to-receive fails with `EIO` however often it is repeated.

The library then sends one datagram to that address's discard port out of the port's own interface, which starts the lookup, and asks again, three times at most. Checked on hardware on 2026-12-25: the first connection after a restart, with the peer absent from the neighbour table, succeeded.

### Async events

Some things happen to an object without the process asking: a request moves a queue pair to the error state, a completion queue overflows, the port goes down. Verbs reports these as async events.

**What Apple's library lacks.** In macOS build `26C91` nothing opens the event file for a context, and `ibv_get_async_event` reads with POSIX `read` on a handle that is not a file descriptor, so it always fails.

**What the provider does.**

- It opens the event file when it opens a context, before any object exists, and closes it itself. An object reports to the file its context had when it was created.
- `driver/abi/cx5_async_verbs.h` declares the event structure, which Apple's header omits, and supplies `realmlx5_get_async_event`. Use it in place of `ibv_get_async_event`. `ibv_ack_async_event` works as it is.

**Which events.**

- Port up and down, dispatched from the driver's port sampling.
- From firmware, through the completion event queue: queue pair fatal, request and access errors, communication established, send queue drained, path migration, last receive taken from a shared queue, completion queue error, and shared receive queue error and limit. The registry shows `RealMLX5ObjectEvents`.
- Without the completion event queue, or if firmware refuses the list, there are no object events and everything else works as before.

**Delivery.**

- For each event the driver finds the object by its number and calls the handler the core stored in that object's wrapper.
- An object is on the driver's event list from creation until its destroy begins, or until its process exits. So an event never reaches a wrapper the core has freed.
- An event that names nothing listed is counted (`RealMLX5ObjectEventStrays`) and dropped.
- An event stays queued until it is read. A process that reads one must acknowledge it before destroying the object it names, as on Linux.
- As with completion channels, there is no file descriptor to `poll`.

### Querying and the error state

- **`ibv_query_qp`** answers from the kernel. The state is the one firmware holds (`QUERY_QP`). The connection values are the ones the queue pair was connected with, and the capacities are the real queue sizes. The address vector is not filled in.
- **`ibv_modify_qp` to the error state** is accepted from any state but reset, with the state as the only attribute. Firmware stops the queue pair and completes everything outstanding, and anything posted afterwards, as flushed. This is how a message library drains a connection. Asking again is harmless. With kernel posting, a send to a queue pair in the error state is refused at the call. Only a reset follows, after which the queue pair can be connected again.

### Read depths

A queue pair's RDMA read depths are the caller's.

| Attribute | Given with | Meaning | Rounding |
|---|---|---|---|
| `max_dest_rd_atomic` | The move to RTR | Inbound reads the queue pair holds resources for (`log_rra_max`) | Up, so a peer may always have outstanding what it was told |
| `max_rd_atomic` | The move to RTS | Its own reads that may be outstanding (`log_sra_max`) | Down, so this side never exceeds what the peer granted |

- The device's own limits are `max_qp_rd_atom` and `max_qp_init_rd_atom` (`log_max_ra_res_qp` and `log_max_ra_req_qp` in its general capabilities; registry: `RealMLX5ReadResponderMax`, `RealMLX5ReadRequesterMax`). A request above either is refused with `EINVAL`.
- `ibv_query_qp` reports the programmed values.
- A queue pair that asks for no inbound reads is connected without the remote read right.
- UCX issues up to 16 reads at once; its own tests pass on the card.

### Checked

On hardware on 2026-12-23, with `validation/mac/verbs_extras_check.c` on both ends, in kernel mode and with direct posting. 47 of 47 checks passed in each mode:

- Empty receives took a 4 KiB WRITE with immediate, an empty WRITE with immediate and an empty SEND. The Mac sent the same three into the peer's empty receives.
- A peer WRITE with a wrong key produced the access-error event for the right queue pair, and `ibv_query_qp` then reported the error state.
- A requested move to the error state flushed two waiting receives, and the queue pair reset.

A queue pair cannot be connected to its own port on macOS (Apple's address resolution refuses it), so these checks need a peer.

## Command channel for processes

A process that drives its own Ethernet queues, such as DPDK's mlx5 driver, builds firmware commands itself. The driver gives a process a connection for that, modelled on the DevX interface DPDK's mlx5 driver uses on Windows. The process side is one header, `driver/abi/realmlx5_devx.h`.

It is separate from the verbs provider and from the macOS Ethernet interface, and the port stays in ordinary use while a process holds a connection.

### Who may do what

| Caller | May |
|---|---|
| Any account | Open a connection and make RDMA objects |
| Root, or an administrator account (a member of `admin`) | Also the Ethernet objects, the port's rules and settings, and steering. Linux keeps these for `CAP_NET_RAW` and `CAP_SYS_RAWIO` |

The connection is an IOKit user client on the port's driver object. Opening it creates a firmware user context, whose id is the process's identity to firmware. 32 connections per port.

### Commands, memory and doorbells

- **Commands.** The process hands over a command and gets the reply. The kernel passes only the opcodes in `driver/common/cx5_user_command.hpp` (what DPDK 26.11 sends for queues, RSS, counters and queries), writes the process's identity into each, and records every object created.
- **Destroys.** Register access and every destroy are not on the list. A process names an object by the handle the driver returned, and the driver sends the destroy it recorded. Closing the connection, or the process dying, destroys what is left, newest first, then the context.
- **Memory.** The process registers ranges of its own memory. The driver wires them, maps them for the device and registers the page list with firmware under the process's identity. A queue is then created on that memory by id and offset. The caller may cap the page size (4 KiB up to 1 GiB) and is told what was used.
- **No raw addresses.** The driver sets the "this names registered memory" bits itself on every command that holds a buffer or a doorbell record, so those fields are never read as device addresses. It refuses a memory key over raw device addresses.
- **Doorbell page.** Allocated with a command and mapped by its handle. It is one 16 KiB page of device registers, available only where the device was configured for 16 KiB doorbell pages. A mapped page is freed only when the connection closes.
- **Another function.** No command is passed that names another function of the card (the tunnel field of a command's header), and no general object is made as an alias of another function's object.

### Events

- **Event queue.** Firmware lets a process's completion queue name only an event queue created under the shared identity. The driver makes one such queue when the first process connects and tells the process its number. Where the device has a completion interrupt the queue is on it and armed.
- **Completion events.** A process may poll, or ask once per connection to be told. It then arms a queue the usual mlx5 way, and when the queue reports the driver sends a message carrying the queue's number to a Mach port the process holds. The port can be waited on directly or put in a kqueue. A queue reports once per arming.
- **Isolation.** The driver tells only the connection that created the completion queue. A process that does not read loses events, not kernel memory. Closing the connection stops delivery before anything is freed.
- **Link and removal.** A connection that asked for events is also told when the link comes up or goes down and when the device is going away. Not run on hardware.

### Receive steering

**By address and type.** One call sends frames for a destination address and Ethernet type to a receive interface (TIR) the process created.

- The rule goes into the port's own steering table, in the group that matches exactly that pair.
- A pair the port already receives is refused.
- The rule is removed by its handle or with the connection, and put back when the port's table is rebuilt.

**Wider rules.**

| Rule | Takes | Limit |
|---|---|---|
| Address, no type | Every frame to that address that no typed rule took | One per address, sixteen per port |
| No address, no type | Every frame nothing else took: promiscuous receive for what the port itself does not want | One per port |

Both sit in groups of their own behind all of the port's rules, so they never take a frame the port asked for.

**Rules with a match of the process's own.** A second table, one level below the port's, holds rules whose match the process writes itself.

- The match is any of the outer headers in firmware's 64-byte layout: addresses, type, VLAN, IP protocol and addresses, TCP and UDP ports.
- Each distinct mask is a group. A mask that covers more bits sits earlier, so the more specific rule wins.
- Sixteen masks per port, 64 rules per mask, 256 rules per connection.
- The table sees only frames a process sent to it, with an address-only rule or the catch-all. So the port's own traffic never reaches it. This differs from Linux, where a process's rules come before the kernel's on a shared port.

**The whole port.** One connection can claim the port. A table that forwards everything to the match table is made the first table frames meet, so every received frame goes to the process's rules and macOS receives nothing on the interface.

- The port's own rules are not changed, and its table is made the first again when the connection releases the port or closes.
- Taking the interface down and up claims again for a connection that still holds it.
- Firmware 16.28.2006 refuses a one-entry table for this (0x3, 0x31ed04) and takes a two-entry one.

### Transmit steering

A connection that owns transmit flow tables can have the frames of one of its send queues passed to one of those tables.

- The port has no transmit table of its own. The driver makes a first one for the first such entry, with one group that matches the send queue a frame came from (`source_sqn`), and destroys it with the last entry.
- While it exists every frame the port sends meets it once. A frame from any other send queue, the system's included, matches no entry and leaves as before.
- An entry is removed by its handle, before its send queue or its table is destroyed, and with the connection. A process's own table is never at level 0.
- 64 entries per connection, 256 per port.
- RDMA has transmit tables of another type on this hardware and is expected not to meet this one. That is to be checked on hardware.

Offline tests only; not yet run on hardware.

### Steering memory

A connection with the steering capability writes the entries of its own tables into the device's memory, as rdma-core's software steering does. The driver hands that memory out in pieces.

- It reads where each kind starts and how much there is from the device (`device_mem_cap`), and chooses where a piece lies so that no two owners share one.
- It creates the piece under the process's identity and records it like any other object.
- A process cannot create steering memory with a command of its own.

| Kind | Status |
|---|---|
| Entries | Checked on the ConnectX-5 Ex |
| Header rewriting | Checked on the ConnectX-5 Ex |
| Patterns of header rewriting | Only on a card with steering format 1 or later (ConnectX-6 Dx on). Offline tests only |

A piece is a power of two of the device's blocks and at most 16 MiB. A port has at most 16 MiB out at once, because firmware 16.28.2006 on the ConnectX-5 Ex stops answering past that. Whether later cards need the limit is not known.

### Other calls

| Call | What it does |
|---|---|
| Counter blocks | A flow counter made as a block (128 times a power of two) is one object. A rule names the object and an offset. A query may read a run of counters inside one object, and may have the device write the result only through a memory key the connection made. The driver checks both. Offline tests only |
| Device clock | The free-running counter that packet timestamps count, read from the device's registers |
| Several processes | A connection can hand out its name, and another process's connection can attach by it before doing anything else. Both then use one context. Memory a process registers stays its own. The context lasts until the last connection closes |
| Send rate limits | The kernel hands out the device's rate-table entries. A process gives firmware's 48-byte rate context and gets an index for its send queues. Eight per connection |
| Pause frames | On or off in each direction. It is the port's setting, as `ethtool -A` is: the system and RDMA get it too, and it is not put back at close |
| Counters | The port's 19 IEEE 802.3 counters. They count everything on the wire, whoever sent it |
| Port | Address, MTU, carrier, activity, negotiated rate and pause state, read at the time of the call |

Setting the MTU and taking the link down are the interface's ordinary calls (`SIOCSIFMTU`, `SIOCSIFFLAGS`), which a root process already has. The channel adds none of its own.

### Checked

On hardware on 2026-12-23, with `validation/mac/devx_check.c` and `validation/mac/devx_frame.c`.

**Access and commands**

- A non-root open was refused.
- A root process read capabilities, and had unlisted and malformed commands refused.
- It registered memory, created a completion queue on it and read it back, mapped its doorbell page and wrote through it.
- A second connection attached by name, shared handles with the first and kept the context alive after the first closed.

**Sending and receiving**

- It created a send queue on its memory and sent a frame whose completion the hardware wrote into that memory.
- With a memory key, receive queue and receive interface of its own it received five multicast datagrams from the peer, intact.
- A process that armed its completion queue got exactly one event for the frame it sent, and none before.
- Four receive queues behind one hashing receive interface took eight UDP flows on all four queues, each flow always on the same one. A completion does not name its receive queue, so each had a completion queue of its own.

**Steering**

- The port's own address was refused as a steering target, and the port was clean after each run.
- With an address-only rule it received the same datagrams. With the catch-all rule it also received a spanning-tree frame that the port had been dropping. A second rule of either kind was refused.
- With the match table, a rule for UDP port 9998 delivered nothing in three seconds of traffic to port 9999; a second rule for 9999 then delivered it. A value outside its mask was refused.
- A claim of the port delivered frames addressed to the port itself to the process. A second connection's claim was refused. After the release, and after the interface went down and up, the port answered again.

**Other calls**

- The port call returned the address, MTU and 100 Gb/s. The counters call ran. A pause write re-asserted the current setting.
- A send queue held to 100 kbit/s sent twenty 60-byte frames in 0.22 s with the frame size stated in the rate. Without one the device counted each frame as full-sized.
- The device clock ran at about 80 MHz against 78.125 MHz stated.

**Refused by this firmware**

- A receive queue fed from a receive memory pool, which is how DPDK shares receive queues. The firmware accepts the pool but does not report the capability for the queue (`mem_rq_rmp`), on any operating system.
- A queue counter allocated under a process's identity.

DPDK's mlx5 driver uses the channel through `lib/devx`, in a macOS port kept in a separate checkout.

## Link aggregation

**A macOS bond** over the card's two ports gives both one hardware address.

- The interface accepts an address from the system. The port's own receive rules move to it, and the RoCE address derived from it follows.
- Queue pairs open on the port are moved to the error state first, as they are for an MTU change.
- Promiscuous receive is one entry in the port's table, shared with processes on a first-come basis.
- The slow-protocols group is accepted for LACP.

**The firmware aggregate.** With the personality value `RealMLX5LinkAggregation` (off in the build):

- The first function creates the aggregate (`CREATE_LAG`, then `CREATE_VPORT_LAG` for RoCE) when both ports use one address.
- It remaps a port's queues to the other while its link is down.
- It ends the aggregate when the addresses differ or either function stops (`driver/common/cx5_lag.hpp`).
- While it stands, the second function's RDMA device is taken away, so one device stands for the pair, as on Linux.

Bonds made with `ifconfig`, System Settings and `realmlx5 bond` were run on the card in December 2026. [link-aggregation.md](link-aggregation.md) has the behaviour, the limits and what remains.

## Object limits

The kernel provider counts each kind of object per context (one per process that opens the device) and per device:

| Kind | Per context | Per device |
|---|---|---|
| Protection domains, completion queues, queue pairs (each) | 1024 | 4096 |
| Memory regions | 16384 | 65536 |
| Open contexts | | 256 |
| Mappings (one per user-posted queue pair and observed completion queue, one per shared receive queue, one for the register page) | 2120 | 16384 |

- A create beyond a limit returns `ENOMEM` and leaves nothing behind.
- Objects abandoned by a process that died stay counted against the device until they are reclaimed.
- The values are in `driver/abi/cx5_limits.h`; the provider sizes its per-context tables from the same file.
- They are not part of the shared memory layout. A kernel and a provider built with different values work together under the smaller one.
- The driver does not read the firmware's own object maxima; ConnectX-5 firmware normally reports far larger ones.

### What the numbers bound

- **Lookup tables.** The driver resolves every completion's queue pair number through a table of twice `Hca::max_qps` (4096) slots, and every scatter entry's memory key through one of twice the region limit. Apple's wrappers are found through tables keyed by their address. The four tables are separate allocations (about 640 KiB per port in total), made when the provider is prepared and with the first queue pair, never on a post or a poll.
- **List walks.** Some control paths still walk a list of every object of one kind: counting on each create, unlinking on each destroy, the lookup of a mapping request, the in-flight check of a deregistration, the accounting rebuild when a queue pair is destroyed, and turning a dead process's objects into orphans. Each also issues a firmware command. None runs per post or per completion.
- **Memory.** A queue pair's buffer is 16 KiB to 96 KiB and a completion queue's 16 KiB to 272 KiB, both mapped for the device. They share the function's IOMMU window with every registered region. 4096 queue pairs and completion queues of the smallest size take about 128 MiB of it; 4096 completion queues of the largest size would need more than half. A buffer that cannot be mapped fails the create; nothing is left half-made.
- **Retained storage.** A mapping keeps its buffer alive after the object is destroyed. The mapping quotas bound how much a process can retain that way.

### Firmware's pages

Firmware asks for more memory pages as objects accumulate, and holds the command that needs them until they arrive.

- The driver subscribes its control event queue to page requests. It reads that queue at the start of every command and between the polls of a waiting one.
- Each request is met from a new allocation and given with `MANAGE_PAGES` on the command queue's second slot, because the first holds the waiting command.
- If the memory cannot be allocated, firmware is told so and fails that one command.
- A request to take pages back is answered at once in the same way.
- This needs the uncached Ethernet doorbell page (16 KiB register pages) and a command queue with more than one slot. Without them the driver gives pages only at start-up.

The registry counts the traffic: `RealMLX5PageRequests`, `RealMLX5RuntimePages`, `RealMLX5PageRefusals`, `RealMLX5PageReturnRequests`.

### Checked

- **Offline.** The suite fills a simulated device to every limit, checks the refusal one past each, posts and polls on the first and last objects among 4096, and returns everything through an orderly close, an exit that destroys nothing and an exit whose destroys the firmware refuses.
- **On hardware.** `validation/mac/object_limit_check.c` (built as `object-limit-check`) created and returned 1024 completion queues, 1024 queue pairs and 2048 regions in one process, and in four processes at once, which fills the device limits. It connects and sends nothing.

## Quarantine and recovery

### Quarantine

A port is quarantined when the driver can no longer say what the card holds:

- a firmware command got no answer,
- a table of its own disagreed with itself, or
- the card returned pages wrongly.

From then on the driver sends the card nothing and releases nothing, so that a card in an unknown state cannot write into memory that has been given back.

A command is given a minute to answer, as Linux gives it (`MLX5_CMD_TIMEOUT_MSEC`). The first fault's command, error and time are in the registry: `RealMLX5FaultCommand`, `RealMLX5FaultError`, `RealMLX5FaultTime`.

### Recovering one function

`realmlx5 recover enN` brings such a port back without a restart, as Linux's reload of one function does. The other port is not touched.

1. Under the lock that serializes commands, the driver turns bus mastering off and waits out the function's transactions.
2. It issues a PCIe function-level reset of that function alone.
3. It believes the reset only if the function's configuration space shows it: memory decoding off and the address registers cleared. The card's own queue register is no evidence, because it returns to a value of its own (0x80000156 on a ConnectX-5 Ex), not to zero.
4. The function then holds none of the driver's objects or memory. The path that handles an unplugged card releases everything without a command.
5. The processes are told the port has gone. The driver waits for them to close it or exit (`RealMLX5RecoverHolders` counts them), because Apple's RDMA family does not let go of a device that is open. Only what a living process holds is waited for.
6. The driver instance ends, and the system is asked to match the function again. A new instance starts as at boot.

Queue pairs, channels and registrations that processes had on the port are dead and must be opened again.

If the reset is not confirmed, the port stays quarantined and nothing is released. The stage it reached is on the PCI function's registry entry (`RealMLX5ResetStage`, 8 when done).

### Automatic recovery

`realmlx5 recover auto on` has the driver do the same by itself once a port has been seen quarantined, at most three times per function between restarts. It is off when the driver starts. `realmlx5 recover` alone lists each port's state.

### Checked

- **Offline.** Nothing is released after a reset the device did not take, and everything is after one it did.
- **A healthy, unused port** (2026-12-25) was recovered in about two seconds. The other port carried on, and the three-mode byte-verified check passed on both afterwards.
- **With a sustained transfer running**, the port was reset at once and waited for the one process that held it. That process gave up at its own two-minute timeout: no error completions are made up for queue pairs that died with the reset. The port then started again and passed the same checks and a full-rate transfer.
- **A port that a real fault quarantined** (`CREATE_DCT` unanswered for the full minute, from a process that had since exited) was reset the same way. That build then waited for ever for the dead process's leftover context. Waiting only for living processes has passed offline and not yet on the card.
- **The automatic mode** has not been run.

### Pages returned by firmware

Firmware asks for pages back with a page request of negative count, typically after a batch of objects is destroyed. The driver answers with `MANAGE_PAGES` take at once, on the second command slot, also while another command is waiting, as Linux does on its page slot. It unmaps a runtime pool once all its pages are back.

Three `CREATE_DCT` commands have gone unanswered for a minute on the card and quarantined a port.

- Two followed return requests that an earlier driver only counted.
- The third came on a build that answered such a request only before the next command. Ten requests and 16,389 pages had gone back on that port in the two minutes before.
- On the build that answers during a waiting command, the same tests ran again after the same preparation (3,675 DC tests on both ports, an hour). Firmware asked twice in the first minute, 2,169 pages went back, and no command stalled.

That was one run. The cause of the stall is inferred from it, not shown.

## Ownership

- Contexts own register-page leases.
- Queue pairs and completion queues keep their storage across a refused destruction.
- Read-only completion queue mappings are distinct from writable work queues.
- Quarantine and failed cleanup retain resources when DMA safety is uncertain.

### When a process exits

Apple's core destroys the process's objects in cleanup rounds, frees its own wrappers whether or not a destroy callback was refused, and then deallocates the context. On that deallocation the provider turns every object the core abandoned into an orphan:

- The core pointers are dropped, so a later process whose wrappers land at the same addresses is never mistaken for the dead one.
- The driver-owned memory region wrappers are freed.
- The completion queue live words are invalidated for any mapping still held.
- A reclaim is attempted at once, and again whenever a new context opens.

The kernel log records `context closed with N undestroyed objects` for such exits.

The offline suite replays a forced teardown with a busy memory region, refused firmware destroys and retained register, queue and completion queue mappings. Hardware removal with mapped pages and the exact sequence of a process killed mid-operation are certified only by hardware runs; `validation/runners/lifecycle_torture.py` exists for that.

## Production and debug builds

The build is a production build unless asked otherwise. `python3 tools/build.py native --debug` (CMake `-DREALMLX5_DEBUG=ON`) makes a debug build of the driver and of the `realmlx5` tool. The driver says which it is in `RealMLX5DebugBuild`.

Only a debug build has:

- `realmlx5 sriov raw` and the setting `RealMLX5SriovRaw`: one command sent to the card as the driver.
- The test settings `RealMLX5SriovProbeTest`, `RealMLX5EthTxNoCopyPieces` and `RealMLX5EthTxNoCopySingleMin`. The production tool refuses them, and the production driver answers unsupported.
- The readouts `RealMLX5MtuLastPhases`, `RealMLX5MtuSlowestPhases`, `RealMLX5EthTxNoCopyStagedWhy`, `RealMLX5EthTxNoCopyMapNanoseconds`, `RealMLX5EthTxNoCopyUnmapNanoseconds` and the `RealMLX5EthTxHeld...` trace, with the counting and the two clock reads per mapped send that feed them.

Nothing else differs: the data path, the settings and the counters are the same code in both. A debug build is not for release and is not what the installer package is made from.

## Runtime settings

### Device-wide settings

`RealMLX5MaxReadRequestBytes`, `RealMLX5RelaxedOrdering` and `RealMLX5AckRequestEveryPacket` affect every user of the device.

- The driver checks administrator privilege before processing `setProperties` and rejects an unprivileged caller with `kIOReturnNotPrivileged`. Writes with `realmlx5 set` therefore require root.
- Select the function with `--interface` and its `enN` name (`RealMLX5AddressInterface`). Ambiguous or unknown names are refused.
- The read request size defaults to 4096 bytes, the largest the field allows. It is applied at start and put back when the driver closes. Zero preserves the platform's setting.
- Relaxed ordering and per-packet acknowledgement requests default off.

### Congestion control (DCQCN)

- `realmlx5 dcqcn [enN]` prints the card's RoCE congestion settings: for the notification point, the minimum time between congestion notifications to one sender; for the reaction point, the rate cut and recovery figures.
- `realmlx5 dcqcn enN np|rp NAME=VALUE` changes one (`QUERY_CONG_PARAMS` and `MODIFY_CONG_PARAMS`, the commands behind Linux's `cc_params` files).
- A change was seen to apply to queue pairs made after it. Whether it reaches existing ones was not checked.
- It lasts until the driver next starts or the port is recovered. Nothing is stored on the card.
- The personality value `RealMLX5CnpIntervalMicroseconds` sets the notification interval at every start of a port. 0, the default, leaves the card's own value: 2 microseconds on the ConnectX-5 Ex.

**Why the interval matters.** Behind a switch that marks congestion, the interval should be at least the senders' `rate_reduce_monitor_period`, which is 4 microseconds on these cards. A notifier allowed to send every 2 keeps the sender's rate cut from decaying. The lab runs 8.

Measured 2026-12-26 on the lab's switch with marking on: four machines exchanging 1.2 MB bursts (NCCL all-gather), one DGX Spark sending three bursts in a row to the Mac.

| Interval | Notifications per run | Time per burst | Notes |
|---|---|---|---|
| 2 µs | About 187,000 | 3.1 ms | |
| 4, 8, 16 µs | About 4,000 | 0.81 ms | The same as with marking off. 9.7 MB bursts completed with no sequence errors |
| 50 µs | | | Two or three sequence errors per series of 9.7 MB bursts |
| 250 µs | | | Dozens of errors and a stall |

Bulk writes into the Mac at 16 µs kept their rate, with about 4% more bytes on the wire than payload from one sender and 9% from two (1.5% at 2 µs). The Sparks stayed at factory settings; faster recovery on the sender made the large bursts worse. One switch, two message patterns.

### PCIe maximum payload size

`RealMLX5MaxPayloadBytes` is a personality value read once at start, not a runtime setting.

| Value | Meaning |
|---|---|
| 1 (default) | The largest size that both functions of the card and every bridge up to the root port support. Changes nothing when the path is already there |
| 0 | Leave the platform's size alone |
| A power of two | Ask for that size |

The sizes are written before the driver has started either function. The last function to close writes the original sizes back.

It does nothing, and says why in `RealMLX5MaxPayloadNote`, when:

- a device on the path does not support the requested size,
- the driver has already started a function of the card,
- anything other than empty bridges shares the root port, or
- a write does not read back.

Measured once, on the lab's Thunderbolt 5 enclosure, where the bridges limit the path to 256 bytes. TCP at a 9000-byte MTU with eight streams:

| Direction | Before | After |
|---|---|---|
| Sending | About 45.6 Gbit/s | 50.1 Gbit/s |
| Receiving | 50.1 Gbit/s | 55.6 Gbit/s |

A read request size of 512 to 4096 made no difference on top.

Not tried: a card in a slot with no tunnel. Not checked at the raised size: sleep and wake, removal of the enclosure, and a device attached behind the enclosure after start, which would be left at the smaller size.

## Interface counters and port statistics

### Crediting the interface

The system counts on an `enN` interface only what passes through its own network stack. RDMA, and frames a process sends on its own queues, would not show in Activity Monitor or `netstat`.

With the personality value `RealMLX5WireCredit` (on by default), the driver reads the port's IEEE 802.3 counters and adds to the interface what the port showed one reading earlier beyond what the interface shows now (`driver/common/wire_credit.hpp`).

- Waiting a reading gives the stack time to count its own frames, so they are not counted again.
- The device counts the four-byte frame check with each frame and the system does not, so it is taken off.
- With it on, the packet counts are the wire's frames, not the aggregates that receive merging and segmentation offload hand the stack.
- `RealMLX5WireCreditState` and the four `RealMLX5WireCredit…` totals show what was added.

Measured on the lab Mac, one run each, against `netstat -b`:

| Run | Result |
|---|---|
| TCP, 33 GB each way | The interface within one frame and 340 bytes of the wire |
| RDMA write, 1.1 GB | The interface's sent count equal to the wire's: 262,150 frames, 1,098,384,980 bytes |
| 13,326,050 frames sent by a DPDK process | Appeared on the interface exactly |

Frames the port received and dropped for want of room are counted as received. Untried: sleep and wake, a device reset under traffic, and a port not owned by the system's Ethernet.

### What a process can read

A process on the command channel can read any of the port's counter groups as the device lays them out (per priority, per traffic class, the physical layer with what forward error correction corrected, RFC 2819 and 3635), and the memory of the module or cable in the port. Both were read on both lab ports.

`realmlx5 stats` prints the driver's per-queue counts for the system's own traffic from the registry, and needs no privilege.

### RDMA rates and owners

| Command | Source | Shows |
|---|---|---|
| `realmlx5 rdma` | The counters the card's switch keeps for each function's port | How fast RDMA, and everything, moves in and out of each function. A virtual function reads its own; a physical function's driver reads its virtual functions', so the host sees each guest's rate |
| `realmlx5 rdma qp` | A table the driver leaves in the registry once a second (`RealMLX5RdmaQps`, `driver/abi/realmlx5_qp_report.h`) | Every queue pair: its process, peer, state, who posts its requests, and the bytes its owner asked it to move |
| `realmlx5 rdma procs` | A second table (`RealMLX5RdmaHolders`) | Every verbs context and command channel a process has open, with what was made through it and the bytes its registrations keep wired |

Two things to know when reading them:

- **Function rates are counted at the card's switch.** They include what arrives and is then dropped or retransmitted. Into a Mac behind Thunderbolt with an unmarked switch port, 74 Gbit/s was counted arriving for a transfer that delivered 38.
- **Queue pair bytes are what the owner asked for**: sends and writes out, reads in. The kernel counts them where it posts. For a queue pair its owner posts to, the provider library counts them beside the doorbell record, and they are that process's word. What a peer writes into or reads from the owner's memory passes no software on this side, so it appears only in the function's totals.

## PCIe diagnostics

The driver queries MPCNT group 0 about once a second and exposes the values as `RealMLX5Pcie*` registry properties.

- Sampling uses the firmware-command lock and releases the data-path lock before issuing the command.
- A refused query records firmware status and syndrome in `RealMLX5PcieCounters` and stops further queries for that attachment.

The outbound stall fields describe the percentage of the previous second spent waiting for PCIe credits, and the number of seconds above 30%, **if the firmware implements those fields**. This build does not check the MCAM `pcie_outbound_stalled` capability bit.

`RealMLX5PcieCounters="sampled every second"` means the register query succeeded. Zero stall values do not prove the absence of stalls or establish the cause of a bandwidth limit.

## RoCE address table

The provider advertises 16 GID entries.

- Entry 0 is the link-local address derived from the port's hardware address.
- The system's RDMA family follows the bound interface's addresses and offers each one to the provider, which programs it into the card's RoCE address table: IPv6 as is, IPv4 as an IPv4 source address.
- A connection may use any live entry. The entry number and the resolved address must agree, or the connection is refused.
- No particular address has to be added to the interface before RDMA works.

### Checked

macOS 27.3.1 (`26C91`), two ports to one DGX Spark through a switch, 2026-12-22. Each pass is a byte-verified 4 KiB WRITE and READ in both directions, in kernel and BlueFlame-64 modes:

| Source address | Port 1 | Port 2 |
|---|---|---|
| Entry 0, hardware-derived link-local | pass, also direct mode | pass, also direct mode |
| IPv4 address | pass | not tested |
| System-assigned IPv6 link-local | pass | pass |

A connection whose peer expected a different address reached ready and then failed its transfer, which shows the selected entry is the address used.

### When addresses change

Adding or removing any address on an interface makes the family delete and re-add every entry.

- An entry that open connections send from stays programmed in the card until the last of them is reset or destroyed, and takes no new connection meanwhile.
- The family does not retry the default entry once its slot is free, so the driver's 500 ms port sampler asks for it again.
- The port counts as attached while any entry is live or still in use.
- An entry number is not stable. While an old connection holds a deleted entry, the same address may return under another number, and entry 0 cannot take new connections. Look entries up by address.

Checked on the same setup: with continuous 64 KiB WRITEs, five additions and removals of a spare address on port 2 caused no error on its two connections (entries 0 and 2; longest gap between 1 GiB trials 0.65 s, as without changes) or on port 1. Entry 0 was back within a second of the connections closing.
