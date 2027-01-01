# Runtime Ethernet queues and CPU distribution

The driver accepts independent receive queue, send queue and receive worker
counts at runtime. The default is **2 RQs, 2 SQs and 1 worker**, matching
the hardware baseline. Check the `…Max` properties on the running driver
before changing a layout. The parallel buffer preparation modes below
are experimental; use the default for a comparison on the same hardware.

## What to tune

| Setting, per PCI function | Range | Default | Controls |
|---|---:|---:|---|
| `RealMLX5EthRssQueues` | 1–32 | 2 | Receive queues (RQs) across which IPv4 TCP flows are hashed |
| `RealMLX5EthTssQueues` | 1–32 | 2 | Send queues (SQs) across which outbound flows are hashed |
| `RealMLX5EthRxWorkers` | 1–16 | 1 | Independently scheduled RX pollers, including the original workloop |

Queue count, posted buffers per queue, interrupt vectors and worker count
are independent. A TCP stream stays on one RQ and one RX worker for the
whole queue generation. More queues reduce collisions between streams.
Deeper queues absorb a larger burst on a single stream. Extra workers let
the kernel schedule simultaneous polling, staging and checksum work.
By default the parent still copies every staged unit into a network buffer
and hands the completed lists to the network stack.

Check the negotiated PCIe speed and width in System Information as well as
the payload and read sizes in `RealMLX5PCIePath`. A Gen4 ×4 connection carries
about 63 Gbit/s in **each** direction after line coding, before packet
and tunnel overhead. Both ports on the card share that path. Idle transmit
capacity cannot become extra receive lanes.
[Thunderbolt 5 Bandwidth Boost](https://www.intel.com/content/dam/www/central-libraries/us/en/documents/2023-09/thunderbolt-5-technology-brief.pdf)
reallocates cable bandwidth for display traffic. It cannot widen the PCIe
connection between the enclosure controller and the card.

The Linux peer reports 20 combined channels in use and 20 supported. Its
256-entry RSS table assigns 12 or 13 entries to each channel. `ethtool -l`
reports channels; `ethtool -g` reports a separate depth of 1,024 RX and TX
entries with a limit of 8,192. Those are measurements on the peer, not
limits for the Mac's card. Thirty-two covers a 30-core Mac with room to
compare power-of-two and uneven layouts. Sixteen workers is an experimental
ceiling. With 16 software RQs and 16 workers, the receive pools and staging
rings alone use about 576 MiB. Increase the worker count only if useful
parallel work outweighs the scheduling and synchronization cost.

### Why start with RX?

On the 48-credit build, 16 five-second trials crossed the placement of two
simultaneous, byte-checked incoming TCP flows with that of their outgoing
ACKs. Each of the four conditions used the same eight tuples once, in
balanced order. Per-queue counters confirmed placement. All 167,285,620,736
application bytes matched; the 160,632 excess TCP bytes on the receiver
matched 18 duplicate SACKs of one full MSS each.

| Two-flow placement | Median aggregate Gbit/s | Retransmitted bytes / delivered bytes | Sender timeouts |
|---|---:|---:|---:|
| Both flows on one RQ | 16.18 | 0.725% | 8 |
| Flows on distinct RQs | 17.26 | 0.737% | 0 |

Splitting RX was faster in 8/8 matched comparisons (median paired gain
10.5%). Splitting ACKs across SQs was faster in 5/8 (median paired gain
0.7%). A median of paired ratios differs from a ratio of group medians.
The worst gap between checked 8 MiB blocks fell from 232 ms to 19 ms with
split RX, but retries remained. This is a short diagnostic on the two-queue
driver. It measures neither full-payload TX scaling nor sustained single-flow
qualification.

### Four-flow references

The same 48-credit, two-RQ/two-SQ, **one-workloop** configuration also ran
four concurrent streams for five seconds in each direction. The other
direction carried ACKs on the same pattern of queues in each pair. For the
outbound test the peer regenerated and checked the entire stream from an
independent seed per connection. All 26,281,508,864 incoming and
27,296,530,432 outgoing application bytes matched.

| Payload direction | Data placement | Aggregate Gbit/s | Sender retries | Mac TX FIFO full |
|---|---|---:|---:|---:|
| Into Mac | One RQ | 19.57 | 12,943 | 0 |
| Into Mac | Two RQs | 22.32 | 13,326 | 0 |
| Out of Mac | One SQ | 19.10 | 10,567 | 1,771 |
| Out of Mac | Two SQs | 24.16 | 7,095 | 1,208 |

Each row is a single observation. Linux counts inbound retries and Darwin
counts outbound retries; a segmented send may span many wire packets.
Both SQs reclaimed every admitted descriptor, but the FIFO refused frames
before admission. All four trials failed the zero-retry requirement.
These results justify testing full-payload TX separately from ACK traffic.

The 48-credit driver also has a measurement trap: `RealMLX5EthTxOffloadReq`
counts every SQ, but `RealMLX5EthTxOffloadPosted` reads SQ0 alone. In the
split outbound trial the counters advanced by 286,603 and 146,730. The
139,873 difference exactly matched SQ1 completions. All 286,603 admitted
packets were confirmed. Use per-SQ deltas for that reference and require
whole-layout offload totals in the new driver.

## Reconfigure without a reboot

Use `realmlx5 set` on the verified interface. Stop Ethernet traffic first:
`off` interrupts ordinary IP, keeping the verbs device and its GID in place.
Read back the stage and ownership before changing the layout. For example,
to request eight receive queues, four send queues and two RX workers:

```sh
sudo build/realmlx5 set --interface "$IF" RealMLX5EthernetStage off
build/realmlx5 set --interface "$IF"
sudo build/realmlx5 set --interface "$IF" RealMLX5EthRssQueues 8
sudo build/realmlx5 set --interface "$IF" RealMLX5EthTssQueues 4
sudo build/realmlx5 set --interface "$IF" RealMLX5EthRxWorkers 2
build/realmlx5 set --interface "$IF"
```

The worker count cannot exceed the RQ count, even between writes. Raise
the RQ count **before** raising workers; lower workers **before** reducing
the RQ count below the current worker count. For example, to go from
4/4/4 to 2/2/1, write workers `1`, RQs `2`, then SQs `2` while off.

Reapply the mode selectors, then use the existing [staged bring-up](history/ethernet-roce-plan.md#g3--prove-the-nic-can-separate-traffic-before-enabling-ip):
`probe → queues → rx-test → frame-test → ip`. Supply and verify the numbered
peer frames at the diagnostic stages. Both diagnostic creation and the fresh
IP generation use the selected queue counts. The diagnostic stages use
RQ0 and SQ0. `RealMLX5EthRxWorkersActive` is zero until the IP workloops are
ready; a failed helper setup refuses IP activation.

* Each count is a standalone privileged numeric property. Reject mixed
  dictionaries, wrong types, zero, oversized values and high bits that would
  truncate to a valid value. While a generation is active or partially
  owned, reject changes before mutating any setting. Keep requested values
  per attachment. Legacy `RealMLX5EthRss` and `RealMLX5EthTss` writes select
  one queue for `0` or two for `1`; do not write those after custom counts.
* The unsuffixed controls describe the request. Read `…Max` for the driver
  ceiling and `…Active` for the actual layout; zero active means there is no
  active set. Also inspect `RealMLX5EthQueuesOwned`, `RealMLX5EthQueuesLive`,
  `RealMLX5EthRqtEntries` and `RealMLX5EthernetRefusal`. A failed withdrawal can
  retain ownership even when IP delivery is disabled.
* Validate the final combination before creating queues: workers ≤ RQs;
  direct RX uses one queue and LRO off; general LRO requires at least two
  RQs and the existing metadata checks. The dedicated five-tuple experiment
  needs exactly two RQs, with only RQ1 merging. TSS is independent.
  Refuse an explicit layout that exceeds the device's capabilities or
  cannot be allocated. Keep the automatic direct fallback on legacy hardware.
  If there is no usable RSS table, the default receive pair falls back to
  one direct RQ with LRO off, even with a custom SQ count. An explicit
  numbered request for two or more RQs instead fails.

### Interpreting a layout

After `ip` has published its first statistics sample, run:

```sh
build/realmlx5 set --interface "$IF" --queues
```

This read-only view checks the generation before and after fetching the
property table. It prints one row per active RQ, SQ and worker. `worker=`
on an RQ is its assigned shard. `HelperCqes` counts completions processed
on a helper thread; `TakeoverCqes` counts those the parent processed on the
helper's behalf. `Tid` identifies the workloop thread for scheduler tracing.

For example, with a 256-entry table available, 3 RQs and 5 SQs, the first
RQ gets 86 table entries and the other two get 85 each. With 20 RQs, 16
get 13 entries and four get 12. Four RQs use exactly four entries. These
are shares of the hash space; a few large streams can still all land on
the same RQ. Use `RealMLX5EthRxQ<i>RQN` and `RealMLX5EthTxQ<i>SQN` to distinguish
the lane index from its firmware object number. A new IP generation replaces
the queues used for the numbered frame tests.

Read two complete `RealMLX5EthRxGen` samples spanning a trial. If reading
individual properties, read the generation again at the end of **each**
sample; discard it if the value changed or was odd. Require a newer even
generation, the same active counts and unchanged queue and thread IDs.
For a quiet interval after the final acknowledgment:

* Reconcile `RxAccepted` with the sum of RQ completions. For software LRO,
  subtract `RxLroSegments - RxLroAggregates` to obtain `RxQueued` and
  `RxDelivered`. Hardware already reports one completion per aggregate.
* The `Cqes` delta for each worker equals the sum of completion deltas
  from its assigned RQs. For a helper it also equals `HelperCqes` plus
  `TakeoverCqes`. Both of those counters are zero for worker 0. If a
  helper's `HelperCqes` stays flat, its own thread processed no completions.
* Check each SQ's `Sent`, `Completed` and `Packets` deltas against each
  other and their sum against `TxEnqueued` and `TxConfirmed`. Check FIFO
  refusals separately: those packets never entered the queue.
* For each of `OffloadPosted`, `LsoPosted`, `LsoFallback`, `LsoRefused`,
  `LsoSegments` and `SqNopBlocks`, compare `Tx…` with the sum of `TxQ<i>…`
  at both endpoints. These are sums of wrapping 32-bit lane counters.
  Compute each lane's unsigned 32-bit difference **before** summing the
  differences. A lane wrap can make a 64-bit snapshot total decrease.

### Interpreting drops and stop

`RealMLX5EthRxRingDropped` sums the active `RxQ<i>Drops` counters. Counts
are in staged frames, so one software aggregate is one unit. A temporary
failure **preparing** an mbuf leaves the original frame at the head of its
worker's ring. Retry that head before any other frame. Exhausting eight
attempts charges one drop to the originating RQ and one to `RxRetryDrops`,
which counts exhausted retries across queue changes on this attachment.
Stopping with a pending frame charges it to the same RQ once, along with
any frames left in that worker's ring. A terminal LRO metadata mismatch
has its own `LroRawFaults` count and is excluded from these discards.

If the IP engine has stopped but the interface refuses to withdraw LRO,
the retained layout still shows the per-RQ drops and their total. Once
the queues are released the active counters read zero. The separate
`RealMLX5EthRxLastStopDropped` property preserves the last stopped IP
generation's total across administrative retries and diagnostic stages,
until the next confirmed IP stop. It is a snapshot, not a cumulative sum.
Read these three drop counters with `build/realmlx5 set --interface "$IF"`
even when `--queues` is unavailable because Ethernet is off.

### Transmit pressure

An SQ has 32 staging descriptors, 16 large staging buffers and eight DMA
slots. The larger pool adds about 768 KiB per SQ, or 24 MiB at 32 SQs.
A full descriptor ring or large-buffer pool triggers one nonblocking
completion and refill pass, then one reservation retry on the same SQ.
The producer releases the FIFO lock before trying the Ethernet and verbs
locks. A pass can post up to eight frames. The producer checks the original
queue generation before the pass and rechecks the layout and SQ health
before reserving. Once reserved, the slot stays pinned through copy and
publication or cancellation.

`build/realmlx5 set --interface "$IF"` prints `RealMLX5EthRxGen` followed by
the `RealMLX5EthTx…` counters from that publication. If the group is missing,
retry after the next IP statistics update. Use deltas from two complete
samples on the same attachment. These 64-bit counters span queue changes.

| Suffix | What advances it |
|---|---|
| `PressureAttempts` | A first reservation hits a full ring or large-buffer pool. |
| `PressureRecovered` | The second reservation succeeds. A later copy or validation failure can still prevent `Enqueued` from advancing. |
| `Full` | A final reservation refusal. It equals `FullDescriptors` + `FullSuper` + `FullOther` (an inconsistent reservation). |
| `Deferred` | A service try-lock fails. `DeferredEthernet` and `DeferredVerbs` identify the lock. |
| `DmaBlocked` | A service pass encounters at least one live SQ with a ready packet and all eight DMA slots occupied. Count once per pass, even if another SQ makes progress. |

After a clean drain, with no stop or lane fault during the interval, expect
`PressureAttempts = PressureRecovered + FullDescriptors + FullSuper` and
`FullOther = 0`. A lock deferral or a blocked DMA window alone does not
mean that a frame was refused.

### Send service

By default one pass at a time services every SQ: it takes the send
completions, then copies up to eight staged frames to the DMA slots and rings
the doorbells. The pass holds the Ethernet data lock and tries the verbs
lock, so a sending thread that finds either taken leaves its frame staged for
the workloop, which gets to it after its receive work. Three settings change
that. `RealMLX5EthTxDirect` defaults to 1; the other two default to 0. With all
three at 0 the behaviour is the one above. Set them with
`realmlx5 set --interface "$IF" NAME VALUE`.

| Setting | Effect | Applies |
|---|---|---|
| `RealMLX5EthTxDirect 1` (the default) | Each SQ is serviced on its own. The sending thread takes its SQ's completions and posts its own frame; other SQs are serviced by other threads at the same time. Needs the dedicated Ethernet doorbell page; `RealMLX5EthTxDirectActive` says whether the running engine has it. | Next start of the interface (down, then up). |
| `RealMLX5EthTxWorkers N` (1 to 8) | N send threads. SQ `i` belongs to thread `i % N`. The workloop wakes them when an interrupt arrives, before its receive work, and again after arming; it no longer services SQs itself except on the watchdog's pass. Only with `RealMLX5EthTxDirect 1`; `RealMLX5EthTxWorkersActive` is the number running. | Next start of the interface. |
| `RealMLX5EthChannels 1` (the default) | Each receive worker beyond the first has its own MSI-X vector, event queue and thread: it polls its receive queues, hands the frames to the stack and re-arms itself, without the workloop. With direct sending it also takes the completions of its send queues (SQ `i` belongs to worker `i % workers`). Needs one vector per such worker; `RealMLX5EthChannelVectors` is what macOS granted and `RealMLX5EthChannelsActive` the number running (0: the workloop wakes helper threads, as before). `RealMLX5EthChannelN` gives each one's counts. | Next start of the interface. |
| `RealMLX5EthTxHandoff 1` (default 0) | With channels and direct sending, the sending thread stages a frame and wakes the channel that owns the SQ, which posts it. Tested offline only. | At once. |
| `RealMLX5EthTxPollMicroseconds N` (0 to 5000, default 5000) | With direct sending, a sender whose SQ has no room stays on it, taking its completions and posting what is staged every 5 microseconds, for at most N microseconds before the frame is refused. macOS answers a refused frame by cutting that connection's window to one segment, so refusals show as resends. `RealMLX5EthTxPollStays` and `…PollPasses` count the stays and their looks; `RealMLX5EthTxFull` the refusals left. At 200 a ConnectX-7 sending 8 streams a link still refused 89 to 612 frames a run, and 5 of 94 runs left a connection idle for seconds with a piece missing; at 5000 it refused 0 to 6 and none of 40 runs did, at the same speed. | At once. |
| `RealMLX5EthTxSingleCopy 1` (the default) | With direct sending, a sender that finds its SQ free, nothing staged on it and room on the card copies the frame from the stack's buffers straight into the card's buffer. Otherwise the frame is staged and copied twice, as before. `RealMLX5EthTxSingleCopyPosts` counts them. | At once. |
| `RealMLX5EthChannelSpare0 1` (default 0) | With channels, TCP and UDP are steered only to the channels' receive queues and hashed only to their send queues, so the workloop carries none of it. | Next start of the interface. |
| `RealMLX5EthRxOwnInput 1` (default 0) | With channels, and where `RealMLX5EthSyncInput` is `on`: a channel gives its lists to the stack on its own thread, where it otherwise passes them to a delivery thread under a lock shared by the port. `own_lists=` in each `RealMLX5EthChannelN` counts them. Not yet run on a card. | At once. |
| `RealMLX5EthTxCqPeriodMicroseconds N` (0 to 4095), `RealMLX5EthTxCqCount N` (0 to 65535), both default 0 | Interrupt moderation for the send completion queues, as `RealMLX5EthRxCqPeriodMicroseconds` and `RealMLX5EthRxCqCount` are for receive: an event after N microseconds or N completions, whichever is first. With both 0 every send completion raises an event and wakes a channel, though a sender takes its own queue's completions when it posts. Linux runs these queues at 16 and 32. On the ConnectX-7 in a virtual machine, with the send path that still copied, 16 and 32 gained nothing in send and added 7 to 14 microseconds to small-message round trips, so the default stayed 0; not run on the ConnectX-5. | Next start of the interface. |
| `RealMLX5EthTxFullQuiet 1` (default 0) | A frame refused because its SQ had no room is not reported to the stack. Reported, the stack cuts that connection's window to one segment; unreported, it is a lost frame that TCP repairs by its ordinary means. `RealMLX5EthTxFullUntold` counts them. For testing against connections that stop for seconds under load: on a ConnectX-7 at 8 streams a link, 2 of 14 runs had one with 0, and 1 of 40 finished late with 1, which is too few runs to decide. | At once. |
| `RealMLX5EthTxFlowSpread 1` (default 0) | A flow seen for the first time, or again after a pause, takes the next SQ in turn and keeps it while it sends, where the flow's hash alone puts several busy flows on one SQ and leaves others empty. `RealMLX5EthTxFlowsGiven` counts flows given an SQ, `…FlowsShared` frames that fell back to the hash. Not yet run on a card. | At once. |
| `RealMLX5EthTxSlotReuse 1` (the default) | An SQ with nothing outstanding starts again at the first of its 32 slots, so a queue with a frame or two in flight keeps writing the same 64 to 128 KiB. With 0 it goes round all 32, as before. Not yet run on a card. | At once. |
| `RealMLX5EthTxNoCopy N` (default 1 where the system has no IOMMU for the card, 0 behind one; at once) | A segmented TCP send on the single-copy path is posted with its headers in the work element and its payload left in the stack's buffers: up to 40 pieces the card reads where they lie, through a key that names device addresses as they are (Linux's mlx5e sends this way). The packet is kept until the card completes the send, or until the send queue is destroyed, and then released. A frame in more pieces, or whose memory the card has no address for, is copied as before. `RealMLX5EthTxNoCopyPosts` counts these sends, `RealMLX5EthTxNoCopyUnplaced` the ones copied for want of addresses or for too many pieces, `RealMLX5EthTxNoCopyRefused` the ones the work element could not carry, and `RealMLX5EthTxNoCopyHeld` the packets held at this moment (sends posted to a link that is down stay held until it returns or its queues are destroyed; 0 when up and idle). On a Mac the card sits behind the IOMMU, and a page of the stack's has no device address until it is mapped: see the next row. Measured with the copy merely skipped (wrong bytes sent, a measurement build): ConnectX-7 in a virtual machine, both links, 8 streams a link, 117 Gbit/s with the copy and 193 without. With the path itself, same machine and load (2026-12-28): 132 to 140 Gbit/s off and 164 to 175 on at MTU 9000, 131 to 135 off and 148 on at MTU 1500 on the Mac side, IPv6 alike; Linux on the same links sends 177 to 191. On the ConnectX-5 Ex in a Thunderbolt enclosure the tunnel bounds the rate and the path changes nothing in speed. A send that finds its queue in another thread's hands, or full, is staged by reference (the packet and where its payload lies, not a copy) and posted by the queue's next owner: `RealMLX5EthTxNoCopyReferenced`. `RealMLX5EthTxNoCopyStaged` counts those staged as a copy all the same. |
| `RealMLX5EthTxNoCopyPieces N` (1 to 40, default 40), `RealMLX5EthTxNoCopySingleMin N` (bytes, default 2048, 0 for never) | The most pieces a send without the copy carries, and the least TCP payload of a frame of one segment (the last frame of a write) that goes by its pieces rather than a copy. For measuring each apart; both hold for every interface of the driver. Not yet run on a card. | At once. |
| `RealMLX5EthTxNoCopyMapMegabytes N` (no longer used) | Behind an IOMMU a page of the stack's has no device address until it is mapped. Each large send now maps its own pages when the driver takes the packet and unmaps them when the packet is freed, so a page is mapped only while a packet holds it. `RealMLX5EthTxNoCopyMapPagesTotal` counts pages mapped, `RealMLX5EthTxNoCopyMapNanoseconds` and `RealMLX5EthTxNoCopyUnmapNanoseconds` the time spent, `RealMLX5EthTxNoCopyMapLive` the packets with mappings now and `RealMLX5EthTxNoCopyMapRefused` the sends copied for want of a mapping. The earlier design kept mappings for reuse after the send (this setting bounded them); a page so kept could be given back by the stack while still mapped, and the kernel panics on that (`pmap_recycle_page: page is referenced`, ConnectX-5 Ex, 2026-12-28). Run on the ConnectX-5 Ex in a Thunderbolt enclosure (2026-12-28): the data is correct and nothing stays mapped, but a page costs about 2 microseconds to map and 4 to unmap alone, 9 and 19 with eight senders, since the mappings go through one lock: 4.7 Gbit/s with 8 streams and 9.5 with one, against 52 and 46 with the copy. That was one mapping a page. A send now maps all its pages in one call, with the objects a mapping needs kept and used again, and a finished packet is unmapped and freed by a thread of its own (`RealMLX5EthTxNoCopyMapSends`, `RealMLX5EthTxNoCopyUnmapWaiting`, `RealMLX5EthTxNoCopyUnmapInline`); not yet run on a card. So behind an IOMMU the copy is the default, and `RealMLX5NoIOMMU` in the registry says which case a machine is. | - |
| `RealMLX5EthRxLoanMinBytes N` (default 32768) | A channel gives the stack a frame of at least N bytes in the buffer it was received or merged into, as a chain of pieces of at most `RealMLX5EthRxLoanPieceBytes` (16384, the stack's largest cluster), with no second copy. 32768 is the default: every lent frame holds a 64 KiB buffer until the stack frees it, so small frames exhaust the pool and are copied. Once used, the driver stays loaded until restart. Run on the ConnectX-7 in a virtual machine (dual-link receive 135 to 170-187 Gbit/s) and on the ConnectX-5 Ex in a Thunderbolt enclosure (2026-12-28: checksummed receives over IPv4 and IPv6, link down and up and MTU changes under load with every buffer returned; the tunnel bounds the rate, so no gain in speed there). | Next start of the interface; 0 at once. |
| `RealMLX5EthTxWaitMicroseconds N` (1 to 5000) | A sender whose SQ has no staging room after one completion pass sleeps up to N microseconds for a pass to free some, then tries once more, before the frame is refused. | At once. |

An SQ has one owner at a time, chosen by a flag that is tried and never waited
for. A thread that finds it taken asks the owner to look again and goes on;
the owner repeats its pass, up to eight times, while it is being asked.
`RealMLX5EthTxDmaBlocked` then counts once per SQ pass, not once per pass
over all SQs, so its values in the two models are not comparable.

| Counter | What advances it |
|---|---|
| `RealMLX5EthTxDirectPosts`, `…DirectCompletions` | Frames posted and send completions taken on a sending thread. |
| `RealMLX5EthTxLaneBusy` | A thread found the SQ owned and left its work to the owner. |
| `RealMLX5EthTxLaneAgain` | An owner ran another pass because it was asked to. |
| `RealMLX5EthTxLaneDeferred` | An owner stopped after eight passes with work still asked for; the workloop is signalled. |
| `RealMLX5EthTxWorker<i>Signals`, `…Runs`, `…Completions`, `…Posted`, `…Deferred` | Per send thread: wakes requested, wakes run, completions taken, frames posted, runs that ended with work still asked for. |
| `RealMLX5EthTxWaits`, `…WaitWakes`, `…WaitTimeouts` | Senders put to sleep for room; those woken by room (or by a stop); those ended by the time limit. |
| `RealMLX5EthTxRefusedStopped`, `…RefusedDown`, `…RefusedClosed`, `…RefusedGated` | Frames from the stack that were freed and answered with `ENETDOWN`: the queues were stopped; the interface was not up; the driver's callbacks were closed; the packet gate or the administrative state refused. |
| `RealMLX5EthTxHeld`, `…HeldSent` | Frames the stack sent during an MTU change, kept in order (up to 8,192) and sent when the change finished. A frame over that count, or a change that ends with the port closed, is counted in `…RefusedGated`. |
| `RealMLX5EthTxStopFlushed`, `…StopFlushTimeouts` | Frames posted and completions taken while a stop waited for the send queues to empty (at most 30 ms), and stops where they did not empty in that time. |

The wait is the only way this interface can tell the stack to stop. The
service is an `IOEthernetInterface` that the stack pushes frames into: it
calls the driver's output on the sending thread and takes an error as a lost
frame. Stopping and starting a sender (flow advisory) needs the interface to
be one the stack queues for and the driver pulls from (`IFEF_TXSTART`:
`ifnet_enqueue`, `ifnet_dequeue`, `ifnet_start`). Those calls are in
`com.apple.kpi.private`, which a third-party extension cannot link, and
IONetworkingFamily's form of them (`configureOutputPullModel`,
`dequeueOutputPackets`, `signalOutputThread`, the `outputStart` method) is in
the family's binary but not in the SDK's headers. The driver does not use
them. A sleeping sender holds its socket; when the sender is the interface's
input thread answering an acknowledgement, receive processing waits with it,
which is why the limit is short and the default is off.

## Queue ownership and service

1. **Place flows.** For RSS use one table entry per RQ for powers of two.
   For other counts choose the largest supported power of two up to 256,
   at least the RQ count. Entry `i` names `rq[i % count]`; each RQ gets
   either `floor(entries/count)` or one more entry. Keep the Toeplitz key,
   unfragmented IPv4 TCP rule and direct RQ0 fallback for other traffic.
   For TSS use the existing full-tuple hash modulo the live SQ count, or
   SQ0 without a tuple. Never reroute an established flow on a queue fault.
   Validate a jumbo header against the full frame length. A short read is
   an error, distinct from a valid frame with no tuple.
2. **Allocate per generation.** Every selected queue needs a CQ, WQ,
   doorbell records and its own registered data pool for IP. At 512 slots
   of 64 KiB, the software RX pool alone is 32 MiB per RQ: 128 MiB for 4,
   640 MiB for 20, 1 GiB for 32, plus alignment and metadata. Ordinary RX
   uses 2 MiB per RQ. Allocate only the chosen pools. Keep large objects
   and publication snapshots off the kernel stack.
3. **Share notifications.** Map even and odd indices to the existing two
   Ethernet event queues (EQs) and mapped doorbell pages independently.
   Allow a shared EQ or page if the second is unavailable. A single EQ
   may have to report 32 RX and 32 TX CQs; its descriptor count, wrap phase
   and drain bound must agree. Arm CQs before EQs and recheck for completions
   arriving during rearm. Keep the RDMA EQ and user doorbells independent.
4. **Bound the work.** Poll at most 32 CQEs per RQ per pass. Use the 64
   completion cap with 7 extra drain passes only for the managed
   system-Ethernet general software-LRO generation with mode 2, IP MTU
   exactly 1500, RSS/TSS 8/8, eight RX workers, and every RQ at log9/496.
   Keep the 48 completion cap with 11 extra drain passes for that same
   eligible generation at IP MTU 2034; keep 32 for every other topology,
   MTU or unmanaged path. The eligibility predicates are unchanged. Choose
   that immutable generation policy once at IP start and use it for the
   per-poll cap and parent drain passes. One initial poll plus the drain
   passes and up to two arm/rechecks costs `(1+7+2)*64 = 640` CQEs for
   1500 and `(1+11+2)*48 = 672` for 2034; the default log9 policy uses 18
   extra passes at cap 32, also 672. The 1500 service ceiling is 672, so
   the next whole 64-CQE pass would be 704 and exceeds it; there is no
   partial additional pass. In an eligible fixed-cap one-RQ case, do not
   wait for a completion or split that poll into multiple polls. Stop when
   the destination ring has no room, keep the existing 16-segment aggregate
   cap and the separate 16-slot DMA reuse gap, and rotate the first RQ so a
   full ring cannot starve later RQs. A recheck with no staging space must
   not spend a queue's turn. Deliver between passes and schedule a
   continuation for late completions, a missed control lock or a deferred
   delivery, including a single pending frame with all CQs empty. Keep the
   watchdog as recovery. PollV2 publishes the selected `budget_cap` and
   `drain_passes`; either hit counter increments only when a poll exhausts
   its positive effective budget. `poll_budget_hits_below_cap` counts
   exhausted polls below the configured cap (including a space/share clamp
   in 33..63 for the 64 cap), and `poll_budget_hits_at_cap` counts exhausted
   polls at the cap.
5. **Stop safely.** Close admission, quiesce workers and outstanding FIFO
   reservations, remove steering and withdraw LRO before releasing queues.
   Reset and destroy dependent objects before deregistering or freeing their
   DMA. On uncertain completion or failed cleanup retain what firmware or a
   callback may still reference. Retry administrative off before reuse.
   A sender paused while reading its tuple must not reserve on a replacement
   generation, even if both generations have identical counts. Once a slot
   is reserved, keep its backing through the copy and publish or cancel.

## Distribute work across cores

The original IOKit workloop is worker 0. The driver can start up to fifteen
helper workloops. macOS schedules their threads; queue numbers are not CPU
IDs. RQ `i` belongs to worker `i % workers`. For example, at 4/4/2 the
parent polls RQ0 and RQ2, and a helper can poll RQ1 and RQ3. Each group has
its own cursor and 64-slot staging ring. Worker 0 reuses the original ring;
each helper adds about 4 MiB. One worker uses the serial poll path.

* Interrupts and timer continuations run on the parent workloop thread.
  The parent holds the lifetime lock for a bounded poll. It issues one ticket
  per helper under that helper's lock, signals its software event source,
  then polls its own RQs. Helpers use only their private lock for a single
  poll, without acquiring the parent, verbs or provider lock.
* The parent takes each helper lock to join an executing poll or run an
  unclaimed ticket itself. Late notifications with no ticket do nothing.
  This avoids waiting for a descheduled helper to *start*. Release the
  lifetime lock between passes. Synchronize event-source removal before
  freeing the state, rings or locks.
* The parent owns EQ consumption, arming, BSD delivery, metadata fault
  handling and stop. Consume staged frames fairly, preserve per-flow order
  across retries and charge discards to the originating RQ. A metadata
  disagreement stops delivery from **all** rings. A completion fault stops
  only the affected RQ. Healthy queues and already staged frames can drain.
* After joining the helpers, the parent borrows a staged head under the
  lifetime lock. By default it copies the bytes directly into an independently
  owned mbuf before retiring the slot. A borrowed pointer never survives a
  lock release. The DMA buffer can still be reposted on the original schedule.
* Prepare at most eight packets and 256 KiB (including Ethernet headers)
  per `ifnet_input` call, within 64 staged units per delivery pass. Flush
  even a single packet immediately when no more work is ready. Submit a
  valid prefix once if the next preparation fails, including on a terminal
  LRO metadata error. Release the lifetime lock between lists and check the
  queue generation on reacquisition.
* If the interface goes down before submission, the parent frees the
  prepared list. `ifnet_input` consumes the **whole list** on success or
  error. Never retry or free a submitted packet. `RxDeliverFail` counts
  individual units in either failure case. Only successful calls contribute to
  `RxDelivered`, delivered checksum claims and LRO delivery totals.
* `RealMLX5EthRxPollOverlaps` counts helper polls that start while the parent
  is polling. Even an empty recheck can increment it. Use `HelperCqes` to
  establish useful work and a scheduler trace to demonstrate simultaneous
  execution. Compare CPU time, service gaps, retries and p99 at a fixed
  queue count.
* In a separate traced trial, join the kernel workloop thread IDs to
  `Running` intervals in System Trace's `cpu-state` table. Clip to the
  interval when all streams carried data, exclude interrupt handling, and
  sum time by the number of distinct workers running on distinct cores.
  Report time per core and per thread, including each helper's concurrent
  time. Keep traced trials out of the throughput comparison.

### Compare receive buffer preparation

On an experimental build, set `RealMLX5EthRxPrepareMode` as a single privileged
property while Ethernet is `off`. Modes 2 and 3 require at least two workers
and software LRO to enter `ip`. Mode 1 also works with a single worker.

| Value | Who allocates and copies into mbufs | Elapsed timing |
|---|---|---|
| 0 (default) | Parent | Off |
| 1 | Parent | On |
| 2 | Parent and helpers | Off |
| 3 | Parent and helpers | On |

```sh
# While off, after selecting the queue and worker counts:
sudo build/realmlx5 set --interface "$IF" RealMLX5EthRxPrepareMode 3
# After the staged bring-up, before and after each traffic interval:
build/realmlx5 set --interface "$IF" --rx-prep
```

`--rx-prep` reads a single complete `RealMLX5EthRxGen` publication. It requires
live IP, a valid worker layout, matching requested and active modes, and no
RX completion or raw metadata fault. Wait for a fresh even publication after
bring-up and another after traffic has stopped and the queues have drained.
Subtract these two samples. Like `--queues`, the read can fail during an
update; retry on a complete sample.
`RxGen` advances on **publication**. It is not a queue lifetime identifier:
also compare the RQ, SQ and workloop IDs from `--queues` at both ends.
The active mode reads zero before IP admission, while the interface is down
or when an RX fault is reported. The requested mode persists across layout
changes. Write `0` while off to restore the default before returning to one
worker. The shipped build refuses the preparation selector, including a
write of zero.

Compare **1 against 3** to see where time goes, then **0 against 2** to
measure throughput without the cost of the timing calls. Keep the queue and
worker counts, tuples, socket windows and data direction identical. Include
both a spread run and a same-RQ control. The same-RQ control deliberately
gives the other workers no data. Check actual helper contributions rather
than assuming that an assigned shard ran on a helper thread.

Each worker, including the parent, can copy up to `floor(64 / workers)`
staged units at the front of its ring during its existing poll ticket. The
64-entry maximum includes failed attempts. Each copy is identified by its
shard and the sequence number assigned when the frame entered the ring.
The parent joins the helpers, checks the actual head and copies any uncached
head itself. It alone applies metadata, retires slots and calls `ifnet_input`.
Discarding a copy does not consume the staged unit or charge a drop. Only a
failure at the selected head can advance its retry count. A pending retry
blocks speculation and delivery of followers.

Mode 0 leaves the preparation counters idle. Modes 1–3 count work, but only
1 and 3 read the profiling clock. Use these `RealMLX5EthRxPrep…` deltas:

| Suffix | Interpretation |
|---|---|
| `ParentDispatchNs`, `ParentPollNs`, `JoinNs` | Time issuing tickets, polling the parent's RQs and joining helpers. The join includes work the parent took over. |
| `ParentCopy…`, `HelperCopy…`, `TakeoverCopy…` | `Ns` measures allocation and copying, including failures. `Units` and `Bytes` count successful copies before L2 header removal. Parent includes shard zero and copies on demand; takeover is separate. |
| `DeliveryNs`, `PreparedUnits`, `PreparedBytes` | Parent finalization time and units appended to packet lists, including the original L2 bytes. |
| `SubmitNs`, `SubmitLists`, `SubmitUnits` | Time in the submission path. Lists and units count successful submissions only. |
| `CopyFailures`, `HelperCopyFailures`, `TakeoverCopyFailures` | Failed allocation or copy attempts on the parent, helpers and parent takeovers, respectively. |
| `CacheDiscards` | Cached results discarded before use, including failed attempts. This counter spans layouts so a stop purge stays visible. |
| `Failures`, `SubmitFailures` | Failed attempts at the delivery head and rejected lists. A copy failure reported at the head also counts in `Failures`. |

With no failures or discarded copies and both endpoints drained, the
successful copy counts sum to `PreparedUnits = SubmitUnits = RxDelivered`.
Use a 32-bit wrapping delta for `RealMLX5EthRxDelivered` and 64-bit deltas for
the preparation counters. `RxDelivered` also spans queue changes. The other
preparation counters reset with the layout. In modes 1–3, for a drained
interval with continuous admission and successful delivery, check that
successful copies plus copy failures equal `PreparedUnits + Failures +
CacheDiscards`. A failed finalization can consume a successful copy.
Compare the post-merge `PreparedBytes` with the sum of successful copy
bytes, not the sum of RQ bytes: software merging removes redundant headers.
`SubmitUnits / SubmitLists` gives mean packets per successful call.

`HelperCqes` proves polling, not copying. For a conservative count of useful
helper copies, subtract **all** excess successful copies (the three
`CopyUnits` counts minus `PreparedUnits`) from `HelperCopyUnits`, with a
floor of zero. The same calculation with bytes bounds how much L2 data
helpers copied into submitted packets. It includes headers and control
traffic. A parent takeover never counts as helper work.

Divide elapsed times by delivered units for a per-packet comparison. Also
compare time per GiB of verified payload if the merge ratio changes. Parent
copy time is `ParentCopyNs + TakeoverCopyNs`. When summing parent phases,
count `TakeoverCopyNs` only once: it is already part of `JoinNs`. Keep
helper elapsed sums separate: they can overlap each other and the parent.
These measurements can include time off CPU and omit work outside the
timed regions. Use a scheduler trace to check CPU overlap.

## Gates before changing defaults

The simulated firmware checks cover all 1,024 queue-count pairs, including
3/5, 20/30 and 30/20. The single-EQ test delivers all 64 events in one call
and checks the next slot after the phase flips. The pressure test feeds
four deep queues together and checks the order and contents of all 1,984
frames. A separate replay of the service methods injects a queue creation
timeout and an HCA shutdown failure after the queues have been destroyed.
The former must publish retained ownership, the latter an empty layout.

In the multi-worker pressure test, the slowest reader freed just one slot
per pass while another freed 17. Rechecking a full ring consumed neither a
completion nor the next RQ's turn. With 32 RQs and 2, 3, 4, 8 or 16 workers
the longest gaps between productive polls of any RQ were 16, 11, 8, 4 and
2 passes respectively. Those are pass counts under artificial pressure,
not timings.

In a replay of captured TCP traffic at 4 RQs and 4 SQs, 1, 2, 3 and 4
workers each delivered 4,453,244 exact application bytes. With 16 input
completions per RQ at a time, all four layouts produced identical bytes
and metadata per RQ: 172 aggregates containing 728 segments. Larger
bursts changed some merge boundaries but preserved payload, order, PSH,
FIN and checksums. The replay also forced a metadata error on delivery
three of 96 staged frames: two delivered, one metadata fault and 93
discarded, with no further doorbell writes. At 16 RQs and 16 SQs, 4, 8
and 16 workers each delivered 17,812,976 exact application bytes per replay.
With 16 completions per RQ at a time, all three produced byte-identical
output and metadata per RQ (688 aggregates containing 2,912 segments).

1. Simulate direct, asymmetric, uneven and maximum layouts, shared and
   dual EQs, high-index failures, counter wraps, shrink/recreate and
   teardown retention. Verify the exact table and all queue identities.
   Stress simultaneous waves, full staging rings, helper/parent races,
   late events and stop during polling. Compare every staged packet with
   the serial result **per flow**, including timestamps, checksums and PSH.
   Keep all four deep RQs backlogged, free only 17 of 64 slots at a time
   and interleave a recheck while full. Every RQ must advance within four
   productive passes. Measure progress during pressure, before final drain.
2. On hardware start at 2/2/1, then 1/1/1 with LRO off, 4/1/1, 1/4/1,
   3/5/1, 4/4/1 and back to 2/2/1. Check busy and invalid writes, stale
   counters after shrink, queue pinning, unselected traffic, resource
   cleanup and kernel/direct/BlueFlame-64 byte-verified RDMA across changes.
3. At 4/4, compare 1, 2 and 4 workers with identical tuples, depth and
   workload. Scale queues separately through 8, 16, 20, 30 and 32. Verify
   per-queue completions, bytes, credits and reclaimed SQs. Require all
   workers to process traffic. Compare single-flow, distributed multi-flow
   and deliberately colliding flows. For larger worker counts, hold the
   layout at 16 RQs and 16 SQs and compare 4, then 8, then 16 workers.
   Use the same 16 flow tuples, one per RQ and SQ, and repeat the latency
   and single-flow controls at each step. Retain failed samples.
4. Reuse the [stage 5 paired protocol](ethernet-offload.md#regression-protocol-and-stage-5-closure).
   Preserve the uncapped 60-second ≥15 Gbit/s single-stream RX target,
   zero corruption, loss/retry accounting, echo latency, metadata fault
   recovery and simultaneous RDMA checks. Short aggregate results cannot
   replace any of those gates.

## Open: the send copy behind an IOMMU

On a Mac the card sits behind the IOMMU and a large send is copied into the driver's own mapped pool; with no IOMMU (a guest in a virtual machine) the card reads the stack's pages where they lie. The copy is the faster of the paths tried on a Mac, and on a Thunderbolt enclosure the tunnel bounds the rate before it does. On faster links it becomes the limit: in a virtual machine with 16 processors the same copy held a ConnectX-7 at 117 to 140 Gbit/s where sending without it reached 160 to 175 and Linux 177 to 191.

What was tried on the ConnectX-5 Ex (2026-12-28), 8 streams:

| Send path | Gbit/s | Idle | |
|---|---|---|---|
| Copy | 52 | 43 to 49% | the default |
| Mappings kept for reuse after the send | 51 | as the copy | panics: a page the stack gives back is still mapped. Kept in the source behind the build flag `REALMLX5_SEND_MAP_CACHE`, off |
| A mapping for each send, one call, kept objects, unmapped by another thread | 45 | 5 to 10% | 4 microseconds to map and 6 to unmap with one sender, 70 and 95 with eight |
| A mapping for each page | 4.7 | | |

The macOS IOMMU maps and unmaps through one lock and invalidates on each unmap, so a mapping for each send is bounded near 100,000 sends a second for the whole machine, about 50 Gbit/s at 64 KB, however many processors send. Linux allocates device addresses from caches kept for each processor and defers the invalidation.

Not tried: a packet pool the driver owns and maps once, which the stack fills (the system's newer packet interface, not published for kernel extensions); whether the stack then copies into that pool for an ordinary socket is not established. Not measured: the copy on a Mac with the card in a PCIe slot, where it should scale with processors.
