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
