# Transmit and receive offloads

The ordinary Ethernet data path was brought up with no offloads at all: every
checksum was finished by the stack, and the driver posted one send work-queue
entry per frame. This document records the offload work, in the order the
owner set, with the gate each stage must pass on hardware. Stages 2, 3, 4a
and 5 passed their hardware gates. Stage 4b remains experimental.

Order: transmit checksum completion, large send offload (LSO), receive
checksum reporting, large receive offload (LRO, deferrable), RSS/TSS/RFS with
multiple queues, then queue tuning. There is no FIFO-only fix and no
100 Gbit/s-era acceptance target here.

## Stage 2: transmit checksum completion

### What the driver does

- `EthernetFrameSource` carries `EthernetTxMetadata` with the flags and the
  header offsets for the frame, default zero. A zero request is the same bytes
  the driver posted before this stage existed.
- `ethernet_tx_metadata_prepare()` derives the offsets from the frame the stack
  supplied and refuses anything it cannot describe exactly: unknown flags,
  IPv4 fragments carrying an L4 request, IPv6 extension headers, an L3 request
  on IPv6, an L4 request without the stack's own family and protocol naming, a
  name that disagrees with the frame, an MSS without LSO and LSO without an
  MSS, and lengths that fall outside the frame. The stack reports which
  checksums are unfinished but not where they are, so the frame is the only
  source of truth for the offsets.
- The send WQE keeps its original four 16-byte segments and 14 inline L2
  bytes; a completed checksum sets only the Ethernet-segment flag byte
  (L3 `0x40`, L4 `0x80`). The golden WQE test pins the exact bytes.
- The interface advertises IPv4, TCP and UDP checksum completion for both
  families, and nothing else: no segmentation, no receive reporting, no VLAN
  insertion, no IP fragmentation.
- The producer validates the request against the copied bytes before
  publication. A request that does not describe the frame is refused while the
  slot is still the producer's, never posted with an unfinished checksum, and
  never faults the send queue. Three registry counters separate requests,
  successful doorbells and refusals.

### Evidence on hardware

Gate: `local/g7-stage2-gate.sh`, one candidate, five phases against the peer:
five minutes of TCP with a three-mode RDMA check running throughout, 16- and
64-byte UDP, IPv6 UDP, 9000-byte UDP that the stack must fragment, and
sixty seconds of duplex TCP.

Accepted result (installed candidate `DD08955B`, seven commits after the
previous stage):

- 11.07 Gbit/s over five minutes, median interval 11.1, maximum 14.1
- 56,268,762 frames published with a completion request, none refused
- peer-reported TCP checksum errors 0, UDP checksum errors 0, IPv6 UDP
  checksum errors 0, UDP input errors 0
- every UDP phase lossless, including 13,896 fragmented datagrams that the
  peer reassembled
- duplex 6.75 Gbit/s out and 12.22 Gbit/s in, both above the 6.0 floor
- no transmit fault, no quarantine, transmission errors 0

The fragmentation phase matters: XNU keeps an IPv4 header-completion request on
software-generated fragments, so a fragment with an L3 request is described as
a header-only completion, while an L4 request on a fragment is refused because
the checksum covers the whole datagram.

Raw artifacts and the gate's own verdict file are kept with the lab results,
not in this repository.

### Known limits

- The peer's packet capture needs privilege it does not have in this lab, so
  the independent capture runs only when an unprivileged capture is possible;
  otherwise the gate records that it was skipped and relies on the peer
  stack's own checksum and input counters plus lossless delivery.
- Retransmissions remain around 2.5% at ten to twelve Gbit/s because the send
  FIFO still refuses frames under saturation. That is the queue-depth and
  service-rate problem the later stages address; the checksum work neither
  caused nor fixed it.

## Stage 3: TCP segmentation offload

### What the driver does

- Each SQ stages up to 32 packets in descriptor order. Each descriptor has
  9,024 bytes of ordinary storage. A packet larger than that borrows one of
  16 preallocated, non-DMA superpacket buffers of 65,535 bytes each. The
  driver chooses storage by actual length, including for segmented sends.
  Exhausting large buffers still leaves unused descriptors available to
  smaller packets.
- Storage capacity and wire MTU are separate. At MTU 9,000 the untagged
  frame limit is 9,014 bytes. A 9,015–9,024 byte packet fits ordinary
  storage but still needs valid segmentation. For multiple segments the
  Ethernet, IP and TCP headers plus one MSS must fit the frame limit.
  For a single-MSS fallback the whole frame must fit.
- One work element carries the control and Ethernet segments, the whole L2-L4
  header inline and one payload segment: opcode `0x0e`,
  `DS = 3 + ceil((H - 2) / 16)`, the MSS and checksum bits in the Ethernet
  segment, one data segment at the last block.
- A request whose payload fits one MSS is posted as an ordinary SEND with the
  checksum completion intact, because the stack flags every TCP packet for
  segmentation once the capability is advertised. A malformed request is
  refused, never downgraded.
- The send queue is addressed by a monotonic 16-bit work-element counter: the
  WQE index, the producer doorbell record and the CQE counter. The ring block
  is that counter masked to 64. A work element never crosses the end of the
  ring; a NOP (opcode `0x00`, DS=1) fills each remaining tail block and carries
  the counter with it.
- The DMA pool is 32 slots of 64 KiB (2 MiB, 512 page-list entries) so a
  superpacket fits one slot; the ring is 256 blocks over four pages and the
  completion queue 64 entries. It was eight slots, 64 blocks and 32 entries. Segmentation, fallback, refusals, segments and
  padding blocks are counted; counters advance only after the doorbell.
- [TX pressure counters](ethernet-queue-scaling.md#transmit-pressure)
  separate staging refusals, DMA saturation and lock contention. The Stage 3
  hardware results below predate the expansion from four to 16 large buffers.

### Evidence on hardware

Gate: `local/g7-stage3-gate.sh` — five minutes of TCP with a three-mode RDMA
check throughout, sixty seconds of duplex, a 1 GiB copy hashed on both ends,
and a fragmented-UDP phase.

Accepted result (installed candidate `F8AE739E`, commit `2db5b77`):

- 15.83 Gbit/s over five minutes; interval median 16.0, maximum 18.7, and no
  zero-throughput interval
- retransmits 235,415 of ~407M segments: **0.06%**, against 1.1M (about 2.5%)
  before segmentation
- 11,538,907 segmented work elements posted, 14,822,757 frames with any
  completion request, 0 refused, 0 transmit errors
- duplex 9.49 Gbit/s out and 10.33 Gbit/s in
- 9000-byte UDP: 20,842 datagrams, none lost
- 1 GiB copy: SHA-256 matches on both ends
- peer TCP and UDP checksum errors: 0

The throughput and loss improvement is the queue-depth effect predicted before
the work: one work element per ~8 KB of payload instead of one per 9 KB frame
removed the FIFO pressure that produced about 2.5% retransmits and the
occasional four-second RTO stall.

## Stage 4a: receive checksum reporting

### What the driver does

- The receive completion reports, per frame, whether the L3 and L4 headers
  were validated and what they were, plus fragment and tunnel flags. The
  driver decodes those into the completion, carries them through the staging
  ring and the provider, and records a checksum claim on the mbuf only for a
  successful, untunnelled, unfragmented TCP/UDP frame whose both headers the
  hardware marked good. Every other frame is delivered with no claim, so BSD
  verifies it itself.
- A claim is counted only where it lands on a delivered packet, so the counter
  is evidence that BSD received it. Fragments seen and fragments claimed are
  counted separately; the second must stay zero.
- The interface advertises IFNET_RX_CSUM alongside the transmit capabilities.

### Evidence on hardware

Gate: `local/g7-stage4a-gate.sh` — five minutes inbound TCP, five minutes
outbound with a three-mode RDMA check throughout, IPv6 in both directions,
inbound fragmented UDP, a 1 GiB inbound copy hashed on both ends, duplex, and
a corrupt-inbound phase that feeds deliberately bad UDP checksums from the
peer's raw sender.

Accepted result (installed candidate `D1CB4839`, commit `4cfe934`):

- 12.49 Gbit/s inbound, 15.57 Gbit/s outbound, IPv6 17.40/13.47, duplex
  9.57/9.40
- 119,684,790 IPv4 and 3,881,179 IPv6 claims delivered against 123,649,583
  received frames (the remainder are fragments, ARP and other unclaimable
  frames)
- 83,360 fragmented receives seen, **0 claimed**
- corrupt-inbound: 200 deliberately invalid datagrams sent, a valid control
  delivered, **0 bytes of the corrupt set delivered**, and the stack's
  bad-checksum counter rose
- 1 GiB inbound copy: SHA-256 matches on both ends
- zero receive drops, zero peer checksum errors, RDMA verified throughout

## Stage 5, slice 2: two receive queues

### What the driver does

- The receive half of the pair is a type, `RxQueue`: RQ, its own completion
  queue, work-element page, 2 MiB DMA pool, MKey, producer/consumer/harvest,
  fault state and counters.
- Both queues are created and brought ready at pair creation and both are
  armed at `ip` start, but the TIR remains direct to queue 0, so the change is
  inert on the wire and queue 1 receives nothing until RSS is activated.
- Polling walks both queues; a completion fault stops only the faulty queue.
  The diagnostic verifier stays on queue 0 alone.
- Every receive counter is captured once per second under the data-path lock
  and published from that one view, with an odd/even generation marking an
  in-progress publication. Per-queue packets, bytes, completions, interrupts,
  drops, sequence errors, malformed (and its short/long/foreign causes) and RQN
  are published; a malformed frame is attributed to the check that rejected
  it rather than to a single opaque counter.
- The staging ring records the queue that delivered each frame, so frames
  discarded at stop are charged to the right queue.
- A poll pass is bounded by the ring's free space and the ring is drained
  between interrupt passes, so a burst cannot overrun it.

### Evidence on hardware

Gate: `local/g7-stage5-slice2-gate.sh` — a 60 s idle baseline, five minutes of
inbound TCP with per-queue deltas, a 1 GiB inbound copy hashed on both ends,
and three RDMA modes verified during the run. It fails on any in-window drop,
any foreign-destination reject, malformed counts that its named causes cannot
explain, or an aggregate that does not equal the queue sum.

Accepted result (candidate `176AABC6`, commit `f867230`):

- 16.19 Gbit/s inbound over five minutes, 67,989,752 frames on queue 0
- queue 1: 0 packets, 0 bytes, 0 completions, 0 interrupts, 0 drops, 0 errors
- zero drops in-window and zero before the baseline, zero malformed in the
  idle baseline and under load, zero peer checksum errors
- distinct RQNs 12583232 / 12583233; aggregate accepted exactly equal to
  queue 0 (publication generation 752, even)
- 1 GiB inbound copy: SHA-256 matches; RDMA verified in all three modes

## Stage 5, slice 3: receive-side scaling

### What the driver does

- A two-entry receive queue table (RQT) over both receive queues, and an
  indirect TIR that hashes unfragmented IPv4 TCP with Toeplitz over source
  and destination address and both L4 ports. A direct TIR to queue 0 remains
  for everything the hash does not describe.
- Steering splits into a higher-priority IPv4-TCP group (EtherType 0x0800,
  IP protocol 6, fragment bit clear) and the general MAC group. ARP, IPv6,
  broadcast, non-TCP IPv4 and fragments fall through to the direct queue, so
  IPv6 is never hashed with IPv4 field offsets.
- Selection is a property read before the queues stage; zero rebuilds the
  pair with the original single group and direct TIR, which remains the
  rollback path.
- This firmware allocates table id 0 for the first indirect table; table ids
  are bounded by range rather than treated as 1-based, and ownership comes
  from the live flag so a refused destroy leaves the object owned.

### Evidence on hardware

Gate: `local/g7-stage5-rss-gate.sh off|on` — a same-build off pass first,
then 32 sequential single-connection flows (each inspected for queue
pinning), 16 concurrent flows, single-flow and IPv6 throughput, IPv4 UDP,
fragmented IPv4, a hashed 1 GiB copy and three RDMA modes. Measurements wait
for the one-second counter publication and reject a phase whose byte total
does not match what was sent.

Accepted result (candidate `55184D70`, commit `1773e80`):

- 32 single flows: 17 on queue 0, 15 on queue 1, **zero split or empty**
- wire bytes 2.30 GB / 2.03 GB, 4.33 GB in total against 4.30 GB of TCP
  payload sent (the extra is Ethernet/IP/TCP headers)
- 16 concurrent flows used both queues (1.22 GB / 0.95 GB)
- single-flow iperf 10.64 Gbit/s against an 8.53 off baseline, one queue
- IPv6 TCP 27.4 MB on queue 0 and 0 on queue 1; 17.28 vs 17.02 Gbit/s off
- IPv4 UDP 3.77 GB on queue 0 against 1.2 KB of background on queue 1
  (ARP/ND, not the flow); 37,509 fragments, all on queue 0
- 1 GiB inbound copy hashed on both ends; three RDMA modes verified
- zero drops, sequence errors, foreign destinations, faults or quarantine

## Stage 5, slice 4a: per-queue event queues and MSI-X vectors

### What the driver does

- Event queue 0, on MSI-X vector 0, reports the transmit completion queue and
  receive queue 0; event queue 1, on vector 1, reports receive queue 1. A
  platform that grants only one vector keeps a single event queue and the
  previous behaviour.
- Each completion queue records its event queue at creation, and a drain
  matches a completion only against the queues of the event queue that
  delivered it.
- Arming releases every completion queue before writing each event queue's
  consumer and arm word.
- Callbacks are counted per vector, so the second vector can be shown to have
  fired rather than inferred from traffic the watchdog could also explain.

### Evidence on hardware

Candidate `3D3B2A1D`, commit `fcb4ccc`, RSS on:

- driver reports 2 MSI-X vectors; vector 0 and vector 1 both raised callbacks
  under load (3.79 M / 472 k in one five-minute pass)
- receive queue 0 and queue 1 each took interrupts (2.28 M / 781 k)
- 32 single flows pinned 13/19 across the queues with zero split or empty,
  both queues active under 16 concurrent flows
- IPv6, UDP and fragments stayed on queue 0; 1 GiB copy and three RDMA modes
  passed
- per-queue byte totals, zero drops/errors/foreign/faults

The IPv6 transmit phase on this link varies between 10.8 and 18.2 Gbit/s over
minutes, so its throughput is reported as a five-sample median (16.92 against
the 16.93 off baseline). Single-flow and UDP show no regression. Throughput
optimization is deliberately deferred; this slice is judged on the structural
behaviour above.

## Stage 5, slice 4b: partitioned UAR doorbells

### What the driver does

- When the firmware grants 16 KiB UAR pages, a second Ethernet UAR page is
  allocated and mapped independently of the first. Receive queue 1's
  completion queue is created on that page and armed through it; queue 0 and
  the transmit queue keep the first page.
- Ownership and mappedness are separate: a page that was allocated but whose
  mapping failed is released before any queue can select it, and a refused
  release or a quarantined transport aborts startup. A queue only ever arms
  through a mapped page.
- A start that aborted part-way cannot build queues: creation refuses an HCA
  whose `startup_error` is set.
- Each queue publishes which page it arms through (`RealMLX5EthRxQ0UAR`,
  `RealMLX5EthRxQ1UAR`) and the driver publishes `RealMLX5EthUARPartition`.

### Evidence on hardware

Candidate `3BFDC389` (commits `acdd9f6`, `7d75c63`, `4d8ea2f`, `823ae11`),
RSS on:

- `RealMLX5EthUARPartition` Yes, `Q0UAR` 0, `Q1UAR` 1
- 32 single flows: 16/16 across the queues, zero split or empty; 2.16 GB each
- 16 concurrent flows on both queues; both vectors fired (5.20 M / 481 k
  callbacks) and both queues took interrupts (2.87 M / 779 k)
- IPv6 126 MB on queue 0 and 0 on queue 1; UDP 2.4 KB noise; 37,521 fragments
  all on queue 0
- single-flow 9.69 Gbit/s, IPv6 17.28 against 16.93 off, UDP unchanged
- 1 GiB copy hashed on both ends; three RDMA modes
- `off` leaves queues neither owned nor live, no quarantine; the second page
  stays mapped with the transport, as it is a transport resource

## Stage 5, slice 5: transmit scaling by flow

### What the driver does

- Two send queues, each with its own send queue, completion queue, 8 KiB
  work-element page, 512 KiB DMA pool and MKey. Transmit queue 1's
  completion queue reports to event queue 1 and its doorbell rings through
  the second UAR page.
- A frame is hashed by its TCP/UDP five-tuple at staging; a non-zero hash
  selects the queue, and a frame with no complete unfragmented tuple (ARP,
  ICMP, fragments, other protocols) stays on queue 0. The same flow always
  takes the same queue.
- A faulted queue refuses new frames rather than moving its flows; frames
  already posted stay on it. Both rings are pumped and both completion
  queues reclaimed independently; ready() round-robins so queue 1 cannot
  starve.
- Confirmed packets and bytes are 64-bit and summed across queues, with the
  32-bit interface delta clamped rather than wrapped.

### Evidence on hardware

Gate: `local/g7-stage5-tss-gate.sh off|on` with `TSS=0|1` bring-ups:
32 outbound single-connection flows, 16 concurrent flows, ICMP, a 1 GiB
outbound copy hashed on both ends, three RDMA modes, and a 10% parity
check against the off pass. The inbound RSS gate is retained.

Accepted result (candidate `E4448502`, commit `01f5701`):

- 32 outbound flows: 15 on send queue 0, 17 on queue 1, **zero split**
  (2.04 GB / 2.31 GB, 4.36 GB total)
- 16 concurrent flows used both queues (0.82 GB / 1.37 GB)
- ICMP kept to queue 0 (9.8 KB, 0 on queue 1)
- single-stream 16.82 Gbit/s against 14.24 off; eight-stream 36.40 against
  27.47 off
- 1 GiB outbound copy hashed on both ends; three RDMA modes

### Regression protocol and stage-5 closure

Single-run throughput comparisons on this link proved too noisy to resolve a
10% budget: the IPv6 phase ranged 10.8-18.2 Gbit/s and single-flow medians
7.3-14.5 Gbit/s within minutes. The acceptance protocol was therefore
predeclared rather than chosen after the fact: twelve paired off/on samples
per phase, alternating which side goes first, all under identical
conditions, no discarded samples and no reruns. The verdict is the median of
the per-pair on/off ratios, which must be at least 0.90; the median and
interquartile range are reported.

Twelve-pair result (candidate `E4448502`, 12 pairs, 24 states):

- single-flow median ratio 0.966, IQR 0.825-1.027
- IPv6 median ratio 0.997, IQR 0.952-1.162
- UDP median ratio 1.000 (send-limited)
- verdict PASS

Earlier single-run results that failed the same 10% budget (IPv6 15.18 vs
16.93, single 8.88 vs 9.91) are recorded as inconclusive samples within that
spread, not as regressions. Stage 5 is accepted with this protocol and the
structural gates for each slice.

The [runtime queue and worker guide](ethernet-queue-scaling.md) extends
this two-queue baseline and describes how to compare flow placement,
buffer depth and parallel CPU service independently.

## Stage 4b: experimental large receive offload (default off)

### What the driver does

- Reads the aggregate completion: merged segment count, the last segment's
  ACK and window, the reported PSH bit and the minimum TTL. Reconstructs one TCP
  segment: IP length, TTL/hop limit, ACK, window, PSH, the IPv4 header
  checksum and the TCP checksum over the whole merged payload (the
  pseudo-header length is the aggregate's own).
- Requires an untunnelled, unfragmented TCP ACK aggregate with hardware
  checksum validation. Refused aggregates are counted and dropped. The
  strict reconstructor rejects ECN and timestamps; the experimental IPv4
  paths relax that check.
- Selects the shortest supported nonzero timer period when the device reports
  LRO capability and a minimum MSS. The payload limit is 65,280 bytes. With
  hardware merging, each RQ has 32 buffers of 65,536 bytes and 16 posted
  receives. The software experiment below uses a deeper queue.
- Carries the segment count through the receive ring to the guarded mbuf
  metadata path described below. The driver checks the count before delivery.

Shipped builds leave the TCP TIR unconfigured for merging, refuse
`RealMLX5EthLro=1` and experiment selectors with `kIOReturnUnsupported`, and
advertise neither `IFNET_LRO` nor `IFNET_LRO_NUM_SEG`. All lab modes require
an experimental build, explicit runtime opt-in, RSS and guarded delivery.

### Hardware findings and remaining checks

The tested card reports a minimum MSS of 1348, timestamp support and timer
periods of 8, 16, 32 and 1024 microseconds. Its `lro_psh_flag` capability is
clear. In paired sender and macOS IP-layer captures, two individually pushed
full-sized writes arrived as one aggregate with only one push. In another
case a pushed write followed by an unpushed segment produced a set PSH bit
at the **end of the aggregate**, one segment later than the actual push.
Payloads, sequence order, checksums and FIN positions were correct. The
completion does not encode the original push positions. This fails the
push-boundary gate even when all bytes arrive and the final flag is set.

LRO is configured through transport interface receive objects (TIRs), but
the state applies to the underlying receive queues (RQs). As described in
the upstream mlx5 [LRO correction](https://github.com/torvalds/linux/commit/ab0394fe2c258fdb5086c51a251b28f8ee7ab35c)
and [TIR synchronization fix](https://github.com/torvalds/linux/commit/4cce2ccf08fbc27ae34ce0e72db15166e7b5f6a7),
the last TIR update wins. All TIRs sharing an RQ must agree on merge
settings. Steering pushed traffic through a second TIR over the same RQs
cannot selectively turn off LRO. Separate queues would also require a way
to preserve ordering across an outstanding merge.

The earlier general layout created a nonmerging fallback to RQ0 last.
Matched TCP flows merged on RQ1 but never on RQ0, even when changing just
the source or destination port moved a flow between queues. With matching
merge settings on both TIRs, the same crossover test on the card showed
merging on **both** queues. With dedicated steering, the selected tuple
moved from its usual RQ0 to RQ1 and merged there. The unselected tuples,
including ones normally hashed to RQ1, stayed unmerged on RQ0.

Compare sender push offsets with **every** delivered TCP sequence range on
both receive queues, distinguishing application writes from incidental
pushes within a larger write. Check consecutive
full-MSS pushes, a short tail, a pushed segment between mergeable runs and FIN.
Timestamp echo and PAWS under reordering require comparison with LRO off.
For ECN, verify the marked sequence's membership of an aggregate, ECE feedback
and sender congestion response. A sender capture before segmentation is not
a wire trace; a partial checksum seed is not a verified TCP checksum.

### Isolated five-tuple experiment (off by default)

With the selectors below, the driver can merge exactly one IPv4 TCP flow so the PSH
question can be tested on hardware without exposing any other traffic:

- The ordinary indirect TCP TIR uses a one-entry table pointing to RQ0.
  The direct fallback also names RQ0. Both have merging off. A separate
  **direct** TIR (`tir_merge`) enables merging on RQ1, reserved for the
  selected flow. Ordinary TCP therefore runs on a single receive queue
  for the duration of this experiment.
- A highest-priority flow group matches destination MAC, EtherType, protocol 6,
  an unfragmented frame, both IPv4 addresses and both TCP ports. It is created
  before the TCP group, owns indices 0..3 and receives one entry at index 0;
  the ordinary TCP group keeps 4..7 and the MAC group 8..31.
- The Mac is the receiver/server. The peer must bind a fixed source port so
  the inbound tuple is `peer_ip:peer_port -> local_ip:local_port`.
- Selectors are written before the `queues` stage: `RealMLX5EthLro=1`,
  `RealMLX5EthLroRawKpi=1`, `RealMLX5EthLroExperimental=1`, `RealMLX5EthLroLocal`,
  `RealMLX5EthLroPeer` (32-bit host-order IPv4 values), `RealMLX5EthLroPort` and
  `RealMLX5EthLroPeerPort` (TCP ports).
  An incomplete or multicast selector is refused before any queue is created.
- `RealMLX5EthLro` and the selectors are cleared at teardown, so a later start
  cannot inherit the experiment.
- The reconstructor verifies the aggregate's own five-tuple and a unicast
  destination before relaxing ECN/timestamp refusal; anything else is dropped
  as malformed. Shipped builds keep the strict refusal.

### No exported delivery KPI on this kernel

The experiment exposed a harder limit than PSH. Two panics on the first
aggregate resolved to the same kernel address: `_gOSKextUnresolved`. The
kernel collection does not export `mbuf_set_lro_info` or `mbuf_get_lro_info` to
kexts; the weak imports bound to that non-null data sentinel, so the earlier
availability check was a false positive and the call was a branch into data.
This is independent of the PSH capability and of the interface offload mask.

`lro_delivery_available()` is false unless an explicit lab request passes the
anchor/prologue guard. In an experimental build the queue stage refuses
hardware merging with `lro-kpi-missing` if delivery is unavailable. Software
mode includes delivery in its `lro-software-config` check.

### Owner-override raw lab path

Astra reviewed and rejected a raw-address call to the unexported KPIs; the
owner explicitly overrode that review for this lab, accepting reduced safety.
The mode is default off (`RealMLX5EthLroRawKpi=0`) and exists only in the
experimental build. When requested, the driver:

- anchors on the exported `mbuf_set_csum_performed` and computes
  `mbuf_get_lro_info = anchor - 0xA4`, `mbuf_set_lro_info = anchor - 0x68`
  (the same deltas are present in the kernel collection);
- verifies the anchor-relative sites and the 16-byte prologue of both
  functions. There is no build-name or UUID pinning (owner lab override); any
  prologue mismatch leaves delivery off and no call is made. The guard runs
  only when the raw mode is requested; the disabled path performs no lookup;
- advertises `IFNET_LRO|IFNET_LRO_NUM_SEG` only while the guarded raw path is
  active, and withdraws at stop or on failure;
- requires a positive checksum claim and successful mbuf checksum annotation
  for every aggregate. Ordinary frames can fall back to stack verification.
  If an aggregate cannot carry its claim, stop delivery as for a segment
  count mismatch;
- sets the aggregate count with the raw setter and proves it with the raw
  getter (`count == segments`, duplicates 0). Only this frame's metadata
  failure is terminal; unrelated allocation/copy failures keep their normal
  retry. A disagreement latches a fault, consumes the aggregate once without
  retrying, and the service path performs a deferred stop: disable admission,
  stop receive, remove steering, withdraw the capability, and destroy the
  queues/TIR. A failed step retains ownership and keeps the ip stage so the
  administrative stop can retry. `RealMLX5EthLroRawFaults` records the failure.
- publishes delivered (not merely staged) aggregate accounting separately:
  `RealMLX5EthLroDeliveredAggregates`, `...Segments`, `...Bytes`. The byte count
  is the L3 bytes handed to the stack, not TCP payload. After draining,
  reconcile deltas across the same queue lifetime: staged bytes minus 14 per
  untagged aggregate must equal delivered bytes. Compare segment and aggregate
  counts directly. A 16-bit WQE counter cycle is 65,536 completions **per RQ**;
  reusing all physical slots once is only one ring turn.

BSD receives [bounded packet lists](ethernet-queue-scaling.md#distribute-work-across-cores).
The parent copies each staged frame directly into a new mbuf. A temporary
preparation failure leaves the failed head available for retry. The parent
submits the prepared prefix once, including on a terminal metadata error.
`ifnet_input` takes ownership even when it returns `ENOBUFS` or `EILSEQ`.
Neither return permits a retry or indicates a metadata mismatch.

### One-shot metadata failure test

In an experimental build, set `RealMLX5EthLroTestFaultOnce=1` before the
`queues` stage. The request arms only with guarded raw delivery. On the
next aggregate the driver calls the real setter and getter, then treats
that one validation as a disagreement. It does not change the packet,
segment count or call addresses. The failed aggregate is consumed once;
delivery of following frames stops while the workloop tears Ethernet down.

After a successful deferred stop, check for stage `off`, steering removed,
no queues owned, both LRO bits absent from the interface, and all selectors
cleared. `RealMLX5EthLroRawFault` stays set and `RealMLX5EthLroRawFaults` stays
at one across subsequent samples. A successful explicit raw rearm or an
administrative teardown clears the record. A failed capability withdrawal
retains the queue resources for a retry of the administrative stop.

This also applies to failed IP bring-up. If advertising the requested
state, starting IP, installing steering or replaying multicast fails, the
driver verifies that both LRO bits have been withdrawn before releasing
the queues. On `lro-withdraw-failed`, use the `off` transition to retry
cleanup before attempting `ip` again.

Verify byte-exact RDMA while Ethernet is off, then restart Ethernet and
verify normal aggregate delivery. Require two complete fault and recovery
cycles on hardware.

### General IPv4-TCP mode (owner override)

`RealMLX5EthLroGeneral=1` (with `RealMLX5EthLro=1`, the raw opt-in and RSS on)
selects all eligible unfragmented IPv4 TCP flows without naming a tuple.
General and five-tuple modes are mutually exclusive. In hardware mode the
indirect TCP TIR uses the normal two-entry RSS table, and its IPv4 merge
mask, timeout and payload limit are repeated on the direct RQ0 fallback.
This keeps the two writers of RQ0's state consistent. IPv6, UDP, ARP and
fragments still use the direct path and are ineligible for IPv4 TCP merging.

In hardware mode the 2 MiB pool per RQ uses 512 MKey pages of 4 KiB.
With `ethernet_rx_frame_limit=65535`
and `lro_max_payload=255` in 256-byte units, up to seven full 9,000-MTU
segments fit one aggregate. RQ log size 5 matches the 32-slot replenishment
ring.

Owner override: this is lab use, not a production feature. There is **no
build-name pinning**; only the anchor-relative deltas and the 16-byte
prologues guard the raw call. Hardware aggregates use the first segment's
ECN and timestamp fields, so a lone later CE can be lost; the CE-last marking
test is still unproven. General hardware mode expands that risk from one
flow to all unfragmented IPv4 TCP. None of this is enabled by default.

### Software alternative for general mode

Set `RealMLX5EthLroSoftware=1` with the general-mode settings above, before
creating the queues. This keeps the two-entry RSS table but disables
hardware merging on **every** TIR. The driver can then see the original
push positions. An explicit software request requires the same capability
negotiation and guarded delivery as general hardware mode; it cannot fall
back to a different mode. Even one populated five-tuple field is refused.
The hardware minimum MSS must be reported, but it does not limit software
merging. LRO numeric selectors are checked at full width before conversion:
0 or 1 for switches, 32 bits for addresses, and 1–65,535 for ports.

One poll on one receive queue may combine consecutive, checksum-validated,
untagged IPv4 TCP ACK data frames. Both MAC addresses, the flow, ACK,
window, TTL, TOS (including ECN), DF and TCP options must match. Sequence
numbers must be contiguous modulo 2³². TCP options are limited to no options
or identical canonical timestamps. PSH can end a run but cannot start one.
A shorter last segment ends the run too. A mismatch, control packet,
capacity limit, error or poll boundary flushes pending data. Unmerged
frames retain their original bytes, including Ethernet padding. A hardware
aggregate in this mode is rejected.

Only the software selector changes the receive depth. The new experimental
layout has 512 entries (log size 9) per RQ and completion queue, with 496
receives posted. Each RQ registers a 32 MiB window of 512 × 65,536 bytes
using 512 MKey pages of 64 KiB. The device mapping can start on a 4 KiB
boundary, so the driver reserves an extra 64 KiB, advances the DMA and CPU
base by the same amount and keeps the original allocation for teardown.
The results below for 16 and 48 posted receives are earlier hardware
measurements. The 496-credit layout still needs hardware qualification.

The receive descriptors occupy two consecutive 4 KiB pages and the CQ
occupies eight. Their doorbell records start at offsets 8,192 and 32,768
respectively. The userspace CQ live word at offset 8,192 would land inside
the deep CQ, so the driver omits that write on both creation and destruction.
TX and RDMA completion queues stay at 32 entries.

The first completed buffer holds the run until it is copied to the staging
ring. The next 16 replacements use other slots (512 minus 496). A run ends
at 16 segments so its first slot is free before the driver can repost it.
The 65,280-byte payload limit still applies. One poll consumes at most 32
completions per RQ, bounded by free space in that worker's 64-frame staging
ring. With multiple workers, a pass can poll disjoint groups of RQs in
parallel. The parent joins every group before delivering frames to BSD.
It drains staged frames between bounded passes, rearms the CQs and EQs,
then checks again for new work. All passes and rechecks are serialized
with administrative teardown.

Check `RealMLX5EthRxQ<i>Slots` and `RealMLX5EthRxQ<i>Credits` for every index
below `RealMLX5EthRssQueuesActive` in the same completed `RealMLX5EthRxGen`
sample as the queue counters. Expect 512/496 for
software and 32/16 otherwise. Credits are the unsigned producer minus the
harvest counter. They include completed receives awaiting harvest, so they
do not measure how many buffers the NIC can still fill at that instant.

For a drained, error-free software run, compare deltas within one queue
lifetime:

```
completions = accepted
queued = delivered = accepted - (merged segments - aggregates)
```

RX bytes count all input frames. Checksum claims count output units, and
aggregate bytes count the staged L2 frame with one header. With hardware
merging, one completion already represents one output unit. In either mode,
verify the reconstructed packets at IP input against a sender capture.

### Hardware validation of the two general modes (16 posted receives)

On revision `c67966d`, the sender sent the same 14 payloads in each mode.
The two LRO runs also matched each other on every sender record length and
push position. The control had one fewer incidental push. Both ends reported
zero capture drops. macOS IP input showed the following:

| Mode | TCP data units | Aggregates / merged segments | Application pushes preserved | All observed pushes preserved | Extra pushes |
|---|---:|---:|---:|---:|---:|
| Off | 257 | 0 / 0 | 100 / 100 | 106 / 106 | 0 |
| Hardware | 108 | 47 / 196 | 84 / 100 | 89 / 107 | 3 |
| Software | 113 | 40 / 184 | 100 / 100 | 107 / 107 | 0 |

All three delivered 1,113,311 exact payload bytes, in order, with correct
IPv4 and TCP checksums, FIN positions, ACKs, windows and timestamp echoes.
Hardware lost seven application pushes on RQ0 and nine on RQ1. In the
same test on both queues it moved a push from byte 11,505 to 12,929.
Software preserved that push and left the following segment unpushed.
These results establish push preservation for the software test cases.
They do not establish PAWS rejection of stale data or isolated late CE
handling.

Each row below is a separate 200-request, 8 KiB TCP echo test on the same
two flows, with a 1,424-byte MSS. Both percentiles must be at most 110%
of the corresponding off value.

| Mode | RQ0 p50 / p99 (µs) | RQ1 p50 / p99 (µs) |
|---|---:|---:|
| Off | 362.867 / 1,040.905 | 248.594 / 957.080 |
| Hardware | 148.530 / 6,058.747 | 146.610 / 4,394.838 |
| Software | 141.826 / 1,117.564 | 181.266 / 674.215 |

Hardware missed both p99 limits. Software passed both latency checks,
including the first request. Both modes merged seven full 8,924-byte
segments in a 62,534-byte Ethernet frame. Only hardware stopped merging
below MSS 1,348. IPv6 TCP stayed unmerged; interleaved IPv4 and IPv6 UDP
and fragmented IPv4 UDP arrived intact, without a checksum claim on the
fragments. A separate jumbo control recorded one GID delete/add during
its sample and failed the stability check despite a correct payload.

Both modes completed three 16-bit WQE cycles per queue with verified RDMA
reads and writes in both directions in kernel, direct and BlueFlame-64
modes. Both queues advanced during every RDMA arm. An initial software
run had one incoming retransmission. A second, instrumented run had none:
430,156 completions, 6,482 aggregates containing 36,771 segments, and
399,867 units both queued and delivered. Both runs matched the payload
hashes. One injected metadata disagreement in **each** mode withdrew both
interface flags, removed steering and released the queues. The single fault
remained visible through the three RDMA checks. No failed aggregate reached
IP input. Explicit rearm cleared the fault and both queues merged again.

**The receive-rate target remains open.** Software delivered one verified
GiB on each queue, but separate 60-second single-stream receive tests
averaged 8.61 and 6.85 Gbit/s, below 15 Gbit/s. With LRO off and with
software merging, 15- and 16-segment bursts needed no retries. At 17,
some requests took over 200 ms. In 28 of 30 affected software requests,
the lowest retransmitted byte offset was 16 full segments into the request.
In 14 of those 28, the sender retried a later segment first.
Spacing two 12-segment writes by a requested 350 µs eliminated retries in
the test. This is consistent with exhausting posted receives before a poll;
the driver reported no drops, and a hardware no-buffer count was unavailable.
Hardware merging avoided retries in this burst test but failed the push
requirement above. Stage 4b remains experimental.

A UDP control on the same 16-credit software build isolated the burst
boundary without TCP retransmission or ACK pacing. In each of three runs,
all 72 unsplit sends of 17–56 tagged datagrams delivered exactly their
first 16. All 15- and 16-datagram sends arrived intact, as did all eight
56-datagram controls split into four sends of 14 with a requested 350 µs
gap. The final run accounted for 3,392 packets on one sender TX queue
and 1,848 RQ0 completions, each matched to a byte-verified datagram at
the socket. The other 1,544 were absent from the receive completion count.
This gives a baseline for testing the deeper queues; it does not identify
the precise hardware drop point.

### Software validation with 48 posted receives

Revision `fb70962` moved the observed burst boundary from 16 to 48. The
same UDP schedule delivered 3,320 of 3,392 datagrams. All 2,552 within
budget arrived intact and in order. Each of the 16 larger bursts delivered
exactly its first 48 datagrams. The 72 missing datagrams were absent from
the RX completion count. In a separate TCP test, none of 319 flights of
at most 48 MSS before the first ACK needed a retry. Seven of nine 49-MSS
flights retried only the final segment.

These are **separate 60-second single-stream RX measurements** in Gbit/s.
The checked runs include comparing every byte to the expected stream
while receiving. The two queues were exercised in turn.

| Posted per RQ | iperf RQ0 / RQ1 | Checked RQ0 / RQ1 | Sender retries in checked runs, RQ0 / RQ1 |
|---|---:|---:|---:|
| 16 | 8.61 / 6.85 | 4.62 / 6.90 | 40,662 / 72,622 |
| 48 | 13.83 / 12.65 | 9.39 / 12.38 | 48,865 / 72,898 |

The 48-credit runs matched all 163,292,643,328 checked bytes. Each
sender's byte count less retransmitted bytes matched application delivery.
The two macOS TCP counters exceeded delivery by 1 and 37 full segments,
matching the duplicate SACK counts. No retransmission timeout occurred.
As a diagnostic, setting just the receiving socket's buffer to 416 KiB
held sampled unacknowledged counts to at most 48 at MSS 8,924. Both
10-second runs had zero retries and zero out-of-order bytes, but reached
only 9.19 and 9.26 Gbit/s. Unacknowledged segments are not a measurement
of queue occupancy. **The 15 Gbit/s sustained target remains open.**

Matched sender records and IP-input captures preserved all 105 observed
pushes, including all 100 requested boundaries, with no extra pushes.
The 14 flows matched on 1,113,311 bytes, checksums, order and FIN positions.
Software combined 185 segments into 39 aggregates. Both RQs completed three
16-bit WQE cycles while kernel, direct and BlueFlame-64 RDMA reads and
writes passed. Each rollover stream returned 31,367,648 exact echo bytes.
Neither peer-to-Mac stream required a retry, but the Mac retransmitted
6 and 8 echo segments respectively. The rollover and RDMA
checks passed; the round trips failed the zero-retry criterion.
Both metadata-fault cycles withdrew the advertised flags,
delivered no failed aggregate, retained RDMA and merged again after rearm.

Both 200-request echo tests failed the p99 gate: 9.31 and 6.33 ms against
4.90 and 4.11 ms with LRO off. There were no incoming retries, but the Mac
retransmitted 16 and 15 echo tails. In a separate randomized 700 µs probe of
already-submitted, delayed echoes, sending an unrelated UDP datagram to
the Mac cleared 11 of 11 waits within 168 µs. All 12 idle controls waited
another 2.78–5.13 ms and repeated the final 1,288 bytes. This implicates
transmit service but does not identify which lock was busy.

The LRO-off jumbo control again failed GID stability despite correct bytes.
On both builds the counter change first appeared across watchdog tick 500.
In interrupt mode the 50 ms watchdog samples GID every 500 ticks (about
25 seconds); the publication time does not establish when the underlying
address callback occurred.

### Receive completion compression

The driver creates the deep software-LRO receive CQs with completion
compression when
the device reports the capability (`cqe_compression`, whatever the card's
generation). The CQ context sets `cqe_comp_en` and
checksum mini-entries. Transmit CQs, RDMA CQs and the shallow receive CQs are
not compressed.

There are two layouts. In the basic layout the device writes one title
completion carrying a packet count, followed by arrays of eight 8-byte
mini-entries; the poll path expands each block back into per-packet
completions, across poll passes and the ring end, and leaves every consumed
slot unowned for the next lap. In the enhanced layout, which a device offers
by reporting `enhanced_cqe_compression`, there is no title slot: the last
ordinary completion is the title of the array that follows it, an array holds
one to seven mini-entries with its count in the opcode bits, and a slot is
written when its validity byte equals the low byte of the lap count, not by
its owner bit. The poll path gives every slot an array covers that lap's
validity byte, so a slot the device keeps skipping cannot be 256 laps stale
and be taken for written. A count the layout cannot hold, a count above the
receives outstanding, an array with no title before it, or a title on a CQ
that did not ask for compression faults the queue.

`RealMLX5EthCqeCompression` chooses, and is read when the queues are next
created (the interface down and up; Linux also rebuilds its queues for this
setting and does not change a live CQ):

| Value | CQs are created |
|---|---|
| 0 | uncompressed |
| 1 | with the layout Linux would choose: enhanced where the device reports it, otherwise basic |
| 2 (at start) | with the basic layout |

```sh
sudo realmlx5 set --interface enN RealMLX5EthCqeCompression 1
sudo ifconfig enN down && sudo ifconfig enN up
```

A completion in a block has the title's checksum verdict, header types, VLAN
and merge fields, and its own byte count and receive counter, which is all
the receive path and the software merge read. The driver never reads the
receive hash from a completion; with checksum mini-entries only the title's
own packet would have one.

Registry: `RealMLX5EthCqeCompression` (the request),
`RealMLX5EthCqeCompressionCap` (bit 0 the device compresses, bit 1 it has the
enhanced layout), `RealMLX5EthCqeCompressionActive` (0 none, 1 basic, 2
enhanced), `RealMLX5EthCqeCompress`, the device's `RealMLX5EthCqeCompressTimeout`
and `RealMLX5EthCqeCompressMax`, and the counters `RealMLX5EthRxCqeBlocks`
(titles or arrays), `RealMLX5EthRxCqeBlockPackets` (completions expanded from
them) and `RealMLX5EthRxCqeBlocksRefused`.

The enhanced layout and the values 0 and 1 have run against the simulated
card only. The basic layout has the hardware run below, on the ConnectX-5 Ex.

One hardware run, 2026-12-22, macOS build `26C91`, one port, 8 flows for
5 seconds, medians of three against the same source without the switch:

| MTU 1500 | Without | With |
|---|---|---|
| Receive, Gbit/s | 44.77 | 45.74 |
| Transmit, Gbit/s | 44.04 | 44.09 |
| Duplex receive + transmit, Gbit/s | 30.74 + 28.08 | 31.01 + 28.09 |

The receive runs delivered about 55 million packets from about 9 million
blocks, with none refused. The transmit runs compressed almost none of the
returning acknowledgements. At MTU 9000 the device compressed nothing and
the rates were unchanged. Byte-verified RDMA passed in kernel, direct and
BlueFlame-64 modes on that port. The second port, sustained load and
lifecycle were not tested.

### 48-segment software merge

The driver posts 464 of the 512 receives on each deep software-LRO queue; it
used to post 496. A harvested buffer
then stays untouched for 48 completions, so one software aggregate may hold 48
segments instead of 16, enough for a full 64 KiB aggregate of 1448-byte
segments.

Hardware result on macOS 27.3.1 (26C91), one port to a DGX Spark at MTU 1500,
together with completion compression, 2026-12-22:

| Measure (receive run) | 16 segments | 48 segments |
|---|---|---|
| Segments per aggregate | 12.9 | 25.8 |
| Aggregates ended by the segment limit | 54% | 0% |
| Aggregates ended by PSH / end of poll pass | 28% / 18% | 60% / 38% |

Receive throughput did not rise. A profile at full rate showed the driver's
work-loop thread at 95% of one core and the system input thread at 55%, so
the larger aggregates relieve the system thread but the driver thread bounds
the rate. Throughput on this build was measured with a private tool only and
has no same-tool figure for the 16-segment build.

The startup helper used at that time (since removed) required
496 posted receives and refused this build, so the managed start, its RDMA
address and the RDMA checks did not run on it. The helper now accepts 464
when all eight queues report it. That acceptance ran on the lab Mac only
(start exit 0, link-local address present, RDMA in three modes); it has not
had a fresh-machine check.

### Worker-side receive delivery

In receive-prepare mode 2 the receive workers hand their own packets to the
system. Before, a receive pass was fork-join: the work loop woke the helpers,
polled its own queue, waited for every helper, and only then delivered every
staged frame itself. Now each worker submits its own staged frames that
already have a successful speculative copy, inside its ticket, under one lock
that serializes the hand-off. A frame without a ready copy, a failed preparation
or a metadata fault stays staged, in order, for the work loop's unchanged
delivery and retry handling. No offline test exercises this threading layer;
the evidence is the hardware run below.

Hardware result on macOS 27.3.1 (26C91), one port to a DGX Spark, with
completion compression and the 48-segment merge, three samples at MTU 1500
and two at 9000, 2026-12-22, Gbit/s:

| MTU | Test | Compression only | Compression, 48 segments, worker delivery |
|---|---|---|---|
| 1500 | Receive | 45.74 | 46.46 to 46.49 |
| 1500 | Transmit | 44.09 | 44.10 to 44.18 |
| 1500 | Duplex total | 59.1 | 64.2 to 64.3 |
| 9000 | Receive | 49.89 | 49.96, 49.97 |
| 9000 | Transmit | 48.15 | 48.33, 48.34 |
| 9000 | Duplex total | about 69 | 69.3, 69.5 |

Workers submitted 99.6% of delivered units, with no preparation, submission,
receive, transmit or metadata fault. RDMA passed in kernel, direct and
BlueFlame-64 modes on the same port. The 48-segment merge was not measured
alone with this tool, so the table does not separate the two changes. The
second port had no link and was not tested.

## Receive spreading for IPv6 and UDP

With receive scaling active, unfragmented unicast TCP and UDP are hashed over
all receive queues for both IP versions. Earlier drivers hashed IPv4 TCP only,
so the measurements above that show IPv6 or UDP on queue 0 describe the older
rule.

- The hardware hashes one L3/L4 header pair per TIR, so there are four
  indirect TIRs over one table: IPv4 TCP, IPv6 TCP, IPv4 UDP and IPv6 UDP. All
  use the same key and hash both addresses and both ports, so a flow keeps its
  queue.
- Fragments carry no ports after the first one, so the rules match only
  unfragmented frames. Fragments, ICMP, ARP, multicast and broadcast stay on
  queue 0.
- Software LRO merges IPv6 TCP by the same rules as IPv4 TCP. The IPv6 header
  must be followed directly by TCP, and the traffic class, flow label, hop
  limit and both addresses must match. Any extension header, including a
  fragment header, keeps a frame out.
- UDP is never merged: each datagram is a separate message to its receiver.

Hardware result for the spreading alone (driver `FECB4D9F`, MTU 9000, eight
flows, one port): byte-verified RDMA passed on both ports, IPv6 TCP receive
rose from 31 to 35 Gbit/s, and IPv4 TCP receive stayed at 43.7. UDP receive was
unchanged up to 20 Gbit/s of 8,972-byte datagrams, but lower when overloaded:
about 25 instead of 28.5 Gbit/s with 30 offered. The driver then delivers more
datagrams than the macOS input path can take, and macOS drops the excess.

With IPv6 merging added (driver `C638B0E6`, same setup), that test's IPv6 TCP
receive rose to 43.7 Gbit/s, with about six wire segments per aggregate for
both versions. The test itself limits receive to about that rate. With the
sender's socket buffer left to autotuning and one flow per receive queue, IPv6
receives 49.9 Gbit/s and IPv4 50.0 (three five-second samples each).
No retransmits, rejected merges or malformed frames were counted. Eight streams
of 1 GiB of random data each arrived over IPv6 with matching SHA-256 digests,
and byte-verified RDMA passed on both ports.

At MTU 1500 the same matched test receives 46.0 Gbit/s over IPv6 and 46.7 over
IPv4, about what the 20-byte larger IPv6 header costs, with about 29 segments
per aggregate over IPv6. The 8 GiB digest check passed there too.
