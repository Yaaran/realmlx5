# Ethernet and RoCEv2 on one ConnectX-5 Ex port

> Historical record. The `mcrdmaN` interface, its staged manual bring-up, the registry controls and the `peer/ethernet_test_frames.cpp` tool described here have been removed; each port is now a [macOS Ethernet service](../macos-ethernet.md).

**Acceptance test:** copy a file in both directions using ordinary macOS sockets while
the Mac and a Linux peer issue byte-verified RDMA READs and WRITEs on the **same
physical port**. Prove both paths make progress at the same time. Keep SSH control
on a separate management interface.

This is a development plan. The current driver implements the RDMA-only baseline.
Start with one `15b3:1019` function, one peer, untagged traffic and Ethernet MTU
9000. Qualify each later card, port and OS build separately.

## Design

```text
macOS sockets / filesystem clients         Apple verbs / realmlx5 provider
             |                                         |
       mcrdmaN (ifnet)                          rdma_mcrdmaN
             |                                         |
    kernel Ethernet TX/RX queues                 existing RC QPs
             +--------------------+--------------------+
                       RealMLX5CX5Native / Hca
                   one PCI function, MAC and wire
```

Keep realmlx5 as the sole PCI owner. Extend the BSD interface it already registers;
`AppleProvider::bind_network` associates that name and MAC with the RDMA device.
Let macOS handle ARP, NDP, ICMP, IP and TCP. Let the NIC continue to terminate RoCE.
TCP-based file copies, SMB and NFS can use Ethernet; this does not implement SMB
Direct, RPC-over-RDMA, RDMA CM or new GID types.

| Existing constraint | Required change |
|---|---|
| [`RdmaNetwork::output`](../../driver/kext/rdma_network.cpp) frees every packet and returns `EOPNOTSUPP`. There is no ingress. | Add a gated packet path with a bounded TX queue and RX delivery through `ifnet_input`. Retain the address-only behavior when off. |
| [`AppleProvider::sample_port`](../../driver/kext/apple_provider.cpp) combines hardware link and live GID. [`RealMLX5CX5Native::poll`](../../driver/kext/RealMLX5CX5Native.cpp) feeds that result to both clients every 500 ms. | Sample carrier once. Track administrative state, Ethernet queue readiness and RDMA readiness independently. A GID refresh must not stop Ethernet. Use a separate, bounded completion worker; the link timer is too slow. |
| [`Hca`](../../driver/kext/kernel_hca.cpp) has shared command buffers, RC-specific CQ accounting and one kernel doorbell mapping. | Share the existing command serialization, not a second firmware command queue. Keep command-before-state lock order. Allocate distinct kernel-only packet queues, completion queues, protection domain, keys, DMA buffers and doorbell page. Keep packet completions out of the RC decoder and userspace mappings. |
| [`Transport`](../../driver/kext/kernel_transport_access.cpp) currently maps one kernel UAR and alternates BlueFlame banks for RC sends. | Add a non-overlapping, kernel-only Ethernet UAR mapping and exclude it from user mappings. Do not reuse the RC bank counter. Prove page separation at the host's mapping granularity or keep Ethernet off. |
| [`realmlx5-set`](../../tools/realmlx5_set.c) now selects a function by name and refuses an ambiguous or unnamed match. | The driver still must verify that an Ethernet control addresses the selected hardware identity before acting on it. |

## Gates

Each gate requires its own evidence. Keep raw logs in ignored `results/` and
machine-specific commands and rollback files in `local/`. Stop at the first failed
gate. The **RDMA check** below means the full `validation/runners/native_cross_host.py` run with
4096-byte payloads and 4096-byte RC path MTU, in kernel, direct and BlueFlame-64
order. Require all four operations per mode, exact provider markers, verified
bytes, clean exits, a stable GID and no quarantine. See [the recipe](../install.md#5-verify-rdma-before-using-it).

### G0 — Establish a reproducible RDMA-only baseline

- Record revision and local changes, SDK, kernel and loaded kext UUIDs, device and
  port identities, link, MTUs, GIDs, routes and binary hashes. Preserve the
  installed kext, provider and provider configuration together; verify signature
  and checksums. Resolve the cabled port by MAC after every boot.
- Run `python3 tools/build.py test` and `python3 tools/build.py native` in an
  isolated copy. Check discovery with `--require-gid`, then run the RDMA check.
- **Pass:** offline suite and build succeed, skips and warnings are recorded,
  the installed image matches the loaded UUID, and all 12 RDMA checks pass.

### G1 — Prove the new code offline, before installing anything

1. Add an opt-in per-function state machine: `off → probe → queues → rx-test →
   frame-test → ip`. Boot in `off`. Test transitions, rollback and the identity
   selector first. Reject changes while verbs clients or retained mappings make
   a transition unsafe. Once a state is stable, ordinary verbs clients can open.
2. Implement portable Ethernet command, descriptor and completion encoders in
   `core/` and `include/`. Model a transport domain, TIS/SQ for TX, direct TIR/RQ
   for RX, two CQs and narrow NIC receive rules. Check device capabilities, inline
   header requirements, byte ordering, FCS handling and packet length limits.
3. Extend [`fake_kernel_transport.cpp`](../../tests/fakes/fake_kernel_transport.cpp) and
   the HCA/provider tests. Cover wraparound, queue full, malformed completions,
   missing buffers, command refusal/timeout at each phase, concurrent RC posting,
   detach during callbacks and failed cleanup. Test address-only mode too.
4. Implement the queue owner and BSD adapter behind the staged controls. Start
   with preallocated mapped buffers and one copy each way, software checksums and
   no offloads. Account for every mbuf exactly once, including chains and errors.
   Never invoke the network stack under the firmware or verbs lock.

**Pass:** disabled mode adds no packet-path commands or allocations. Clean failures
restore resource counts and RC behavior; uncertain DMA retains mappings and blocks
reuse. Sanitized tests, native build, exact-build import review and candidate
preflight pass. Review the [installation and recovery procedure](../install.md)
before the first hardware build.

### G2 — Check hardware capability and queue lifetime

Boot the candidate with Ethernet off. Verify its UUID and repeat G0's RDMA
check. Probe only the selected function for Ethernet and NIC RX steering support,
queue limits and doorbell layout. Create and destroy the minimum packet resources
without attaching a receive rule. Record counts, firmware status and syndrome.

**Pass:** ten clean create/drain/destroy cycles, zero resource growth, RDMA check
with queues allocated and again after teardown, no changes on the other function.
Unsupported capabilities leave the port in RDMA-only mode.

**G2a, implemented first:** the initial build implements only `probe`. It reads the
current general capability block, publishes the flow-table and vport-group flags
and the queue-count limits, and refuses `queues` and every later stage because no
queue evidence exists. It boots with the stage `off` and allocates nothing. The probe still shares
the command transport, so a firmware timeout can quarantine the device; require
the RDMA check to pass unchanged before and after, and treat any quarantine as a
failed probe. The control is the per-function registry property
`RealMLX5EthernetStage`; `RealMLX5EthernetRefusal` reports why a request was refused.

```sh
sudo build/realmlx5-set --interface mcrdma0 RealMLX5EthernetStage probe
build/realmlx5-set --interface mcrdma0          # prints stage, refusal and limits
sudo build/realmlx5-set --interface mcrdma0 RealMLX5EthernetStage off
```

Run the RDMA check before and after the probe and compare the GID, PCIe error
counters and quarantine state; the probe itself must change none of them.

### G3 — Prove the NIC can separate traffic before enabling IP

This is the first decisive hardware experiment. Prepost RX buffers. Install a
single rule for the port's own unicast MAC and a local experimental EtherType
(`0x88b5`). Keep the original vport settings for rollback. Prove that adding a
NIC RX table and its miss behavior preserves hardware RoCE delivery. No catch-all,
promiscuous mode or drop rule for UDP destination 4791.

The numbered frames come from
[`cx5_ethernet_frame.cpp`](../../driver/common/cx5_ethernet_frame.cpp): each carries its
sequence, its own length and a length-covering pattern, so a truncated, extended,
reordered or bit-flipped frame fails instead of passing as a plausible packet.

Send 100 paced, numbered frames from the Linux peer while running the RDMA check.
Build the peer tool from the same codec; raw Ethernet needs `CAP_NET_RAW`, and the
switch floods an unknown EtherType within the VLAN, so use it only on the fabric
segment:

```sh
c++ -std=c++17 -O2 -Iinclude peer/ethernet_test_frames.cpp driver/common/cx5_ethernet_frame.cpp \
  driver/common/cx5_ethernet_sequence.cpp -o build/ethernet-test-frames
sudo build/ethernet-test-frames send "$PEER_IF" "$MAC_HWADDR" 100 --run 101 --bytes 60
sudo build/ethernet-test-frames send "$PEER_IF" "$MAC_HWADDR" 100 --run 102 --bytes 1514
sudo build/ethernet-test-frames send "$PEER_IF" "$MAC_HWADDR" 100 --run 103 --bytes 9014
```

`--run` is required and must be fresh for each direction, size and queue
generation, so a stale frame from an earlier attempt cannot satisfy a new run.
Choose run IDs from the attempt's timestamp and record them with the logs. Start
the Mac's RX stage first, confirm it is armed, then send; a pass requires every
sequence once, in order, at the exact length, a full settlement window with no
extras, and no foreign frame or wrong-interface capture.

Check RX lengths, sequence and contents before handing any traffic to BSD. Then
enable test TX and have the peer verify return frames with `expect` using the
same run IDs and sizes. Record start and end timestamps for the frame exchange
and for the RDMA checks in each of the three modes, so the logs show the traffic
actually overlapped rather than running back to back.

**Pass:** exact expected frames, no duplicates or foreign deliveries, no valid
RoCE packets in Ethernet RX, and all RDMA operations pass with steering on and
after rule removal. If installing the table interferes with RoCE, stop here and
resolve the hardware steering order before expanding the rules.

### G4 — Bring up normal Ethernet on macOS

Enable the BSD data path and admit local unicast, broadcast ARP and the required
IP traffic incrementally. Account for vport MAC admission as well as flow rules.
Handle `IFF_UP`, carrier loss, RX replenishment, bounded backpressure, statistics
and asynchronous detach. Start with small packets on the existing 9000-byte port;
leave the shared hardware MTU fixed. Keep both static IPv6 neighbors for RDMA.

Assign a confirmed unused IPv4 address on the peer's fabric subnet to the Mac,
without adding a default gateway. Bind both endpoints to the fabric addresses.
Verify forward and return routes, packet captures or interface counter deltas,
and that management routing is intact. Repeat the steering isolation checks as
each new protocol is admitted, especially ordinary UDP alongside RoCEv2.

**Pass:** cold ARP resolves both ways, 100/100 small and jumbo pings each way
without fragmentation, a UDP echo and bidirectional TCP streams succeed, and the
RDMA check passes. Reject a test that used a management or inter-peer interface.

### G4b — MSI-X completion delivery (optional, after polling works)

Polling stays through G2/G3 and through G4a correctness. Interrupts are a
measured optimisation, agreed in review with these constraints:

- One Ethernet EQ shared by the Ethernet TX/RX CQs, separate from the RC EQ.
  Name its vector explicitly in the EQ context: a separate EQ does not imply a
  separate vector, and the existing EQ is created with a zeroed context. Prove
  that enabling vector 0 cannot activate RC notifications. Use a kernel-only
  UAR and EQ consumer state for this path.
- Configure at boot as an opt-in, one vector:
  `configureInterrupts(kIOInterruptTypePCIMessagedX, 1, 1)`. Do not assume the
  IOKit interrupt index and the device MSI-X table index are interchangeable;
  read both back. Treat MSI-X configuration as function-wide and do not
  reconfigure a live RDMA function until runtime reconfiguration is proven.
- Run the Ethernet workloop separately from the link/firmware timer, so a slow
  capability or port query cannot stall packet completions. The interrupt
  source already delivers on its workloop; do not add another hop without
  evidence. The handler drains a bounded number of CQEs and bounded time,
  reschedules residual work, and never issues firmware commands.
- Prove EQ ownership phase, DMA acquire ordering, consumer publication, the CQ
  arm sequence and EQ rearming independently. Use drain-arm-recheck to close
  the completion-during-rearm race. Treat interrupts as notifications, not
  completion counts: handle coalescing, spurious events, unknown CQNs, errors,
  overflow and wrap. Keep a watchdog poll fallback with missed-interrupt
  counters.
- Teardown order is the reverse of setup and **CQs are destroyed before their
  EQ**: block admissions/TX/RX and remove steering; quiesce queues while a
  drain path still works; disable arming and delivery, synchronise callbacks;
  drain by polling; destroy SQ/RQ and dependent objects; destroy CQs; drain
  stale EQ events; then destroy the EQ and remove event sources. Never wait for
  a worker while holding a lock it needs, and do not assume disabling an event
  source drains callbacks synchronously.
- Gate: repeated enable/disable, idle interrupt rate, saturation, a forced
  missed-notification recovery, teardown with events pending, and the full
  three-mode RDMA regression. Promote interrupts to the default only if
  throughput improves at the same CPU, or CPU falls at the same throughput.

### G5 — Prove the file-transfer use case under load

Run at least ten minutes of simultaneous traffic. Repeat ordinary TCP file copies
of at least 1 GiB in each direction, with SHA-256 checked at both ends. During
each direction run the RDMA check, then sustained RDMA traffic using
`validation/bandwidth/run_bw.py` with 1 MiB and 4 MiB requests. Record the actual depth and
verification coverage; sampled checks do not prove every byte of a stream. Record
overlapping timestamps, per-path progress, TCP retransmits, queue occupancy,
drops, CQ errors, GID changes, PCIe errors and CPU use.

**Pass:** every hash and RDMA verification matches, both paths progress in every
10-second loaded interval, no queue hangs, link resets, unexpected GID churn,
completion errors or new PCIe errors. Repeat the RDMA check after load stops.
This is the first usable same-port release gate.

### G6 — Retire static neighbors separately

Synchronize multicast membership, including IPv6 solicited-node and all-nodes
groups, with the vport and steering rules. Test DAD and neighbor discovery. Keep
the existing MAC-derived IPv6 address and GID slot 0. Adding ordinary IP addresses
must not silently replace that GID.

Use `--ndp-state learned` in [`native_cross_host.py`](../../validation/runners/native_cross_host.py)
and [`run_bw.py`](../../validation/bandwidth/run_bw.py). The address-only default remains
`permanent`. The Ethernet `auto` mode can send scoped probes or use a mixture
of learned and permanent entries, so it cannot prove this gate.
For the cold test, confirm both entries are absent, start
the connection without pre-warming either cache, then verify the exact scoped
address, interface, MAC and usable dynamic state on both hosts. Reject failed,
incomplete, permanent or wrong-peer entries. Test warm-cache connections separately.

**Pass:** after removing only the two test neighbors, IPv6 ping works both ways;
fresh RDMA connections from cold caches work without a preparatory ping or static
fallback. Repeat G5. If cold RDMA resolution fails, preserve G5 with static
neighbors and record the resolver issue separately.

### G7 — Qualify stability, speed and expansion

- Exercise 20 clean enable/disable cycles and a one-hour mixed workload. Verify
  bounded memory and recovery after a controlled switch link flap with jobs
  drained. Test a planned cold boot and rediscovery. Never use live enclosure
  removal or driver unload as a recovery test.
- After mapping and correctness checks, run five alternating pairs with Ethernet
  off vs enabled but idle. Match clients, payload, effective depth, MTUs, warmups
  and machine conditions. Proposed regression limits on paired medians: RDMA bandwidth
  loss ≤5%, completion median increase ≤10%, p99 increase ≤20%. Collect fresh
  baselines and report both directions. Measure mixed traffic separately; the
  Thunderbolt PCIe tunnel is shared.
- Compare real file-copy time against the management LAN. Optimize the measured
  bottleneck one change at a time: batching and interrupts, queue scaling/RSS,
  then checksum and segmentation offload. Re-run G3–G5 and the performance gate
  after each change. Add peers one at a time, then qualify both ports together.

## Installation budget and recovery

Aim to exercise G2–G5 with one staged development build. Transitions are explicit
administrator operations, not successive reinstalls. Reset to `off` on boot.
Never advance a stage on a failed check. Capture the first failure before retrying.

On a clean stop, block new TX admissions first, then stop RX replenishment while
keeping completion processing alive long enough to drain in-flight work. Remove
the steering entries and table, confirm no queue references remain, destroy the
dependent objects (SQ/RQ, TIR/TIS, transport domain), and only then free the DMA
storage. Keep the callback owner valid through asynchronous BSD detach and
release every mbuf exactly once on all paths. If hardware ownership is uncertain,
use the driver's quarantine path and retain the affected resources rather than
guessing. For a binary rollback, stop jobs and follow
[removal and recovery](../install.md#removal-and-recovery) with the saved
three-component set, then recheck identity and G0.
