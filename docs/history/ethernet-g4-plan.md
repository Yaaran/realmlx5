# G4 plan: ordinary Ethernet, IP and file transfer

Status: G4b passed on hardware 2026-12-15 with driver UUID `6416657A` on
macOS 26B131: 20/20 alternating 256 MiB copies with matching SHA-256 while
kernel, direct and BlueFlame-64 RDMA ran concurrently, a ten-minute soak of 48
copies with RDMA every fourth cycle, and five `off → ip` cycles with ping
outage/recovery and RDMA passing in both states. G3 is hardware-proven in both
directions at 60, 1514 and 9014 bytes with RDMA clean before, during and after.
Spark→Mac runs at about 270-630 Mbit/s; Mac→Spark is limited to about
95-115 Mbit/s by the single outstanding transmit buffer, which is G4c work.

## Target

`mcrdma0` carries normal Ethernet: ARP/NDP, IPv4/IPv6, UDP/TCP, and a real file
copy, while the RDMA path keeps passing. Keep the test-frame path available as
a diagnostic, not as the data path.

## Workstreams

### WS-Data (kernel data path)

- `RdmaNetwork::output` receives a complete L2 frame after `ether_frameout`.
  Copy it into the existing 16 KiB TX buffer and send it through the SQ with a
  generic sender (no test-frame headers). One outstanding frame initially;
  batching and TX MKey slots can follow.
- RX completion: validate length, copy the frame into an mbuf
  (`mbuf_allocpacket`/`mbuf_copyback`), set the packet header, and call
  `ifnet_input`. Only frames for the port MAC or admitted multicast are passed
  up; the test-frame verifier stays as an optional counter.
- Admit broadcast (ARP) and IPv6 solicited-node multicast in steering; unicast
  already works. `mac_valid` must not reject the broadcast destination for the
  data path.
- Do not claim hardware checksum/TSO; `ifnet_set_offload(0)`.
- Stats via `ifnet_stat_increment_in/out`; drop counters on bad length/queue.
- Teardown: stop TX/RX, detach the ifnet, then release MKeys/queues.

#### Concurrency and lock model

Ordinary Ethernet and RDMA share one UAR. The first G4b soak showed TCP stop
at exactly one window (132,708 bytes) when RDMA overlapped the copy, because
`output()` returned `ENOBUFS` whenever the verbs lock was busy and freed the
ACK, and RX service waited on the same lock. The data path is therefore split:

- The frame FIFO has its own short spinlock and is entered only through it.
  `output()` reserves a slot (O(1)), copies the bytes outside every lock,
  publishes, and returns; a full FIFO is the only reason it refuses. It never
  sleeps on a mutex, never waits for RDMA and never frees an accepted frame.
- `eth_lock_` covers Ethernet mode, admission and the confirmed-counter
  baseline. Order is `control_ → command_lock_ → eth_lock_ → lock_`, with the
  FIFO spinlock as a leaf: it is taken alone or beneath those, and nothing is
  acquired while it is held. No holder of `eth_lock_` waits for `lock_` or a
  firmware command. Stop withdraws admission, waits for every reservation that
  is still copying, and only then clears the ring, so a preempted producer can
  never write into a slot the next generation reuses.
- RX polling and frame take run under `control_` only, which is also what stop
  holds: the staging ring has one producer and one consumer there, so RDMA
  posting, MR registration or a slow firmware query cannot stop IP receive.
- Admission is an atomic flag published after a successful `ip` start and
  withdrawn before stop or quiescence; every service entry re-checks it under
  its lock, so a preempted kick cannot touch a stopping queue.
- Port, GID and PCIe queries run on a separate kernel thread call. The 1 ms
  packet timer only schedules them and applies the results, so it never takes
  the command lock. It records the longest service gap, skipped ticks, TX
  deferrals and continuous FIFO occupancy for registry evidence.

### WS-Steer (follows WS-Data)

- Broadcast FTE plus the solicited-node multicast group for the port address.
- Decide whether the vport UC/MC list is needed beyond the FTE (G3 showed the
  FTE alone sufficed for unicast).
- Remove all added rules on teardown; keep the domain miss behavior.

### WS-Tools (parallel)

- `tools/g4_qualify.py`: configure/verify static IPv4 on the Mac and peer,
  ARP/NDP checks, ping both ways, TCP/UDP echo, a file copy with SHA-256, and
  the RDMA three-mode check before/during/after, with timestamps and interval
  progress. Offline tests with stand-ins; no private defaults.
- Do not use `iperf3` as a dependency; use Python sockets and `nc`/`scp` only
  if present.

### WS-Review (parallel)

- Astra reviews the design and each commit for mbuf ownership, DMA lifetime,
  lock order, steering scope and the RDMA regression gate.
- SDET (single instance) derives the failure matrix: mbuf chains, short/long
  frames, broadcast/multicast, queue full, teardown, coexistence counters.

## Gates

- **G4a (local):** interface can send and receive arbitrary frames; ARP
  resolves; ping both ways; no RDMA regression.
- **G4b:** TCP/UDP echo, a 1 GiB file copy with matching SHA-256 in both
  directions, concurrent RDMA traffic, ten-minute soak, clean teardown.
  Acceptance after the lock rework: 20 consecutive 256 MiB copies, alternating
  direction, each overlapping the kernel, direct and BlueFlame-64 RDMA checks;
  matching hashes, continuous progress with no six-second stall, exact mode
  markers, no faults or quarantine, stable GID and PCIe counters, then a clean
  Ethernet teardown followed by RDMA.
- **G4c (optional):** MSI-X/interrupts and multi-queue, separate from
  correctness.

## Non-goals

No IP on the RDMA-only address interface beyond this data path; no offloads; no
persistent configuration (the static addresses and neighbors remain temporary
until G6).
