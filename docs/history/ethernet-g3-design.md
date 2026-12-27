# G3 design: steering, receive buffers and numbered frames

Status: design for review. G2 (object lifecycle) passed on hardware; this gate
adds the first packet path. Keep it split so the riskiest question is answered
before data DMA.

## G3a — steering only (no buffers, no frames)

Install one NIC_RX table with a **single** entry, one group covering index 0
only (`log_size=0`), matching the destination MAC and the experimental
EtherType, and one forwarding entry to the direct TIR created in G2. Do not post receive WQEs and do not enable the BSD path.

- Encoder layouts must be re-derived against the CX5 PRM before use. Review
  calculations put CREATE_FLOW_TABLE at 64 bytes with `table_miss_action` at
  bit `0xC4` (not 76 bytes / `0xC0`), CREATE_FLOW_GROUP at 1024 bytes, and the
  SET_FTE destination at bit `0x1A00` with an 840-byte command. Current
  encoders disagree and are unverified; pin them with golden vectors first.
- Implement DELETE_FLOW_TABLE_ENTRY, DESTROY_FLOW_GROUP and DESTROY_FLOW_TABLE
  before activation, and track each object's ownership separately. Do not
  assume destroying a parent removes children.
- Establish whether this function needs SET_FLOW_TABLE_ROOT and what the
  existing root state is. An unreachable table would pass every RDMA check
  without steering anything. Never install a catch-all rule.
- Run the full three-mode RDMA check with steering installed, then after
  teardown. Watch GID counters, PCIe errors, quarantine and the port state.
- This answers the only question that can invalidate the whole approach:
  whether adding a NIC_RX table perturbs hardware RoCE on the same function.

New stages are not needed: request `rx-test` to mean **steering installed** in
G3a, and later let the same stage additionally post buffers. Publish
`RealMLX5EthSteering=installed|removed` and the table/group/FTE ids. Refuse
`rx-test` unless `queues` is live.

## G3b — receive one run of numbered frames

### Buffers and MKey

- One DMA pool of 128 × 16 KiB = 2 MiB, so a 9014-byte frame fits.
- Register one MKey with the kernel PD:
  - `address` (MKey virtual base) = the pool's DMA address.
  - page size 4 KiB, entries are **byte addresses**:
    `pages[i] = pool_dma + 4096ULL*i`, 512 entries (below the 990-entry
    limit). `create_user_mkey` expects addresses, not page numbers.
  - access: local write (the NIC writes into the buffers).
- Assumption to verify: the IOVA range of one `IOBufferMemoryDescriptor` is
  contiguous, which the single `Buffer::dma` address implies. If not, the page
  list must come from the IOMMU segments instead.
- Receive WQE per buffer: `byte_count = 16384`, `lkey = key`, `addr =
  pool_dma + i*16384`, `start_padding` bit set by the encoder.

### Queue and completion

- RQ is created with `log_wq_size = 7` (128 × 16-byte entries) in G2; G2 used
  8 (256) but only one page is mapped, so 7 is the correct cap for 128
  entries. Post all 128 WQEs, then write the receive doorbell (32-bit BE
  producer) at `dbr + 0`.
- The existing 32-entry CQ is not sufficient for an uncontrolled 100-frame
  burst. Grow the Ethernet RX CQ to 256 entries first: four 4 KiB PAS entries,
  a relocated doorbell record, and no overlap with the observer metadata at
  offset 8192. Keep the RC CQ geometry unchanged.
- Poll from a 10 ms workloop timer while `rx-test` is active; do not reuse
  `Hca::poll` (its RC QP lookup can quarantine a valid Ethernet CQE). Reuse
  only the owner-phase check, acquire barrier and consumer publication.
- Consume each CQE: owner phase, opcode, wqe_counter → buffer index, byte
  count. Polling needs no arm MMIO: write BE32 `consumer & 0xffffff` to the
  CQ's set-CI doorbell record. Arming for notifications is separate: publish
  the arm DBR, barrier, then a 64-bit UAR word `((arm_sn&3)<<28)|cmd|ci`
  followed by BE32 CQN. Verify the exact sequence against the CX5 PRM before
  enabling interrupts (G4b).
- Replenish the consumed WQE and advance the receive doorbell (BE producer at
  `dbr + 0`) after publishing the WQEs.

### Verification and reporting

- Properties before the run: `RealMLX5EthRun`, `RealMLX5EthSequence`,
  `RealMLX5EthFrameBytes` (60/1514/9014). Publish accepted, malformed, duplicate,
  out-of-order and last-sequence counters.
- Verify with `check_ethernet_test_frame` (run, sequence, exact length,
  addresses). A frame that fails any check increments malformed and is not
  accepted.
- The Linux peer sends with `--run`, 100 frames per size; compare its summary
  with the driver counters. A pass needs accepted = 100 and zero errors, with
  each sequence accepted once.
- Teardown order: stop replenishment, delete the FTE, destroy group and table
  (and restore any root attachment), drain and synchronize workers, destroy
  TIR and queues, destroy CQs, deregister the MKey, free the pool, then
  deallocate the PD. The RX MKey must be destroyed before PD deallocation.

## Tests before hardware

- Fake transport: flow table/group/entry opcodes and their field values;
  destroy order; refusal at each step; no object leaks.
- MKey: page list for a synthetic contiguous DMA range, 512 entries, access
  bits; refusal above the entry limit.
- Receive path: synthetic CQEs for in-order, duplicate, out-of-order, wrong
  length, damaged frame, owner-phase wrap, CQ full and replenishment.
- Driver: stage gating (rx-test requires queues; off tears down steering and
  buffers), retry after a refused command, quarantine on uncertain teardown.
- Regression: RDMA three-mode check with steering installed and after removal;
  compare GID adds/deletes and PCIe counters with the G2 baseline.

## Open questions for review

1. Is identity-mapping the MKey (VA = DMA, pages = DMA pages) correct for a
   kernel buffer, or must the WQE address and MKey base differ?
2. Exact CQ consumer/arm encoding for a kernel-owned CQ on this ABI, and
   whether the 32-entry CQ needs to grow before 100 frames.
3. Does `CREATE_FLOW_TABLE` level 0 with a single MAC+EtherType group need a
   `table_miss_action`/next-table program, or is the domain default correct?
4. Is one FTE per MAC+EtherType sufficient, and does the vport MAC list also
   need updating for these frames?
5. Any ordering constraint between creating the TIR/steering and posting RX
   WQEs.
