// SPDX-License-Identifier: Apache-2.0
// Original project implementation; hardware references are in PROVENANCE.md.
// Command and queue layouts follow the public NVIDIA adapter programming model
// and the mlx5 Ethernet data path; every field offset is asserted in tests.
#pragma once
#include <stddef.h>
#include <stdint.h>
#include "cx5_protocol.hpp"
#include "cx5_ethernet_frame.hpp"

namespace cx5 {
// Firmware objects for one Ethernet TX/RX pair. Opcodes are the public
// command numbers, not realmlx5's RC opcodes.
constexpr uint16_t cmd_alloc_transport_domain = 0x816;
constexpr uint16_t cmd_dealloc_transport_domain = 0x817;
constexpr uint16_t cmd_create_tir = 0x900;
constexpr uint16_t cmd_destroy_tir = 0x902;
constexpr uint16_t cmd_create_sq = 0x904;
constexpr uint16_t cmd_modify_sq = 0x905;
constexpr uint16_t cmd_destroy_sq = 0x906;
constexpr uint16_t cmd_create_rq = 0x908;
constexpr uint16_t cmd_modify_rq = 0x909;
constexpr uint16_t cmd_destroy_rq = 0x90a;
constexpr uint16_t cmd_create_tis = 0x912;
constexpr uint16_t cmd_destroy_tis = 0x914;
constexpr uint16_t cmd_create_rqt = 0x916;
constexpr uint16_t cmd_modify_rqt = 0x917;
constexpr uint16_t cmd_destroy_rqt = 0x918;
constexpr uint16_t cmd_create_flow_table = 0x930;
constexpr uint16_t cmd_set_flow_table_root = 0x92f;
constexpr uint16_t cmd_destroy_flow_table = 0x931;
constexpr uint16_t cmd_create_flow_group = 0x933;
constexpr uint16_t cmd_destroy_flow_group = 0x934;
constexpr uint16_t cmd_set_flow_entry = 0x936;
constexpr uint16_t cmd_delete_flow_entry = 0x938;

enum class QueueState : uint8_t { reset = 0, ready = 1, error = 3 };

// One 64-byte WQEBB send queue and one 16-byte cyclic receive queue, each with
// a 4 KiB queue page described by one PAS entry and a 4 KiB doorbell page
// addressed by dbr_addr. The Ethernet header is always inlined, so a frame of
// any size up to the port MTU is one WQEBB and never wraps the ring.
constexpr unsigned ethernet_wqe_bytes = 64;
// The send queue is one page of 64-byte WQE basic blocks. A WQE is addressed
// by its start block and never crosses the end of the ring: the remaining
// blocks are filled with a NOP before the next WQE starts at block zero.
constexpr uint16_t ethernet_sq_blocks = 64;
constexpr uint8_t ethernet_sq_opcode_nop = 0x00;
constexpr unsigned ethernet_rx_stride = 16;
constexpr unsigned ethernet_queue_page_bytes = 4096;
constexpr unsigned ethernet_doorbell_offset = 4096;
constexpr uint16_t ethernet_inline_size = 14; // L2 bytes; sz counts the packet bytes
constexpr uint32_t ethernet_rx_start_padding = 0x80000000u;
constexpr uint32_t ethernet_tir_direct = 0;
constexpr uint32_t ethernet_flow_table_type_nic_rx = 0;
constexpr uint32_t ethernet_flow_action_forward = 4;
constexpr uint32_t ethernet_flow_action_drop = 2;
constexpr uint32_t ethernet_flow_action_count = 8;
constexpr uint32_t ethernet_destination_tir = 2;
// The diagnostic rule matches only the test frames' local experimental type.
// The data path adds the scoped protocol rules below.
constexpr uint16_t ethernet_steering_ethertype = 0x88b5;
constexpr uint16_t ethernet_arp_ethertype = 0x0806;
constexpr uint16_t ethernet_ipv4_ethertype = 0x0800;
constexpr uint16_t ethernet_ipv6_ethertype = 0x86dd;
// Link aggregation control and the other slow protocols (IEEE 802.3 annex
// 57A), sent to 01:80:c2:00:00:02.
constexpr uint16_t ethernet_slow_ethertype = 0x8809;
// The table has room for the unicast protocol rules, broadcast, the default
// IPv6 groups and the multicast groups the stack joins later. The unused
// entries are deliberate margin for a later L4 exclusion, not a catch-all.
// The port's own rules keep the first 32 entries. The second half of the
// table belongs to processes that drive their own queues: a group matched on
// the destination address alone, then one entry that takes what nothing
// else took. Both come after every rule of the port's, so they never take
// a frame the port asked for.
constexpr unsigned ethernet_flow_table_log_size = 6;
constexpr unsigned ethernet_flow_table_entries = 1u << ethernet_flow_table_log_size;
constexpr unsigned ethernet_flow_entry_limit = 32;
constexpr uint16_t ethernet_process_entry_first = 32, ethernet_process_entry_last = 47;
constexpr uint16_t ethernet_rest_entry = 48;
// A second table, one level down, holds the rules processes write with a
// match of their own. Frames reach it only through an entry of the port's
// table that a process asked for. It is cut into slots of equal size; each
// distinct match mask gets a slot, and a mask that matches on more comes
// earlier, so the more specific rule wins.
constexpr unsigned ethernet_match_table_log_size = 12;
constexpr unsigned ethernet_match_slots = 64, ethernet_match_slot_entries = 64;
constexpr unsigned ethernet_match_bytes = 64; // the outer-header match set
constexpr uint32_t ethernet_destination_table = 1;
// The port's table is made three levels down, so that a table of process
// rules can be put in front of it: frames meet those rules first and what
// none of them takes goes on to the port's table, as on Linux. A device
// that refuses a first table there keeps it at the top, without that.
// The table ahead, the aggregate's demux table and the port's own, in the
// order frames meet them: rules ahead are met by both ports' frames, and
// the demux table shares out what they leave.
constexpr unsigned ethernet_port_table_level = 3, ethernet_demux_table_level = 2, ethernet_ahead_table_level = 1;
// The entry after the last slot a rule can use: everything else, onward.
constexpr unsigned ethernet_ahead_slots = ethernet_match_slots - 1;
constexpr uint16_t ethernet_ahead_miss_entry = uint16_t(ethernet_ahead_slots * ethernet_match_slot_entries);
// What a rule's index carries when it is in the table ahead of the port's.
constexpr uint16_t ethernet_match_ahead = 0x8000;
// Entry ranges. The L4 group owns the low indices so its unfragmented TCP and
// UDP rules, one per IP version, are matched before the general MAC group,
// which keeps everything else (ARP, ICMP, fragments, multicast, broadcast) on
// the direct queue.
// A higher-priority port group sits at 0..3 and the TCP group at 4..7, so
// exactly one test flow can reach a merging TIR.
constexpr uint16_t ethernet_port_entry_first = 0, ethernet_port_entry_last = 3;
constexpr uint16_t ethernet_l4_entry_first = 0, ethernet_l4_entry_last = 7;
constexpr uint16_t ethernet_mac_entry_first = 8;
constexpr uint16_t ethernet_experimental_l4_entry_first = ethernet_port_entry_last + 1;
constexpr uint32_t ethernet_cqe_req = 0;
constexpr uint32_t ethernet_cqe_resp_send = 2;

// Ordinary frames stage in a bounded FIFO: output() copies and returns, and a
// completion-driven pump moves one frame at a time into the 16 KiB DMA buffer.
// Depth is small on purpose; saturation returns ENOBUFS instead of growing.
constexpr uint32_t ethernet_frame_limit = 9024;
// A large-receive aggregate is one buffer holding several merged segments, so
// the receive ring and its staging copy need room for a full posted buffer,
// not just one wire frame.
constexpr uint32_t ethernet_rx_frame_limit = 65535;
// Each SQ has 32 descriptors, 8 DMA slots that each support a jumbo frame or a
// large segmented send, and 16 dedicated superpacket staging slots.
constexpr uint32_t ethernet_tx_queue_slots = 32;
// A segmented send (LSO) hands down one superpacket of up to 64 KiB instead of
// one jumbo frame. Staging keeps a separate superpacket pool so ordinary
// frames are not slowed by the larger storage, while both kinds share the
// same descriptor order and are never reordered.
constexpr uint32_t ethernet_superpacket_limit = 65535;
constexpr uint32_t ethernet_tx_super_slots = 16;
static_assert(ethernet_tx_super_slots <= 32, "super slot mask is uint32_t");
// The delivery ring is drained completely on every service. 64 slots let a
// 1 ms tick hand off a burst without capping delivery at the tick rate.
constexpr uint32_t ethernet_rx_ready_slots = 64;
// Ordinary transmissions are bounded by the configured port MTU; storage
// above the jumbo maximum is never accepted even if the stack offers it.
constexpr uint32_t ethernet_ip_max_frame(uint16_t mtu) {
    return uint32_t(mtu) + ethernet_l2_header_bytes;
}

// What a receive completion reported about one frame's checksums. `none`
// means the driver makes no claim at all and the stack verifies every byte
// itself; the other values say the hardware positively validated both the IP
// header and the TCP/UDP checksum of that family.
enum class EthernetRxChecksum : uint8_t { none, ipv4, ipv6 };

enum class EthernetSteeringScope : uint8_t {
    diagnostic, // the G3 test type only
    ipv4,       // ARP and IPv4 plus the diagnostic type
    ipv6        // ARP, IPv4 and IPv6 (unicast, broadcast, default groups)
};

class EthernetTxQueue {
public:
    enum class Result : uint8_t { ok, full, refused };
    // Flattens `source` into the tail slot. `full` is a saturated FIFO;
    // `refused` is an empty, runt or oversized frame, or an offload request
    // that does not describe the flattened bytes. The source is read exactly
    // once only when the result is `ok`. This is the single-call form for a
    // caller that already holds the queue lock; it validates a request the
    // same way the two-phase producer does, so an unfinished checksum is
    // never published.
    Result push(const EthernetFrameSource &source, uint16_t &bytes);
    // Two-phase push for a producer that must copy outside the lock: reserve
    // claims the tail slot and is O(1); slot returns its storage; publish
    // resolves it with a length; cancel resolves it as discarded. Reservation
    // order is delivery order, so a slot published out of order waits for the
    // slots before it. All four take no lock of their own.
    bool reserve(uint32_t &index);
    // Reserve a slot that can hold `bytes`: an ordinary slot for a jumbo frame,
    // a superpacket slot for a segmented send. False when the descriptor ring
    // or that pool is exhausted.
    enum class ReserveResult : uint8_t { ok, descriptor_full, super_full, inconsistent };
    bool reserve(uint32_t &index, uint32_t bytes);
    ReserveResult reserve_exact(uint32_t &index, uint32_t bytes);
    // Whether reserve_exact(bytes) would succeed now, without claiming
    // anything: what a sender that waits for room looks at.
    bool room_for(uint32_t bytes) const;
    uint8_t *slot(uint32_t index);
    // Bytes the reserved slot can hold. A producer that copies outside the
    // lock needs this before it knows the flattened length.
    uint32_t slot_capacity(uint32_t index) const;
    bool publish(uint32_t index, uint16_t bytes);
    // Publishing with a request requires the caller to have validated it
    // against the slot's bytes (ethernet_tx_metadata_prepare). Both producers
    // do that — the two-phase provider path and push() — because a request the
    // encoder cannot honor would fault the send queue after publication.
    bool publish(uint32_t index, uint16_t bytes, const EthernetTxMetadata &metadata);
    void cancel(uint32_t index);
    // Oldest deliverable frame, or null. A cancelled head is discarded here.
    const uint8_t *head(uint16_t &bytes);
    // The offload request that belongs to the frame head() returned. Valid
    // until pop(); an ordinary frame reports a default-zero request.
    const EthernetTxMetadata &head_metadata() const;
    void pop();
    void clear();
    // Resolved slots. A cancelled slot counts until head() discards it in
    // order, so this is the number of queue entries the consumer will pass.
    uint32_t count() const { return ready_; }
    // Slots claimed by a producer, including one still being filled.
    uint32_t reserved() const { return count_; }

private:
    bool within(uint32_t index) const;
    void absorb();
    void drop_head();
    bool take_slot(bool super, uint8_t &pool_slot);
    void release_slot(uint32_t index);
    uint8_t frames_[ethernet_tx_queue_slots][ethernet_frame_limit]{};
    uint8_t super_frames_[ethernet_tx_super_slots][ethernet_superpacket_limit]{};
    uint8_t super_[ethernet_tx_queue_slots]{}; // descriptor uses the super pool
    uint8_t super_slot_[ethernet_tx_queue_slots]{};
    uint32_t super_free_ = 0; // occupied bits, one per superpacket slot
    uint16_t lengths_[ethernet_tx_queue_slots]{};
    bool resolved_[ethernet_tx_queue_slots]{};
    EthernetTxMetadata metadata_[ethernet_tx_queue_slots]{};
    uint32_t head_ = 0, count_ = 0, ready_ = 0;
};

class EthernetRxRing {
public:
    // Copies a completed frame for delivery outside the data-path lock.
    // False means the ring is full; the caller counts the drop. The checksum
    // claim travels with the frame; the default makes no claim. `queue` is the
    // receive queue that produced it, so a frame discarded at stop is charged
    // to the queue that delivered it rather than to one fixed queue.
    bool push(const uint8_t *frame, uint16_t bytes, EthernetRxChecksum checksum = EthernetRxChecksum::none,
              uint8_t queue = 0, uint8_t segments = 0);
    // Copies the oldest frame out. False when the ring is empty. `checksum`
    // is optional so a caller that does not report checksums needs no change.
    bool take(uint8_t *frame, size_t capacity, uint16_t &bytes, EthernetRxChecksum *checksum = nullptr,
              uint8_t *segments = nullptr, uint8_t *queue = nullptr);
    // Borrowed head view. Valid until retire()/clear()/another take; the
    // caller must not retain it across a lock release.
    struct View {
        const uint8_t *data = nullptr;
        uint16_t bytes = 0;
        EthernetRxChecksum checksum = EthernetRxChecksum::none;
        uint8_t segments = 0, queue = 0;
        uint32_t vlan = 0; // 0, or 0x10000 with the tag control word the device took off
    };
    // The next frame pushed or committed had this VLAN tag taken off it by
    // the device. One producer per ring; the mark is used up or dropped by
    // that next push whether it succeeds or not.
    void tag_next(uint16_t tci) { pending_vlan_ = 0x10000u | tci; }
    void tag_clear() { pending_vlan_ = 0; }
    bool peek(View &view) const;
    // Offset peek for speculative RX preparation, with the exact identity of
    // the staged frame. The token advances on every push and is never reused,
    // so a copied frame can only match the ring entry it was copied from even
    // after retires, wraps or clears. The view is borrowed exactly like peek()
    // and must not outlive a lock release.
    bool peek_offset(View &view, uint32_t offset, uint64_t &token) const;
    // One exclusive unpublished-tail reservation per ring. The token carries
    // the ring identity, reserved tail slot and a private reservation
    // generation; the ring stores no external pointer. A failed second
    // begin leaves the passed handle and active reservation untouched.
    struct StageToken {
        const EthernetRxRing *ring = nullptr;
        uint32_t slot = 0;
        uint64_t generation = 0;
    };
    bool begin_stage(StageToken &token, uint8_t *&frame);
    bool commit_stage(StageToken &token, uint16_t bytes, EthernetRxChecksum checksum, uint8_t queue, uint8_t segments);
    void cancel_stage(StageToken &token);
    void retire();
    void clear() {
        head_ = count_ = 0;
        stage_active_ = false;
    }
    uint32_t count() const { return count_; }
    // A slot's bytes may live in a buffer of the owner's instead of in the
    // ring (at least ethernet_rx_frame_limit + 1 bytes, the owner's to
    // allocate and free). The ring only keeps the pointer. set_storage is
    // for an empty slot; nullptr goes back to the ring's own bytes.
    void set_storage(uint32_t slot, uint8_t *buffer) {
        if (slot < ethernet_rx_ready_slots) storage_[slot] = buffer;
    }
    uint8_t *storage(uint32_t slot) const { return slot < ethernet_rx_ready_slots ? storage_[slot] : nullptr; }
    // For the frame at the head, just before retire(): gives up the buffer
    // its bytes are in and takes `fresh` for the slot. nullptr, and nothing
    // changed, when the ring is empty or the head's bytes are the ring's own.
    uint8_t *exchange_head_storage(uint8_t *fresh) {
        if (!count_ || !fresh || !storage_[head_]) return nullptr;
        uint8_t *old = storage_[head_];
        storage_[head_] = fresh;
        return old;
    }
    // Empties the ring, adding the staged frames to `dropped`, one entry per
    // receive queue; a queue index beyond `queues` is charged to entry 0.
    void discard(uint32_t *dropped, unsigned queues);

private:
    uint8_t frames_[ethernet_rx_ready_slots][ethernet_rx_frame_limit]{};
    uint8_t *storage_[ethernet_rx_ready_slots]{};
    uint8_t *bytes_at(uint32_t slot) { return storage_[slot] ? storage_[slot] : frames_[slot]; }
    const uint8_t *bytes_at(uint32_t slot) const { return storage_[slot] ? storage_[slot] : frames_[slot]; }
    uint16_t lengths_[ethernet_rx_ready_slots]{};
    EthernetRxChecksum checksums_[ethernet_rx_ready_slots]{};
    uint8_t queues_[ethernet_rx_ready_slots]{};
    // Wire segments the hardware merged into the frame, 0 for an ordinary one.
    uint8_t segments_[ethernet_rx_ready_slots]{};
    uint32_t vlans_[ethernet_rx_ready_slots]{};
    uint32_t pending_vlan_ = 0;
    uint32_t head_ = 0, count_ = 0;
    // Per-slot identity of the frame currently staged there. Kept out of
    // shipped builds so the data-path geometry is unchanged.
    uint64_t stamps_[ethernet_rx_ready_slots]{};
    uint64_t stage_sequence_ = 0;
    // Private exclusive reservation state; no external pointer is retained.
    bool stage_active_ = false;
    uint32_t stage_reserved_slot_ = 0;
    uint64_t stage_generation_ = 0;
};

// output() receives a packet list: each packet's bytes are an mbuf-style data
// chain reached through its own read callback, and its `next` pointer is the
// list link (never the data chain). This adapter keeps the free-exactly-once
// and length policy free of BSD types so chains, allocation failures and
// double frees are testable offline.
struct EthernetPacketOps {
    void *context = nullptr;
    void *(*next)(void *context, void *packet) = nullptr;
    uint32_t (*length)(void *context, void *packet) = nullptr;
    size_t (*read)(void *context, void *packet, uint64_t offset, uint8_t *destination, size_t length) = nullptr;
    void (*release)(void *context, void *packet) = nullptr;
    // Optional: the offloads this packet asks for, copied onto the staged
    // frame. When absent every packet is staged with a default-zero request,
    // which is the same bytes an ordinary frame produced before the field
    // existed. A false result stages the packet with no request at all: the
    // stack's flags are never trusted without a frame to describe them.
    bool (*offload)(void *context, void *packet, EthernetTxMetadata &metadata) = nullptr;
    // Optional: where `length` bytes of the packet from `offset` lie, as
    // addresses the card can read, for a send that leaves them there. It
    // returns the number of pieces written, or 0 when it cannot say (more
    // pieces than `capacity`, memory the card has no address for). A sender
    // that uses them keeps the packet until the card has sent it and then
    // releases it itself; such a packet is not released by the list.
    size_t (*pieces)(void *context, void *packet, uint64_t offset, uint32_t length, EthernetTxPiece *out,
                     size_t capacity) = nullptr;
};

struct EthernetOutputReport {
    uint32_t packets = 0, bytes = 0, errors = 0, released = 0;
    uint32_t kept = 0; // taken by the sender, which releases them later
    int error = 0;     // first transmit error, 0 when every packet was accepted
};

// Stages every packet in the list and releases each one exactly once,
// whatever the transmit result, except a packet the sender kept (see
// EthernetFrameSource::keep), which the sender releases. `transmit` must
// not sleep.
EthernetOutputReport ethernet_output_list(const EthernetPacketOps &ops, void *packets,
                                          int (*transmit)(void *context, const EthernetFrameSource &frame,
                                                          uint16_t &bytes),
                                          void *transmit_context);

// One received frame handed to the stack. `deliver` takes ownership on both
// success and failure (ifnet_input semantics), so the policy never frees a
// delivered packet; only allocation, copy and framing failures are released
// here. `frame` splits the leading L2 bytes into the packet header and
// advances the data/length past them; it is required.
struct EthernetReceiveOps {
    void *context = nullptr;
    void *(*allocate)(void *context, uint32_t bytes) = nullptr;
    bool (*copy)(void *context, void *packet, const uint8_t *frame, uint32_t bytes) = nullptr;
    bool (*frame)(void *context, void *packet, uint32_t header_bytes) = nullptr;
    void (*release)(void *context, void *packet) = nullptr;
    int (*deliver)(void *context, void *packet) = nullptr;
    // Optional: record a validated checksum claim on the packet before it is
    // delivered. A false result delivers the frame unchanged, so BSD verifies
    // it itself; a claim is never required for delivery.
    bool (*checksum)(void *context, void *packet, EthernetRxChecksum claim) = nullptr;
    // Optional: record how many wire segments the hardware merged into this
    // packet. Required for an aggregate: a merged buffer without its segment
    // count would make the stack account for one segment of several.
    bool (*lro_info)(void *context, void *packet, uint8_t segments) = nullptr;
    // Records the VLAN tag the device took off the frame. Required for such
    // a frame: without its tag it would be taken for an untagged one.
    bool (*vlan)(void *context, void *packet, uint16_t tci) = nullptr;
};

// Which step refused a received frame. The platform counts these separately:
// an allocation or copy failure is recoverable from the retained frame bytes,
// while an ifnet_input failure has already consumed the mbuf.
enum class EthernetReceiveStage : uint8_t { none, allocate, copy, frame, deliver };

struct EthernetReceiveReport {
    bool delivered = false, dropped = false;
    int error = 0;
    EthernetReceiveStage stage = EthernetReceiveStage::none;
    uint32_t released = 0; // packet frees performed by this policy
    uint32_t payload = 0;  // bytes after the L2 header handed to deliver
};

EthernetReceiveReport ethernet_receive_frame(const EthernetReceiveOps &ops, const uint8_t *frame, uint16_t bytes,
                                             EthernetRxChecksum checksum = EthernetRxChecksum::none,
                                             uint8_t segments = 0, uint32_t vlan = 0);

// Admission gate for BSD entry points (output/ioctl). The platform supplies a
// lock and a wait that atomically releases and reacquires it. close_and_wait
// rejects new entries and blocks until every entered callback has left, so the
// driver can free its locks and state only after the gate reports empty.
// Offline tests exercise the same class with a mutex/condition variable.
struct EthernetCallbackGate {
    void *context = nullptr;
    void (*lock)(void *context) = nullptr;
    void (*unlock)(void *context) = nullptr;
    void (*wait)(void *context) = nullptr; // called with lock held, returns held
    void (*wake)(void *context) = nullptr; // called with lock held
    bool closed = false;
    uint32_t entered = 0;
    bool enter();
    void leave();
    void close_and_wait();
};

// The multicast diff between the interface's current table and the snapshot
// returned by ifnet_get_multicast_list(): entries to join and to leave, capped
// at `ethernet_multicast_limit`. Portable so the reconciliation policy is
// testable without BSD.
constexpr uint32_t ethernet_multicast_limit = 24;
struct EthernetMulticastDelta {
    uint8_t join[ethernet_multicast_limit][6]{};
    uint8_t leave[ethernet_multicast_limit][6]{};
    uint32_t join_count = 0, leave_count = 0;
};
EthernetMulticastDelta ethernet_multicast_delta(const uint8_t (*current)[6], uint32_t current_count,
                                                const uint8_t (*next)[6], uint32_t next_count);

// Command encoders return the number of input bytes to send, or 0 when the
// buffer is too small or an argument cannot be represented.
size_t encode_alloc_transport_domain(uint8_t *command, size_t capacity);
// `lag_port` is the port (1 or 2) the queues on this TIS send on while the
// card's ports are aggregated; 0 leaves the choice to firmware. It means
// nothing while there is no aggregate.
size_t encode_create_tis(uint8_t *command, size_t capacity, uint32_t transport_domain, uint8_t prio,
                         unsigned lag_port = 0);
// The TIR is created after the RQ exists, so its queue number is known here.
// Large-receive aggregation on a TIR. `merge_mask` selects the L3 families
// (IPv4 bit 0, IPv6 bit 1), `timeout_usecs` must be one of the firmware's
// supported periods, and `max_payload` is in 256-byte units.
struct EthernetLroConfig {
    uint8_t merge_mask = 0;
    uint16_t timeout_usecs = 0;
    uint8_t max_payload = 255;
};

// tirc.self_lb_block, unicast and multicast: what the port's own send queues
// send is not also delivered to the port's receive queues. Without it a
// frame sent to a group the port listens to comes straight back: a member of
// an aggregate then hears its own LACP frames and takes itself for its
// partner (seen on hardware, 2026-12-24).
constexpr uint32_t ethernet_tir_no_own_frames = 3;
size_t encode_create_tir(uint8_t *command, size_t capacity, uint32_t transport_domain, uint32_t rqn,
                         const EthernetLroConfig *lro = nullptr);
// Changes only the aggregation of a TIR that exists (MODIFY_TIR with the
// packet-merge bit of its field mask, as Linux's
// mlx5e_tir_builder_build_packet_merge does): `lro` with a merge mask turns
// it on with that timer and payload limit, null turns it off.
size_t encode_modify_tir_lro(uint8_t *command, size_t capacity, uint32_t tirn, const EthernetLroConfig *lro);
// Receive-side scaling: an indirect TIR spreads traffic over the receive queues
// named by an RQT, hashing the configured header fields with Toeplitz. The
// key is the 40-byte standard form; `selected_fields` is the hardware's field
// mask, and `ipv6` selects the L3 protocol the selector applies to.
struct EthernetRssConfig {
    uint8_t key[40]{};
    uint32_t selected_fields = 0; // 30 bits; every selected header field
    bool ipv6 = false;            // outer L3 protocol selector
    bool udp = false;             // outer L4 protocol selector
    bool symmetric = false;
};
// RQT entries are RQ numbers, in hash order; `count` must be a power of two
// in 1..512, which the firmware requires for an indirect table.
size_t encode_create_rqt(uint8_t *command, size_t capacity, const uint32_t *rqn, unsigned count);
size_t encode_destroy_rqt(uint8_t *command, size_t capacity, uint32_t rqtn);
size_t encode_create_tir_indirect(uint8_t *command, size_t capacity, uint32_t transport_domain, uint32_t rqtn,
                                  const EthernetRssConfig &rss, const EthernetLroConfig *lro = nullptr);
// log_wq_size counts WQEs: 6 gives 64 x 64-byte send WQEs in one page; 8 gives
// 256 x 16-byte receive entries. The one-page RQ encoder keeps that public
// contract. Deep receive geometry uses the explicit multi-page form below.
size_t encode_create_sq(uint8_t *command, size_t capacity, uint32_t pd, uint32_t cqn, uint32_t tisn, uint32_t uar_page,
                        uint64_t dbr, uint64_t queue_dma, unsigned log_wq_size);
// A send queue of 2^log_wq_size 64-byte blocks over `pages` consecutive 4 KiB
// pages at queue_dma, which must be exactly the pages the ring needs.
size_t encode_create_sq_pages(uint8_t *command, size_t capacity, uint32_t pd, uint32_t cqn, uint32_t tisn,
                              uint32_t uar_page, uint64_t dbr, uint64_t queue_dma, unsigned log_wq_size,
                              unsigned pages);
size_t encode_create_rq(uint8_t *command, size_t capacity, uint32_t pd, uint32_t cqn, uint64_t dbr, uint64_t queue_dma,
                        unsigned log_wq_size);
// Multi-page RQ creation: `pages` must exactly cover the WQE ring, the pages
// must be consecutive 4 KiB addresses from `queue_dma`, and `dbr` must not
// overlap them. No fallback to a single page.
size_t encode_create_rq_pages(uint8_t *command, size_t capacity, uint32_t pd, uint32_t cqn, uint64_t dbr,
                              uint64_t queue_dma, unsigned log_wq_size, unsigned pages);
size_t encode_modify_sq(uint8_t *command, size_t capacity, uint32_t sqn, QueueState current, QueueState next);
size_t encode_modify_rq(uint8_t *command, size_t capacity, uint32_t rqn, QueueState current, QueueState next);

// One NIC_RX table, one group that matches the destination MAC and the local
// experimental EtherType exactly, and one forwarding entry per admitted MAC. The table's miss action is the domain
// default, so no catch-all or drop rule is involved and RoCE tables are a
// different namespace.
size_t encode_create_flow_table(uint8_t *command, size_t capacity, unsigned log_size, unsigned level = 0);
// A group of the match table whose rules all match on `mask` (the outer
// headers, firmware's layout), and a rule in it: `value` under that mask
// forwards to a TIR.
size_t encode_create_match_group(uint8_t *command, size_t capacity, uint32_t table_id, uint32_t first_index,
                                 uint32_t last_index, const uint8_t mask[ethernet_match_bytes]);
// What else a rule does. `drop`: the frame goes nowhere and the TIR is not
// looked at. `tagged`: frames the rule delivers carry `tag` (24 bits) in
// their completion. `counted`: the flow counter `counter` counts them.
// to_table: what would name a receive interface names a flow table instead.
struct MatchAction {
    bool drop = false, tagged = false, counted = false, to_table = false;
    uint32_t tag = 0, counter = 0;
};
size_t encode_set_match_entry(uint8_t *command, size_t capacity, uint32_t table_id, uint32_t group_id,
                              uint32_t flow_index, const uint8_t value[ethernet_match_bytes], uint32_t tirn,
                              const MatchAction &action = MatchAction());
// Points an encoded entry at a flow table instead of a TIR.
bool flow_entry_to_table(uint8_t *command, size_t bytes, uint32_t table_id);
size_t encode_create_mac_group(uint8_t *command, size_t capacity, uint32_t table_id, uint16_t first_index,
                               uint16_t last_index, uint16_t ethertype_mask = 0xffff);
// A group with no match at all, and an entry in it: whatever reaches it goes
// to the receive interface named.
size_t encode_create_any_group(uint8_t *command, size_t capacity, uint32_t table_id, uint16_t first_index,
                               uint16_t last_index);
size_t encode_set_flow_entry_any(uint8_t *command, size_t capacity, uint32_t table_id, uint32_t group_id,
                                 uint16_t flow_index, uint32_t tirn);
size_t encode_destroy_flow_table(uint8_t *command, size_t capacity, uint32_t table_id);
// Which receive table a frame meets first.
size_t encode_set_flow_table_root(uint8_t *command, size_t capacity, uint32_t table_id);
// The table Linux's mlx5_ib makes with CREATE_VPORT_LAG (mlx5_eth_lag_init):
// CREATE_FLOW_TABLE with op_mod 1, receive, level 0, one entry, naming the
// table the first port's frames go on to. The card itself hands the second
// port's frames to the second function's first table. MODIFY_FLOW_TABLE
// (0x93c) with select bit 15 names another next table; 0 names none.
constexpr uint16_t cmd_modify_flow_table = 0x93c;
size_t encode_create_lag_demux_table(uint8_t *command, size_t capacity, uint32_t next_table_id, unsigned level = 0);
size_t encode_modify_lag_demux_table(uint8_t *command, size_t capacity, uint32_t table_id, uint32_t next_table_id);
size_t encode_destroy_flow_group(uint8_t *command, size_t capacity, uint32_t table_id, uint32_t group_id);
size_t encode_delete_flow_entry(uint8_t *command, size_t capacity, uint32_t table_id, uint16_t flow_index);
// The way out. The port has no transmit table of its own: frames leave as
// they are sent. A process that steers what it sends needs one entry in a
// first transmit table that passes the frames of its own send queues, and
// of no other, to a transmit table it made. That first table is the
// kernel's, made for the first such entry: one group that matches the send
// queue a frame came from (misc_parameters.source_sqn) and nothing else.
// Whatever matches no entry leaves as before (the table's miss action is the
// domain's default, which for transmit is the wire).
constexpr uint32_t ethernet_flow_table_type_nic_tx = 1;
constexpr unsigned ethernet_transmit_table_log_size = 8;
constexpr unsigned ethernet_transmit_entries = 1u << ethernet_transmit_table_log_size;
// Turns a command one of the encoders above made for a receive table into
// the same command for a transmit table.
bool flow_command_transmit(uint8_t *command, size_t bytes);
size_t encode_create_transmit_table(uint8_t *command, size_t capacity);
size_t encode_create_source_queue_group(uint8_t *command, size_t capacity, uint32_t table_id);
size_t encode_set_source_queue_entry(uint8_t *command, size_t capacity, uint32_t table_id, uint32_t group_id,
                                     uint16_t flow_index, uint32_t sqn, uint32_t to_table);

// Link aggregation as firmware does it (CREATE_LAG and its relatives): the
// two ports of one card behind one function, with each send queue or queue
// pair given a port and the pair of ports remapped when a link fails. The
// capability bits are in the general capabilities; the commands go to the
// card's first function. Nothing in the driver issues them yet: these are
// the layouts, for reading what firmware says and for the tests.
constexpr uint16_t cmd_create_lag = 0x840, cmd_modify_lag = 0x841, cmd_query_lag = 0x842, cmd_destroy_lag = 0x843;
struct LagCaps {
    bool master = false;           // this function may create the aggregate
    bool group_manager = false;    // and manages the card's ports (vport_group_manager)
    bool tx_port_affinity = false; // a queue may be told which port it sends on
    uint8_t ports = 0;             // how many ports an aggregate may have
    bool capable() const { return master && group_manager && ports >= 2; }
};
LagCaps lag_caps(const uint8_t *general, size_t bytes);
// The aggregate's context (lagc). An affinity names a port, 1 or 2: where
// the queues given to port 1, and those given to port 2, really send.
struct LagState {
    uint8_t port_select_mode = 0; // 0: by the queue's affinity
    uint8_t state = 0;
    uint8_t active_port = 0;
    uint8_t affinity_1 = 0, affinity_2 = 0;
    bool shared_switch = false; // fdb_selection_mode
};
size_t encode_create_lag(uint8_t *command, size_t capacity, unsigned affinity_1, unsigned affinity_2);
size_t encode_modify_lag(uint8_t *command, size_t capacity, unsigned affinity_1, unsigned affinity_2);
size_t encode_query_lag(uint8_t *command, size_t capacity);
size_t encode_destroy_lag(uint8_t *command, size_t capacity);
bool decode_query_lag(const uint8_t *reply, size_t bytes, LagState &state);
// Diagnostic rule: unicast destination MAC only, inherited from G3.
size_t encode_set_mac_entry(uint8_t *command, size_t capacity, uint32_t table_id, uint32_t group_id,
                            uint16_t flow_index, const uint8_t mac[6], uint32_t tirn);
// Data-path rule: any nonzero destination (unicast, broadcast or multicast)
// for exactly one EtherType. The EtherType scope is what keeps the IPv6 rule
// from being a wildcard; it carries no L4 match.
size_t encode_set_flow_entry(uint8_t *command, size_t capacity, uint32_t table_id, uint32_t group_id,
                             uint16_t flow_index, const uint8_t mac[6], uint16_t ethertype, uint32_t tirn);
// A second, higher-priority group whose rules also match the IP protocol and
// require an unfragmented frame. RSS hashes L4 ports, which only the first
// fragment carries, so fragments must not enter it; everything this group
// does not match falls through to the MAC group and its direct queue.
size_t encode_create_ip_proto_group(uint8_t *command, size_t capacity, uint32_t table_id, uint16_t first_index,
                                    uint16_t last_index, uint8_t ip_protocol);
// A group whose rules match the destination MAC, EtherType, IP protocol, an
// unfragmented frame, both IPv4 addresses and both TCP ports. Compiled only
// into the isolated LRO experiment build so exactly one test flow reaches a
// merging TIR; the shipped build has neither this encoder nor a way to select
// one.
size_t encode_create_tcp_flow_group(uint8_t *command, size_t capacity, uint32_t table_id, uint16_t first_index,
                                    uint16_t last_index);
size_t encode_set_flow_entry_tcp_flow(uint8_t *command, size_t capacity, uint32_t table_id, uint32_t group_id,
                                      uint16_t flow_index, const uint8_t mac[6], uint16_t ethertype,
                                      uint32_t source_ipv4, uint32_t destination_ipv4, uint16_t source_port,
                                      uint16_t destination_port, uint32_t tirn);
size_t encode_set_flow_entry_ip_proto(uint8_t *command, size_t capacity, uint32_t table_id, uint32_t group_id,
                                      uint16_t flow_index, const uint8_t mac[6], uint16_t ethertype,
                                      uint8_t ip_protocol, uint32_t tirn);

// A complete frame of `bytes` (>= 14) whose first 14 bytes are at `frame` and
// whose remainder starts at `data_dma`. lkey must cover the data region.
bool encode_send_frame(uint8_t wqe[ethernet_wqe_bytes], uint32_t sqn, uint16_t wqe_index, uint32_t lkey,
                       uint64_t data_dma, const uint8_t *frame, uint16_t bytes);
// The same WQE with an offload request attached. A default-zero `metadata`
// produces exactly the bytes encode_send_frame() produces. A request that
// does not describe this frame is refused, never encoded: a checksum bit the
// hardware cannot complete would leave the frame on the wire with a checksum
// the stack expected to be final.
bool encode_send_frame_offload(uint8_t wqe[ethernet_wqe_bytes], uint32_t sqn, uint16_t wqe_index, uint32_t lkey,
                               uint64_t data_dma, const EthernetTxMetadata &metadata, const uint8_t *frame,
                               uint16_t bytes);
// A segmented send: one work element carries the whole L2-L4 header inline
// and one payload segment; the hardware splits it into `mss`-sized TCP
// segments and completes each checksum. `frame_dma` is the start of the frame
// in DMA space (the header is copied into the WQE, not read from there).
// `blocks` reports the 64-byte blocks the WQE occupies (1..4). A request the
// encoder cannot describe, or one whose payload fits a single MSS, is refused:
// the caller posts that frame as an ordinary SEND instead.
constexpr uint16_t ethernet_lso_max_blocks = 4;
bool encode_lso_frame(uint8_t *wqe, size_t capacity, uint32_t sqn, uint16_t start_block, uint32_t lkey,
                      uint64_t frame_dma, const EthernetTxMetadata &metadata, const uint8_t *frame, uint16_t bytes,
                      uint16_t &blocks);
// A segmented send whose payload stays where the stack put it: the headers
// travel inline as above and the payload is `count` pieces of memory the
// card reads itself, each a DMA address and a length, in order. `headers`
// holds at least the first ethernet_gather_header_bytes of the frame (or all
// of a shorter one); `bytes` is the whole frame's length. `lkey` must cover
// every piece. The pieces must add up to exactly the TCP payload.
// 40 at 12 blocks. A 64 KB frame in 4 KiB buffers that starts off a boundary
// is 17 pieces; in 2 KiB buffers it is 33. On the ConnectX-7 (2026-12-28)
// the share copied for too many pieces grew from 0 to 3 percent in an hour
// at 22; that the stack turns to smaller buffers over a long run is the
// supposed cause, not a measured one.
constexpr unsigned ethernet_gather_pieces = 40;
constexpr unsigned ethernet_gather_header_bytes = 160; // more than any L2-L4 header
// A frame of one segment goes by its pieces from this much TCP payload on;
// a shorter one is copied, which costs less than holding its packet.
constexpr uint32_t ethernet_gather_single_min = 2048;
// The two as they stand now, for every interface of the driver: settings
// RealMLX5EthTxNoCopyPieces (1 to ethernet_gather_pieces) and
// RealMLX5EthTxNoCopySingleMin (0: no single-segment frame goes by its
// pieces), so that each can be measured apart without another build.
extern uint32_t ethernet_gather_pieces_now;
extern uint32_t ethernet_gather_single_now;
// Such a send waiting for its queue: what the queue's owner needs to post
// it, staged in place of the frame's bytes. `cookie` is the packet, held
// from the moment this is staged; `generation` is the one the hold was
// counted in (Hca::ethernet_tx_hold).
struct EthernetTxReference {
    void *cookie = nullptr;
    EthernetTxMetadata metadata{};
    uint16_t bytes = 0, headers_bytes = 0;
    uint8_t generation = 0, count = 0;
    uint8_t headers[ethernet_gather_header_bytes]{};
    EthernetTxPiece pieces[ethernet_gather_pieces]{};
};
// 32 outstanding of 12 blocks and one padding of at most 11 fit the
// 512-block ring.
constexpr uint16_t ethernet_gather_max_blocks = 12;
bool encode_lso_gather(uint8_t *wqe, size_t capacity, uint32_t sqn, uint16_t start_block, uint32_t lkey,
                       const EthernetTxMetadata &metadata, const uint8_t *headers, uint16_t headers_bytes,
                       uint16_t bytes, const EthernetTxPiece *pieces, unsigned count, uint16_t &blocks);
// What that work element would be: the blocks it takes, the bytes of header
// that go inline (the payload starts there in the frame) and the payload
// bytes; false when the request is not one it can carry.
bool ethernet_lso_gather_shape(const EthernetTxMetadata &metadata, const uint8_t *headers, uint16_t headers_bytes,
                               uint16_t bytes, unsigned count, uint16_t &blocks, uint16_t &header, uint32_t &payload);
// The payload bytes a segmented send would carry, or 0 when the request is not
// a describable LSO frame. Used to decide between segmentation and a single
// ordinary SEND before anything is posted.
bool ethernet_lso_segments(const EthernetTxMetadata &metadata, const uint8_t *frame, uint16_t bytes, uint16_t &mss,
                           uint16_t &payload, uint16_t &blocks);
// Admission for a prepared LSO request. If the TCP payload fits one MSS the
// request falls back to an ordinary frame, so only the flattened length must
// fit the wire limit. For multiple segments, the L2, IP and TCP headers
// plus one MSS must fit; the complete superpacket may be larger.
bool ethernet_lso_within_mtu(const EthernetTxMetadata &metadata, uint32_t flattened_length, uint32_t wire_limit);

// One 16-byte receive entry; `bytes` is the buffer size and must not set the
// hardware start-padding bit.
void encode_receive_wqe(uint8_t wqe[ethernet_rx_stride], uint32_t lkey, uint64_t buffer_dma, uint32_t bytes);

// The send doorbell is the WQE's first eight bytes, copied unchanged:
// (wqe_index << 8 | opcode) and (sqn << 8 | ds). Copy bytes, not a host-order
// integer, so the value is identical on any endianness.
void send_doorbell(const uint8_t wqe[ethernet_wqe_bytes], uint8_t doorbell[8]);

// Fills the MKey page list for one contiguous kernel DMA range. Entries are
// byte addresses at 4 KiB granularity (create_user_mkey expects addresses,
// not page numbers). Returns the page count, or 0 for an unaligned or empty
// range, a length that is not a whole number of pages, or one that exceeds
// the caller's capacity.
size_t kernel_page_list(uint64_t dma, uint64_t length, uint64_t *pages, size_t capacity);

// The receive queue is armed by a 32-bit big-endian producer count at
// dbr + 0 (the receive half of the doorbell page). The send half is dbr + 4.
constexpr unsigned ethernet_receive_doorbell_offset = 0;
constexpr unsigned ethernet_send_doorbell_offset = 4;

struct EthernetCompletion {
    uint32_t qpn = 0;
    uint32_t bytes = 0;
    uint16_t wqe_counter = 0;
    uint8_t opcode = 0;
    bool receive = false;
    bool error = false; // REQ_ERR, RESP_ERR or SIG_ERR
    // Receive checksum fields, decoded from the 64-byte CQE: byte 28 carries
    // the L3/L4 ok bits, byte 29 the header types and the fragment flag, and
    // byte 0 reports a tunnelled packet.
    uint8_t rx_ok = 0;
    uint8_t rx_type = 0;
    bool tunnelled = false;
    // The device took a VLAN tag off the frame (receive queues strip the
    // outer tag) and this is its tag control word.
    bool vlan = false;
    uint16_t vlan_tci = 0;
    // Large-receive aggregate metadata: how many wire segments the hardware
    // merged into this buffer, and the TCP fields that belong to the last of
    // them. `lro_num_seg` is 0 or 1 on an ordinary completion.
    uint8_t lro_num_seg = 0;
    bool tcp_psh = false;
    uint8_t min_ttl = 0;
    uint16_t tcp_window = 0;
    uint32_t tcp_ack = 0;
    // Why the device closed the merge session (0 payload limit, 1 timer,
    // 2 and 3 an exception or another segment), and whether the completion's
    // timestamp words carry the last segment's TCP timestamps. Both are
    // meaningful only when `lro_num_seg` is at least 2.
    uint8_t lro_abort = 0;
    bool lro_timestamp_valid = false;
    // The claim the driver may hand to BSD, or `none`.
    EthernetRxChecksum checksum() const;
};

// Decodes one 64-byte completion for the given consumer, accepting it only
// when the owner bit matches the consumer's phase and the opcode is not
// INVALID. Returns false for an entry that is not yet complete.
bool decode_ethernet_cqe(const uint8_t *cqe, uint32_t consumer, unsigned log_entries, EthernetCompletion &completion);

// Receive completion compression. Two layouts, chosen when the CQ is made.
//
// Basic layout. The device writes one title completion whose format bits are
// 3 and whose byte-count field holds the number of packets in the block,
// then arrays of eight 8-byte mini-entries. A block of N packets advances
// the consumer by N. The first array is in the slot after the title; the
// array for packets 8.., 16.. is in the slot the consumer has reached when
// that packet is due. A slot is the driver's when its owner bit has the
// consumer's phase.
//
// Enhanced layout (devices that report enhanced_cqe_compression). There is
// no title slot: the last ordinary completion before a mini array is its
// title, and that completion is a packet of its own. A slot whose format
// bits are 3 holds one array of 1 to 7 mini-entries, the count less one in
// the opcode bits, and advances the consumer by that count; the receive
// counter continues from the title's. A slot is the driver's when its
// validity byte (62) equals the low byte of the consumer's lap count; the
// owner bit is not used.
//
// A mini-entry is 8 bytes: with the checksum format a 16-bit checksum, a
// 16-bit stride index and the byte count; with the hash format the 32-bit
// receive hash and the byte count. Every other field of each packet's
// completion is the title's, except that with the checksum format only the
// title's own packet keeps the title's hash: the others report none.
constexpr unsigned ethernet_cqe_mini_per_slot = 8;
constexpr unsigned ethernet_cqe_enhanced_mini_limit = 7;
inline bool ethernet_cqe_compressed(uint8_t op_own) {
    return ((op_own >> 2) & 3) == 3;
}
enum class EthernetCqeLayout : uint8_t { none = 0, basic = 1, enhanced = 2 };
// mini_cqe_res_format as CREATE_CQ takes it.
enum class EthernetCqeMiniFormat : uint8_t { hash = 0, checksum = 1 };
// What an administrator asks of the receive CQs: nothing compressed, the
// layout the device prefers (enhanced where it reports it), or the basic
// layout whatever else the device reports.
constexpr uint8_t ethernet_cqe_request_off = 0;
constexpr uint8_t ethernet_cqe_request_device = 1;
constexpr uint8_t ethernet_cqe_request_basic = 2;
constexpr bool ethernet_cqe_request_valid(uint64_t request) {
    return request <= ethernet_cqe_request_basic;
}
// The layout a CQ is created with. Nothing without the capability.
constexpr EthernetCqeLayout ethernet_cqe_layout_for(uint8_t request, bool capability, bool enhanced_capability) {
    return !capability || request == ethernet_cqe_request_off              ? EthernetCqeLayout::none
           : request == ethernet_cqe_request_device && enhanced_capability ? EthernetCqeLayout::enhanced
                                                                           : EthernetCqeLayout::basic;
}
// Whether the slot at `consumer` is the driver's to read: the validity byte
// in the enhanced layout, the owner bit otherwise. Reads one byte.
inline bool ethernet_cqe_slot_ready(const volatile uint8_t *slot, uint32_t consumer, unsigned log_entries,
                                    EthernetCqeLayout layout) {
    const uint32_t lap = consumer >> log_entries;
    return layout == EthernetCqeLayout::enhanced ? slot[62] == uint8_t(lap) : (slot[63] & 1) == (lap & 1);
}
struct EthernetCqeBlock {
    uint8_t title[64] = {};
    uint8_t minis[64] = {};
    uint32_t left = 0; // packets of the block not yet expanded
    uint16_t wqe_counter = 0;
    uint8_t mini_index = 0;
    EthernetCqeMiniFormat format = EthernetCqeMiniFormat::checksum;
    // The next packet is the title's own (basic layout): it keeps the hash.
    bool first = false;
    // Enhanced layout. `titled`: `title` holds a title and `wqe_counter`
    // the counter of the packet after the last one expanded from it.
    // `title_behind`: the slot before the consumer holds an ordinary
    // completion of this lap, which is the title of an array that follows.
    bool titled = false;
    bool title_behind = false;
};
// Starts a block from the title slot and the slot after it. Refuses a count
// below 2 (a block needs the slot after its title) or above `limit`.
bool ethernet_cqe_block_begin(EthernetCqeBlock &block, const uint8_t *title, const uint8_t *next_slot, uint32_t limit,
                              EthernetCqeMiniFormat format = EthernetCqeMiniFormat::checksum);
// Writes the full 64-byte completion for the next packet into `out`, with
// the owner phase of `consumer`. `slot` is the CQ slot at `consumer`; it is
// read only when a new mini array is due. Requires block.left != 0.
void ethernet_cqe_block_next(EthernetCqeBlock &block, const uint8_t *slot, uint32_t consumer, unsigned log_entries,
                             uint8_t *out);
// Enhanced layout: starts the array in `slot`. `title` is the ordinary
// completion in the slot before it when that is the last thing consumed
// (block.title_behind), or null to go on from the title of the array before.
// Refuses an array with no title, more than seven entries, or more than
// `limit`.
bool ethernet_cqe_enhanced_begin(EthernetCqeBlock &block, const uint8_t *title, const uint8_t *slot, uint32_t limit,
                                 EthernetCqeMiniFormat format = EthernetCqeMiniFormat::checksum);
// Enhanced layout: the next packet of the array, as ethernet_cqe_block_next
// writes it. Reads no CQ slot. Requires block.left != 0.
void ethernet_cqe_enhanced_next(EthernetCqeBlock &block, uint32_t consumer, unsigned log_entries, uint8_t *out);
} // namespace cx5
