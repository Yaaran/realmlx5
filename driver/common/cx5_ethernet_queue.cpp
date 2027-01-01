// SPDX-License-Identifier: Apache-2.0
// The Ethernet data path's side of the card: encoders for the firmware
// commands of its queues, receive-side scaling, flow tables and link
// aggregation, and the transmit queue and receive ring logic. Shared by the
// kernel extension and the offline tests; declared in cx5_ethernet_queue.hpp.
#include "cx5_ethernet_queue.hpp"
#include "cx5_verbs.hpp"
#include "cx5_ethernet_frame.hpp"
#include <errno.h>
#include <string.h>

namespace cx5 {
static_assert(ethernet_steering_ethertype == ethernet_test_ethertype, "steering must match the test-frame EtherType");

namespace {
void put16(uint8_t *wire, uint16_t value) {
    wire[0] = uint8_t(value >> 8);
    wire[1] = uint8_t(value);
}
// Send-WQE Ethernet-segment checksum flags (byte 20 of the WQE). Values are
// the mlx5 ETH WQE completion bits (L3 = 1<<6, L4 = 1<<7); nothing sets them
// until the stack's request has been described and checked against the frame.
constexpr uint8_t eth_wqe_csum_l3 = 1u << 6;
constexpr uint8_t eth_wqe_csum_l4 = 1u << 7;
constexpr size_t create_tis_bytes = 192;
constexpr size_t create_tir_bytes = 272;
constexpr size_t modify_queue_bytes = 0x110;
constexpr size_t create_flow_table_bytes = 64;
constexpr size_t create_flow_group_bytes = 1024;
constexpr size_t set_flow_entry_bytes = 840;

// Every create command starts with the opcode in its first 16 bits.
size_t begin(uint8_t *command, size_t capacity, size_t bytes, uint16_t opcode) {
    if (!command || capacity < bytes) return 0;
    memset(command, 0, bytes);
    set_bits(command, bytes, 0, 16, opcode);
    return bytes;
}

bool mac_valid(const uint8_t mac[6]) {
    if (!mac) return false;
    bool nonzero = false;
    for (unsigned index = 0; index < 6; ++index)
        nonzero |= mac[index] != 0;
    return nonzero && !(mac[0] & 1);
}
// A steering entry may also name a broadcast or multicast destination; only
// the all-zero address is refused. The diagnostic encoder keeps the stricter
// unicast rule above.
bool destination_valid(const uint8_t mac[6]) {
    if (!mac) return false;
    bool nonzero = false;
    for (unsigned index = 0; index < 6; ++index)
        nonzero |= mac[index] != 0;
    return nonzero;
}
size_t set_flow_entry(uint8_t *command, size_t capacity, uint32_t table_id, uint32_t group_id, uint16_t flow_index,
                      const uint8_t mac[6], uint16_t ethertype, uint32_t tirn, bool unicast_only) {
    if (table_id > 0xffffff || group_id > 0xffffff || flow_index >= ethernet_flow_table_entries ||
        (unicast_only ? !mac_valid(mac) : !destination_valid(mac)) || tirn > 0xffffff)
        return 0;
    const size_t bytes = begin(command, capacity, set_flow_entry_bytes, cmd_set_flow_entry);
    if (!bytes) return 0;
    set_bits(command, bytes, 0x80, 8, ethernet_flow_table_type_nic_rx);
    set_bits(command, bytes, 0xA8, 24, table_id);
    set_bits(command, bytes, 0x100, 32, flow_index);
    set_bits(command, bytes, 0x220, 32, group_id);
    set_bits(command, bytes, 0x270, 16, ethernet_flow_action_forward);
    set_bits(command, bytes, 0x288, 24, 1); // one destination
    set_bits(command, bytes, 0x430, 16, ethertype);
    set_bits(command, bytes, 0x440, 32,
             uint32_t(mac[0]) << 24 | uint32_t(mac[1]) << 16 | uint32_t(mac[2]) << 8 | mac[3]);
    set_bits(command, bytes, 0x460, 16, uint32_t(mac[4]) << 8 | mac[5]);
    set_bits(command, bytes, 0x1A00, 8, ethernet_destination_tir);
    set_bits(command, bytes, 0x1A08, 24, tirn);
    return bytes;
}
} // namespace

size_t encode_alloc_transport_domain(uint8_t *command, size_t capacity) {
    return begin(command, capacity, 16, cmd_alloc_transport_domain);
}

size_t encode_create_tis(uint8_t *command, size_t capacity, uint32_t transport_domain, uint8_t prio,
                         unsigned lag_port) {
    if (!transport_domain || transport_domain > 0xffffff || prio > 0xf || lag_port > 2) return 0;
    const size_t bytes = begin(command, capacity, create_tis_bytes, cmd_create_tis);
    if (!bytes) return 0;
    set_bits(command, bytes, 0x104, 4, lag_port);          // tisc.lag_tx_port_affinity
    set_bits(command, bytes, 0x10C, 4, prio);              // tisc.prio
    set_bits(command, bytes, 0x228, 24, transport_domain); // tisc.transport_domain
    return bytes;
}

namespace {
void write_lro_fields(uint8_t *command, size_t bytes, const EthernetLroConfig *lro) {
    if (!lro || !lro->merge_mask) return;
    // The TIR context starts at command byte 0x100, so these are the
    // context-relative 0x84/0x94/0x98.
    set_bits(command, bytes, 0x184, 16, lro->timeout_usecs);
    set_bits(command, bytes, 0x194, 4, lro->merge_mask);
    set_bits(command, bytes, 0x198, 8, lro->max_payload);
}
} // namespace

size_t encode_create_tir(uint8_t *command, size_t capacity, uint32_t transport_domain, uint32_t rqn,
                         const EthernetLroConfig *lro) {
    if (transport_domain > 0xffffff || rqn > 0xffffff) return 0;
    const size_t bytes = begin(command, capacity, create_tir_bytes, cmd_create_tir);
    if (!bytes) return 0;
    set_bits(command, bytes, 0x120, 4, ethernet_tir_direct); // tirc.disp_type
    set_bits(command, bytes, 0x1E8, 24, rqn);                // tirc.inline_rqn
    set_bits(command, bytes, 0x220, 4, 0);                   // tirc.rx_hash_fn = none
    set_bits(command, bytes, 0x226, 2, ethernet_tir_no_own_frames);
    set_bits(command, bytes, 0x228, 24, transport_domain); // tirc.transport_domain
    write_lro_fields(command, bytes, lro);
    return bytes;
}

size_t encode_modify_tir_lro(uint8_t *command, size_t capacity, uint32_t tirn, const EthernetLroConfig *lro) {
    // Zero is a TIR like any other: a port's first one has that number.
    if (tirn > 0xffffff) return 0;
    const size_t bytes = begin(command, capacity, create_tir_bytes, 0x901);
    if (!bytes) return 0;
    set_bits(command, bytes, 0x48, 24, tirn); // modify_tir_in.tirn
    set_bits(command, bytes, 0xbf, 1, 1);     // bitmask.packet_merge
    write_lro_fields(command, bytes, lro);    // the context is where create has it
    return bytes;
}

size_t encode_create_rqt(uint8_t *command, size_t capacity, const uint32_t *rqn, unsigned count) {
    if (!rqn || !count || count > 512 || (count & (count - 1))) return 0;
    for (unsigned index = 0; index < count; ++index)
        if (rqn[index] > 0xffffff) return 0;
    const size_t bytes = 0x110 + 4 * count; // header, rqt context, then RQNs
    if (begin(command, capacity, bytes, cmd_create_rqt) != bytes) return 0;
    set_bits(command, bytes, 0x1B0, 16, count); // rqtc.rqt_max_size
    set_bits(command, bytes, 0x1D0, 16, count); // rqtc.rqt_actual_size
    for (unsigned index = 0; index < count; ++index) {
        // A 32-bit entry whose high byte is reserved and whose low 24 bits are
        // the RQ number.
        set_bits(command, bytes, (0x110 + 4 * index) * 8 + 8, 24, rqn[index]);
    }
    return bytes;
}

size_t encode_destroy_rqt(uint8_t *command, size_t capacity, uint32_t rqtn) {
    // The table id is whatever CREATE_RQT returned. Unlike a queue number it is
    // not 1-based: this firmware allocates 0 for the first indirect table.
    if (rqtn > 0xffffff) return 0;
    const size_t bytes = begin(command, capacity, 16, cmd_destroy_rqt);
    if (!bytes) return 0;
    set_bits(command, bytes, 0x48, 24, rqtn); // rqtn in the command header
    return bytes;
}

size_t encode_create_tir_indirect(uint8_t *command, size_t capacity, uint32_t transport_domain, uint32_t rqtn,
                                  const EthernetRssConfig &rss, const EthernetLroConfig *lro) {
    // Table id 0 is a valid allocation; only the range is bounded.
    if (!transport_domain || transport_domain > 0xffffff || rqtn > 0xffffff) return 0;
    if (rss.selected_fields & ~0x3fffffffu) return 0; // 30-bit field mask
    const size_t bytes = begin(command, capacity, create_tir_bytes, cmd_create_tir);
    if (!bytes) return 0;
    set_bits(command, bytes, 0x120, 4, 1);                     // disp_type = indirect
    set_bits(command, bytes, 0x1E8, 24, 0);                    // inline_rqn unused
    set_bits(command, bytes, 0x200, 1, rss.symmetric ? 1 : 0); // rx_hash_symmetric
    set_bits(command, bytes, 0x208, 24, rqtn);                 // indirect_table = RQT
    set_bits(command, bytes, 0x220, 4, 2);                     // rx_hash_fn = toeplitz
    set_bits(command, bytes, 0x226, 2, ethernet_tir_no_own_frames);
    set_bits(command, bytes, 0x228, 24, transport_domain);
    // Toeplitz key: ten 32-bit words after the TIR context fields, then the
    // outer field selector: L3 protocol bit, L4 protocol bit, field mask.
    for (unsigned word = 0; word < 10; ++word) {
        uint32_t value = 0;
        for (unsigned byte = 0; byte < 4; ++byte)
            value = (value << 8) | rss.key[word * 4 + byte];
        set_bits(command, bytes, 0x240 + word * 32, 32, value);
    }
    set_bits(command, bytes, 0x380, 1, rss.ipv6 ? 1 : 0); // l3_prot_type
    set_bits(command, bytes, 0x381, 1, rss.udp ? 1 : 0);  // l4_prot_type
    set_bits(command, bytes, 0x382, 30, rss.selected_fields);
    write_lro_fields(command, bytes, lro);
    return bytes;
}

namespace {
// Encode the command that creates a send queue or a receive queue. Returns
// its length, or 0 for arguments that cannot be encoded.
size_t create_queue(uint8_t *command, size_t capacity, uint16_t opcode, uint32_t pd, uint32_t cqn, uint64_t dbr,
                    uint64_t queue_dma, unsigned log_wq_size, unsigned log_stride, uint32_t tisn, uint32_t uar_page,
                    bool send_queue, unsigned pages = 1, bool strict_span = false) {
    // The legacy one-page SQ/RQ encoders keep their original checks and byte
    // layout exactly; the explicit multi-page RQ path opts into the stricter
    // consecutive-span, doorbell non-overlap and representability checks.
    if (!pd || pd > 0xffffff || !cqn || cqn > 0xffffff || !dbr || (dbr & 0xfff) || (dbr >> 52) || !queue_dma ||
        (queue_dma & 0xfff) || (queue_dma >> 52) || log_wq_size < 1 || log_wq_size > 16 || !pages)
        return 0;
    if (strict_span && pages > (0x2000u - 0x110u) / 8u) return 0;
    const size_t bytes = 0x110 + size_t(pages) * 8;
    if (begin(command, capacity, bytes, opcode) != bytes) return 0;
    if (strict_span) {
        const uint64_t span = uint64_t(pages) * ethernet_queue_page_bytes;
        if (queue_dma > UINT64_MAX - span || dbr < queue_dma + span) return 0;
        const uint64_t wqe_bytes = uint64_t(1u << log_wq_size) << log_stride;
        if (wqe_bytes > span) return 0;
    }
    if (send_queue) set_bits(command, bytes, 0x103, 1, 1);           // sqc.flush_in_error_en
    set_bits(command, bytes, 0x108, 4, unsigned(QueueState::reset)); // state = RST
    set_bits(command, bytes, 0x148, 24, cqn);                        // rqc/sqc.cqn
    if (send_queue) {
        // The list size is required even when the allocated TIS number is 0.
        set_bits(command, bytes, 0x200, 16, 1);    // sqc.tis_lst_sz
        set_bits(command, bytes, 0x268, 24, tisn); // sqc.tis_num_0
    }
    // wq
    set_bits(command, bytes, 0x280, 4, 1);                  // CYCLIC
    if (!send_queue) set_bits(command, bytes, 0x285, 2, 1); // end padding ALIGN
    set_bits(command, bytes, 0x2C8, 24, pd);
    if (uar_page) set_bits(command, bytes, 0x2E8, 24, uar_page);
    set_bits(command, bytes, 0x300, 64, dbr); // dbr_addr
    set_bits(command, bytes, 0x38C, 4, log_stride);
    set_bits(command, bytes, 0x393, 5, 0); // 4 KiB WQ page
    set_bits(command, bytes, 0x39B, 5, log_wq_size);
    // The low 12 bits of each PAS are reserved; the aligned address is raw.
    for (unsigned page = 0; page < pages; ++page)
        set_bits(command, bytes, 0x110 * 8 + page * 64, 64, queue_dma + uint64_t(page) * ethernet_queue_page_bytes);
    return bytes;
}
} // namespace

size_t encode_create_sq(uint8_t *command, size_t capacity, uint32_t pd, uint32_t cqn, uint32_t tisn, uint32_t uar_page,
                        uint64_t dbr, uint64_t queue_dma, unsigned log_wq_size) {
    // A TIS number of zero is a valid object index; only an unrepresentable
    // value is refused. (TISN 0 is not reserved the way QPN 0 is.)
    if (tisn > 0xffffff || (uar_page && uar_page > 0xffffff)) return 0;
    // log_wq_stride for a 64-byte send WQE is 6.
    if (log_wq_size > 6) return 0; // one 4 KiB page holds 64 x 64-byte WQEs
    return create_queue(command, capacity, cmd_create_sq, pd, cqn, dbr, queue_dma, log_wq_size, 6, tisn, uar_page,
                        true);
}

size_t encode_create_sq_pages(uint8_t *command, size_t capacity, uint32_t pd, uint32_t cqn, uint32_t tisn,
                              uint32_t uar_page, uint64_t dbr, uint64_t queue_dma, unsigned log_wq_size,
                              unsigned pages) {
    if (tisn > 0xffffff || (uar_page && uar_page > 0xffffff)) return 0;
    if (log_wq_size < 1 || log_wq_size > 15 || !pages) return 0;
    const uint64_t wqe_bytes = uint64_t(1u << log_wq_size) * ethernet_wqe_bytes;
    if (pages != unsigned((wqe_bytes + ethernet_queue_page_bytes - 1) / ethernet_queue_page_bytes)) return 0;
    return create_queue(command, capacity, cmd_create_sq, pd, cqn, dbr, queue_dma, log_wq_size, 6, tisn, uar_page, true,
                        pages, true);
}

size_t encode_create_rq(uint8_t *command, size_t capacity, uint32_t pd, uint32_t cqn, uint64_t dbr, uint64_t queue_dma,
                        unsigned log_wq_size) {
    if (log_wq_size > 8) return 0; // one 4 KiB page holds 256 x 16-byte entries
    return create_queue(command, capacity, cmd_create_rq, pd, cqn, dbr, queue_dma, log_wq_size, 4, 0, 0, false, 1);
}

size_t encode_create_rq_pages(uint8_t *command, size_t capacity, uint32_t pd, uint32_t cqn, uint64_t dbr,
                              uint64_t queue_dma, unsigned log_wq_size, unsigned pages) {
    if (log_wq_size < 1 || log_wq_size > 16 || !pages) return 0;
    // Exact span: the caller must name precisely the pages the WQE ring needs.
    const uint64_t wqe_bytes = uint64_t(1u << log_wq_size) * 16u;
    const unsigned required = unsigned((wqe_bytes + ethernet_queue_page_bytes - 1) / ethernet_queue_page_bytes);
    if (pages != required) return 0;
    return create_queue(command, capacity, cmd_create_rq, pd, cqn, dbr, queue_dma, log_wq_size, 4, 0, 0, false, pages,
                        true);
}

namespace {
size_t modify_queue(uint8_t *command, size_t capacity, uint16_t opcode, uint32_t number, uint16_t state_offset,
                    QueueState current, QueueState next) {
    // The command carries the current state for validation and the context
    // carries the state being entered; they are different fields.
    if (!number || number > 0xffffff || current == next) return 0;
    const size_t bytes = begin(command, capacity, modify_queue_bytes, opcode);
    if (!bytes) return 0;
    set_bits(command, bytes, state_offset, 4, unsigned(current));
    set_bits(command, bytes, 0x48, 24, number);
    set_bits(command, bytes, 0x108, 4, unsigned(next)); // ctx.state
    return bytes;
}
} // namespace

size_t encode_modify_sq(uint8_t *command, size_t capacity, uint32_t sqn, QueueState current, QueueState next) {
    return modify_queue(command, capacity, cmd_modify_sq, sqn, 0x40, current, next);
}

size_t encode_modify_rq(uint8_t *command, size_t capacity, uint32_t rqn, QueueState current, QueueState next) {
    return modify_queue(command, capacity, cmd_modify_rq, rqn, 0x40, current, next);
}

size_t encode_create_match_group(uint8_t *command, size_t capacity, uint32_t table_id, uint32_t first_index,
                                 uint32_t last_index, const uint8_t mask[ethernet_match_bytes]) {
    if (table_id > 0xffffff || last_index < first_index || !mask || last_index >= (1u << ethernet_match_table_log_size))
        return 0;
    const size_t bytes = begin(command, capacity, create_flow_group_bytes, cmd_create_flow_group);
    if (!bytes) return 0;
    set_bits(command, bytes, 0x80, 8, ethernet_flow_table_type_nic_rx);
    set_bits(command, bytes, 0xA8, 24, table_id);
    set_bits(command, bytes, 0xE0, 32, first_index);
    set_bits(command, bytes, 0x120, 32, last_index);
    bool any = false;
    for (unsigned i = 0; i < ethernet_match_bytes; ++i) {
        command[64 + i] = mask[i];
        any |= mask[i] != 0;
    }
    set_bits(command, bytes, 0x1F8, 8, any ? 1 : 0); // outer headers, or nothing at all
    return bytes;
}

// Encode a flow entry of a process's match table: the value to match, and
// what to do with a frame that does (deliver to a receive interface, drop,
// tag, count). Returns the command's length, or 0.
size_t encode_set_match_entry(uint8_t *command, size_t capacity, uint32_t table_id, uint32_t group_id,
                              uint32_t flow_index, const uint8_t value[ethernet_match_bytes], uint32_t tirn,
                              const MatchAction &action) {
    if (table_id > 0xffffff || group_id > 0xffffff || !value || (!action.drop && tirn > 0xffffff) ||
        (action.tagged && action.tag > 0xffffff) || flow_index >= (1u << ethernet_match_table_log_size))
        return 0;
    // The list after the flow context: the destination when there is one,
    // then the counter, eight bytes each.
    const unsigned destinations = action.drop ? 0 : 1;
    const size_t bytes =
        begin(command, capacity, set_flow_entry_bytes + (destinations && action.counted ? 8 : 0), cmd_set_flow_entry);
    if (!bytes) return 0;
    set_bits(command, bytes, 0x80, 8, ethernet_flow_table_type_nic_rx);
    set_bits(command, bytes, 0xA8, 24, table_id);
    set_bits(command, bytes, 0x100, 32, flow_index);
    set_bits(command, bytes, 0x220, 32, group_id);
    if (action.tagged) set_bits(command, bytes, 0x248, 24, action.tag);
    set_bits(command, bytes, 0x270, 16,
             (action.drop ? ethernet_flow_action_drop : ethernet_flow_action_forward) |
                 (action.counted ? ethernet_flow_action_count : 0));
    set_bits(command, bytes, 0x288, 24, destinations);
    for (unsigned i = 0; i < ethernet_match_bytes; ++i)
        command[128 + i] = value[i];
    if (destinations) {
        set_bits(command, bytes, 0x1A00, 8, ethernet_destination_tir);
        set_bits(command, bytes, 0x1A08, 24, tirn);
    }
    if (action.counted) {
        set_bits(command, bytes, 0x2A8, 24, 1); // one counter
        set_bits(command, bytes, 0x1A00 + destinations * 0x40, 32, action.counter);
    }
    return bytes;
}

bool flow_entry_to_table(uint8_t *command, size_t bytes, uint32_t table_id) {
    if (bytes != set_flow_entry_bytes || table_id > 0xffffff) return false;
    set_bits(command, bytes, 0x1A00, 8, ethernet_destination_table);
    set_bits(command, bytes, 0x1A08, 24, table_id);
    return true;
}

size_t encode_create_flow_table(uint8_t *command, size_t capacity, unsigned log_size, unsigned level) {
    if (log_size > 16 || level > 63) return 0; // 0 gives a single-entry table
    const size_t bytes = begin(command, capacity, create_flow_table_bytes, cmd_create_flow_table);
    if (!bytes) return 0;
    set_bits(command, bytes, 0x80, 8, ethernet_flow_table_type_nic_rx);
    set_bits(command, bytes, 0xC4, 4, 0); // table_miss_action = domain default
    set_bits(command, bytes, 0xC8, 8, level);
    set_bits(command, bytes, 0xD8, 8, log_size);
    return bytes;
}

size_t encode_create_mac_group(uint8_t *command, size_t capacity, uint32_t table_id, uint16_t first_index,
                               uint16_t last_index, uint16_t ethertype_mask) {
    if (table_id > 0xffffff || last_index < first_index || last_index >= ethernet_flow_table_entries) return 0;
    const size_t bytes = begin(command, capacity, create_flow_group_bytes, cmd_create_flow_group);
    if (!bytes) return 0;
    set_bits(command, bytes, 0x80, 8, ethernet_flow_table_type_nic_rx);
    set_bits(command, bytes, 0xA8, 24, table_id);
    set_bits(command, bytes, 0xE0, 32, first_index);
    set_bits(command, bytes, 0x120, 32, last_index);
    set_bits(command, bytes, 0x1F8, 8, 1);               // match outer headers
    set_bits(command, bytes, 0x230, 16, ethertype_mask); // ethertype mask
    set_bits(command, bytes, 0x240, 32, 0xffffffff);     // dmac_47_16 mask
    set_bits(command, bytes, 0x260, 16, 0xffff);         // dmac_15_0 mask
    return bytes;
}

size_t encode_create_any_group(uint8_t *command, size_t capacity, uint32_t table_id, uint16_t first_index,
                               uint16_t last_index) {
    if (table_id > 0xffffff || last_index < first_index || last_index >= (1u << ethernet_match_table_log_size))
        return 0;
    const size_t bytes = begin(command, capacity, create_flow_group_bytes, cmd_create_flow_group);
    if (!bytes) return 0;
    set_bits(command, bytes, 0x80, 8, ethernet_flow_table_type_nic_rx);
    set_bits(command, bytes, 0xA8, 24, table_id);
    set_bits(command, bytes, 0xE0, 32, first_index);
    set_bits(command, bytes, 0x120, 32, last_index);
    return bytes; // no criteria enabled, no masks
}

size_t encode_set_flow_entry_any(uint8_t *command, size_t capacity, uint32_t table_id, uint32_t group_id,
                                 uint16_t flow_index, uint32_t tirn) {
    if (table_id > 0xffffff || group_id > 0xffffff || flow_index >= (1u << ethernet_match_table_log_size) ||
        tirn > 0xffffff)
        return 0;
    const size_t bytes = begin(command, capacity, set_flow_entry_bytes, cmd_set_flow_entry);
    if (!bytes) return 0;
    set_bits(command, bytes, 0x80, 8, ethernet_flow_table_type_nic_rx);
    set_bits(command, bytes, 0xA8, 24, table_id);
    set_bits(command, bytes, 0x100, 32, flow_index);
    set_bits(command, bytes, 0x220, 32, group_id);
    set_bits(command, bytes, 0x270, 16, ethernet_flow_action_forward);
    set_bits(command, bytes, 0x288, 24, 1); // one destination
    set_bits(command, bytes, 0x1A00, 8, ethernet_destination_tir);
    set_bits(command, bytes, 0x1A08, 24, tirn);
    return bytes;
}

size_t encode_delete_flow_entry(uint8_t *command, size_t capacity, uint32_t table_id, uint16_t flow_index) {
    if (table_id > 0xffffff) return 0;
    const size_t bytes = begin(command, capacity, 64, cmd_delete_flow_entry);
    if (!bytes) return 0;
    set_bits(command, bytes, 0x80, 8, ethernet_flow_table_type_nic_rx);
    set_bits(command, bytes, 0xA8, 24, table_id);
    set_bits(command, bytes, 0x100, 32, flow_index);
    return bytes;
}

size_t encode_destroy_flow_table(uint8_t *command, size_t capacity, uint32_t table_id) {
    if (table_id > 0xffffff) return 0;
    const size_t bytes = begin(command, capacity, 64, cmd_destroy_flow_table);
    if (!bytes) return 0;
    set_bits(command, bytes, 0x80, 8, ethernet_flow_table_type_nic_rx);
    set_bits(command, bytes, 0xA8, 24, table_id);
    return bytes;
}

size_t encode_set_flow_table_root(uint8_t *command, size_t capacity, uint32_t table_id) {
    if (table_id > 0xffffff) return 0;
    const size_t bytes = begin(command, capacity, 64, cmd_set_flow_table_root);
    if (!bytes) return 0;
    set_bits(command, bytes, 0x80, 8, ethernet_flow_table_type_nic_rx);
    set_bits(command, bytes, 0xA8, 24, table_id);
    return bytes;
}

size_t encode_create_lag_demux_table(uint8_t *command, size_t capacity, uint32_t next_table_id, unsigned level) {
    if (next_table_id > 0xffffff) return 0;
    const size_t bytes = encode_create_flow_table(command, capacity, 0, level);
    if (!bytes) return 0;
    set_bits(command, bytes, 0x30, 16, 1);              // op_mod: LAG demux
    set_bits(command, bytes, 0x108, 24, next_table_id); // lag_master_next_table_id
    return bytes;
}

size_t encode_modify_lag_demux_table(uint8_t *command, size_t capacity, uint32_t table_id, uint32_t next_table_id) {
    if (table_id > 0xffffff || next_table_id > 0xffffff) return 0;
    const size_t bytes = begin(command, capacity, 64, cmd_modify_flow_table);
    if (!bytes) return 0;
    set_bits(command, bytes, 0x70, 16, 0x8000); // modify_field_select: the next table
    set_bits(command, bytes, 0x80, 8, ethernet_flow_table_type_nic_rx);
    set_bits(command, bytes, 0xA8, 24, table_id);
    set_bits(command, bytes, 0x108, 24, next_table_id);
    return bytes;
}

size_t encode_destroy_flow_group(uint8_t *command, size_t capacity, uint32_t table_id, uint32_t group_id) {
    if (table_id > 0xffffff || group_id > 0xffffff) return 0;
    const size_t bytes = begin(command, capacity, 64, cmd_destroy_flow_group);
    if (!bytes) return 0;
    set_bits(command, bytes, 0x80, 8, ethernet_flow_table_type_nic_rx);
    set_bits(command, bytes, 0xA8, 24, table_id);
    set_bits(command, bytes, 0xC0, 32, group_id);
    return bytes;
}

bool flow_command_transmit(uint8_t *command, size_t bytes) {
    // table_type sits at the same place in every flow table command.
    if (!command || bytes < 64) return false;
    set_bits(command, bytes, 0x80, 8, ethernet_flow_table_type_nic_tx);
    return true;
}

size_t encode_create_transmit_table(uint8_t *command, size_t capacity) {
    const size_t bytes = encode_create_flow_table(command, capacity, ethernet_transmit_table_log_size, 0);
    return bytes && flow_command_transmit(command, bytes) ? bytes : 0;
}

size_t encode_create_source_queue_group(uint8_t *command, size_t capacity, uint32_t table_id) {
    if (table_id > 0xffffff) return 0;
    const size_t bytes = begin(command, capacity, create_flow_group_bytes, cmd_create_flow_group);
    if (!bytes) return 0;
    set_bits(command, bytes, 0x80, 8, ethernet_flow_table_type_nic_tx);
    set_bits(command, bytes, 0xA8, 24, table_id);
    set_bits(command, bytes, 0xE0, 32, 0);
    set_bits(command, bytes, 0x120, 32, ethernet_transmit_entries - 1);
    set_bits(command, bytes, 0x1F8, 8, 2);         // misc_parameters, and not the headers
    set_bits(command, bytes, 0x408, 24, 0xffffff); // misc_parameters.source_sqn, all of it
    return bytes;
}

size_t encode_set_source_queue_entry(uint8_t *command, size_t capacity, uint32_t table_id, uint32_t group_id,
                                     uint16_t flow_index, uint32_t sqn, uint32_t to_table) {
    if (table_id > 0xffffff || group_id > 0xffffff || flow_index >= ethernet_transmit_entries || !sqn ||
        sqn > 0xffffff || !to_table || to_table > 0xffffff || to_table == table_id)
        return 0;
    const size_t bytes = begin(command, capacity, set_flow_entry_bytes, cmd_set_flow_entry);
    if (!bytes) return 0;
    set_bits(command, bytes, 0x80, 8, ethernet_flow_table_type_nic_tx);
    set_bits(command, bytes, 0xA8, 24, table_id);
    set_bits(command, bytes, 0x100, 32, flow_index);
    set_bits(command, bytes, 0x220, 32, group_id);
    set_bits(command, bytes, 0x270, 16, ethernet_flow_action_forward);
    set_bits(command, bytes, 0x288, 24, 1);   // one destination
    set_bits(command, bytes, 0x608, 24, sqn); // misc_parameters.source_sqn
    set_bits(command, bytes, 0x1A00, 8, ethernet_destination_table);
    set_bits(command, bytes, 0x1A08, 24, to_table);
    return bytes;
}

LagCaps lag_caps(const uint8_t *general, size_t bytes) {
    LagCaps caps;
    if (!general || bytes < 0x280 / 8) return caps;
    caps.group_manager = get_bits(general, bytes, 0x1A0, 1) != 0;
    caps.tx_port_affinity = get_bits(general, bytes, 0x278, 1) != 0;
    caps.master = get_bits(general, bytes, 0x27B, 1) != 0;
    caps.ports = uint8_t(get_bits(general, bytes, 0x27C, 4));
    return caps;
}

namespace {
// lagc at `at` bits: port_select_mode, then where each port's queues send.
void put_lag(uint8_t *command, size_t bytes, unsigned at, unsigned affinity_1, unsigned affinity_2) {
    set_bits(command, bytes, at + 0x15, 3, 0); // by the queue's affinity
    set_bits(command, bytes, at + 0x34, 4, affinity_2);
    set_bits(command, bytes, at + 0x3C, 4, affinity_1);
}
bool lag_port(unsigned port) {
    return port == 1 || port == 2;
}
} // namespace

size_t encode_create_lag(uint8_t *command, size_t capacity, unsigned affinity_1, unsigned affinity_2) {
    if (!lag_port(affinity_1) || !lag_port(affinity_2)) return 0;
    const size_t bytes = begin(command, capacity, 16, cmd_create_lag);
    if (bytes) put_lag(command, bytes, 0x40, affinity_1, affinity_2);
    return bytes;
}

size_t encode_modify_lag(uint8_t *command, size_t capacity, unsigned affinity_1, unsigned affinity_2) {
    if (!lag_port(affinity_1) || !lag_port(affinity_2)) return 0;
    const size_t bytes = begin(command, capacity, 24, cmd_modify_lag);
    if (!bytes) return 0;
    set_bits(command, bytes, 0x60, 32, 1); // field_select: the two affinities
    put_lag(command, bytes, 0x80, affinity_1, affinity_2);
    return bytes;
}

size_t encode_query_lag(uint8_t *command, size_t capacity) {
    return begin(command, capacity, 16, cmd_query_lag);
}
size_t encode_destroy_lag(uint8_t *command, size_t capacity) {
    return begin(command, capacity, 16, cmd_destroy_lag);
}

bool decode_query_lag(const uint8_t *reply, size_t bytes, LagState &state) {
    state = LagState();
    if (!reply || bytes < 16) return false;
    state.shared_switch = get_bits(reply, bytes, 0x40, 1) != 0;
    state.port_select_mode = uint8_t(get_bits(reply, bytes, 0x55, 3));
    state.state = uint8_t(get_bits(reply, bytes, 0x5D, 3));
    state.active_port = uint8_t(get_bits(reply, bytes, 0x68, 8));
    state.affinity_2 = uint8_t(get_bits(reply, bytes, 0x74, 4));
    state.affinity_1 = uint8_t(get_bits(reply, bytes, 0x7C, 4));
    return true;
}

size_t encode_set_mac_entry(uint8_t *command, size_t capacity, uint32_t table_id, uint32_t group_id,
                            uint16_t flow_index, const uint8_t mac[6], uint32_t tirn) {
    return set_flow_entry(command, capacity, table_id, group_id, flow_index, mac, ethernet_steering_ethertype, tirn,
                          true);
}

size_t encode_set_flow_entry(uint8_t *command, size_t capacity, uint32_t table_id, uint32_t group_id,
                             uint16_t flow_index, const uint8_t mac[6], uint16_t ethertype, uint32_t tirn) {
    return set_flow_entry(command, capacity, table_id, group_id, flow_index, mac, ethertype, tirn, false);
}

size_t encode_create_ip_proto_group(uint8_t *command, size_t capacity, uint32_t table_id, uint16_t first_index,
                                    uint16_t last_index, uint8_t ip_protocol) {
    const size_t bytes = encode_create_mac_group(command, capacity, table_id, first_index, last_index, 0xffff);
    if (!bytes) return 0;
    // Layer 2/3/4 match masks, in the criteria half of the command: the IP
    // protocol is a full byte and frag is the single "is a fragment" bit.
    set_bits(command, bytes, 0x280, 8, 0xff); // ip_protocol mask
    set_bits(command, bytes, 0x292, 1, 0x1);  // frag mask
    (void)ip_protocol;                        // the value lives in the entry
    return bytes;
}

size_t encode_set_flow_entry_ip_proto(uint8_t *command, size_t capacity, uint32_t table_id, uint32_t group_id,
                                      uint16_t flow_index, const uint8_t mac[6], uint16_t ethertype,
                                      uint8_t ip_protocol, uint32_t tirn) {
    const size_t bytes = set_flow_entry(command, capacity, table_id, group_id, flow_index, mac, ethertype, tirn, true);
    if (!bytes) return 0;
    // ip_protocol is at layer 2/3/4 offset 0x80 of the value half, and frag is
    // left zero so only an unfragmented frame matches this rule.
    set_bits(command, bytes, 0x480, 8, ip_protocol);
    set_bits(command, bytes, 0x492, 1, 0);
    return bytes;
}

size_t encode_create_tcp_flow_group(uint8_t *command, size_t capacity, uint32_t table_id, uint16_t first_index,
                                    uint16_t last_index) {
    const size_t bytes = encode_create_ip_proto_group(command, capacity, table_id, first_index, last_index, 6);
    if (!bytes) return 0;
    // Layer 2/3/4 offsets are byte 0x14 tcp_sport, 0x16 tcp_dport, then the
    // IPv4 unions at 0x20/0x30 whose address sits 0x60 bits in (ipv4_layout),
    // so masks use 0x2a0, 0x2b0, 0x360 and 0x3e0 (bits). All are full-width;
    // values live in the entry, which makes the group match one exact
    // five-tuple.
    set_bits(command, bytes, 0x2a0, 16, 0xffff);     // tcp_sport mask
    set_bits(command, bytes, 0x2b0, 16, 0xffff);     // tcp_dport mask
    set_bits(command, bytes, 0x360, 32, 0xffffffff); // src IPv4 mask
    set_bits(command, bytes, 0x3e0, 32, 0xffffffff); // dst IPv4 mask
    return bytes;
}

size_t encode_set_flow_entry_tcp_flow(uint8_t *command, size_t capacity, uint32_t table_id, uint32_t group_id,
                                      uint16_t flow_index, const uint8_t mac[6], uint16_t ethertype,
                                      uint32_t source_ipv4, uint32_t destination_ipv4, uint16_t source_port,
                                      uint16_t destination_port, uint32_t tirn) {
    const size_t bytes =
        encode_set_flow_entry_ip_proto(command, capacity, table_id, group_id, flow_index, mac, ethertype, 6, tirn);
    if (!bytes) return 0;
    set_bits(command, bytes, 0x4a0, 16, source_port);      // tcp_sport value
    set_bits(command, bytes, 0x4b0, 16, destination_port); // tcp_dport value
    set_bits(command, bytes, 0x560, 32, source_ipv4);      // src IPv4 value
    set_bits(command, bytes, 0x5e0, 32, destination_ipv4); // dst IPv4 value
    return bytes;
}

bool encode_send_frame(uint8_t wqe[ethernet_wqe_bytes], uint32_t sqn, uint16_t wqe_index, uint32_t lkey,
                       uint64_t data_dma, const uint8_t *frame, uint16_t bytes) {
    // An ordinary frame asks for nothing, so both encoders produce the same
    // bytes. Keeping one implementation means the golden WQE cannot drift.
    return encode_send_frame_offload(wqe, sqn, wqe_index, lkey, data_dma, EthernetTxMetadata{}, frame, bytes);
}

bool encode_send_frame_offload(uint8_t wqe[ethernet_wqe_bytes], uint32_t sqn, uint16_t wqe_index, uint32_t lkey,
                               uint64_t data_dma, const EthernetTxMetadata &metadata, const uint8_t *frame,
                               uint16_t bytes) {
    if (!wqe || !frame || !sqn || sqn > 0xffffff || !lkey || !data_dma || bytes <= ethernet_l2_header_bytes ||
        bytes > ethernet_test_max_frame + ethernet_vlan_tag_bytes)
        return false;
    EthernetTxMetadata request = metadata;
    if (request.invalid || request.flags || request.mss || request.family || request.protocol) {
        if (!ethernet_tx_metadata_prepare(frame, bytes, request)) return false;
        // Segmentation is not encoded yet: the control segment, header inline
        // layout and multi-WQEBB reservation are stage 3. Refusing keeps an
        // unsegmentable request off the wire instead of sending it whole.
        if (request.flags & ethernet_tx_lso) return false;
    }
    memset(wqe, 0, ethernet_wqe_bytes);
    const uint32_t ds = 4;                                  // ctrl + eth + inline header slot + one data segment
    write_be32(wqe + 0, (uint32_t(wqe_index) << 8) | 0x0a); // SEND
    write_be32(wqe + 4, (sqn << 8) | ds);
    wqe[11] = 0x08; // completion requested
    // eth segment: inline_hdr.sz is the number of inline L2 bytes (14).
    // The L3 and L4 headers stay in the data segment; with a checksum request
    // the hardware parses them from there and writes the finished value into
    // the L4 header before the frame leaves the port.
    put16(wqe + 28, ethernet_inline_size);
    wqe[30] = frame[0];
    wqe[31] = frame[1];
    memcpy(wqe + 32, frame + 2, ethernet_l2_header_bytes - 2);
    if (request.flags & ethernet_tx_csum_l3) wqe[20] |= eth_wqe_csum_l3;
    if (request.flags & ethernet_tx_csum_l4) wqe[20] |= eth_wqe_csum_l4;
    // data segment covers the rest of the frame
    write_be32(wqe + 48, uint32_t(bytes) - ethernet_l2_header_bytes);
    write_be32(wqe + 52, lkey);
    write_be64(wqe + 56, data_dma);
    return true;
}

bool ethernet_lso_segments(const EthernetTxMetadata &metadata, const uint8_t *frame, uint16_t bytes, uint16_t &mss,
                           uint16_t &payload, uint16_t &blocks) {
    mss = payload = blocks = 0;
    if (!(metadata.flags & ethernet_tx_lso) || !metadata.mss) return false;
    EthernetTxMetadata prepared = metadata;
    if (!ethernet_tx_metadata_prepare(frame, bytes, prepared)) return false;
    if (prepared.protocol != 6) return false;
    const uint32_t header = uint32_t(prepared.l2) + prepared.l3 + prepared.l4;
    if (header >= bytes) return false;
    if (prepared.l4_length < prepared.l4) return false;
    const uint32_t tcp_payload = uint32_t(prepared.l4_length) - prepared.l4;
    if (tcp_payload <= prepared.mss) return false;
    const uint32_t ds = 3 + (header - 2 + 15) / 16;
    if (ds > 63) return false;
    const uint32_t shape = (ds + 3) / 4;
    if (shape > ethernet_lso_max_blocks) return false;
    mss = prepared.mss;
    payload = uint16_t(tcp_payload);
    blocks = uint16_t(shape);
    return true;
}

bool ethernet_lso_within_mtu(const EthernetTxMetadata &metadata, uint32_t flattened_length, uint32_t wire_limit) {
    if (!(metadata.flags & ethernet_tx_lso) || !metadata.mss) return true;
    if (metadata.l4_length < metadata.l4) return false;
    const uint32_t tcp_payload = uint32_t(metadata.l4_length) - metadata.l4;
    if (tcp_payload <= metadata.mss) return flattened_length <= wire_limit;
    const uint64_t header = uint64_t(metadata.l2) + metadata.l3 + metadata.l4;
    return header + metadata.mss <= wire_limit;
}

// Encode a send request for a TCP segment the card is to cut into MSS-sized
// packets: the headers go inline, the payload by address. `blocks` is how
// many 64-byte blocks of the send queue it takes.
bool encode_lso_frame(uint8_t *wqe, size_t capacity, uint32_t sqn, uint16_t start_block, uint32_t lkey,
                      uint64_t frame_dma, const EthernetTxMetadata &metadata, const uint8_t *frame, uint16_t bytes,
                      uint16_t &blocks) {
    blocks = 0;
    // `start_block` is the work-element counter hardware reports, not the ring
    // block, so only the u16 range matters here.
    if (!wqe || !frame || !sqn || sqn > 0xffffff || !lkey || !frame_dma) return false;
    EthernetTxMetadata request = metadata;
    if (!ethernet_tx_metadata_prepare(frame, bytes, request)) return false;
    if (!(request.flags & ethernet_tx_lso) || !request.mss || request.protocol != 6) return false;
    const uint32_t header = uint32_t(request.l2) + request.l3 + request.l4;
    if (request.l4_length < request.l4) return false;
    // The checked TCP payload is the segment length; link padding beyond the
    // IP length is not part of the frame the hardware should send.
    const uint32_t tcp_payload = uint32_t(request.l4_length) - request.l4;
    if (!tcp_payload || uint32_t(header) + tcp_payload > bytes) return false;
    // Segmentation only describes more than one segment.
    if (tcp_payload <= request.mss) return false;
    // ctrl + Ethernet segments, then the header bytes that do not fit in the
    // Ethernet segment's own two-byte inline start, then one data segment.
    const uint32_t ds = 3 + (header - 2 + 15) / 16;
    if (ds > 63) return false;
    const uint32_t needed = ds * 16;
    if (capacity < needed) return false;
    blocks = uint16_t((ds + 3) / 4);
    if (blocks > ethernet_lso_max_blocks) return false;
    memset(wqe, 0, needed);
    write_be32(wqe + 0, (uint32_t(start_block) << 8) | 0x0e); // LSO
    write_be32(wqe + 4, (sqn << 8) | ds);
    wqe[11] = 0x08; // completion requested
    // Ethernet segment: the checksum completion is per segment, the MSS and
    // the whole L2-L4 header travel inline with the work element.
    if (request.flags & ethernet_tx_csum_l3) wqe[20] |= eth_wqe_csum_l3;
    if (request.flags & ethernet_tx_csum_l4) wqe[20] |= eth_wqe_csum_l4;
    put16(wqe + 22, request.mss);
    put16(wqe + 28, uint16_t(header));
    wqe[30] = frame[0];
    wqe[31] = frame[1];
    if (header > 2) memcpy(wqe + 32, frame + 2, header - 2);
    // One payload segment covering everything after the header.
    const uint32_t data = (ds - 1) * 16;
    write_be32(wqe + data + 0, tcp_payload);
    write_be32(wqe + data + 4, lkey);
    write_be64(wqe + data + 8, frame_dma + header);
    return true;
}

uint32_t ethernet_gather_pieces_now = ethernet_gather_pieces;
uint32_t ethernet_gather_single_now = ethernet_gather_single_min;

bool ethernet_lso_gather_shape(const EthernetTxMetadata &metadata, const uint8_t *headers, uint16_t headers_bytes,
                               uint16_t bytes, unsigned count, uint16_t &blocks, uint16_t &header, uint32_t &payload) {
    blocks = header = 0;
    payload = 0;
    const uint32_t most = __atomic_load_n(&ethernet_gather_pieces_now, __ATOMIC_RELAXED);
    const uint32_t single = __atomic_load_n(&ethernet_gather_single_now, __ATOMIC_RELAXED);
    if (!headers || !count || count > most || count > ethernet_gather_pieces) return false;
    if (headers_bytes < (bytes < ethernet_gather_header_bytes ? bytes : ethernet_gather_header_bytes)) return false;
    EthernetTxMetadata request = metadata;
    if (!ethernet_tx_metadata_prepare(headers, bytes, request)) return false;
    if (!(request.flags & ethernet_tx_lso) || !request.mss || request.protocol != 6) return false;
    const uint32_t inline_bytes = uint32_t(request.l2) + request.l3 + request.l4;
    if (inline_bytes > headers_bytes || request.l4_length < request.l4) return false;
    const uint32_t tcp_payload = uint32_t(request.l4_length) - request.l4;
    if (!tcp_payload || inline_bytes + tcp_payload > bytes) return false;
    // One segment or less is not segmentation: it goes as an ordinary send
    // with the same pieces, if it is long enough for that to be cheaper
    // than copying it (the last, short frame of every large write is one).
    if (tcp_payload <= request.mss && (!single || tcp_payload < single || bytes > ethernet_frame_limit)) return false;
    // ctrl and Ethernet segments, the header bytes past the Ethernet
    // segment's own two, then one data segment a piece.
    const uint32_t ds = 2 + (inline_bytes - 2 + 15) / 16 + count;
    const uint32_t need = (ds + 3) / 4;
    if (ds > 63 || need > ethernet_gather_max_blocks) return false;
    blocks = uint16_t(need);
    header = uint16_t(inline_bytes);
    payload = tcp_payload;
    return true;
}

bool encode_lso_gather(uint8_t *wqe, size_t capacity, uint32_t sqn, uint16_t start_block, uint32_t lkey,
                       const EthernetTxMetadata &metadata, const uint8_t *headers, uint16_t headers_bytes,
                       uint16_t bytes, const EthernetTxPiece *pieces, unsigned count, uint16_t &blocks) {
    blocks = 0;
    if (!wqe || !pieces || !sqn || sqn > 0xffffff || !lkey) return false;
    uint16_t shape = 0, header = 0;
    uint32_t payload = 0;
    if (!ethernet_lso_gather_shape(metadata, headers, headers_bytes, bytes, count, shape, header, payload))
        return false;
    uint64_t total = 0;
    for (unsigned i = 0; i < count; ++i) {
        if (!pieces[i].dma || !pieces[i].bytes || pieces[i].dma > UINT64_MAX - pieces[i].bytes) return false;
        total += pieces[i].bytes;
    }
    if (total != payload) return false;
    EthernetTxMetadata request = metadata;
    if (!ethernet_tx_metadata_prepare(headers, bytes, request)) return false;
    const uint32_t ds = 2 + (uint32_t(header) - 2 + 15) / 16 + count;
    const uint32_t needed = ds * 16;
    if (capacity < size_t(shape) * ethernet_wqe_bytes) return false;
    memset(wqe, 0, size_t(shape) * ethernet_wqe_bytes);
    // An ordinary send when the payload is one segment or less, with no
    // segment size; the checksums are completed by the card either way.
    const bool single = payload <= request.mss;
    write_be32(wqe + 0, (uint32_t(start_block) << 8) | (single ? 0x0a : 0x0e)); // SEND or LSO
    write_be32(wqe + 4, (sqn << 8) | ds);
    wqe[11] = 0x08; // completion requested
    if (request.flags & ethernet_tx_csum_l3) wqe[20] |= eth_wqe_csum_l3;
    if (request.flags & ethernet_tx_csum_l4) wqe[20] |= eth_wqe_csum_l4;
    if (!single) put16(wqe + 22, request.mss);
    put16(wqe + 28, header);
    wqe[30] = headers[0];
    wqe[31] = headers[1];
    memcpy(wqe + 32, headers + 2, header - 2);
    uint8_t *data = wqe + needed - size_t(count) * 16;
    for (unsigned i = 0; i < count; ++i, data += 16) {
        write_be32(data + 0, pieces[i].bytes);
        write_be32(data + 4, lkey);
        write_be64(data + 8, pieces[i].dma);
    }
    blocks = shape;
    return true;
}

size_t kernel_page_list(uint64_t dma, uint64_t length, uint64_t *pages, size_t capacity) {
    if (!pages || !length || (dma & 0xfff) || (length & 0xfff)) return 0;
    const uint64_t count = length >> 12;
    if (count > capacity) return 0;
    for (uint64_t index = 0; index < count; ++index)
        pages[index] = dma + (index << 12);
    return size_t(count);
}

void encode_receive_wqe(uint8_t wqe[ethernet_rx_stride], uint32_t lkey, uint64_t buffer_dma, uint32_t bytes) {
    if (!wqe) return;
    memset(wqe, 0, ethernet_rx_stride);
    if (!lkey || !buffer_dma || !bytes || (bytes & ethernet_rx_start_padding) || (buffer_dma & 0xfff)) return;
    write_be32(wqe + 0, bytes | ethernet_rx_start_padding);
    write_be32(wqe + 4, lkey);
    write_be64(wqe + 8, buffer_dma);
}

void send_doorbell(const uint8_t wqe[ethernet_wqe_bytes], uint8_t doorbell[8]) {
    if (!wqe || !doorbell) return;
    memcpy(doorbell, wqe, 8);
}

EthernetRxChecksum EthernetCompletion::checksum() const {
    // Only a successful, ordinary, untunnelled and unfragmented receive that
    // positively validated both headers may claim a checksum. Anything else
    // leaves the frame to the stack unchanged.
    if (!receive || error || tunnelled) return EthernetRxChecksum::none;
    const uint8_t l3 = uint8_t((rx_type >> 2) & 0x03);
    const uint8_t l4 = uint8_t((rx_type >> 4) & 0x07);
    if (rx_type & 0x80) return EthernetRxChecksum::none; // fragmented
    const bool l3_ok = (rx_ok & 0x02) != 0;
    const bool l4_ok = (rx_ok & 0x04) != 0;
    if (!l3_ok || !l4_ok) return EthernetRxChecksum::none;
    // L4 types 1, 3 and 4 are the TCP variants; 2 is UDP. 0 and 5..7 are not
    // described here and make no claim.
    if (l4 != 1 && l4 != 2 && l4 != 3 && l4 != 4) return EthernetRxChecksum::none;
    if (l3 == 2) return EthernetRxChecksum::ipv4;
    if (l3 == 1) return EthernetRxChecksum::ipv6;
    return EthernetRxChecksum::none;
}

bool decode_ethernet_cqe(const uint8_t *cqe, uint32_t consumer, unsigned log_entries, EthernetCompletion &completion) {
    if (!cqe || log_entries < 1 || log_entries > 16) return false;
    const uint8_t op_own = cqe[63];
    const uint8_t opcode = uint8_t(op_own >> 4);
    const unsigned phase = (consumer >> log_entries) & 1;
    if (opcode == 15 || (op_own & 1) != phase) return false;
    // Only these two success opcodes are valid for our queues. Error and
    // unknown control opcodes stay consumable but never report success.
    const bool error = opcode != ethernet_cqe_req && opcode != ethernet_cqe_resp_send;
    completion.qpn = read_be32(cqe + 0x38) & 0xffffff;
    completion.bytes = read_be32(cqe + 0x2C);
    completion.wqe_counter = uint16_t(read_be32(cqe + 0x3C) >> 16);
    completion.opcode = opcode;
    completion.receive = opcode == ethernet_cqe_resp_send;
    completion.error = error;
    completion.rx_ok = cqe[28];
    completion.rx_type = cqe[29];
    completion.tunnelled = (cqe[0] & 0x01) != 0;
    completion.vlan = (cqe[29] & 0x01) != 0;
    completion.vlan_tci = uint16_t((uint16_t(cqe[30]) << 8) | cqe[31]);
    // Aggregate metadata. srqn's high byte is the merged segment count, and
    // bytes 4..11 carry the last segment's TCP PSH, TTL, window and ACK.
    completion.lro_num_seg = cqe[32];
    completion.lro_abort = uint8_t((cqe[4] >> 4) & 0x03);
    completion.lro_timestamp_valid = (cqe[4] & 0x80) != 0;
    completion.tcp_psh = (cqe[4] & 0x40) != 0;
    completion.min_ttl = cqe[5];
    completion.tcp_window = uint16_t((uint16_t(cqe[6]) << 8) | cqe[7]);
    completion.tcp_ack = read_be32(cqe + 8);
    return true;
}

bool ethernet_cqe_block_begin(EthernetCqeBlock &block, const uint8_t *title, const uint8_t *next_slot, uint32_t limit,
                              EthernetCqeMiniFormat format) {
    block.left = 0;
    if (!title || !next_slot) return false;
    const uint32_t count = read_be32(title + 0x2C);
    if (count < 2 || count > limit) return false;
    memcpy(block.title, title, 64);
    memcpy(block.minis, next_slot, 64);
    block.wqe_counter = uint16_t(read_be32(title + 0x3C) >> 16);
    block.mini_index = 0;
    block.format = format;
    block.first = true;
    block.left = count;
    return true;
}

// One packet's completion from the title and the current mini-entry.
static void ethernet_cqe_expand(EthernetCqeBlock &block, bool title_hash, uint32_t consumer, unsigned log_entries,
                                uint8_t *out) {
    const uint8_t *mini = block.minis + size_t(block.mini_index) * 8;
    memcpy(out, block.title, 64);
    if (block.format == EthernetCqeMiniFormat::hash) {
        memcpy(out + 12, mini, 4); // receive hash result
    } else {
        out[20] = mini[0];
        out[21] = mini[1]; // checksum
        // The title's hash belongs to its own packet alone.
        if (!title_hash) memset(out + 12, 0, 5); // hash result and type
    }
    memcpy(out + 0x2C, mini + 4, 4);           // byte count
    out[60] = uint8_t(block.wqe_counter >> 8); // receive counter, one per packet
    out[61] = uint8_t(block.wqe_counter);
    out[63] = uint8_t((block.title[63] & 0xf0) | ((consumer >> log_entries) & 1));
    ++block.wqe_counter;
    ++block.mini_index;
    --block.left;
}

void ethernet_cqe_block_next(EthernetCqeBlock &block, const uint8_t *slot, uint32_t consumer, unsigned log_entries,
                             uint8_t *out) {
    if (block.mini_index == ethernet_cqe_mini_per_slot) {
        memcpy(block.minis, slot, 64);
        block.mini_index = 0;
    }
    const bool first = block.first;
    block.first = false;
    ethernet_cqe_expand(block, first, consumer, log_entries, out);
}

bool ethernet_cqe_enhanced_begin(EthernetCqeBlock &block, const uint8_t *title, const uint8_t *slot, uint32_t limit,
                                 EthernetCqeMiniFormat format) {
    block.left = 0;
    block.title_behind = false;
    if (!slot) return false;
    if (title) {
        // A title is an ordinary completion; an array is never one.
        if (ethernet_cqe_compressed(title[63])) return false;
        memcpy(block.title, title, 64);
        block.wqe_counter = uint16_t((read_be32(title + 0x3C) >> 16) + 1);
        block.titled = true;
    }
    if (!block.titled) return false;
    const uint32_t count = uint32_t(slot[63] >> 4) + 1;
    if (count > ethernet_cqe_enhanced_mini_limit || count > limit) return false;
    memcpy(block.minis, slot, 64);
    block.mini_index = 0;
    block.format = format;
    block.first = false;
    block.left = count;
    return true;
}

void ethernet_cqe_enhanced_next(EthernetCqeBlock &block, uint32_t consumer, unsigned log_entries, uint8_t *out) {
    ethernet_cqe_expand(block, false, consumer, log_entries, out);
}

bool EthernetTxQueue::within(uint32_t index) const {
    if (index >= ethernet_tx_queue_slots) return false;
    return ((index + ethernet_tx_queue_slots - head_) % ethernet_tx_queue_slots) < count_;
}

void EthernetTxQueue::absorb() {
    // Extend the contiguous resolved prefix; publishes may land out of order.
    while (ready_ < count_ && resolved_[(head_ + ready_) % ethernet_tx_queue_slots])
        ++ready_;
}

bool EthernetTxQueue::reserve(uint32_t &index) {
    return reserve(index, ethernet_frame_limit);
}

bool EthernetTxQueue::take_slot(bool super, uint8_t &pool_slot) {
    pool_slot = 0;
    if (!super) return true; // ordinary storage lives in the descriptor
    for (uint32_t slot = 0; slot < ethernet_tx_super_slots; ++slot) {
        if (!(super_free_ & (1u << slot))) {
            super_free_ |= 1u << slot;
            pool_slot = uint8_t(slot);
            return true;
        }
    }
    return false;
}

void EthernetTxQueue::release_slot(uint32_t index) {
    if (!super_[index]) return;
    super_free_ &= ~(1u << super_slot_[index]);
    super_[index] = 0;
}

bool EthernetTxQueue::reserve(uint32_t &index, uint32_t bytes) {
    return reserve_exact(index, bytes) == ReserveResult::ok;
}

EthernetTxQueue::ReserveResult EthernetTxQueue::reserve_exact(uint32_t &index, uint32_t bytes) {
    if (!bytes || bytes > ethernet_superpacket_limit) return ReserveResult::inconsistent;
    if (count_ >= ethernet_tx_queue_slots) return ReserveResult::descriptor_full;
    // A descriptor still owned by an older frame is a programming error, not
    // storage to reuse: the ring position only advances when the head is
    // retired.
    const uint32_t next = (head_ + count_) % ethernet_tx_queue_slots;
    if (resolved_[next] || lengths_[next]) return ReserveResult::inconsistent;
    const bool super = bytes > ethernet_frame_limit;
    uint8_t pool_slot = 0;
    if (!take_slot(super, pool_slot)) return ReserveResult::super_full;
    super_[next] = super ? 1 : 0;
    super_slot_[next] = pool_slot;
    resolved_[next] = false;
    lengths_[next] = 0;
    // A reused slot must never inherit the previous frame's request: a frame
    // that carries no offload has to be described as such.
    metadata_[next] = EthernetTxMetadata{};
    ++count_;
    index = next; // only a successful reservation writes the caller's index
    return ReserveResult::ok;
}

bool EthernetTxQueue::room_for(uint32_t bytes) const {
    if (!bytes || bytes > ethernet_superpacket_limit || count_ >= ethernet_tx_queue_slots) return false;
    const uint32_t next = (head_ + count_) % ethernet_tx_queue_slots;
    if (resolved_[next] || lengths_[next]) return false;
    if (bytes <= ethernet_frame_limit) return true;
    return super_free_ != (ethernet_tx_super_slots == 32 ? ~0u : (1u << ethernet_tx_super_slots) - 1);
}

uint8_t *EthernetTxQueue::slot(uint32_t index) {
    if (index >= ethernet_tx_queue_slots) return nullptr;
    return super_[index] ? super_frames_[super_slot_[index]] : frames_[index];
}

uint32_t EthernetTxQueue::slot_capacity(uint32_t index) const {
    if (index >= ethernet_tx_queue_slots) return 0;
    return super_[index] ? ethernet_superpacket_limit : ethernet_frame_limit;
}

bool EthernetTxQueue::publish(uint32_t index, uint16_t bytes) {
    return publish(index, bytes, EthernetTxMetadata{});
}

bool EthernetTxQueue::publish(uint32_t index, uint16_t bytes, const EthernetTxMetadata &metadata) {
    // A cleared FIFO, a stale reservation or an already resolved slot is
    // refused rather than written.
    if (!within(index) || resolved_[index] || !bytes || bytes > slot_capacity(index)) return false;
    lengths_[index] = bytes;
    metadata_[index] = metadata;
    resolved_[index] = true;
    absorb();
    return true;
}

void EthernetTxQueue::cancel(uint32_t index) {
    // Resolving twice would desynchronize the resolved count from the ring.
    if (!within(index) || resolved_[index]) return;
    const uint32_t tail = (head_ + count_ - 1) % ethernet_tx_queue_slots;
    if (index == tail) {
        // The most recent reservation: reclaim it so a refused frame consumes
        // no slot at all.
        lengths_[index] = 0;
        resolved_[index] = false;
        release_slot(index);
        --count_;
        absorb();
        return;
    }
    // A later reservation already exists. Resolve this one with a zero length:
    // the consumer discards it in order, so a failed read never leaves a hole
    // or blocks the frames behind it.
    lengths_[index] = 0;
    resolved_[index] = true;
    absorb();
}

EthernetTxQueue::Result EthernetTxQueue::push(const EthernetFrameSource &source, uint16_t &bytes) {
    bytes = 0;
    if (!source.length || source.length > ethernet_superpacket_limit) return Result::refused;
    uint32_t index = 0;
    // Wire size selects flattening; actual source length selects storage and
    // the real destination bound.
    const bool oversized = source.length > ethernet_max_wire_frame;
    // Beyond one frame it is a segmented send, or a full frame with a VLAN tag.
    if (oversized && !(source.metadata.flags & ethernet_tx_lso) &&
        !ethernet_frame_vlan_fits(source, ethernet_max_wire_frame))
        return Result::refused;
    if (reserve_exact(index, source.length) != ReserveResult::ok) return Result::full;
    const uint32_t capacity = slot_capacity(index);
    uint16_t length = 0;
    EthernetTxMetadata metadata = source.metadata;
    const EthernetFrameResult flattened = oversized
                                              ? ethernet_flatten_superpacket(slot(index), capacity, source, length)
                                              : ethernet_flatten_frame(slot(index), capacity, source, length);
    if (flattened != EthernetFrameResult::ok) {
        cancel(index);
        return Result::refused;
    }
    if (metadata.invalid || metadata.flags || metadata.mss || metadata.family || metadata.protocol) {
        // The request has to describe the bytes we just copied. A request the
        // encoder cannot honor, or one that asks for segmentation there is no
        // encoder for yet, is refused before publication.
        if (!ethernet_tx_metadata_prepare(slot(index), length, metadata)) {
            cancel(index);
            return Result::refused;
        }
        if (!ethernet_lso_within_mtu(metadata, length,
                                     cx5::ethernet_max_wire_frame +
                                         (metadata.l2 > ethernet_l2_header_bytes ? ethernet_vlan_tag_bytes : 0))) {
            cancel(index);
            return Result::refused;
        }
    }
    if (!publish(index, length, metadata)) {
        cancel(index);
        return Result::refused;
    }
    bytes = length;
    return Result::ok;
}

const uint8_t *EthernetTxQueue::head(uint16_t &bytes) {
    while (ready_) {
        if (lengths_[head_]) {
            bytes = lengths_[head_];
            return slot(head_);
        }
        drop_head(); // cancelled: never delivered, never blocks the queue
    }
    bytes = 0;
    return nullptr;
}

const EthernetTxMetadata &EthernetTxQueue::head_metadata() const {
    return metadata_[head_];
}

void EthernetTxQueue::pop() {
    if (!ready_) return;
    lengths_[head_] = 0;
    resolved_[head_] = false;
    drop_head();
}

void EthernetTxQueue::drop_head() {
    if (!count_ || !ready_) return;
    metadata_[head_] = EthernetTxMetadata{};
    lengths_[head_] = 0;
    resolved_[head_] = false;
    release_slot(head_);
    head_ = (head_ + 1) % ethernet_tx_queue_slots;
    --count_;
    --ready_;
    absorb();
}

void EthernetTxQueue::clear() {
    for (auto &length : lengths_)
        length = 0;
    for (auto &resolved : resolved_)
        resolved = false;
    for (auto &metadata : metadata_)
        metadata = EthernetTxMetadata{};
    for (auto &super : super_)
        super = 0;
    super_free_ = 0;
    head_ = count_ = ready_ = 0;
}

bool EthernetRxRing::push(const uint8_t *frame, uint16_t bytes, EthernetRxChecksum checksum, uint8_t queue,
                          uint8_t segments) {
    const uint32_t vlan = pending_vlan_;
    pending_vlan_ = 0;
    if (stage_active_) return false;
    if (!frame || bytes < ethernet_min_wire_frame || bytes > ethernet_rx_frame_limit ||
        count_ >= ethernet_rx_ready_slots)
        return false;
    const uint32_t tail = (head_ + count_) % ethernet_rx_ready_slots;
    memcpy(bytes_at(tail), frame, bytes);
    lengths_[tail] = bytes;
    checksums_[tail] = checksum;
    queues_[tail] = queue;
    segments_[tail] = segments;
    vlans_[tail] = vlan;
    stamps_[tail] = ++stage_sequence_;
    ++count_;
    return true;
}

void EthernetRxRing::discard(uint32_t *dropped, unsigned queues) {
    if (dropped && queues) {
        for (uint32_t index = 0; index < count_; ++index) {
            const uint32_t slot = (head_ + index) % ethernet_rx_ready_slots;
            ++dropped[queues_[slot] < queues ? queues_[slot] : 0];
        }
    }
    clear();
}

bool EthernetRxRing::peek(View &view) const {
    if (!count_) {
        view = View{};
        return false;
    }
    view.data = bytes_at(head_);
    view.bytes = lengths_[head_];
    view.checksum = checksums_[head_];
    view.segments = segments_[head_];
    view.queue = queues_[head_];
    view.vlan = vlans_[head_];
    return true;
}

bool EthernetRxRing::peek_offset(View &view, uint32_t offset, uint64_t &token) const {
    token = 0;
    if (offset >= count_) {
        view = View{};
        return false;
    }
    const uint32_t slot = (head_ + offset) % ethernet_rx_ready_slots;
    view.data = bytes_at(slot);
    view.bytes = lengths_[slot];
    view.checksum = checksums_[slot];
    view.segments = segments_[slot];
    view.queue = queues_[slot];
    view.vlan = vlans_[slot];
    token = stamps_[slot];
    return true;
}
bool EthernetRxRing::begin_stage(StageToken &token, uint8_t *&frame) {
    if (stage_active_ || count_ >= ethernet_rx_ready_slots) return false;
    const uint32_t tail = (head_ + count_) % ethernet_rx_ready_slots;
    ++stage_generation_;
    stage_active_ = true;
    stage_reserved_slot_ = tail;
    token.ring = this;
    token.slot = tail;
    token.generation = stage_generation_;
    frame = bytes_at(tail);
    return true;
}

bool EthernetRxRing::commit_stage(StageToken &token, uint16_t bytes, EthernetRxChecksum checksum, uint8_t queue,
                                  uint8_t segments) {
    const uint32_t vlan = pending_vlan_;
    pending_vlan_ = 0;
    if (token.ring != this || !stage_active_ || token.generation != stage_generation_ ||
        token.slot != stage_reserved_slot_ || count_ >= ethernet_rx_ready_slots)
        return false;
    const uint32_t tail = (head_ + count_) % ethernet_rx_ready_slots;
    if (tail != stage_reserved_slot_) return false;
    if (bytes < ethernet_min_wire_frame || bytes > ethernet_rx_frame_limit) return false;
    lengths_[tail] = bytes;
    checksums_[tail] = checksum;
    queues_[tail] = queue;
    segments_[tail] = segments;
    vlans_[tail] = vlan;
    stamps_[tail] = ++stage_sequence_;
    ++count_;
    stage_active_ = false;
    token = StageToken{};
    return true;
}

void EthernetRxRing::cancel_stage(StageToken &token) {
    if (stage_active_ && token.ring == this && token.slot == stage_reserved_slot_ &&
        token.generation == stage_generation_)
        stage_active_ = false;
    token = StageToken{};
}
void EthernetRxRing::retire() {
    stage_active_ = false;
    if (!count_) return;
    checksums_[head_] = EthernetRxChecksum::none;
    segments_[head_] = 0;
    lengths_[head_] = 0;
    head_ = (head_ + 1) % ethernet_rx_ready_slots;
    --count_;
}
bool EthernetRxRing::take(uint8_t *frame, size_t capacity, uint16_t &bytes, EthernetRxChecksum *checksum,
                          uint8_t *segments, uint8_t *queue) {
    bytes = 0;
    if (!frame || !count_ || capacity < lengths_[head_]) return false;
    stage_active_ = false;
    bytes = lengths_[head_];
    memcpy(frame, bytes_at(head_), bytes);
    if (checksum) *checksum = checksums_[head_];
    if (segments) *segments = segments_[head_];
    if (queue) *queue = queues_[head_];
    checksums_[head_] = EthernetRxChecksum::none;
    segments_[head_] = 0;
    lengths_[head_] = 0;
    head_ = (head_ + 1) % ethernet_rx_ready_slots;
    --count_;
    return true;
}

namespace {
struct PacketSource {
    const EthernetPacketOps *ops;
    void *packet;
    bool kept = false;
};
size_t packet_source_pieces(void *context, uint64_t offset, uint32_t length, EthernetTxPiece *out, size_t capacity) {
    const auto *source = static_cast<const PacketSource *>(context);
    if (!source || !source->ops->pieces) return 0;
    return source->ops->pieces(source->ops->context, source->packet, offset, length, out, capacity);
}
void packet_source_keep(void *context) {
    if (auto *source = static_cast<PacketSource *>(context)) source->kept = true;
}
size_t packet_source_read(void *context, uint64_t offset, uint8_t *destination, size_t length) {
    const auto *source = static_cast<const PacketSource *>(context);
    if (!source || !source->ops->read) return 0;
    return source->ops->read(source->ops->context, source->packet, offset, destination, length);
}
} // namespace

EthernetOutputReport ethernet_output_list(const EthernetPacketOps &ops, void *packets,
                                          int (*transmit)(void *, const EthernetFrameSource &, uint16_t &),
                                          void *transmit_context) {
    EthernetOutputReport report{};
    if (!transmit || !ops.release) {
        // Without a release callback the caller's packets would leak; without
        // a transmitter there is nothing to stage. Refuse before touching any.
        report.error = EINVAL;
        return report;
    }
    void *packet = packets;
    while (packet) {
        void *next = ops.next ? ops.next(ops.context, packet) : nullptr;
        const uint32_t length = ops.length ? ops.length(ops.context, packet) : 0;
        PacketSource source{&ops, packet};
        cx5::EthernetFrameSource frame{&source, packet_source_read, length > UINT32_MAX ? UINT32_MAX : length};
        if (ops.pieces) {
            frame.pieces = packet_source_pieces;
            frame.keep = packet_source_keep;
            frame.cookie = packet;
        }
        // The request is staged with the frame. A packet that cannot describe
        // its offload is still transmitted, as an ordinary frame with every
        // checksum final, which is what this driver did before the field.
        if (ops.offload) {
            cx5::EthernetTxMetadata metadata{};
            if (ops.offload(ops.context, packet, metadata)) frame.metadata = metadata;
        }
        uint16_t bytes = 0;
        const int error = transmit(transmit_context, frame, bytes);
        if (!error) {
            ++report.packets;
            report.bytes += bytes;
        } else {
            if (!report.error) report.error = error;
            ++report.errors;
        }
        if (source.kept) {
            ++report.kept;
        } else {
            ops.release(ops.context, packet);
            ++report.released;
        }
        packet = next;
    }
    return report;
}

// Hand one received frame to the system: check its length, allocate a
// packet, copy the frame in, set what the card verified, and deliver. The
// report says how far it got and what became of the packet.
EthernetReceiveReport ethernet_receive_frame(const EthernetReceiveOps &ops, const uint8_t *frame, uint16_t bytes,
                                             EthernetRxChecksum claim, uint8_t segments, uint32_t vlan) {
    EthernetReceiveReport report{};
    if (!ops.allocate || !ops.copy || !ops.frame || !ops.release || !ops.deliver) {
        report.error = EINVAL;
        report.stage = EthernetReceiveStage::frame;
        return report;
    }
    // An aggregate is one buffer holding several wire segments, so it may
    // exceed the single-frame ceiling up to one posted buffer.
    const uint16_t ceiling = segments >= 2 ? uint16_t(cx5::ethernet_rx_frame_limit) : cx5::ethernet_max_wire_frame;
    if (!frame || bytes < cx5::ethernet_min_wire_frame || bytes > ceiling) {
        report.dropped = true;
        report.error = EINVAL;
        report.stage = EthernetReceiveStage::frame;
        return report;
    }
    void *packet = ops.allocate(ops.context, bytes);
    if (!packet) {
        report.dropped = true;
        report.error = ENOBUFS;
        report.stage = EthernetReceiveStage::allocate;
        return report;
    }
    if (!ops.copy(ops.context, packet, frame, bytes)) {
        // The policy still owns the packet: release it once.
        ops.release(ops.context, packet);
        report.released = 1;
        report.dropped = true;
        report.error = EIO;
        report.stage = EthernetReceiveStage::copy;
        return report;
    }
    if (!ops.frame(ops.context, packet, cx5::ethernet_l2_header_bytes)) {
        // The L2 header could not be split out; the packet was never handed to
        // BSD, so release exactly once and drop.
        ops.release(ops.context, packet);
        report.released = 1;
        report.dropped = true;
        report.error = EIO;
        report.stage = EthernetReceiveStage::frame;
        return report;
    }
    report.payload = uint32_t(bytes) - cx5::ethernet_l2_header_bytes;
    // A claim rides on the packet; if the platform cannot record it the frame
    // is still delivered and the stack verifies it itself.
    if (claim != EthernetRxChecksum::none && ops.checksum) (void)ops.checksum(ops.context, packet, claim);
    // A frame the device untagged carries its tag beside it, or is not delivered.
    if (vlan && (!ops.vlan || !ops.vlan(ops.context, packet, uint16_t(vlan)))) {
        ops.release(ops.context, packet);
        report.released = 1;
        report.dropped = true;
        report.error = EIO;
        report.stage = EthernetReceiveStage::frame;
        return report;
    }
    // An aggregate must carry its segment count: delivering it as an ordinary
    // packet would make the stack account one segment of several. Refuse and
    // release rather than deliver a lie.
    if (segments >= 2 && (!ops.lro_info || !ops.lro_info(ops.context, packet, segments))) {
        ops.release(ops.context, packet);
        report.released = 1;
        report.dropped = true;
        report.error = EIO;
        report.stage = EthernetReceiveStage::frame;
        return report;
    }
    const int error = ops.deliver(ops.context, packet);
    // deliver (ifnet_input) owns the packet whether it succeeds or fails.
    if (error) {
        report.dropped = true;
        report.error = error;
        report.stage = EthernetReceiveStage::deliver;
        return report;
    }
    report.delivered = true;
    return report;
}

bool EthernetCallbackGate::enter() {
    if (!lock || !unlock) return false;
    lock(context);
    const bool admitted = !closed;
    if (admitted) ++entered;
    unlock(context);
    return admitted;
}

void EthernetCallbackGate::leave() {
    if (!lock || !unlock) return;
    lock(context);
    if (entered) --entered;
    if (!entered && wake) wake(context);
    unlock(context);
}

void EthernetCallbackGate::close_and_wait() {
    if (!lock || !unlock) {
        closed = true;
        entered = 0;
        return;
    }
    lock(context);
    closed = true;
    while (entered) {
        if (!wait) {
            entered = 0;
            break;
        } // no wait hook: caller accepts no drain
        wait(context);
    }
    unlock(context);
}

EthernetMulticastDelta ethernet_multicast_delta(const uint8_t (*current)[6], uint32_t current_count,
                                                const uint8_t (*next)[6], uint32_t next_count) {
    EthernetMulticastDelta delta{};
    auto present = [&](const uint8_t (*list)[6], uint32_t count, const uint8_t mac[6]) {
        for (uint32_t index = 0; index < count; ++index)
            if (!memcmp(list[index], mac, 6)) return true;
        return false;
    };
    if (current) {
        for (uint32_t index = 0; index < current_count && index < ethernet_multicast_limit; ++index) {
            if (next && present(next, next_count, current[index])) continue;
            if (delta.leave_count >= ethernet_multicast_limit) break;
            memcpy(delta.leave[delta.leave_count++], current[index], 6);
        }
    }
    if (next) {
        for (uint32_t index = 0; index < next_count && index < ethernet_multicast_limit; ++index) {
            if (current && present(current, current_count, next[index])) continue;
            if (!present(delta.join, delta.join_count, next[index]) && delta.join_count < ethernet_multicast_limit)
                memcpy(delta.join[delta.join_count++], next[index], 6);
        }
    }
    return delta;
}
} // namespace cx5
