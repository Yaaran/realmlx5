#include "send_map.hpp"
#include "cx5_ethernet_queue.hpp"
#include "cx5_ethernet_frame.hpp"
#include "cx5_verbs.hpp"
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <errno.h>
#include <initializer_list>
#include <mutex>
#include <thread>
#include <stdio.h>
#include <string.h>

using namespace cx5;

namespace {
int failures;
#define CHECK(condition)                                                                                               \
    do {                                                                                                               \
        if (!(condition)) {                                                                                            \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition);                                       \
            ++failures;                                                                                                \
        }                                                                                                              \
    } while (0)

uint16_t u16(const uint8_t *wire) {
    return uint16_t((uint16_t(wire[0]) << 8) | wire[1]);
}
uint32_t u24(const uint8_t *wire) {
    return (uint32_t(wire[0]) << 16) | (uint32_t(wire[1]) << 8) | wire[2];
}
uint32_t u32(const uint8_t *wire) {
    return (uint32_t(wire[0]) << 24) | (uint32_t(wire[1]) << 16) | (uint32_t(wire[2]) << 8) | wire[3];
}
uint64_t u64(const uint8_t *wire) {
    return (uint64_t(u32(wire)) << 32) | u32(wire + 4);
}

void transport_domain() {
    uint8_t command[16];
    CHECK(encode_alloc_transport_domain(command, sizeof command) == 16);
    CHECK(u16(command) == cmd_alloc_transport_domain);
    CHECK(encode_alloc_transport_domain(command, 15) == 0);
    CHECK(encode_alloc_transport_domain(nullptr, 16) == 0);
}

void tis_tir() {
    uint8_t command[512];
    CHECK(encode_create_tis(command, sizeof command, 0x123456, 2) == 192);
    CHECK(u16(command) == cmd_create_tis);
    CHECK(u24(command + 69) == 0x123456);         // transport_domain
    CHECK(get_bits(command, 192, 0x10C, 4) == 2); // prio
    CHECK(get_bits(command, 192, 0x104, 4) == 0); // no port named
    CHECK(encode_create_tis(command, sizeof command, 0, 0) == 0);
    CHECK(encode_create_tis(command, 191, 1, 0) == 0);
    // tisc.lag_tx_port_affinity: the port the queues send on in an aggregate.
    CHECK(encode_create_tis(command, sizeof command, 0x123456, 2, 2) == 192);
    CHECK(get_bits(command, 192, 0x104, 4) == 2 && get_bits(command, 192, 0x100, 1) == 0 &&
          get_bits(command, 192, 0x10C, 4) == 2);
    CHECK(encode_create_tis(command, sizeof command, 0x123456, 0, 1) == 192 && get_bits(command, 192, 0x104, 4) == 1);
    CHECK(encode_create_tis(command, sizeof command, 0x123456, 0, 3) == 0);

    CHECK(encode_create_tir(command, sizeof command, 0xabcdef, 0x4242) == 272);
    CHECK((command[68] & 0x03) == 3); // its own frames do not come back
    CHECK(u16(command) == cmd_create_tir);
    CHECK(get_bits(command, 272, 0x120, 4) == ethernet_tir_direct);
    CHECK(u24(command + 61) == 0x4242);           // inline_rqn
    CHECK(get_bits(command, 272, 0x220, 4) == 0); // no RSS
    CHECK(u24(command + 69) == 0xabcdef);
    CHECK(encode_create_tir(command, sizeof command, 1, 0) == 272);
    CHECK(u24(command + 61) == 0);
    { // MODIFY_TIR for aggregation alone. A port's first TIR is number 0.
        EthernetLroConfig merge{};
        merge.merge_mask = 1;
        merge.timeout_usecs = 32;
        merge.max_payload = 255;
        CHECK(encode_modify_tir_lro(command, sizeof command, 0, &merge) == 272);
        CHECK(command[0] == 0x09 && command[1] == 0x01 && u24(command + 9) == 0 && command[23] == 0x01);
        // The timer is 16 bits from bit 0x184: 32 is 0x0020 across three bytes.
        CHECK(command[0x30] == 0 && command[0x31] == 0x02 && command[0x32] == 0x01 && command[0x33] == 255);
        CHECK(encode_modify_tir_lro(command, sizeof command, 0x123456, nullptr) == 272);
        CHECK(u24(command + 9) == 0x123456 && command[23] == 0x01 && command[0x31] == 0 && command[0x32] == 0 &&
              command[0x33] == 0);
        CHECK(encode_modify_tir_lro(command, sizeof command, 0x1000000, &merge) == 0);
    }
}

void send_queue() {
    uint8_t command[512];
    CHECK(encode_create_sq(command, sizeof command, 0x11, 0x22, 0x33, 5, 0x1000, 0x2000, 6) == 280);
    CHECK(u16(command) == cmd_create_sq);
    CHECK(get_bits(command, 280, 0x103, 1) == 1);  // flush_in_error_en
    CHECK(get_bits(command, 280, 0x108, 4) == 0);  // created in reset
    CHECK(u24(command + 41) == 0x22);              // cqn
    CHECK(get_bits(command, 280, 0x200, 16) == 1); // tis_lst_sz
    CHECK(u24(command + 77) == 0x33);              // tisn
    CHECK(get_bits(command, 280, 0x280, 4) == 1);  // cyclic
    CHECK(u24(command + 89) == 0x11);              // pd
    CHECK(u24(command + 93) == 5);                 // uar page
    CHECK(u64(command + 96) == 0x1000);            // dbr_addr
    CHECK(get_bits(command, 280, 0x38C, 4) == 6);  // 64-byte stride
    CHECK(get_bits(command, 280, 0x39B, 5) == 6);  // 64 WQEs
    CHECK(u64(command + 272) == 0x2000);           // PAS
    CHECK(encode_create_sq(command, sizeof command, 0x11, 0x22, 0x33, 5, 0x1000, 0x2000, 7) == 0);
    CHECK(encode_create_sq(command, sizeof command, 0x11, 0x22, 0, 5, 0x1000, 0x2000, 6) == 280);
    CHECK(get_bits(command, 280, 0x200, 16) == 1); // list size stays 1
    CHECK(get_bits(command, 280, 0x268, 24) == 0); // TISN 0 is valid
    CHECK(encode_create_sq(command, sizeof command, 0x11, 0x22, 0x33, 5, 0x1001, 0x2000, 6) == 0);
    CHECK(encode_create_sq(command, sizeof command, 0x11, 0x22, 0x33, 5, 0x1000, 0x2001, 6) == 0);
}

void receive_queue() {
    uint8_t command[512];
    CHECK(encode_create_rq(command, sizeof command, 0x44, 0x55, 0x3000, 0x4000, 8) == 280);
    CHECK(u16(command) == cmd_create_rq);
    CHECK(get_bits(command, 280, 0x103, 1) == 0); // no SQ-only flush bit
    CHECK(get_bits(command, 280, 0x108, 4) == 0);
    CHECK(u24(command + 41) == 0x55);
    CHECK(get_bits(command, 280, 0x280, 4) == 1);
    CHECK(get_bits(command, 280, 0x285, 2) == 1); // end padding ALIGN
    CHECK(u24(command + 89) == 0x44);
    CHECK(u64(command + 96) == 0x3000);
    CHECK(get_bits(command, 280, 0x38C, 4) == 4); // 16-byte stride
    CHECK(get_bits(command, 280, 0x39B, 5) == 8); // 256 entries
    CHECK(u64(command + 272) == 0x4000);
    CHECK(encode_create_rq(command, sizeof command, 0x44, 0x55, 0x3000, 0x4000, 9) == 0);
    // The PAS field is 52 bits; a wider address would spill into reserved bits.
    CHECK(encode_create_rq(command, sizeof command, 0x44, 0x55, 0x3000, (1ull << 52) + 0x4000, 8) == 0);
    CHECK(encode_create_rq(command, sizeof command, 0x44, 0x55, (1ull << 52) + 0x3000, 0x4000, 8) == 0);
}

void modify_states() {
    uint8_t command[512];
    CHECK(encode_modify_sq(command, sizeof command, 0x77, QueueState::reset, QueueState::ready) == 272);
    CHECK(u16(command) == cmd_modify_sq);
    CHECK(get_bits(command, 272, 0x40, 4) == 0); // current state
    CHECK(u24(command + 9) == 0x77);
    CHECK(get_bits(command, 272, 0x108, 4) == 1); // ctx.state = next
    CHECK(encode_modify_sq(command, sizeof command, 0x77, QueueState::ready, QueueState::ready) == 0);
    CHECK(encode_modify_sq(command, sizeof command, 0x77, QueueState::ready, QueueState::reset) == 272);
    CHECK(get_bits(command, 272, 0x40, 4) == 1 && get_bits(command, 272, 0x108, 4) == 0);
    CHECK(encode_modify_sq(command, sizeof command, 0, QueueState::reset, QueueState::ready) == 0);
    CHECK(encode_modify_sq(command, sizeof command, 0x1000000, QueueState::reset, QueueState::ready) == 0);
    CHECK(encode_modify_rq(command, sizeof command, 0x88, QueueState::reset, QueueState::ready) == 272);
    CHECK(u16(command) == cmd_modify_rq);
    CHECK(u24(command + 9) == 0x88);
}

void steering() {
    uint8_t command[1220];
    CHECK(encode_create_flow_table(command, sizeof command, 4) == 64);
    CHECK(u16(command) == cmd_create_flow_table);
    CHECK(command[16] == ethernet_flow_table_type_nic_rx);
    CHECK(get_bits(command, 64, 0xC4, 4) == 0); // domain default miss
    CHECK(command[25] == 0);                    // level 0
    CHECK(command[27] == 4);                    // log_size
    CHECK(encode_create_flow_table(command, sizeof command, 0) == 64);
    CHECK(get_bits(command, 64, 0xD8, 8) == 0);

    CHECK(encode_create_mac_group(command, sizeof command, 0x77, 0, 15) == 1024);
    CHECK(u16(command) == cmd_create_flow_group);
    CHECK(command[16] == ethernet_flow_table_type_nic_rx);
    CHECK(u24(command + 21) == 0x77);
    CHECK(u32(command + 28) == 0);
    CHECK(u32(command + 36) == 15);
    CHECK(command[63] == 1);                // outer headers
    CHECK(u16(command + 70) == 0xffff);     // ethertype mask
    CHECK(u32(command + 72) == 0xffffffff); // dmac mask high
    CHECK(u16(command + 76) == 0xffff);     // dmac mask low
    CHECK(encode_create_mac_group(command, sizeof command, 0x77, 15, 0) == 0);

    const uint8_t mac[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
    CHECK(encode_set_mac_entry(command, sizeof command, 0x77, 3, 7, mac, 9) == 840);
    CHECK(u16(command) == cmd_set_flow_entry);
    CHECK(command[16] == ethernet_flow_table_type_nic_rx);
    CHECK(u24(command + 21) == 0x77);
    CHECK(u32(command + 32) == 7);
    CHECK(u32(command + 68) == 3); // group
    CHECK(u16(command + 78) == ethernet_flow_action_forward);
    CHECK(u24(command + 81) == 1); // one destination
    CHECK(u16(command + 134) == ethernet_steering_ethertype);
    CHECK(u32(command + 136) == 0x02000000); // dmac high
    CHECK(u16(command + 140) == 0x0001);     // dmac low
    CHECK(command[832] == ethernet_destination_tir);
    CHECK(u24(command + 833) == 9);
    const uint8_t multicast[6] = {0x03, 0x00, 0x00, 0x00, 0x00, 0x01};
    CHECK(encode_set_mac_entry(command, sizeof command, 0x77, 3, 7, multicast, 9) == 0);
    CHECK(encode_set_mac_entry(command, sizeof command, 0x77, 3, 7, mac, 0) == 840);
    // The data-path rule admits broadcast and multicast destinations, but only
    // for its one EtherType and within the created table's index range.
    const uint8_t broadcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    CHECK(encode_set_flow_entry(command, sizeof command, 0x77, 3, 1, broadcast, ethernet_arp_ethertype, 9) == 840);
    CHECK(u16(command + 134) == ethernet_arp_ethertype);
    CHECK(u32(command + 136) == 0xffffffffu && u16(command + 140) == 0xffff);
    CHECK(encode_set_flow_entry(command, sizeof command, 0x77, 3, 2, multicast, ethernet_ipv6_ethertype, 9) == 840);
    CHECK(u16(command + 134) == ethernet_ipv6_ethertype);
    const uint8_t zero[6] = {};
    CHECK(encode_set_flow_entry(command, sizeof command, 0x77, 3, 3, zero, ethernet_ipv4_ethertype, 9) == 0);
    CHECK(encode_set_flow_entry(command, sizeof command, 0x77, 3, 4, broadcast, ethernet_ipv4_ethertype, 0) == 840);
    CHECK(encode_set_flow_entry(command, sizeof command, 0x77, 3, ethernet_flow_table_entries, broadcast,
                                ethernet_ipv4_ethertype, 9) == 0);
    // A wildcard EtherType remains available for a future exclusion rule; the
    // group mask is an explicit argument and is never installed by accident.
    CHECK(encode_create_mac_group(command, sizeof command, 0x77, 0, 31, 0) == 1024);
    CHECK(u16(command + 70) == 0);
    CHECK(encode_create_mac_group(command, sizeof command, 0x77, 0, ethernet_flow_table_entries - 1) == 1024);
    CHECK(encode_create_mac_group(command, sizeof command, 0x77, 0, ethernet_flow_table_entries) == 0);
    // The catch-all group and its entry carry no match at all.
    CHECK(encode_create_any_group(command, sizeof command, 0x77, 48, 48) == 1024);
    CHECK(command[0x1F8 / 8] == 0 && u16(command + 70) == 0 && u16(command + 0x260 / 8) == 0);
    CHECK(encode_create_any_group(command, sizeof command, 0x77, 48, 1u << ethernet_match_table_log_size) == 0);
    CHECK(encode_set_flow_entry_any(command, sizeof command, 0x77, 3, 48, 9) == 840);
    CHECK(u16(command + 0x430 / 8) == 0 && command[0x1A08 / 8 + 2] == 9);
    CHECK(encode_set_flow_entry_any(command, sizeof command, 0x77, 3, 1u << ethernet_match_table_log_size, 9) == 0);
    CHECK(encode_delete_flow_entry(command, sizeof command, 0x77, 7) == 64);
    CHECK(u16(command) == cmd_delete_flow_entry);
    CHECK(command[16] == ethernet_flow_table_type_nic_rx);
    CHECK(u24(command + 21) == 0x77);
    CHECK(u32(command + 32) == 7);
    CHECK(encode_delete_flow_entry(command, sizeof command, 0, 7) == 64);
}

void transmit_steering() {
    // The first transmit table: type 1 at the top, 256 entries, the
    // domain's default for what matches nothing.
    uint8_t command[1024];
    CHECK(encode_create_transmit_table(command, sizeof command) == 64);
    CHECK(u16(command) == cmd_create_flow_table && command[16] == ethernet_flow_table_type_nic_tx);
    CHECK(command[24] == 0 && command[25] == 0 && command[27] == ethernet_transmit_table_log_size);
    CHECK(encode_create_transmit_table(command, 63) == 0);
    // Its one group: the send queue's number, all 24 bits, and nothing of the frame.
    CHECK(encode_create_source_queue_group(command, sizeof command, 0x77) == 1024);
    CHECK(u16(command) == cmd_create_flow_group && command[16] == 1 && u24(command + 21) == 0x77);
    CHECK(u32(command + 28) == 0 && u32(command + 36) == ethernet_transmit_entries - 1);
    CHECK(command[63] == 2);                 // match_criteria_enable: misc_parameters
    CHECK(u32(command + 128) == 0x00ffffff); // misc_parameters.source_sqn
    {
        bool other = false;
        for (unsigned i = 64; i < 1024; ++i)
            other |= command[i] && (i < 129 || i > 131);
        CHECK(!other);
    }
    CHECK(encode_create_source_queue_group(command, sizeof command, 0x1000000) == 0);
    CHECK(encode_create_source_queue_group(command, 1023, 0x77) == 0);
    // An entry: that send queue's frames, forwarded to a table and nowhere else.
    CHECK(encode_set_source_queue_entry(command, sizeof command, 0x77, 3, 5, 0x00abcdef, 0x123456) == 840);
    CHECK(u16(command) == cmd_set_flow_entry && command[16] == 1 && u24(command + 21) == 0x77 &&
          u32(command + 32) == 5);
    CHECK(u32(command + 0x220 / 8) == 3 && u16(command + 0x270 / 8) == ethernet_flow_action_forward);
    CHECK(u24(command + 0x288 / 8) == 1 && u24(command + 0x2A8 / 8) == 0);
    CHECK(u32(command + 192) == 0x00abcdef); // the value's misc_parameters.source_sqn
    CHECK(command[0x1A00 / 8] == ethernet_destination_table && u24(command + 0x1A08 / 8) == 0x123456);
    {
        bool other = false;
        for (unsigned i = 128; i < 0x1A00 / 8; ++i)
            other |= command[i] && (i < 193 || i > 195);
        CHECK(!other);
    }
    CHECK(encode_set_source_queue_entry(command, sizeof command, 0x77, 3, 5, 0, 0x12) == 0); // no send queue
    CHECK(encode_set_source_queue_entry(command, sizeof command, 0x77, 3, 5, 0x1000000, 0x12) == 0);
    CHECK(encode_set_source_queue_entry(command, sizeof command, 0x77, 3, 5, 9, 0) == 0);    // nowhere to go
    CHECK(encode_set_source_queue_entry(command, sizeof command, 0x77, 3, 5, 9, 0x77) == 0); // not to itself
    CHECK(encode_set_source_queue_entry(command, sizeof command, 0x77, 3, ethernet_transmit_entries, 9, 0x12) == 0);
    // The receive encoders, turned to the transmit type and otherwise the same.
    CHECK(encode_set_flow_table_root(command, sizeof command, 0x77) == 64 && command[16] == 0);
    CHECK(flow_command_transmit(command, 64) && command[16] == 1 && u16(command) == cmd_set_flow_table_root &&
          u24(command + 21) == 0x77);
    CHECK(encode_delete_flow_entry(command, sizeof command, 0x77, 7) == 64 && flow_command_transmit(command, 64));
    CHECK(command[16] == 1 && u32(command + 32) == 7);
    CHECK(!flow_command_transmit(command, 63) && !flow_command_transmit(nullptr, 64));
}

void link_aggregation() {
    // The capability bits of the general capabilities (cmd_hca_cap):
    // vport_group_manager 0x1a0, lag_tx_port_affinity 0x278, lag_master
    // 0x27b, num_lag_ports 0x27c.
    uint8_t general[4096] = {};
    LagCaps caps = lag_caps(general, sizeof general);
    CHECK(!caps.master && !caps.group_manager && !caps.tx_port_affinity && !caps.ports && !caps.capable());
    general[0x1A0 / 8] = 0x80;
    general[0x278 / 8] = 0x80 | 0x10 | 0x02;
    caps = lag_caps(general, sizeof general);
    CHECK(caps.master && caps.group_manager && caps.tx_port_affinity && caps.ports == 2 && caps.capable());
    general[0x278 / 8] = 0x10 | 0x01; // may, but with one port
    CHECK(!lag_caps(general, sizeof general).capable());
    general[0x278 / 8] = 0x02;
    general[0x1A0 / 8] = 0x80; // two ports, not this function's to make
    CHECK(!lag_caps(general, sizeof general).capable() && lag_caps(general, sizeof general).ports == 2);
    CHECK(!lag_caps(general, 79).ports && !lag_caps(nullptr, 4096).ports);
    // create_lag_in: the context (lagc) after the 8-byte header. Each port's
    // queues send on that port.
    uint8_t command[32];
    memset(command, 0xee, sizeof command);
    CHECK(encode_create_lag(command, sizeof command, 1, 2) == 16);
    CHECK(u16(command) == cmd_create_lag && u16(command + 2) == 0 && u32(command + 4) == 0);
    CHECK(u32(command + 8) == 0 && u32(command + 12) == 0x00000201);
    CHECK(encode_create_lag(command, sizeof command, 2, 2) == 16 && u32(command + 12) == 0x00000202);
    CHECK(encode_create_lag(command, sizeof command, 0, 2) == 0 &&
          encode_create_lag(command, sizeof command, 1, 3) == 0);
    CHECK(encode_create_lag(command, 15, 1, 2) == 0);
    // modify_lag_in: what changes (field_select 1, the two affinities), then the context.
    memset(command, 0xee, sizeof command);
    CHECK(encode_modify_lag(command, sizeof command, 2, 2) == 24);
    CHECK(u16(command) == cmd_modify_lag && u32(command + 8) == 0 && u32(command + 12) == 1);
    CHECK(u32(command + 16) == 0 && u32(command + 20) == 0x00000202);
    CHECK(encode_modify_lag(command, sizeof command, 1, 1) == 24 && u32(command + 20) == 0x00000101);
    CHECK(encode_modify_lag(command, sizeof command, 1, 0) == 0 && encode_modify_lag(command, 23, 1, 2) == 0);
    CHECK(encode_query_lag(command, sizeof command) == 16 && u16(command) == cmd_query_lag && u32(command + 8) == 0);
    CHECK(encode_destroy_lag(command, sizeof command) == 16 && u16(command) == cmd_destroy_lag &&
          u32(command + 12) == 0);
    // query_lag_out: the same context after the status and syndrome.
    uint8_t reply[16] = {};
    reply[8] = 0x80;
    reply[10] = 0x01;
    reply[11] = 0x03;
    reply[13] = 0x02;
    reply[14] = 0x01;
    reply[15] = 0x02;
    LagState state;
    CHECK(decode_query_lag(reply, sizeof reply, state));
    CHECK(state.shared_switch && state.port_select_mode == 1 && state.state == 3 && state.active_port == 2 &&
          state.affinity_2 == 1 && state.affinity_1 == 2);
    CHECK(!decode_query_lag(reply, 15, state) && !decode_query_lag(nullptr, 16, state) && !state.affinity_1);
}

void send_wqe() {
    uint8_t frame[9014];
    for (size_t index = 0; index < sizeof frame; ++index)
        frame[index] = uint8_t(index);
    uint8_t wqe[ethernet_wqe_bytes];
    CHECK(encode_send_frame(wqe, 0x1234, 0xbeef, 0x55, 0x10000, frame, 60));
    CHECK(u32(wqe) == ((0xbeefu << 8) | 0x0a));
    CHECK(u32(wqe + 4) == ((0x1234u << 8) | 4));
    CHECK(wqe[11] == 0x08);
    CHECK(u16(wqe + 28) == ethernet_inline_size);
    CHECK(wqe[30] == frame[0] && wqe[31] == frame[1]);
    CHECK(!memcmp(wqe + 32, frame + 2, 12));
    CHECK(u32(wqe + 48) == 46);
    CHECK(u32(wqe + 52) == 0x55);
    CHECK(u64(wqe + 56) == 0x10000);
    uint8_t doorbell[8];
    send_doorbell(wqe, doorbell);
    CHECK(!memcmp(doorbell, wqe, 8));
    // Larger frames keep one WQEBB and only change the data segment length.
    CHECK(encode_send_frame(wqe, 1, 0, 0x55, 0x10000, frame, 1500));
    CHECK(u32(wqe + 48) == 1486);
    CHECK(encode_send_frame(wqe, 1, 0, 0x55, 0x10000, frame, 9014));
    CHECK(u32(wqe + 48) == 9000);
    CHECK(!encode_send_frame(wqe, 1, 0, 0x55, 0x10000, frame, 9019));
    CHECK(!encode_send_frame(wqe, 1, 0, 0x55, 0x10000, frame, 14));
    CHECK(!encode_send_frame(wqe, 0, 0, 0x55, 0x10000, frame, 60));
    CHECK(!encode_send_frame(wqe, 1, 0, 0, 0x10000, frame, 60));
    CHECK(!encode_send_frame(wqe, 1, 0, 0x55, 0, frame, 60));
    CHECK(!encode_send_frame(nullptr, 1, 0, 0x55, 0x10000, frame, 60));
}

void receive_wqe() {
    uint8_t wqe[ethernet_rx_stride];
    encode_receive_wqe(wqe, 0x66, 0x8000, 2048);
    CHECK(u32(wqe) == (2048u | ethernet_rx_start_padding));
    CHECK(u32(wqe + 4) == 0x66);
    CHECK(u64(wqe + 8) == 0x8000);
    encode_receive_wqe(wqe, 0x66, 0x8000, 0);
    CHECK(u32(wqe) == 0 && u32(wqe + 4) == 0);
    encode_receive_wqe(wqe, 0x66, 0x8001, 2048);
    CHECK(u32(wqe) == 0);
    encode_receive_wqe(wqe, 0x66, 0x8000, ethernet_rx_start_padding | 1);
    CHECK(u32(wqe) == 0);
    // The posted-buffer size: one full 64 KiB receive buffer per entry.
    encode_receive_wqe(wqe, 0x77, 0x10000, 65536);
    CHECK(u32(wqe) == (65536u | ethernet_rx_start_padding));
    CHECK(u32(wqe + 4) == 0x77);
    CHECK(u64(wqe + 8) == 0x10000);
}

void kernel_pages() {
    uint64_t pages[512];
    CHECK(kernel_page_list(0x100000, 4096, pages, 512) == 1 && pages[0] == 0x100000);
    CHECK(kernel_page_list(0x100000, 16384, pages, 512) == 4);
    CHECK(pages[0] == 0x100000 && pages[1] == 0x101000 && pages[3] == 0x103000);
    CHECK(kernel_page_list(0x100000, 2u << 20, pages, 512) == 512);
    CHECK(pages[511] == 0x100000 + 511ull * 4096);
    CHECK(kernel_page_list(0x100001, 4096, pages, 512) == 0);
    CHECK(kernel_page_list(0x100000, 4097, pages, 512) == 0);
    CHECK(kernel_page_list(0x100000, 0, pages, 512) == 0);
    CHECK(kernel_page_list(0x100000, 8192, pages, 1) == 0);
    CHECK(kernel_page_list(0x100000, 4096, nullptr, 512) == 0);
}

// The merged-segment metadata the hardware reports on an aggregate: byte 32
// is the segment count and bytes 4..11 carry the last segment's TCP fields.
void lro_completion_fields() {
    uint8_t cqe[64];
    memset(cqe, 0, sizeof cqe);
    cqe[0x3F] = (ethernet_cqe_resp_send << 4); // owner 0, receive
    EthernetCompletion plain;
    CHECK(decode_ethernet_cqe(cqe, 0, 5, plain));
    CHECK(plain.lro_num_seg == 0 && !plain.tcp_psh && plain.min_ttl == 0 && plain.tcp_window == 0 &&
          plain.tcp_ack == 0);
    memset(cqe, 0, sizeof cqe);
    cqe[0x3F] = (ethernet_cqe_resp_send << 4);
    cqe[32] = 17;  // 17 segments merged
    cqe[4] = 0x40; // PSH bit
    cqe[5] = 4;    // minimum TTL
    cqe[6] = 0x12;
    cqe[7] = 0x34; // window 0x1234
    cqe[8] = 0x01;
    cqe[9] = 0x23;
    cqe[10] = 0x45;
    cqe[11] = 0x67; // ACK
    EthernetCompletion lro;
    CHECK(decode_ethernet_cqe(cqe, 0, 5, lro));
    CHECK(lro.lro_num_seg == 17 && lro.tcp_psh && lro.min_ttl == 4 && lro.tcp_window == 0x1234 &&
          lro.tcp_ack == 0x01234567u);
    cqe[4] = 0x3f; // every other bit of byte 4
    EthernetCompletion other;
    CHECK(decode_ethernet_cqe(cqe, 0, 5, other) && !other.tcp_psh && other.lro_num_seg == 17 && other.min_ttl == 4);
    // A send completion is still a valid completion and carries the fields.
    cqe[4] = 0x40;
    cqe[0x3F] = (ethernet_cqe_req << 4);
    EthernetCompletion send;
    CHECK(decode_ethernet_cqe(cqe, 0, 5, send) && !send.receive && send.lro_num_seg == 17 && send.tcp_psh &&
          send.tcp_ack == 0x01234567u);
}

void completions() {
    uint8_t cqe[64];
    memset(cqe, 0, sizeof cqe);
    cqe[0x3F] = (ethernet_cqe_resp_send << 4) | 0; // owner 0
    cqe[0x3C] = 0x12;
    cqe[0x3D] = 0x34;
    cqe[0x39] = 0x33;
    cqe[0x3A] = 0x44;
    cqe[0x3B] = 0x55; // qpn 0x334455 (low 24 bits)
    cqe[0x2C] = 0x00;
    cqe[0x2D] = 0x00;
    cqe[0x2E] = 0x05;
    cqe[0x2F] = 0xea; // 1514
    EthernetCompletion completion;
    CHECK(decode_ethernet_cqe(cqe, 0, 5, completion));
    CHECK(completion.receive && completion.bytes == 1514);
    CHECK(completion.qpn == 0x334455 && completion.wqe_counter == 0x1234);
    // The phase advances every 2^log_entries completions.
    CHECK(!decode_ethernet_cqe(cqe, 32, 5, completion));
    cqe[0x3F] = (ethernet_cqe_resp_send << 4) | 1;
    CHECK(decode_ethernet_cqe(cqe, 32, 5, completion));
    // INVALID is never a completion; REQ is a send completion.
    cqe[0x3F] = (15 << 4) | 0;
    CHECK(!decode_ethernet_cqe(cqe, 0, 5, completion));
    cqe[0x3F] = (ethernet_cqe_req << 4) | 0;
    CHECK(decode_ethernet_cqe(cqe, 0, 5, completion) && !completion.receive && !completion.error);
    // Error completions are consumable but never reported as success.
    for (const uint8_t opcode : {5, 12, 13, 14}) {
        cqe[0x3F] = (opcode << 4) | 0;
        CHECK(decode_ethernet_cqe(cqe, 0, 5, completion) && completion.error);
    }
}

struct Chain {
    uint8_t bytes[ethernet_frame_limit]{};
    uint32_t length = 0;
    unsigned reads = 0;
    bool fail = false;
    static size_t read(void *context, uint64_t offset, uint8_t *destination, size_t length) {
        auto *chain = static_cast<Chain *>(context);
        ++chain->reads;
        if (chain->fail || !destination || offset > chain->length || length > chain->length - size_t(offset)) return 0;
        memcpy(destination, chain->bytes + offset, length);
        return length;
    }
    EthernetFrameSource source() { return {this, read, length}; }
};

void flatten_policy() {
    Chain chain;
    static uint8_t frame[ethernet_frame_limit];
    uint16_t bytes = 1;
    chain.length = 0;
    CHECK(ethernet_flatten_frame(frame, sizeof frame, chain.source(), bytes) == EthernetFrameResult::empty &&
          bytes == 0 && !chain.reads);
    for (uint32_t length : {1u, 13u}) {
        chain.length = length;
        chain.reads = 0;
        CHECK(ethernet_flatten_frame(frame, sizeof frame, chain.source(), bytes) == EthernetFrameResult::short_frame &&
              !bytes && !chain.reads);
    }
    // 14..59 is a real frame without its Ethernet padding: the complete header
    // is kept and zeros are appended.
    for (const uint32_t length : {14u, 42u, 59u, 60u, 1514u, 9014u}) {
        chain.length = length;
        chain.reads = 0;
        memset(chain.bytes, 0xa5, length);
        CHECK(ethernet_flatten_frame(frame, sizeof frame, chain.source(), bytes) == EthernetFrameResult::ok &&
              chain.reads == 1);
        CHECK(bytes == (length < 60 ? 60 : length));
        CHECK(!memcmp(frame, chain.bytes, length));
        for (uint32_t index = length; index < bytes; ++index)
            CHECK(frame[index] == 0);
    }
    // The port maximum and the caller's storage both bound the copy. Nothing
    // is read once a length is refused.
    for (const uint32_t length : {9015u, 16384u, 16385u}) {
        chain.length = length;
        chain.reads = 0;
        CHECK(ethernet_flatten_frame(frame, sizeof frame, chain.source(), bytes) == EthernetFrameResult::long_frame &&
              !bytes && !chain.reads);
    }
    chain.length = 200;
    chain.reads = 0;
    CHECK(ethernet_flatten_frame(frame, 100, chain.source(), bytes) == EthernetFrameResult::long_frame && !chain.reads);
    chain.length = 60;
    chain.reads = 0;
    chain.fail = true;
    CHECK(ethernet_flatten_frame(frame, sizeof frame, chain.source(), bytes) == EthernetFrameResult::read_failed &&
          !bytes && chain.reads == 1);
    chain.fail = false;
    CHECK(ethernet_flatten_frame(nullptr, sizeof frame, chain.source(), bytes) == EthernetFrameResult::read_failed);
    EthernetFrameSource missing{};
    CHECK(ethernet_flatten_frame(frame, sizeof frame, missing, bytes) == EthernetFrameResult::empty);
    missing.length = 60;
    CHECK(ethernet_flatten_frame(frame, sizeof frame, missing, bytes) == EthernetFrameResult::read_failed);
    puts("PASS frame flatten: chain source, 0/13/14/59/60/9014/9015/16 KiB lengths, padding, refusal");
}

void data_path_rules() {
    const uint8_t port[6] = {0x02, 0, 0, 0, 0, 1};
    const uint8_t broadcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    const uint8_t solicited[6] = {0x33, 0x33, 0xff, 0, 0, 1};
    const uint8_t other[6] = {0x02, 0, 0, 0, 0, 2};
    CHECK(ethernet_data_destination(port, port));
    CHECK(ethernet_data_destination(broadcast, port));
    CHECK(ethernet_data_destination(solicited, port));
    CHECK(!ethernet_data_destination(other, port));
    // The slow protocols (LACP), which a member of a link aggregate hears;
    // its neighbours in the reserved block stay out.
    const uint8_t slow[6] = {0x01, 0x80, 0xc2, 0, 0, 2}, eapol[6] = {0x01, 0x80, 0xc2, 0, 0, 3},
                  stp[6] = {0x01, 0x80, 0xc2, 0, 0, 0};
    CHECK(ethernet_slow_protocols_address(slow) && !ethernet_slow_protocols_address(eapol) &&
          !ethernet_slow_protocols_address(stp) && !ethernet_slow_protocols_address(port) &&
          !ethernet_slow_protocols_address(nullptr));
    CHECK(ethernet_data_destination(slow, port) && !ethernet_data_destination(eapol, port) &&
          !ethernet_data_destination(stp, port));
    CHECK(ethernet_slow_ethertype == 0x8809);
    CHECK(!ethernet_data_destination(solicited, nullptr));
    CHECK(!ethernet_data_destination(nullptr, port));
    CHECK(ethernet_broadcast_address(broadcast) && !ethernet_broadcast_address(port));
    CHECK(ethernet_multicast_address(solicited) && !ethernet_multicast_address(port));
    CHECK(ethernet_ipv6_multicast_address(solicited) && !ethernet_ipv6_multicast_address(broadcast));

    uint8_t wire[60]{};
    memcpy(wire, broadcast, 6);
    memcpy(wire + 6, port, 6);
    wire[12] = 0x08;
    wire[13] = 0x06;
    CHECK(ethernet_ethertype(wire, sizeof wire) == 0x0806);
    CHECK(ethernet_protocol(wire, sizeof wire) == EthernetProtocol::arp);
    wire[13] = 0x00;
    CHECK(ethernet_protocol(wire, sizeof wire) == EthernetProtocol::ipv4);
    wire[12] = 0x86;
    wire[13] = 0xdd;
    CHECK(ethernet_protocol(wire, sizeof wire) == EthernetProtocol::ipv6);
    wire[12] = 0x88;
    wire[13] = 0xb5;
    CHECK(ethernet_protocol(wire, sizeof wire) == EthernetProtocol::other);
    CHECK(!ethernet_ethertype(wire, 13) && !ethernet_ethertype(nullptr, 60));

    const uint8_t low[3] = {0x12, 0x34, 0x56};
    uint8_t group[6]{};
    ethernet_solicited_node_mac(low, group);
    CHECK(group[0] == 0x33 && group[1] == 0x33 && group[2] == 0xff && group[3] == 0x12 && group[4] == 0x34 &&
          group[5] == 0x56);
    puts("PASS data-path admission: port MAC, broadcast, IPv6 multicast, protocol classification");
}

void tx_fifo() {
    EthernetTxQueue queue;
    Chain chain;
    chain.length = 60;
    for (uint32_t index = 0; index < 60; ++index)
        chain.bytes[index] = uint8_t(index);
    uint16_t bytes = 0;
    for (uint32_t index = 0; index < ethernet_tx_queue_slots; ++index) {
        chain.bytes[59] = uint8_t(index);
        CHECK(queue.push(chain.source(), bytes) == EthernetTxQueue::Result::ok);
        CHECK(bytes == 60 && queue.count() == index + 1);
    }
    chain.bytes[59] = 0xff;
    CHECK(queue.push(chain.source(), bytes) == EthernetTxQueue::Result::full);
    CHECK(queue.count() == ethernet_tx_queue_slots);
    // FIFO order and staging contents.
    for (uint32_t index = 0; index < ethernet_tx_queue_slots; ++index) {
        CHECK(queue.head(bytes) && bytes == 60 && queue.head(bytes)[59] == uint8_t(index));
        queue.pop();
    }
    CHECK(queue.count() == 0 && !queue.head(bytes) && !bytes);
    // A refused frame does not consume a slot or read twice.
    chain.length = 13;
    chain.reads = 0;
    CHECK(queue.push(chain.source(), bytes) == EthernetTxQueue::Result::refused);
    CHECK(queue.count() == 0 && !bytes && chain.reads == 0);
    // The ordinary bound is the port's jumbo frame: 9014 stages, 9015 does
    // not unless the frame asks for segmentation.
    chain.length = 9014;
    chain.reads = 0;
    CHECK(queue.push(chain.source(), bytes) == EthernetTxQueue::Result::ok && bytes == 9014);
    CHECK(queue.head(bytes) && bytes == 9014 && queue.head(bytes)[9013] == chain.bytes[9013]);
    queue.pop();
    CHECK(queue.count() == 0);
    chain.length = 9015;
    chain.reads = 0;
    CHECK(queue.push(chain.source(), bytes) == EthernetTxQueue::Result::refused && !bytes);
    // Only the addresses and type are read, to see that it carries no VLAN tag.
    CHECK(queue.count() == 0 && chain.reads <= 1);

    chain.length = 60;
    chain.reads = 0;
    CHECK(queue.push(chain.source(), bytes) == EthernetTxQueue::Result::ok && chain.reads == 1);
    queue.clear();
    CHECK(queue.count() == 0);
    puts("PASS transmit FIFO: bounded depth, saturation, FIFO order, refusal without a slot, over-jumbo refused "
         "without segmentation");
}

// Two producers may reserve slots, copy outside the lock and publish out of
// order; delivery must still follow reservation order, and a reservation that
// is cancelled must not leave a hole or a stuck queue.
void tx_fifo_reservation() {
    EthernetTxQueue queue;
    uint32_t first = 0, second = 0, third = 0;
    CHECK(queue.reserve(first) && first == 0);
    CHECK(queue.reserve(second) && second == 1);
    CHECK(queue.slot(first) && queue.slot(second) && queue.slot(first) != queue.slot(second));
    // Nothing is deliverable until a slot resolves.
    uint16_t bytes = 0;
    CHECK(queue.count() == 0 && queue.reserved() == 2 && !queue.head(bytes));
    // Publish the second frame first: the head stays behind the first.
    memset(queue.slot(second), 0x22, 60);
    CHECK(queue.publish(second, 60) && queue.count() == 0);
    memset(queue.slot(first), 0x11, 60);
    CHECK(queue.publish(first, 60) && queue.count() == 2);
    CHECK(queue.head(bytes) && bytes == 60 && queue.head(bytes)[0] == 0x11);
    queue.pop();
    CHECK(queue.head(bytes) && queue.head(bytes)[0] == 0x22);
    queue.pop();
    CHECK(queue.count() == 0 && !queue.head(bytes));

    // A cancelled tail reservation consumes no slot.
    CHECK(queue.reserve(first));
    queue.cancel(first);
    CHECK(queue.count() == 0 && queue.reserved() == 0);
    // A cancelled middle reservation is discarded in order, never blocking
    // the frame behind it.
    CHECK(queue.reserve(first) && queue.reserve(second) && queue.reserve(third));
    memset(queue.slot(first), 0x31, 60);
    CHECK(queue.publish(first, 60));
    queue.cancel(second);
    memset(queue.slot(third), 0x33, 60);
    CHECK(queue.publish(third, 60));
    CHECK(queue.count() == 3); // the cancelled slot is resolved, then discarded
    CHECK(queue.head(bytes) && queue.head(bytes)[0] == 0x31);
    queue.pop();
    CHECK(queue.head(bytes) && bytes == 60 && queue.head(bytes)[0] == 0x33);
    queue.pop();
    CHECK(queue.count() == 0 && !queue.head(bytes));
    // Saturation counts reservations, so a producer cannot overrun the ring.
    for (uint32_t index = 0; index < ethernet_tx_queue_slots; ++index)
        CHECK(queue.reserve(first));
    CHECK(!queue.reserve(first) && queue.reserved() == ethernet_tx_queue_slots);
    // A stop clears the FIFO; a publish that arrives afterwards is refused
    // rather than written into the new generation.
    queue.clear();
    CHECK(!queue.publish(first, 60) && queue.count() == 0);
    queue.cancel(first);
    CHECK(queue.reserved() == 0);
    // Resolving an already published slot must be a no-op: a double resolve
    // would desynchronize the resolved count from the ring and underflow it.
    CHECK(queue.reserve(first));
    memset(queue.slot(first), 0x44, 60);
    CHECK(queue.publish(first, 60));
    queue.cancel(first);
    CHECK(!queue.publish(first, 60));
    CHECK(queue.count() == 1 && queue.reserved() == 1);
    CHECK(queue.head(bytes) && queue.head(bytes)[0] == 0x44);
    queue.pop();
    CHECK(queue.count() == 0 && queue.reserved() == 0 && !queue.head(bytes));
    puts("PASS transmit FIFO reservations: out-of-order publish keeps order, cancel never blocks the queue, a cleared "
         "FIFO refuses stale publishes, a double resolve is inert");
}

// The same single-read chain bounded by the superpacket ceiling instead of
// the jumbo frame, for a staged segmented send.
struct SuperChain {
    uint8_t bytes[ethernet_superpacket_limit]{};
    uint32_t length = 0;
    unsigned reads = 0;
    static size_t read(void *context, uint64_t offset, uint8_t *destination, size_t length) {
        auto *chain = static_cast<SuperChain *>(context);
        ++chain->reads;
        if (!destination || offset > chain->length || length > chain->length - size_t(offset)) return 0;
        memcpy(destination, chain->bytes + offset, length);
        return length;
    }
    EthernetFrameSource source() { return {this, read, length}; }
};

// The two storage pools are bounded separately: 32 ordinary slots and four
// 65535-byte superpacket slots, and exhausting one never stops the other
// until the shared descriptor ring itself fills. slot_capacity reports which
// pool a reservation chose, and publish validates against that capacity.
void tx_fifo_super_pools() {
    EthernetTxQueue queue;
    uint32_t index = 0;
    for (uint32_t slot = 0; slot < ethernet_tx_queue_slots; ++slot)
        CHECK(queue.reserve(index) && index == slot);
    CHECK(!queue.reserve(index) && queue.reserved() == ethernet_tx_queue_slots);
    queue.clear();
    for (uint32_t slot = 0; slot < ethernet_tx_super_slots; ++slot)
        CHECK(queue.reserve(index, ethernet_superpacket_limit) && index == slot);
    CHECK(!queue.reserve(index, ethernet_superpacket_limit) && queue.reserved() == ethernet_tx_super_slots);
    // The superpacket pool is exhausted but the ordinary pool is not.
    CHECK(queue.reserve(index) && index == ethernet_tx_super_slots);
    CHECK(queue.slot_capacity(index) == ethernet_frame_limit);
    for (uint32_t slot = ethernet_tx_super_slots + 1; slot < ethernet_tx_queue_slots; ++slot)
        CHECK(queue.reserve(index) && index == slot);
    // Now the shared ring is full: neither pool hands out another slot.
    CHECK(!queue.reserve(index));
    CHECK(!queue.reserve(index, ethernet_superpacket_limit));
    queue.clear();

    // slot_capacity reports the chosen pool, and publish is bounded by it.
    uint32_t ordinary = 0, super = 0;
    CHECK(queue.reserve(ordinary, ethernet_frame_limit) && queue.slot_capacity(ordinary) == ethernet_frame_limit);
    CHECK(queue.reserve(super, ethernet_frame_limit + 1) && queue.slot_capacity(super) == ethernet_superpacket_limit);
    uint16_t bytes = 0;
    CHECK(!queue.publish(ordinary, uint16_t(ethernet_frame_limit + 1)) && queue.count() == 0);
    CHECK(queue.publish(ordinary, uint16_t(ethernet_frame_limit)) && queue.count() == 1);
    CHECK(queue.publish(super, uint16_t(ethernet_superpacket_limit)) && queue.count() == 2);
    CHECK(queue.head(bytes) && bytes == ethernet_frame_limit);
    queue.clear();
    puts("PASS superpacket pools: 32 ordinary and 4 super slots bounded separately, pool chosen by requested bytes, "
         "publish refused beyond the slot's capacity");
}

// Ordinary and superpacket reservations share one descriptor ring: publish
// order is free, delivery order is reservation order, and each kind keeps
// its own bytes to the consumer.
void tx_fifo_super_order() {
    EthernetTxQueue queue;
    SuperChain chain;
    chain.length = 16384;
    for (uint32_t at = 0; at < chain.length; ++at)
        chain.bytes[at] = uint8_t(at * 31u + 7u);
    uint32_t first = 0, big = 0, last = 0;
    CHECK(queue.reserve(first) && queue.reserve(big, chain.length) && queue.reserve(last));
    CHECK(queue.slot_capacity(first) == ethernet_frame_limit &&
          queue.slot_capacity(big) == ethernet_superpacket_limit && queue.slot_capacity(last) == ethernet_frame_limit);
    memset(queue.slot(first), 0x11, 60);
    memcpy(queue.slot(big), chain.bytes, chain.length);
    memset(queue.slot(last), 0x33, 60);
    CHECK(!memcmp(queue.slot(big), chain.bytes, chain.length)); // staged in its slot
    // Publish out of order: tail, then the middle superpacket, then the head.
    uint16_t bytes = 0;
    CHECK(queue.publish(last, 60) && queue.count() == 0);
    CHECK(queue.publish(big, uint16_t(chain.length)) && queue.count() == 0);
    CHECK(queue.publish(first, 60) && queue.count() == 3);
    const uint8_t *head = queue.head(bytes);
    CHECK(head && bytes == 60 && head[0] == 0x11 && head[59] == 0x11);
    queue.pop();
    head = queue.head(bytes);
    CHECK(head && bytes == 16384 && !memcmp(head, chain.bytes, chain.length));
    queue.pop();
    head = queue.head(bytes);
    CHECK(head && bytes == 60 && head[0] == 0x33 && head[59] == 0x33);
    queue.pop();
    CHECK(queue.count() == 0 && queue.reserved() == 0 && !queue.head(bytes));
    puts("PASS mixed superpacket ordering: out-of-order publish, in-order delivery, exact bytes for each kind");
}

// A superpacket slot returns to its pool exactly when its reservation is
// done: a tail cancel at once, a non-tail cancel only when head() passes it,
// pop() after delivery, and clear() for every staged superpacket at once.
void tx_fifo_super_release() {
    EthernetTxQueue queue;
    uint32_t index = 0;
    // A tail cancel reclaims the slot: the whole pool is claimable again.
    CHECK(queue.reserve(index, ethernet_superpacket_limit));
    queue.cancel(index);
    CHECK(queue.reserved() == 0);
    for (uint32_t slot = 0; slot < ethernet_tx_super_slots; ++slot)
        CHECK(queue.reserve(index, ethernet_superpacket_limit) && index == slot);
    CHECK(!queue.reserve(index, ethernet_superpacket_limit));
    queue.clear();
    // A cancelled non-tail reservation still owns its storage:
    // ethernet_tx_super_slots-1 more claims fill the pool even though one
    // holder was discarded, and the claim frees only when head() discards
    // the cancelled entry. A failed reserve never writes its index
    // argument, but refused claims keep using `spare` so the test never
    // reads a stale value.
    uint32_t big = 0, after = 0;
    CHECK(queue.reserve(big, ethernet_superpacket_limit) && queue.reserve(after));
    queue.cancel(big);
    CHECK(queue.reserved() == 2 && queue.count() == 1);
    uint32_t held[ethernet_tx_super_slots - 1] = {0};
    for (uint32_t slot = 0; slot < ethernet_tx_super_slots - 1; ++slot)
        CHECK(queue.reserve(held[slot], ethernet_superpacket_limit));
    uint32_t spare = 0;
    CHECK(!queue.reserve(spare, ethernet_superpacket_limit));
    CHECK(queue.publish(after, 60));
    uint16_t bytes = 0;
    CHECK(queue.head(bytes) && bytes == 60); // discards the cancelled entry, then `after`
    queue.pop();
    uint32_t fresh = 0;
    CHECK(queue.reserve(fresh, ethernet_superpacket_limit)); // the freed claim
    CHECK(!queue.reserve(spare, ethernet_superpacket_limit));
    // Cancel every remaining holder: the pool is fully claimable again.
    queue.cancel(fresh);
    for (uint32_t slot = ethernet_tx_super_slots - 1; slot-- > 0;)
        queue.cancel(held[slot]);
    CHECK(queue.reserved() == 0);
    for (uint32_t slot = 0; slot < ethernet_tx_super_slots; ++slot)
        CHECK(queue.reserve(spare, ethernet_superpacket_limit));
    CHECK(!queue.reserve(spare, ethernet_superpacket_limit));
    queue.clear();
    // pop() releases a superpacket too: after two staged superpackets are
    // delivered and popped, the pool refills.
    uint32_t first = 0, second = 0;
    CHECK(queue.reserve(first, ethernet_superpacket_limit) && queue.reserve(second, ethernet_superpacket_limit));
    CHECK(queue.publish(first, 60) && queue.publish(second, 60));
    CHECK(queue.head(bytes) && bytes == 60);
    queue.pop();
    CHECK(queue.head(bytes) && bytes == 60);
    queue.pop();
    CHECK(queue.count() == 0 && queue.reserved() == 0);
    for (uint32_t slot = 0; slot < ethernet_tx_super_slots; ++slot)
        CHECK(queue.reserve(spare, ethernet_superpacket_limit));
    CHECK(!queue.reserve(spare, ethernet_superpacket_limit));
    queue.clear();
    // clear() drops staged superpackets and releases every one of their slots.
    for (uint32_t slot = 0; slot < ethernet_tx_super_slots; ++slot) {
        CHECK(queue.reserve(spare, ethernet_superpacket_limit));
        CHECK(queue.publish(spare, 60));
    }
    CHECK(queue.reserve(spare));
    CHECK(queue.publish(spare, 60));
    queue.clear();
    for (uint32_t slot = 0; slot < ethernet_tx_super_slots; ++slot)
        CHECK(queue.reserve(spare, ethernet_superpacket_limit));
    CHECK(!queue.reserve(spare, ethernet_superpacket_limit));
    puts("PASS superpacket release: tail cancel immediate, non-tail cancel at the head, pop and clear return every "
         "slot");
}

// room_for() says what reserve_exact() would, and claims nothing.
void tx_fifo_room_for() {
    EthernetTxQueue queue;
    using R = EthernetTxQueue::ReserveResult;
    uint32_t index = 0;
    CHECK(!queue.room_for(0) && !queue.room_for(ethernet_superpacket_limit + 1));
    CHECK(queue.room_for(60) && queue.room_for(ethernet_superpacket_limit) && queue.reserved() == 0);
    for (uint32_t slot = 0; slot < ethernet_tx_super_slots; ++slot) {
        CHECK(queue.room_for(ethernet_superpacket_limit));
        CHECK(queue.reserve_exact(index, ethernet_superpacket_limit) == R::ok);
    }
    // The large pool is booked, the descriptors are not.
    CHECK(!queue.room_for(ethernet_superpacket_limit) && !queue.room_for(ethernet_frame_limit + 1));
    CHECK(queue.reserve_exact(index, ethernet_superpacket_limit) == R::super_full);
    CHECK(queue.room_for(ethernet_frame_limit) && queue.room_for(60));
    for (uint32_t slot = ethernet_tx_super_slots; slot < ethernet_tx_queue_slots; ++slot)
        CHECK(queue.room_for(60) && queue.reserve_exact(index, 60) == R::ok);
    CHECK(!queue.room_for(60) && queue.reserve_exact(index, 60) == R::descriptor_full);
    // Sending the oldest frame gives back a descriptor and its large slot.
    CHECK(queue.publish(0, 60));
    uint16_t bytes = 0;
    CHECK(queue.head(bytes) && bytes == 60);
    queue.pop();
    CHECK(queue.room_for(60) && queue.room_for(ethernet_superpacket_limit));
    queue.clear();
    CHECK(queue.room_for(ethernet_superpacket_limit));
}

// reserve_exact() answers with the reason a claim failed: inconsistent for
// a length no frame can carry (0 or beyond the ceiling), descriptor_full
// before any pool is consulted, super_full only for frames that truly need
// a large slot. The highest slot (bit ethernet_tx_super_slots-1) releases
// exactly like a low one, and an LSO frame that still fits the ordinary
// limit (9015..9024) reserves while the whole large pool is booked.
void tx_fifo_reserve_exact() {
    EthernetTxQueue queue;
    using R = EthernetTxQueue::ReserveResult;
    uint32_t index = 0xA5;
    CHECK(queue.reserve_exact(index, 0) == R::inconsistent && index == 0xA5);
    CHECK(queue.reserve_exact(index, ethernet_superpacket_limit + 1) == R::inconsistent &&
          index == 0xA5); // 0 and >65535: caller bugs
    for (uint32_t slot = 0; slot < ethernet_tx_queue_slots; ++slot)
        CHECK(queue.reserve_exact(index, 60) == R::ok && index == slot);
    index = 0xA5;
    CHECK(queue.reserve_exact(index, 60) == R::descriptor_full && index == 0xA5); // the ring answers first
    CHECK(queue.reserve_exact(index, ethernet_superpacket_limit) == R::descriptor_full &&
          index == 0xA5); // even for a big frame
    queue.clear();
    uint32_t held[ethernet_tx_super_slots] = {0};
    for (uint32_t slot = 0; slot < ethernet_tx_super_slots; ++slot)
        CHECK(queue.reserve_exact(held[slot], ethernet_superpacket_limit) == R::ok &&
              held[slot] == slot); // every bit, up to the top
    index = 0xA5;
    CHECK(queue.reserve_exact(index, ethernet_superpacket_limit) == R::super_full && index == 0xA5);
    queue.cancel(held[ethernet_tx_super_slots - 1]); // tail: the high bit frees
    CHECK(queue.reserve_exact(index, ethernet_superpacket_limit) == R::ok &&
          index == ethernet_tx_super_slots - 1); // ... and is reissued
    CHECK(queue.reserve_exact(index, ethernet_superpacket_limit) == R::super_full);
    for (uint32_t size = ethernet_frame_limit - 9; size <= ethernet_frame_limit; ++size)
        CHECK(queue.reserve_exact(index, size) == R::ok); // 9015..9024: ordinary
    CHECK(queue.reserve_exact(index, ethernet_frame_limit + 1) == R::super_full);
    puts("PASS reserve_exact reasons: inconsistent lengths, the ring before "
         "the pool, super_full only for oversized frames, and the high slot "
         "released by a tail cancel and reissued");
}

// The pool edges are hard: a runt and anything beyond the 65535 superpacket
// ceiling are refused through push() and reserve(), read nothing, claim no
// slot, and leave the FIFO untouched.
void tx_fifo_super_refusal() {
    EthernetTxQueue queue;
    SuperChain chain;
    uint16_t bytes = 1;
    for (uint32_t at = 0; at < 60; ++at)
        chain.bytes[at] = uint8_t(at);
    chain.length = 60;
    CHECK(queue.push(chain.source(), bytes) == EthernetTxQueue::Result::ok && bytes == 60);
    chain.length = 13;
    chain.reads = 0;
    CHECK(queue.push(chain.source(), bytes) == EthernetTxQueue::Result::refused && !bytes && !chain.reads);
    chain.length = ethernet_superpacket_limit + 1;
    chain.reads = 0;
    CHECK(queue.push(chain.source(), bytes) == EthernetTxQueue::Result::refused && !bytes && !chain.reads);
    CHECK(queue.count() == 1 && queue.reserved() == 1); // the FIFO is unchanged
    uint32_t spare = 0, room = 0;
    CHECK(!queue.reserve(spare, ethernet_superpacket_limit + 1) && queue.reserved() == 1);
    CHECK(queue.reserve(room, ethernet_superpacket_limit)); // the ceiling itself fits
    queue.cancel(room);
    const uint8_t *head = queue.head(bytes);
    CHECK(head && bytes == 60 && !memcmp(head, chain.bytes, 60));
    queue.pop();
    CHECK(queue.count() == 0 && queue.reserved() == 0);
    puts("PASS superpacket refusal: 13 and 65536 refused without a slot or a read, 65535 claimable, FIFO untouched");
}

// One full 65535-byte superpacket through the producer path: the slot spans
// both pools' boundary exactly, the staged bytes come back byte for byte, and
// pop returns the slot. Staging directly (reserve/slot/publish) is the frame-
// agnostic route; push() admits a superpacket only for a segmentation
// request, which tx_fifo_lso covers with real frames.
void tx_fifo_superpacket() {
    EthernetTxQueue queue;
    SuperChain chain;
    chain.length = ethernet_superpacket_limit;
    for (uint32_t at = 0; at < chain.length; ++at)
        chain.bytes[at] = uint8_t(at * 197u + (at >> 11));
    uint32_t index = 0;
    CHECK(queue.reserve(index, ethernet_superpacket_limit) && queue.slot_capacity(index) == ethernet_superpacket_limit);
    memcpy(queue.slot(index), chain.bytes, chain.length);
    uint16_t bytes = 0;
    CHECK(queue.publish(index, uint16_t(ethernet_superpacket_limit)));
    const uint8_t *head = queue.head(bytes);
    CHECK(head && bytes == ethernet_superpacket_limit && !memcmp(head, chain.bytes, ethernet_superpacket_limit));
    queue.pop();
    CHECK(queue.count() == 0 && queue.reserved() == 0);
    for (uint32_t slot = 0; slot < ethernet_tx_super_slots; ++slot)
        CHECK(queue.reserve(index, ethernet_superpacket_limit)); // pop returned the slot
    CHECK(!queue.reserve(index, ethernet_superpacket_limit));
    puts("PASS superpacket round trip: 65535 bytes staged in one super slot, delivered byte for byte, slot returned by "
         "pop");
}
}; // namespace

void rx_ring() {
    EthernetRxRing ring;
    uint8_t wire[ethernet_frame_limit]{};
    for (uint32_t index = 0; index < 60; ++index)
        wire[index] = uint8_t(index);
    uint16_t bytes = 0;
    for (uint32_t index = 0; index < ethernet_rx_ready_slots; ++index) {
        wire[59] = uint8_t(index);
        CHECK(ring.push(wire, 60) && ring.count() == index + 1);
    }
    CHECK(!ring.push(wire, 60) && ring.count() == ethernet_rx_ready_slots);
    CHECK(!ring.push(wire, 59)); // runt: never queued
    uint8_t out[ethernet_frame_limit]{};
    CHECK(!ring.take(out, 59, bytes)); // too small: nothing consumed
    CHECK(ring.count() == ethernet_rx_ready_slots);
    for (uint32_t index = 0; index < ethernet_rx_ready_slots; ++index) {
        CHECK(ring.take(out, sizeof out, bytes) && bytes == 60 && out[59] == uint8_t(index));
    }
    CHECK(!ring.take(out, sizeof out, bytes) && !bytes);
    CHECK(ring.push(wire, 9014) && ring.take(out, sizeof out, bytes) && bytes == 9014);
    ring.clear();
    CHECK(ring.count() == 0);
    puts("PASS receive ring: bounded depth, overflow, runt refusal, short caller buffer, order");
}

struct RxPacket {
    uint8_t data[ethernet_rx_frame_limit]{}; // holds an aggregate too
    uint32_t length = 0;                     // wire length, then payload after the header split
    unsigned freed = 0;
    bool copied = false;
    bool header_set = false;
    uint32_t header_bytes = 0, data_offset = 0, payload = 0;
};

struct RxHarness {
    RxPacket packet;
    unsigned allocations = 0, frees = 0, deliveries = 0;
    bool fail_allocate = false, fail_copy = false, fail_frame = false;
    // Segment recorder: `hook_lro_info` models a platform that has one,
    // `fail_lro_info` one that cannot label the packet.
    bool fail_lro_info = false, hook_lro_info = true;
    unsigned lro_calls = 0;
    uint8_t lro_seen = 0;
    bool hook_vlan = false;
    uint32_t vlan_seen = 0;
    int deliver_error = 0;
    bool verify = false;
    const uint8_t *expected = nullptr;
    uint32_t expected_length = 0;

    static void *allocate(void *context, uint32_t bytes) {
        auto *harness = static_cast<RxHarness *>(context);
        if (harness->fail_allocate) return nullptr;
        ++harness->allocations;
        harness->packet = RxPacket{};
        harness->packet.length = bytes;
        return &harness->packet;
    }
    static bool copy(void *context, void *packet, const uint8_t *frame, uint32_t bytes) {
        auto *harness = static_cast<RxHarness *>(context);
        if (harness->fail_copy) return false;
        auto *wire = static_cast<RxPacket *>(packet);
        memcpy(wire->data, frame, bytes);
        wire->copied = true;
        return true;
    }
    static bool frame(void *context, void *packet, uint32_t header_bytes) {
        auto *harness = static_cast<RxHarness *>(context);
        auto *wire = static_cast<RxPacket *>(packet);
        if (harness->fail_frame || header_bytes > wire->length) return false;
        // Model mbuf_pkthdr_setheader + mbuf_adj: the header stays at the start
        // of the storage and the packet length shrinks to the payload.
        wire->header_set = true;
        wire->header_bytes = header_bytes;
        wire->data_offset = header_bytes;
        wire->payload = wire->length - header_bytes;
        wire->length -= header_bytes;
        return true;
    }
    static void release(void *context, void *packet) {
        auto *harness = static_cast<RxHarness *>(context);
        auto *wire = static_cast<RxPacket *>(packet);
        ++wire->freed;
        CHECK(wire->freed == 1); // never twice
        ++harness->frees;
    }
    static int deliver(void *context, void *packet) {
        auto *harness = static_cast<RxHarness *>(context);
        auto *wire = static_cast<RxPacket *>(packet);
        ++harness->deliveries;
        if (harness->verify && harness->expected) {
            CHECK(wire->header_set && wire->header_bytes == ethernet_l2_header_bytes);
            CHECK(wire->length == harness->expected_length - ethernet_l2_header_bytes);
            CHECK(wire->payload == wire->length);
            CHECK(wire->data_offset == ethernet_l2_header_bytes);
            CHECK(!memcmp(wire->data, harness->expected, ethernet_l2_header_bytes));
            CHECK(!memcmp(wire->data + wire->data_offset, harness->expected + 14, wire->length));
        }
        // ifnet_input consumes the mbuf on both paths; the fake does too.
        release(context, packet);
        return harness->deliver_error;
    }
    static bool vlan(void *context, void *, uint16_t tci) {
        static_cast<RxHarness *>(context)->vlan_seen = 0x10000u | tci;
        return true;
    }
    static bool lro_info(void *context, void *, uint8_t segments) {
        auto *harness = static_cast<RxHarness *>(context);
        ++harness->lro_calls;
        harness->lro_seen = segments;
        return !harness->fail_lro_info;
    }
    EthernetReceiveOps ops() {
        EthernetReceiveOps o{this, allocate, copy, frame, release, deliver};
        o.lro_info = hook_lro_info ? lro_info : nullptr;
        o.vlan = hook_vlan ? vlan : nullptr;
        return o;
    }
};

// The receive checksum claim decoded from one 64-byte CQE. `opcode` selects
// the completion type; the fragment flag in rx_type defaults to clear.
EthernetRxChecksum rx_claim(uint8_t byte0, uint8_t rx_ok, uint8_t rx_type, uint32_t opcode = ethernet_cqe_resp_send,
                            bool receive = true, bool error = false) {
    uint8_t cqe[64]{};
    cqe[0] = byte0;
    cqe[28] = rx_ok;
    cqe[29] = rx_type;
    cqe[0x3F] = uint8_t((opcode << 4) | 0);
    EthernetCompletion completion{};
    completion.receive = receive;
    completion.error = error;
    completion.tunnelled = (byte0 & 0x01) != 0;
    return completion.checksum();
}

// One decoded synthetic completion: the three fields must come out of the
// exact CQE bytes and the policy must run on them.
void check_rx_claim(uint8_t byte0, uint8_t rx_ok, uint8_t rx_type, EthernetRxChecksum want) {
    uint8_t cqe[64]{};
    cqe[0] = byte0;
    cqe[28] = rx_ok;
    cqe[29] = rx_type;
    cqe[0x3F] = uint8_t((ethernet_cqe_resp_send << 4) | 0);
    EthernetCompletion completion{};
    CHECK(decode_ethernet_cqe(cqe, 0, 5, completion));
    CHECK(completion.receive && !completion.error);
    CHECK(completion.rx_ok == rx_ok && completion.rx_type == rx_type);
    CHECK(completion.tunnelled == ((byte0 & 0x01) != 0));
    CHECK(completion.checksum() == want);
}

void rx_checksum_decode() {
    // Both headers positively validated, of one family and a known L4 type:
    // a claim. L3 1 is IPv6 and 2 is IPv4; L4 1..4 are the TCP and UDP
    // variants, and any other ok pattern beyond bits 1 and 2 still claims.
    check_rx_claim(0, 0x06, 0x18, EthernetRxChecksum::ipv4); // IPv4 TCP
    check_rx_claim(0, 0x06, 0x38, EthernetRxChecksum::ipv4); // TCP variant 3
    check_rx_claim(0, 0x06, 0x48, EthernetRxChecksum::ipv4); // TCP variant 4
    check_rx_claim(0, 0x06, 0x28, EthernetRxChecksum::ipv4); // IPv4 UDP
    check_rx_claim(0, 0x0e, 0x18, EthernetRxChecksum::ipv4); // ok bits 1,2,3
    check_rx_claim(0, 0x06, 0x24, EthernetRxChecksum::ipv6); // IPv6 UDP
    check_rx_claim(0, 0x06, 0x14, EthernetRxChecksum::ipv6); // IPv6 TCP
    // A fragment makes no claim whatever else says.
    check_rx_claim(0, 0x06, 0x98, EthernetRxChecksum::none);
    // A tunnelled packet makes no claim whatever else says.
    check_rx_claim(1, 0x06, 0x18, EthernetRxChecksum::none);
    // Both ok bits missing, each one alone missing, and only bit 0 set.
    CHECK(rx_claim(0, 0x00, 0x18) == EthernetRxChecksum::none);
    CHECK(rx_claim(0, 0x02, 0x18) == EthernetRxChecksum::none); // no L4_OK
    CHECK(rx_claim(0, 0x04, 0x18) == EthernetRxChecksum::none); // no L3_OK
    CHECK(rx_claim(0, 0x01, 0x18) == EthernetRxChecksum::none); // only bit 0
    // Unknown L4 types (0 and 5..7) claim nothing even with everything else
    // valid; unknown L3 types (0 and 3) likewise.
    CHECK(rx_claim(0, 0x06, 0x08) == EthernetRxChecksum::none); // L4 type 0
    CHECK(rx_claim(0, 0x06, 0x58) == EthernetRxChecksum::none); // L4 type 5
    CHECK(rx_claim(0, 0x06, 0x68) == EthernetRxChecksum::none); // L4 type 6
    CHECK(rx_claim(0, 0x06, 0x78) == EthernetRxChecksum::none); // L4 type 7
    CHECK(rx_claim(0, 0x06, 0x20) == EthernetRxChecksum::none); // L3 type 0
    CHECK(rx_claim(0, 0x06, 0x2c) == EthernetRxChecksum::none); // L3 type 3
    // REQ_ERR is a receive completion marked as an error; any error claims
    // nothing.
    CHECK(rx_claim(0, 0x06, 0x18, ethernet_cqe_resp_send, true, true) == EthernetRxChecksum::none); // receive + error
    // A send completion is not a receive: never a claim, whatever it carries.
    CHECK(rx_claim(0, 0x06, 0x18, ethernet_cqe_req) == EthernetRxChecksum::none);
    CHECK(rx_claim(0, 0x06, 0x18, ethernet_cqe_req, false, false) == EthernetRxChecksum::none);
    // INVALID is never a completion: the decode refuses it, whatever carries.
    uint8_t cqe[64]{};
    cqe[28] = 0x06;
    cqe[29] = 0x18;
    cqe[0x3F] = uint8_t((15 << 4) | 0);
    EthernetCompletion completion{};
    CHECK(!decode_ethernet_cqe(cqe, 0, 5, completion));
    puts("PASS RX checksum decode: families and L4 types claim, missing ok bits, "
         "unknown types, fragments, tunnels, errors and sends claim nothing");
}

void rx_ring_checksum() {
    EthernetRxRing ring;
    uint8_t wire[60]{};
    memset(wire, 0xa5, sizeof wire);
    uint16_t bytes = 0;
    EthernetRxChecksum claim = EthernetRxChecksum::ipv6;
    // A push without a claim makes none; claims travel with their own frame
    // in FIFO order; a claim is not read twice.
    CHECK(ring.push(wire, 60));
    CHECK(ring.push(wire, 60, EthernetRxChecksum::ipv4));
    CHECK(ring.push(wire, 60, EthernetRxChecksum::ipv6));
    CHECK(ring.count() == 3);
    uint8_t out[ethernet_frame_limit]{};
    CHECK(ring.take(out, sizeof out, bytes, &claim) && bytes == 60 && claim == EthernetRxChecksum::none);
    CHECK(ring.take(out, sizeof out, bytes, &claim) && claim == EthernetRxChecksum::ipv4);
    // The slot behind a taken frame is cleared, so a reused slot cannot carry
    // the old claim: push a bare frame into the third position and it is none.
    CHECK(ring.push(wire, 60));
    CHECK(ring.take(out, sizeof out, bytes, &claim) && claim == EthernetRxChecksum::ipv6);
    CHECK(ring.take(out, sizeof out, bytes, &claim) && claim == EthernetRxChecksum::none);
    // The optional out-parameter: taking without one still works.
    CHECK(ring.push(wire, 60, EthernetRxChecksum::ipv6) && ring.take(out, sizeof out, bytes) && bytes == 60);
    // An overflowing push does not queue and so cannot move a claim in.
    EthernetRxRing tight;
    CHECK(tight.push(wire, 60, EthernetRxChecksum::ipv6));
    for (uint32_t index = 1; index < ethernet_rx_ready_slots; ++index)
        CHECK(tight.push(wire, 60));
    CHECK(!tight.push(wire, 60, EthernetRxChecksum::ipv4) && tight.count() == ethernet_rx_ready_slots);
    puts("PASS RX ring claims: default none, per-slot carry, cleared after take, "
         "optional out-parameter");
}

struct ClaimHarness {
    RxPacket packet;
    unsigned allocations = 0, frees = 0, deliveries = 0, claims = 0;
    EthernetRxChecksum recorded = EthernetRxChecksum::ipv6; // dirty before use
    bool fail_claim = false;
    static void *allocate(void *context, uint32_t bytes) {
        auto *harness = static_cast<ClaimHarness *>(context);
        ++harness->allocations;
        harness->packet = RxPacket{};
        harness->packet.length = bytes;
        return &harness->packet;
    }
    static bool copy(void *, void *packet, const uint8_t *frame, uint32_t bytes) {
        memcpy(static_cast<RxPacket *>(packet)->data, frame, bytes);
        return true;
    }
    static bool frame(void *, void *packet, uint32_t header_bytes) {
        auto *wire = static_cast<RxPacket *>(packet);
        if (header_bytes > wire->length) return false;
        wire->header_set = true;
        wire->header_bytes = header_bytes;
        wire->length -= header_bytes;
        return true;
    }
    static void release(void *context, void *packet) {
        ++static_cast<RxPacket *>(packet)->freed;
        ++static_cast<ClaimHarness *>(context)->frees;
    }
    static bool checksum(void *context, void *, EthernetRxChecksum claim) {
        auto *harness = static_cast<ClaimHarness *>(context);
        ++harness->claims;
        harness->recorded = claim;
        return !harness->fail_claim;
    }
    static int deliver(void *context, void *packet) {
        auto *harness = static_cast<ClaimHarness *>(context);
        ++harness->deliveries;
        release(context, packet); // ifnet_input consumes on both paths
        return 0;
    }
    EthernetReceiveOps ops() { return {this, allocate, copy, frame, release, deliver, checksum}; }
};

void rx_receive_claim() {
    uint8_t frame[60]{};
    frame[0] = 0xff;
    frame[1] = 0xff;
    frame[2] = 0xff;
    frame[6] = 0x02;
    frame[12] = 0x08;
    frame[13] = 0x06;
    ClaimHarness harness;
    auto report = ethernet_receive_frame(harness.ops(), frame, 60, EthernetRxChecksum::ipv4);
    CHECK(report.delivered && !report.dropped && harness.deliveries == 1);
    CHECK(harness.claims == 1 && harness.recorded == EthernetRxChecksum::ipv4);
    // A callback that cannot record (no mbuf, or the platform refuses) still
    // delivers the frame: BSD verifies it itself.
    harness = ClaimHarness{};
    harness.fail_claim = true;
    report = ethernet_receive_frame(harness.ops(), frame, 60, EthernetRxChecksum::ipv6);
    CHECK(report.delivered && !report.dropped && harness.deliveries == 1);
    CHECK(harness.claims == 1 && harness.recorded == EthernetRxChecksum::ipv6);
    // An ops set without a checksum callback delivers a claimed frame too,
    // and `none` never calls the callback at all.
    harness = ClaimHarness{};
    EthernetReceiveOps plain = harness.ops();
    plain.checksum = nullptr;
    report = ethernet_receive_frame(plain, frame, 60, EthernetRxChecksum::ipv4);
    CHECK(report.delivered && harness.deliveries == 1);
    harness = ClaimHarness{};
    report = ethernet_receive_frame(harness.ops(), frame, 60);
    CHECK(report.delivered && harness.deliveries == 1);
    CHECK(harness.claims == 0 && harness.recorded == EthernetRxChecksum::ipv6);
    // A frame refused before framing never reaches the claim callback.
    harness = ClaimHarness{};
    report = ethernet_receive_frame(harness.ops(), frame, 59);
    CHECK(report.dropped && harness.claims == 0 && !harness.deliveries);
    puts("PASS RX receive claim: recorded before delivery, refusal still delivers, "
         "no callback and no claim still deliver, runt never claims");
}

void receive_policy() {
    uint8_t frame[ethernet_frame_limit]{};
    // A 60-byte ARP frame: the 14-byte header is split and the packet handed
    // to ifnet_input is the 46-byte payload with the header pointer retained.
    frame[0] = 0xff;
    frame[1] = 0xff;
    frame[2] = 0xff;
    frame[3] = 0xff;
    frame[4] = 0xff;
    frame[5] = 0xff;
    frame[6] = 0x02;
    frame[7] = 0;
    frame[8] = 0;
    frame[9] = 0;
    frame[10] = 0;
    frame[11] = 1;
    frame[12] = 0x08;
    frame[13] = 0x06;
    for (uint32_t index = 14; index < 60; ++index)
        frame[index] = uint8_t(index);
    RxHarness harness;
    harness.verify = true;
    harness.expected = frame;
    harness.expected_length = 60;
    auto report = ethernet_receive_frame(harness.ops(), frame, 60);
    CHECK(report.delivered && !report.dropped && !report.error && report.released == 0);
    CHECK(report.payload == 60 - ethernet_l2_header_bytes);
    CHECK(harness.allocations == 1 && harness.frees == 1 && harness.deliveries == 1);
    CHECK(harness.packet.copied && harness.packet.freed == 1);
    CHECK(harness.packet.header_set && harness.packet.header_bytes == 14);
    CHECK(harness.packet.length == 46 && harness.packet.payload == 46);
    CHECK(harness.packet.data[12] == 0x08 && harness.packet.data[13] == 0x06);
    CHECK(harness.packet.data[14] == frame[14]);
    for (const uint16_t length : {0, 13, 59, 9015}) {
        harness = RxHarness{};
        report = ethernet_receive_frame(harness.ops(), frame, length);
        CHECK(report.dropped && report.error == EINVAL && !report.delivered);
        CHECK(report.stage == EthernetReceiveStage::frame);
        CHECK(!harness.allocations && !harness.frees && !harness.deliveries);
    }
    // Allocation failure: nothing to free.
    harness = RxHarness{};
    harness.fail_allocate = true;
    report = ethernet_receive_frame(harness.ops(), frame, 60);
    CHECK(report.dropped && report.error == ENOBUFS && !report.released);
    CHECK(report.stage == EthernetReceiveStage::allocate);
    CHECK(!harness.allocations && !harness.frees && !harness.deliveries);
    // Copy failure: this policy owns the packet and frees it exactly once.
    harness = RxHarness{};
    harness.fail_copy = true;
    report = ethernet_receive_frame(harness.ops(), frame, 60);
    CHECK(report.dropped && report.error == EIO && report.released == 1);
    CHECK(report.stage == EthernetReceiveStage::copy);
    CHECK(harness.allocations == 1 && harness.frees == 1 && !harness.deliveries);
    // Framing failure: the packet never reaches BSD, so it is released once.
    harness = RxHarness{};
    harness.fail_frame = true;
    report = ethernet_receive_frame(harness.ops(), frame, 60);
    CHECK(report.dropped && report.error == EIO && report.released == 1);
    CHECK(report.stage == EthernetReceiveStage::frame);
    CHECK(harness.allocations == 1 && harness.frees == 1 && !harness.deliveries);
    // Delivery failure: ifnet_input already consumed the packet; the policy
    // must not free it again.
    harness = RxHarness{};
    harness.deliver_error = EIO;
    report = ethernet_receive_frame(harness.ops(), frame, 60);
    CHECK(report.dropped && report.error == EIO && report.released == 0);
    CHECK(report.stage == EthernetReceiveStage::deliver);
    CHECK(harness.allocations == 1 && harness.frees == 1 && harness.deliveries == 1);
    // Invalid descriptors are refused before any callback runs.
    EthernetReceiveOps missing{};
    report = ethernet_receive_frame(missing, frame, 60);
    CHECK(report.error == EINVAL && !report.released);
    puts("PASS receive policy: length validation, BSD header split, allocation/copy/frame failure, ifnet ownership");
}

// The ring carries the segment count with the frame: an aggregate arrives
// labelled, an ordinary frame reads back zero, and the slot clears on take.
// A slot now holds one 64 KiB posted buffer, so the maximum representable
// uint16_t frame — 65,535 bytes, exactly the limit — is stored, and no
// uint16_t length exists above the limit to refuse.
void rx_ring_lro_segments() {
    EthernetRxRing ring;
    std::vector<uint8_t> data(64);
    for (unsigned i = 0; i < data.size(); ++i)
        data[i] = uint8_t(i);
    uint8_t out[ethernet_rx_frame_limit]{};
    uint16_t bytes = 0;
    uint8_t segments = 0xAA;
    CHECK(ring.push(data.data(), 64)); // default: no segments
    CHECK(ring.take(out, sizeof out, bytes, nullptr, &segments));
    CHECK(bytes == 64 && segments == 0 && !memcmp(out, data.data(), 64));
    CHECK(ring.push(data.data(), 64, EthernetRxChecksum::none, 0, 3));
    segments = 0xAA;
    CHECK(ring.take(out, sizeof out, bytes, nullptr, &segments));
    CHECK(bytes == 64 && segments == 3); // second take, fresh slot
    CHECK(ring.push(data.data(), 64, EthernetRxChecksum::none, 0, 3));
    CHECK(ring.take(out, sizeof out, bytes)); // count not requested
    CHECK(ring.push(data.data(), 64));        // reused slot is ordinary
    segments = 0xAA;
    CHECK(ring.take(out, sizeof out, bytes, nullptr, &segments) && segments == 0);
    // The capacity boundary: uint16_t(65535) equals the limit and fits the
    // slot exactly. There is deliberately no refusal-at-limit-plus-one check:
    // 65,535 is the largest representable length, so that case cannot be
    // built. A small take buffer still refuses the stored frame untouched.
    std::vector<uint8_t> full(65535, 0x5c);
    CHECK(ring.push(full.data(), uint16_t(65535), EthernetRxChecksum::ipv4, 1, 2));
    CHECK(ring.count() == 1);
    { // The take side honours capacity: one byte short refuses untouched.
        std::vector<uint8_t> short_out(65534);
        uint16_t probe = 0;
        CHECK(!ring.take(short_out.data(), short_out.size(), probe));
        CHECK(probe == 0 && ring.count() == 1);
    }
    EthernetRxChecksum claim = EthernetRxChecksum::none;
    segments = 0;
    CHECK(ring.take(out, sizeof out, bytes, &claim, &segments));
    CHECK(bytes == 65535 && claim == EthernetRxChecksum::ipv4 && segments == 2);
    CHECK(out[0] == 0x5c && out[65534] == 0x5c);
    CHECK(!ring.take(out, sizeof out, bytes));
    puts("PASS receive ring segments: count rides with the frame, cleared after "
         "take, the slot stores the maximum representable 65535-byte frame at "
         "the limit");
}

// An aggregate may exceed the single-frame ceiling but must never be handed
// to the stack unlabelled: without a segment recorder, or with one that
// refuses, the packet is released exactly once and dropped at `frame`.
void receive_lro_aggregates() {
    uint8_t frame[ethernet_rx_frame_limit]{};
    for (unsigned i = 0; i < 6; ++i)
        frame[i] = 0xff;
    frame[6] = 0x02;
    frame[11] = 1;
    frame[12] = 0x08;
    frame[13] = 0x00;
    for (uint32_t i = 14; i < sizeof frame; ++i)
        frame[i] = uint8_t(i);
    { // segments with a working recorder: delivered, count recorded.
        RxHarness harness;
        harness.verify = true;
        harness.expected = frame;
        harness.expected_length = 60;
        const auto report = ethernet_receive_frame(harness.ops(), frame, 60, EthernetRxChecksum::none, 2);
        CHECK(report.delivered && !report.dropped && report.released == 0);
        CHECK(harness.lro_calls == 1 && harness.lro_seen == 2);
        CHECK(harness.deliveries == 1 && harness.packet.copied);
    }
    { // No recorder: the aggregate is refused at `frame`, packet freed once.
        RxHarness harness;
        harness.hook_lro_info = false;
        const auto report = ethernet_receive_frame(harness.ops(), frame, 60, EthernetRxChecksum::none, 2);
        CHECK(!report.delivered && report.dropped && report.error == EIO);
        CHECK(report.stage == EthernetReceiveStage::frame && report.released == 1);
        CHECK(harness.allocations == 1 && harness.frees == 1 && !harness.deliveries);
    }
    { // A recorder that refuses: the same.
        RxHarness harness;
        harness.fail_lro_info = true;
        const auto report = ethernet_receive_frame(harness.ops(), frame, 60, EthernetRxChecksum::none, 2);
        CHECK(!report.delivered && report.dropped && report.error == EIO);
        CHECK(report.stage == EthernetReceiveStage::frame && report.released == 1);
        CHECK(harness.allocations == 1 && harness.frees == 1 && !harness.deliveries);
    }
    { // An ordinary frame never reaches the recorder.
        RxHarness harness;
        const auto report = ethernet_receive_frame(harness.ops(), frame, 60);
        CHECK(report.delivered && harness.lro_calls == 0);
    }
    { // The ceiling: 12000 bytes is refused outright without segments...
        RxHarness harness;
        const auto report = ethernet_receive_frame(harness.ops(), frame, 12000);
        CHECK(report.dropped && report.error == EINVAL);
        CHECK(report.stage == EthernetReceiveStage::frame);
        CHECK(!harness.allocations && !harness.frees && !harness.deliveries);
    }
    { // ...and passes as a labelled aggregate, whole.
        RxHarness harness;
        harness.verify = true;
        harness.expected = frame;
        harness.expected_length = 12000;
        const auto report = ethernet_receive_frame(harness.ops(), frame, 12000, EthernetRxChecksum::none, 3);
        CHECK(report.delivered && harness.deliveries == 1 && harness.lro_seen == 3);
        CHECK(report.payload == 12000 - ethernet_l2_header_bytes);
        CHECK(harness.packet.length == 12000 - ethernet_l2_header_bytes);
        CHECK(harness.packet.data[12000 - 1] == frame[12000 - 1]);
    }
    puts("PASS receive aggregates: labelled delivery, unlabelled release-and-drop "
         "at frame, ordinary path untouched, aggregate-only ceiling");
}

// The experimental five-tuple group and entry: the ip_proto command plus
// sport/dport masks and both IPv4 masks (group), or their values (entry).
// Everything else stays byte-identical, the group carries no values, and
// every ip_proto refusal is preserved with the buffer untouched.
void tcp_flow_group_entry() {
    uint8_t command[1024 + 8], reference[1024 + 8];
    memset(command, 0xa5, sizeof command);
    memset(reference, 0xa5, sizeof reference);
    CHECK(encode_create_tcp_flow_group(command, sizeof command, 0x77, 0, 3) == 1024);
    CHECK(u16(command) == cmd_create_flow_group);
    CHECK(u24(command + 21) == 0x77);
    CHECK(u32(command + 28) == 0);                           // first index
    CHECK(u32(command + 36) == 3);                           // last index
    CHECK(get_bits(command, 1024, 0x280, 8) == 0xff);        // ip_protocol mask kept
    CHECK(get_bits(command, 1024, 0x292, 1) == 1);           // frag mask kept
    CHECK(get_bits(command, 1024, 0x2a0, 16) == 0xffff);     // tcp_sport mask
    CHECK(get_bits(command, 1024, 0x2b0, 16) == 0xffff);     // tcp_dport mask
    CHECK(get_bits(command, 1024, 0x360, 32) == 0xffffffff); // src IPv4 mask
    CHECK(get_bits(command, 1024, 0x3e0, 32) == 0xffffffff); // dst IPv4 mask
    // A group matches nothing by itself: every value half stays zero.
    CHECK(get_bits(command, 1024, 0x4a0, 16) == 0);
    CHECK(get_bits(command, 1024, 0x4b0, 16) == 0);
    CHECK(get_bits(command, 1024, 0x560, 32) == 0);
    CHECK(get_bits(command, 1024, 0x5e0, 32) == 0);
    // The ip_proto group plus exactly the twelve mask bytes.
    CHECK(encode_create_ip_proto_group(reference, sizeof reference, 0x77, 0, 3, 6) == 1024);
    static const unsigned mask_bytes[] = {84, 85, 86, 87, 108, 109, 110, 111, 124, 125, 126, 127};
    bool masks_only = true;
    for (unsigned i = 0; i < 1024; ++i) {
        bool masked = false;
        for (unsigned b : mask_bytes)
            masked = masked || (b == i);
        if (masked) {
            if (reference[i] != 0 || command[i] != 0xff) masks_only = false;
        } else if (command[i] != reference[i])
            masks_only = false;
    }
    CHECK(masks_only);
    CHECK(command[1024] == 0xa5);
    // Refusals match the ip_proto group, none touching the buffer.
    memset(command, 0xa5, sizeof command);
    CHECK(encode_create_tcp_flow_group(command, 1023, 0x77, 0, 3) == 0);
    CHECK(encode_create_tcp_flow_group(command, sizeof command, 0x1000000, 0, 3) == 0);
    CHECK(encode_create_tcp_flow_group(command, sizeof command, 0x77, 3, 0) == 0);
    CHECK(encode_create_tcp_flow_group(command, sizeof command, 0x77, 0, 64) == 0);
    CHECK(encode_create_tcp_flow_group(nullptr, sizeof command, 0x77, 0, 3) == 0);
    for (unsigned i = 0; i < sizeof command; ++i)
        CHECK(command[i] == 0xa5);

    const uint8_t mac[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
    uint8_t entry[840 + 8], other[840 + 8];
    memset(entry, 0xa5, sizeof entry);
    memset(other, 0xa5, sizeof other);
    CHECK(encode_set_flow_entry_tcp_flow(entry, sizeof entry, 0x77, 1, 0, mac, ethernet_ipv4_ethertype, 0x0a000001,
                                         0x14000002, 30000, 44321, 0x1234) == 840);
    CHECK(u16(entry) == cmd_set_flow_entry);
    CHECK(u32(entry + 68) == 1);                          // group
    CHECK(get_bits(entry, 840, 0x1A08, 24) == 0x1234);    // tirn
    CHECK(get_bits(entry, 840, 0x480, 8) == 6);           // ip_protocol value kept
    CHECK(get_bits(entry, 840, 0x492, 1) == 0);           // frag still excluded
    CHECK(get_bits(entry, 840, 0x4a0, 16) == 30000);      // tcp_sport value
    CHECK(get_bits(entry, 840, 0x4b0, 16) == 44321);      // tcp_dport value
    CHECK(get_bits(entry, 840, 0x560, 32) == 0x0a000001); // src IPv4 value
    CHECK(get_bits(entry, 840, 0x5e0, 32) == 0x14000002); // dst IPv4 value
    // The ip_proto entry plus exactly the twelve value bytes.
    CHECK(encode_set_flow_entry_ip_proto(other, sizeof other, 0x77, 1, 0, mac, ethernet_ipv4_ethertype, 6, 0x1234) ==
          840);
    static const unsigned value_bytes[] = {148, 149, 150, 151, 172, 173, 174, 175, 188, 189, 190, 191};
    bool values_only = true;
    for (unsigned i = 0; i < 840; ++i) {
        bool valued = false;
        for (unsigned b : value_bytes)
            valued = valued || (b == i);
        if (!valued && entry[i] != other[i]) values_only = false;
    }
    CHECK(values_only);
    CHECK(other[148] == 0 && entry[148] == uint8_t(30000 >> 8) && entry[149] == uint8_t(30000 & 0xff));
    CHECK(entry[172] == 0x0a && entry[175] == 0x01 && // big-endian src
          entry[188] == 0x14 && entry[191] == 0x02);  // and dst address
    CHECK(entry[840] == 0xa5);
    // A different tuple changes only those twelve bytes.
    memset(other, 0xa5, sizeof other);
    CHECK(encode_set_flow_entry_tcp_flow(other, sizeof other, 0x77, 1, 0, mac, ethernet_ipv4_ethertype, 0x0a000099,
                                         0x14000002, 30001, 44321, 0x1234) == 840);
    bool one_tuple = true;
    for (unsigned i = 0; i < 840; ++i) {
        bool valued = false;
        for (unsigned b : value_bytes)
            valued = valued || (b == i);
        if (!valued && entry[i] != other[i]) one_tuple = false;
    }
    CHECK(one_tuple);
    CHECK(get_bits(other, 840, 0x4a0, 16) == 30001 && get_bits(other, 840, 0x560, 32) == 0x0a000099);
    // Refusals match the ip_proto entry, none touching the buffer.
    const uint8_t bcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    const uint8_t v6mc[6] = {0x33, 0x33, 0xff, 0, 0, 1};
    memset(entry, 0xa5, sizeof entry);
    CHECK(encode_set_flow_entry_tcp_flow(entry, sizeof entry, 0x77, 1, 0, nullptr, ethernet_ipv4_ethertype, 1, 2, 3, 4,
                                         1) == 0);
    CHECK(encode_set_flow_entry_tcp_flow(entry, sizeof entry, 0x77, 1, 0, bcast, ethernet_ipv4_ethertype, 1, 2, 3, 4,
                                         1) == 0);
    CHECK(encode_set_flow_entry_tcp_flow(entry, sizeof entry, 0x77, 1, 0, v6mc, ethernet_ipv4_ethertype, 1, 2, 3, 4,
                                         1) == 0);
    CHECK(encode_set_flow_entry_tcp_flow(entry, sizeof entry, 0x1000000, 1, 0, mac, ethernet_ipv4_ethertype, 1, 2, 3, 4,
                                         1) == 0);
    CHECK(encode_set_flow_entry_tcp_flow(entry, sizeof entry, 0x77, 0x1000000, 0, mac, ethernet_ipv4_ethertype, 1, 2, 3,
                                         4, 1) == 0);
    CHECK(encode_set_flow_entry_tcp_flow(entry, sizeof entry, 0x77, 1, 64, mac, ethernet_ipv4_ethertype, 1, 2, 3, 4,
                                         1) == 0);
    CHECK(encode_set_flow_entry_tcp_flow(entry, 839, 0x77, 1, 0, mac, ethernet_ipv4_ethertype, 1, 2, 3, 4, 1) == 0);
    for (unsigned i = 0; i < sizeof entry; ++i)
        CHECK(entry[i] == 0xa5);
    puts("PASS TCP flow group and entry: ip_proto plus exact sport/dport and "
         "IPv4 masks (group) or values (entry), value-free group, identical "
         "refusals");
}

struct GateHarness {
    std::mutex mutex;
    std::condition_variable condition;
    static void lock(void *context) { static_cast<GateHarness *>(context)->mutex.lock(); }
    static void unlock(void *context) { static_cast<GateHarness *>(context)->mutex.unlock(); }
    static void wait(void *context) {
        auto *harness = static_cast<GateHarness *>(context);
        std::unique_lock<std::mutex> held(harness->mutex, std::adopt_lock);
        harness->condition.wait(held);
        held.release(); // leave the lock held for the caller's unlock
    }
    static void wake(void *context) { static_cast<GateHarness *>(context)->condition.notify_all(); }
};

void callback_gate() {
    GateHarness harness;
    EthernetCallbackGate gate{
        &harness, GateHarness::lock, GateHarness::unlock, GateHarness::wait, GateHarness::wake, false, 0};
    CHECK(gate.enter() && gate.entered == 1);
    CHECK(gate.enter() && gate.entered == 2);
    gate.leave();
    gate.leave();
    CHECK(gate.entered == 0);
    // One entered callback blocks close_and_wait; a new entry is refused
    // immediately and the wait finishes exactly when the last callback leaves.
    CHECK(gate.enter());
    std::atomic<bool> closed{false}, started{false};
    std::thread closer([&] {
        started = true;
        gate.close_and_wait();
        closed = true;
    });
    while (!started)
        std::this_thread::yield();
    // Give the closer a chance to observe the entered callback.
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    CHECK(gate.closed && !closed && gate.entered == 1);
    CHECK(!gate.enter()); // admission is closed
    gate.leave();
    closer.join();
    CHECK(closed && !gate.entered && gate.closed);
    puts("PASS callback gate: admission closes, entered callbacks drain, no new entries");
}

struct LifetimeState {
    uint32_t touches = 0;
};

struct LifetimeCookie {
    GateHarness sync;
    EthernetCallbackGate gate{};
    LifetimeState *self = nullptr;
    static void lock(void *context) { GateHarness::lock(&static_cast<LifetimeCookie *>(context)->sync); }
    static void unlock(void *context) { GateHarness::unlock(&static_cast<LifetimeCookie *>(context)->sync); }
    static void wait(void *context) { GateHarness::wait(&static_cast<LifetimeCookie *>(context)->sync); }
    static void wake(void *context) { GateHarness::wake(&static_cast<LifetimeCookie *>(context)->sync); }
};

void callback_lifetime() {
    // The callback obtains the cookie and a raw driver pointer, then pauses
    // before admission. Teardown closes admission and frees the driver state;
    // the cookie and its lock survive (they retire in the final detach
    // callback). A resumed callback must be refused and touch no freed state.
    auto *cookie = new LifetimeCookie;
    cookie->self = new LifetimeState;
    cookie->gate = {
        cookie, LifetimeCookie::lock, LifetimeCookie::unlock, LifetimeCookie::wait, LifetimeCookie::wake, false, 0};
    std::atomic<bool> paused{false}, resume{false}, done{false}, touched{false};
    std::thread callback([&] {
        LifetimeCookie *holder = cookie;
        LifetimeState *self = holder->self; // obtained before admission
        paused = true;
        while (!resume)
            std::this_thread::yield();
        if (!holder->gate.enter()) {
            done = true;
            return;
        }
        // Only a wrongly admitted callback reaches freed storage here.
        ++self->touches;
        touched = true;
        holder->gate.leave();
        done = true;
    });
    while (!paused)
        std::this_thread::yield();
    cookie->gate.close_and_wait();
    delete cookie->self;
    cookie->self = nullptr;
    resume = true;
    while (!done)
        std::this_thread::yield();
    callback.join();
    CHECK(!touched && cookie->gate.closed && cookie->gate.entered == 0);
    delete cookie; // the final detach callback retires the cookie and lock

    // Complementary interleaving: an admitted callback keeps teardown waiting
    // until it leaves, so the driver state cannot be freed underneath it.
    auto *second = new LifetimeCookie;
    second->self = new LifetimeState;
    second->gate = {
        second, LifetimeCookie::lock, LifetimeCookie::unlock, LifetimeCookie::wait, LifetimeCookie::wake, false, 0};
    CHECK(second->gate.enter());
    std::atomic<bool> closed{false}, closer_started{false};
    std::thread closer([&] {
        closer_started = true;
        second->gate.close_and_wait();
        closed = true;
    });
    while (!closer_started)
        std::this_thread::yield();
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    CHECK(!closed); // teardown is still waiting for the entered callback
    ++second->self->touches;
    second->gate.leave();
    closer.join();
    CHECK(closed && second->self->touches == 1);
    delete second->self;
    delete second;
    puts("PASS callback lifetime: paused pre-admission callback is refused after state free; admitted callback drains "
         "first");
}

void multicast_delta() {
    const uint8_t a[6] = {0x33, 0x33, 0, 0, 0, 1};
    const uint8_t c[6] = {0x01, 0x00, 0x5e, 0, 0, 3};
    const uint8_t current[][6] = {{0x33, 0x33, 0, 0, 0, 1}, {0x33, 0x33, 0xff, 0, 0, 2}};
    const uint8_t next[][6] = {{0x33, 0x33, 0xff, 0, 0, 2}, {0x01, 0x00, 0x5e, 0, 0, 3}, {0x01, 0x00, 0x5e, 0, 0, 3}};
    auto delta = ethernet_multicast_delta(current, 2, next, 3);
    CHECK(delta.leave_count == 1 && !memcmp(delta.leave[0], a, 6));
    CHECK(delta.join_count == 1 && !memcmp(delta.join[0], c, 6));
    delta = ethernet_multicast_delta(nullptr, 0, next, 3);
    CHECK(delta.join_count == 2 && delta.leave_count == 0);
    delta = ethernet_multicast_delta(current, 2, nullptr, 0);
    CHECK(delta.leave_count == 2 && delta.join_count == 0);
    // Duplicate snapshots do not duplicate joins, and the limit is enforced.
    uint8_t many[ethernet_multicast_limit + 4][6]{};
    for (uint32_t index = 0; index < ethernet_multicast_limit + 4; ++index) {
        many[index][0] = 0x33;
        many[index][1] = 0x33;
        many[index][2] = 0xff;
        many[index][5] = uint8_t(index);
    }
    delta = ethernet_multicast_delta(nullptr, 0, many, ethernet_multicast_limit + 4);
    CHECK(delta.join_count == ethernet_multicast_limit);
    puts("PASS multicast reconciliation: join/leave diff, duplicates, empty snapshots, capacity");
}

struct FakePacket {
    uint8_t data[ethernet_frame_limit]{};
    uint32_t length = 0;
    FakePacket *link = nullptr; // the packet-list link, not the data chain
    unsigned released = 0;
    bool read_fails = false;
};

struct OutputHarness {
    EthernetTxQueue queue;
    FakePacket *packets[16]{};
    unsigned transmit_calls = 0;
    unsigned freed = 0;

    static void *next(void *, void *packet) { return static_cast<FakePacket *>(packet)->link; }
    static uint32_t length(void *, void *packet) { return static_cast<FakePacket *>(packet)->length; }
    static size_t read(void *, void *packet, uint64_t offset, uint8_t *destination, size_t length) {
        auto *wire = static_cast<FakePacket *>(packet);
        if (wire->read_fails || offset > wire->length || length > wire->length - size_t(offset)) return 0;
        memcpy(destination, wire->data + offset, length);
        return length;
    }
    static void release(void *context, void *packet) {
        auto *harness = static_cast<OutputHarness *>(context);
        auto *wire = static_cast<FakePacket *>(packet);
        ++wire->released;
        CHECK(wire->released == 1); // exactly once, including failures
        ++harness->freed;
    }
    static int transmit(void *context, const EthernetFrameSource &frame, uint16_t &bytes) {
        auto *harness = static_cast<OutputHarness *>(context);
        ++harness->transmit_calls;
        if (harness->down) {
            bytes = 0;
            return ENETDOWN;
        }
        switch (harness->queue.push(frame, bytes)) {
        case EthernetTxQueue::Result::ok: return 0;
        case EthernetTxQueue::Result::full: return ENOBUFS;
        case EthernetTxQueue::Result::refused: return EMSGSIZE;
        }
        return EIO;
    }
    EthernetPacketOps ops() { return {this, next, length, read, release}; }
    bool down = false;
};

void output_list() {
    // One entry per FIFO slot: the saturation case below links them all.
    FakePacket packets[ethernet_tx_queue_slots]{};
    OutputHarness harness;
    for (uint32_t index = 0; index < 12; ++index) {
        packets[index].length = 60;
        memset(packets[index].data, 0x40 + int(index), 60);
        packets[index].data[12] = 0x08;
        packets[index].data[13] = index == 0 ? 0x06 : 0x00;
    } // A nextpkt list of three: a padded ARP, a full frame, and an empty one.
    packets[0].length = 59;
    packets[0].link = &packets[1];
    packets[1].link = &packets[2];
    packets[2].length = 0;
    harness.packets[0] = &packets[0];
    harness.packets[1] = &packets[1];
    harness.packets[2] = &packets[2];
    auto report = ethernet_output_list(harness.ops(), &packets[0], OutputHarness::transmit, &harness);
    CHECK(report.packets == 2 && report.bytes == 120 && report.errors == 1);
    CHECK(report.error == EMSGSIZE && report.released == 3 && harness.freed == 3);
    CHECK(harness.transmit_calls == 3 && harness.queue.count() == 2);
    CHECK(packets[0].released == 1 && packets[1].released == 1 && packets[2].released == 1);
    uint16_t bytes = 0;
    CHECK(harness.queue.head(bytes) && bytes == 60 && harness.queue.head(bytes)[12] == 0x08 &&
          harness.queue.head(bytes)[13] == 0x06);
    harness.queue.pop();
    CHECK(harness.queue.head(bytes) && bytes == 60 &&
          harness.queue.head(bytes)[0] == 0x41); // the second packet's own data
    harness.queue.clear();

    // A saturated FIFO reports ENOBUFS for each refused packet and still
    // releases every mbuf exactly once.
    for (uint32_t index = 0; index < ethernet_tx_queue_slots; ++index) {
        packets[index].released = 0;
        packets[index].length = 60;
        packets[index].link = index + 1 < ethernet_tx_queue_slots ? &packets[index + 1] : nullptr;
    }
    harness.queue.clear();
    // Fill the queue directly from a scratch source.
    Chain filler;
    filler.length = 60;
    EthernetFrameSource source = filler.source();
    for (uint32_t index = 0; index < ethernet_tx_queue_slots; ++index)
        CHECK(harness.queue.push(source, bytes) == EthernetTxQueue::Result::ok);
    packets[0].link = &packets[1];
    packets[1].link = nullptr;
    report = ethernet_output_list(harness.ops(), &packets[0], OutputHarness::transmit, &harness);
    CHECK(report.packets == 0 && report.errors == 2 && report.error == ENOBUFS);
    CHECK(packets[0].released == 1 && packets[1].released == 1 && harness.freed == 5);
    harness.queue.clear();

    // A source that cannot produce its declared bytes is refused, and the
    // packet is still released once.
    packets[3].released = 0;
    packets[3].length = 60;
    packets[3].read_fails = true;
    packets[3].link = nullptr;
    report = ethernet_output_list(harness.ops(), &packets[3], OutputHarness::transmit, &harness);
    CHECK(report.packets == 0 && report.errors == 1 && report.error == EMSGSIZE);
    CHECK(packets[3].released == 1);

    // Without a release callback the policy refuses before touching a packet:
    // guessing would either leak or free caller memory twice.
    EthernetPacketOps no_release{&harness, OutputHarness::next, OutputHarness::length, OutputHarness::read, nullptr};
    packets[4].released = 0;
    report = ethernet_output_list(no_release, &packets[4], OutputHarness::transmit, &harness);
    CHECK(report.error == EINVAL && report.released == 0 && packets[4].released == 0);

    // A down data path refuses every packet, stages no WQE and still frees
    // each mbuf once.
    harness.queue.clear();
    harness.down = true;
    packets[5].released = 0;
    packets[5].length = 60;
    packets[5].link = &packets[6];
    packets[6].released = 0;
    packets[6].length = 60;
    packets[6].link = nullptr;
    report = ethernet_output_list(harness.ops(), &packets[5], OutputHarness::transmit, &harness);
    CHECK(report.packets == 0 && report.errors == 2 && report.error == ENETDOWN);
    CHECK(report.released == 2 && harness.queue.count() == 0);
    CHECK(packets[5].released == 1 && packets[6].released == 1);
    puts("PASS output list: nextpkt vs data chain, padding, EMSGSIZE, ENOBUFS, ENETDOWN, one free per mbuf");
}

// ---------------------------------------------------------------------------
// TX checksum offload gate tests (stage 2).
//
// WQE contract, following the public mlx5 programming model this repository
// implements: a checksum request sets the Ethernet-segment cs-flags byte at
// wqe[20] and nothing else; the completion bits are L3 = 0x40, L4 = 0x80,
// both = 0xc0. An unrequested frame stays byte-identical to the golden path
// (SEND 0x0a, DS 4, inline 14 at +28, data segment at +48), and requested
// and unrequested WQEs may differ only at byte 20.
//
// A well-formed or deliberately malformed frame for the request checks.
// l3_bytes/l4_bytes default to the protocol minima; frag writes the raw IPv4
// flags+fragment-offset word; ethertype and version override the header
// identity; tcp_doff and udp_length override the L4 fields after the build.
struct OffloadSpec {
    bool ipv6 = false;
    uint8_t protocol = 6;   // IP next header: 1, 6, 17, 0, 43, 44, 51, 60...
    uint16_t l3_bytes = 0;  // IPv4 header length; IPv6 is fixed at 40
    uint16_t l4_bytes = 0;  // TCP header length including options
    uint16_t frag = 0;      // IPv4 flags and fragment-offset word
    uint16_t ethertype = 0; // 0 keeps IPv4/IPv6
    uint8_t version = 0;    // IP version nibble override (0 keeps the type)
    uint8_t tcp_doff = 0;   // raw TCP data-offset byte override (0 keeps)
    uint16_t payload = 8;
};
uint16_t build_offload_frame(uint8_t *wire, const OffloadSpec &spec) {
    const uint16_t l3 = spec.ipv6 ? 40 : (spec.l3_bytes ? spec.l3_bytes : uint16_t(20));
    const uint16_t l4 = spec.l4_bytes ? spec.l4_bytes : (spec.protocol == 6 ? uint16_t(20) : uint16_t(8));
    const uint16_t total = uint16_t(ethernet_l2_header_bytes + l3 + l4 + spec.payload);
    memset(wire, 0, total);
    wire[0] = 0x02;
    wire[6] = 0x02;
    wire[11] = 2;
    wire[12] = spec.ethertype ? uint8_t(spec.ethertype >> 8) : uint8_t(spec.ipv6 ? 0x86 : 0x08);
    wire[13] = spec.ethertype ? uint8_t(spec.ethertype) : uint8_t(spec.ipv6 ? 0xdd : 0x00);
    auto *ip = wire + ethernet_l2_header_bytes;
    if (!spec.ipv6) {
        const uint8_t version = spec.version ? spec.version : 4;
        ip[0] = uint8_t((version << 4) | (l3 / 4));
        ip[2] = uint8_t((l3 + l4 + spec.payload) >> 8);
        ip[3] = uint8_t(l3 + l4 + spec.payload);
        ip[4] = 0x11;
        ip[5] = 0x22;
        ip[6] = uint8_t(spec.frag >> 8);
        ip[7] = uint8_t(spec.frag);
        ip[8] = 64;
        ip[9] = spec.protocol; // header checksum stays zero
        ip[12] = 10;
        ip[15] = 1;
        ip[16] = 192;
        ip[19] = 2;
    } else {
        const uint8_t version = spec.version ? spec.version : 6;
        ip[0] = uint8_t(version << 4);
        ip[4] = uint8_t((l4 + spec.payload) >> 8);
        ip[5] = uint8_t(l4 + spec.payload);
        ip[6] = spec.protocol;
        ip[7] = 64; // hop limit
        ip[8] = 0xfe;
        ip[9] = 0x80;
        ip[23] = 1; // fe80::1
        ip[24] = 0x20;
        ip[25] = 1;
        ip[39] = 2; // 2001:db8::2
    }
    auto *l4p = ip + l3;
    l4p[0] = 0;
    l4p[1] = 0x35;
    l4p[2] = 0x1f;
    l4p[3] = 0x90; // sport, dport
    if (spec.protocol == 6) {
        l4p[7] = 1; // seq
        l4p[12] = spec.tcp_doff ? spec.tcp_doff : uint8_t((l4 / 4) << 4);
        l4p[13] = 0x02; // SYN
        l4p[14] = 0xff;
        l4p[15] = 0xff; // window; checksum at +16 stays 0
    } else if (spec.protocol == 17) {
        l4p[4] = uint8_t((l4 + spec.payload) >> 8);
        l4p[5] = uint8_t(l4 + spec.payload);
        // length; checksum at +6 stays zero
    }
    memset(l4p + l4, 0x5a, spec.payload);
    return total;
}

// The exact 64-byte golden WQE: the unrequested path, built independently so
// the offload commit cannot drift it.
void build_golden_wqe(uint8_t out[ethernet_wqe_bytes], uint32_t sqn, uint16_t index, uint32_t lkey, uint64_t dma,
                      const uint8_t *frame, uint16_t bytes) {
    memset(out, 0, ethernet_wqe_bytes);
    const uint32_t w0 = (uint32_t(index) << 8) | 0x0a, w1 = (sqn << 8) | 4;
    out[0] = uint8_t(w0 >> 24);
    out[1] = uint8_t(w0 >> 16);
    out[2] = uint8_t(w0 >> 8);
    out[3] = uint8_t(w0);
    out[4] = uint8_t(w1 >> 24);
    out[5] = uint8_t(w1 >> 16);
    out[6] = uint8_t(w1 >> 8);
    out[7] = uint8_t(w1);
    out[11] = 0x08;
    out[28] = uint8_t(ethernet_inline_size >> 8);
    out[29] = uint8_t(ethernet_inline_size);
    out[30] = frame[0];
    out[31] = frame[1];
    memcpy(out + 32, frame + 2, ethernet_l2_header_bytes - 2);
    const uint32_t length = uint32_t(bytes) - ethernet_l2_header_bytes;
    out[48] = uint8_t(length >> 24);
    out[49] = uint8_t(length >> 16);
    out[50] = uint8_t(length >> 8);
    out[51] = uint8_t(length);
    out[52] = uint8_t(lkey >> 24);
    out[53] = uint8_t(lkey >> 16);
    out[54] = uint8_t(lkey >> 8);
    out[55] = uint8_t(lkey);
    out[56] = uint8_t(dma >> 56);
    out[57] = uint8_t(dma >> 48);
    out[58] = uint8_t(dma >> 40);
    out[59] = uint8_t(dma >> 32);
    out[60] = uint8_t(dma >> 24);
    out[61] = uint8_t(dma >> 16);
    out[62] = uint8_t(dma >> 8);
    out[63] = uint8_t(dma);
}

// A request as the stack hands it over: the flags, the named family and
// protocol for an L4 completion, and the segment size for LSO. prepare()
// re-derives the geometry from the frame; encode() checks it again.
EthernetTxMetadata request(uint16_t flags, uint16_t mss = 0) {
    EthernetTxMetadata m;
    m.flags = flags;
    m.mss = mss;
    return m;
}
EthernetTxMetadata named(uint16_t flags, uint8_t family, uint8_t protocol, uint16_t mss = 0) {
    EthernetTxMetadata m;
    m.flags = flags;
    m.family = family;
    m.protocol = protocol;
    m.mss = mss;
    return m;
}
bool zero_meta(const EthernetTxMetadata &m) {
    return !m.flags && !m.start && !m.offset && !m.l2 && !m.l3 && !m.l4 && !m.family && !m.protocol && !m.l4_length &&
           !m.mss && !m.invalid;
}
bool same_meta(const EthernetTxMetadata &a, const EthernetTxMetadata &b) {
    return a.flags == b.flags && a.start == b.start && a.offset == b.offset && a.l2 == b.l2 && a.l3 == b.l3 &&
           a.l4 == b.l4 && a.family == b.family && a.protocol == b.protocol && a.l4_length == b.l4_length &&
           a.mss == b.mss && a.invalid == b.invalid;
}

// Gates 1 and 2: an unrequested frame is the golden 64 bytes; each requested
// combination sets exactly the L3/L4 completion bits at byte 20, and the
// described geometry covers options, fragments and both families.
void send_wqe_csum() {
    uint8_t frame[ethernet_frame_limit], wqe[ethernet_wqe_bytes], other[ethernet_wqe_bytes];
    uint8_t golden[ethernet_wqe_bytes];
    constexpr uint16_t l3 = ethernet_tx_csum_l3, l4 = ethernet_tx_csum_l4;
    constexpr uint8_t wqe_l3 = 0x40, wqe_l4 = 0x80; // the public completion bits
    OffloadSpec spec;
    uint16_t n = build_offload_frame(frame, spec); // TCP/IPv4, 62 bytes
    CHECK(n == 62);
    // 1. Golden byte identity of the unrequested path.
    CHECK(encode_send_frame(wqe, 0x1234, 0x0007, 0x55, 0x10000, frame, n));
    build_golden_wqe(golden, 0x1234, 0x0007, 0x55, 0x10000, frame, n);
    CHECK(!memcmp(wqe, golden, ethernet_wqe_bytes));
    CHECK(u32(wqe + 48) == n - ethernet_l2_header_bytes); // data segment length
    CHECK(u64(wqe + 56) == 0x10000);                      // data segment address
    // The offload encoder with the all-zero request produces the same bytes.
    CHECK(encode_send_frame_offload(other, 0x1234, 0x0007, 0x55, 0x10000, EthernetTxMetadata{}, frame, n));
    CHECK(!memcmp(other, golden, ethernet_wqe_bytes));
    // Geometry without a request is inert: prepare() describes the frame,
    // the encoder ignores it and the cs bits stay clear.
    auto inert = request(0);
    CHECK(ethernet_tx_metadata_prepare(frame, n, inert) && !inert.requested());
    CHECK(inert.start == 14 && inert.l2 == 14 && inert.l3 == 20 && inert.l4 == 20 && inert.family == 4 &&
          inert.protocol == 6 && inert.l4_length == 28 && inert.offset == 14 + 20 + 16);
    CHECK(encode_send_frame_offload(other, 0x1234, 0x0007, 0x55, 0x10000, inert, frame, n));
    CHECK(!memcmp(other, golden, ethernet_wqe_bytes));

    // 2a. prepare() derives the geometry, including options and lengths.
    auto m = named(l3 | l4, 4, 6);
    CHECK(ethernet_tx_metadata_prepare(frame, n, m));
    CHECK(m.start == 14 && m.l2 == 14 && m.l3 == 20 && m.l4 == 20 && m.offset == 14 + 20 + 16 && m.l4_length == 28);
    spec.l3_bytes = 24; // IHL 6: IPv4 with options
    n = build_offload_frame(frame, spec);
    m = named(l3 | l4, 4, 6);
    CHECK(ethernet_tx_metadata_prepare(frame, n, m));
    CHECK(m.l3 == 24 && m.l4 == 20 && m.offset == 14 + 24 + 16 && m.l4_length == 28);
    spec = OffloadSpec();
    spec.l4_bytes = 24; // TCP with options
    n = build_offload_frame(frame, spec);
    m = named(l4, 4, 6);
    CHECK(ethernet_tx_metadata_prepare(frame, n, m));
    CHECK(m.l3 == 20 && m.l4 == 24 && m.offset == 14 + 20 + 16 && m.l4_length == 32);
    spec = OffloadSpec();
    spec.protocol = 17;
    n = build_offload_frame(frame, spec);
    m = named(l3 | l4, 4, 17);
    CHECK(ethernet_tx_metadata_prepare(frame, n, m));
    CHECK(m.l3 == 20 && m.l4 == 8 && m.offset == 14 + 20 + 6 && m.l4_length == 16);
    spec = OffloadSpec();
    spec.ipv6 = true;
    n = build_offload_frame(frame, spec);
    m = named(l4, 6, 6); // an L3 request is refused on IPv6
    CHECK(ethernet_tx_metadata_prepare(frame, n, m));
    CHECK(m.l3 == 40 && m.l4 == 20 && m.offset == 14 + 40 + 16 && m.l4_length == 28);
    spec.protocol = 17;
    n = build_offload_frame(frame, spec);
    m = named(l4, 6, 17);
    CHECK(ethernet_tx_metadata_prepare(frame, n, m));
    CHECK(m.l3 == 40 && m.l4 == 8 && m.offset == 14 + 40 + 6 && m.l4_length == 16);
    // A fragment can only complete the IP header: no L4 fields are described.
    spec = OffloadSpec();
    spec.frag = 0x2000; // first fragment (MF)
    n = build_offload_frame(frame, spec);
    m = named(l3, 4, 6);
    CHECK(ethernet_tx_metadata_prepare(frame, n, m));
    CHECK(m.l3 == 20 && m.l4 == 0 && m.offset == 0 && m.l4_length == 0 && m.protocol == 6);

    // 2b. The WQE bits per combination: only byte 20 differs from golden.
    struct Case {
        OffloadSpec spec;
        EthernetTxMetadata meta;
        uint8_t bits;
    };
    const Case cases[] = {
        {{}, named(l3 | l4, 4, 6), uint8_t(wqe_l3 | wqe_l4)},
        {{}, named(l3, 0, 0), wqe_l3},
        {{}, named(l4, 4, 6), wqe_l4},
        {{false, 17, 0, 0, 0, 0, 0, 0, 8}, named(l3 | l4, 4, 17), uint8_t(wqe_l3 | wqe_l4)},
        {{false, 6, 24, 24, 0, 0, 0, 0, 8}, named(l3 | l4, 4, 6), uint8_t(wqe_l3 | wqe_l4)},
        {{true, 6, 0, 0, 0, 0, 0, 0, 8}, named(l4, 6, 6), wqe_l4},
        {{true, 17, 0, 0, 0, 0, 0, 0, 8}, named(l4, 6, 17), wqe_l4},
    };
    for (const Case &c : cases) {
        const uint16_t len = build_offload_frame(frame, c.spec);
        CHECK(encode_send_frame_offload(wqe, 1, 0, 0x55, 0x10000, c.meta, frame, len));
        CHECK(wqe[20] == c.bits); // L3 = 0x40, L4 = 0x80, both = 0xc0, nothing else
        build_golden_wqe(golden, 1, 0, 0x55, 0x10000, frame, len);
        golden[20] = c.bits;
        CHECK(!memcmp(wqe, golden, ethernet_wqe_bytes)); // all 63 other bytes equal
        // A geometry prepare already described encodes identically.
        auto described = c.meta;
        CHECK(ethernet_tx_metadata_prepare(frame, len, described));
        CHECK(encode_send_frame_offload(other, 1, 0, 0x55, 0x10000, described, frame, len));
        CHECK(!memcmp(wqe, other, ethernet_wqe_bytes));
    }
    // ICMP has no L4 to complete; an L3-only request is still describable,
    // and if it encodes it must set the L3 bit alone.
    spec = OffloadSpec();
    spec.protocol = 1;
    n = build_offload_frame(frame, spec);
    if (encode_send_frame_offload(wqe, 1, 0, 0x55, 0x10000, request(l3), frame, n)) CHECK(wqe[20] == wqe_l3);
}

// Gate 3: a request the frame cannot describe is refused whole at prepare
// and at encode, a refused call writes no WQE bytes and leaves the caller's
// metadata untouched.
void send_wqe_csum_refused() {
    uint8_t frame[ethernet_frame_limit], wqe[ethernet_wqe_bytes], poison[ethernet_wqe_bytes];
    memset(poison, 0xa5, sizeof poison);
    constexpr uint16_t l3 = ethernet_tx_csum_l3, l4 = ethernet_tx_csum_l4;
    OffloadSpec spec;
    auto prepare_refused = [&](uint16_t n, EthernetTxMetadata m) {
        m.start = 0xaaaa;
        m.offset = 0xbeef;
        m.l2 = 0xe1;
        m.l3 = 0xe2;
        m.l4 = 0xe3;
        m.l4_length = 0x1234;
        EthernetTxMetadata before = m;
        CHECK(!ethernet_tx_metadata_prepare(frame, n, m));
        CHECK(same_meta(m, before)); // no half-filled request
        memcpy(wqe, poison, sizeof wqe);
        CHECK(!encode_send_frame_offload(wqe, 1, 0, 0x55, 0x10000, before, frame, n));
        CHECK(!memcmp(wqe, poison, ethernet_wqe_bytes)); // nothing half-written
    };
    uint16_t n = build_offload_frame(frame, spec);
    // Unknown flag bits are caller bugs; a request flagged invalid by the
    // caller's own translation is dropped, and requested() reports it.
    for (const uint16_t flags : {uint16_t(1u << 3), uint16_t(1u << 8), uint16_t(0x8000)}) {
        prepare_refused(n, request(flags));
        prepare_refused(n, named(l4 | flags, 4, 6));
    }
    auto poisoned = request(0);
    poisoned.invalid = true;
    CHECK(poisoned.requested()); // the stack thinks something is unfinished
    prepare_refused(n, poisoned);
    // An L4 request must name its family and protocol.
    prepare_refused(n, request(l4));
    prepare_refused(n, named(l4, 4, 0));
    prepare_refused(n, named(l4, 0, 6));
    // The named values must agree with the frame: a TCP request can never be
    // applied to another protocol, nor IPv4 to an IPv6-named request.
    prepare_refused(n, named(l4, 4, 17)); // TCP frame, UDP named
    prepare_refused(n, named(l4, 6, 6));  // IPv4 frame, family 6 named
    prepare_refused(n, named(l3, 6, 0));  // L3-only still cannot name family 6
    // Unknown protocols carry no IP checksum, named or not.
    spec.ethertype = ethernet_arp_ethertype;
    n = build_offload_frame(frame, spec);
    prepare_refused(n, named(l4, 4, 6));
    prepare_refused(n, named(l3, 0, 0));
    spec.ethertype = 0x1234;
    n = build_offload_frame(frame, spec);
    prepare_refused(n, named(l3 | l4, 4, 6));
    // A non-TCP/UDP protocol carrying an L4 request.
    spec = OffloadSpec();
    spec.protocol = 1; // ICMP
    n = build_offload_frame(frame, spec);
    prepare_refused(n, named(l4, 4, 6));
    prepare_refused(n, named(ethernet_tx_lso, 4, 6, 1400));
    // Fragments: an L4 request cannot cover a fragment; L3-only is the
    // accepted shape covered by send_wqe_csum.
    spec = OffloadSpec();
    spec.frag = 0x2000; // MF
    n = build_offload_frame(frame, spec);
    prepare_refused(n, named(l4, 4, 6));
    prepare_refused(n, named(l3 | l4, 4, 6));
    spec.frag = 0x0001; // non-zero fragment offset
    n = build_offload_frame(frame, spec);
    prepare_refused(n, named(l4, 4, 6));
    // IPv6 extension headers move L4 somewhere this encoder does not know.
    for (const uint8_t next : {uint8_t(0), uint8_t(43), uint8_t(60)}) {
        spec = OffloadSpec();
        spec.ipv6 = true;
        spec.protocol = next;
        n = build_offload_frame(frame, spec);
        prepare_refused(n, named(l4, 6, next == 43 ? 6 : 17));
    }
    // IPv6 has no L3 checksum, alone or combined with a valid L4 request.
    spec = OffloadSpec();
    spec.ipv6 = true;
    n = build_offload_frame(frame, spec);
    prepare_refused(n, request(l3));
    prepare_refused(n, named(l3 | l4, 6, 6));
    // Identity mismatches.
    spec = OffloadSpec();
    spec.version = 6; // version 6 under 0x0800
    n = build_offload_frame(frame, spec);
    prepare_refused(n, named(l3 | l4, 4, 6));
    spec = OffloadSpec();
    spec.ipv6 = true;
    spec.version = 4; // version 4 under 0x86dd
    n = build_offload_frame(frame, spec);
    prepare_refused(n, named(l4, 6, 6));
    // Lengths beyond the frame. The IP total length bounds the checksum.
    spec = OffloadSpec();
    n = build_offload_frame(frame, spec);
    frame[16] = 0x01;
    frame[17] = 0x2c; // total length 300 beyond the frame
    prepare_refused(n, named(l3 | l4, 4, 6));
    frame[16] = 0x00;
    frame[17] = 0x10; // total length below the IHL
    prepare_refused(n, named(l3 | l4, 4, 6));
    frame[16] = 0;
    frame[17] = 0; // total length zero
    prepare_refused(n, named(l3 | l4, 4, 6));
    build_offload_frame(frame, spec);     // rebuild: truncation by declared bytes
    prepare_refused(53, named(l4, 4, 6)); // declared bytes cut inside the TCP header
    frame[16] = 0;
    frame[17] = 39;
    prepare_refused(n, named(l4, 4, 6)); // IP payload 19: below a TCP header
    build_offload_frame(frame, spec);
    prepare_refused(41, named(l4, 4, 6)); // total length beyond the declared bytes
    prepare_refused(33, named(l3, 0, 0)); // no complete IPv4 header
    spec.tcp_doff = 0xf0;                 // TCP options claim 60 bytes the frame does not have
    n = build_offload_frame(frame, spec);
    prepare_refused(n, named(l4, 4, 6));
    spec = OffloadSpec();
    spec.tcp_doff = 0x40; // data offset below the minimum
    n = build_offload_frame(frame, spec);
    prepare_refused(n, named(l4, 4, 6));
    spec = OffloadSpec();
    spec.protocol = 17;
    n = build_offload_frame(frame, spec);
    frame[14 + 20 + 4] = 0;
    frame[14 + 20 + 5] = 60; // UDP length beyond the payload
    prepare_refused(n, named(l4, 4, 17));
    frame[14 + 20 + 4] = 0;
    frame[14 + 20 + 5] = 6; // UDP length below the minimum
    prepare_refused(n, named(l4, 4, 17));
    spec = OffloadSpec();
    spec.ipv6 = true;
    n = build_offload_frame(frame, spec);
    frame[14 + 4] = 0;
    frame[14 + 5] = 0; // zero payload (jumbogram shape)
    prepare_refused(n, named(l4, 6, 6));
    frame[14 + 4] = 0x01;
    frame[14 + 5] = 0x2c; // payload beyond the frame
    prepare_refused(n, named(l4, 6, 6));
    // MSS without LSO describes nothing; LSO without MSS likewise; LSO on UDP
    // has no sequence space to rewrite.
    spec = OffloadSpec();
    n = build_offload_frame(frame, spec);
    prepare_refused(n, request(0, 1400));
    prepare_refused(n, named(l4, 4, 6, 1400));
    prepare_refused(n, named(ethernet_tx_lso, 4, 6, 0));
    spec = OffloadSpec();
    spec.protocol = 17;
    n = build_offload_frame(frame, spec);
    prepare_refused(n, named(ethernet_tx_lso, 4, 17, 1400));
    // LSO with a consistent TCP request: prepare may describe it, the
    // encoder refuses to post it (no segmentation encoder exists yet).
    n = build_offload_frame(frame, OffloadSpec());
    auto segmented = named(ethernet_tx_lso | ethernet_tx_csum_l4, 4, 6, 1400);
    if (ethernet_tx_metadata_prepare(frame, n, segmented)) {
        CHECK(segmented.l4 == 20);
        memcpy(wqe, poison, sizeof wqe);
        CHECK(!encode_send_frame_offload(wqe, 1, 0, 0x55, 0x10000, segmented, frame, n));
        CHECK(!memcmp(wqe, poison, ethernet_wqe_bytes));
    } else
        CHECK(false);
    // The refusals are request-specific: the same frames send normally when
    // they ask for nothing, exactly as before the commit.
    uint8_t golden[ethernet_wqe_bytes];
    CHECK(encode_send_frame(wqe, 1, 0, 0x55, 0x10000, frame, n));
    build_golden_wqe(golden, 1, 0, 0x55, 0x10000, frame, n);
    CHECK(!memcmp(wqe, golden, ethernet_wqe_bytes));
}

// The mappings a send without a copy reads through: a page is mapped after
// it was first asked for, found from then on, and unmapped only when no
// sender can still be using it and every send posted before that is done.
struct SendMapRig {
    unsigned maps = 0, unmaps = 0, advances = 0;
    uint32_t quiet = SendMap::all_quiet;
    bool drained = true, map_ok = true;
    static bool map(void *context, uint64_t physical, uint64_t &dma, void *&handle) {
        auto *rig = static_cast<SendMapRig *>(context);
        if (!rig->map_ok) return false;
        ++rig->maps;
        dma = 0x800000000ull + physical;
        handle = new int(1);
        return true;
    }
    static void unmap(void *context, void *handle) {
        auto *live = static_cast<int *>(handle);
        CHECK(*live == 1); // once
        *live = 0;
        delete live;
        ++static_cast<SendMapRig *>(context)->unmaps;
    }
    static uint32_t quiet_now(void *context) { return static_cast<SendMapRig *>(context)->quiet; }
    static uint32_t advance(void *context) { return static_cast<SendMapRig *>(context)->advances++; }
    static bool is_drained(void *context, uint32_t) { return static_cast<SendMapRig *>(context)->drained; }
};
void send_map() {
    SendMapRig rig;
    auto *map = new SendMap;
    map->bind(
        {&rig, SendMapRig::map, SendMapRig::unmap, SendMapRig::quiet_now, SendMapRig::advance, SendMapRig::is_drained},
        14);
    const uint64_t page = 0x12340000ull; // 16 KiB pages
    uint64_t dma = 0;
    uint32_t now = 1;
    // No limit yet: nothing is mapped or asked for.
    CHECK(!map->lookup(page + 100, 1000, dma));
    map->service(now);
    CHECK(!rig.maps);
    map->limit(4);
    // Asked for, copied this time, mapped by the next pass, found after it.
    CHECK(!map->lookup(page + 100, 1000, dma));
    map->service(++now);
    CHECK(rig.maps == 1 && map->live() == 1);
    CHECK(map->lookup(page + 100, 1000, dma) && dma == 0x800000000ull + page + 100);
    CHECK(map->lookup(page + 16383, 1, dma) && !map->lookup(page + 16383, 2, dma)); // not over the page's end
    // Asked for many times between passes: mapped once.
    for (unsigned i = 0; i < 5; ++i)
        CHECK(!map->lookup(page + 0x4000, 64, dma));
    map->service(++now);
    CHECK(rig.maps == 2);
    // The limit: the fifth page is kept out while the four are in use.
    for (uint64_t n = 2; n < 5; ++n)
        (void)map->lookup(page + n * 0x4000, 64, dma);
    map->service(++now);
    CHECK(map->live() == 4 && map->counters().kept_out == 1 && rig.maps == 4);
    // A mapping that fails is asked for again and made when it can be.
    map->limit(8);
    rig.map_ok = false;
    (void)map->lookup(page + 5 * 0x4000, 64, dma);
    map->service(++now);
    CHECK(map->counters().map_failed == 1 && map->live() == 4);
    rig.map_ok = true;
    (void)map->lookup(page + 5 * 0x4000, 64, dma);
    map->service(++now);
    CHECK(map->live() == 5);
    // Unused for long enough, all but the one still in use are marked.
    // Marked, they are found by nobody, and stay mapped until every group
    // of senders has been seen with no one inside and the sends of the old
    // generation are done.
    for (uint32_t tick = 0; tick + 20 <= SendMap::idle_ticks; tick += 10) {
        now += 10;
        // Each pass of the keeper sets the time senders stamp with.
        map->service(now);
        CHECK(map->lookup(page, 1, dma));
        CHECK(!rig.unmaps);
    }
    rig.quiet = 0x0000ffffu;
    rig.drained = false;
    now += 30;
    map->service(now);                          // marks
    CHECK(map->lookup(page, 1, dma));           // the one in use
    CHECK(!map->lookup(page + 0x4000, 1, dma)); // a marked one
    map->service(++now);
    CHECK(!rig.unmaps && !rig.advances);
    rig.quiet = 0xffff0000u; // the other half, at another moment: together, all
    map->service(++now);
    CHECK(rig.advances == 1 && !rig.unmaps);
    map->service(++now);
    CHECK(!rig.unmaps); // sends of the old generation outstanding
    rig.drained = true;
    map->service(++now);
    CHECK(rig.unmaps == 4 && map->live() == 1 && map->lookup(page, 1, dma));
    // The page asked for while it was marked is mapped again afterwards.
    (void)map->lookup(page + 0x4000, 1, dma);
    map->service(++now);
    CHECK(map->live() == 2 && map->lookup(page + 0x4000, 1, dma));
    // Senders that never all pass: the marked mappings come back unharmed.
    rig.quiet = 1;
    map->shed();
    map->service(++now);
    CHECK(!map->lookup(page, 1, dma));
    now += SendMap::wait_ticks + 2;
    map->service(now);
    CHECK(map->counters().gave_up == 1 && rig.unmaps == 4 && map->lookup(page, 1, dma));
    // Sends that never finish: the same.
    rig.quiet = SendMap::all_quiet;
    rig.drained = false;
    map->shed();
    map->service(++now);
    map->service(++now);
    CHECK(rig.advances == 2 && !map->lookup(page, 1, dma));
    now += 2 * SendMap::wait_ticks + 2;
    map->service(now);
    CHECK(map->counters().gave_up == 2 && rig.unmaps == 4 && map->lookup(page, 1, dma));
    // Emptied for memory someone else needs, and closed at the end.
    rig.drained = true;
    map->shed();
    map->service(++now);
    map->service(++now);
    map->service(++now);
    CHECK(!map->live() && rig.unmaps == 6);
    (void)map->lookup(page, 1, dma);
    map->service(++now);
    CHECK(map->live() == 1);
    map->close();
    for (unsigned pass = 0; pass < 4; ++pass)
        map->service(++now);
    CHECK(!map->live() && rig.unmaps == rig.maps && !map->lookup(page, 1, dma));
    (void)map->lookup(page, 1, dma);
    map->service(++now);
    CHECK(!map->live()); // closed: nothing more is mapped
    delete map;
    // A page asked for wakes the keeper: once between two of its runs, and
    // not at all when there is no room to map anything.
    static unsigned woken;
    woken = 0;
    SendMapRig second;
    auto *eager = new SendMap;
    SendMap::Ops ops{&second,
                     SendMapRig::map,
                     SendMapRig::unmap,
                     SendMapRig::quiet_now,
                     SendMapRig::advance,
                     SendMapRig::is_drained};
    ops.wanted = [](void *) {
        ++woken;
    };
    eager->bind(ops, 14);
    eager->limit(1);
    uint64_t at = 0;
    (void)eager->lookup(page, 1, at);
    (void)eager->lookup(page + 0x4000, 1, at);
    CHECK(woken == 1);
    eager->service(1);
    CHECK(eager->live() == 1);
    (void)eager->lookup(page + 0x8000, 1, at);
    CHECK(woken == 1); // full
    eager->limit(4);
    (void)eager->lookup(page + 0x8000, 1, at);
    CHECK(woken == 2);
    eager->close();
    for (unsigned pass = 0; pass < 4; ++pass)
        eager->service(2 + pass);
    delete eager;
}

// A segmented send that leaves its payload in the stack's buffers. With one
// piece it is byte for byte the work element of the copying encoder; with
// several, the same header and one data segment a piece.
void send_wqe_gather() {
    uint8_t frame[ethernet_frame_limit], one[6 * ethernet_wqe_bytes], many[6 * ethernet_wqe_bytes];
    OffloadSpec big;
    big.payload = 8138;
    const uint16_t n = build_offload_frame(frame, big);
    CHECK(n == 8192);
    const auto request = named(ethernet_tx_lso | ethernet_tx_csum_l4, 4, 6, 1460);
    uint16_t blocks = 0, golden_blocks = 0, header = 0;
    uint32_t payload = 0;
    CHECK(ethernet_lso_gather_shape(request, frame, ethernet_gather_header_bytes, n, 1, blocks, header, payload));
    CHECK(header == 54 && payload == 8138 && blocks == 2);
    memset(one, 0x5a, sizeof one);
    memset(many, 0xa5, sizeof many);
    CHECK(encode_lso_frame(one, sizeof one, 7, 3, 0x55, 0x10000, request, frame, n, golden_blocks));
    const EthernetTxPiece whole[] = {{0x10000 + 54, 8138}};
    CHECK(encode_lso_gather(many, sizeof many, 7, 3, 0x55, request, frame, ethernet_gather_header_bytes, n, whole, 1,
                            blocks));
    // Seven 16-byte segments: the encoders differ only in how much of the
    // last block past them they clear.
    CHECK(blocks == golden_blocks && !memcmp(one, many, 7 * 16));
    // Three pieces: two more data segments, the rest unchanged.
    const EthernetTxPiece three[] = {{0x4000100, 4000}, {0x8000000, 4096}, {0xc000000, 42}};
    memset(many, 0xa5, sizeof many);
    CHECK(encode_lso_gather(many, sizeof many, 7, 3, 0x55, request, frame, ethernet_gather_header_bytes, n, three, 3,
                            blocks));
    CHECK(blocks == 3);
    CHECK((read_be32(many + 4) & 0x3f) == 9 && !memcmp(one + 8, many + 8, 6 * 16 - 8));
    for (unsigned i = 0; i < 3; ++i) {
        const uint8_t *data = many + (6 + i) * 16;
        CHECK(read_be32(data) == three[i].bytes && read_be32(data + 4) == 0x55 &&
              ((uint64_t(read_be32(data + 8)) << 32) | read_be32(data + 12)) == three[i].dma);
    }
    // Pieces that do not add up to the payload, an empty piece, too many
    // pieces, a header buffer too short to hold the headers: refused.
    const EthernetTxPiece shorter[] = {{0x4000100, 4000}, {0x8000000, 4096}};
    CHECK(!encode_lso_gather(many, sizeof many, 7, 3, 0x55, request, frame, ethernet_gather_header_bytes, n, shorter, 2,
                             blocks));
    const EthernetTxPiece empty[] = {{0x4000100, 8138}, {0x8000000, 0}};
    CHECK(!encode_lso_gather(many, sizeof many, 7, 3, 0x55, request, frame, ethernet_gather_header_bytes, n, empty, 2,
                             blocks));
    CHECK(!ethernet_lso_gather_shape(request, frame, ethernet_gather_header_bytes, n, ethernet_gather_pieces + 1,
                                     blocks, header, payload));
    CHECK(!ethernet_lso_gather_shape(request, frame, 40, n, 1, blocks, header, payload));
    // The most pieces it takes still fit the blocks a queue has for a send.
    CHECK(ethernet_lso_gather_shape(request, frame, ethernet_gather_header_bytes, n, ethernet_gather_pieces, blocks,
                                    header, payload) &&
          blocks <= ethernet_gather_max_blocks);
    // A frame marked for segmentation whose payload is one segment: the
    // same element as an ordinary send, with no segment size, the checksum
    // request kept. One too short for that to pay is refused (and copied).
    const auto jumbo = named(ethernet_tx_lso | ethernet_tx_csum_l4, 4, 6, 8948);
    CHECK(ethernet_lso_gather_shape(jumbo, frame, ethernet_gather_header_bytes, n, 2, blocks, header, payload));
    CHECK(header == 54 && payload == 8138 && blocks == 2);
    const EthernetTxPiece two[] = {{0x4000100, 4096}, {0x8000000, 4042}};
    memset(many, 0xa5, sizeof many);
    CHECK(encode_lso_gather(many, sizeof many, 7, 3, 0x55, jumbo, frame, ethernet_gather_header_bytes, n, two, 2,
                            blocks));
    CHECK(blocks == 2 && (read_be32(many) & 0xff) == 0x0a && (read_be32(many + 4) & 0x3f) == 8);
    CHECK(many[22] == 0 && many[23] == 0 && (many[20] & 0x80) && many[28] == 0 && many[29] == 54);
    CHECK(read_be32(many + 6 * 16) == 4096 && read_be32(many + 7 * 16) == 4042);
    OffloadSpec small;
    small.payload = ethernet_gather_single_min - 1;
    const uint16_t little = build_offload_frame(frame, small);
    CHECK(!ethernet_lso_gather_shape(jumbo, frame, ethernet_gather_header_bytes, little, 1, blocks, header, payload));
    small.payload = ethernet_gather_single_min;
    const uint16_t enough = build_offload_frame(frame, small);
    CHECK(ethernet_lso_gather_shape(jumbo, frame, ethernet_gather_header_bytes, enough, 1, blocks, header, payload));
}

// Stage 3 (LSO), encoder gate: every describable segmentation request is
// refused by encode_send_frame_offload because no segmentation encoder exists
// yet, and the refusal leaves the whole 64-byte WQE exactly as it found it.
// The same frames with no request still produce the golden bytes.
void send_wqe_lso() {
    uint8_t frame[ethernet_frame_limit], wqe[ethernet_wqe_bytes], golden[ethernet_wqe_bytes];
    uint8_t poison[ethernet_wqe_bytes];
    memset(poison, 0xa5, sizeof poison);
    const uint16_t lso = ethernet_tx_lso, l4 = ethernet_tx_csum_l4;
    const uint16_t l3 = ethernet_tx_csum_l3;
    OffloadSpec big;
    big.payload = 8138; // 8192-byte TCP/IPv4 frame
    const uint16_t n = build_offload_frame(frame, big);
    CHECK(n == 8192);
    // Every shape a consistent translator could hand over: LSO alone, LSO
    // with the L4 completion (the TSO shape), and with both completions.
    const EthernetTxMetadata shapes[] = {
        named(lso | l4, 4, 6, 1460),
        named(lso | l4 | l3, 4, 6, 1460),
    };
    {
        auto incomplete = named(lso, 4, 6, 1460);
        CHECK(!ethernet_tx_metadata_prepare(frame, n, incomplete));
    }
    for (const EthernetTxMetadata &raw : shapes) {
        auto m = raw;
        CHECK(ethernet_tx_metadata_prepare(frame, n, m)); // describable today
        memcpy(wqe, poison, sizeof wqe);
        CHECK(!encode_send_frame_offload(wqe, 1, 0, 0x55, 0x10000, m, frame, n));
        CHECK(!memcmp(wqe, poison, ethernet_wqe_bytes)); // all 64 bytes intact
    }
    // IPv6 and the single-segment shape (data below the MSS): same contract.
    OffloadSpec big6;
    big6.ipv6 = true;
    big6.payload = 8138;
    const uint16_t n6 = build_offload_frame(frame, big6);
    auto v6 = named(lso | l4, 6, 6, 1460);
    CHECK(ethernet_tx_metadata_prepare(frame, n6, v6) && v6.mss == 1460);
    memcpy(wqe, poison, sizeof wqe);
    CHECK(!encode_send_frame_offload(wqe, 1, 0, 0x55, 0x10000, v6, frame, n6));
    CHECK(!memcmp(wqe, poison, ethernet_wqe_bytes));
    OffloadSpec small; // 62 bytes: the payload is far below the segment size
    const uint16_t sn = build_offload_frame(frame, small);
    auto single = named(lso | l4, 4, 6, 1460);
    CHECK(ethernet_tx_metadata_prepare(frame, sn, single)); // accepted today
    memcpy(wqe, poison, sizeof wqe);
    CHECK(!encode_send_frame_offload(wqe, 1, 0, 0x55, 0x10000, single, frame, sn));
    CHECK(!memcmp(wqe, poison, ethernet_wqe_bytes));
    // An invalid LSO report is refused before any description, poisoned or not.
    auto broken = named(lso | l4, 4, 6, 1460);
    broken.invalid = true;
    build_offload_frame(frame, big);
    memcpy(wqe, poison, sizeof wqe);
    CHECK(!encode_send_frame_offload(wqe, 1, 0, 0x55, 0x10000, broken, frame, n));
    CHECK(!memcmp(wqe, poison, ethernet_wqe_bytes));
    // None of this moves the unrequested path: all three frames still encode
    // to the exact golden bytes.
    const OffloadSpec plain[] = {big, big6, small};
    for (const OffloadSpec &spec : plain) {
        const uint16_t len = build_offload_frame(frame, spec);
        CHECK(encode_send_frame(wqe, 1, 0, 0x55, 0x10000, frame, len));
        build_golden_wqe(golden, 1, 0, 0x55, 0x10000, frame, len);
        CHECK(!memcmp(wqe, golden, ethernet_wqe_bytes));
        CHECK(encode_send_frame_offload(wqe, 1, 0, 0x55, 0x10000, EthernetTxMetadata{}, frame, len));
        CHECK(!memcmp(wqe, golden, ethernet_wqe_bytes));
    }
    puts("PASS LSO encoder gate: every describable segmentation request refused, WQE bytes intact, unrequested path "
         "golden");
}

// Stage 3 (LSO), producer: push() stages a consistent segmentation request
// like any other frame, and a frame above the jumbo limit lands on a
// superpacket slot. The request travels with it: flags, segment size, the
// named family and protocol, and the L4 length prepare() derived. Only a
// malformed request is refused, and a refusal stores nothing; the following
// ordinary frame stages normally on the ordinary pool.
void tx_fifo_lso() {
    EthernetTxQueue queue;
    SuperChain chain;
    OffloadSpec big;
    big.payload = 20000; // 20054 bytes: past the jumbo storage
    const uint16_t n = build_offload_frame(chain.bytes, big);
    chain.length = n;
    uint16_t bytes = 1;
    const uint16_t lso = ethernet_tx_lso, l4 = ethernet_tx_csum_l4;
    // The request exactly as the kernel translator names it for a TSO mbuf.
    EthernetFrameSource src = chain.source();
    src.metadata = named(lso | l4, 4, 6, 1460);
    CHECK(queue.push(src, bytes) == EthernetTxQueue::Result::ok && bytes == n && chain.reads == 1 &&
          queue.count() == 1);
    const uint8_t *head = queue.head(bytes);
    CHECK(head && bytes == n && !memcmp(head, chain.bytes, n));
    const EthernetTxMetadata &kept = queue.head_metadata();
    CHECK((kept.flags & (lso | l4)) == uint16_t(lso | l4) && kept.mss == 1460 && kept.family == 4 &&
          kept.protocol == 6 && kept.l4_length == 20020);
    // What is stored is exactly what prepare() derives from the staged bytes.
    auto described = named(lso | l4, 4, 6, 1460);
    CHECK(ethernet_tx_metadata_prepare(chain.bytes, n, described) && same_meta(queue.head_metadata(), described));
    // It came from the superpacket pool: three more pushes fill it, a fourth
    // is refused, and one pop() makes room for the next superpacket.
    OffloadSpec sup;
    sup.payload = 10000; // 10054 bytes: a superpacket each
    const uint16_t sn = build_offload_frame(chain.bytes, sup);
    chain.length = sn;
    for (uint32_t at = 0; at < ethernet_tx_super_slots - 1; ++at) {
        auto more = chain.source();
        more.metadata = named(lso | l4, 4, 6, 1460);
        CHECK(queue.push(more, bytes) == EthernetTxQueue::Result::ok && bytes == sn);
    }
    CHECK(queue.count() == ethernet_tx_super_slots);
    auto fifth = chain.source();
    fifth.metadata = named(lso | l4, 4, 6, 1460);
    CHECK(queue.push(fifth, bytes) == EthernetTxQueue::Result::full && !bytes);
    CHECK(queue.count() == ethernet_tx_super_slots && queue.reserved() == ethernet_tx_super_slots);
    queue.pop(); // returns the first superpacket's slot to its pool
    auto sixth = chain.source();
    sixth.metadata = named(lso | l4, 4, 6, 1460);
    CHECK(queue.push(sixth, bytes) == EthernetTxQueue::Result::ok && bytes == sn);
    queue.clear();

    // The malformed shapes: LSO without the L4 completion, mss 0, an MSS
    // without the flag, and the invalid report. Each is refused with no slot
    // and no stored metadata, on an ordinary-sized frame and on one large
    // enough to want a superpacket slot.
    EthernetTxQueue gate;
    Chain frame8;
    OffloadSpec plain8;
    plain8.payload = 8138; // 8192 bytes: the old LSO shape
    const uint16_t m = build_offload_frame(frame8.bytes, plain8);
    frame8.length = m;
    // Segmentation without the L4 completion is malformed: its segments would
    // leave with an unfinished checksum, so it is refused like the others.
    auto stageable = frame8.source();
    stageable.metadata = named(lso, 4, 6, 1460);
    CHECK(gate.push(stageable, bytes) == EthernetTxQueue::Result::refused && !bytes);
    CHECK(gate.count() == 0 && gate.reserved() == 0);
    gate.clear();
    // The malformed shapes: mss 0, an MSS without the flag, and the invalid
    // report. Each is refused with no slot and no stored metadata, on an
    // ordinary-sized frame and on one large enough to want a superpacket slot.
    auto broken = named(lso | l4, 4, 6, 1460);
    broken.invalid = true;
    const EthernetTxMetadata malformed[] = {
        named(lso | l4, 4, 6, 0), // mss 0
        named(l4, 4, 6, 1460),    // an MSS without the flag
        broken,                   // the translator's invalid report
    };
    for (const EthernetTxMetadata &bad : malformed) {
        bytes = 1;
        auto refused = frame8.source();
        refused.metadata = bad;
        CHECK(gate.push(refused, bytes) == EthernetTxQueue::Result::refused && !bytes);
        CHECK(gate.count() == 0 && gate.reserved() == 0 && !gate.head(bytes));
        auto refused_big = chain.source(); // 10054 bytes: no super slot either
        refused_big.metadata = bad;
        CHECK(gate.push(refused_big, bytes) == EthernetTxQueue::Result::refused && !bytes);
        CHECK(gate.count() == 0 && gate.reserved() == 0);
    }
    // The next ordinary frame stages, delivers byte-identical, and carries no
    // request: the refusals stored nothing it could inherit. It takes the
    // ordinary pool, so nothing here speaks of a shared slot.
    auto after = frame8.source();
    CHECK(gate.push(after, bytes) == EthernetTxQueue::Result::ok && bytes == m);
    head = gate.head(bytes);
    CHECK(head && bytes == m && !memcmp(head, frame8.bytes, m));
    CHECK(zero_meta(gate.head_metadata()));
    gate.pop();
    CHECK(!gate.head(bytes) && zero_meta(gate.head_metadata()));
    // The MTU bounds segment one, not just the slot: a 9024-byte send with
    // a 54-byte header is accepted at MSS 8960 (segment one is
    // 54+8960=9014, exactly the wire limit) and refused at MSS 8961
    // (segment 9015) with nothing published and no reservation kept. A
    // high MSS is no bound by itself: a frame that fits the wire whole is
    // still a valid single-segment send, whatever the MSS says.
    OffloadSpec jumbo;
    jumbo.payload = 8970; // 9024 bytes, 54 header
    const uint16_t jn = build_offload_frame(frame8.bytes, jumbo);
    frame8.length = jn;
    auto at_bound = frame8.source();
    at_bound.metadata = named(lso | l4, 4, 6, 8960);
    CHECK(gate.push(at_bound, bytes) == EthernetTxQueue::Result::ok && bytes == 9024);
    gate.pop();
    auto past = frame8.source();
    past.metadata = named(lso | l4, 4, 6, 8961);
    CHECK(gate.push(past, bytes) == EthernetTxQueue::Result::refused && !bytes);
    CHECK(gate.count() == 0 && gate.reserved() == 0); // no publish, no leak
    OffloadSpec fits;
    fits.payload = 1000;
    const uint16_t fn = build_offload_frame(frame8.bytes, fits);
    frame8.length = fn;
    auto single = frame8.source();
    single.metadata = named(lso | l4, 4, 6, 8961); // one 1054-byte segment
    CHECK(gate.push(single, bytes) == EthernetTxQueue::Result::ok && bytes == 1054);
    gate.pop();
    CHECK(!gate.head(bytes));
    puts("PASS LSO producer: segmentation staged with its request, superpacket slot returned by pop, malformed shapes "
         "refused with nothing stored, and segment one bounded by the MTU with a refusal leaking nothing");
}

// Gates 4 and 5: metadata travels with its own FIFO slot: push/head round
// trip with the frame-described request, per-slot isolation, and no request
// surviving a refused push, a cancel, a pop or a clear. head_metadata()
// belongs to the frame head() returned, until pop().
void tx_fifo_metadata() {
    EthernetTxQueue queue;
    Chain chain;
    OffloadSpec spec;
    const uint16_t n = build_offload_frame(chain.bytes, spec); // real TCP/IPv4 frame
    chain.length = n;
    uint16_t bytes = 0;
    constexpr uint16_t both = ethernet_tx_csum_l3 | ethernet_tx_csum_l4;
    const auto a = named(both, 4, 6);
    const auto b = named(ethernet_tx_csum_l4, 4, 6);

    // Round trip in FIFO order: push validates and stores the frame-described
    // request; head_metadata reports it until pop.
    EthernetFrameSource src = chain.source();
    src.metadata = a;
    CHECK(queue.push(src, bytes) == EthernetTxQueue::Result::ok && bytes == n);
    src.metadata = b;
    CHECK(queue.push(src, bytes) == EthernetTxQueue::Result::ok);
    src.metadata = EthernetTxMetadata{};
    CHECK(queue.push(src, bytes) == EthernetTxQueue::Result::ok);
    CHECK(queue.head(bytes));
    const auto described = queue.head_metadata();
    CHECK(described.flags == both && described.family == 4 && described.protocol == 6 && described.start == 14 &&
          described.l2 == 14 && described.l3 == 20 && described.l4 == 20 && described.offset == 50 &&
          described.l4_length == 28);
    CHECK(queue.head(bytes) && same_meta(queue.head_metadata(), described)); // stable
    queue.pop();
    CHECK(queue.head(bytes) && queue.head_metadata().flags == ethernet_tx_csum_l4 && queue.head_metadata().family == 4);
    queue.pop();
    CHECK(queue.head(bytes) && zero_meta(queue.head_metadata())); // none was asked
    queue.pop();
    CHECK(!queue.head(bytes) && zero_meta(queue.head_metadata())); // drained reports zero

    // Out of order publish still matches each request to its own frame: a
    // single global would report one value for both slots.
    uint32_t first = 0, second = 0;
    CHECK(queue.reserve(first) && queue.reserve(second));
    memset(queue.slot(first), 0x11, n);
    memset(queue.slot(second), 0x22, n);
    CHECK(queue.publish(second, n, b));
    CHECK(queue.publish(first, n, a));
    CHECK(queue.head(bytes) && same_meta(queue.head_metadata(), a));
    queue.pop();
    CHECK(queue.head(bytes) && same_meta(queue.head_metadata(), b));
    queue.pop();
    CHECK(!queue.head(bytes));

    // A refused push stores no request and no slot, and the next accepted
    // frame on the same slot reports a zero request.
    src = chain.source();
    src.metadata = request(ethernet_tx_csum_l4); // unnamed L4: cannot describe
    CHECK(queue.push(src, bytes) == EthernetTxQueue::Result::refused);
    CHECK(queue.count() == 0 && queue.reserved() == 0);
    src = chain.source();
    src.metadata = named(both, 6, 6); // family disagrees with the frame
    CHECK(queue.push(src, bytes) == EthernetTxQueue::Result::refused);
    src.metadata = a;
    src.metadata.mss = 1400; // MSS without LSO
    CHECK(queue.push(src, bytes) == EthernetTxQueue::Result::refused);
    auto lso = named(ethernet_tx_lso, 4, 6, 1400);
    src.metadata = lso; // LSO without the L4 completion cannot be honored
    CHECK(queue.push(src, bytes) == EthernetTxQueue::Result::refused);
    CHECK(queue.count() == 0 && queue.reserved() == 0);
    // A consistent segmentation request round-trips like any other request:
    // the flag, the segment size and the derived geometry travel together.
    src = chain.source();
    src.metadata = named(ethernet_tx_lso | ethernet_tx_csum_l4, 4, 6, 1400);
    CHECK(queue.push(src, bytes) == EthernetTxQueue::Result::ok);
    CHECK(queue.head(bytes) && queue.head_metadata().flags == (ethernet_tx_lso | ethernet_tx_csum_l4) &&
          queue.head_metadata().mss == 1400 && queue.head_metadata().l4_length == 28);
    queue.pop();
    src = chain.source();
    CHECK(queue.push(src, bytes) == EthernetTxQueue::Result::ok);
    CHECK(queue.head(bytes) && zero_meta(queue.head_metadata()));
    queue.pop();

    // Cycle every slot with a real request, drain it, then hand every slot
    // back through the metadata-free publish: no slot may report the previous
    // generation's request.
    for (uint32_t index = 0; index < ethernet_tx_queue_slots; ++index) {
        EthernetFrameSource filled = chain.source();
        filled.metadata = a;
        CHECK(queue.push(filled, bytes) == EthernetTxQueue::Result::ok);
    }
    for (uint32_t index = 0; index < ethernet_tx_queue_slots; ++index) {
        CHECK(queue.head(bytes) && queue.head_metadata().flags == both);
        queue.pop();
    }
    CHECK(!queue.head(bytes));
    // The explicit gate: a two-argument publish on a slot that just held a
    // request stages a zero request.
    uint32_t slot_index = 0;
    CHECK(queue.reserve(slot_index));
    memset(queue.slot(slot_index), 0x33, n);
    CHECK(queue.publish(slot_index, n));
    CHECK(queue.head(bytes) && zero_meta(queue.head_metadata()));
    queue.pop();
    // A middle cancel is discarded in order; the frames around it report
    // their own metadata, never the cancelled slot's.
    uint32_t p = 0, q = 0, r = 0;
    CHECK(queue.reserve(p) && queue.reserve(q) && queue.reserve(r));
    memcpy(queue.slot(p), chain.bytes, n);
    memcpy(queue.slot(r), chain.bytes, n);
    CHECK(queue.publish(p, n, a));
    CHECK(queue.publish(r, n));
    queue.cancel(q); // not the tail: resolved as discarded, in order
    CHECK(queue.head(bytes) && same_meta(queue.head_metadata(), a));
    queue.pop();
    CHECK(queue.head(bytes) && zero_meta(queue.head_metadata()));
    queue.pop();
    CHECK(!queue.head(bytes));
    // A tail cancel reclaims the slot, and the reused slot starts zero.
    CHECK(queue.reserve(p));
    queue.cancel(p);
    CHECK(queue.reserve(q) && q == p);
    memcpy(queue.slot(q), chain.bytes, n);
    CHECK(queue.publish(q, n));
    CHECK(queue.head(bytes) && zero_meta(queue.head_metadata()));
    queue.pop();
    // clear() drops a pending request at once.
    src = chain.source();
    src.metadata = a;
    CHECK(queue.push(src, bytes) == EthernetTxQueue::Result::ok);
    queue.clear();
    src = chain.source();
    CHECK(queue.push(src, bytes) == EthernetTxQueue::Result::ok);
    CHECK(queue.head(bytes) && zero_meta(queue.head_metadata()));
    queue.pop();
    puts("PASS TX metadata: per-slot round trip; refusal, cancel, pop and clear never leak a stale request");
}

// Gate 4 (packet ops step): ethernet_output_list stages a request only when
// the offload callback returns true; false or no callback means zeros.
void output_list_metadata() {
    struct Pkt {
        uint8_t data[96]{};
        uint32_t length = 60;
        Pkt *link = nullptr;
        unsigned released = 0;
        bool ask = false; // the callback names a request and answers true
        bool lie = false; // the callback fills a request but answers false
    };
    struct Sink {
        EthernetTxMetadata got[4];
        uint16_t lengths[4];
        unsigned calls = 0;
    };
    Pkt packets[3];
    OffloadSpec spec;
    packets[0].length = build_offload_frame(packets[0].data, spec);
    packets[0].ask = true;
    spec.protocol = 17;
    packets[1].length = build_offload_frame(packets[1].data, spec);
    packets[1].lie = true;
    spec.ipv6 = true;
    packets[2].length = build_offload_frame(packets[2].data, spec);
    packets[0].link = &packets[1];
    packets[1].link = &packets[2];
    auto next = +[](void *, void *packet) -> void * {
        return static_cast<Pkt *>(packet)->link;
    };
    auto length = +[](void *, void *packet) -> uint32_t {
        return static_cast<Pkt *>(packet)->length;
    };
    auto read = +[](void *, void *packet, uint64_t offset, uint8_t *destination, size_t count) -> size_t {
        auto *p = static_cast<Pkt *>(packet);
        if (offset > p->length || count > p->length - size_t(offset)) return 0;
        memcpy(destination, p->data + offset, count);
        return count;
    };
    auto release = +[](void *, void *packet) {
        ++static_cast<Pkt *>(packet)->released;
    };
    auto offload = +[](void *, void *packet, EthernetTxMetadata &metadata) -> bool {
        auto *p = static_cast<Pkt *>(packet);
        metadata = EthernetTxMetadata{};
        if (p->ask) {
            metadata.flags = ethernet_tx_csum_l3 | ethernet_tx_csum_l4;
            metadata.family = 4;
            metadata.protocol = 6;
            return true;
        }
        if (p->lie) {
            metadata.flags = ethernet_tx_csum_l4;
        } // refused: must not stick
        return false;
    };
    auto transmit = +[](void *context, const EthernetFrameSource &frame, uint16_t &bytes) -> int {
        auto *sink = static_cast<Sink *>(context);
        sink->got[sink->calls] = frame.metadata;
        bytes = uint16_t(frame.length);
        sink->lengths[sink->calls] = bytes;
        ++sink->calls;
        return 0;
    };
    EthernetPacketOps ops{nullptr, next, length, read, release, offload};
    Sink sink;
    auto report = ethernet_output_list(ops, &packets[0], transmit, &sink);
    CHECK(report.packets == 3 && report.released == 3 && sink.calls == 3);
    CHECK(sink.got[0].flags == (ethernet_tx_csum_l3 | ethernet_tx_csum_l4) && sink.got[0].family == 4 &&
          sink.got[0].protocol == 6);
    CHECK(zero_meta(sink.got[1]) && sink.lengths[1] == packets[1].length); // refused
    CHECK(zero_meta(sink.got[2]));
    // No callback at all: every packet is an ordinary frame.
    ops.offload = nullptr;
    Sink bare;
    for (auto &p : packets)
        p.released = 0;
    report = ethernet_output_list(ops, &packets[0], transmit, &bare);
    CHECK(report.packets == 3 && bare.calls == 3 && zero_meta(bare.got[0]) && zero_meta(bare.got[1]) &&
          zero_meta(bare.got[2]));
    puts("PASS output list metadata: only a true offload callback stages a request");
}

// ---- Stage 5 slice 1: RSS table (RQT) and indirect TIR encoders ----

// CREATE_RQT golden: opcode, exact length, both 16-bit size fields, every
// 32-bit entry with its high byte reserved and the RQ number in the low 24
// bits. Counts 1, 2 and 512; refusals for zero, over 512, non-powers-of-two,
// a null table and an over-wide RQ number.
void rqt_create_golden() {
    static uint32_t entries[512];
    for (unsigned i = 0; i < 512; ++i)
        entries[i] = uint32_t((i * 0x5bf0361u + 0x812345u) & 0xffffffu); // spans the high bit
    uint8_t command[0x110 + 4 * 512 + 8];
    // Count 1: one entry whose RQ number has its high bit set.
    const uint32_t one[1] = {0x80abcd};
    memset(command, 0xa5, sizeof command);
    CHECK(encode_create_rqt(command, sizeof command, one, 1) == 0x114);
    CHECK(u16(command) == cmd_create_rqt);
    CHECK(get_bits(command, 0x114, 0x1B0, 16) == 1); // rqt_max_size
    CHECK(get_bits(command, 0x114, 0x1C0, 16) == 0); // does not bleed right
    CHECK(get_bits(command, 0x114, 0x1D0, 16) == 1); // rqt_actual_size
    CHECK(get_bits(command, 0x114, 0x1E0, 16) == 0);
    CHECK(get_bits(command, 0x114, 0x110 * 8, 8) == 0); // reserved high byte
    CHECK(get_bits(command, 0x114, 0x110 * 8 + 8, 24) == 0x80abcd);
    CHECK(command[0x114] == 0xa5); // nothing past the length
    // Count 2: the second entry sits exactly four bytes later, high byte clear.
    const uint32_t two[2] = {0xffffff, 0x000001};
    memset(command, 0xa5, sizeof command);
    CHECK(encode_create_rqt(command, sizeof command, two, 2) == 0x118);
    CHECK(get_bits(command, 0x118, 0x1B0, 16) == 2);
    CHECK(get_bits(command, 0x118, 0x1D0, 16) == 2);
    CHECK(get_bits(command, 0x118, (0x110 + 0) * 8, 8) == 0);
    CHECK(get_bits(command, 0x118, (0x110 + 0) * 8 + 8, 24) == 0xffffff);
    CHECK(get_bits(command, 0x118, (0x110 + 4) * 8, 8) == 0);
    CHECK(get_bits(command, 0x118, (0x110 + 4) * 8 + 8, 24) == 1);
    CHECK(command[0x118] == 0xa5);
    // Count 512: every entry carries its own number, high bytes all reserved.
    memset(command, 0xa5, sizeof command);
    CHECK(encode_create_rqt(command, sizeof command, entries, 512) == 0x110 + 4 * 512);
    CHECK(get_bits(command, 0x110 + 4 * 512, 0x1B0, 16) == 512);
    CHECK(get_bits(command, 0x110 + 4 * 512, 0x1D0, 16) == 512);
    bool entries_ok = true, reserved_ok = true;
    for (unsigned i = 0; i < 512; ++i) {
        if (get_bits(command, 0x110 + 4 * 512, (0x110 + 4 * i) * 8 + 8, 24) != entries[i]) entries_ok = false;
        if (get_bits(command, 0x110 + 4 * 512, (0x110 + 4 * i) * 8, 8) != 0) reserved_ok = false;
    }
    CHECK(entries_ok);
    CHECK(reserved_ok);
    CHECK(command[0x110 + 4 * 512] == 0xa5);
    // The size fields are 16 bits: 512 fills the field and the low half of
    // its doubleword stays zero.
    CHECK(get_bits(command, 0x110 + 4 * 512, 0x1B0, 32) == 512u << 16);
    CHECK(get_bits(command, 0x110 + 4 * 512, 0x1D0, 32) == 512u << 16);
    // Powers of two are the only sizes: 4 is accepted, 3 and 511 are not.
    CHECK(encode_create_rqt(command, sizeof command, entries, 4) == 0x110 + 4 * 4);
    CHECK(encode_create_rqt(command, sizeof command, entries, 3) == 0);
    CHECK(encode_create_rqt(command, sizeof command, entries, 511) == 0);
    // Refusals: no table, over the table limit, no pointer, over-wide RQN.
    CHECK(encode_create_rqt(command, sizeof command, entries, 0) == 0);
    CHECK(encode_create_rqt(command, sizeof command, entries, 513) == 0);
    CHECK(encode_create_rqt(command, sizeof command, nullptr, 1) == 0);
    const uint32_t wide[1] = {0x1000000};
    CHECK(encode_create_rqt(command, sizeof command, wide, 1) == 0);
    puts("PASS CREATE_RQT: golden sizes, 16-bit size fields, reserved high byte "
         "per entry, power-of-two and range refusals");
}

// DESTROY_RQT golden: opcode, fixed 16 bytes and the 24-bit table number at
// bit 0x48; zero is a real table id, only over-wide numbers are refused.
void rqt_destroy_golden() {
    uint8_t command[64];
    memset(command, 0xa5, sizeof command);
    CHECK(encode_destroy_rqt(command, sizeof command, 0x812345) == 16);
    CHECK(u16(command) == cmd_destroy_rqt);
    CHECK(get_bits(command, 16, 0x48, 24) == 0x812345);
    CHECK(u24(command + 9) == 0x812345);        // bit 0x48 is byte 9
    CHECK(get_bits(command, 16, 0x60, 8) == 0); // byte after rqtn stays clear
    memset(command, 0xa5, sizeof command);
    CHECK(encode_destroy_rqt(command, sizeof command, 0xffffff) == 16);
    CHECK(get_bits(command, 16, 0x48, 24) == 0xffffff);
    CHECK(command[16] == 0xa5);
    memset(command, 0xa5, sizeof command);
    CHECK(encode_destroy_rqt(command, sizeof command, 0) == 16); // table 0 is real
    CHECK(u16(command) == cmd_destroy_rqt);
    CHECK(get_bits(command, 16, 0x48, 24) == 0);
    CHECK(command[16] == 0xa5);
    CHECK(encode_destroy_rqt(command, sizeof command, 0x1000000) == 0);
    memset(command, 0xa5, sizeof command);
    CHECK(encode_destroy_rqt(command, sizeof command, 0x1000000) == 0);
    CHECK(command[0] == 0xa5 && command[1] == 0xa5); // refusal writes no header
    puts("PASS DESTROY_RQT: opcode, 16 bytes and rqtn at 0x48 golden, table 0 "
         "accepted, over-wide refused with the buffer untouched");
}

// Indirect TIR golden: disp type, Toeplitz hash function number, RQT number,
// transport domain, the ten key words at 0x240 and the outer selector at
// 0x380, for every combination of the L3, L4 and symmetric bits. A mask wider
// than 30 bits is refused. Then the direct encoder again: the shared command
// shape keeps its own fields and leaves the RSS region clear.
void tir_indirect_golden() {
    EthernetRssConfig rss{};
    for (unsigned i = 0; i < 40; ++i)
        rss.key[i] = uint8_t(0x27 - i); // spans high-bit bytes
    rss.selected_fields = 0x2cf;
    uint8_t command[512];
    for (unsigned combo = 0; combo < 8; ++combo) {
        rss.ipv6 = (combo & 1) != 0;
        rss.udp = (combo & 2) != 0;
        rss.symmetric = (combo & 4) != 0;
        memset(command, 0xa5, sizeof command);
        CHECK(encode_create_tir_indirect(command, sizeof command, 0x334455, 0x667788, rss) == 272);
        CHECK(u16(command) == cmd_create_tir);
        CHECK(get_bits(command, 272, 0x120, 4) == 1);  // indirect
        CHECK(get_bits(command, 272, 0x1E8, 24) == 0); // no inline RQN
        CHECK(get_bits(command, 272, 0x200, 1) == (rss.symmetric ? 1u : 0u));
        CHECK(get_bits(command, 272, 0x208, 24) == 0x667788); // indirect_table
        CHECK(get_bits(command, 272, 0x220, 4) == 2);         // toeplitz, not XOR8
        CHECK(get_bits(command, 272, 0x228, 24) == 0x334455); // transport_domain
        bool key_ok = true;
        for (unsigned w = 0; w < 10; ++w) {
            const uint32_t want = (uint32_t(rss.key[w * 4]) << 24) | (uint32_t(rss.key[w * 4 + 1]) << 16) |
                                  (uint32_t(rss.key[w * 4 + 2]) << 8) | rss.key[w * 4 + 3];
            if (get_bits(command, 272, 0x240 + w * 32, 32) != want) key_ok = false;
        }
        CHECK(key_ok);
        CHECK(get_bits(command, 272, 0x380, 1) == (rss.ipv6 ? 1u : 0u)); // l3_prot_type
        CHECK(get_bits(command, 272, 0x381, 1) == (rss.udp ? 1u : 0u));  // l4_prot_type
        CHECK(get_bits(command, 272, 0x382, 30) == 0x2cf);               // selected_fields
        CHECK(command[272] == 0xa5);
    }
    // Zero domain, and a wider-than-hardware mask are refused; table 0 is a
    // real allocation. The full 30-bit mask is the largest accepted value.
    rss.ipv6 = false;
    rss.udp = false;
    rss.symmetric = false;
    CHECK(encode_create_tir_indirect(command, sizeof command, 0, 1, rss) == 0);
    CHECK(encode_create_tir_indirect(command, sizeof command, 1, 0, rss) == 272);
    CHECK(get_bits(command, 272, 0x208, 24) == 0); // indirect_table is 0
    CHECK(get_bits(command, 272, 0x228, 24) == 1); // domain still golden
    CHECK(encode_create_tir_indirect(command, sizeof command, 0x1000000, 1, rss) == 0);
    CHECK(encode_create_tir_indirect(command, sizeof command, 1, 0x1000000, rss) == 0);
    rss.selected_fields = 0x40000000; // bit 30: above the mask
    CHECK(encode_create_tir_indirect(command, sizeof command, 1, 1, rss) == 0);
    rss.selected_fields = 0x80000000;
    CHECK(encode_create_tir_indirect(command, sizeof command, 1, 1, rss) == 0);
    rss.selected_fields = 0x3fffffff;
    CHECK(encode_create_tir_indirect(command, sizeof command, 1, 1, rss) == 272);
    CHECK(get_bits(command, 272, 0x382, 30) == 0x3fffffff);
    // The direct encoder is unchanged: its own layout keeps disp_type 0,
    // carries inline_rqn, claims no hash, and leaves key and selector zero.
    memset(command, 0xa5, sizeof command);
    CHECK(encode_create_tir(command, sizeof command, 0x334455, 0x4242) == 272);
    CHECK(get_bits(command, 272, 0x120, 4) == ethernet_tir_direct);
    CHECK(get_bits(command, 272, 0x1E8, 24) == 0x4242);
    CHECK(get_bits(command, 272, 0x200, 1) == 0);
    CHECK(get_bits(command, 272, 0x208, 24) == 0);
    CHECK(get_bits(command, 272, 0x220, 4) == 0);
    CHECK(get_bits(command, 272, 0x228, 24) == 0x334455);
    bool clear = true;
    for (unsigned w = 0; w < 10; ++w)
        if (get_bits(command, 272, 0x240 + w * 32, 32) != 0) clear = false;
    CHECK(clear);
    CHECK(get_bits(command, 272, 0x380, 32) == 0);
    puts("PASS indirect TIR: golden key words at 0x240, selector bits, L3/L4/symmetric "
         "combos, 30-bit mask gate and direct layout unchanged");
}

// One byte short of the exact command length is refused without writing a
// single byte; the exact length succeeds.
void rss_capacity_refusals() {
    const uint32_t two[2] = {1, 0x800001};
    EthernetRssConfig rss{};
    uint8_t buffer[0x110 + 4 * 2 + 16];
    memset(buffer, 0xa5, sizeof buffer);
    CHECK(encode_create_rqt(buffer, 0x110 + 4 * 2 - 1, two, 2) == 0);
    for (unsigned i = 0; i < sizeof buffer; ++i)
        CHECK(buffer[i] == 0xa5);
    CHECK(encode_create_rqt(buffer, 0x110 + 4 * 2, two, 2) == 0x110 + 4 * 2);
    memset(buffer, 0xa5, sizeof buffer);
    CHECK(encode_destroy_rqt(buffer, 15, 5) == 0);
    for (unsigned i = 0; i < sizeof buffer; ++i)
        CHECK(buffer[i] == 0xa5);
    CHECK(encode_destroy_rqt(buffer, 16, 5) == 16);
    memset(buffer, 0xa5, sizeof buffer);
    CHECK(encode_create_tir_indirect(buffer, 271, 1, 1, rss) == 0);
    for (unsigned i = 0; i < sizeof buffer; ++i)
        CHECK(buffer[i] == 0xa5);
    CHECK(encode_create_tir_indirect(buffer, 272, 1, 1, rss) == 272);
    puts("PASS RSS encoder capacity gate: one byte short refused with the buffer "
         "untouched, exact length accepted");
}

// LRO merge fields on both TIR encoders: timeout at 0x184 (16 bits), packet
// merge mask at 0x194 (4 bits) and max payload at 0x198 (8 bits) — the TIR
// context begins at command byte 0x100. A null config or a zero mask leaves
// the command byte-identical to the argument-less form; with a config only
// the four bytes holding those fields move.
void tir_lro_golden() {
    EthernetRssConfig rss{};
    for (unsigned i = 0; i < 40; ++i)
        rss.key[i] = uint8_t(0x31 + i);
    rss.selected_fields = 0x0f;
    EthernetLroConfig lro{};
    lro.merge_mask = 1;
    lro.timeout_usecs = 0x0102;
    lro.max_payload = 63;
    uint8_t base[512], cmd[512];
    auto untouched_elsewhere = [](const uint8_t *want, const uint8_t *got) {
        for (unsigned i = 0; i < 272; ++i)
            if ((i < 48 || i > 51) && want[i] != got[i]) return false;
        return true;
    };
    for (unsigned which = 0; which < 2; ++which) { // 0 direct, 1 indirect
        auto encode = [&](uint8_t *out, size_t capacity, const EthernetLroConfig *cfg) {
            return which ? encode_create_tir_indirect(out, capacity, 0x334455, 0x667788, rss, cfg)
                         : encode_create_tir(out, capacity, 0xabcdef, 0x4242, cfg);
        };
        memset(base, 0xa5, sizeof base);
        CHECK(encode(base, sizeof base, nullptr) == 272);
        memset(cmd, 0xa5, sizeof cmd);
        CHECK(encode(cmd, sizeof cmd, nullptr) == 272);
        CHECK(memcmp(base, cmd, 272) == 0); // explicit null changes nothing
        auto zeros = lro;
        zeros.merge_mask = 0; // nonzero timeout and payload
        memset(cmd, 0xa5, sizeof cmd);
        CHECK(encode(cmd, sizeof cmd, &zeros) == 272);
        CHECK(memcmp(base, cmd, 272) == 0); // zero mask writes all three as zero
        memset(cmd, 0xa5, sizeof cmd);
        CHECK(encode(cmd, sizeof cmd, &lro) == 272);
        CHECK(get_bits(cmd, 272, 0x184, 16) == 0x0102); // lro_timeout_period_usecs
        CHECK(get_bits(cmd, 272, 0x194, 4) == 1);       // packet_merge_mask, IPv4
        CHECK(get_bits(cmd, 272, 0x198, 8) == 63);      // lro_max_ip_payload_size
        CHECK(cmd[272] == 0xa5);                        // nothing past the command
        CHECK(untouched_elsewhere(base, cmd));
        CHECK(get_bits(cmd, 272, 0x120, 4) == (which ? 1u : 0u)); // disp types intact
    }
    // Width discipline: with every field at its maximum, the nibble below the
    // timeout and the byte above the payload stay clear.
    lro.timeout_usecs = 0xffff;
    lro.merge_mask = 0xf;
    lro.max_payload = 0xff;
    memset(cmd, 0, sizeof cmd);
    CHECK(encode_create_tir(cmd, sizeof cmd, 1, 1, &lro) == 272);
    CHECK(get_bits(cmd, 272, 0x184, 16) == 0xffff);
    CHECK(get_bits(cmd, 272, 0x180, 4) == 0);
    CHECK(get_bits(cmd, 272, 0x194, 4) == 0xf);
    CHECK(get_bits(cmd, 272, 0x198, 8) == 0xff);
    CHECK(get_bits(cmd, 272, 0x1A0, 8) == 0);
    puts("PASS TIR LRO fields: timeout, merge mask and payload ceiling at their "
         "context-relative offsets and widths on both encoders, null or "
         "zero-mask configs byte-identical to the argument-less command");
}

// IPv4 multicast family admission: 01:00:5e:xx:xx:xx is admitted as a family
// like 33:33 is, while link-local multicast and near-prefix unicast stay
// rejected: steering, not the data path, gates the specific group.
void ipv4_multicast_admission() {
    const uint8_t port[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    const uint8_t v4a[6] = {0x01, 0x00, 0x5e, 0x00, 0x00, 0x01};
    const uint8_t v4b[6] = {0x01, 0x00, 0x5e, 0x7f, 0xff, 0xff};
    const uint8_t lldp[6] = {0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e};
    const uint8_t v6[6] = {0x33, 0x33, 0x00, 0x00, 0x00, 0x01};
    const uint8_t unicast[6] = {0x02, 0x99, 0x88, 0x77, 0x66, 0x55};
    const uint8_t broadcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    const uint8_t near[6] = {0x02, 0x00, 0x5e, 0x00, 0x00, 0x01};
    // An IPv4 group maps only 23 bits: the high bit of the fourth octet is
    // never set, so this shape is not a group and must not be admitted.
    const uint8_t overbit[6] = {0x01, 0x00, 0x5e, 0x80, 0x00, 0x00};
    CHECK(ethernet_ipv4_multicast_address(v4a));
    CHECK(ethernet_ipv4_multicast_address(v4b));
    CHECK(!ethernet_ipv4_multicast_address(overbit));
    CHECK(!ethernet_data_destination(overbit, port));
    CHECK(!ethernet_ipv4_multicast_address(lldp));
    CHECK(!ethernet_ipv4_multicast_address(v6));
    CHECK(!ethernet_ipv4_multicast_address(unicast));
    CHECK(!ethernet_ipv4_multicast_address(broadcast));
    CHECK(!ethernet_ipv4_multicast_address(nullptr));
    CHECK(ethernet_data_destination(port, port));
    CHECK(ethernet_data_destination(broadcast, port));
    CHECK(ethernet_data_destination(v6, port));
    CHECK(ethernet_data_destination(v4a, port));
    CHECK(ethernet_data_destination(v4b, port));
    CHECK(!ethernet_data_destination(unicast, port));
    CHECK(!ethernet_data_destination(lldp, port));
    CHECK(!ethernet_data_destination(near, port));
    CHECK(!ethernet_data_destination(v4a, nullptr));
    CHECK(!ethernet_data_destination(nullptr, port));
    puts("PASS IPv4 multicast admission: family prefix admitted, LLC prefix, "
         "near-prefix unicast and foreign unicast refused");
}

// IPv4-TCP steering group and its entries: the MAC-group shape plus the
// ip_protocol/frag match masks, entry values byte-golden against the MAC
// entry, and every refusal leaving the buffer untouched.
void ip_proto_group_entry() {
    uint8_t command[1024 + 8], reference[1024 + 8];
    memset(command, 0xa5, sizeof command);
    memset(reference, 0xa5, sizeof reference);
    CHECK(encode_create_ip_proto_group(command, sizeof command, 0x77, 0, 7, 6) == 1024);
    CHECK(u16(command) == cmd_create_flow_group);
    CHECK(command[16] == ethernet_flow_table_type_nic_rx);
    CHECK(u24(command + 21) == 0x77);
    CHECK(u32(command + 28) == 0);                    // first index
    CHECK(u32(command + 36) == 7);                    // last index
    CHECK(command[63] == 1);                          // outer headers
    CHECK(u16(command + 70) == 0xffff);               // ethertype mask
    CHECK(u32(command + 72) == 0xffffffff);           // dmac mask high
    CHECK(u16(command + 76) == 0xffff);               // dmac mask low
    CHECK(get_bits(command, 1024, 0x280, 8) == 0xff); // ip_protocol mask
    CHECK(get_bits(command, 1024, 0x292, 1) == 1);    // frag mask
    // The ip_protocol value is ignored in the group: same bytes for 6 or 17.
    CHECK(encode_create_ip_proto_group(reference, sizeof reference, 0x77, 0, 7, 17) == 1024);
    CHECK(!memcmp(command, reference, sizeof command));
    // Identical to the MAC group except the two added mask bits.
    memset(reference, 0xa5, sizeof reference);
    CHECK(encode_create_mac_group(reference, sizeof reference, 0x77, 0, 7) == 1024);
    CHECK(reference[80] == 0 && command[80] == 0xff); // bits 0x280..0x287
    CHECK(reference[82] == 0 && command[82] == 0x20); // bit 0x292
    bool rest_equal = true;
    for (unsigned i = 0; i < 1024; ++i)
        if (i != 80 && i != 82 && command[i] != reference[i]) rest_equal = false;
    CHECK(rest_equal);
    CHECK(command[1024] == 0xa5);
    // Refusals match the MAC group, and none of them touches the buffer.
    memset(command, 0xa5, sizeof command);
    CHECK(encode_create_ip_proto_group(command, 1023, 0x77, 0, 7, 6) == 0);
    CHECK(encode_create_ip_proto_group(command, sizeof command, 0x1000000, 0, 7, 6) == 0);
    CHECK(encode_create_ip_proto_group(command, sizeof command, 0x77, 7, 0, 6) == 0);
    CHECK(encode_create_ip_proto_group(command, sizeof command, 0x77, 0, 64, 6) == 0);
    CHECK(encode_create_ip_proto_group(nullptr, sizeof command, 0x77, 0, 7, 6) == 0);
    for (unsigned i = 0; i < sizeof command; ++i)
        CHECK(command[i] == 0xa5);

    // Entries: the MAC-entry command byte for byte at protocol 0, plus the
    // protocol value and a zero frag bit.
    const uint8_t mac[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
    uint8_t entry[840 + 8], other[840 + 8];
    memset(entry, 0xa5, sizeof entry);
    memset(other, 0xa5, sizeof other);
    CHECK(encode_set_flow_entry_ip_proto(entry, sizeof entry, 0x77, 3, 0, mac, ethernet_ipv4_ethertype, 6, 0x1234) ==
          840);
    CHECK(u16(entry) == cmd_set_flow_entry);
    CHECK(u24(entry + 21) == 0x77);
    CHECK(u32(entry + 32) == 0);                       // flow index
    CHECK(u32(entry + 68) == 3);                       // group
    CHECK(u24(entry + 81) == 1);                       // one destination
    CHECK(get_bits(entry, 840, 0x1A08, 24) == 0x1234); // tirn
    CHECK(get_bits(entry, 840, 0x480, 8) == 6);        // ip_protocol value
    CHECK(get_bits(entry, 840, 0x492, 1) == 0);        // frag must be absent
    CHECK(encode_set_flow_entry(other, sizeof other, 0x77, 3, 0, mac, ethernet_ipv4_ethertype, 0x1234) == 840);
    CHECK(other[144] == 0 && entry[144] == 6 && other[146] == 0 && entry[146] == 0);
    bool entry_rest_equal = true;
    for (unsigned i = 0; i < 840; ++i)
        if (i != 144 && entry[i] != other[i]) entry_rest_equal = false;
    CHECK(entry_rest_equal);
    CHECK(encode_set_flow_entry_ip_proto(entry, sizeof entry, 0x77, 3, 0, mac, ethernet_ipv4_ethertype, 0, 0x1234) ==
          840);
    CHECK(encode_set_flow_entry(other, sizeof other, 0x77, 3, 0, mac, ethernet_ipv4_ethertype, 0x1234) == 840);
    CHECK(!memcmp(entry, other, 840)); // protocol 0 = MAC-group rule
    // Refusals: unicast-only destinations and every range check, before any
    // byte is written.
    const uint8_t bcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    const uint8_t v6mc[6] = {0x33, 0x33, 0xff, 0, 0, 1};
    memset(entry, 0xa5, sizeof entry);
    CHECK(encode_set_flow_entry_ip_proto(entry, sizeof entry, 0x77, 3, 0, nullptr, ethernet_ipv4_ethertype, 6, 1) == 0);
    CHECK(encode_set_flow_entry_ip_proto(entry, sizeof entry, 0x77, 3, 0, bcast, ethernet_ipv4_ethertype, 6, 1) == 0);
    CHECK(encode_set_flow_entry_ip_proto(entry, sizeof entry, 0x77, 3, 0, v6mc, ethernet_ipv4_ethertype, 6, 1) == 0);
    CHECK(encode_set_flow_entry_ip_proto(entry, sizeof entry, 0x1000000, 3, 0, mac, ethernet_ipv4_ethertype, 6, 1) ==
          0);
    CHECK(encode_set_flow_entry_ip_proto(entry, sizeof entry, 0x77, 0x1000000, 0, mac, ethernet_ipv4_ethertype, 6, 1) ==
          0);
    CHECK(encode_set_flow_entry_ip_proto(entry, sizeof entry, 0x77, 3, 64, mac, ethernet_ipv4_ethertype, 6, 1) == 0);
    CHECK(encode_set_flow_entry_ip_proto(entry, sizeof entry, 0x77, 3, 0, mac, ethernet_ipv4_ethertype, 6, 0x1000000) ==
          0);
    CHECK(encode_set_flow_entry_ip_proto(entry, 839, 0x77, 3, 0, mac, ethernet_ipv4_ethertype, 6, 1) == 0);
    for (unsigned i = 0; i < sizeof entry; ++i)
        CHECK(entry[i] == 0xa5);
    puts("PASS IPv4-TCP group and entry: MAC shape plus protocol mask/value, "
         "frag bit zero, all refusals silent");
}

// A frame the device untagged keeps its tag beside it to the packet.
// What the stack asks of a frame its VLAN interface tagged is described one tag further in.
static void vlan_send() {
    uint8_t f[128] = {};
    f[0] = 2;
    f[12] = 0x81;
    f[14] = 0x00;
    f[15] = 100;
    f[16] = 0x08;
    f[17] = 0x00;
    uint8_t *ip = f + 18;
    ip[0] = 0x45;
    ip[2] = 0;
    ip[3] = 60;
    ip[9] = 6;
    ip[20 + 12] = 0x50;
    EthernetTxMetadata m;
    m.flags = ethernet_tx_csum_l3 | ethernet_tx_csum_l4;
    m.family = 4;
    m.protocol = 6;
    CHECK(ethernet_tx_metadata_prepare(f, 78, m) && m.l2 == 18 && m.l3 == 20 && m.l4 == 20 && m.start == 18 &&
          m.offset == 18 + 20 + 16);
    EthernetTxMetadata plain;
    plain.flags = ethernet_tx_csum_l3;
    uint8_t g[128] = {};
    g[12] = 0x08;
    g[14] = 0x45;
    g[17] = 60;
    g[23] = 1;
    CHECK(ethernet_tx_metadata_prepare(g, 74, plain) && plain.l2 == 14);
    EthernetTxMetadata icmp;
    icmp.flags = ethernet_tx_csum_l3;
    ip[9] = 1;
    CHECK(ethernet_tx_metadata_prepare(f, 78, icmp) && icmp.l2 == 18 && icmp.l4 == 0);
    puts("PASS VLAN send: checksum and segmentation requests on a tagged frame");
}
static void vlan_receive() {
    uint8_t cqe[64] = {};
    cqe[63] = 0x20;
    cqe[0x2f] = 64;
    cqe[29] = 0x01;
    cqe[30] = 0x60;
    cqe[31] = 0x64;
    EthernetCompletion c;
    CHECK(decode_ethernet_cqe(cqe, 0, 5, c) && c.vlan && c.vlan_tci == 0x6064);
    cqe[29] = 0;
    CHECK(decode_ethernet_cqe(cqe, 0, 5, c) && !c.vlan);
    static EthernetRxRing ring;
    uint8_t frame[64] = {};
    frame[0] = 2;
    frame[12] = 0x08;
    EthernetRxRing::View view;
    ring.tag_next(100);
    CHECK(ring.push(frame, 60) && ring.push(frame, 60));
    CHECK(ring.peek(view) && view.vlan == (0x10000u | 100));
    ring.retire();
    CHECK(ring.peek(view) && view.vlan == 0);
    ring.retire();
    ring.tag_next(5);
    ring.tag_clear();
    CHECK(ring.push(frame, 60) && ring.peek(view) && !view.vlan);
    ring.retire();
    { // nowhere to put the tag: not delivered
        RxHarness harness;
        const auto report =
            ethernet_receive_frame(harness.ops(), frame, 60, EthernetRxChecksum::none, 0, 0x10000u | 100);
        CHECK(!report.delivered && report.dropped && report.released == 1 && !harness.deliveries);
    }
    {
        RxHarness harness;
        harness.hook_vlan = true;
        auto report = ethernet_receive_frame(harness.ops(), frame, 60, EthernetRxChecksum::none, 0, 0x10000u | 100);
        CHECK(report.delivered && harness.deliveries == 1 && harness.vlan_seen == (0x10000u | 100));
        harness.vlan_seen = 0;
        report = ethernet_receive_frame(harness.ops(), frame, 60);
        CHECK(report.delivered && !harness.vlan_seen);
    }
    puts("PASS VLAN receive: the tag the device took off goes with the packet");
}
// Completion compression, at the decoder: a 16-entry ring, a device that
// writes it and a consumer that takes at most `budget` packets a pass with
// nothing but the block state carried between passes.
struct CqeRing {
    static constexpr unsigned log = 4;
    uint8_t cq[16 * 64];
    uint32_t consumer = 0, producer = 0, packets = 0;
    uint16_t counter = 0; // next receive counter the device uses
    EthernetCqeLayout layout;
    EthernetCqeMiniFormat format;
    EthernetCqeBlock block{};
    unsigned blocks = 0, refused = 0, errors = 0;
    struct Got {
        uint32_t bytes, hash;
        uint16_t counter, checksum;
        uint8_t hash_type, opcode;
        EthernetRxChecksum claim;
    };
    Got got[64];
    // `start` ordinary completions are written and taken first, so the
    // stream under test begins at that slot of lap 0.
    CqeRing(EthernetCqeLayout l, EthernetCqeMiniFormat f, uint32_t start = 0) : layout(l), format(f) {
        for (unsigned i = 0; i < 16; ++i) {
            memset(cq + i * 64, 0, 64);
            cq[i * 64 + 62] = 0xff;
            cq[i * 64 + 63] = 0xf1;
        }
        for (uint32_t i = 0; i < start; ++i)
            plain(1, 0);
        CHECK(poll(64) && packets == start && consumer == start);
        packets = 0;
    }
    uint8_t *slot(uint32_t index) { return cq + (index & 15u) * 64; }
    // An ordinary receive completion with a hash and a good TCP/IPv4 verdict.
    void plain(uint32_t bytes, uint32_t hash, uint8_t opcode = ethernet_cqe_resp_send) {
        uint8_t *e = slot(producer);
        memset(e, 0, 64);
        e[12] = uint8_t(hash >> 24), e[13] = uint8_t(hash >> 16), e[14] = uint8_t(hash >> 8), e[15] = uint8_t(hash);
        e[16] = 0x8a; // hash type
        e[20] = 0x11, e[21] = 0x22;
        e[28] = 0x06, e[29] = 0x48;
        e[0x2C] = uint8_t(bytes >> 24), e[0x2D] = uint8_t(bytes >> 16), e[0x2E] = uint8_t(bytes >> 8);
        e[0x2F] = uint8_t(bytes);
        e[60] = uint8_t(counter >> 8), e[61] = uint8_t(counter);
        e[62] = uint8_t(producer >> log);
        // An enhanced CQ's owner bit is not read: give it the wrong phase.
        e[63] = uint8_t((opcode << 4) | (((producer >> log) & 1) ^ (layout == EthernetCqeLayout::enhanced ? 1 : 0)));
        ++producer;
        ++counter;
    }
    void mini(uint8_t *m, unsigned k, uint32_t bytes) {
        if (format == EthernetCqeMiniFormat::hash) {
            m[0] = 0xbe, m[1] = 0xef, m[2] = uint8_t(counter >> 8), m[3] = uint8_t(counter + k);
        } else {
            m[0] = 0xc0, m[1] = uint8_t(k), m[2] = 0x77, m[3] = 0x77; // checksum, stride index
        }
        m[4] = uint8_t(bytes >> 24), m[5] = uint8_t(bytes >> 16), m[6] = uint8_t(bytes >> 8), m[7] = uint8_t(bytes);
    }
    // Basic layout: a title and its arrays; packet k is base + k bytes long.
    void basic(unsigned n, uint32_t base, uint32_t count_field = 0) {
        for (unsigned k = 0; k < n; ++k)
            mini(slot(k < 8 ? producer + 1 : producer + (k & ~7u)) + (k & 7u) * 8, k, base + k);
        const uint16_t first = counter;
        const uint32_t at = producer;
        plain(count_field ? count_field : n, 0x01020304);
        slot(at)[63] |= 0x0c;
        producer = at + n;
        counter = uint16_t(first + n);
    }
    // Enhanced layout: one array of n at the producer.
    void array(unsigned n, uint32_t base) {
        uint8_t *e = slot(producer);
        memset(e, 0, 62);
        for (unsigned k = 0; k < n && k < 7; ++k)
            mini(e + k * 8, k, base + k);
        e[62] = uint8_t(producer >> log);
        e[63] = uint8_t(((n - 1) << 4) | 0x0c);
        producer += n;
        counter = uint16_t(counter + n);
    }
    // One pass. False once the stream is refused or holds an error.
    bool poll(unsigned budget) {
        const bool enhanced = layout == EthernetCqeLayout::enhanced;
        for (unsigned round = 0; round < budget; ++round) {
            uint8_t *entry = slot(consumer);
            uint8_t expanded[64];
            uint32_t decode_consumer = consumer;
            if (!block.left) {
                if (!ethernet_cqe_slot_ready(entry, consumer, log, layout)) return true;
                const uint8_t op_own = entry[63];
                if (enhanced) decode_consumer = uint32_t(op_own & 1) << log;
                if (ethernet_cqe_compressed(op_own)) {
                    const bool begun =
                        enhanced ? ethernet_cqe_enhanced_begin(
                                       block, block.title_behind ? slot(consumer + 15) : nullptr, entry, 16, format)
                                 : ethernet_cqe_block_begin(block, entry, slot(consumer + 1), 16, format);
                    if (!begun) {
                        ++refused;
                        return false;
                    }
                    ++blocks;
                }
            }
            const bool from_block = block.left != 0;
            if (from_block) {
                if (enhanced) {
                    ethernet_cqe_enhanced_next(block, consumer, log, expanded);
                    entry[62] = uint8_t(consumer >> log);
                } else {
                    ethernet_cqe_block_next(block, entry, consumer, log, expanded);
                    entry[63] = uint8_t(0xf0 | ((consumer >> log) & 1));
                }
                entry = expanded;
                decode_consumer = consumer;
            }
            EthernetCompletion c;
            if (!decode_ethernet_cqe(entry, decode_consumer, log, c) || c.error || !c.receive) {
                ++errors;
                return false;
            }
            if (packets < 64)
                got[packets] = {c.bytes,   u32(entry + 12), c.wqe_counter, u16(entry + 20),
                                entry[16], c.opcode,        c.checksum()};
            ++packets;
            ++consumer;
            block.title_behind = enhanced && !from_block;
        }
        return true;
    }
};

void cqe_compression() {
    // Which layout a request and the device's capabilities give.
    CHECK(ethernet_cqe_layout_for(ethernet_cqe_request_off, true, true) == EthernetCqeLayout::none);
    CHECK(ethernet_cqe_layout_for(ethernet_cqe_request_device, true, true) == EthernetCqeLayout::enhanced);
    CHECK(ethernet_cqe_layout_for(ethernet_cqe_request_device, true, false) == EthernetCqeLayout::basic);
    CHECK(ethernet_cqe_layout_for(ethernet_cqe_request_basic, true, true) == EthernetCqeLayout::basic);
    CHECK(ethernet_cqe_layout_for(ethernet_cqe_request_device, false, true) == EthernetCqeLayout::none);
    CHECK(ethernet_cqe_layout_for(ethernet_cqe_request_basic, false, false) == EthernetCqeLayout::none);
    CHECK(ethernet_cqe_request_valid(0) && ethernet_cqe_request_valid(2) && !ethernet_cqe_request_valid(3));
    CHECK(ethernet_cqe_compressed(0x2c) && !ethernet_cqe_compressed(0x28) && !ethernet_cqe_compressed(0x24));
    { // Ready: the owner bit's phase, or the validity byte's lap.
        uint8_t e[64] = {};
        e[62] = 3, e[63] = 0x21;
        CHECK(ethernet_cqe_slot_ready(e, 16, 4, EthernetCqeLayout::none));
        CHECK(ethernet_cqe_slot_ready(e, 16, 4, EthernetCqeLayout::basic));
        CHECK(!ethernet_cqe_slot_ready(e, 32, 4, EthernetCqeLayout::basic));
        CHECK(!ethernet_cqe_slot_ready(e, 16, 4, EthernetCqeLayout::enhanced));
        CHECK(ethernet_cqe_slot_ready(e, 48, 4, EthernetCqeLayout::enhanced));
        CHECK(ethernet_cqe_slot_ready(e, (256u + 3u) << 4, 4, EthernetCqeLayout::enhanced));
        CHECK(!ethernet_cqe_slot_ready(e, 64, 4, EthernetCqeLayout::enhanced));
    }
    // Basic layout, checksum minis. An ordinary completion, a block of 11
    // (one full array and a partial one) that starts at slot 13 and so wraps
    // the ring end inside its first array, an ordinary completion. Budgets
    // of 1, 3, 5 and 64 give the same stream.
    for (unsigned budget : {1u, 3u, 5u, 64u}) {
        CqeRing r(EthernetCqeLayout::basic, EthernetCqeMiniFormat::checksum, 12);
        r.counter = 12;
        r.plain(900, 0xaabbccdd);
        r.basic(11, 100); // title in slot 13; arrays in slots 14 and 5 (13 + 8)
        unsigned passes = 0;
        while (r.packets < 12 && passes < 64) {
            CHECK(r.poll(budget));
            ++passes;
        }
        // The slot after the block is not ready until the device writes it.
        CHECK(r.poll(budget) && r.packets == 12 && r.consumer == 24);
        r.plain(901, 0x55667788);
        CHECK(r.poll(budget) && r.packets == 13 && r.consumer == 25 && r.blocks == 1 && !r.refused && !r.errors);
        CHECK(budget >= 12 || passes > 1);
        CHECK(r.got[0].bytes == 900 && r.got[0].hash == 0xaabbccdd && r.got[0].counter == 12);
        for (unsigned k = 0; k < 11; ++k) {
            const auto &g = r.got[1 + k];
            CHECK(g.bytes == 100 + k && g.counter == 13 + k && g.checksum == (0xc000 | k) &&
                  g.opcode == ethernet_cqe_resp_send && g.claim == EthernetRxChecksum::ipv4);
            // The title's hash is its own packet's; the rest report none.
            CHECK(g.hash == (k ? 0u : 0x01020304u) && g.hash_type == (k ? 0 : 0x8a));
        }
        CHECK(r.got[12].bytes == 901 && r.got[12].hash == 0x55667788 && r.got[12].counter == 24);
        // Owner bytes left behind: lap 0's phase before the ring end, lap
        // 1's after it, each INVALID until the device writes the slot again.
        for (uint32_t c = 13; c < 16; ++c)
            CHECK(r.slot(c)[63] == 0xf0);
        for (uint32_t c = 16; c < 24; ++c)
            CHECK(r.slot(c)[63] == 0xf1);
    }
    { // Basic layout, hash minis: every packet has its own hash and the
        // title's hash type; the checksum field stays the title's.
        CqeRing r(EthernetCqeLayout::basic, EthernetCqeMiniFormat::hash);
        r.counter = 0x0100;
        r.basic(9, 2000);
        CHECK(r.poll(4) && r.block.left == 5 && r.poll(64) && r.packets == 9 && r.consumer == 9);
        for (unsigned k = 0; k < 9; ++k) {
            const auto &g = r.got[k];
            CHECK(g.bytes == 2000 + k && g.counter == 0x0100 + k && g.hash == (0xbeef0100u | k) &&
                  g.hash_type == 0x8a && g.checksum == 0x1122 && g.claim == EthernetRxChecksum::ipv4);
        }
    }
    { // Basic layout refusals: a count of one, of none, above the limit.
        for (uint32_t bad : {1u, 17u, 0x10000u}) {
            CqeRing r(EthernetCqeLayout::basic, EthernetCqeMiniFormat::checksum);
            r.basic(2, 100, bad);
            CHECK(!r.poll(8) && r.refused == 1 && r.packets == 0 && r.consumer == 0 && r.block.left == 0);
        }
        EthernetCqeBlock b;
        uint8_t e[64] = {};
        CHECK(!ethernet_cqe_block_begin(b, nullptr, e, 8) && !ethernet_cqe_block_begin(b, e, nullptr, 8));
    }
    // Enhanced layout, checksum minis. A title at slot 10, an array of
    // seven (slots 11..15 and 0, 1: across the ring end), an array of two
    // with no title between, a new title and an array of one.
    for (unsigned budget : {1u, 2u, 5u, 64u}) {
        CqeRing r(EthernetCqeLayout::enhanced, EthernetCqeMiniFormat::checksum, 10);
        r.counter = 0xfffa; // the 16-bit receive counter wraps inside the arrays
        r.plain(900, 0xaabbccdd);
        r.array(7, 100);
        r.array(2, 300);
        unsigned passes = 0;
        while (r.packets < 10 && passes < 64) {
            CHECK(r.poll(budget));
            ++passes;
        }
        CHECK(r.poll(budget) && r.packets == 10 && r.consumer == 20 && r.blocks == 2);
        r.plain(901, 0x55667788);
        r.array(1, 500);
        CHECK(r.poll(1) && r.poll(budget) && r.poll(budget));
        CHECK(r.packets == 12 && r.consumer == 22 && r.blocks == 3 && !r.refused && !r.errors);
        CHECK(r.got[0].bytes == 900 && r.got[0].hash == 0xaabbccdd && r.got[0].counter == 0xfffa);
        for (unsigned k = 0; k < 9; ++k) {
            const auto &g = r.got[1 + k];
            CHECK(g.bytes == (k < 7 ? 100 + k : 300 + k - 7) && g.counter == uint16_t(0xfffb + k) &&
                  g.checksum == (0xc000 | (k < 7 ? k : k - 7)) && g.hash == 0 && g.hash_type == 0 &&
                  g.opcode == ethernet_cqe_resp_send && g.claim == EthernetRxChecksum::ipv4);
        }
        CHECK(r.got[10].bytes == 901 && r.got[10].counter == 4 && r.got[10].hash == 0x55667788);
        CHECK(r.got[11].bytes == 500 && r.got[11].counter == 5 && r.got[11].hash == 0);
        // Every slot an array covered has the validity byte of its lap.
        for (uint32_t c = 11; c < 16; ++c)
            CHECK(r.slot(c)[62] == 0);
        for (uint32_t c = 16; c < 20; ++c)
            CHECK(r.slot(c)[62] == 1);
    }
    { // Enhanced layout, hash minis.
        CqeRing r(EthernetCqeLayout::enhanced, EthernetCqeMiniFormat::hash);
        r.plain(900, 0xaabbccdd);
        r.array(3, 100);
        CHECK(r.poll(64) && r.packets == 4);
        for (unsigned k = 0; k < 3; ++k)
            CHECK(r.got[1 + k].hash == (0xbeef0000u | (1 + k)) && r.got[1 + k].bytes == 100 + k &&
                  r.got[1 + k].counter == 1 + k);
    }
    { // Enhanced layout refusals: no title yet, eight entries, above the
        // limit, and a title that is itself an array.
        CqeRing none(EthernetCqeLayout::enhanced, EthernetCqeMiniFormat::checksum);
        none.array(3, 100);
        CHECK(!none.poll(8) && none.refused == 1 && none.packets == 0);
        CqeRing eight(EthernetCqeLayout::enhanced, EthernetCqeMiniFormat::checksum);
        eight.plain(900, 1);
        eight.array(8, 100);
        CHECK(!eight.poll(8) && eight.refused == 1 && eight.packets == 1 && eight.consumer == 1);
        EthernetCqeBlock b;
        uint8_t title[64] = {}, slot[64] = {};
        title[63] = uint8_t(ethernet_cqe_resp_send << 4);
        slot[63] = 0x3c; // four entries
        CHECK(!ethernet_cqe_enhanced_begin(b, title, slot, 3) && b.left == 0);
        CHECK(ethernet_cqe_enhanced_begin(b, title, slot, 4) && b.left == 4 && b.titled && !b.title_behind);
        b = EthernetCqeBlock{};
        CHECK(!ethernet_cqe_enhanced_begin(b, slot, slot, 8) && !b.titled);
        CHECK(!ethernet_cqe_enhanced_begin(b, title, nullptr, 8));
    }
    // An error completion in the stream stops it there, in either layout:
    // what came before is delivered, and an error title gives error packets.
    for (EthernetCqeLayout layout : {EthernetCqeLayout::basic, EthernetCqeLayout::enhanced}) {
        CqeRing r(layout, EthernetCqeMiniFormat::checksum);
        r.plain(900, 1);
        if (layout == EthernetCqeLayout::basic)
            r.basic(3, 100);
        else
            r.array(3, 100);
        r.plain(0, 0, 14); // responder error
        if (layout == EthernetCqeLayout::basic)
            r.basic(2, 200);
        else
            r.array(2, 200);
        CHECK(r.poll(2) && !r.poll(64) && r.packets == 4 && r.consumer == 4 && r.errors == 1 && r.blocks == 1);
    }
    {
        CqeRing r(EthernetCqeLayout::enhanced, EthernetCqeMiniFormat::checksum);
        r.plain(900, 1, 14);
        r.block.title_behind = true; // as if a consumer had taken the error as a title
        r.consumer = 1;
        r.array(2, 100);
        CHECK(!r.poll(8) && r.errors == 1 && r.packets == 0);
    }
}

// A slot's bytes in a buffer of the owner's: frames land there, the head's
// buffer can be given up for a fresh one, and the ring's own bytes are used
// again once a slot has none.
static void receive_ring_storage() {
    static EthernetRxRing ring;
    static uint8_t a[ethernet_rx_frame_limit + 1], b[ethernet_rx_frame_limit + 1], c[ethernet_rx_frame_limit + 1];
    uint8_t frame[64];
    for (unsigned i = 0; i < sizeof frame; ++i)
        frame[i] = uint8_t(i + 1);
    EthernetRxRing::View view;
    // No buffer: nothing to give up.
    CHECK(ring.push(frame, sizeof frame));
    CHECK(ring.peek(view) && view.data != a);
    CHECK(ring.exchange_head_storage(b) == nullptr);
    ring.retire();
    CHECK(ring.exchange_head_storage(b) == nullptr); // empty ring
    ring.clear();
    ring.set_storage(0, a);
    CHECK(ring.storage(0) == a && ring.storage(1) == nullptr);
    CHECK(ring.storage(ethernet_rx_ready_slots) == nullptr);
    CHECK(ring.push(frame, sizeof frame));
    CHECK(ring.peek(view) && view.data == a && view.bytes == sizeof frame);
    CHECK(!memcmp(a, frame, sizeof frame));
    CHECK(ring.exchange_head_storage(nullptr) == nullptr && ring.storage(0) == a);
    CHECK(ring.exchange_head_storage(b) == a && ring.storage(0) == b);
    CHECK(!memcmp(view.data, frame, sizeof frame)); // the bytes went with the buffer
    // Put back: the head reads from it again.
    CHECK(ring.exchange_head_storage(a) == b);
    CHECK(ring.peek(view) && view.data == a);
    ring.retire();
    // A staged frame is built in the slot's buffer too.
    ring.clear();
    ring.set_storage(0, c);
    EthernetRxRing::StageToken token;
    uint8_t *tail = nullptr;
    CHECK(ring.begin_stage(token, tail) && tail == c);
    memcpy(tail, frame, sizeof frame);
    CHECK(ring.commit_stage(token, sizeof frame, EthernetRxChecksum::none, 0, 0));
    uint8_t out[64];
    uint16_t bytes = 0;
    CHECK(ring.take(out, sizeof out, bytes) && bytes == sizeof frame && !memcmp(out, frame, sizeof frame));
    ring.set_storage(0, nullptr);
    ring.clear();
    CHECK(ring.push(frame, sizeof frame) && ring.peek(view) && view.data != c);
}

int main() {
    send_wqe_gather();
    send_map();
    receive_ring_storage();
    vlan_receive();
    vlan_send();
    transport_domain();
    tis_tir();
    send_queue();
    receive_queue();
    modify_states();
    steering();
    transmit_steering();
    link_aggregation();
    send_wqe();
    send_wqe_csum();
    send_wqe_csum_refused();
    send_wqe_lso();
    tx_fifo_lso();
    tx_fifo_metadata();
    output_list_metadata();
    kernel_pages();
    receive_wqe();
    completions();
    lro_completion_fields();
    flatten_policy();
    data_path_rules();
    tx_fifo();
    tx_fifo_reservation();
    tx_fifo_super_pools();
    tx_fifo_super_order();
    tx_fifo_super_release();
    tx_fifo_reserve_exact();
    tx_fifo_room_for();
    tx_fifo_super_refusal();
    tx_fifo_superpacket();
    rx_ring();
    rx_ring_lro_segments();
    rx_checksum_decode();
    rx_ring_checksum();
    rx_receive_claim();
    rqt_create_golden();
    rqt_destroy_golden();
    tir_indirect_golden();
    rss_capacity_refusals();
    tir_lro_golden();
    output_list();
    ipv4_multicast_admission();
    ip_proto_group_entry();
    tcp_flow_group_entry();
    receive_policy();
    receive_lro_aggregates();
    callback_gate();
    callback_lifetime();
    multicast_delta();
    cqe_compression();
    if (failures) {
        fprintf(stderr, "%d Ethernet queue check(s) failed\n", failures);
        return 1;
    }
    puts("PASS Ethernet queue encoders: commands, WQEs, steering entries and completions");
    return 0;
}
