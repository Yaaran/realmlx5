#include "cx5_verbs.hpp"
#include <cstdio>
#include <cstdlib>
#include <cstring>
using namespace cx5;
static unsigned checks;
#define CHECK(x)                                                                                                       \
    do {                                                                                                               \
        ++checks;                                                                                                      \
        if (!(x)) {                                                                                                    \
            std::fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x);                                                  \
            std::exit(1);                                                                                              \
        }                                                                                                              \
    } while (0)
int main() {
    uint8_t wire[512]{};
    uint64_t pages[4] = {0x8000, 0x9000, 0xa000, 0xb000};
    CHECK(create_mkey(wire, sizeof(wire), 0x12345, 0x37, 0x100000000ull, 16384, pages, 4));
    CHECK(read_be32(wire) == 0x02000000 && read_be32(wire + 0x60) == 2);
    CHECK(get_bits(wire + 16, 64, 0x12, 4) == 15 && get_bits(wire + 16, 64, 0x16, 2) == 1);
    CHECK(read_be32(wire + 20) == 0xffffff37 && (read_be32(wire + 28) & 0xffffff) == 0x12345);
    CHECK(read_be64(wire + 32) == 0x100000000ull && read_be64(wire + 40) == 16384);
    CHECK(read_be64(wire + 0x128) == pages[3]);
    CHECK(!create_mkey(wire, 32, 1, 1, 0x1000, 1, pages, 1));
    CHECK(!create_mkey(wire, sizeof(wire), 0x1000000, 1, 0x1000, 1, pages, 1));
    pages[0]++;
    CHECK(!create_mkey(wire, sizeof(wire), 1, 1, 0x1000, 1, pages, 1));
    CHECK(encode_wqe(wire, sizeof(wire), 0x123456, 0xffff, 8, 0x11223344, 0x1234, 4096, 0x55667788, 0x5678));
    CHECK(read_be32(wire) == 0x00ffff08 && read_be32(wire + 4) == 0x12345603 && wire[11] == 8);
    CHECK(read_be64(wire + 16) == 0x55667788 && read_be32(wire + 24) == 0x5678);
    CHECK(read_be32(wire + 32) == 4096 && read_be32(wire + 36) == 0x1234 && read_be64(wire + 40) == 0x11223344);
    CHECK(!encode_wqe(wire, sizeof(wire), 1, 0, 0x10, 1, 1, 1, UINT64_MAX, 1));
    CHECK(!encode_wqe(wire, sizeof(wire), 1, 0, 0x42, 1, 1, 1, 1, 1));
    // Full requests: immediate, fence/solicited, scatter lists and inline
    // bytes, all within one WQEBB.
    SendRequest r;
    r.opcode = wqe_write_imm;
    r.flags = send_flag_fence | send_flag_signaled | send_flag_solicited;
    r.immediate = 0x0a0b0c0d;
    r.remote = 0x55667788;
    r.rkey = 0x5678;
    r.sge[0] = {0x1000, 0x11, 100};
    r.sge[1] = {0x2000, 0x22, 28};
    r.sge_count = 2;
    CHECK(request_bytes(r) == 128 && encode_send_request(wire, 64, 0x123456, 0x1234, r));
    CHECK(read_be32(wire) == 0x00123409 && read_be32(wire + 4) == 0x12345604 && wire[11] == 0x8a);
    CHECK(memcmp(wire + 12, &r.immediate, 4) == 0 && read_be64(wire + 16) == 0x55667788 &&
          read_be32(wire + 24) == 0x5678);
    CHECK(read_be32(wire + 32) == 100 && read_be32(wire + 36) == 0x11 && read_be64(wire + 40) == 0x1000);
    CHECK(read_be32(wire + 48) == 28 && read_be32(wire + 52) == 0x22 && read_be64(wire + 56) == 0x2000);
    r.sge[2] = {0x3000, 0x33, 1};
    r.sge_count = 3;
    CHECK(!request_bytes(r)); // Three entries need a second WQEBB for RDMA.
    r.opcode = wqe_send_imm;
    r.rkey = 0;
    CHECK(request_bytes(r) == 129 && encode_send_request(wire, 64, 1, 0, r));
    CHECK(read_be32(wire + 4) == 0x104 && memcmp(wire + 12, &r.immediate, 4) == 0 && read_be32(wire + 48) == 1 &&
          read_be64(wire + 56) == 0x3000);
    // An unsignalled request asks for no completion; fence and solicited keep their bits.
    r.opcode = wqe_send;
    r.flags = 0;
    CHECK(encode_send_request(wire, 64, 1, 0, r) && wire[11] == 0 && read_be32(wire + 12) == 0);
    r.flags = send_flag_fence | send_flag_solicited;
    CHECK(encode_send_request(wire, 64, 1, 0, r) && wire[11] == 0x82);
    r.flags = send_flag_signaled;
    CHECK(encode_send_request(wire, 64, 1, 0, r) && wire[11] == 8 && read_be32(wire + 12) == 0);
    r.flags = send_flag_inline;
    CHECK(!request_bytes(r)); // Inline is a data placement, not a flag.
    r.flags = 0;
    r.sge_count = 0;
    const uint8_t bytes[44] = "inline payload of forty-four bytes ......";
    r.inline_data = bytes;
    r.inline_bytes = 44;
    CHECK(request_bytes(r) == 44 && encode_send_request(wire, 64, 1, 7, r));
    CHECK(read_be32(wire) == 0x70a && read_be32(wire + 4) == 0x104 && read_be32(wire + 16) == 0x8000002c &&
          memcmp(wire + 20, bytes, 44) == 0);
    r.inline_bytes = 45;
    CHECK(!request_bytes(r));
    r.opcode = wqe_write;
    r.rkey = 9;
    r.inline_bytes = 28;
    CHECK(encode_send_request(wire, 64, 1, 0, r) && read_be32(wire + 32) == 0x8000001c &&
          memcmp(wire + 36, bytes, 28) == 0);
    r.inline_bytes = 29;
    CHECK(!request_bytes(r));
    r.opcode = wqe_read;
    r.inline_bytes = 8;
    CHECK(!request_bytes(r)); // A READ has nothing to inline.
    r.inline_data = nullptr;
    r.inline_bytes = 0;
    r.sge_count = 1;
    CHECK(request_bytes(r) == 100);
    r.sge_count = 2;
    CHECK(request_bytes(r) == 128 && encode_send_request(wire, 64, 1, 0, r) && wire[3] == 0x10 &&
          read_be32(wire + 12) == 0);
    uint32_t total = 1;
    r.rkey = 0;
    CHECK(!request_check(r, total));
    r.rkey = 9;
    r.remote = UINT64_MAX - 100;
    CHECK(!request_check(r, total));
    // Nothing to carry: valid with no key, one segment for a SEND and two for
    // an RDMA request; an entry of no length is still refused.
    r.rkey = 0;
    r.sge_count = 0;
    r.flags = send_flag_signaled;
    r.immediate = 0x0a0b0c0d;
    CHECK(request_check(r, total) && total == 0 && encode_send_request(wire, 64, 0x123456, 3, r) &&
          read_be32(wire + 4) == 0x12345602 && read_be32(wire + 32) == 0);
    r.opcode = wqe_write_imm;
    CHECK(request_check(r, total) && !total && encode_send_request(wire, 64, 0x123456, 3, r) &&
          read_be32(wire) == 0x309 && read_be32(wire + 4) == 0x12345602 && memcmp(wire + 12, &r.immediate, 4) == 0);
    r.opcode = wqe_send;
    CHECK(encode_send_request(wire, 64, 0x123456, 3, r) && read_be32(wire + 4) == 0x12345601 &&
          read_be32(wire + 16) == 0);
    r.sge[0] = {0x1000, 0x11, 0};
    r.sge_count = 1;
    CHECK(!request_check(r, total));
    RCConnection rc{0x123456, 0x456, 0x789, 0xabcdef, 0x123456, 0x654321, 0x12345000, {}, {}};
    rc.remote_gid[0] = 0xfe;
    rc.remote_gid[1] = 0x80;
    rc.remote_gid[15] = 0x23;
    const uint8_t peer_mac[6] = {2, 3, 4, 5, 6, 7};
    memcpy(rc.remote_mac, peer_mac, 6);
    CHECK(encode_rc_transition(wire, sizeof(wire), 0x502, rc));
    CHECK(read_be32(wire) == 0x05020000 && read_be32(wire + 8) == rc.qpn);
    CHECK(read_be64(wire + 24 + 0xa0) == rc.doorbell);
    CHECK(get_bits(wire + 24, 232, 0x490, 2) == 3 && get_bits(wire + 24, 232, 0x13, 2) == 3);
    CHECK(encode_rc_transition(wire, sizeof(wire), 0x503, rc));
    CHECK(wire[48 + 5] == 0); // Regression: InfiniBand GRH/MLID bits must be zero for RoCE.
    CHECK(memcmp(wire + 64, rc.remote_gid, 16) == 0 && memcmp(wire + 86, peer_mac, 6) == 0);
    CHECK(get_bits(wire + 24, 232, 0xa8, 24) == rc.remote_qpn && get_bits(wire + 24, 232, 0x4a8, 24) == rc.receive_psn);
    CHECK(get_bits(wire + 24, 232, 0x28, 24) == rc.pd && get_bits(wire + 24, 232, 0x3e8, 24) == rc.cq);
    CHECK(encode_rc_transition(wire, sizeof(wire), 0x504, rc));
    CHECK(get_bits(wire + 24, 232, 0x3c8, 24) == rc.send_psn && get_bits(wire + 48, 44, 0x40, 5) == 14);
    CHECK(get_bits(wire + 24, 232, 0x380, 4) == 8); // Vendor default acknowledgement-request frequency.
    rc.log_ack_req_freq = 0;
    CHECK(encode_rc_transition(wire, sizeof(wire), 0x502, rc) && get_bits(wire + 24, 232, 0x380, 4) == 0);
    rc.log_ack_req_freq = 16;
    CHECK(!encode_rc_transition(wire, sizeof(wire), 0x502, rc));
    rc.log_ack_req_freq = 8;
    CHECK(!encode_rc_transition(wire, 271, 0x503, rc) && !encode_rc_transition(wire, 512, 0x505, rc));
    // The port of a link aggregate (qpc lag_tx_port_affinity, the four bits
    // after the state): empty unless asked for, then in every transition.
    for (uint16_t op = 0x502; op <= 0x504; ++op) {
        rc.tx_port = 0;
        CHECK(encode_rc_transition(wire, sizeof(wire), op, rc) && wire[24] == 0);
        rc.tx_port = 1;
        CHECK(encode_rc_transition(wire, sizeof(wire), op, rc) && wire[24] == 1 &&
              get_bits(wire + 24, 232, 0x4, 4) == 1);
        rc.tx_port = 2;
        CHECK(encode_rc_transition(wire, sizeof(wire), op, rc) && wire[24] == 2 &&
              get_bits(wire + 24, 232, 0x0, 4) == 0);
        rc.tx_port = 3;
        CHECK(!encode_rc_transition(wire, sizeof(wire), op, rc));
    }
    rc.tx_port = 0;
    for (uint8_t mtu = 1; mtu <= 5; ++mtu) {
        rc.path_mtu = mtu;
        CHECK(encode_rc_transition(wire, sizeof(wire), 0x503, rc));
        CHECK(get_bits(wire + 24, 232, 0x40, 3) == mtu);
    }
    rc.path_mtu = 6;
    CHECK(!encode_rc_transition(wire, sizeof(wire), 0x503, rc));
    rc.path_mtu = 0;
    CHECK(!encode_rc_transition(wire, sizeof(wire), 0x503, rc));
    rc.path_mtu = 3;
    // No flow label or traffic class: the path fields stay zero and the UDP
    // source port is the queue pair's own, as before.
    CHECK(encode_rc_transition(wire, sizeof(wire), 0x503, rc));
    CHECK(get_bits(wire + 48, 44, 0x64, 8) == 0 && get_bits(wire + 48, 44, 0x6c, 20) == 0 &&
          get_bits(wire + 48, 44, 0x100, 16) == 0);
    CHECK(get_bits(wire + 48, 44, 0x110, 16) == (0xc000 | (rc.qpn & 0x3fff)) && get_bits(wire + 48, 44, 0x58, 8) == 64);
    // Given: class and label in the global route, the class's upper six bits
    // as the DSCP, the label folded into the source port; nothing else moves.
    rc.traffic_class = 0x6a;
    rc.flow_label = 0xabcde;
    CHECK(encode_rc_transition(wire, sizeof(wire), 0x503, rc));
    CHECK(get_bits(wire + 48, 44, 0x64, 8) == 0x6a && get_bits(wire + 48, 44, 0x6c, 20) == 0xabcde);
    CHECK(get_bits(wire + 48, 44, 0x60, 4) == 0 && get_bits(wire + 48, 44, 0x10a, 6) == 0x1a &&
          get_bits(wire + 48, 44, 0x100, 10) == 0);
    CHECK(get_bits(wire + 48, 44, 0x110, 16) == (0xc000 | ((0xabcde & 0x3fff) ^ (0xabcde >> 14))));
    CHECK(get_bits(wire + 48, 44, 0x58, 8) == 64 && get_bits(wire + 48, 44, 0x48, 8) == 0 &&
          get_bits(wire + 48, 44, 0x128, 8) == 1);
    CHECK(memcmp(wire + 64, rc.remote_gid, 16) == 0 && memcmp(wire + 86, peer_mac, 6) == 0 && wire[48 + 5] == 0);
    rc.traffic_class = 0xff;
    rc.flow_label = 0xfffff;
    CHECK(encode_rc_transition(wire, sizeof(wire), 0x503, rc) && get_bits(wire + 48, 44, 0x64, 8) == 0xff &&
          get_bits(wire + 48, 44, 0x6c, 20) == 0xfffff && get_bits(wire + 48, 44, 0x10a, 6) == 0x3f &&
          get_bits(wire + 48, 44, 0x110, 16) >= 0xc000);
    rc.flow_label = 0x100000;
    CHECK(!encode_rc_transition(wire, sizeof(wire), 0x503, rc));
    rc.traffic_class = 0;
    rc.flow_label = 0;
    CHECK(roce_udp_source_port(0, 0x123456) == 0xf456 && roce_udp_source_port(1, 0x123456) == 0xc001 &&
          roce_udp_source_port(0x4000, 7) == 0xc001 && roce_udp_source_port(0xfffff, 7) == 0xffc0);
    { // Ethernet rates as the width and speed codes a RoCE port reports.
        struct {
            uint32_t mbps;
            uint8_t width, speed;
        } const rates[] = {{0, 1, 1},       {1000, 1, 1},    {10000, 1, 8},   {20000, 2, 2},
                           {25000, 1, 32},  {40000, 2, 8},   {50000, 1, 64},  {56000, 2, 32},
                           {100000, 2, 32}, {200000, 2, 64}, {400000, 2, 128}};
        for (const auto &rate : rates) {
            uint8_t width = 0, speed = 0;
            ethernet_rate_to_ib(rate.mbps, width, speed);
            CHECK(width == rate.width && speed == rate.speed);
        }
    }
    { // Read depths. One each (the default) leaves log_rra_max, log_sra_max
        // and the optional parameters zero in all three commands.
        for (uint16_t op = 0x502; op <= 0x504; ++op) {
            CHECK(encode_rc_transition(wire, sizeof(wire), op, rc));
            CHECK(get_bits(wire + 24, 232, 0x488, 3) == 0 && get_bits(wire + 24, 232, 0x388, 3) == 0 &&
                  read_be32(wire + 12) == 0);
        }
        struct {
            unsigned asked, responder, initiator;
        } const depths[] = {{0, 0, 0},  {1, 0, 0},   {2, 1, 1},   {3, 2, 1},  {4, 2, 2},  {5, 3, 2},
                            {8, 3, 3},  {9, 4, 3},   {15, 4, 3},  {16, 4, 4}, {17, 5, 4}, {64, 6, 6},
                            {65, 7, 6}, {127, 7, 6}, {128, 7, 7}, {200, 7, 7}};
        for (const auto &d : depths)
            CHECK(read_responder_log(d.asked) == d.responder && read_initiator_log(d.asked) == d.initiator);
        const unsigned asks[] = {2, 5, 16, 128};
        for (const unsigned asked : asks) {
            rc.responder_resources = uint8_t(asked);
            rc.initiator_depth = uint8_t(asked);
            // The responder's depth goes with RTR only, the requester's with RTS only.
            CHECK(encode_rc_transition(wire, sizeof(wire), 0x502, rc) && get_bits(wire + 24, 232, 0x488, 3) == 0 &&
                  get_bits(wire + 24, 232, 0x388, 3) == 0);
            CHECK(get_bits(wire + 24, 232, 0x490, 2) == 3);
            CHECK(encode_rc_transition(wire, sizeof(wire), 0x503, rc) &&
                  get_bits(wire + 24, 232, 0x488, 3) == read_responder_log(asked) &&
                  get_bits(wire + 24, 232, 0x388, 3) == 0 && read_be32(wire + 12) == 0 &&
                  get_bits(wire + 24, 232, 0x490, 2) == 0);
            CHECK(get_bits(wire + 24, 232, 0x48b, 5) == 0 &&
                  get_bits(wire + 24, 232, 0x480, 8) == 0); // neighbours untouched
            CHECK(encode_rc_transition(wire, sizeof(wire), 0x504, rc) &&
                  get_bits(wire + 24, 232, 0x388, 3) == read_initiator_log(asked) &&
                  get_bits(wire + 24, 232, 0x488, 3) == 0 && read_be32(wire + 12) == 0);
            CHECK(get_bits(wire + 24, 232, 0x384, 4) == 0 && get_bits(wire + 24, 232, 0x38b, 2) == 0 &&
                  get_bits(wire + 24, 232, 0x38d, 3) == rc.retry_count);
        }
        // No inbound reads: remote read is withdrawn through the optional
        // parameters (RRE and RWE named), remote write restated as granted.
        rc.responder_resources = 0;
        rc.initiator_depth = 0;
        CHECK(encode_rc_transition(wire, sizeof(wire), 0x503, rc) && get_bits(wire + 24, 232, 0x488, 3) == 0 &&
              read_be32(wire + 12) == 0xe && get_bits(wire + 24, 232, 0x490, 1) == 0 &&
              get_bits(wire + 24, 232, 0x491, 1) == 1);
        rc.access = 4;
        CHECK(encode_rc_transition(wire, sizeof(wire), 0x503, rc) && read_be32(wire + 12) == 0xe &&
              get_bits(wire + 24, 232, 0x490, 2) == 0);
        rc.access = 6;
        CHECK(encode_rc_transition(wire, sizeof(wire), 0x504, rc) && get_bits(wire + 24, 232, 0x388, 3) == 0 &&
              read_be32(wire + 12) == 0);
        // More than the three-bit field can say is refused.
        rc.responder_resources = 129;
        rc.initiator_depth = 1;
        CHECK(!encode_rc_transition(wire, sizeof(wire), 0x503, rc));
        rc.responder_resources = 1;
        rc.initiator_depth = 129;
        CHECK(!encode_rc_transition(wire, sizeof(wire), 0x504, rc));
        rc.initiator_depth = 1;
    }
    rc.doorbell++;
    CHECK(!encode_rc_transition(wire, sizeof(wire), 0x502, rc));
    Completion c{};
    memset(wire, 0, 64);
    wire[63] = 0xf1;
    CHECK(decode_cqe(wire, 0, 5, c) == CQResult::empty);
    wire[63] = 0;
    write_be32(wire + 56, 0x123456);
    wire[60] = 0xab;
    wire[61] = 0xcd;
    memcpy(wire + 36, "\x01\x02\x03\x04", 4);
    CHECK(decode_cqe(wire, 0, 5, c) == CQResult::success && c.qpn == 0x123456 && c.wqe_counter == 0xabcd);
    CHECK(memcmp(&c.immediate, "\x01\x02\x03\x04", 4) == 0);
    CHECK(decode_cqe(wire, 32, 5, c) == CQResult::empty);
    wire[63] = 1;
    CHECK(decode_cqe(wire, 32, 5, c) == CQResult::success);
    wire[63] = 0xd1;
    wire[55] = 5;
    wire[54] = 7;
    CHECK(decode_cqe(wire, 32, 5, c) == CQResult::error && c.syndrome == 5 && c.vendor_syndrome == 7);
    memset(wire, 0xa5, sizeof(wire));
    uint8_t saved[512];
    memcpy(saved, wire, 512);
    CHECK(!set_bits(wire, 512, 4095, 2, 0) && memcmp(saved, wire, 512) == 0);
    CHECK(!set_bits(wire, 512, 0, 3, 8) && memcmp(saved, wire, 512) == 0);
    for (unsigned offset = 0; offset < 64; ++offset)
        for (unsigned width = 1; width <= 64; ++width) {
            uint64_t value = 0x55aa0123456789abull;
            if (width < 64) value &= (uint64_t(1) << width) - 1;
            CHECK(set_bits(wire, sizeof(wire), offset, width, value));
            CHECK(get_bits(wire, sizeof(wire), offset, width) == value);
        }
    std::printf("PASS %u memory-key/WQE/CQE boundary checks\n", checks);
}
