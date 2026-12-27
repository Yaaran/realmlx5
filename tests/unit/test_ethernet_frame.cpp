#include "cx5_ethernet_frame.hpp"
#include <stdio.h>
#include <string.h>
#include <vector>

using namespace cx5;

// Reports each failed check and exits non-zero instead of aborting: a failing
// run on a development Mac must not raise a crash dialog.
namespace {
int failures;
#define CHECK(condition)                                                                                               \
    do {                                                                                                               \
        if (!(condition)) {                                                                                            \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition);                                       \
            ++failures;                                                                                                \
        }                                                                                                              \
    } while (0)

// Synthetic locally administered addresses. Tests must never carry a real
// machine's hardware identity.
const uint8_t local[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
const uint8_t peer[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x02};

bool build(std::vector<uint8_t> &frame, uint32_t run, uint32_t sequence, uint16_t bytes) {
    frame.assign(bytes, 0xcc);
    return build_ethernet_test_frame(frame.data(), frame.size(), local, peer, run, sequence, bytes);
}

void round_trips() {
    const uint16_t lengths[] = {60, 61, 64, 127, 128, 255, 256, 1514, 1518, 9014};
    const uint32_t runs[] = {0, 1, 0x01020304u, 0xffffffffu};
    const uint32_t sequences[] = {0, 1, 2, 99, 0x7fffffffu, 0x80000000u, 0xffffffffu};
    for (const uint16_t bytes : lengths) {
        for (const uint32_t run : runs) {
            for (const uint32_t sequence : sequences) {
                std::vector<uint8_t> frame;
                CHECK(build(frame, run, sequence, bytes));
                CHECK(frame.size() == bytes);
                CHECK(check_ethernet_test_frame(frame.data(), frame.size(), local, peer, run, sequence));
                EthernetTestFrame parsed;
                CHECK(parse_ethernet_test_frame(frame.data(), frame.size(), parsed));
                CHECK(parsed.run == run && parsed.sequence == sequence && parsed.bytes == bytes);
            }
        }
    }
    std::vector<uint8_t> first, second;
    CHECK(build(first, 7, 11, 1514));
    CHECK(build(second, 7, 11, 1514));
    CHECK(first == second);
    // Neighbouring sequences differ through the payload, not only the field.
    std::vector<uint8_t> other;
    CHECK(build(other, 7, 12, 1514));
    unsigned different = 0;
    for (size_t index = ethernet_test_header_bytes; index < first.size(); ++index)
        different += first[index] != other[index];
    CHECK(different * 10 > (first.size() - ethernet_test_header_bytes) * 9);
}

// A fixed vector caught by exact bytes, so a symmetric byte-order or offset
// regression cannot pass a build/verify round trip. This is a regression lock
// computed from the documented layout, not an independently sourced packet.
void golden_vector() {
    std::vector<uint8_t> frame;
    CHECK(build(frame, 0x01020304u, 0x05060708u, 60));
    const uint8_t header[24] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x02,
                                0x88, 0xb5, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x00, 0x3c};
    CHECK(frame.size() == 60 && !memcmp(frame.data(), header, sizeof header));
    // The pattern begins immediately after the header and is stable byte for
    // byte; the tail is covered by the round-trip and damage checks.
    CHECK(frame[24] == 0xb4 && frame[25] == 0x9d && frame[26] == 0x24);
    CHECK(frame[59] == 0xb7);
    // Equal field sums must not collide: (7,11) and (8,10) differ everywhere.
    std::vector<uint8_t> left, right;
    CHECK(build(left, 7, 11, 1514));
    CHECK(build(right, 8, 10, 1514));
    CHECK(memcmp(left.data(), right.data(), left.size()) != 0);
}

void build_refusals() {
    std::vector<uint8_t> frame(9014, 0);
    CHECK(!build_ethernet_test_frame(nullptr, 64, local, peer, 1, 1, 60));
    CHECK(!build_ethernet_test_frame(frame.data(), frame.size(), nullptr, peer, 1, 1, 60));
    CHECK(!build_ethernet_test_frame(frame.data(), frame.size(), local, nullptr, 1, 1, 60));
    CHECK(!build_ethernet_test_frame(frame.data(), 59, local, peer, 1, 1, 60));
    CHECK(!build_ethernet_test_frame(frame.data(), 60, local, peer, 1, 1, 59));
    CHECK(!build_ethernet_test_frame(frame.data(), 9015, local, peer, 1, 1, 9015));
    CHECK(!build_ethernet_test_frame(frame.data(), frame.size(), local, peer, 1, 1, 9015));
    uint8_t multicast[6];
    memcpy(multicast, peer, 6);
    multicast[0] |= 1;
    CHECK(!build_ethernet_test_frame(frame.data(), frame.size(), multicast, peer, 1, 1, 60));
    CHECK(!build_ethernet_test_frame(frame.data(), frame.size(), local, multicast, 1, 1, 60));
    const uint8_t zero[6] = {0, 0, 0, 0, 0, 0};
    CHECK(!build_ethernet_test_frame(frame.data(), frame.size(), zero, peer, 1, 1, 60));
    CHECK(!build_ethernet_test_frame(frame.data(), frame.size(), local, zero, 1, 1, 60));
    // A refused build writes nothing, so a caller never holds a half frame.
    const std::vector<uint8_t> untouched(100, 0x5a);
    std::vector<uint8_t> buffer = untouched;
    CHECK(!build_ethernet_test_frame(buffer.data(), buffer.size(), multicast, peer, 1, 1, 60));
    CHECK(buffer == untouched);
}

void check_refusals() {
    std::vector<uint8_t> frame;
    CHECK(build(frame, 5, 9, 1514));
    CHECK(!check_ethernet_test_frame(nullptr, 1514, local, peer, 5, 9));
    CHECK(!check_ethernet_test_frame(frame.data(), 1513, local, peer, 5, 9));
    CHECK(!check_ethernet_test_frame(frame.data(), 1515, local, peer, 5, 9));
    CHECK(!check_ethernet_test_frame(frame.data(), 59, local, peer, 5, 9));
    CHECK(!check_ethernet_test_frame(frame.data(), 9015, local, peer, 5, 9));
    CHECK(!check_ethernet_test_frame(frame.data(), frame.size(), nullptr, peer, 5, 9));
    CHECK(!check_ethernet_test_frame(frame.data(), frame.size(), local, nullptr, 5, 9));

    // Every region of the frame is covered by the check.
    const size_t damaged[] = {0, 5, 6, 11, 12, 13, 14, 15, 18, 21, 22, 23, 24, frame.size() / 2, frame.size() - 1};
    for (const size_t index : damaged) {
        std::vector<uint8_t> copy = frame;
        copy[index] ^= 0x01;
        CHECK(!check_ethernet_test_frame(copy.data(), copy.size(), local, peer, 5, 9));
    }
    // Direction, run and sequence are all part of the identity.
    CHECK(!check_ethernet_test_frame(frame.data(), frame.size(), peer, local, 5, 9));
    CHECK(!check_ethernet_test_frame(frame.data(), frame.size(), local, peer, 6, 9));
    CHECK(!check_ethernet_test_frame(frame.data(), frame.size(), local, peer, 5, 10));
    // Declared length is checked even when the buffer length is unchanged.
    std::vector<uint8_t> relabelled = frame;
    relabelled[23] = uint8_t(relabelled[23] - 1);
    CHECK(!check_ethernet_test_frame(relabelled.data(), relabelled.size(), local, peer, 5, 9));
    // Truncating and rewriting the declared length is not enough: the pattern
    // is bound to the length, so the shortened frame still fails.
    std::vector<uint8_t> shortened(frame.begin(), frame.begin() + 1000);
    shortened[22] = 0x03;
    shortened[23] = 0xe8; // 1000
    CHECK(!check_ethernet_test_frame(shortened.data(), shortened.size(), local, peer, 5, 9));
}

void parsing() {
    std::vector<uint8_t> frame;
    CHECK(build(frame, 0xdeadbeefu, 0x0badf00du, 60));
    EthernetTestFrame parsed;
    CHECK(parse_ethernet_test_frame(frame.data(), frame.size(), parsed));
    CHECK(parsed.run == 0xdeadbeefu && parsed.sequence == 0x0badf00du && parsed.bytes == 60);
    CHECK(!parse_ethernet_test_frame(frame.data(), 23, parsed));
    CHECK(!parse_ethernet_test_frame(nullptr, 24, parsed));
    std::vector<uint8_t> damaged = frame;
    damaged[59] ^= 0xff;
    CHECK(!check_ethernet_test_frame(damaged.data(), damaged.size(), local, peer, 0xdeadbeefu, 0x0badf00du));
    CHECK(parse_ethernet_test_frame(damaged.data(), damaged.size(), parsed));
    CHECK(parsed.sequence == 0x0badf00du);
}
// ---- ethernet_flow_hash ----

// Raw frames with an exact IP/L4 layout; the builder used by the other tests
// carries the vendor test vector and cannot place arbitrary headers.
std::vector<uint8_t> hash_frame(uint16_t ethertype, const std::vector<uint8_t> &l3, uint16_t total = 0) {
    std::vector<uint8_t> f(14, 0);
    memcpy(f.data(), local, 6);
    memcpy(f.data() + 6, peer, 6);
    f[12] = uint8_t(ethertype >> 8);
    f[13] = uint8_t(ethertype);
    f.insert(f.end(), l3.begin(), l3.end());
    if (total && f.size() < total) f.resize(total, 0xa5);
    return f;
}

std::vector<uint8_t> v4(uint8_t proto, uint16_t frag, uint8_t ihl_words, const uint8_t src[4], const uint8_t dst[4],
                        uint16_t sport, uint16_t dport, uint8_t version = 4, int declared = -1) {
    std::vector<uint8_t> h(20, 0);
    h[0] = uint8_t((version << 4) | (ihl_words & 15));
    const int len = declared < 0 ? 40 : declared; // header + TCP
    h[2] = uint8_t(len >> 8);
    h[3] = uint8_t(len);
    h[6] = uint8_t(frag >> 8);
    h[7] = uint8_t(frag);
    h[8] = 64;
    h[9] = proto;
    memcpy(h.data() + 12, src, 4);
    memcpy(h.data() + 16, dst, 4);
    std::vector<uint8_t> l3 = h;
    const uint8_t ports[4] = {uint8_t(sport >> 8), uint8_t(sport), uint8_t(dport >> 8), uint8_t(dport)};
    l3.insert(l3.end(), ports, ports + 4);
    l3.insert(l3.end(), 16, 0x11); // TCP body stand-in
    return l3;
}

std::vector<uint8_t> v6(uint8_t proto, const uint8_t src[16], const uint8_t dst[16], uint16_t sport, uint16_t dport,
                        uint8_t version = 6, int declared = -1) {
    std::vector<uint8_t> l3(40, 0);
    l3[0] = uint8_t(version << 4);
    l3[6] = proto;
    l3[7] = 64;
    memcpy(l3.data() + 8, src, 16);
    memcpy(l3.data() + 24, dst, 16);
    const uint8_t ports[4] = {uint8_t(sport >> 8), uint8_t(sport), uint8_t(dport >> 8), uint8_t(dport)};
    l3.insert(l3.end(), ports, ports + 4);
    l3.insert(l3.end(), 8, 0x22);
    const int payload = declared < 0 ? int(l3.size()) - 40 : declared; // IPv6 body stand-in
    l3[4] = uint8_t(payload >> 8);
    l3[5] = uint8_t(payload);
    return l3;
}

void flow_hash_stability() {
    const uint8_t a4[4] = {10, 0, 0, 1}, b4[4] = {10, 0, 0, 2};
    uint8_t a6[16] = {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    uint8_t b6[16] = {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
    auto tcp4 = hash_frame(0x0800, v4(6, 0, 5, a4, b4, 30000, 443), 60);
    auto udp6 = hash_frame(0x86dd, v6(17, a6, b6, 5353, 5354), 72);
    const uint32_t h4 = ethernet_flow_hash(tcp4.data(), uint16_t(tcp4.size()));
    const uint32_t h6 = ethernet_flow_hash(udp6.data(), uint16_t(udp6.size()));
    CHECK(h4 != 0 && h6 != 0);
    for (int i = 0; i < 8; ++i) { // repeated calls
        CHECK(ethernet_flow_hash(tcp4.data(), uint16_t(tcp4.size())) == h4);
        CHECK(ethernet_flow_hash(udp6.data(), uint16_t(udp6.size())) == h6);
    }
    auto other = hash_frame(0x0800, v4(6, 0, 5, a4, b4, 30001, 443), 60);
    CHECK(ethernet_flow_hash(other.data(), uint16_t(other.size())) != h4); // port
    other = hash_frame(0x0800, v4(6, 0, 5, a4, a4, 30000, 443), 60);
    CHECK(ethernet_flow_hash(other.data(), uint16_t(other.size())) != h4); // address
    other = hash_frame(0x0800, v4(17, 0, 5, a4, b4, 30000, 443), 60);
    CHECK(ethernet_flow_hash(other.data(), uint16_t(other.size())) != h4); // protocol
    // TCP flags and payload are not part of the tuple.
    auto flags = tcp4;
    flags[14 + 20 + 13] ^= 0x39; // flags byte
    CHECK(ethernet_flow_hash(flags.data(), uint16_t(flags.size())) == h4);
    auto body = tcp4;
    body[59] ^= 0xff; // last byte
    CHECK(ethernet_flow_hash(body.data(), uint16_t(body.size())) == h4);
}

void flow_hash_refusals() {
    const uint8_t a4[4] = {10, 0, 0, 1}, b4[4] = {10, 0, 0, 2};
    uint8_t a6[16] = {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    uint8_t b6[16] = {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
    auto arp = hash_frame(0x0806, std::vector<uint8_t>(28, 7), 60);
    CHECK(ethernet_flow_hash(arp.data(), uint16_t(arp.size())) == 0);
    auto ospf6 = hash_frame(0x86dd, v6(89, a6, b6, 1, 2), 72); // not 6/17
    CHECK(ethernet_flow_hash(ospf6.data(), uint16_t(ospf6.size())) == 0);
    auto frag1 = hash_frame(0x0800, v4(6, 0x2000, 5, a4, b4, 30000, 443), 60); // MF, offset 0
    CHECK(ethernet_flow_hash(frag1.data(), uint16_t(frag1.size())) == 0);      // first fragment
    auto frag2 = hash_frame(0x0800, v4(6, 1, 5, a4, b4, 30000, 443), 60);      // offset>0
    CHECK(ethernet_flow_hash(frag2.data(), uint16_t(frag2.size())) == 0);      // later fragment
    auto trunc = hash_frame(0x0800, std::vector<uint8_t>(19, 0x45), 33);       // <20 B of IPv4
    CHECK(ethernet_flow_hash(trunc.data(), uint16_t(trunc.size())) == 0);
    auto ihl4 = hash_frame(0x0800, v4(6, 0, 4, a4, b4, 30000, 443), 60); // ihl below 5
    CHECK(ethernet_flow_hash(ihl4.data(), uint16_t(ihl4.size())) == 0);
    auto ihl15 = hash_frame(0x0800, v4(6, 0, 15, a4, b4, 30000, 443), 60); // past the frame
    CHECK(ethernet_flow_hash(ihl15.data(), uint16_t(ihl15.size())) == 0);
    auto v4five = hash_frame(0x0800, v4(6, 0, 5, a4, b4, 30000, 443, 5), 60); // version nibble 5
    CHECK(ethernet_flow_hash(v4five.data(), uint16_t(v4five.size())) == 0);
    auto short_len = hash_frame(0x0800, v4(6, 0, 5, a4, b4, 30000, 443, 4, 23), 60);
    CHECK(ethernet_flow_hash(short_len.data(), uint16_t(short_len.size())) == 0); // < ihl+4
    auto long_len = hash_frame(0x0800, v4(6, 0, 5, a4, b4, 30000, 443, 4, 1000), 60);
    CHECK(ethernet_flow_hash(long_len.data(), uint16_t(long_len.size())) == 0); // past the frame
    auto v6five = hash_frame(0x86dd, v6(17, a6, b6, 5353, 5354, 5), 72);        // IPv6 version 5
    CHECK(ethernet_flow_hash(v6five.data(), uint16_t(v6five.size())) == 0);
    auto v6over = hash_frame(0x86dd, v6(17, a6, b6, 5353, 5354, 6, 200), 72); // payload overrun
    CHECK(ethernet_flow_hash(v6over.data(), uint16_t(v6over.size())) == 0);
    CHECK(ethernet_flow_hash(nullptr, 60) == 0);
    auto small = hash_frame(0x0800, v4(6, 0, 5, a4, b4, 30000, 443), 60);
    CHECK(ethernet_flow_hash(small.data(), 13) == 0);
}

void flow_hash_distribution() { // measured after the avalanche finalizer
    unsigned buckets2[2] = {0, 0}, buckets4[4] = {0, 0};
    unsigned total = 0;
    for (unsigned i = 0; i < 1024; ++i) {
        const uint8_t s4[4] = {192, 168, uint8_t(i >> 8), uint8_t(i)};
        const uint8_t d4[4] = {10, 0, uint8_t(i), uint8_t(i >> 8)};
        auto f = hash_frame(0x0800, v4(6, 0, 5, s4, d4, uint16_t(1024 + i), uint16_t(40000 + (i * 7))), 60);
        const uint32_t h = ethernet_flow_hash(f.data(), uint16_t(f.size()));
        CHECK(h != 0);
        ++buckets2[h % 2];
        ++buckets4[h % 4];
        ++total;
    }
    uint8_t s6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    uint8_t d6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    for (unsigned i = 0; i < 1024; ++i) {
        s6[8] = uint8_t(i >> 8);
        s6[9] = uint8_t(i);
        d6[14] = uint8_t(i >> 8);
        d6[15] = uint8_t(i);
        auto f = hash_frame(0x86dd, v6(17, s6, d6, uint16_t(20000 + i), uint16_t(30000 + (i * 11))), 72);
        const uint32_t h = ethernet_flow_hash(f.data(), uint16_t(f.size()));
        CHECK(h != 0);
        ++buckets2[h % 2];
        ++buckets4[h % 4];
        ++total;
    }
    printf("flow hash distribution: %u hashes, buckets2 {%u, %u}, buckets4 {%u, %u, %u, %u}\n", total, buckets2[0],
           buckets2[1], buckets4[0], buckets4[1], buckets4[2], buckets4[3]);
    for (unsigned b : buckets2)
        CHECK(b * 100 >= total * 15);
    for (unsigned b : buckets4)
        CHECK(b * 100 >= total * 15);
}

void flow_hash_direction() {
    const uint8_t a4[4] = {10, 0, 0, 1}, b4[4] = {10, 0, 0, 2};
    uint8_t a6[16] = {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    uint8_t b6[16] = {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2};
    auto there = hash_frame(0x0800, v4(6, 0, 5, a4, b4, 30000, 443), 60);
    auto back = hash_frame(0x0800, v4(6, 0, 5, b4, a4, 30000, 443), 60);
    CHECK(ethernet_flow_hash(there.data(), uint16_t(there.size())) !=
          ethernet_flow_hash(back.data(), uint16_t(back.size()))); // intended, not symmetric
    auto v6there = hash_frame(0x86dd, v6(17, a6, b6, 5353, 5354), 72);
    auto v6back = hash_frame(0x86dd, v6(17, b6, a6, 5353, 5354), 72);
    CHECK(ethernet_flow_hash(v6there.data(), uint16_t(v6there.size())) !=
          ethernet_flow_hash(v6back.data(), uint16_t(v6back.size())));
}

// ---- LRO reconstruction ----

// Aggregates as the merge path delivers them: one header pair from segment
// one and the concatenated payloads. The IPv4 total length and checksum (and
// the IPv6 payload length) carry stale merge values, and the TCP checksum is
// the first segment's — deliberately wrong, so the recomputation is visible.
std::vector<uint8_t> lro_v4(size_t payload, uint8_t ihl_words = 5, uint16_t frag = 0, uint8_t proto = 6,
                            uint8_t tcp_dw = 5, uint8_t version = 4) {
    std::vector<uint8_t> f(14, 0);
    memcpy(f.data(), local, 6);
    memcpy(f.data() + 6, peer, 6);
    f[12] = 0x08;
    f[13] = 0x00;
    const size_t hl = size_t(ihl_words) * 4, tcphl = size_t(tcp_dw) * 4;
    f.resize(f.size() + hl + tcphl + payload, 0);
    uint8_t *ip = f.data() + 14;
    ip[0] = uint8_t((version << 4) | (ihl_words & 15));
    ip[2] = 0x99;
    ip[3] = 0x99; // stale aggregate length
    ip[4] = 0xAB;
    ip[5] = 0xCD; // identifier to preserve
    ip[6] = 0x40;
    ip[7] = 0; // DF, no fragment offset
    ip[6] = uint8_t(ip[6] | (frag >> 8));
    ip[7] = uint8_t(frag);
    ip[8] = 64;
    ip[9] = proto;
    ip[10] = 0x12;
    ip[11] = 0x34; // stale header checksum
    ip[12] = 10;
    ip[16] = 20;
    uint8_t *tcp = ip + hl;
    tcp[12] = uint8_t(tcp_dw << 4);
    tcp[13] = 0x10; // ACK, no PSH
    tcp[16] = 0x55;
    tcp[17] = 0x17; // segment one's checksum
    for (size_t i = 0; i < payload; ++i)
        tcp[tcphl + i] = uint8_t(i + 1);
    return f;
}

std::vector<uint8_t> lro_v6(size_t payload, uint8_t next = 6, uint8_t tcp_dw = 5, uint8_t version = 6) {
    std::vector<uint8_t> f(14, 0);
    memcpy(f.data(), local, 6);
    memcpy(f.data() + 6, peer, 6);
    f[12] = 0x86;
    f[13] = 0xdd;
    const size_t tcphl = size_t(tcp_dw) * 4;
    f.resize(f.size() + 40 + tcphl + payload, 0);
    uint8_t *l3 = f.data() + 14;
    l3[0] = uint8_t(version << 4);
    l3[4] = 0xAA;
    l3[5] = 0xBB; // stale payload length
    l3[6] = next;
    l3[7] = 64;
    uint8_t *tcp = l3 + 40;
    tcp[12] = uint8_t(tcp_dw << 4);
    tcp[13] = 0x10;
    tcp[16] = 0x55;
    tcp[17] = 0x17; // segment one's checksum
    for (size_t i = 0; i < payload; ++i)
        tcp[tcphl + i] = uint8_t(i + 1);
    return f;
}

EthernetLroFields lro_two_segments() {
    EthernetLroFields fields;
    fields.segments = 2;
    fields.psh = true;
    fields.min_ttl = 7;
    fields.window = 0xBEEF;
    fields.ack = 0x11223344;
    fields.checksum_ok = true;
    fields.l4_type = 4; // TCP ACK with data
    return fields;
}

// The one's-complement sum of the header's 16-bit words, folded: a valid
// IPv4 header checksum makes this 0xffff.
unsigned ipv4_header_sum(const uint8_t *ip, size_t header) {
    unsigned acc = 0;
    for (size_t i = 0; i + 1 < header; i += 2)
        acc += unsigned((ip[i] << 8) | ip[i + 1]);
    while (acc >> 16)
        acc = (acc & 0xffff) + (acc >> 16);
    return acc;
}

// Independent TCP checksum verification: pseudo-header plus the whole
// aggregate (stored checksum included) must fold to 0xffff.
bool lro_tcp_checksum_ok(const std::vector<uint8_t> &f, bool v6) {
    const uint8_t *l3 = f.data() + 14;
    const size_t l3_bytes = f.size() - 14;
    const size_t tcp_at = v6 ? size_t(40) : size_t(l3[0] & 0x0f) * 4;
    const size_t tcp_bytes = l3_bytes - tcp_at;
    const uint8_t *tcp = l3 + tcp_at;
    uint32_t sum = 0;
    if (!v6) {
        for (size_t at = 12; at < 20; at += 2)
            sum += uint32_t(l3[at] << 8 | l3[at + 1]);
    } else {
        for (size_t at = 8; at < 40; at += 2)
            sum += uint32_t(l3[at] << 8 | l3[at + 1]);
    }
    sum += 6u + uint32_t(tcp_bytes);
    for (size_t at = 0; at + 1 < tcp_bytes; at += 2)
        sum += uint32_t(tcp[at] << 8 | tcp[at + 1]);
    if (tcp_bytes & 1) sum += uint32_t(tcp[tcp_bytes - 1]) << 8;
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return sum == 0xffff;
}

void lro_reconstruct_ipv4() {
    const size_t payload = 1460 + 1460;   // two merged segments
    auto f = lro_v4(payload, 6, 0, 6, 6); // 4 bytes of NOP options
    uint8_t *ip = f.data() + 14;
    ip[24 + 20] = 1;
    ip[24 + 21] = 1;
    ip[24 + 22] = 1;
    ip[24 + 23] = 1;
    const uint8_t src = ip[12];    // outside the rewrite
    const uint8_t tail = f.back(); // merged payload byte
    auto fields = lro_two_segments();
    uint16_t out = 0;
    CHECK(ethernet_lro_reconstruct(f.data(), uint16_t(f.size()), fields, out));
    const size_t l3 = f.size() - 14;
    CHECK(out == payload);                     // concatenated payload
    CHECK(size_t((ip[2] << 8) | ip[3]) == l3); // total length covers it
    CHECK(ip[2] != 0x99 || ip[3] != 0x99);     // the stale length is gone
    CHECK(ip[8] == 7);                         // min_ttl applied
    CHECK(ipv4_header_sum(ip, 24) == 0xffff);  // header checksum
    CHECK(ip[4] == 0xAB && ip[5] == 0xCD);     // ID preserved
    CHECK((ip[6] & 0x40) != 0);                // DF preserved
    const uint8_t *tcp = ip + 24;
    CHECK(tcp[8] == 0x11 && tcp[9] == 0x22 && tcp[10] == 0x33 && tcp[11] == 0x44);
    CHECK(tcp[14] == 0xBE && tcp[15] == 0xEF); // window
    CHECK((tcp[13] & 0x10) != 0);              // ACK flag set
    CHECK((tcp[13] & 0x08) != 0);              // PSH set
    CHECK((tcp[13] & 0xC0) == 0);              // still no ECE/CWR
    CHECK(tcp[16] != 0x55 || tcp[17] != 0x17); // segment one's value is gone
    CHECK(lro_tcp_checksum_ok(f, false));      // recomputed over the aggregate
    CHECK(ip[12] == src && f.back() == tail);  // nothing else moved
}

void lro_reconstruct_ipv6() {
    const size_t payload = 1440 + 1200;
    auto f = lro_v6(payload);
    uint8_t *l3 = f.data() + 14;
    l3[40 + 13] |= 0x08; // stale PSH from the wire
    EthernetLroFields fields = lro_two_segments();
    fields.psh = false; // the last segment had none
    uint16_t out = 0;
    CHECK(ethernet_lro_reconstruct(f.data(), uint16_t(f.size()), fields, out));
    CHECK(out == payload);
    CHECK(size_t((l3[4] << 8) | l3[5]) == f.size() - 14 - 40); // payload length
    CHECK(l3[4] != 0xAA || l3[5] != 0xBB);                     // the stale length is gone
    CHECK(l3[7] == 7);                                         // hop limit = min_ttl
    const uint8_t *tcp = l3 + 40;
    CHECK(tcp[8] == 0x11 && tcp[9] == 0x22 && tcp[10] == 0x33 && tcp[11] == 0x44);
    CHECK(tcp[14] == 0xBE && tcp[15] == 0xEF);
    CHECK((tcp[13] & 0x10) != 0);                                // ACK flag set
    CHECK((tcp[13] & 0x08) == 0);                                // PSH cleared as given
    CHECK(lro_tcp_checksum_ok(f, true));                         // IPv6 pseudo-header
    CHECK(f[14 + 40 + 20] == 1 && f.back() == uint8_t(payload)); // payload intact
}

void lro_checksum_sanity() {
    auto f = lro_v4(2920);
    auto fields = lro_two_segments();
    uint16_t out = 0;
    CHECK(ethernet_lro_reconstruct(f.data(), uint16_t(f.size()), fields, out));
    const uint8_t *ip = f.data() + 14;
    unsigned acc = 0; // the contract's zero test:
    for (unsigned i = 0; i < 20; i += 2)
        acc += unsigned((ip[i] << 8) | ip[i + 1]);
    while (acc >> 16)
        acc = (acc & 0xffff) + (acc >> 16);
    CHECK(acc == 0xffff); // header sums to zero
    CHECK(lro_tcp_checksum_ok(f, false));
    CHECK(out == 2920);
}

void lro_refusals() {
    auto fields = lro_two_segments();
    uint16_t out = 0;
    auto refuse = [&](std::vector<uint8_t> f, const EthernetLroFields &lro) {
        const auto guard = f;
        CHECK(!ethernet_lro_reconstruct(f.data(), uint16_t(f.size()), lro, out));
        CHECK(f == guard); // sentinel bytes intact
    };
    auto one = lro_v4(1460);
    auto single = fields;
    single.segments = 1;
    refuse(one, single); // not an aggregate
    auto tun = fields;
    tun.tunnelled = true;
    refuse(one, tun);
    auto no_sum = fields;
    no_sum.checksum_ok = false;
    refuse(one, no_sum); // hardware did not validate
    for (uint8_t type : {uint8_t(0), uint8_t(1), uint8_t(2), uint8_t(5)}) {
        auto l4 = fields;
        l4.l4_type = type;
        refuse(one, l4); // not a TCP ACK type
    }
    auto arp = lro_v4(1460);
    arp[12] = 0x08;
    arp[13] = 0x06;
    refuse(arp, fields);
    refuse(lro_v4(1460, 5, 0, 17), fields);      // UDP
    refuse(lro_v4(1460, 5, 0x2000), fields);     // first fragment (MF, offset 0)
    refuse(lro_v4(1460, 5, 1), fields);          // later fragment
    refuse(lro_v6(1460, 44), fields);            // IPv6 next header 44
    refuse(lro_v6(1460, 6, 5, 5), fields);       // IPv6 version nibble 5
    refuse(lro_v4(1460, 5, 0, 6, 5, 5), fields); // IPv4 version nibble 5
    {
        auto ecn = lro_v4(1460);
        ecn[14 + 1] = 0x02; // ECN-Capable Transport
        refuse(ecn, fields);
    }
    {
        auto ecn = lro_v4(1460);
        ecn[14 + 1] = 0x03; // ECN-CE
        refuse(ecn, fields);
    }
    {
        auto ecn = lro_v6(1460);
        ecn[14 + 1] = 0x01; // IPv6 traffic class ECN
        refuse(ecn, fields);
    }
    {
        auto ece = lro_v4(1460);
        ece[14 + 20 + 13] |= 0x40;
        refuse(ece, fields);
    } // TCP ECE
    {
        auto cwr = lro_v4(1460);
        cwr[14 + 20 + 13] |= 0x80;
        refuse(cwr, fields);
    } // TCP CWR
    {
        auto ts = lro_v4(1460, 6, 0, 6, 6); // NOPs would pass,
        ts[14 + 24 + 20] = 8;
        ts[14 + 24 + 21] = 4; // a timestamp does not
        refuse(ts, fields);
    }
    refuse(lro_v4(1460, 5, 0, 6, 4), fields); // TCP data offset 4
    auto ihl_past = lro_v4(10, 15);
    ihl_past.resize(14 + 40); // ihl 60 past a 40-byte L3
    refuse(ihl_past, fields);
    refuse(lro_v4(0), fields); // header-only aggregate
    auto cut = lro_v4(10);
    cut.resize(14 + 20 + 10); // TCP header truncated
    refuse(cut, fields);
    // The NOP option really is skipped by length, not treated as an option
    // the merge must refuse: same frame with NOPs succeeds.
    auto nop = lro_v4(1460, 6, 0, 6, 6);
    nop[14 + 24 + 20] = 1;
    nop[14 + 24 + 21] = 1;
    nop[14 + 24 + 22] = 1;
    nop[14 + 24 + 23] = 1;
    CHECK(ethernet_lro_reconstruct(nop.data(), uint16_t(nop.size()), fields, out));
}
} // namespace

// The experimental field lifts the ECN, ECE/CWR and timestamp refusals but
// demands proof that the aggregate is the configured flow: without a complete
// selector and an exact five-tuple, the frame must not get relaxed semantics.
// IPv6 never takes the relaxed path; the selector is IPv4-only.
void lro_experimental_field() {
    const auto strict = lro_two_segments();
    uint16_t out = 0;
    EthernetLroFlow flow{};
    flow.local_ipv4 = 0x14000002; // 20.0.0.2, the frame's destination
    flow.peer_ipv4 = 0x0a000001;  // 10.0.0.1, the frame's source
    flow.local_port = 44321;
    flow.peer_port = 30000;
    EthernetLroFields ok = strict;
    ok.experimental = true;
    ok.expected = flow;
    auto tune = [](std::vector<uint8_t> &f, size_t ip_header = 20) {
        uint8_t *tcp = f.data() + 14 + ip_header;
        tcp[0] = 0x75;
        tcp[1] = 0x30; // sport 30000
        tcp[2] = 0xAD;
        tcp[3] = 0x21; // dport 44321
        f[14 + 15] = 1;
        f[14 + 19] = 2; // 10.0.0.1 -> 20.0.0.2
    };
    { // ECN: refused by default, accepted and preserved with the flag.
        auto f = lro_v4(1460);
        f[14 + 1] = 0x03;
        tune(f);
        CHECK(!ethernet_lro_reconstruct(f.data(), uint16_t(f.size()), strict, out));
        CHECK(ethernet_lro_reconstruct(f.data(), uint16_t(f.size()), ok, out));
        const uint8_t *ip = f.data() + 14;
        CHECK(ip[1] == 0x03);                     // CE bits survive
        CHECK(ip[8] == ok.min_ttl);               // header still rewritten
        CHECK(ipv4_header_sum(ip, 20) == 0xffff); // and verifies
    }
    { // ECE and CWR: same.
        auto f = lro_v4(1460);
        tune(f);
        f[14 + 20 + 13] |= 0xc0;
        CHECK(!ethernet_lro_reconstruct(f.data(), uint16_t(f.size()), strict, out));
        CHECK(ethernet_lro_reconstruct(f.data(), uint16_t(f.size()), ok, out));
        CHECK((f[14 + 20 + 13] & 0xc0) == 0xc0); // flags survive
    }
    { // Timestamp option: same, and the option bytes survive the rebuild.
        auto f = lro_v4(1460, 6, 0, 6, 6);
        uint8_t *opt = f.data() + 14 + 24 + 20;
        opt[0] = 8;
        opt[1] = 4;
        opt[2] = 1;
        opt[3] = 1;
        tune(f, 24);
        CHECK(!ethernet_lro_reconstruct(f.data(), uint16_t(f.size()), strict, out));
        CHECK(ethernet_lro_reconstruct(f.data(), uint16_t(f.size()), ok, out));
        CHECK(f[14 + 24 + 20] == 8 && f[14 + 24 + 21] == 4);
    }
    { // The five-tuple is the proof. Every selector field matters.
        auto f = lro_v4(1460);
        tune(f);
        CHECK(ethernet_lro_reconstruct(f.data(), uint16_t(f.size()), ok, out));
        auto src = f;
        ++src[14 + 12];
        CHECK(!ethernet_lro_reconstruct(src.data(), uint16_t(src.size()), ok, out));
        auto dst = f;
        ++dst[14 + 16];
        CHECK(!ethernet_lro_reconstruct(dst.data(), uint16_t(dst.size()), ok, out));
        auto sport = f;
        ++sport[14 + 20];
        CHECK(!ethernet_lro_reconstruct(sport.data(), uint16_t(sport.size()), ok, out));
        auto dport = f;
        ++dport[14 + 22];
        CHECK(!ethernet_lro_reconstruct(dport.data(), uint16_t(dport.size()), ok, out));
        auto partial = ok;
        partial.expected.local_port = 0; // incomplete proof
        CHECK(!ethernet_lro_reconstruct(f.data(), uint16_t(f.size()), partial, out));
        auto none = ok;
        none.expected = EthernetLroFlow{};
        CHECK(!ethernet_lro_reconstruct(f.data(), uint16_t(f.size()), none, out));
        auto multicast = f;
        multicast[0] |= 1; // group destination
        CHECK(!ethernet_lro_reconstruct(multicast.data(), uint16_t(multicast.size()), ok, out));
        auto v6 = lro_v6(1440); // never relaxed
        CHECK(!ethernet_lro_reconstruct(v6.data(), uint16_t(v6.size()), ok, out));
        // The guard itself is untouched by the flag: a single segment or a
        // tunnelled aggregate is not rescued by a matching tuple.
        auto single = ok;
        single.segments = 1;
        CHECK(!ethernet_lro_reconstruct(f.data(), uint16_t(f.size()), single, out));
        auto tunnel = ok;
        tunnel.tunnelled = true;
        CHECK(!ethernet_lro_reconstruct(f.data(), uint16_t(f.size()), tunnel, out));
    }
    puts("PASS LRO experimental field: ECN, ECE/CWR and timestamps accepted and "
         "preserved only for the exact five-tuple; every other refusal holds");
}

// The weak-import sentinel rule. An unresolved weak import binds to the
// kernel's non-null gOSKextUnresolved, so "not null" is not availability:
// either pointer being null or (when the sentinel is known) either pointer
// equal to it must fail, and a zero sentinel degrades to the null check.
void lro_symbol_binding() {
    const uintptr_t set = (uintptr_t)0xdeadbeef0ull, get = (uintptr_t)0xdeadbe0f0ull, bad = (uintptr_t)0xcafe0000ull;
    CHECK(!ethernet_lro_symbols_usable(0, get, bad));   // null setter
    CHECK(!ethernet_lro_symbols_usable(set, 0, bad));   // null getter
    CHECK(!ethernet_lro_symbols_usable(0, 0, bad));     // both null
    CHECK(!ethernet_lro_symbols_usable(bad, get, bad)); // setter is sentinel
    CHECK(!ethernet_lro_symbols_usable(set, bad, bad)); // getter is sentinel
    CHECK(!ethernet_lro_symbols_usable(bad, bad, bad)); // both sentinel
    CHECK(ethernet_lro_symbols_usable(set, get, bad));  // distinct, not it
    CHECK(ethernet_lro_symbols_usable(set, set, bad));  // equal but not it
    CHECK(ethernet_lro_symbols_usable(set, get, 0));    // sentinel unknown
    CHECK(ethernet_lro_symbols_usable(set, set, 0));    // ...and equal
    CHECK(ethernet_lro_symbols_usable(bad, get, 0));    // sentinel not checked
    CHECK(!ethernet_lro_symbols_usable(0, get, 0));     // null still fails
    CHECK(!ethernet_lro_symbols_usable(set, 0, 0));     // ...either side
    puts("PASS LRO symbol binding: null or gOSKextUnresolved-bound pointer "
         "refuses delivery, distinct valid pointers accept, zero sentinel "
         "reduces to the null check");
}

// The lab-override raw lookup. These are pure computations over addresses;
// nothing here touches memory. A zero anchor, a delta that would underflow
// it, or a delta at or beyond the 0x1000 window below the anchor must all
// fail closed, and only an exact 16-byte prologue match says "this is the
// expected build".
void lro_raw_lookup_guards() {
    uintptr_t setter = 0xdead, getter = 0xbeef;
    const uintptr_t anchor = 0xffffff8012345000ull;
    // Valid: the observed KPI distances below mbuf_set_csum_performed.
    CHECK(ethernet_lro_raw_sites(anchor, 0x68, 0xa4, setter, getter));
    CHECK(setter == anchor - 0x68 && getter == anchor - 0xa4);
    // Zero anchor refuses outright.
    CHECK(!ethernet_lro_raw_sites(0, 0x68, 0xa4, setter, getter));
    // No underflow: a delta at or above the anchor refuses (an address that
    // small cannot host the window anyway, and wrapping must never happen).
    CHECK(!ethernet_lro_raw_sites(0x68, 0x68, 0x20, setter, getter)); // anchor==delta
    CHECK(!ethernet_lro_raw_sites(0x50, 0x68, 0x20, setter, getter)); // below
    CHECK(!ethernet_lro_raw_sites(0xa4, 0x20, 0xa4, setter, getter)); // other side
    CHECK(!ethernet_lro_raw_sites(0x90, 0x20, 0xa4, setter, getter));
    // The window is exclusive at 0x1000: just inside passes, at or outside
    // fails, on either delta.
    CHECK(ethernet_lro_raw_sites(anchor, 0xfff, 1, setter, getter) && setter == anchor - 0xfff && getter == anchor - 1);
    CHECK(!ethernet_lro_raw_sites(anchor, 0x1000, 0x68, setter, getter));
    CHECK(!ethernet_lro_raw_sites(anchor, 0x68, 0x1000, setter, getter));
    CHECK(!ethernet_lro_raw_sites(anchor, 0x68, 0x8000, setter, getter));
    CHECK(!ethernet_lro_raw_sites(anchor, 0x100000000ull, 0x68, setter, getter));

    static const uint8_t prologue[16] = {0x55, 0x48, 0x89, 0xe5, 0x41, 0x57, 0x41, 0x56,
                                         0x41, 0x55, 0x41, 0x54, 0x53, 0x48, 0x83, 0xec};
    uint8_t image[20];
    memcpy(image, prologue, 16);
    image[16] = 0x11;
    image[17] = 0x22;
    image[18] = 0x33;
    image[19] = 0x44;
    CHECK(ethernet_lro_prologue_matches(image, prologue)); // exact 16
    for (unsigned i = 0; i < 16; ++i) {
        ++image[i];
        CHECK(!ethernet_lro_prologue_matches(image, prologue)); // any byte off
        --image[i];
    }
    CHECK(ethernet_lro_prologue_matches(image, prologue)); // restored
    // Only sixteen bytes decide it; bytes past the prologue are not read.
    image[16] ^= 0xff;
    CHECK(ethernet_lro_prologue_matches(image, prologue));
    CHECK(!ethernet_lro_prologue_matches(nullptr, prologue)); // no site
    CHECK(!ethernet_lro_prologue_matches(image, nullptr));    // no pattern
    puts("PASS LRO raw lookup guards: zero/underflow/out-of-window refuse, "
         "deltas land exactly below the anchor, and only an exact 16-byte "
         "prologue matches, never reading past it");
}

// General mode relaxes the same three semantics as the experiment — ECN,
// ECE/CWR and timestamps — but without a flow selector to prove identity,
// since every unfragmented IPv4 TCP aggregate on the TIR is in scope. IPv6
// never takes the relaxed path in either mode, and the experimental
// five-tuple check keeps working independently of the general flag.
void lro_general_field() {
    const auto strict = lro_two_segments();
    uint16_t out = 0;
    EthernetLroFields g = strict;
    g.general = true; // expected stays empty
    auto tune = [](std::vector<uint8_t> &f, size_t ip_header = 20) {
        uint8_t *tcp = f.data() + 14 + ip_header;
        tcp[0] = 0x75;
        tcp[1] = 0x30; // any sport/dport: no
        tcp[2] = 0xAD;
        tcp[3] = 0x21; // selector is consulted
        f[14 + 15] = 1;
        f[14 + 19] = 2;
    };
    { // All three relaxations at once, one frame: refused by default,
        // accepted by general, and every first-segment byte survives.
        auto f = lro_v4(1460, 6, 0, 6, 6);
        f[14 + 1] = 0x03; // ECN CE
        uint8_t *tcp = f.data() + 14 + 24;
        tcp[13] |= 0xc0; // ECE + CWR
        tcp[20] = 8;
        tcp[21] = 4; // timestamp opt
        tune(f, 24);
        CHECK(!ethernet_lro_reconstruct(f.data(), uint16_t(f.size()), strict, out));
        CHECK(ethernet_lro_reconstruct(f.data(), uint16_t(f.size()), g, out));
        const uint8_t *ip = f.data() + 14;
        CHECK(ip[1] == 0x03 && ip[8] == g.min_ttl);          // CE kept, ttl rebuilt
        CHECK(ipv4_header_sum(ip, 24) == 0xffff);            // header verifies
        CHECK((tcp[13] & 0xc0) == 0xc0 && (tcp[13] & 0x10)); // ECE/CWR kept, ACK set
        CHECK(tcp[20] == 8 && tcp[21] == 4);                 // option bytes intact
    }
    { // General mode is selector-free: any tuple is accepted, while the
        // experimental check still refuses the same frame and stays refused
        // even when both flags are set.
        auto f = lro_v4(1460);
        f[14 + 1] = 0x03;
        tune(f);
        CHECK(ethernet_lro_reconstruct(f.data(), uint16_t(f.size()), g, out));
        EthernetLroFields exp = strict;
        exp.experimental = true; // incomplete proof
        CHECK(!ethernet_lro_reconstruct(f.data(), uint16_t(f.size()), exp, out));
        EthernetLroFields both = g;
        both.experimental = true; // exact tuple absent
        CHECK(!ethernet_lro_reconstruct(f.data(), uint16_t(f.size()), both, out));
    }
    { // An IPv6 aggregate the driver merged itself is rebuilt with its
        // traffic class and options intact; the software flag alone relaxes
        // nothing, and the selector experiment still refuses.
        auto f = lro_v6(2880, 6, 8);
        f[14] = 0x6a;
        f[14 + 1] = 0x5b;
        f[14 + 2] = 0xcd;
        f[14 + 3] = 0xef;
        uint8_t *tcp = f.data() + 14 + 40;
        tcp[20] = 1;
        tcp[21] = 1;
        tcp[22] = 8;
        tcp[23] = 10;
        tcp[27] = 9;
        const auto before = f;
        EthernetLroFields only = strict;
        only.software = true;
        CHECK(!ethernet_lro_reconstruct(f.data(), uint16_t(f.size()), only, out));
        EthernetLroFields sw = g;
        sw.software = true;
        EthernetLroFields both = sw;
        both.experimental = true;
        CHECK(!ethernet_lro_reconstruct(f.data(), uint16_t(f.size()), both, out));
        CHECK(f == before);
        CHECK(ethernet_lro_reconstruct(f.data(), uint16_t(f.size()), sw, out));
        CHECK(out == 2880 && size_t((f[18] << 8) | f[19]) == f.size() - 14 - 40);
        CHECK(!memcmp(f.data() + 14, before.data() + 14, 4)); // class and label
        CHECK(!memcmp(tcp + 20, before.data() + 14 + 40 + 20, 12 + 2880));
        CHECK(lro_tcp_checksum_ok(f, true));
        auto extension = lro_v6(1440, 44); // a fragment header
        CHECK(!ethernet_lro_reconstruct(extension.data(), uint16_t(extension.size()), sw, out));
    }
    { // IPv6 aggregates keep the strict semantics in both relaxed modes.
        auto f = lro_v6(1440);
        CHECK(ethernet_lro_reconstruct(f.data(), uint16_t(f.size()), strict, out));
        f[14 + 1] = 0x03; // ECN in traffic class
        CHECK(!ethernet_lro_reconstruct(f.data(), uint16_t(f.size()), strict, out));
        CHECK(!ethernet_lro_reconstruct(f.data(), uint16_t(f.size()), g, out));
        EthernetLroFields both = g;
        both.experimental = true;
        CHECK(!ethernet_lro_reconstruct(f.data(), uint16_t(f.size()), both, out));
    }
    { // The guards general must NOT move: segment count, tunnelling and
        // the checksum proof are unchanged.
        auto f = lro_v4(1460);
        f[14 + 1] = 0x03;
        tune(f);
        auto single = g;
        single.segments = 1;
        CHECK(!ethernet_lro_reconstruct(f.data(), uint16_t(f.size()), single, out));
        auto tunnel = g;
        tunnel.tunnelled = true;
        CHECK(!ethernet_lro_reconstruct(f.data(), uint16_t(f.size()), tunnel, out));
        auto nocsum = g;
        nocsum.checksum_ok = false;
        CHECK(!ethernet_lro_reconstruct(f.data(), uint16_t(f.size()), nocsum, out));
    }
    puts("PASS LRO general field: ECN, ECE/CWR and timestamps accepted with no "
         "selector and first-segment bytes preserved; IPv6 and selector-based "
         "refusals hold; segment, tunnel and checksum guards unchanged");
}

int main() {
    round_trips();
    golden_vector();
    build_refusals();
    check_refusals();
    parsing();
    flow_hash_stability();
    flow_hash_refusals();
    flow_hash_distribution();
    flow_hash_direction();
    lro_reconstruct_ipv4();
    lro_reconstruct_ipv6();
    lro_checksum_sanity();
    lro_refusals();
    lro_experimental_field();
    lro_symbol_binding();
    lro_raw_lookup_guards();
    lro_general_field();
    if (failures) {
        fprintf(stderr, "%d Ethernet test-frame check(s) failed\n", failures);
        return 1;
    }
    puts("PASS Ethernet test frames: round trips, fixed vector, every-region damage, length and run binding");
    return 0;
}
