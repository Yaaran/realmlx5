// Transmit offload metadata and the send WQE it produces. The checksum bits
// are the reference values for this driver's Ethernet segment: an ordinary
// frame must still produce exactly the bytes it produced before the field
// existed, and a completed checksum is a single byte's flag.
#include "cx5_ethernet_frame.hpp"
#include "cx5_ethernet_queue.hpp"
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

const uint8_t local[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01};
const uint8_t peer[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x02};

// A complete IPv4 frame of `heading` header words and `payload` bytes. The
// payload length field is the sum of the L4 header and the payload, as a real
// sender writes it; `fragment` sets the fragment-offset field.
uint16_t build_ipv4(uint8_t *frame, uint8_t protocol, uint8_t heading, uint16_t payload, uint16_t fragment = 0,
                    int total_override = -1) {
    const uint16_t l3 = uint16_t(heading) * 4;
    const uint16_t total = uint16_t(l3 + payload);
    memset(frame, 0, 2048);
    memcpy(frame, peer, 6);
    memcpy(frame + 6, local, 6);
    frame[12] = 0x08;
    frame[13] = 0x00;
    frame[14] = uint8_t(0x40 | heading);
    frame[16] = uint8_t(total >> 8);
    frame[17] = uint8_t(total);
    frame[20] = uint8_t(fragment >> 8);
    frame[21] = uint8_t(fragment);
    frame[23] = protocol;
    uint8_t *l4 = frame + 14 + l3;
    if (protocol == 6) l4[12] = 0x50; // data offset: five words
    if (protocol == 17) {
        l4[4] = uint8_t(payload >> 8);
        l4[5] = uint8_t(payload);
    }
    for (unsigned index = 0; index < payload; ++index)
        l4[20 + index] = uint8_t(index * 7 + 3);
    if (total_override >= 0) {
        frame[16] = uint8_t(uint16_t(total_override) >> 8);
        frame[17] = uint8_t(total_override);
    }
    return uint16_t(14 + total);
}

uint16_t build_ipv6(uint8_t *frame, uint8_t next, uint16_t payload) {
    memset(frame, 0, 2048);
    memcpy(frame, peer, 6);
    memcpy(frame + 6, local, 6);
    frame[12] = 0x86;
    frame[13] = 0xdd;
    frame[14] = 0x60;
    frame[18] = uint8_t(payload >> 8);
    frame[19] = uint8_t(payload);
    frame[20] = next;
    uint8_t *l4 = frame + 54;
    if (next == 6) l4[12] = 0x50;
    if (next == 17) {
        l4[4] = uint8_t(payload >> 8);
        l4[5] = uint8_t(payload);
    }
    return uint16_t(54 + payload);
}

EthernetTxMetadata l4_request(uint8_t family, uint8_t protocol) {
    EthernetTxMetadata metadata;
    metadata.flags = ethernet_tx_csum_l4;
    metadata.family = family;
    metadata.protocol = protocol;
    return metadata;
}

// The exact send WQE of an ordinary frame. Every byte is listed so a change in
// the control, Ethernet or data segment cannot pass unnoticed.
void golden_wqe() {
    uint8_t frame[2048];
    const uint16_t bytes = build_ipv4(frame, 6, 5, 40);
    uint8_t wqe[ethernet_wqe_bytes] = {};
    CHECK(encode_send_frame(wqe, 7, 3, 0x1234, 0x1000, frame, bytes));
    const uint8_t expected[ethernet_wqe_bytes] = {
        0x00, 0x00, 0x03, 0x0a, 0x00, 0x00, 0x07, 0x04, // wqe index, SEND, sqn, ds=4
        0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, // completion requested
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // no checksum flags
        0x00, 0x00, 0x00, 0x00, 0x00, 0x0e, 0x02, 0x00, // inline header 14 bytes
        0x00, 0x00, 0x00, 0x02, 0x02, 0x00, 0x00, 0x00, // destination, source
        0x00, 0x01, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, // source tail, IPv4 type
        0x00, 0x00, 0x00, 0x3c, 0x00, 0x00, 0x12, 0x34, // data length, lkey
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, // data DMA
    };
    CHECK(!memcmp(wqe, expected, ethernet_wqe_bytes));
    uint8_t offload[ethernet_wqe_bytes] = {};
    CHECK(encode_send_frame_offload(offload, 7, 3, 0x1234, 0x1000, EthernetTxMetadata{}, frame, bytes));
    CHECK(!memcmp(offload, wqe, ethernet_wqe_bytes));
}

// A checksum request touches the flag byte and nothing else.
void checksum_bits() {
    uint8_t frame[2048];
    const uint16_t bytes = build_ipv4(frame, 6, 5, 100);
    uint8_t plain[ethernet_wqe_bytes] = {}, wqe[ethernet_wqe_bytes] = {};
    CHECK(encode_send_frame(plain, 9, 4, 0x2222, 0x2000, frame, bytes));
    EthernetTxMetadata l3;
    l3.flags = ethernet_tx_csum_l3;
    CHECK(encode_send_frame_offload(wqe, 9, 4, 0x2222, 0x2000, l3, frame, bytes));
    CHECK(wqe[20] == 0x40);
    EthernetTxMetadata l4 = l4_request(4, 6);
    CHECK(encode_send_frame_offload(wqe, 9, 4, 0x2222, 0x2000, l4, frame, bytes));
    CHECK(wqe[20] == 0x80);
    EthernetTxMetadata both = l4_request(4, 6);
    both.flags |= ethernet_tx_csum_l3;
    CHECK(encode_send_frame_offload(wqe, 9, 4, 0x2222, 0x2000, both, frame, bytes));
    CHECK(wqe[20] == 0xc0);
    for (unsigned index = 0; index < ethernet_wqe_bytes; ++index)
        if (index != 20) CHECK(wqe[index] == plain[index]);
}

// The offsets are derived from the frame, including header options and the
// UDP length field, which excludes link padding.
void offsets() {
    uint8_t frame[2048];
    EthernetTxMetadata tcp = l4_request(4, 6);
    uint16_t bytes = build_ipv4(frame, 6, 5, 100);
    CHECK(ethernet_tx_metadata_prepare(frame, bytes, tcp));
    CHECK(tcp.l3 == 20 && tcp.l4 == 20 && tcp.start == 14 && tcp.offset == 50);
    CHECK(tcp.l4_length == 100 && tcp.family == 4 && tcp.protocol == 6);

    EthernetTxMetadata options = l4_request(4, 6);
    bytes = build_ipv4(frame, 6, 6, 100);
    CHECK(ethernet_tx_metadata_prepare(frame, bytes, options));
    CHECK(options.l3 == 24 && options.offset == 54 && options.l4_length == 100);

    // 42 bytes is padded to 60 on the wire; the UDP length stays 8, so the
    // padding is never summed into the checksum.
    EthernetTxMetadata udp = l4_request(4, 17);
    uint8_t short_frame[2048];
    const uint16_t built = build_ipv4(short_frame, 17, 5, 8);
    memset(short_frame + built, 0, 60 - built);
    CHECK(ethernet_tx_metadata_prepare(short_frame, 60, udp));
    CHECK(udp.l4 == 8 && udp.offset == 40 && udp.l4_length == 8);

    EthernetTxMetadata tcp6 = l4_request(6, 6);
    bytes = build_ipv6(frame, 6, 60);
    CHECK(ethernet_tx_metadata_prepare(frame, bytes, tcp6));
    CHECK(tcp6.l3 == 40 && tcp6.offset == 70 && tcp6.l4_length == 60 && tcp6.family == 6);
    EthernetTxMetadata udp6 = l4_request(6, 17);
    bytes = build_ipv6(frame, 17, 60);
    CHECK(ethernet_tx_metadata_prepare(frame, bytes, udp6));
    CHECK(udp6.l4 == 8 && udp6.offset == 60 && udp6.l4_length == 60);
}

// Every shape the encoder cannot describe is refused, and a refused call
// leaves the metadata untouched.
void refusals() {
    uint8_t frame[2048];
    uint16_t bytes = build_ipv4(frame, 6, 5, 100);

    EthernetTxMetadata unnamed = l4_request(4, 6);
    unnamed.family = unnamed.protocol = 0;
    CHECK(!ethernet_tx_metadata_prepare(frame, bytes, unnamed));

    EthernetTxMetadata wrong_protocol = l4_request(4, 17); // frame is TCP
    CHECK(!ethernet_tx_metadata_prepare(frame, bytes, wrong_protocol));
    EthernetTxMetadata wrong_version = l4_request(6, 6);
    CHECK(!ethernet_tx_metadata_prepare(frame, bytes, wrong_version));

    EthernetTxMetadata invalid;
    invalid.invalid = true;
    CHECK(!ethernet_tx_metadata_prepare(frame, bytes, invalid));
    uint8_t wqe[ethernet_wqe_bytes];
    CHECK(!encode_send_frame_offload(wqe, 7, 3, 0x1234, 0x1000, invalid, frame, bytes));

    EthernetTxMetadata unknown;
    unknown.flags = 0x4000;
    CHECK(!ethernet_tx_metadata_prepare(frame, bytes, unknown));

    // Fragments: only the IPv4 header can be completed.
    uint8_t fragment_frame[2048];
    const uint16_t fragment_bytes = build_ipv4(fragment_frame, 6, 5, 40, 0x0020);
    EthernetTxMetadata header_only;
    header_only.flags = ethernet_tx_csum_l3;
    CHECK(ethernet_tx_metadata_prepare(fragment_frame, fragment_bytes, header_only));
    CHECK(header_only.l4 == 0 && header_only.l4_length == 0 && header_only.l3 == 20);
    EthernetTxMetadata l4_on_fragment = l4_request(4, 6);
    CHECK(!ethernet_tx_metadata_prepare(fragment_frame, fragment_bytes, l4_on_fragment));

    // Lengths outside the frame are refused rather than described.
    EthernetTxMetadata too_long = l4_request(4, 6);
    uint8_t overrun[2048];
    const uint16_t overrun_bytes = build_ipv4(overrun, 6, 5, 40, 0, 600);
    CHECK(!ethernet_tx_metadata_prepare(overrun, overrun_bytes, too_long));
    EthernetTxMetadata zero_total = l4_request(4, 6);
    const uint16_t zero_bytes = build_ipv4(overrun, 6, 5, 40, 0, 0);
    CHECK(!ethernet_tx_metadata_prepare(overrun, zero_bytes, zero_total));

    // IPv6 extension headers and an IPv6 L3 request have no description here.
    uint8_t v6[2048];
    const uint16_t extension_bytes = build_ipv6(v6, 60, 60);
    EthernetTxMetadata extension = l4_request(6, 6);
    CHECK(!ethernet_tx_metadata_prepare(v6, extension_bytes, extension));
    const uint16_t v6_bytes = build_ipv6(v6, 6, 60);
    EthernetTxMetadata v6_l3;
    v6_l3.flags = ethernet_tx_csum_l3;
    CHECK(!ethernet_tx_metadata_prepare(v6, v6_bytes, v6_l3));

    // ICMP with only a header request is describable; with an L4 request it is
    // not. A protocol with no L4 header must not be treated as UDP.
    uint8_t icmp[2048];
    const uint16_t icmp_bytes = build_ipv4(icmp, 1, 5, 8);
    EthernetTxMetadata icmp_l3;
    icmp_l3.flags = ethernet_tx_csum_l3;
    CHECK(ethernet_tx_metadata_prepare(icmp, icmp_bytes, icmp_l3));
    CHECK(icmp_l3.l4 == 0 && icmp_l3.offset == 0);
    EthernetTxMetadata icmp_l4 = l4_request(4, 6);
    CHECK(!ethernet_tx_metadata_prepare(icmp, icmp_bytes, icmp_l4));

    // Segmentation needs a TCP frame, an MSS and the per-segment L4
    // completion; the SEND encoder refuses it because LSO has its own element.
    EthernetTxMetadata lso;
    lso.flags = ethernet_tx_lso | ethernet_tx_csum_l4;
    lso.mss = 1460;
    lso.family = 4;
    lso.protocol = 6;
    CHECK(ethernet_tx_metadata_prepare(frame, bytes, lso));
    EthernetTxMetadata lso_no_l4;
    lso_no_l4.flags = ethernet_tx_lso;
    lso_no_l4.mss = 1460;
    lso_no_l4.family = 4;
    lso_no_l4.protocol = 6;
    CHECK(!ethernet_tx_metadata_prepare(frame, bytes, lso_no_l4));
    CHECK(!encode_send_frame_offload(wqe, 7, 3, 0x1234, 0x1000, lso, frame, bytes));
    EthernetTxMetadata no_mss;
    no_mss.flags = ethernet_tx_lso;
    CHECK(!ethernet_tx_metadata_prepare(frame, bytes, no_mss));
    EthernetTxMetadata mss_only;
    mss_only.mss = 1460;
    CHECK(!ethernet_tx_metadata_prepare(frame, bytes, mss_only));
    uint8_t udp_frame[2048];
    const uint16_t udp_bytes = build_ipv4(udp_frame, 17, 5, 100);
    EthernetTxMetadata lso_udp = l4_request(4, 17);
    lso_udp.flags |= ethernet_tx_lso;
    lso_udp.mss = 1460;
    CHECK(!ethernet_tx_metadata_prepare(udp_frame, udp_bytes, lso_udp));
}

// A segmentation-sized TCP frame: IPv4 or IPv6, a five-word TCP header and
// `data` bytes of segment data, with the lengths a real sender writes. The
// caller's buffer must hold 14 + 60 + 20 + data bytes.
uint16_t build_lso_frame(uint8_t *frame, bool ipv6, uint16_t data) {
    memset(frame, 0, 14 + 60 + 20 + data);
    memcpy(frame, peer, 6);
    memcpy(frame + 6, local, 6);
    const uint16_t l3 = ipv6 ? 40 : 20;
    const uint16_t payload = uint16_t(20 + data); // TCP header plus segment data
    if (ipv6) {
        frame[12] = 0x86;
        frame[13] = 0xdd;
        frame[14] = 0x60;
        frame[18] = uint8_t(payload >> 8);
        frame[19] = uint8_t(payload);
        frame[20] = 6;
    } else {
        frame[12] = 0x08;
        frame[13] = 0x00;
        frame[14] = 0x45;
        frame[16] = uint8_t((l3 + payload) >> 8);
        frame[17] = uint8_t(l3 + payload);
        frame[23] = 6;
    }
    uint8_t *l4 = frame + 14 + l3;
    l4[12] = 0x50; // data offset: five words
    for (unsigned index = 0; index < data; ++index)
        l4[20 + index] = uint8_t(index * 7 + 3);
    return uint16_t(14 + l3 + payload);
}

// A consistent segmentation request survives prepare: the checksum geometry
// is filled exactly as for a plain checksum request, and the segment size is
// kept for the encoder that will one day use it. 8 KB of TCP data, MSS 1460.
void lso_metadata() {
    static uint8_t frame[9216];
    const uint16_t bytes = build_lso_frame(frame, false, 8138);
    CHECK(bytes == 8192);
    EthernetTxMetadata v4 = l4_request(4, 6);
    v4.flags |= ethernet_tx_lso;
    v4.mss = 1460;
    CHECK(ethernet_tx_metadata_prepare(frame, bytes, v4));
    CHECK(v4.flags == (ethernet_tx_csum_l4 | ethernet_tx_lso) && v4.mss == 1460);
    CHECK(v4.l3 == 20 && v4.l4 == 20 && v4.start == 14 && v4.offset == 50);
    CHECK(v4.l4_length == 8158); // the whole IP payload, TCP header included
    CHECK(v4.family == 4 && v4.protocol == 6 && !v4.invalid);

    const uint16_t v6_bytes = build_lso_frame(frame, true, 8138);
    CHECK(v6_bytes == 8212);
    EthernetTxMetadata v6 = l4_request(6, 6);
    v6.flags |= ethernet_tx_lso;
    v6.mss = 1460;
    CHECK(ethernet_tx_metadata_prepare(frame, v6_bytes, v6));
    CHECK(v6.flags == (ethernet_tx_csum_l4 | ethernet_tx_lso) && v6.mss == 1460);
    CHECK(v6.l3 == 40 && v6.l4 == 20 && v6.start == 14 && v6.offset == 70);
    CHECK(v6.l4_length == 8158 && v6.family == 6 && v6.protocol == 6);
}

// Today's contract for every remaining LSO shape. prepare() accepts a
// consistent request on any TCP frame, even one whose data is smaller than
// the segment size (a real segmentation encoder would send that as a single
// segment; that fallback is a later commit, so pin today's split). The
// encoder refuses every request and writes no WQE byte, so the frame is
// refused, never posted whole. Shapes the frame cannot describe never reach
// the encoder at all.
void lso_refusals() {
    static uint8_t frame[9216];
    uint8_t wqe[ethernet_wqe_bytes];
    uint8_t poison[ethernet_wqe_bytes];
    memset(poison, 0xa5, sizeof poison);
    const uint16_t bytes = build_lso_frame(frame, false, 8138);

    // LSO on UDP: no sequence space to rewrite.
    const uint16_t udp_bytes = build_ipv4(frame, 17, 5, 8158);
    EthernetTxMetadata udp = l4_request(4, 17);
    udp.flags |= ethernet_tx_lso;
    udp.mss = 1460;
    CHECK(!ethernet_tx_metadata_prepare(frame, udp_bytes, udp));

    // A segment size without the LSO flag describes nothing, and the flag
    // without a size (mss 0) cannot segment either; named or not is the same.
    build_lso_frame(frame, false, 8138);
    EthernetTxMetadata mss_only = l4_request(4, 6);
    mss_only.mss = 1460;
    CHECK(!ethernet_tx_metadata_prepare(frame, bytes, mss_only));
    EthernetTxMetadata bare_mss;
    bare_mss.mss = 1460;
    CHECK(!ethernet_tx_metadata_prepare(frame, bytes, bare_mss));
    EthernetTxMetadata no_mss = l4_request(4, 6);
    no_mss.flags |= ethernet_tx_lso;
    CHECK(!ethernet_tx_metadata_prepare(frame, bytes, no_mss));
    EthernetTxMetadata zero_mss;
    zero_mss.flags = ethernet_tx_lso;
    zero_mss.family = 4;
    zero_mss.protocol = 6;
    CHECK(!ethernet_tx_metadata_prepare(frame, bytes, zero_mss));

    // The translator's invalid report on an otherwise consistent request:
    // refused at prepare and at encode, and the WQE stays untouched.
    EthernetTxMetadata broken = l4_request(4, 6);
    broken.flags |= ethernet_tx_lso;
    broken.mss = 1460;
    broken.invalid = true;
    CHECK(broken.requested());
    CHECK(!ethernet_tx_metadata_prepare(frame, bytes, broken));
    memcpy(wqe, poison, sizeof wqe);
    CHECK(!encode_send_frame_offload(wqe, 7, 3, 0x1234, 0x1000, broken, frame, bytes));
    CHECK(!memcmp(wqe, poison, ethernet_wqe_bytes));

    // Payload smaller than the segment size: prepare still describes the
    // frame (today's contract), the encoder still refuses to post it.
    const uint16_t small = build_ipv4(frame, 6, 5, 40);
    EthernetTxMetadata single = l4_request(4, 6);
    single.flags |= ethernet_tx_lso;
    single.mss = 1460;
    CHECK(ethernet_tx_metadata_prepare(frame, small, single));
    CHECK(single.mss == 1460 && single.l4_length == 40);
    memcpy(wqe, poison, sizeof wqe);
    CHECK(!encode_send_frame_offload(wqe, 7, 3, 0x1234, 0x1000, single, frame, small));
    CHECK(!memcmp(wqe, poison, ethernet_wqe_bytes));
}

// The request belongs to a FIFO slot, never to the queue as a whole.
void fifo_metadata() {
    uint8_t frame[2048];
    const uint16_t bytes = build_ipv4(frame, 6, 5, 100);
    EthernetTxQueue queue;
    uint32_t index = 0;
    CHECK(queue.reserve(index));
    memcpy(queue.slot(index), frame, bytes);
    EthernetTxMetadata request = l4_request(4, 6);
    CHECK(ethernet_tx_metadata_prepare(queue.slot(index), bytes, request));
    CHECK(queue.publish(index, bytes, request));
    uint16_t length = 0;
    CHECK(queue.head(length) && length == bytes);
    CHECK(queue.head_metadata().flags == ethernet_tx_csum_l4);
    CHECK(queue.head_metadata().offset == 50);
    queue.pop();

    // A reused slot starts with no request.
    CHECK(queue.reserve(index));
    memcpy(queue.slot(index), frame, bytes);
    CHECK(queue.publish(index, bytes));
    CHECK(queue.head(length) && !queue.head_metadata().requested());
    queue.pop();

    // A cancelled reservation leaves nothing behind.
    CHECK(queue.reserve(index));
    queue.cancel(index);
    CHECK(queue.reserve(index));
    memcpy(queue.slot(index), frame, bytes);
    CHECK(queue.publish(index, bytes));
    CHECK(queue.head(length) && !queue.head_metadata().requested());
    queue.pop();

    // The single-call form validates, so an undescribed request is refused and
    // consumes no slot.
    struct Source {
        static size_t read(void *context, uint64_t offset, uint8_t *destination, size_t length) {
            const auto *frame = static_cast<const uint8_t *>(context);
            memcpy(destination, frame + offset, length);
            return length;
        }
    };
    EthernetFrameSource source{frame, Source::read, bytes};
    source.metadata = l4_request(4, 17); // frame is TCP
    CHECK(queue.push(source, length) == EthernetTxQueue::Result::refused);
    source.metadata = l4_request(4, 6);
    CHECK(queue.push(source, length) == EthernetTxQueue::Result::ok);
    CHECK(queue.head(length) && queue.head_metadata().flags == ethernet_tx_csum_l4);
    queue.clear();
}
} // namespace

int main() {
    golden_wqe();
    checksum_bits();
    offsets();
    refusals();
    lso_metadata();
    lso_refusals();
    fifo_metadata();
    if (failures) {
        fprintf(stderr, "%d transmit-offload check(s) failed\n", failures);
        return 1;
    }
    puts("PASS transmit offload: golden WQE, checksum flag bits, derived offsets, refusals, LSO prepare and encoder "
         "refusals, per-slot metadata");
    return 0;
}
