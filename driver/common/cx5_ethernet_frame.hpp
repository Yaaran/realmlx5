// SPDX-License-Identifier: Apache-2.0
// Original project implementation; hardware references are in PROVENANCE.md.
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace cx5 {
// Numbered test frames for the staged packet-path checks. A sender and a
// receiver built from this module agree on every byte, so a frame that passes
// proves delivery, the run and sequence fields, the complete length and the
// payload pattern. The pattern is bound to the run, the sequence and the
// length, so a relabelled or shortened frame fails even when its length field
// is rewritten to match.
//
// The EtherType is IEEE local experimental use, so no IP stack claims these
// frames. Whether they stay on one segment is a property of the switch, VLAN
// and driver steering, not of the EtherType: run them on the fabric segment.
constexpr uint16_t ethernet_test_ethertype = 0x88b5;
constexpr size_t ethernet_test_header_bytes = 24; // dst, src, type, run, sequence, length
constexpr uint16_t ethernet_test_min_frame = 60;  // without FCS
constexpr uint16_t ethernet_test_max_frame = 14 + 9000;

struct EthernetTestFrame {
    uint32_t run = 0;
    uint32_t sequence = 0;
    uint16_t bytes = 0; // complete frame length, header included, without FCS
};

// Ordinary Ethernet frames share the same wire limits as the diagnostic
// frames: no FCS, 14-byte L2 header, and the jumbo payload of the port.
constexpr uint16_t ethernet_l2_header_bytes = 14;
constexpr uint16_t ethernet_min_wire_frame = 60;
constexpr uint16_t ethernet_max_wire_frame = 9014;

// One bit per offload the stack may request. A request the encoder cannot
// describe exactly is refused rather than posted with an undefined state.
enum : uint16_t {
    ethernet_tx_csum_l3 = 1u << 0, // complete the IPv4 header checksum
    ethernet_tx_csum_l4 = 1u << 1, // complete the TCP or UDP checksum
    ethernet_tx_lso = 1u << 2,     // segment the payload into `mss` pieces
    // Never from the stack: marks a staged slot that holds, in place of a
    // frame, an EthernetTxReference to one whose payload stays where it is.
    ethernet_tx_by_reference = 1u << 15,
};

// What the stack asked the hardware to complete for one frame. Every field is
// zero for an ordinary frame: the driver posts exactly the bytes the caller
// supplied and the hardware neither rewrites a checksum nor segments anything.
//
// `start`, `offset`, `l2`, `l3` and `l4` are frame offsets and header lengths
// in bytes. The stack API reports only which checksums are unfinished, never
// where they are, so ethernet_tx_metadata_prepare() derives the offsets from
// the frame itself and refuses anything it cannot describe exactly.
struct EthernetTxMetadata {
    uint16_t flags = 0;
    uint16_t start = 0;  // first L3 byte; equals l2
    uint16_t offset = 0; // checksum field inside the L4 header
    uint8_t l2 = 0;
    uint8_t l3 = 0;
    uint8_t l4 = 0;
    // The packet family and protocol, checked against whatever the stack
    // named in its request: a named value that disagrees with the frame is a
    // refusal, so a UDP request can never be applied to a TCP frame.
    uint8_t family = 0;   // 4 or 6
    uint8_t protocol = 0; // 6 (TCP) or 17 (UDP)
    // Bytes the L4 checksum covers: the UDP length field for UDP (trailing
    // padding excluded), the IP payload for TCP.
    uint16_t l4_length = 0;
    uint16_t mss = 0; // TCP segment payload size for LSO; zero when not segmenting
    // Set when the stack's own flags contradict each other. The frame is
    // dropped, never sent with a checksum the stack believed was finished.
    bool invalid = false;
    bool requested() const {
        return invalid || (flags & (ethernet_tx_csum_l3 | ethernet_tx_csum_l4 | ethernet_tx_lso)) != 0;
    }
};

// Derives the header offsets a checksum request needs and checks that the
// request matches the frame: the Ethernet type must be IPv4 or IPv6, L3 and
// L4 must be unfragmented TCP or UDP, and the declared flags must be possible
// for that protocol. Header fields that are already final are left alone;
// only the offsets are filled in. Returns false for a frame the hardware
// cannot describe, including extension-header IPv6, IP fragments and a
// non-TCP/UDP protocol carrying an L4 request. `metadata` is written only on
// success, so a refused call never leaves a half-filled request.
bool ethernet_tx_metadata_prepare(const uint8_t *frame, uint16_t bytes, EthernetTxMetadata &metadata);

// One complete L2 frame supplied by the caller, which may live in a chain
// (an mbuf chain, for example). `read` copies exactly `length` bytes from the
// requested offset and returns the number copied. The interface keeps the
// flattening policy free of BSD types so it can be exercised offline.
// `metadata` travels with the frame through the FIFO; it is default zero.
// A run of a frame's bytes where the stack left them: an address the card
// can read and a length.
struct EthernetTxPiece {
    uint64_t dma = 0;
    uint32_t bytes = 0;
};
struct EthernetFrameSource {
    void *context = nullptr;
    size_t (*read)(void *context, uint64_t offset, uint8_t *destination, size_t length) = nullptr;
    uint32_t length = 0;
    EthernetTxMetadata metadata{};
    // For a send that does not copy the payload; all three or none.
    // `pieces` says where part of the frame lies (0: it cannot). `keep`
    // tells the owner of the frame that the sender now holds it: the owner
    // must not release it, and the sender releases `cookie` once the card
    // has sent the frame.
    size_t (*pieces)(void *context, uint64_t offset, uint32_t length, EthernetTxPiece *out, size_t capacity) = nullptr;
    void (*keep)(void *context) = nullptr;
    void *cookie = nullptr;
};
// A frame the system's VLAN interface tagged is that much longer when sent.
constexpr uint32_t ethernet_vlan_tag_bytes = 4;
// Whether a frame longer than `maximum` is one that carries a VLAN tag, asks
// for no segmentation and is longer by no more than the tag.
inline bool ethernet_frame_vlan_fits(const EthernetFrameSource &frame, uint32_t maximum) {
    uint8_t l2[14];
    return !(frame.metadata.flags & ethernet_tx_lso) && frame.length <= maximum + ethernet_vlan_tag_bytes &&
           frame.read && frame.read(frame.context, 0, l2, sizeof l2) == sizeof l2 && l2[12] == 0x81 && l2[13] == 0x00;
}

enum class EthernetFrameResult : uint8_t {
    ok,
    empty,       // no bytes at all
    short_frame, // shorter than an L2 header
    long_frame,  // beyond the caller's storage or the port maximum
    read_failed  // the source could not produce the declared bytes
};

// Flattens one frame into `frame`, pads frames shorter than 60 bytes with
// zeros up to the Ethernet minimum (as a NIC or a minimum-size ARP sender
// would), and reports the resulting length. Nothing is read for a frame that
// is refused, so a refused call never touches the source.
EthernetFrameResult ethernet_flatten_frame(uint8_t *frame, size_t capacity, const EthernetFrameSource &source,
                                           uint16_t &bytes);
// The same flattening for one segmented-send superpacket, bounded by the
// 64 KiB ceiling instead of the port's jumbo frame. Padding, refusal and
// read-exactly-once behaviour are identical.
EthernetFrameResult ethernet_flatten_superpacket(uint8_t *frame, size_t capacity, const EthernetFrameSource &source,
                                                 uint16_t &bytes);

bool ethernet_broadcast_address(const uint8_t mac[6]);
bool ethernet_multicast_address(const uint8_t mac[6]);
bool ethernet_ipv6_multicast_address(const uint8_t mac[6]);
// 01:00:5e:xx:xx:xx, the IPv4 multicast family. Steering admits only the
// groups a socket joined, so the data path admits the family and lets BSD
// filter it; a unicast address this port does not own stays rejected.
bool ethernet_ipv4_multicast_address(const uint8_t mac[6]);
// 01:80:c2:00:00:02, where link aggregation control (LACP) and the other
// slow protocols are sent. A member of an aggregate has to receive it; it
// is admitted like a group the interface joined, for its own type only.
bool ethernet_slow_protocols_address(const uint8_t mac[6]);

// The isolated LRO experiment merges exactly one IPv4 TCP flow. All four
// selectors are required together; a zero field means "not configured" and
// leaves merging off. The structure exists in every build so the queue API is
// stable; only an experimental build can act on it.
struct EthernetLroFlow {
    uint32_t local_ipv4 = 0, peer_ipv4 = 0;
    uint16_t local_port = 0, peer_port = 0;
    bool complete() const { return local_ipv4 && peer_ipv4 && local_port && peer_port; }
    // No tuple field at all. Used by software general mode, which must reject
    // any partial selector as well as a complete five-tuple.
    bool empty() const { return !local_ipv4 && !peer_ipv4 && !local_port && !peer_port; }
};

// A weak import that never resolved is bound to the kernel's
// gOSKextUnresolved data symbol, which is non-null. Availability therefore
// requires both pointers to be present and neither to be that sentinel.
// (The kext uses OSKextSymbolIsResolved() from <libkern/OSKextLib.h> for the
// same check; this pure form is what the offline tests pin.)
inline bool ethernet_lro_symbols_usable(uintptr_t setter, uintptr_t getter, uintptr_t unresolved) {
    return setter && getter && (!unresolved || (setter != unresolved && getter != unresolved));
}

// Exact-build raw lookup used only by the lab override. The unexported LRO
// KPIs sit a fixed distance below the exported mbuf_set_csum_performed in the
// same __TEXT_EXEC region. These helpers only compute and verify; they never
// call. A prologue mismatch means a different build and must fail closed.
inline bool ethernet_lro_raw_sites(uintptr_t anchor, uintptr_t set_delta, uintptr_t get_delta, uintptr_t &setter,
                                   uintptr_t &getter) {
    if (!anchor || anchor <= set_delta || anchor <= get_delta) return false;
    setter = anchor - set_delta;
    getter = anchor - get_delta;
    // Both must remain inside a small window below the anchor.
    return anchor - setter < 0x1000 && anchor - getter < 0x1000;
}
inline bool ethernet_lro_prologue_matches(const uint8_t *at, const uint8_t expected[16]) {
    return at && expected && memcmp(at, expected, 16) == 0;
}

// The aggregate fields a completion reports for a merged frame.
struct EthernetLroFields {
    uint8_t segments = 0; // wire segments merged; 0 or 1 is not an aggregate
    bool psh = false;     // PSH of the last merged segment
    uint8_t min_ttl = 0;
    uint16_t window = 0;
    uint32_t ack = 0;
    bool tunnelled = false;
    // The hardware validated the merged payload's TCP checksum. An aggregate
    // is never delivered without it.
    bool checksum_ok = false;
    // CQE L4 header type: 3 = TCP ACK without data, 4 = TCP ACK with data.
    // Anything else is not an aggregate this driver understands.
    uint8_t l4_type = 0;
    // Experimental builds accept ECN and timestamp semantics provisionally, so
    // the CE/PSH experiment can run on a normal host configuration. Shipped
    // builds always leave this false.
    bool experimental = false;
    // General IPv4-TCP mode: accept ECN/timestamp aggregates without a
    // five-tuple selector. First-segment ECN/TS semantics; the owner accepts
    // the unproven later-CE case.
    bool general = false;
    // The driver merged the segments itself after comparing every header field
    // that must not change, including the traffic class and the TCP options.
    // Only then may an IPv6 aggregate be rebuilt in general mode.
    bool software = false;
    // When experimental, the aggregate is delivered only if its own five-tuple
    // matches this selector. The queue-wide flag alone is not proof that the
    // frame belongs to the isolated flow.
    EthernetLroFlow expected{};
};

// Rewrites an aggregate's headers so the stack sees one coherent TCP segment:
// the IP total length (IPv4) or payload length (IPv6), the TTL/hop limit, the
// TCP ACK, window and PSH, and then both the IPv4 header checksum and the TCP
// checksum over the merged payload. The pseudo-header carries the aggregate's
// own length, so the first segment's checksum cannot be reused. Returns false, leaving
// the frame untouched, for anything the merge path must not have produced:
// fewer than two segments, a tunnelled frame, a non-TCP protocol, a fragment,
// or headers that do not fit.
bool ethernet_lro_reconstruct(uint8_t *frame, uint16_t bytes, const EthernetLroFields &fields, uint16_t &payload_bytes);

// A stable hash of a frame's TCP/UDP 5-tuple, for choosing a transmit queue.
// The same flow always hashes the same, so its segments keep one queue; a
// frame without a complete unfragmented TCP/UDP tuple returns 0, which the
// caller keeps on queue 0. The hash is over the wire bytes only: no state, no
// key rotation, so a flow does not migrate between queues.
// `total_bytes` is the frame's real length when only a header prefix has been
// copied; declared IP lengths are checked against it, while the reads stay
// inside `bytes`. Zero means the same as `bytes`.
uint32_t ethernet_flow_hash(const uint8_t *frame, uint16_t bytes, uint32_t total_bytes = 0);

// Data-path destination admission: the port's own unicast address, the
// broadcast address, an IPv4/IPv6 multicast address or the slow-protocols
// address. The steering rules are
// the real admission gate; this check only rejects frames the port did not
// claim, so any multicast address that reaches the queue was already admitted.
// It never authorizes a destination the diagnostic test-frame rule refuses.
bool ethernet_data_destination(const uint8_t destination[6], const uint8_t port[6]);
// A frame of the slow protocols (LACP) whose source is the address the port
// uses or the one it was made with: the port's own, come back to it. A
// member of an aggregate that hears itself takes itself for its partner.
// Only these are judged: what else of its own a port has always been given
// back, the system has always coped with.
inline bool ethernet_own_source(const uint8_t *frame, const uint8_t current[6], const uint8_t made[6]) {
    return frame && ethernet_slow_protocols_address(frame) &&
           ((current && !__builtin_memcmp(frame + 6, current, 6)) || (made && !__builtin_memcmp(frame + 6, made, 6)));
}

enum class EthernetProtocol : uint8_t { other, arp, ipv4, ipv6 };
EthernetProtocol ethernet_protocol(const uint8_t *frame, uint16_t bytes);
// The EtherType as a host-order value, or 0 when the frame is too short.
uint16_t ethernet_ethertype(const uint8_t *frame, uint16_t bytes);

// 33:33:ff:xx:xx:xx for the low three bytes of an IPv6 address.
void ethernet_solicited_node_mac(const uint8_t low[3], uint8_t mac[6]);

// True for a nonzero unicast address, the only destination and source a test
// frame accepts.
bool ethernet_test_address_valid(const uint8_t mac[6]);

// Fills a complete frame of `bytes` (60..9014, header included, no FCS):
// destination, source, EtherType, run, sequence, the frame's own length, then a
// pattern through the final byte, including padding. The source may equal the
// destination for a local check. Writes nothing unless the whole frame fits.
bool build_ethernet_test_frame(uint8_t *wire, size_t capacity, const uint8_t destination[6], const uint8_t source[6],
                               uint32_t run, uint32_t sequence, uint16_t bytes);

// Verifies a complete received frame: exact length, EtherType, addresses, run,
// sequence, declared length and every pattern byte. Any truncation, extension,
// reordering or flipped bit fails. Reads exactly `bytes` bytes.
bool check_ethernet_test_frame(const uint8_t *wire, size_t bytes, const uint8_t destination[6], const uint8_t source[6],
                               uint32_t run, uint32_t sequence);

// Reads the header fields of a frame that is at least the header long,
// whatever its contents, so a receiver can classify and report it. Returns
// false only when the buffer is too short to contain a header.
bool parse_ethernet_test_frame(const uint8_t *wire, size_t bytes, EthernetTestFrame &frame);
} // namespace cx5
