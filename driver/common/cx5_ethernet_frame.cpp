// SPDX-License-Identifier: Apache-2.0
// Ethernet frames as bytes: the validation test frame and its pattern, the
// header fields and checksums transmit offload needs, multicast and reserved
// addresses, and the flow hash. No kernel or card state; declared in
// cx5_ethernet_frame.hpp.
#include "cx5_ethernet_frame.hpp"
#include <string.h>

namespace cx5 {
namespace {
void put16(uint8_t *wire, uint16_t value) {
    wire[0] = uint8_t(value >> 8);
    wire[1] = uint8_t(value);
}
uint16_t get16(const uint8_t *wire) {
    return uint16_t((uint16_t(wire[0]) << 8) | wire[1]);
}
void put32(uint8_t *wire, uint32_t value) {
    wire[0] = uint8_t(value >> 24);
    wire[1] = uint8_t(value >> 16);
    wire[2] = uint8_t(value >> 8);
    wire[3] = uint8_t(value);
}
uint32_t get32(const uint8_t *wire) {
    return (uint32_t(wire[0]) << 24) | (uint32_t(wire[1]) << 16) | (uint32_t(wire[2]) << 8) | wire[3];
}
// Each field passes through a nonlinear avalanche before mixing, so equal
// sums do not collide: (run=7, sequence=11) and (run=8, sequence=10) must not
// produce the same pattern at the same length.
// SplitMix64's finalizer spreads every input bit; mixing three fields into
// 64 bits makes an accidental or searched identity collision infeasible at
// this scale. This is an integrity check for test frames, not authentication.
uint64_t avalanche64(uint64_t value) {
    value ^= value >> 30;
    value *= 0xbf58476d1ce4e5b9ull;
    value ^= value >> 27;
    value *= 0x94d049bb133111ebull;
    value ^= value >> 31;
    return value;
}
uint64_t pattern_seed(uint32_t run, uint32_t sequence, uint16_t bytes) {
    const uint64_t seed =
        avalanche64(uint64_t(run) * 0x9e3779b97f4a7c15ull + uint64_t(sequence) * 0xd6e8feb86659fd93ull +
                    uint64_t(bytes) * 0xc2b2ae3d27d4eb4full);
    return seed ? seed : 0x165667b19e3779f9ull;
}
uint8_t pattern_byte(uint64_t &state) {
    state ^= state >> 12;
    state ^= state << 25;
    state ^= state >> 27;
    return uint8_t((state * 2685821657736338717ull) >> 56);
}
} // namespace

bool ethernet_test_address_valid(const uint8_t mac[6]) {
    if (!mac) return false;
    bool nonzero = false;
    for (unsigned index = 0; index < 6; ++index)
        nonzero |= mac[index] != 0;
    return nonzero && !(mac[0] & 1);
}

bool build_ethernet_test_frame(uint8_t *wire, size_t capacity, const uint8_t destination[6], const uint8_t source[6],
                               uint32_t run, uint32_t sequence, uint16_t bytes) {
    if (!wire || !ethernet_test_address_valid(destination) || !ethernet_test_address_valid(source) ||
        bytes < ethernet_test_min_frame || bytes > ethernet_test_max_frame || capacity < bytes)
        return false;
    memcpy(wire, destination, 6);
    memcpy(wire + 6, source, 6);
    put16(wire + 12, ethernet_test_ethertype);
    put32(wire + 14, run);
    put32(wire + 18, sequence);
    put16(wire + 22, bytes);
    uint64_t state = pattern_seed(run, sequence, bytes);
    for (size_t index = ethernet_test_header_bytes; index < bytes; ++index)
        wire[index] = pattern_byte(state);
    return true;
}

bool check_ethernet_test_frame(const uint8_t *wire, size_t bytes, const uint8_t destination[6], const uint8_t source[6],
                               uint32_t run, uint32_t sequence) {
    if (!wire || !ethernet_test_address_valid(destination) || !ethernet_test_address_valid(source) ||
        bytes < ethernet_test_min_frame || bytes > ethernet_test_max_frame)
        return false;
    if (get16(wire + 12) != ethernet_test_ethertype) return false;
    // The frame states its own length, so a truncated or extended frame fails
    // here even when every remaining byte still matches the pattern.
    if (get16(wire + 22) != bytes) return false;
    if (memcmp(wire, destination, 6) || memcmp(wire + 6, source, 6)) return false;
    if (get32(wire + 14) != run || get32(wire + 18) != sequence) return false;
    uint64_t state = pattern_seed(run, sequence, uint16_t(bytes));
    for (size_t index = ethernet_test_header_bytes; index < bytes; ++index)
        if (wire[index] != pattern_byte(state)) return false;
    return true;
}

bool parse_ethernet_test_frame(const uint8_t *wire, size_t bytes, EthernetTestFrame &frame) {
    if (!wire || bytes < ethernet_test_header_bytes) return false;
    frame.run = get32(wire + 14);
    frame.sequence = get32(wire + 18);
    frame.bytes = get16(wire + 22);
    return true;
}

namespace {
EthernetFrameResult flatten_bounded(uint8_t *frame, size_t capacity, const EthernetFrameSource &source, uint16_t &bytes,
                                    uint32_t limit) {
    bytes = 0;
    if (source.length == 0) return EthernetFrameResult::empty;
    if (source.length < ethernet_l2_header_bytes) return EthernetFrameResult::short_frame;
    if (source.length > limit || source.length > capacity) return EthernetFrameResult::long_frame;
    if (!frame || !source.read) return EthernetFrameResult::read_failed;
    if (source.read(source.context, 0, frame, source.length) != source.length) return EthernetFrameResult::read_failed;
    if (source.length < ethernet_min_wire_frame) {
        // A minimum-size Ethernet frame without FCS: ARP is the common case.
        if (capacity < ethernet_min_wire_frame) return EthernetFrameResult::long_frame;
        memset(frame + source.length, 0, ethernet_min_wire_frame - source.length);
        bytes = ethernet_min_wire_frame;
    } else {
        bytes = uint16_t(source.length);
    }
    return EthernetFrameResult::ok;
}
} // namespace

EthernetFrameResult ethernet_flatten_frame(uint8_t *frame, size_t capacity, const EthernetFrameSource &source,
                                           uint16_t &bytes) {
    return flatten_bounded(frame, capacity, source, bytes, ethernet_max_wire_frame);
}

EthernetFrameResult ethernet_flatten_superpacket(uint8_t *frame, size_t capacity, const EthernetFrameSource &source,
                                                 uint16_t &bytes) {
    // One segmented-send superpacket: the stack hands down the whole TCP
    // payload with one header, so the bound is the documented 64 KiB ceiling.
    return flatten_bounded(frame, capacity, source, bytes, 65535);
}

bool ethernet_tx_metadata_prepare(const uint8_t *frame, uint16_t bytes, EthernetTxMetadata &metadata) {
    // Only the three defined requests exist. An unknown bit is a caller bug,
    // not something to pass to hardware.
    if (!frame || metadata.invalid) return false;
    if (metadata.flags & ~uint16_t(ethernet_tx_csum_l3 | ethernet_tx_csum_l4 | ethernet_tx_lso)) return false;
    const bool wants_l3 = (metadata.flags & ethernet_tx_csum_l3) != 0;
    const bool wants_l4 = (metadata.flags & ethernet_tx_csum_l4) != 0;
    const bool wants_lso = (metadata.flags & ethernet_tx_lso) != 0;
    // LSO is a TCP-only transformation and is meaningless without a segment
    // size. A segment size without the flag describes nothing at all.
    if (wants_lso != (metadata.mss != 0)) return false;
    // An L4 completion is only requested for a protocol the stack identified:
    // the name is what lets a TCP request on a UDP frame be caught instead of
    // silently completing the wrong field.
    if (wants_l4 && (!metadata.family || !metadata.protocol)) return false;
    // Segmentation rewrites a TCP sequence space and completes every segment's
    // checksum; without the L4 request the segments would leave with checksums
    // the sender believes are finished.
    if (wants_lso && !wants_l4) return false;
    if (bytes < ethernet_l2_header_bytes + 20) return false;

    // A frame the system's VLAN interface tagged: the same requests, with
    // everything after the addresses one tag further in. The device finds
    // the headers behind the tag itself.
    uint16_t ethertype = get16(frame + 12);
    uint16_t l2 = ethernet_l2_header_bytes;
    if (ethertype == 0x8100) {
        if (bytes < ethernet_l2_header_bytes + ethernet_vlan_tag_bytes + 20) return false;
        ethertype = get16(frame + 16);
        l2 = uint16_t(ethernet_l2_header_bytes + ethernet_vlan_tag_bytes);
    }
    uint16_t l3 = 0;
    uint16_t l4 = 0;
    uint16_t l4_length = 0;
    uint8_t family = 0;
    uint8_t protocol = 0;
    bool fragment = false;
    if (ethertype == 0x0800) {
        if (bytes < l2 + 20) return false;
        const uint8_t version_ihl = frame[l2];
        if ((version_ihl >> 4) != 4) return false;
        l3 = uint16_t(version_ihl & 0x0f) * 4;
        if (l3 < 20 || uint32_t(l2) + l3 > bytes) return false;
        // A fragmented datagram has no complete L4 header in this frame, so
        // only the header checksum can be completed: XNU keeps an IPv4 header
        // request on software-generated fragments. Anything else would need
        // the datagram the fragment belongs to.
        fragment = (get16(frame + l2 + 6) & 0x3fff) != 0;
        if (fragment && (wants_l4 || wants_lso)) return false;
        protocol = frame[l2 + 9];
        // The total length bounds both the payload and the UDP length field:
        // anything past it is link padding, not part of the checksum.
        const uint16_t total = get16(frame + l2 + 2);
        if (total < l3 || uint32_t(l2) + total > bytes) return false;
        l4_length = uint16_t(total - l3);
        family = 4;
    } else if (ethertype == 0x86dd) {
        if (bytes < l2 + 40) return false;
        if ((frame[l2] >> 4) != 6) return false;
        l3 = 40;
        // Extension headers move L4 somewhere this encoder does not describe;
        // refuse rather than guess an offset.
        const uint8_t next = frame[l2 + 6];
        if (next == 0 || next == 43 || next == 44 || next == 51 || next == 60 || next == 135 || next == 139 ||
            next == 140)
            return false;
        protocol = next;
        const uint16_t payload = get16(frame + l2 + 4);
        // A zero payload length with IPv6 means a jumbogram, whose length
        // lives elsewhere; that shape is not described here.
        if (!payload || uint32_t(l2) + l3 + payload > bytes) return false;
        l4_length = payload;
        family = 6;
        // IPv6 carries no L3 checksum, so the request cannot be honored.
        if (wants_l3) return false;
    } else {
        // ARP or a local experimental type: no checksum to complete.
        if (wants_l3 || wants_l4 || wants_lso) return false;
        if (metadata.family || metadata.protocol) return false;
        metadata.start = l2;
        metadata.offset = 0;
        metadata.l2 = uint8_t(l2);
        metadata.l3 = metadata.l4 = 0;
        metadata.l4_length = 0;
        return true;
    }
    // The stack's own naming (when it supplied one) has to agree with the
    // frame, or the request describes a different packet.
    if (metadata.family && metadata.family != family) return false;
    if (metadata.protocol && metadata.protocol != protocol) return false;
    if (fragment) {
        // Only the IP header of this fragment exists, so only its checksum can
        // be completed. The L4 fields stay zero: there is no L4 header here.
        metadata.start = l2;
        metadata.offset = 0;
        metadata.l2 = uint8_t(l2);
        metadata.l3 = uint8_t(l3);
        metadata.l4 = 0;
        metadata.family = family;
        metadata.protocol = protocol;
        metadata.l4_length = 0;
        return true;
    }
    const bool tcp = protocol == 6;
    const bool udp = protocol == 17;
    if (!tcp && !udp) {
        // A header checksum with no L4 request is the only shape a non-TCP/UDP
        // protocol can carry.
        if (wants_l4 || wants_lso) return false;
        l4 = 0;
        l4_length = 0;
        metadata.start = l2;
        metadata.offset = 0;
        metadata.l2 = uint8_t(l2);
        metadata.l3 = uint8_t(l3);
        metadata.l4 = 0;
        metadata.family = family;
        metadata.protocol = protocol;
        metadata.l4_length = 0;
        return true;
    }
    // Segmentation rewrites a TCP sequence space; it has no meaning on UDP.
    if (wants_lso && !tcp) return false;
    const uint32_t l4_start = uint32_t(l2) + l3;
    if (tcp) {
        if (l4_length < 20) return false;
        l4 = uint16_t(frame[l4_start + 12] >> 4) * 4;
        if (l4 < 20 || l4 > l4_length) return false;
    } else {
        if (l4_length < 8) return false;
        const uint16_t udp_length = get16(frame + l4_start + 4);
        if (udp_length < 8 || udp_length > l4_length) return false;
        l4 = 8;
        l4_length = udp_length;
    }
    if (l3 > 255) return false; // header lengths are uint8_t fields
    metadata.start = l2;
    metadata.l2 = uint8_t(l2);
    metadata.l3 = uint8_t(l3);
    metadata.l4 = uint8_t(l4);
    // TCP's checksum field is 16 bytes into the TCP header, UDP's is 6.
    metadata.offset = uint16_t(l2 + l3 + (tcp ? 16 : 6));
    metadata.family = family;
    metadata.protocol = protocol;
    metadata.l4_length = l4_length;
    return true;
}

bool ethernet_broadcast_address(const uint8_t mac[6]) {
    if (!mac) return false;
    for (unsigned index = 0; index < 6; ++index)
        if (mac[index] != 0xff) return false;
    return true;
}

bool ethernet_multicast_address(const uint8_t mac[6]) {
    return mac && (mac[0] & 1);
}

bool ethernet_ipv6_multicast_address(const uint8_t mac[6]) {
    return mac && mac[0] == 0x33 && mac[1] == 0x33;
}

bool ethernet_ipv4_multicast_address(const uint8_t mac[6]) {
    // 01:00:5e plus the low 23 bits of the group address; the high bit of the
    // fourth byte is never set, so 01:00:5e:80:.. is not a valid IPv4 group
    // and must not be admitted here.
    return mac && mac[0] == 0x01 && mac[1] == 0x00 && mac[2] == 0x5e && (mac[3] & 0x80) == 0;
}

namespace {
uint16_t ipv4_header_checksum(const uint8_t *header, size_t bytes) {
    uint32_t sum = 0;
    for (size_t index = 0; index + 1 < bytes; index += 2)
        sum += (uint32_t(header[index]) << 8) | header[index + 1];
    if (bytes & 1) sum += uint32_t(header[bytes - 1]) << 8;
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return uint16_t(~sum);
}
} // namespace

bool ethernet_lro_reconstruct(uint8_t *frame, uint16_t bytes, const EthernetLroFields &fields,
                              uint16_t &payload_bytes) {
    payload_bytes = 0;
    // Only a hardware-validated TCP ACK aggregate is understood. Anything
    // else is refused rather than delivered with guessed semantics.
    if (!frame || bytes < ethernet_l2_header_bytes || fields.segments < 2 || fields.tunnelled || !fields.checksum_ok ||
        (fields.l4_type != 3 && fields.l4_type != 4))
        return false;
    const uint16_t ethertype = ethernet_ethertype(frame, bytes);
    uint8_t *l3 = frame + ethernet_l2_header_bytes;
    const size_t l3_bytes = size_t(bytes) - ethernet_l2_header_bytes;
    size_t l3_header = 0, tcp_at = 0;
    bool ipv6 = false;
    if (ethertype == 0x0800) {
        if (l3_bytes < 20 || (l3[0] >> 4) != 4) return false;
        l3_header = size_t(l3[0] & 0x0f) * 4;
        if (l3_header < 20 || l3_header > l3_bytes) return false;
        const uint16_t frag = uint16_t((l3[6] << 8) | l3[7]);
        if (frag & 0x3fff) return false; // fragments are never merged
        if (l3[9] != 6) return false;
        if (!fields.experimental && !fields.general && (l3[1] & 0x03)) return false; // ECN
        tcp_at = l3_header;
    } else if (ethertype == 0x86dd) {
        if (l3_bytes < 40 || (l3[0] >> 4) != 6) return false;
        if (l3[6] != 6) return false; // extension headers are unsupported
        // The experiment selector and hardware general merging are IPv4-only,
        // so an IPv6 aggregate takes the relaxed path only when the driver
        // merged it.
        const bool relaxed = fields.general && fields.software;
        if (fields.experimental || (fields.general && !relaxed)) return false;
        if (!relaxed && ((l3[0] & 0x0c) || (l3[1] & 0x03))) return false;
        ipv6 = true;
        l3_header = 40;
        tcp_at = 40;
    } else {
        return false;
    }
    if (tcp_at + 20 > l3_bytes) return false;
    uint8_t *tcp = l3 + tcp_at;
    const size_t tcp_header = size_t(tcp[12] >> 4) * 4;
    if (tcp_header < 20 || tcp_at + tcp_header > l3_bytes) return false;
    const size_t payload = l3_bytes - tcp_at - tcp_header;
    if (!payload) return false;
    if (fields.experimental) {
        // Prove the aggregate is the configured flow. The queue-wide flag is
        // not enough: a multicast destination or any other five-tuple must be
        // refused rather than delivered under relaxed ECN/timestamp semantics.
        if (!fields.expected.complete() || (frame[0] & 1)) return false;
        const uint32_t src = uint32_t(l3[12]) << 24 | uint32_t(l3[13]) << 16 | uint32_t(l3[14]) << 8 | l3[15];
        const uint32_t dst = uint32_t(l3[16]) << 24 | uint32_t(l3[17]) << 16 | uint32_t(l3[18]) << 8 | l3[19];
        const uint16_t sport = uint16_t((tcp[0] << 8) | tcp[1]);
        const uint16_t dport = uint16_t((tcp[2] << 8) | tcp[3]);
        if (src != fields.expected.peer_ipv4 || dst != fields.expected.local_ipv4 ||
            sport != fields.expected.peer_port || dport != fields.expected.local_port)
            return false;
    }
    // ECN and TCP timestamp semantics differ per segment and are not yet
    // validated, so an aggregate that carries them is refused.
    if (!fields.experimental && !fields.general && (tcp[13] & 0xc0)) return false; // ECE / CWR
    for (size_t at = 20; at < tcp_header;) {
        const uint8_t kind = tcp[at];
        if (kind == 0) break;
        if (kind == 1) {
            ++at;
            continue;
        }
        if (at + 1 >= tcp_header) return false;
        const uint8_t length = tcp[at + 1];
        if (length < 2 || at + length > tcp_header) return false;
        if (kind == 8 && !fields.experimental && !fields.general) return false; // timestamps
        at += length;
    }
    // Lengths and TTL. The IPv4 header checksum covers the TTL, so it is
    // recomputed after the fields are written.
    if (!ipv6) {
        l3[2] = uint8_t(l3_bytes >> 8);
        l3[3] = uint8_t(l3_bytes & 0xff);
        l3[8] = fields.min_ttl;
        l3[10] = 0;
        l3[11] = 0;
        const uint16_t check = ipv4_header_checksum(l3, l3_header);
        l3[10] = uint8_t(check >> 8);
        l3[11] = uint8_t(check & 0xff);
    } else {
        const size_t declared = l3_bytes - 40;
        l3[4] = uint8_t(declared >> 8);
        l3[5] = uint8_t(declared & 0xff);
        l3[7] = fields.min_ttl;
    }
    // TCP state from the last merged segment: ACK, window, PSH. The hardware
    // only merges ACK-carrying segments, so the ACK flag is set as well.
    tcp[8] = uint8_t(fields.ack >> 24);
    tcp[9] = uint8_t(fields.ack >> 16);
    tcp[10] = uint8_t(fields.ack >> 8);
    tcp[11] = uint8_t(fields.ack);
    tcp[13] = uint8_t(tcp[13] | 0x10); // ACK
    tcp[14] = uint8_t(fields.window >> 8);
    tcp[15] = uint8_t(fields.window);
    if (fields.psh)
        tcp[13] = uint8_t(tcp[13] | 0x08);
    else
        tcp[13] = uint8_t(tcp[13] & ~0x08);
    // The TCP checksum covers a pseudo-header whose length is the aggregate's
    // own L4 length, so it must be recomputed over the whole merged segment.
    const size_t tcp_bytes = l3_bytes - tcp_at;
    uint32_t sum = 0;
    if (!ipv6) {
        sum += uint32_t(l3[12] << 8 | l3[13]) + uint32_t(l3[14] << 8 | l3[15]);
        sum += uint32_t(l3[16] << 8 | l3[17]) + uint32_t(l3[18] << 8 | l3[19]);
    } else {
        for (size_t at = 8; at < 40; at += 2)
            sum += uint32_t(l3[at] << 8 | l3[at + 1]);
    }
    sum += 6u; // TCP
    sum += uint32_t(tcp_bytes);
    tcp[16] = tcp[17] = 0;
    for (size_t at = 0; at + 1 < tcp_bytes; at += 2)
        sum += uint32_t(tcp[at] << 8 | tcp[at + 1]);
    if (tcp_bytes & 1) sum += uint32_t(tcp[tcp_bytes - 1]) << 8;
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    const uint16_t tcp_check = uint16_t(~sum);
    tcp[16] = uint8_t(tcp_check >> 8);
    tcp[17] = uint8_t(tcp_check & 0xff);
    payload_bytes = uint16_t(payload);
    return true;
}

namespace {
// FNV-1a over the tuple bytes: deterministic across builds and cheap enough
// for the transmit path.
uint32_t flow_mix(uint32_t hash, const uint8_t *bytes, size_t count) {
    for (size_t index = 0; index < count; ++index) {
        hash ^= bytes[index];
        hash *= 16777619u;
    }
    return hash;
}
} // namespace

uint32_t ethernet_flow_hash(const uint8_t *frame, uint16_t bytes, uint32_t total_bytes) {
    if (!frame || bytes < ethernet_l2_header_bytes) return 0;
    const size_t frame_bytes = total_bytes ? size_t(total_bytes) : size_t(bytes);
    const uint16_t ethertype = ethernet_ethertype(frame, bytes);
    const uint8_t *l3 = frame + ethernet_l2_header_bytes;
    const size_t l3_bytes = size_t(bytes) - ethernet_l2_header_bytes;
    uint32_t hash = 2166136261u;
    size_t header = 0;
    uint8_t protocol = 0;
    size_t address_bytes = 0;
    if (ethertype == 0x0800 && l3_bytes >= 20) {
        header = size_t(l3[0] & 0x0f) * 4;
        if ((l3[0] >> 4) != 4 || header < 20 || header > l3_bytes) return 0;
        // The declared total length must cover the header and ports and must
        // not claim bytes the frame does not have; trailing padding is fine.
        const size_t declared = (size_t(l3[2]) << 8) | l3[3];
        if (declared < header + 4 || declared > frame_bytes - ethernet_l2_header_bytes) return 0;
        protocol = l3[9];
        address_bytes = 8; // source and destination
        hash = flow_mix(hash, l3 + 12, address_bytes);
    } else if (ethertype == 0x86dd && l3_bytes >= 40) {
        header = 40;
        if ((l3[0] >> 4) != 6) return 0;
        const size_t declared = 40 + ((size_t(l3[4]) << 8) | l3[5]);
        if (declared < 44 || declared > frame_bytes - ethernet_l2_header_bytes) return 0;
        protocol = l3[6];
        address_bytes = 32;
        hash = flow_mix(hash, l3 + 8, address_bytes);
    } else {
        return 0;
    }
    (void)address_bytes;
    if (protocol != 6 && protocol != 17) return 0;
    // IPv4 fragments carry no complete L4 header after the first one; only an
    // unfragmented frame may be hashed by ports.
    if (ethertype == 0x0800) {
        const uint16_t frag = uint16_t((l3[6] << 8) | l3[7]);
        if (frag & 0x3fff) return 0;
    }
    if (header + 4 > l3_bytes) return 0;
    hash = flow_mix(hash, l3 + header, 4); // source and destination ports
    hash ^= protocol;
    // Avalanche before the caller takes `% queues`: the raw FNV low bit is
    // weak, and a two-queue split reads exactly that bit.
    hash ^= hash >> 16;
    hash *= 0x7feb352du;
    hash ^= hash >> 15;
    hash *= 0x846ca68bu;
    hash ^= hash >> 16;
    return hash ? hash : 1; // 0 means "no tuple" to the caller
}

bool ethernet_slow_protocols_address(const uint8_t mac[6]) {
    static const uint8_t slow[6] = {0x01, 0x80, 0xc2, 0x00, 0x00, 0x02};
    return mac && !memcmp(mac, slow, 6);
}

bool ethernet_data_destination(const uint8_t destination[6], const uint8_t port[6]) {
    if (!destination || !port) return false;
    if (!memcmp(destination, port, 6)) return true;
    if (ethernet_broadcast_address(destination)) return true;
    // IPv6 groups are 33:33:xx:xx:xx:xx and IPv4 groups 01:00:5e:xx:xx:xx.
    // Steering admits only the groups the interface joined; this check admits
    // the families and lets the stack filter members. A unicast address this
    // port does not own stays rejected, which is the steering signal.
    return ethernet_ipv6_multicast_address(destination) || ethernet_ipv4_multicast_address(destination) ||
           ethernet_slow_protocols_address(destination);
}

uint16_t ethernet_ethertype(const uint8_t *frame, uint16_t bytes) {
    if (!frame || bytes < ethernet_l2_header_bytes) return 0;
    return get16(frame + 12);
}

EthernetProtocol ethernet_protocol(const uint8_t *frame, uint16_t bytes) {
    switch (ethernet_ethertype(frame, bytes)) {
    case 0x0806: return EthernetProtocol::arp;
    case 0x0800: return EthernetProtocol::ipv4;
    case 0x86dd: return EthernetProtocol::ipv6;
    default: return EthernetProtocol::other;
    }
}

void ethernet_solicited_node_mac(const uint8_t low[3], uint8_t mac[6]) {
    if (!low || !mac) return;
    mac[0] = 0x33;
    mac[1] = 0x33;
    mac[2] = 0xff;
    mac[3] = low[0];
    mac[4] = low[1];
    mac[5] = low[2];
}
} // namespace cx5
