// SPDX-License-Identifier: Apache-2.0
// The RDMA data path's formats as plain values: scatter entries, send
// requests, a connection's parameters and completions.
#pragma once
#include "cx5_protocol.hpp"
namespace cx5 {
bool set_bits(uint8_t *wire, size_t bytes, size_t offset, unsigned width, uint64_t value);
uint64_t get_bits(const uint8_t *wire, size_t bytes, size_t offset, unsigned width);
bool create_mkey(uint8_t *wire, size_t capacity, uint32_t pd, uint8_t key, uint64_t virtual_base, uint64_t length,
                 const uint64_t *pages, size_t count);
// Access bits use the public verbs convention: local write=1, remote write=2,
// remote read=4, remote atomic=8; unsupported capabilities are rejected,
// never widened.
// log_page selects the MKey page size (12..30); every page address must be
// aligned to it and the list must cover the range exactly. relaxed_ordering
// sets the MKey's PCIe relaxed-ordering read and write bits (public NVIDIA
// MKC fields); the firmware refuses them when unsupported.
size_t create_user_mkey(uint8_t *wire, size_t capacity, uint32_t pd, uint8_t key, uint64_t virtual_base,
                        uint64_t length, const uint64_t *pages, size_t count, uint32_t access, unsigned log_page = 12,
                        bool relaxed_ordering = false);
// CREATE_MKEY for a memory window: a key that names no memory until a queue
// pair binds it to part of a region. Free, changeable by a bind request,
// indirect with room for one entry (the device counts in fours).
// `invalidate` lets the peer's SEND-with-invalidate release it (type 2).
size_t create_window_mkey(uint8_t *wire, size_t capacity, uint32_t pd, uint8_t key, bool invalidate);
// CREATE_MKEY for a key that names device addresses as they are (no
// translation table), over the whole address space, for local reading only:
// what a send uses to have the card read buffers it was not given in
// advance. Linux's mlx5e makes the same key for its send path, with local
// writing as well.
size_t create_physical_mkey(uint8_t *wire, size_t capacity, uint32_t pd, uint8_t key);
// One CREATE_MKEY carries at most this many translation entries.
constexpr size_t max_mkey_pages = (max_command_bytes - 0x110) / 8;
// A registration too long for the ordinary command goes as a long one. Two
// million entries is 32 GiB at the 16 KiB page size macOS guarantees.
constexpr size_t max_long_mkey_pages = size_t(1) << 21;
// A pinned range as the IOMMU maps it: `va` is the process address where the
// segment starts, `iova` its device address; consecutive segments abut in
// process space and each is a whole number of 4 KiB pages.
struct Segment {
    uint64_t va, iova, length;
};
// The largest page size (log2, 12..30) with which the range [start,start+length)
// can be described by at most `capacity` whole-page entries: segment starts
// after the first must be page aligned, each segment's device address must
// share the process address's offset within a page, and `alias` (the HCA
// virtual address the key is programmed with) must share `start`'s offset.
// Returns 0 when no page size fits.
unsigned choose_log_page(const Segment *segments, size_t count, uint64_t start, uint64_t length, uint64_t alias,
                         size_t capacity);
// Fills the entries for that page size; returns their number, or 0 if the
// segments cannot describe the range with it.
size_t page_list(const Segment *segments, size_t count, uint64_t start, uint64_t length, unsigned log_page,
                 uint64_t *pages, size_t capacity);
// One send request as the hardware sees it. Hardware opcodes: 0x08 WRITE,
// 0x09 WRITE with immediate, 0x0a SEND, 0x0b SEND with immediate, 0x10 READ.
// flags carry the public verbs bits fence (1), signalled (2) and solicited
// (4). Inline data replaces the scatter list and is
// only for userspace posting, where the bytes are in the posting process.
// Everything must fit one 64-byte WQEBB: ctrl (16) + rdma (16) + data.
struct SendSge {
    uint64_t address;
    uint32_t lkey, length;
};
struct SendRequest {
    uint8_t opcode = 0, flags = 0;
    uint32_t immediate = 0; // Raw network-order bits, copied unchanged.
    uint64_t remote = 0;
    uint32_t rkey = 0;
    SendSge sge[3]{};
    unsigned sge_count = 0;
    const uint8_t *inline_data = nullptr;
    unsigned inline_bytes = 0;
};
constexpr uint8_t wqe_write = 0x08, wqe_write_imm = 0x09, wqe_send = 0x0a, wqe_send_imm = 0x0b, wqe_read = 0x10;
constexpr unsigned max_send_sge = 3, max_rdma_sge = 2, max_inline_send = 44, max_inline_rdma = 28;
constexpr uint8_t send_flag_fence = 1, send_flag_signaled = 2, send_flag_solicited = 4, send_flag_inline = 8;
inline bool rdma_opcode(uint8_t opcode) {
    return opcode == wqe_write || opcode == wqe_write_imm || opcode == wqe_read;
}
inline bool immediate_opcode(uint8_t opcode) {
    return opcode == wqe_write_imm || opcode == wqe_send_imm;
}
// Whether a request can be encoded, and its total payload bytes. A request
// with no scatter entry and no inline bytes is valid and carries nothing.
bool request_check(const SendRequest &request, uint32_t &bytes);
// The payload bytes alone: 0 for a request that is empty or not encodable.
uint32_t request_bytes(const SendRequest &request);
// The key a receive entry carries when it describes no memory.
constexpr uint32_t invalid_lkey = 0x100;
bool encode_send_request(uint8_t *wire, size_t capacity, uint32_t qpn, uint16_t producer, const SendRequest &request);
// One-SGE convenience used by the original tests and the kernel wrapper.
bool encode_wqe(uint8_t *wire, size_t capacity, uint32_t qpn, uint16_t producer, uint8_t opcode, uint64_t local_address,
                uint32_t lkey, uint32_t length, uint64_t remote_address, uint32_t rkey);
struct RCConnection {
    uint32_t qpn, pd, cq, remote_qpn, send_psn, receive_psn;
    uint64_t doorbell;
    uint8_t remote_gid[16], remote_mac[6];
    // Defaults preserve the original, measured DriverKit connection profile.
    // Rights: remote write 2, remote read 4, remote atomic 8 (with the
    // atomic mode the device was found to offer).
    uint8_t access = 6, path_mtu = 3, min_rnr_timer = 12, atomic_mode = 0;
    // Connection-establishment options named for this transition (0: none).
    uint32_t ece = 0;
    uint8_t retry_count = 7, rnr_retry = 7, timeout = 14, hop_limit = 64;
    // Requester acknowledgement-request frequency (log2 packets); 8 is the
    // vendor default, 0 asks the responder to acknowledge every packet.
    uint8_t log_ack_req_freq = 8;
    // RoCE address table entry this connection sends from (0 is the default,
    // hardware-address GID).
    uint8_t source_index = 0;
    // The address handle's traffic class and 20-bit flow label, as the caller
    // gave them. On RoCE v2 the class's upper six bits are the IP DSCP, and
    // a flow label other than zero selects the UDP source port.
    uint8_t traffic_class = 0;
    uint32_t flow_label = 0;
    // RDMA reads that may be outstanding at once: inbound ones this queue
    // pair answers (max_dest_rd_atomic, programmed with RTR) and its own
    // (max_rd_atomic, programmed with RTS). The defaults are one each, which
    // leaves both queue pair context fields zero as they were.
    uint8_t responder_resources = 1, initiator_depth = 1;
    // The port of a link aggregate the queue pair sends on, 1 or 2
    // (lag_tx_port_affinity); 0 leaves the field empty, and is the only
    // value while the card's ports are not aggregated.
    uint8_t tx_port = 0;
};
// The queue pair context holds both read depths as a 3-bit log2. The
// responder's is rounded up, so the peer may always have outstanding what it
// was promised. The requester's is rounded down, so this side never has more
// outstanding than the peer granted. No inbound reads at all (0) is not a
// depth: the remote read right is withdrawn instead.
constexpr unsigned max_read_depth_log = 7;
inline unsigned read_responder_log(unsigned requested) {
    unsigned log = 0;
    while (log < max_read_depth_log && (1u << log) < requested)
        ++log;
    return log;
}
inline unsigned read_initiator_log(unsigned requested) {
    unsigned log = 0;
    while (log < max_read_depth_log && (2u << log) <= requested)
        ++log;
    return log;
}
// The UDP source port of a RoCE v2 connection: folded from the flow label as
// Linux folds it, or the queue pair's own number when no label was given.
inline uint16_t roce_udp_source_port(uint32_t flow_label, uint32_t qpn) {
    if (!flow_label) return uint16_t(0xc000 | (qpn & 0x3fff));
    return uint16_t(0xc000 | ((flow_label & 0x3fff) ^ ((flow_label & 0xfc000) >> 14)));
}
// An Ethernet rate as the InfiniBand width and speed codes a port reports
// (width 1X 1, 4X 2, 2X 16; speed SDR 1, DDR 2, FDR10 8, EDR 32, HDR 64,
// NDR 128), by the table Linux uses for RoCE ports. No known rate reports
// 1X SDR, as Linux does for a port without link.
inline void ethernet_rate_to_ib(uint32_t mbps, uint8_t &width, uint8_t &speed) {
    if (mbps <= 1000) {
        width = 1;
        speed = 1;
    } else if (mbps <= 10000) {
        width = 1;
        speed = 8;
    } else if (mbps <= 20000) {
        width = 2;
        speed = 2;
    } else if (mbps <= 25000) {
        width = 1;
        speed = 32;
    } else if (mbps <= 40000) {
        width = 2;
        speed = 8;
    } else if (mbps <= 50000) {
        width = 1;
        speed = 64;
    } else if (mbps <= 100000) {
        width = 2;
        speed = 32;
    } else if (mbps <= 200000) {
        width = 2;
        speed = 64;
    } else {
        width = 2;
        speed = 128;
    }
}
bool encode_rc_transition(uint8_t *wire, size_t capacity, uint16_t opcode, const RCConnection &connection);
struct Completion {
    uint32_t qpn, bytes;
    uint16_t wqe_counter;
    uint8_t opcode, syndrome, vendor_syndrome;
    uint32_t immediate; // Raw network-order bits of a received immediate.
};
enum class CQResult { empty, success, error, unsupported };
CQResult decode_cqe(const uint8_t *wire, uint32_t consumer, unsigned log_entries, Completion &out);
} // namespace cx5
