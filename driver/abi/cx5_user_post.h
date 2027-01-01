/* SPDX-License-Identifier: Apache-2.0 */
// Original userspace posting helpers for a user-posted QP whose work-queue
// page (receive queue, send queue, doorbell record) and whose context UAR
// page are mapped into the process. Byte layouts follow the public NVIDIA
// formats already used by the kernel encoder (driver/common/cx5_verbs.cpp), so the
// hardware sees identical WQEs whichever side wrote them.
#pragma once
#include <stdint.h>
#include <string.h>
#if !defined(KERNEL) && defined(__aarch64__) && defined(__ARM_NEON)
#include <arm_neon.h>
#endif

#define REALMLX5_QUEUE_PAGE_BYTES 16384u /* One host page: a UAR mapping. */
/* One queue pair's work-queue buffer: 2^log_rq receive entries of 16 bytes at
 * offset 0, then 2^log_sq send WQEBBs of 64 bytes, then the doorbell record
 * (RQ counter, SQ counter) on the next 4 KiB boundary, then the capability
 * block 4 KiB after that. The mapping covers whole 16 KiB host pages. At the
 * smallest size (log 5 each way) this is the original page: send queue at
 * 512, record at 4096, block at 8192. One slot per queue always stays free,
 * so a queue of 2^log slots takes 2^log-1 requests. */
#define REALMLX5_QUEUE_MIN_LOG 5u
#define REALMLX5_QUEUE_MAX_LOG 10u
/* A queue pair whose owner posts for itself has requests of several 64-byte
 * blocks: at least four (see realmlx5_request_blocks), more for more scatter
 * entries or more inline bytes. Every request is given room for the largest,
 * and the send queue holds that many blocks per request, up to
 * 2^REALMLX5_SQ_MAX_LOG blocks. A request takes only the blocks it fills. */
#define REALMLX5_SQ_MAX_LOG 15u
/* Such a queue pair's receive queue, and the requests it may ask to send:
 * an application with no shared queue (a datagram one) sizes its receive
 * queue as others size the shared one. */
#define REALMLX5_USER_QUEUE_MAX_LOG 13u
#define REALMLX5_USER_MAX_SGE 16u
#define REALMLX5_USER_MAX_INLINE 512u
struct realmlx5_queue_layout {
    uint32_t log_rq, log_sq, rq_mask, sq_mask, sq_offset, dbr_offset, info_offset, map_bytes;
    /* A receive entry is 1 << rq_shift bytes: 16 for each piece a receive
     * may name, rounded up to a power of two (rdma-core's mlx5_calc_rcv_wqe). */
    uint32_t rq_shift;
};
/* What the kernel can name to the device in one creation: the queues' 4 KiB pages. */
#define REALMLX5_QUEUE_MAX_PAGES 960u
#define REALMLX5_USER_MAX_RECV_SGE 16u
static inline int realmlx5_queue_layout_make_sge(struct realmlx5_queue_layout *l, unsigned log_rq, unsigned log_sq,
                                                 unsigned recv_sge) {
    /* log_rq 0: no receive queue (the queue pair takes its receives from a
     * shared one), and the send queue starts the buffer, where the hardware
     * looks for it. */
    if ((log_rq && log_rq < REALMLX5_QUEUE_MIN_LOG) || log_rq > REALMLX5_USER_QUEUE_MAX_LOG ||
        log_sq < REALMLX5_QUEUE_MIN_LOG || log_sq > REALMLX5_SQ_MAX_LOG)
        return 0;
    if (!recv_sge || recv_sge > REALMLX5_USER_MAX_RECV_SGE) return 0;
    unsigned shift = 4;
    while ((16u << (shift - 4)) < 16u * recv_sge)
        ++shift;
    l->log_rq = log_rq;
    l->log_sq = log_sq;
    l->rq_mask = log_rq ? (1u << log_rq) - 1u : 0;
    l->sq_mask = (1u << log_sq) - 1u;
    l->rq_shift = shift;
    l->sq_offset = log_rq ? 1u << (log_rq + shift) : 0;
    l->dbr_offset = (l->sq_offset + (64u << log_sq) + 4095u) & ~4095u;
    if (l->dbr_offset / 4096u > REALMLX5_QUEUE_MAX_PAGES) return 0;
    l->info_offset = l->dbr_offset + 4096u;
    l->map_bytes = (l->info_offset + 4096u + 16383u) & ~16383u;
    return 1;
}
static inline int realmlx5_queue_layout_make(struct realmlx5_queue_layout *l, unsigned log_rq, unsigned log_sq) {
    return realmlx5_queue_layout_make_sge(l, log_rq, log_sq, 1);
}
/* Pieces one receive entry holds. */
static inline unsigned realmlx5_recv_pieces(const struct realmlx5_queue_layout *l) {
    return 1u << (l->rq_shift - 4u);
}
/* Queue size for `requests` outstanding work requests, 0 when out of range. */
static inline unsigned realmlx5_queue_log_to(uint32_t requests, unsigned most) {
    if (!requests) return 0;
    for (unsigned log = REALMLX5_QUEUE_MIN_LOG; log <= most; ++log)
        if (requests <= (1u << log) - 1u) return log;
    return 0;
}
/* A queue pair's own receive queue. One the kernel posts to keeps an entry
 * free. One its owner posts to (`direct`) is the request rounded up to a
 * power of two, every entry usable and all of them reported, as rdma-core's
 * mlx5_calc_rq_size makes it: an application sizes its completion queue
 * from what it asked for and reads the queue's length from the queue. */
static inline unsigned realmlx5_rq_log(uint32_t requests, int direct) {
    if (!direct) return realmlx5_queue_log_to(requests, REALMLX5_QUEUE_MAX_LOG);
    if (!requests) return 0;
    for (unsigned log = REALMLX5_QUEUE_MIN_LOG; log <= REALMLX5_USER_QUEUE_MAX_LOG; ++log)
        if (requests <= (1u << log)) return log;
    return 0;
}
static inline uint32_t realmlx5_rq_requests(unsigned log, int direct) {
    return log ? (1u << log) - (direct ? 0u : 1u) : 0;
}
static inline unsigned realmlx5_queue_log(uint32_t requests) {
    if (!requests) return 0;
    for (unsigned log = REALMLX5_QUEUE_MIN_LOG; log <= REALMLX5_QUEUE_MAX_LOG; ++log)
        if (requests <= (1u << log) - 1u) return log;
    return 0;
}
/* Blocks one request needs when it may carry `sge` scatter entries or
 * `inline_bytes` inline: control and remote-address segments, then the larger
 * of the two. One block for up to two entries or 28 inline bytes. */
/* As rdma-core's mlx5 sizes a request (sq_overhead and mlx5_calc_send_wqe):
 * the largest fixed part any request of the queue pair may have, which is
 * that of a window bind (control 16, its control 48, the key's context 64
 * and 64 of entries: 192 bytes), then the scatter entries or the inline
 * bytes, whichever is more, to the next block. An application written for
 * Linux counts on this size: one that asks for a completion every so many
 * requests must be able to post that many. */
#define REALMLX5_REQUEST_OVERHEAD 192u
static inline unsigned realmlx5_request_blocks_over(unsigned sge, unsigned inline_bytes, unsigned transport) {
    unsigned data = sge * 16u;
    const unsigned in = inline_bytes ? (4u + inline_bytes + 15u) & ~15u : 0u;
    if (in > data) data = in;
    return (REALMLX5_REQUEST_OVERHEAD + transport + data + 63u) / 64u;
}
static inline unsigned realmlx5_request_blocks(unsigned sge, unsigned inline_bytes) {
    return realmlx5_request_blocks_over(sge, inline_bytes, 0u);
}
/* The same for an XRC initiator, whose every request also names the remote
 * receive queue in a segment of its own. */
static inline unsigned realmlx5_request_blocks_xrc(unsigned sge, unsigned inline_bytes) {
    return realmlx5_request_blocks_over(sge, inline_bytes, 16u);
}
/* An unreliable-datagram queue pair, as rdma-core sizes its requests: no
 * fixed part but the control segment (its requests are sends alone) and
 * the destination, the same 48 bytes a DC request carries. */
static inline unsigned realmlx5_request_blocks_ud(unsigned sge, unsigned inline_bytes) {
    unsigned data = sge * 16u;
    const unsigned in = inline_bytes ? (4u + inline_bytes + 15u) & ~15u : 0u;
    if (in > data) data = in;
    return (16u + 48u + data + 63u) / 64u;
}
/* And for a DC initiator, whose every request carries its destination: the
 * 48-byte address segment. */
#define REALMLX5_DC_ADDRESS_BYTES 48u
static inline unsigned realmlx5_request_blocks_dc(unsigned sge, unsigned inline_bytes) {
    return realmlx5_request_blocks_over(sge, inline_bytes, REALMLX5_DC_ADDRESS_BYTES);
}
/* Send queue size for `requests` requests of `blocks` blocks each; 0 when
 * out of range. `whole`: the queue its owner posts to itself, sized as
 * rdma-core's mlx5_calc_sq_size sizes one (the next power of two of
 * requests times blocks, every block of it usable). Otherwise the queue the
 * kernel posts to, which keeps one request's room free. */
static inline unsigned realmlx5_sq_log(uint32_t requests, unsigned blocks, int whole) {
    if (!requests || !blocks) return 0;
    const uint64_t slots = (uint64_t)requests * blocks;
    for (unsigned log = REALMLX5_QUEUE_MIN_LOG; log <= REALMLX5_SQ_MAX_LOG; ++log)
        if (slots <= (1u << log) - (whole ? 0u : blocks)) return log;
    return 0;
}
/* Requests a send queue of 2^log blocks takes. */
static inline uint32_t realmlx5_sq_requests(unsigned log, unsigned blocks, int whole) {
    return ((1u << log) - (whole ? 0u : blocks)) / blocks;
}
#define REALMLX5_UAR_DOORBELL 0x800u /* First BlueFlame register of a 4 KiB UAR. */
#define REALMLX5_WQE_WRITE 0x08u
#define REALMLX5_WQE_WRITE_IMM 0x09u
#define REALMLX5_WQE_SEND 0x0au
#define REALMLX5_WQE_SEND_IMM 0x0bu
#define REALMLX5_WQE_READ 0x10u
#define REALMLX5_WQE_ATOMIC_CS 0x11u  /* Eight-byte compare and swap at the peer. */
#define REALMLX5_WQE_ATOMIC_FA 0x12u  /* Eight-byte fetch and add at the peer. */
#define REALMLX5_WQE_SEND_INVAL 0x01u /* SEND that releases a window at the peer. */
#define REALMLX5_WQE_UMR 0x25u        /* Binds a memory window to part of a region. */
/* In a request and its record only (the hardware's opcode is the one above):
 * releases a window. */
#define REALMLX5_WQE_UMR_RELEASE 0x26u
/* Single-WQEBB limits shared with the kernel encoder (cx5_verbs.hpp). */
#define REALMLX5_MAX_SEND_SGE 3u
#define REALMLX5_MAX_RDMA_SGE 2u
#define REALMLX5_MAX_INLINE_SEND 44u
#define REALMLX5_MAX_INLINE_RDMA 28u
/* The key a data entry carries when it describes no memory. */
#define REALMLX5_INVALID_LKEY 0x100u
#define REALMLX5_SEND_FENCE 1u
#define REALMLX5_SEND_SIGNALED 2u
#define REALMLX5_SEND_SOLICITED 4u
#define REALMLX5_SEND_INLINE 8u
/* The request waits for reads still in flight: the one after a window changes. */
#define REALMLX5_SEND_SMALL_FENCE 16u
/* mmap page numbers shared with the kernel provider (16 KiB units). The
 * write-combined UAR page is the same firmware UAR mapped with the cache
 * attribute the kernel's own BlueFlame page uses; the kernel grants it only
 * when its personality allows userspace BlueFlame and its own BlueFlame
 * path is enabled on this HCA. A context maps one of the two, once. */
#define REALMLX5_UAR_PAGE_NUMBER (1ull << 32)
#define REALMLX5_UAR_WC_PAGE_NUMBER ((1ull << 32) + 1)
#define REALMLX5_QUEUE_PAGE_BASE (2ull << 32)
#define REALMLX5_SRQ_PAGE_BASE (3ull << 32) /* plus the shared receive queue's handle */
#define REALMLX5_CQ_OWN_PAGE_BASE                                                                                      \
    (4ull << 32) /* plus the completion queue's handle: writable, the queue becomes the process's */
/* Capability block the kernel writes into a user-posted QP's work-queue page
 * beyond everything the hardware reads (queues, doorbell record) and beyond
 * what a reset clears. Little-endian; the provider reads it after mapping. */
#define REALMLX5_INFO_MAGIC 0x4d434246u     /* "MCBF" */
#define REALMLX5_INFO_UAR_WRITE_COMBINED 1u /* This context's UAR page is write-combined. */
#define REALMLX5_INFO_KERNEL_BLUEFLAME 2u   /* The kernel's own posts use BlueFlame. */
#define REALMLX5_INFO_ECE 4u /* The device takes connection-establishment options; its answer at creation is at +28. */
#define REALMLX5_BF_BANKS 2u

static inline void realmlx5_put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}
static inline void realmlx5_put_be64(uint8_t *p, uint64_t v) {
    realmlx5_put_be32(p, (uint32_t)(v >> 32));
    realmlx5_put_be32(p + 4, (uint32_t)v);
}
/* A shared receive queue's buffer: 2^log entries of 32 bytes at offset 0 (a
 * 16-byte link whose bytes 2..3 name the next free entry, big endian, then
 * one 16-byte scatter entry), then the doorbell record (the count of
 * receives ever posted, big endian) on the next 4 KiB boundary. The mapping
 * covers whole 16 KiB host pages. Userspace owns the free list: `head` is
 * the entry the next receive is written to, `tail` the last entry of the
 * chain, and a completed entry is linked after `tail`. One entry always
 * stays free, so 2^log entries take 2^log-1 receives. */
#define REALMLX5_SRQ_MIN_LOG 5u
#define REALMLX5_SRQ_MAX_LOG 12u
#define REALMLX5_SRQ_ENTRY_BYTES 32u
static inline uint32_t realmlx5_srq_dbr_offset(unsigned log) {
    return ((REALMLX5_SRQ_ENTRY_BYTES << log) + 4095u) & ~4095u;
}
/* The kernel names the queue's form in the byte 16 after the doorbell record:
 * 0 the linked list described above, 1 a ring. A ring's entries have the same
 * 32 bytes but the hardware takes them in index order and ignores the links;
 * receive number n (counted from 0) is written to entry n mod 2^log, and a
 * completion names its receive number modulo 65536. */
#define REALMLX5_SRQ_FORM_LIST 0u
#define REALMLX5_SRQ_FORM_RING 1u
/* In the driver's part of a create request: the form the process needs. A
 * process that keeps the queue itself (mlx5dv_init_obj) asks for the list. */
#define REALMLX5_SRQ_CREATE_MAGIC 0x31515352u /* "RSQ1" */
struct realmlx5_srq_create {
    uint32_t magic, form;
};
static inline uint32_t realmlx5_srq_form_offset(unsigned log) {
    return realmlx5_srq_dbr_offset(log) + 16u;
}
static inline uint32_t realmlx5_srq_map_bytes(unsigned log) {
    return (realmlx5_srq_dbr_offset(log) + 4096u + 16383u) & ~16383u;
}
static inline unsigned realmlx5_srq_log(uint32_t requests) {
    if (!requests) return 0;
    for (unsigned log = REALMLX5_SRQ_MIN_LOG; log <= REALMLX5_SRQ_MAX_LOG; ++log)
        if (requests <= (1u << log) - 1u) return log;
    return 0;
}
/* Links every entry to the next; the queue starts with head 0 and tail 2^log-1. */
static inline void realmlx5_srq_init(uint8_t *buffer, unsigned log) {
    const uint32_t slots = 1u << log;
    for (uint32_t i = 0; i < slots; ++i) {
        uint8_t *e = buffer + (size_t)i * REALMLX5_SRQ_ENTRY_BYTES;
        const uint32_t next = (i + 1u) & (slots - 1u);
        memset(e, 0, REALMLX5_SRQ_ENTRY_BYTES);
        e[2] = (uint8_t)(next >> 8);
        e[3] = (uint8_t)next;
    }
}
static inline uint32_t realmlx5_srq_next(const uint8_t *buffer, uint32_t index) {
    const uint8_t *e = buffer + (size_t)index * REALMLX5_SRQ_ENTRY_BYTES;
    return ((uint32_t)e[2] << 8) | e[3];
}
/* Writes one receive into entry `index`; the link is left as it is. A length
 * of 0 is a receive with no buffer. */
static inline void realmlx5_srq_write(uint8_t *buffer, uint32_t index, uint64_t address, uint32_t length,
                                      uint32_t lkey) {
    uint8_t *e = buffer + (size_t)index * REALMLX5_SRQ_ENTRY_BYTES + 16;
    if (!length) {
        address = 0;
        lkey = REALMLX5_INVALID_LKEY;
    }
    realmlx5_put_be32(e, length);
    realmlx5_put_be32(e + 4, lkey);
    realmlx5_put_be64(e + 8, address);
}
/* Returns a completed entry to the free list after `tail`. */
static inline void realmlx5_srq_free(uint8_t *buffer, uint32_t tail, uint32_t index) {
    uint8_t *e = buffer + (size_t)tail * REALMLX5_SRQ_ENTRY_BYTES;
    e[2] = (uint8_t)(index >> 8);
    e[3] = (uint8_t)index;
}
static inline void realmlx5_put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}
static inline uint32_t realmlx5_get_le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

// One send request in the hardware's terms, byte for byte the kernel
// encoder's SendRequest (cx5_verbs.hpp): opcode, fence/solicited flags,
// immediate (raw network-order bits), RDMA target, up to three scatter
// entries or inline bytes that fit the single WQEBB.
struct realmlx5_send_sge {
    uint64_t address;
    uint32_t lkey, length;
};
struct realmlx5_send_request {
    uint8_t opcode, flags;
    uint32_t immediate;
    uint64_t remote;
    uint32_t rkey;
    /* An atomic request: what is swapped in or added, and for a compare and
     * swap what is compared. The one scatter entry takes the old value. */
    uint64_t atomic_swap_add, atomic_compare;
    struct realmlx5_send_sge sge[REALMLX5_USER_MAX_SGE];
    unsigned sge_count;
    const uint8_t *inline_data;
    unsigned inline_bytes;
    /* Blocks the queue pair gives each request: 0 means one. */
    unsigned blocks;
    /* A window request: the key the window has now (`rkey`), the low byte it
     * takes (`window_tag`), its kind (1 or 2), and for a bind the region's
     * key, the bound range and the rights (local write 1, remote write 2,
     * remote read 4). */
    uint8_t window_tag, window_kind;
    uint32_t window_access;
    uint32_t bound_key;
    uint64_t bound_address, bound_length;
    /* On an XRC initiator: every request names the receive queue at the peer. */
    uint8_t xrc;
    uint32_t xrc_queue;
    /* On a DC initiator: every request carries its destination, the 48
     * bytes of an address segment already in the device's layout (key,
     * target number, route). */
    const uint8_t *dc_address;
};
/* 16-byte segments a request spends on naming where it goes. */
static inline unsigned realmlx5_request_address_units(const struct realmlx5_send_request *r) {
    return r->dc_address ? REALMLX5_DC_ADDRESS_BYTES / 16u : r->xrc ? 1u : 0u;
}
static inline int realmlx5_window_opcode(uint8_t opcode) {
    return opcode == REALMLX5_WQE_UMR || opcode == REALMLX5_WQE_UMR_RELEASE;
}
static inline int realmlx5_atomic_opcode(uint8_t opcode) {
    return opcode == REALMLX5_WQE_ATOMIC_CS || opcode == REALMLX5_WQE_ATOMIC_FA;
}
/* 16-byte segments a request's data may fill. */
static inline unsigned realmlx5_request_room(const struct realmlx5_send_request *r, int rdma) {
    return (r->blocks ? r->blocks : 1u) * 4u - 1u - (unsigned)(rdma != 0) -
           (unsigned)realmlx5_atomic_opcode(r->opcode) - realmlx5_request_address_units(r);
}
/* The requests that name memory at the peer; an atomic one is among them. */
static inline int realmlx5_rdma_opcode(uint8_t opcode) {
    return opcode == REALMLX5_WQE_WRITE || opcode == REALMLX5_WQE_WRITE_IMM || opcode == REALMLX5_WQE_READ ||
           realmlx5_atomic_opcode(opcode);
}
// 1 with the total payload bytes of an encodable request, else 0 (same rules
// as the kernel). A request with no scatter entry and no inline bytes carries
// nothing: a zero-length SEND, or an RDMA request that touches no remote
// memory, whose key is then not looked at.
static inline int realmlx5_request_check(const struct realmlx5_send_request *r, uint32_t *bytes) {
    const int rdma = realmlx5_rdma_opcode(r->opcode);
    if (r->flags &
        ~(REALMLX5_SEND_FENCE | REALMLX5_SEND_SIGNALED | REALMLX5_SEND_SOLICITED | REALMLX5_SEND_SMALL_FENCE))
        return 0;
    if (r->xrc && (realmlx5_window_opcode(r->opcode) || r->xrc_queue > 0xffffffu || r->dc_address)) return 0;
    if (r->dc_address && realmlx5_window_opcode(r->opcode)) return 0;
    if (realmlx5_window_opcode(r->opcode)) {
        // A bind is three blocks, a release two; neither carries data. A
        // window entry reaches at most 2 GiB.
        const int bind = r->opcode == REALMLX5_WQE_UMR;
        if (r->sge_count || r->inline_data || r->inline_bytes || !r->rkey ||
            (r->window_kind != 1 && r->window_kind != 2) || (r->blocks ? r->blocks : 1u) < (bind ? 3u : 2u))
            return 0;
        if (bind && (!r->bound_key || !r->bound_length || r->bound_length > 0x80000000ull ||
                     r->bound_address > UINT64_MAX - r->bound_length || (r->window_access & ~7u)))
            return 0;
        *bytes = 0;
        return 1;
    }
    if (!rdma && r->opcode != REALMLX5_WQE_SEND && r->opcode != REALMLX5_WQE_SEND_IMM &&
        r->opcode != REALMLX5_WQE_SEND_INVAL)
        return 0;
    /* An atomic request: eight bytes at the peer, and one place of eight
     * bytes here for what was there. */
    if (realmlx5_atomic_opcode(r->opcode) &&
        (r->inline_data || r->inline_bytes || r->sge_count != 1 || r->sge[0].length != 8u || !r->rkey))
        return 0;
    const unsigned room = realmlx5_request_room(r, rdma);
    uint64_t total = 0;
    if (r->inline_data || r->inline_bytes) {
        if (!r->inline_data || r->sge_count || r->opcode == REALMLX5_WQE_READ) return 0;
        /* Never more than a request is ever granted, whatever room the queue pair's blocks leave. */
        if (r->inline_bytes < 1 || r->inline_bytes > room * 16u - 4u || r->inline_bytes > REALMLX5_USER_MAX_INLINE)
            return 0;
        total = r->inline_bytes;
    } else {
        if (r->sge_count > room || r->sge_count > REALMLX5_USER_MAX_SGE) return 0;
        for (unsigned i = 0; i < r->sge_count; ++i) {
            if (!r->sge[i].length || !r->sge[i].lkey || r->sge[i].address > UINT64_MAX - r->sge[i].length) return 0;
            total += r->sge[i].length;
        }
    }
    if (total > 0x7fffffffu || (rdma && total && (!r->rkey || r->remote > UINT64_MAX - total))) return 0;
    *bytes = (uint32_t)total;
    return 1;
}
// The payload bytes alone: 0 for a request that is empty or not encodable.
static inline uint32_t realmlx5_request_bytes(const struct realmlx5_send_request *r) {
    uint32_t bytes = 0;
    return realmlx5_request_check(r, &bytes) ? bytes : 0;
}
// Blocks the request takes in the send queue: 0 when it is not encodable.
static inline unsigned realmlx5_request_units(const struct realmlx5_send_request *r) {
    uint32_t total = 0;
    if (!realmlx5_request_check(r, &total)) return 0;
    if (r->opcode == REALMLX5_WQE_UMR) return 3u;
    if (r->opcode == REALMLX5_WQE_UMR_RELEASE) return 2u;
    const unsigned data = r->inline_data ? (4u + r->inline_bytes + 15u) / 16u : r->sge_count;
    return (1u + realmlx5_request_address_units(r) + (unsigned)realmlx5_rdma_opcode(r->opcode) +
            (unsigned)realmlx5_atomic_opcode(r->opcode) + data + 3u) /
           4u;
}
// Writes one RC WQE at send-queue index `producer`, over as many 64-byte
// blocks as it needs (realmlx5_request_units; the queue wraps between
// blocks); returns the first eight bytes as the doorbell value, or 0 when the
// request is not encodable.
static inline uint64_t realmlx5_encode_send_request(const struct realmlx5_queue_layout *l, uint8_t *queue_page,
                                                    uint32_t qpn, uint32_t producer,
                                                    const struct realmlx5_send_request *r) {
    const unsigned units = queue_page && qpn <= 0xffffffu ? realmlx5_request_units(r) : 0;
    if (!units || units > (1u << l->log_sq) - 1u) return 0;
    const int rdma = realmlx5_rdma_opcode(r->opcode), inlined = r->inline_data != NULL,
              window = realmlx5_window_opcode(r->opcode);
    uint8_t wqe[64u * ((REALMLX5_USER_MAX_INLINE + 4u + 15u + 32u + REALMLX5_DC_ADDRESS_BYTES + 63u) / 64u)];
    memset(wqe, 0, units * 64u);
    unsigned ds;
    realmlx5_put_be32(wqe, ((uint32_t)(uint16_t)producer << 8) | (window ? REALMLX5_WQE_UMR : r->opcode));
    wqe[11] =
        (uint8_t)(((r->flags & REALMLX5_SEND_SIGNALED) ? 8u : 0u) | ((r->flags & REALMLX5_SEND_FENCE) ? 0x80u : 0u) |
                  ((r->flags & REALMLX5_SEND_SOLICITED) ? 0x02u : 0u) |
                  ((r->flags & REALMLX5_SEND_SMALL_FENCE) ? 0x20u : 0u));
    if (r->opcode == REALMLX5_WQE_WRITE_IMM || r->opcode == REALMLX5_WQE_SEND_IMM) memcpy(wqe + 12, &r->immediate, 4);
    // The key a SEND asks the peer to release, and the window a bind or a
    // release works on, travel where an immediate would.
    if (r->opcode == REALMLX5_WQE_SEND_INVAL || window) realmlx5_put_be32(wqe + 12, window ? r->rkey : r->immediate);
    if (window) {
        // The public NVIDIA window request: what changes (16), the key's new
        // context (64), and for a bind one entry naming the region (128).
        const int bind = r->opcode == REALMLX5_WQE_UMR, second = r->window_kind == 2;
        uint64_t mask = (1ull << 29) | (1ull << 13) | (second ? 1ull << 14 : 0); // free, key, queue pair
        wqe[16] = (uint8_t)(0x80u | 0x10u |
                            (second ? (bind ? 0x20u : 0x08u) : 0u)); // inline, offset; check free / check owner
        if (bind) {
            wqe[21] = 4; // four entries' room
            mask |= 1ull | (1ull << 6) | (1ull << 18) | (1ull << 19) | (1ull << 20) |
                    (1ull << 21); // length, start, the rights
            wqe[66] = (uint8_t)(((r->window_access & 1u) ? 0x08u : 0u) | ((r->window_access & 2u) ? 0x20u : 0u) |
                                ((r->window_access & 4u) ? 0x10u : 0u));
            realmlx5_put_be64(wqe + 80, r->bound_address);
            realmlx5_put_be64(wqe + 88, r->bound_length);
            realmlx5_put_be32(wqe + 128, (uint32_t)r->bound_length);
            realmlx5_put_be32(wqe + 132, r->bound_key);
            realmlx5_put_be64(wqe + 136, r->bound_address);
        } else
            wqe[64] = 0x40; // free again
        realmlx5_put_be64(wqe + 24, mask);
        realmlx5_put_be32(wqe + 68, (uint32_t)r->window_tag | ((second && bind) ? qpn << 8 : 0xffffff00u));
        ds = bind ? 12u : 8u;
    } else {
        unsigned at = 16;
        // The XRC segment: the remote receive queue, then twelve bytes of nothing.
        if (r->xrc) {
            realmlx5_put_be32(wqe + 16, r->xrc_queue);
            at = 32;
        }
        // The DC address segment, as its owner prepared it.
        if (r->dc_address) {
            memcpy(wqe + 16, r->dc_address, REALMLX5_DC_ADDRESS_BYTES);
            at = 16u + REALMLX5_DC_ADDRESS_BYTES;
        }
        if (rdma) {
            realmlx5_put_be64(wqe + at, r->remote);
            realmlx5_put_be32(wqe + at + 8, r->rkey);
            at += 16;
        }
        // The atomic segment: what is swapped in or added, then what is compared.
        if (realmlx5_atomic_opcode(r->opcode)) {
            realmlx5_put_be64(wqe + at, r->atomic_swap_add);
            realmlx5_put_be64(wqe + at + 8, r->atomic_compare);
            at += 16;
        }
        if (inlined) {
            realmlx5_put_be32(wqe + at, 0x80000000u | r->inline_bytes);
            memcpy(wqe + at + 4, r->inline_data, r->inline_bytes);
            at += (4u + r->inline_bytes + 15u) & ~15u;
        } else
            for (unsigned i = 0; i < r->sge_count; ++i, at += 16) {
                realmlx5_put_be32(wqe + at, r->sge[i].length);
                realmlx5_put_be32(wqe + at + 4, r->sge[i].lkey);
                realmlx5_put_be64(wqe + at + 8, r->sge[i].address);
            }
        ds = at / 16u;
    }
    realmlx5_put_be32(wqe + 4, (qpn << 8) | ds);
    for (unsigned i = 0; i < units; ++i)
        memcpy(queue_page + l->sq_offset + ((producer + i) & l->sq_mask) * 64, wqe + i * 64u, 64);
    uint64_t doorbell;
    memcpy(&doorbell, wqe, 8);
    return doorbell;
}
// One-entry convenience (WRITE, SEND, READ), kept for the original callers.
static inline uint64_t realmlx5_encode_send_wqe(const struct realmlx5_queue_layout *l, uint8_t *queue_page,
                                                uint32_t qpn, uint32_t producer, uint8_t opcode, uint64_t local,
                                                uint32_t lkey, uint32_t length, uint64_t remote, uint32_t rkey) {
    if (opcode != REALMLX5_WQE_WRITE && opcode != REALMLX5_WQE_SEND && opcode != REALMLX5_WQE_READ) return 0;
    struct realmlx5_send_request r;
    memset(&r, 0, sizeof(r));
    r.opcode = opcode;
    r.remote = remote;
    r.rkey = rkey;
    r.flags = REALMLX5_SEND_SIGNALED;
    r.sge[0].address = local;
    r.sge[0].lkey = lkey;
    r.sge[0].length = length;
    r.sge_count = 1;
    return realmlx5_encode_send_request(l, queue_page, qpn, producer, &r);
}
// Writes one 16-byte receive entry at receive-queue index `producer`. A
// length of 0 is a receive with no buffer: it takes a zero-length SEND or the
// immediate of an RDMA WRITE, and the entry names the key the hardware reads
// as "no memory here".
static inline int realmlx5_encode_recv_wqe(const struct realmlx5_queue_layout *l, uint8_t *queue_page,
                                           uint32_t producer, uint64_t address, uint32_t length, uint32_t lkey) {
    if (!queue_page || (length && (!lkey || address > UINT64_MAX - length))) return 0;
    uint8_t *entry = queue_page + ((size_t)(producer & l->rq_mask) << l->rq_shift);
    if (!length) {
        realmlx5_put_be32(entry, 0);
        realmlx5_put_be32(entry + 4, REALMLX5_INVALID_LKEY);
        realmlx5_put_be64(entry + 8, 0);
        return 1;
    }
    realmlx5_put_be32(entry, length);
    realmlx5_put_be32(entry + 4, lkey);
    realmlx5_put_be64(entry + 8, address);
    // An entry with room left ends at a piece of no length and the key that
    // names no memory (rdma-core's mlx5_post_recv).
    if (l->rq_shift > 4u) {
        realmlx5_put_be32(entry + 16, 0);
        realmlx5_put_be32(entry + 20, REALMLX5_INVALID_LKEY);
        realmlx5_put_be64(entry + 24, 0);
    }
    return 1;
}
// The same for a receive of several pieces; those of no length are left out,
// as rdma-core leaves them out. 0 when they do not fit the entry.
static inline int realmlx5_encode_recv_pieces(const struct realmlx5_queue_layout *l, uint8_t *queue_page,
                                              uint32_t producer, const struct realmlx5_send_sge *piece,
                                              unsigned count) {
    if (!queue_page || count > realmlx5_recv_pieces(l)) return 0;
    uint8_t *entry = queue_page + ((size_t)(producer & l->rq_mask) << l->rq_shift);
    unsigned used = 0;
    for (unsigned i = 0; i < count; ++i) {
        if (!piece[i].length) continue;
        if (!piece[i].lkey || piece[i].address > UINT64_MAX - piece[i].length) return 0;
        realmlx5_put_be32(entry + used * 16u, piece[i].length);
        realmlx5_put_be32(entry + used * 16u + 4, piece[i].lkey);
        realmlx5_put_be64(entry + used * 16u + 8, piece[i].address);
        ++used;
    }
    if (used < realmlx5_recv_pieces(l)) {
        realmlx5_put_be32(entry + used * 16u, 0);
        realmlx5_put_be32(entry + used * 16u + 4, REALMLX5_INVALID_LKEY);
        realmlx5_put_be64(entry + used * 16u + 8, 0);
    }
    return 1;
}
// Publishes the send producer count to the doorbell record, then rings the
// UAR doorbell with the last WQE's control qword. Ordering follows the kernel
// path: WQE bytes, then the record, then the device register.
static inline void realmlx5_ring_send(const struct realmlx5_queue_layout *l, uint8_t *queue_page,
                                      volatile uint8_t *uar_page, uint32_t producer_after, uint64_t doorbell) {
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
#if defined(__aarch64__)
    __asm__ volatile("dsb oshst" ::: "memory");
#endif
    realmlx5_put_be32(queue_page + l->dbr_offset + 4, producer_after);
#if defined(__aarch64__)
    __asm__ volatile("dsb oshst" ::: "memory");
#endif
    *(volatile uint64_t *)(uar_page + REALMLX5_UAR_DOORBELL) = doorbell;
}
static inline void realmlx5_publish_recv(const struct realmlx5_queue_layout *l, uint8_t *queue_page,
                                         uint32_t producer_after) {
#if defined(__aarch64__)
    __asm__ volatile("dsb oshst" ::: "memory");
#endif
    realmlx5_put_be32(queue_page + l->dbr_offset, producer_after);
#if defined(__aarch64__)
    __asm__ volatile("dsb oshst" ::: "memory");
#endif
}

// Kernel side: publishes the capability block of one user-posted QP. Bank
// bytes are reported only with a write-combined UAR page, so a context with
// an ordinary device-memory mapping never attempts a BlueFlame push.
#define REALMLX5_INFO_RQ_SHIFT 0x52510000u
static inline uint32_t realmlx5_info_ece(const struct realmlx5_queue_layout *l, const uint8_t *queue_page) {
    return realmlx5_get_le32(queue_page + l->info_offset + 28);
}
static inline void realmlx5_info_ece_write(const struct realmlx5_queue_layout *l, uint8_t *queue_page, uint32_t ece) {
    realmlx5_put_le32(queue_page + l->info_offset + 28, ece);
}
static inline void realmlx5_info_write(const struct realmlx5_queue_layout *l, uint8_t *queue_page, uint32_t flags,
                                       uint32_t bank_bytes) {
    uint8_t *p = queue_page + l->info_offset;
    memset(p, 0, 40);
    realmlx5_put_le32(p, REALMLX5_INFO_MAGIC);
    realmlx5_put_le32(p + 4, flags);
    realmlx5_put_le32(p + 8, (flags & REALMLX5_INFO_UAR_WRITE_COMBINED) ? bank_bytes : 0);
    realmlx5_put_le32(p + 12, REALMLX5_BF_BANKS);
    realmlx5_put_le32(p + 16, REALMLX5_UAR_DOORBELL);
    realmlx5_put_le32(p + 20, l->log_rq);
    realmlx5_put_le32(p + 24, l->log_sq);
    // p+28 is the connection options' (realmlx5_info_ece). The receive
    // entry's shift, marked so that a block written before the field
    // existed, or by the one build that wrote it at p+28, reads as unnamed.
    realmlx5_put_le32(p + 32, REALMLX5_INFO_RQ_SHIFT | l->rq_shift);
}
// Provider side: 1 with the block's fields when it is valid and the kernel
// built the queues with the layout this side is about to use, else 0.
static inline int realmlx5_info_read(const struct realmlx5_queue_layout *l, const uint8_t *queue_page, uint32_t *flags,
                                     uint32_t *bank_bytes) {
    const uint8_t *p = queue_page + l->info_offset;
    if (realmlx5_get_le32(p) != REALMLX5_INFO_MAGIC || realmlx5_get_le32(p + 12) != REALMLX5_BF_BANKS ||
        realmlx5_get_le32(p + 16) != REALMLX5_UAR_DOORBELL || realmlx5_get_le32(p + 20) != l->log_rq ||
        realmlx5_get_le32(p + 24) != l->log_sq)
        return 0;
    const uint32_t entry = realmlx5_get_le32(p + 32);
    if ((entry & 0xffff0000u) == REALMLX5_INFO_RQ_SHIFT && (entry & 0xffffu) != l->rq_shift) return 0;
    const uint32_t bytes = realmlx5_get_le32(p + 8);
    if (bytes && (bytes < 128u || bytes > 1024u || (bytes & (bytes - 1)))) return 0;
    *flags = realmlx5_get_le32(p + 4);
    *bank_bytes = bytes;
    return 1;
}
// Ordinary doorbell through a write-combined UAR page: identical to
// realmlx5_ring_send, plus the store barrier that drains the write-combining
// buffer immediately instead of whenever the core decides to.
static inline void realmlx5_ring_send_wc(const struct realmlx5_queue_layout *l, uint8_t *queue_page,
                                         volatile uint8_t *uar_page, uint32_t producer_after, uint64_t doorbell) {
    realmlx5_ring_send(l, queue_page, uar_page, producer_after, doorbell);
#if defined(__aarch64__)
    __asm__ volatile("dsb oshst" ::: "memory");
#endif
}
// BlueFlame push of the single WQE at send-queue index `index`: doorbell
// record first (the fetch fallback stays valid), then `bytes` to one bank of
// the write-combined UAR page: 64 (exactly the WQEBB, as the vendor's
// userspace provider writes on arm64) or 128 (the WQEBB followed by 64 zero
// bytes, exactly what this driver's kernel path writes). With `vector` the
// 64-byte chunks go out as one four-register NEON store each; otherwise as
// eight-byte scalar stores like the kernel. The trailing barrier drains the
// write-combining buffer before the bank can be reused.
static inline void realmlx5_ring_send_bf(const struct realmlx5_queue_layout *l, uint8_t *queue_page,
                                         volatile uint8_t *uar_page, uint32_t producer_after, uint32_t index,
                                         uint32_t bank_offset, unsigned bytes, int vector) {
    const uint8_t *wqe = queue_page + l->sq_offset + (index & l->sq_mask) * 64;
    volatile uint8_t *bank = uar_page + bank_offset;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
#if defined(__aarch64__)
    __asm__ volatile("dsb oshst" ::: "memory");
#endif
    realmlx5_put_be32(queue_page + l->dbr_offset + 4, producer_after);
#if defined(__aarch64__)
    __asm__ volatile("dsb oshst" ::: "memory");
#endif
    if (bytes != 64u && bytes != 128u) bytes = 64u;
#if !defined(KERNEL) && defined(__aarch64__) && defined(__ARM_NEON)
    if (vector) {
        static const uint64_t zero[8] = {0, 0, 0, 0, 0, 0, 0, 0};
        for (unsigned chunk = 0; chunk < bytes; chunk += 64u) {
            const uint64_t *source = chunk ? zero : (const uint64_t *)(const void *)wqe;
            vst4q_u64((uint64_t *)(bank + chunk), vld4q_u64(source));
        }
    } else
#else
    (void)vector;
#endif
    {
        for (unsigned i = 0; i < bytes / 8u; ++i) {
            uint64_t word = 0;
            if (i < 8u) memcpy(&word, wqe + i * 8u, 8);
            *(volatile uint64_t *)(bank + i * 8u) = word;
        }
    }
#if defined(__aarch64__)
    __asm__ volatile("dsb oshst" ::: "memory");
#endif
}
