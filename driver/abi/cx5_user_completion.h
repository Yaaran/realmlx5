/* SPDX-License-Identifier: Apache-2.0 */
// Original userspace completion engine for the read-only CQ mapping.
//
// The kernel remains the owner of every queue: it validates and posts WRs,
// consumes CQEs, updates the doorbell record and enforces credits. This
// engine lets the userspace provider report a completion as soon as the NIC
// has published its CQE, from an exact mirror of the kernel's work records,
// and then verifies each reported completion against the kernel's own
// consumption of the same ring entries. Any disagreement retires the CQ;
// nothing here fabricates a completion or advances hardware state.
#pragma once
#include <stdint.h>
#include <string.h>
#include "cx5_user_post.h"

#define REALMLX5_USER_SLOTS 32u
#define REALMLX5_USER_MAX_PENDING 31u

struct realmlx5_user_record {
    uint64_t id;
    uint32_t length;
    uint16_t counter;
    uint8_t opcode; // Hardware opcode: 0x08 WRITE, 0x10 READ, 0x0a SEND/RECV.
    uint8_t occupied;
    // An unsignalled send produces no completion of its own when it
    // succeeds: the next completion of its queue covers it.
    uint8_t unsignaled;
    // Send-queue blocks the request takes; the ones after the first hold a
    // record of opcode REALMLX5_RECORD_FILLER that goes when the request does.
    uint8_t blocks;
};
#define REALMLX5_RECORD_FILLER 0xffu
// Mirrors the kernel WorkQueue: a slot is reusable only once that exact
// 16-bit counter has completed, and one slot always stays free. The built-in
// 32 slots serve the smallest queue; a deeper queue's records belong to the
// owner, who binds them before the first post.
struct realmlx5_user_queue {
    struct realmlx5_user_record records[REALMLX5_USER_SLOTS];
    uint32_t producer;
    uint32_t pending;
    uint32_t head; // The oldest outstanding request.
    struct realmlx5_user_record *deep;
    uint32_t deep_mask;
    // Every slot may be outstanding at once (a send queue its owner posts
    // to); otherwise one is always kept free.
    uint32_t whole;
};
// How many records may be outstanding.
static inline uint32_t realmlx5_user_queue_room(const struct realmlx5_user_queue *q) {
    return (q->deep ? q->deep_mask : REALMLX5_USER_SLOTS - 1u) + (q->whole ? 1u : 0u);
}
static inline uint32_t realmlx5_user_queue_mask(const struct realmlx5_user_queue *q) {
    return q->deep ? q->deep_mask : REALMLX5_USER_SLOTS - 1u;
}
static inline struct realmlx5_user_record *realmlx5_user_queue_slot(struct realmlx5_user_queue *q, uint32_t index) {
    return (q->deep ? q->deep : q->records) + (index & realmlx5_user_queue_mask(q));
}
// Empties the queue and keeps whatever storage is bound to it.
static inline void realmlx5_user_queue_clear(struct realmlx5_user_queue *q) {
    memset(q->records, 0, sizeof(q->records));
    if (q->deep) memset(q->deep, 0, ((size_t)q->deep_mask + 1u) * sizeof(*q->deep));
    q->producer = q->pending = q->head = 0;
}
// `slots` is a power of two above 32; `storage` holds that many records.
static inline void realmlx5_user_queue_bind(struct realmlx5_user_queue *q, struct realmlx5_user_record *storage,
                                            uint32_t slots) {
    q->deep = storage;
    q->deep_mask = slots - 1u;
    realmlx5_user_queue_clear(q);
}
struct realmlx5_user_completion {
    uint64_t id;
    uint32_t status, opcode, vendor, bytes, qpn;
    // Hardware WQE counter and whether the QP is user-posted: for such QPs the
    // kernel can only report the counter, so the cross-check compares that.
    uint32_t counter;
    int user;
    // Public wc flags (2: with immediate; 1: the receive begins with the
    // 40 bytes of its network header, a datagram's) and the raw immediate bits.
    uint32_t flags, immediate;
    // A datagram's sender: its queue pair number.
    uint32_t source;
};

static inline void realmlx5_user_queue_reset(struct realmlx5_user_queue *q) {
    memset(q, 0, sizeof(*q));
}
static inline int realmlx5_user_queue_can_post(const struct realmlx5_user_queue *q) {
    const uint32_t mask = realmlx5_user_queue_mask(q);
    return q->pending < realmlx5_user_queue_room(q) && !(q->deep ? q->deep : q->records)[q->producer & mask].occupied;
}
// Records one accepted WR at the kernel's next index; returns 0 when the
// mirror cannot accept it (the kernel would also refuse the post).
static inline int realmlx5_user_queue_post_signal(struct realmlx5_user_queue *q, uint64_t id, uint8_t opcode,
                                                  uint32_t length, int signaled) {
    if (!realmlx5_user_queue_can_post(q)) return 0;
    struct realmlx5_user_record *r = realmlx5_user_queue_slot(q, q->producer);
    r->id = id;
    r->length = length;
    r->counter = (uint16_t)q->producer;
    r->opcode = opcode;
    r->occupied = 1;
    r->unsignaled = (uint8_t)!signaled;
    if (!q->pending) q->head = q->producer;
    ++q->producer;
    ++q->pending;
    return 1;
}
// Whether a request of `blocks` blocks can be recorded.
static inline int realmlx5_user_queue_can_post_blocks(const struct realmlx5_user_queue *q, unsigned blocks) {
    const uint32_t mask = realmlx5_user_queue_mask(q);
    if (!blocks || q->pending + blocks > realmlx5_user_queue_room(q)) return 0;
    for (unsigned i = 0; i < blocks; ++i)
        if ((q->deep ? q->deep : q->records)[(q->producer + i) & mask].occupied) return 0;
    return 1;
}
// A request of several blocks: its record, then one filler per further block.
static inline int realmlx5_user_queue_post_blocks(struct realmlx5_user_queue *q, uint64_t id, uint8_t opcode,
                                                  uint32_t length, int signaled, unsigned blocks) {
    if (blocks > 255u || !realmlx5_user_queue_can_post_blocks(q, blocks)) return 0;
    struct realmlx5_user_record *first = realmlx5_user_queue_slot(q, q->producer);
    if (!realmlx5_user_queue_post_signal(q, id, opcode, length, signaled)) return 0;
    first->blocks = (uint8_t)blocks;
    for (unsigned i = 1; i < blocks; ++i)
        (void)realmlx5_user_queue_post_signal(q, 0, REALMLX5_RECORD_FILLER, 0, 0);
    return 1;
}
static inline int realmlx5_user_queue_post(struct realmlx5_user_queue *q, uint64_t id, uint8_t opcode,
                                           uint32_t length) {
    return realmlx5_user_queue_post_signal(q, id, opcode, length, 1);
}
static inline void realmlx5_user_queue_advance(struct realmlx5_user_queue *q) {
    for (uint32_t steps = 0;
         q->pending && !realmlx5_user_queue_slot(q, q->head)->occupied && steps <= realmlx5_user_queue_mask(q); ++steps)
        ++q->head;
}
// Removes the newest `count` records that the kernel did not accept.
static inline void realmlx5_user_queue_rollback(struct realmlx5_user_queue *q, unsigned count) {
    while (count-- && q->producer) {
        struct realmlx5_user_record *r = realmlx5_user_queue_slot(q, q->producer - 1);
        if (!r->occupied || r->counter != (uint16_t)(q->producer - 1)) break;
        memset(r, 0, sizeof(*r));
        --q->producer;
        --q->pending;
    }
}
static inline int realmlx5_user_queue_complete(struct realmlx5_user_queue *q, uint16_t counter,
                                               struct realmlx5_user_record *out) {
    struct realmlx5_user_record *r = realmlx5_user_queue_slot(q, counter);
    if (!r->occupied || r->counter != counter) return 0;
    *out = *r;
    memset(r, 0, sizeof(*r));
    --q->pending;
    realmlx5_user_queue_advance(q);
    return 1;
}
// A send queue completes in order: the completion for `counter` also covers
// every unsignalled request posted before it, exactly as in the kernel
// WorkQueue. A signalled request still waiting before `counter`, or a counter
// that is not outstanding, changes nothing and returns 0.
static inline int realmlx5_user_queue_complete_through(struct realmlx5_user_queue *q, uint16_t counter,
                                                       struct realmlx5_user_record *out) {
    struct realmlx5_user_record *target = realmlx5_user_queue_slot(q, counter);
    if (!target->occupied || target->counter != counter || target->opcode == REALMLX5_RECORD_FILLER) return 0;
    uint32_t index = q->head, covered = 0;
    for (; (uint16_t)index != counter; ++index, ++covered) {
        const struct realmlx5_user_record *r = realmlx5_user_queue_slot(q, index);
        if (covered >= q->pending || !r->occupied || r->counter != (uint16_t)index || !r->unsignaled) return 0;
    }
    for (uint32_t earlier = q->head; earlier != index; ++earlier)
        memset(realmlx5_user_queue_slot(q, earlier), 0, sizeof(*target));
    *out = *target;
    memset(target, 0, sizeof(*target));
    q->pending -= covered + 1u;
    q->head = index + 1u;
    // The request's further blocks go with it.
    for (unsigned i = 1; i < out->blocks; ++i, ++q->head) {
        struct realmlx5_user_record *filler = realmlx5_user_queue_slot(q, q->head);
        if (!filler->occupied || filler->opcode != REALMLX5_RECORD_FILLER) break;
        memset(filler, 0, sizeof(*filler));
        --q->pending;
    }
    realmlx5_user_queue_advance(q);
    return 1;
}

// NVIDIA CQE syndromes mapped to public verbs status values, identical to the
// kernel provider's table so the cross-check below compares like with like.
static inline uint32_t realmlx5_user_status(uint8_t syndrome) {
    switch (syndrome) {
    case 0x01: return 1;
    case 0x02: return 2;
    case 0x04: return 4;
    case 0x05: return 5;
    case 0x06: return 6;
    case 0x10: return 7;
    case 0x11: return 8;
    case 0x12: return 9;
    case 0x13: return 10;
    case 0x14: return 11;
    case 0x15: return 12;
    case 0x16: return 13;
    case 0x22: return 16;
    default: return 21;
    }
}
static inline uint32_t realmlx5_user_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
// A shared receive queue as its owner sees it: the mapped entries, one
// record per entry, the free list's two ends and the count ever posted.
struct realmlx5_user_srq {
    uint8_t *buffer;
    struct realmlx5_user_record *records;
    uint32_t log, head, tail, posted, pending, ring;
};
static inline void realmlx5_user_srq_bind(struct realmlx5_user_srq *s, uint8_t *buffer,
                                          struct realmlx5_user_record *records, unsigned log) {
    memset(s, 0, sizeof(*s));
    s->buffer = buffer;
    s->records = records;
    s->log = log;
    s->tail = (1u << log) - 1u;
    s->ring = buffer[realmlx5_srq_form_offset(log)] == REALMLX5_SRQ_FORM_RING;
}
// Writes one receive into the next free entry; 0 when only the spare entry is left.
static inline int realmlx5_user_srq_post(struct realmlx5_user_srq *s, uint64_t id, uint64_t address, uint32_t length,
                                         uint32_t lkey) {
    if (length && !lkey) return 0;
    // A ring takes receives in index order: the next entry must have been
    // completed, even if later ones already were.
    if (s->ring ? s->pending >= (1u << s->log) - 1u : s->head == s->tail) return 0;
    const uint32_t index = s->ring ? s->posted & ((1u << s->log) - 1u) : s->head;
    struct realmlx5_user_record *r = &s->records[index];
    if (r->occupied) return 0;
    realmlx5_srq_write(s->buffer, index, address, length, lkey);
    r->id = id;
    r->length = length;
    r->counter = (uint16_t)index;
    r->opcode = 0x0a;
    r->occupied = 1;
    r->unsignaled = 0;
    if (!s->ring) s->head = realmlx5_srq_next(s->buffer, index);
    ++s->posted;
    ++s->pending;
    return 1;
}
// Tells the hardware how many receives were ever posted.
static inline void realmlx5_user_srq_publish(struct realmlx5_user_srq *s) {
#if defined(__aarch64__)
    __asm__ volatile("dsb oshst" ::: "memory");
#endif
    realmlx5_put_be32(s->buffer + realmlx5_srq_dbr_offset(s->log), s->posted & 0xffffu);
#if defined(__aarch64__)
    __asm__ volatile("dsb oshst" ::: "memory");
#endif
}
// A completion names the entry it used: hand back its record and return the
// entry to the free list. 0 for an entry that holds no receive.
static inline int realmlx5_user_srq_complete(struct realmlx5_user_srq *s, uint16_t index,
                                             struct realmlx5_user_record *out) {
    if (s->ring) index &= (uint16_t)((1u << s->log) - 1u);
    if (index >= (1u << s->log)) return 0;
    struct realmlx5_user_record *r = &s->records[index];
    if (!r->occupied) return 0;
    *out = *r;
    memset(r, 0, sizeof(*r));
    if (!s->ring) {
        realmlx5_srq_free(s->buffer, s->tail, index);
        s->tail = index;
    }
    --s->pending;
    return 1;
}
// `srq` replaces `receives` for a queue pair that takes its receives from one.
struct realmlx5_user_qp_view {
    struct realmlx5_user_queue *sends, *receives;
    int user_posted;
    struct realmlx5_user_srq *srq;
    int datagram; /* An unreliable-datagram queue pair: its receives say who sent them. */
};
/* A number with this bit is an XRC receive queue's, not a queue pair's. */
#define REALMLX5_LOOKUP_XRC_QUEUE 0x80000000u
typedef struct realmlx5_user_qp_view (*realmlx5_user_lookup)(void *context, uint32_t qpn);

// Decodes one published hardware CQE exactly as the kernel provider does:
// returns 1 with the completion, or -1 when the entry does not correspond to
// a recorded request (unknown QP, wrong queue, stale or duplicate counter,
// unsupported opcode). A -1 means the CQ can no longer be trusted from
// userspace; the caller must stop reporting and let the kernel decide.
static inline int realmlx5_user_decode(const uint8_t cqe[64], realmlx5_user_lookup lookup, void *context,
                                       struct realmlx5_user_completion *out) {
    memset(out, 0, sizeof(*out));
    const uint8_t opcode = cqe[63] >> 4;
    if (opcode == 15) return -1;
    if (opcode > 4 && opcode != 13 && opcode != 14) return -1;
    const uint32_t qpn = realmlx5_user_be32(cqe + 56) & 0xffffffu;
    const uint16_t counter = (uint16_t)(((uint16_t)cqe[60] << 8) | cqe[61]);
    const int send = opcode == 0 || opcode == 13;
    struct realmlx5_user_qp_view view = lookup(context, qpn);
    // An XRC receive arrives by a target queue pair (this process's, another's
    // or none it knows) and names the receive queue it used: ask for that.
    if (!send && !view.receives && !view.srq) {
        const uint32_t queue_number = realmlx5_user_be32(cqe + 32) & 0xffffffu;
        if (queue_number) view = lookup(context, REALMLX5_LOOKUP_XRC_QUEUE | queue_number);
    }
    struct realmlx5_user_queue *queue = send ? view.sends : view.receives;
    const int shared = !send && view.srq;
    if (!queue && !shared) return -1;
    struct realmlx5_user_record record;
    if (!(send     ? realmlx5_user_queue_complete_through(queue, counter, &record)
          : shared ? realmlx5_user_srq_complete(view.srq, counter, &record)
                   : realmlx5_user_queue_complete(queue, counter, &record)))
        return -1;
    // The kernel keeps no record of a shared queue's receives either.
    out->id = record.id;
    out->qpn = qpn;
    out->counter = counter;
    out->user = view.user_posted || shared;
    // Receive formats: 2 SEND, 3 SEND with immediate, 1 WRITE with immediate
    // (public opcode 129, byte count is the written length). Send side: the
    // recorded opcode decides, exactly as in the kernel provider.
    // A window bind completes as public opcode 5, a release as 6. A SEND
    // that released one of this side's windows (format 4) names its key
    // where an immediate would be: wc flag 8, the key in host order.
    const int with_immediate = !send && (opcode == 1 || opcode == 3), with_invalidate = !send && opcode == 4;
    out->opcode = send ? ((record.opcode == 0x08 || record.opcode == 0x09) ? 1u
                          : record.opcode == 0x10                          ? 2u
                          : record.opcode == 0x11                          ? 3u
                          : record.opcode == 0x12                          ? 4u
                                                                           : /* compare and swap, fetch and add */
                              record.opcode == REALMLX5_WQE_UMR       ? 5u
                                                   : record.opcode == REALMLX5_WQE_UMR_RELEASE ? 6u
                                                                                               : 0u)
                       : (opcode == 1 ? 129u : 128u);
    if (opcode == 13 || opcode == 14) {
        out->status = realmlx5_user_status(cqe[55]);
        out->vendor = ((uint32_t)cqe[54] << 8) | cqe[55];
    } else if (!send && opcode != 2 && !with_immediate && !with_invalidate) {
        out->status = 21;
        out->vendor = opcode;
    } else if (!send) {
        const uint32_t bytes = realmlx5_user_be32(cqe + 44);
        if (opcode != 1 && bytes > record.length)
            out->status = 1;
        else {
            out->bytes = bytes;
            if (with_immediate) {
                out->flags = 2u;
                memcpy(&out->immediate, cqe + 36, 4);
            }
            if (with_invalidate) {
                out->flags = 8u;
                out->immediate = realmlx5_user_be32(cqe + 36);
            }
            if (view.datagram) {
                // As Linux's handle_responder: flags_rqpn names the sender and says whether the header came.
                const uint32_t from = realmlx5_user_be32(cqe + 24);
                out->source = from & 0xffffffu;
                if ((from >> 28) & 3u) out->flags |= 1u;
            }
        }
    } else if (record.opcode == 0x10 || record.opcode == 0x11 || record.opcode == 0x12)
        out->bytes = record.length;
    return 1;
}
