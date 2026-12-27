// Offline test of the userspace completion engine against a synthetic CQ
// page written the way the NIC and kernel write it. No hardware, no verbs.
#include "cx5_cq_observer.h"
#include "cx5_user_completion.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned checks;
#define CHECK(x)                                                                                                       \
    do {                                                                                                               \
        ++checks;                                                                                                      \
        if (!(x)) {                                                                                                    \
            fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x);                                                       \
            exit(1);                                                                                                   \
        }                                                                                                              \
    } while (0)

struct fake {
    struct realmlx5_user_queue sends, receives;
    uint32_t qpn;
} qps[2];
static struct realmlx5_user_srq *shared;
static struct realmlx5_user_qp_view lookup(void *context, uint32_t qpn) {
    (void)context;
    struct realmlx5_user_qp_view view = {NULL, NULL, 0, NULL, 0};
    for (unsigned i = 0; i < 2; ++i)
        if (qps[i].qpn == qpn) {
            view.sends = &qps[i].sends;
            view.receives = &qps[i].receives;
        }
    if (shared && qpn == 0x55) {
        view.sends = &qps[0].sends;
        view.srq = shared;
    }
    if (shared && qpn == (REALMLX5_LOOKUP_XRC_QUEUE | 0x4242u)) {
        view.srq = shared;
        view.user_posted = 1;
    }
    return view;
}
static void write_be32(uint8_t *p, uint32_t v) {
    p[0] = v >> 24;
    p[1] = v >> 16;
    p[2] = v >> 8;
    p[3] = v;
}
// Emits a hardware-style CQE at ring index `index`, owner byte last.
static void emit(uint8_t *page, uint32_t index, uint32_t qpn, uint16_t counter, uint8_t opcode, uint8_t syndrome,
                 uint32_t bytes) {
    uint8_t *entry = page + (index & 31u) * 64;
    memset(entry, 0, 63);
    write_be32(entry + 56, qpn);
    write_be32(entry + 44, bytes);
    entry[60] = (uint8_t)(counter >> 8);
    entry[61] = (uint8_t)counter;
    entry[55] = syndrome;
    entry[54] = 0x42;
    __atomic_store_n(entry + 63, (uint8_t)((opcode << 4) | ((index >> 5) & 1u)), __ATOMIC_RELEASE);
}
static void shared_queue(void) {
    // 32 entries take 31 receives; completions return entries in any order
    // and the free list follows the links, as the hardware does.
    static uint8_t buffer[16384];
    static struct realmlx5_user_record records[32];
    CHECK(realmlx5_srq_log(1) == 5 && realmlx5_srq_log(31) == 5 && realmlx5_srq_log(32) == 6 &&
          realmlx5_srq_log(4095) == 12 && !realmlx5_srq_log(4096) && !realmlx5_srq_log(0));
    CHECK(realmlx5_srq_dbr_offset(5) == 4096 && realmlx5_srq_map_bytes(5) == 16384 &&
          realmlx5_srq_dbr_offset(12) == 131072 && realmlx5_srq_map_bytes(12) == 147456);
    realmlx5_srq_init(buffer, 5);
    struct realmlx5_user_srq srq;
    realmlx5_user_srq_bind(&srq, buffer, records, 5);
    CHECK(!realmlx5_user_srq_post(&srq, 1, 0x1000, 64, 0));
    for (unsigned i = 0; i < 31; ++i)
        CHECK(realmlx5_user_srq_post(&srq, 500 + i, 0x10000 + i * 4096, 4096, 0x77));
    CHECK(!realmlx5_user_srq_post(&srq, 9, 0x1000, 64, 7) && srq.posted == 31 && srq.pending == 31);
    realmlx5_user_srq_publish(&srq);
    CHECK(realmlx5_user_be32(buffer + 4096) == 31);
    // Entry 3 as the hardware reads it: length, key, address after the link.
    CHECK(realmlx5_user_be32(buffer + 3 * 32 + 16) == 4096 && realmlx5_user_be32(buffer + 3 * 32 + 20) == 0x77 &&
          realmlx5_user_be32(buffer + 3 * 32 + 24) == 0 &&
          realmlx5_user_be32(buffer + 3 * 32 + 28) == 0x10000 + 3 * 4096);
    struct realmlx5_user_record r;
    CHECK(realmlx5_user_srq_complete(&srq, 7, &r) && r.id == 507 && r.length == 4096);
    CHECK(!realmlx5_user_srq_complete(&srq, 7, &r) && !realmlx5_user_srq_complete(&srq, 31, &r) &&
          !realmlx5_user_srq_complete(&srq, 32, &r));
    CHECK(realmlx5_user_srq_complete(&srq, 2, &r) && r.id == 502 && srq.pending == 29);
    // The old spare entry (31) is used first, then 7; 2 becomes the spare.
    CHECK(realmlx5_user_srq_post(&srq, 900, 0x90000, 128, 0x77) && records[31].id == 900);
    // A receive with no buffer: its entry names no memory.
    CHECK(realmlx5_user_srq_post(&srq, 901, 0x91000, 0, 0) && records[7].id == 901 && records[7].length == 0);
    CHECK(realmlx5_user_be32(buffer + 7 * 32 + 16) == 0 && realmlx5_user_be32(buffer + 7 * 32 + 20) == 0x100 &&
          realmlx5_user_be32(buffer + 7 * 32 + 24) == 0 && realmlx5_user_be32(buffer + 7 * 32 + 28) == 0);
    CHECK(!realmlx5_user_srq_post(&srq, 902, 0x92000, 128, 0x77) && srq.posted == 33);
    // A completion decodes through the queue pair's view to the receive's identity.
    static uint8_t page[16384] __attribute__((aligned(16384)));
    for (unsigned i = 0; i < 32; ++i)
        page[i * 64 + 63] = 0xf1;
    realmlx5_cq_set_live(page, 5, 1);
    realmlx5_cq_set_consumer(page, 5, 0);
    emit(page, 0, 0x55, 31, 2, 0, 128);
    uint8_t cqe[64];
    struct realmlx5_user_completion c;
    CHECK(realmlx5_cq_entry(page, 5, 0, cqe) == 1);
    shared = &srq;
    CHECK(realmlx5_user_decode(cqe, lookup, NULL, &c) == 1 && c.id == 900 && c.user && c.qpn == 0x55);
    CHECK(srq.pending == 30 && !records[31].occupied);
    shared = NULL;
    // A ring: receives go to entries in index order, a completion names the
    // receive number modulo 65536, and posting waits for the next entry even
    // when later ones are already back.
    static uint8_t ring_buffer[16384];
    static struct realmlx5_user_record ring_records[32];
    realmlx5_srq_init(ring_buffer, 5);
    ring_buffer[realmlx5_srq_form_offset(5)] = REALMLX5_SRQ_FORM_RING;
    realmlx5_user_srq_bind(&srq, ring_buffer, ring_records, 5);
    CHECK(srq.ring);
    for (unsigned i = 0; i < 31; ++i)
        CHECK(realmlx5_user_srq_post(&srq, 700 + i, 0x20000 + i * 4096, 4096, 0x77));
    CHECK(!realmlx5_user_srq_post(&srq, 9, 0x1000, 64, 7));
    CHECK(realmlx5_user_srq_complete(&srq, 1, &r) && r.id == 701); // out of order
    CHECK(realmlx5_user_srq_post(&srq, 731, 0x30000, 64, 0x77) &&
          ring_records[31].id == 731);                            // entry 31 was never used
    CHECK(!realmlx5_user_srq_post(&srq, 732, 0x31000, 64, 0x77)); // entry 0 is still out
    CHECK(realmlx5_user_srq_complete(&srq, 0, &r) && r.id == 700);
    CHECK(realmlx5_user_srq_post(&srq, 732, 0x31000, 64, 0x77) && ring_records[0].id == 732);
    CHECK(!realmlx5_user_srq_post(&srq, 733, 0x32000, 64, 0x77)); // 31 receives are out
    CHECK(realmlx5_user_srq_complete(&srq, 2, &r) && r.id == 702);
    CHECK(realmlx5_user_srq_post(&srq, 733, 0x32000, 64, 0x77) && ring_records[1].id == 733 && srq.posted == 34);
    CHECK(realmlx5_user_be32(ring_buffer + 1 * 32 + 16) == 64 &&
          realmlx5_user_be32(ring_buffer + 1 * 32 + 28) == 0x32000);
    // Receive number 65 on a 32-entry ring is entry 1.
    CHECK(realmlx5_user_srq_complete(&srq, (uint16_t)(32 + 1 + 65536 - 32), &r) && r.id == 733);
    realmlx5_user_srq_publish(&srq);
    CHECK(realmlx5_user_be32(ring_buffer + 4096) == 34);
    // An XRC receive: it arrived by a queue pair this process does not know
    // and names the receive queue it used, which is asked for by that number.
    {
        const unsigned entries = 1u << srq.log;
        unsigned entry = entries;
        uint64_t id = 0;
        for (unsigned pass = 0; pass < 2 && entry == entries; ++pass) {
            for (unsigned i = 0; i < entries; ++i)
                if (srq.records[i].occupied) {
                    entry = i;
                    id = srq.records[i].id;
                    break;
                }
            if (entry == entries) (void)realmlx5_user_srq_post(&srq, 950, 0x95000, 256, 0x77);
        }
        CHECK(entry < entries);
        const unsigned before = srq.pending;
        shared = &srq;
        memset(cqe, 0, sizeof(cqe));
        write_be32(cqe + 56, 0x99);
        write_be32(cqe + 44, 1);
        cqe[60] = 0;
        cqe[61] = (uint8_t)entry;
        cqe[63] = (uint8_t)(2u << 4);
        CHECK(realmlx5_user_decode(cqe, lookup, NULL, &c) == -1); // No queue named.
        write_be32(cqe + 32, 0x4243);
        CHECK(realmlx5_user_decode(cqe, lookup, NULL, &c) == -1 && srq.pending == before); // Not one of this process's.
        write_be32(cqe + 32, 0x4242);
        CHECK(realmlx5_user_decode(cqe, lookup, NULL, &c) == 1 && c.id == id && c.qpn == 0x99 && c.user && !c.status &&
              srq.pending == before - 1);
        CHECK(realmlx5_user_decode(cqe, lookup, NULL, &c) == -1); // The entry is free again.
    }
}
int main(void) {
    shared_queue();
    static uint8_t page[16384] __attribute__((aligned(16384)));
    for (unsigned i = 0; i < 32; ++i)
        page[i * 64 + 63] = 0xf1; // Fresh CQ: invalid opcode, owner 1.
    qps[0].qpn = 0x123456;
    qps[1].qpn = 0x000042;
    struct realmlx5_user_completion c;
    uint8_t cqe[64];
    // Not live until the kernel publishes the marker.
    CHECK(realmlx5_cq_entry(page, 5, 0, cqe) == -1);
    realmlx5_cq_set_live(page, 5, 1);
    realmlx5_cq_set_consumer(page, 5, 0);
    CHECK(realmlx5_cq_consumer(page, 5) == 0 && realmlx5_cq_entry(page, 5, 0, cqe) == 0 &&
          realmlx5_cq_observe(page, 5) == 0);
    // Queue mirror: credits, slot reuse and rollback follow the kernel rules.
    struct realmlx5_user_queue *q = &qps[0].sends;
    for (unsigned i = 0; i < 31; ++i)
        CHECK(realmlx5_user_queue_post(q, 1000 + i, 0x08, 4096));
    CHECK(!realmlx5_user_queue_post(q, 2000, 0x10, 4096) && q->pending == 31 && q->producer == 31);
    realmlx5_user_queue_rollback(q, 2);
    CHECK(q->pending == 29 && q->producer == 29 && !q->records[29].occupied);
    CHECK(realmlx5_user_queue_post(q, 1029, 0x10, 64) && realmlx5_user_queue_post(q, 1030, 0x0a, 16));
    // A WRITE, a READ and a SEND complete in order through hardware CQEs.
    emit(page, 0, 0x123456, 0, 0, 0, 0);
    CHECK(realmlx5_cq_entry(page, 5, 0, cqe) == 1 && realmlx5_user_decode(cqe, lookup, NULL, &c) == 1);
    CHECK(c.id == 1000 && c.status == 0 && c.opcode == 1 && c.bytes == 0 && c.qpn == 0x123456 && c.vendor == 0);
    CHECK(realmlx5_cq_entry(page, 5, 0, cqe) == 1 &&
          realmlx5_user_decode(cqe, lookup, NULL, &c) == -1); // Duplicate CQE.
    for (uint16_t i = 1; i < 29; ++i) {
        emit(page, i, 0x123456, i, 0, 0, 0);
        CHECK(realmlx5_cq_entry(page, 5, i, cqe) == 1 && realmlx5_user_decode(cqe, lookup, NULL, &c) == 1 &&
              c.id == 1000u + i);
    }
    emit(page, 29, 0x123456, 29, 0, 0, 0);
    CHECK(realmlx5_cq_entry(page, 5, 29, cqe) == 1 && realmlx5_user_decode(cqe, lookup, NULL, &c) == 1 &&
          c.id == 1029 && c.opcode == 2 && c.bytes == 64);
    emit(page, 30, 0x123456, 30, 0, 0, 0);
    CHECK(realmlx5_cq_entry(page, 5, 30, cqe) == 1 && realmlx5_user_decode(cqe, lookup, NULL, &c) == 1 &&
          c.id == 1030 && c.opcode == 0 && c.bytes == 0);
    CHECK(q->pending == 0);
    // Error completion keeps the work ID and carries the hardware syndrome.
    CHECK(realmlx5_user_queue_post(q, 77, 0x10, 4096));
    emit(page, 31, 0x123456, 31, 13, 0x13, 0);
    CHECK(realmlx5_cq_entry(page, 5, 31, cqe) == 1 && realmlx5_user_decode(cqe, lookup, NULL, &c) == 1);
    CHECK(c.id == 77 && c.status == 10 && c.vendor == 0x4213 && c.opcode == 2 && c.bytes == 0);
    // Wraparound: index 32 uses owner phase 1 on slot 0, and the stale entry
    // at slot 0 (phase 0) must read as empty before the NIC rewrites it.
    CHECK(realmlx5_cq_entry(page, 5, 32, cqe) == 0);
    CHECK(realmlx5_user_queue_post(q, 88, 0x08, 4096));
    emit(page, 32, 0x123456, 32, 0, 0, 0);
    CHECK(realmlx5_cq_entry(page, 5, 32, cqe) == 1 && realmlx5_user_decode(cqe, lookup, NULL, &c) == 1 && c.id == 88);
    // Receive completions: byte count, oversize, immediate formats.
    struct realmlx5_user_queue *r = &qps[1].receives;
    CHECK(realmlx5_user_queue_post(r, 500, 0x0a, 4096) && realmlx5_user_queue_post(r, 501, 0x0a, 64) &&
          realmlx5_user_queue_post(r, 502, 0x0a, 64));
    emit(page, 33, 0x42, 0, 2, 0, 4000);
    CHECK(realmlx5_cq_entry(page, 5, 33, cqe) == 1 && realmlx5_user_decode(cqe, lookup, NULL, &c) == 1 && c.id == 500 &&
          c.opcode == 128 && c.bytes == 4000 && c.status == 0);
    emit(page, 34, 0x42, 1, 2, 0, 65);
    CHECK(realmlx5_cq_entry(page, 5, 34, cqe) == 1 && realmlx5_user_decode(cqe, lookup, NULL, &c) == 1 && c.id == 501 &&
          c.status == 1 && c.bytes == 0);
    emit(page, 35, 0x42, 2, 3, 0, 16);
    memcpy(page + (35u & 31u) * 64 + 36, "\x0a\x0b\x0c\x0d", 4);
    CHECK(realmlx5_cq_entry(page, 5, 35, cqe) == 1 && realmlx5_user_decode(cqe, lookup, NULL, &c) == 1 && c.id == 502 &&
          c.status == 0);
    CHECK(c.opcode == 128 && c.bytes == 16 && c.flags == 2 && !memcmp(&c.immediate, "\x0a\x0b\x0c\x0d", 4));
    // A responder error goes to the receive queue.
    CHECK(realmlx5_user_queue_post(r, 503, 0x0a, 64));
    emit(page, 36, 0x42, 3, 14, 0x05, 0);
    CHECK(realmlx5_cq_entry(page, 5, 36, cqe) == 1 && realmlx5_user_decode(cqe, lookup, NULL, &c) == 1 && c.id == 503 &&
          c.status == 5 && c.opcode == 128);
    // A WRITE with immediate consumes a receive entry and reports the written
    // length; SEND with invalidate is still refused rather than faked.
    CHECK(realmlx5_user_queue_post(r, 504, 0x0a, 64) && realmlx5_user_queue_post(r, 505, 0x0a, 64));
    emit(page, 42, 0x42, 4, 1, 0, 8192);
    CHECK(realmlx5_cq_entry(page, 5, 42, cqe) == 1 && realmlx5_user_decode(cqe, lookup, NULL, &c) == 1 && c.id == 504 &&
          c.opcode == 129 && c.bytes == 8192 && c.flags == 2);
    emit(page, 43, 0x42, 5, 4, 0, 8);
    CHECK(realmlx5_cq_entry(page, 5, 43, cqe) == 1 && realmlx5_user_decode(cqe, lookup, NULL, &c) == 1 && c.id == 505 &&
          c.status == 0 && c.opcode == 128 && c.flags == 8);
    {
        // A request of three blocks holds three slots and goes as one; the
        // completion of a later request covers an unsignalled one's blocks.
        struct realmlx5_user_queue wide;
        realmlx5_user_queue_reset(&wide);
        struct realmlx5_user_record done;
        CHECK(realmlx5_user_queue_post_blocks(&wide, 700, REALMLX5_WQE_UMR, 0, 1, 3) && wide.producer == 3 &&
              wide.pending == 3);
        CHECK(!realmlx5_user_queue_complete_through(&wide, 1, &done) &&
              !realmlx5_user_queue_complete_through(&wide, 2, &done));
        CHECK(realmlx5_user_queue_post_blocks(&wide, 701, 0x0a, 64, 0, 2) &&
              realmlx5_user_queue_post_blocks(&wide, 702, 0x08, 64, 1, 1) && wide.pending == 6);
        CHECK(realmlx5_user_queue_complete_through(&wide, 0, &done) && done.id == 700 &&
              done.opcode == REALMLX5_WQE_UMR && wide.pending == 3 && wide.head == 3);
        CHECK(realmlx5_user_queue_complete_through(&wide, 5, &done) && done.id == 702 && wide.pending == 0 &&
              wide.head == 6);
        CHECK(!realmlx5_user_queue_can_post_blocks(&wide, 32) && realmlx5_user_queue_can_post_blocks(&wide, 31));
        // A queue its owner posts to takes every slot; sized as Linux sizes one.
        struct realmlx5_user_queue whole;
        realmlx5_user_queue_reset(&whole);
        whole.whole = 1;
        CHECK(realmlx5_user_queue_can_post_blocks(&whole, 32) && !realmlx5_user_queue_can_post_blocks(&whole, 33));
        for (unsigned i = 0; i < 32; ++i)
            CHECK(realmlx5_user_queue_post(&whole, i, 0x08, 1));
        CHECK(!realmlx5_user_queue_can_post(&whole) && whole.pending == 32);
        CHECK(realmlx5_sq_log(64, 1, 1) == 6 && realmlx5_sq_requests(6, 1, 1) == 64 && realmlx5_sq_log(64, 1, 0) == 7 &&
              realmlx5_sq_requests(7, 1, 0) == 127);
        CHECK(realmlx5_sq_log(100, 3, 1) == 9 && realmlx5_sq_requests(9, 3, 1) == 170);
    }
    // A WRITE with immediate completes on the send side as a WRITE.
    CHECK(realmlx5_user_queue_post(q, 606, 0x09, 4096));
    emit(page, 44, 0x123456, (uint16_t)(q->producer - 1), 0, 0, 0);
    CHECK(realmlx5_cq_entry(page, 5, 44, cqe) == 1 && realmlx5_user_decode(cqe, lookup, NULL, &c) == 1 && c.id == 606 &&
          c.opcode == 1 && c.flags == 0);
    // Unknown QP, wrong queue and unsupported opcodes are rejected.
    emit(page, 37, 0x999999, 0, 0, 0, 0);
    CHECK(realmlx5_cq_entry(page, 5, 37, cqe) == 1 && realmlx5_user_decode(cqe, lookup, NULL, &c) == -1);
    emit(page, 38, 0x42, 9, 0, 0, 0); // No send record with counter 9.
    CHECK(realmlx5_cq_entry(page, 5, 38, cqe) == 1 && realmlx5_user_decode(cqe, lookup, NULL, &c) == -1);
    emit(page, 39, 0x42, 0, 7, 0, 0);
    CHECK(realmlx5_cq_entry(page, 5, 39, cqe) == 1 && realmlx5_user_decode(cqe, lookup, NULL, &c) == -1);
    // 16-bit counter rollover and 24-bit consumer rollover stay consistent.
    realmlx5_user_queue_reset(q);
    q->producer = 65535;
    CHECK(realmlx5_user_queue_post(q, 9001, 0x08, 1) && realmlx5_user_queue_post(q, 9002, 0x08, 1));
    emit(page, 40, 0x123456, 65535, 0, 0, 0);
    CHECK(realmlx5_cq_entry(page, 5, 40, cqe) == 1 && realmlx5_user_decode(cqe, lookup, NULL, &c) == 1 && c.id == 9001);
    emit(page, 41, 0x123456, 0, 0, 0, 0);
    CHECK(realmlx5_cq_entry(page, 5, 41, cqe) == 1 && realmlx5_user_decode(cqe, lookup, NULL, &c) == 1 && c.id == 9002);
    realmlx5_cq_set_consumer(page, 5, 0xffffffu);
    CHECK(realmlx5_cq_consumer(page, 5) == 0xffffffu);
    CHECK(((realmlx5_cq_consumer(page, 5) + 1u) & 0xffffffu) == 0);
    // Retired CQ reads as not live.
    realmlx5_cq_set_live(page, 5, 0);
    CHECK(realmlx5_cq_entry(page, 5, 41, cqe) == -1 && realmlx5_cq_observe(page, 5) == -1);
    // Ring sizes: one slot stays free; the smallest ring is the original page.
    CHECK(realmlx5_cq_log(0) == 0 && realmlx5_cq_log(1) == 5 && realmlx5_cq_log(31) == 5 && realmlx5_cq_log(32) == 6);
    CHECK(realmlx5_cq_log(4095) == 12 && realmlx5_cq_log(4096) == 13 && realmlx5_cq_log(16383) == 14 &&
          realmlx5_cq_log(16384) == 0);
    CHECK(realmlx5_cq_dbr_offset(5) == 4096 && realmlx5_cq_live_offset(5) == 8192 && realmlx5_cq_map_bytes(5) == 16384);
    CHECK(realmlx5_cq_dbr_offset(6) == 4096 && realmlx5_cq_dbr_offset(7) == 8192 && realmlx5_cq_map_bytes(7) == 16384);
    CHECK(realmlx5_cq_dbr_offset(12) == 262144 && realmlx5_cq_live_offset(12) == 266240 &&
          realmlx5_cq_map_bytes(12) == 278528);
    // A 4096-entry ring: entries, owner phase and the consumer record all
    // follow the ring size; nothing reads the smallest ring's offsets.
    static uint8_t deep_page[278528] __attribute__((aligned(16384)));
    for (unsigned i = 0; i < 4096; ++i)
        deep_page[i * 64 + 63] = 0xf1;
    CHECK(realmlx5_cq_observe(deep_page, 12) == -1);
    realmlx5_cq_set_live(deep_page, 12, 1);
    realmlx5_cq_set_consumer(deep_page, 12, 4090);
    CHECK(realmlx5_cq_consumer(deep_page, 12) == 4090 && realmlx5_cq_observe(deep_page, 12) == 0);
    CHECK(deep_page[8192] == 0 && deep_page[4096] == 0); // The smallest ring's record and live word are entries here.
    static struct realmlx5_user_record storage[1024];
    struct realmlx5_user_queue *dq = &qps[1].sends;
    realmlx5_user_queue_bind(dq, storage, 1024);
    for (unsigned i = 0; i < 1023; ++i)
        CHECK(realmlx5_user_queue_post(dq, 70000 + i, 0x08, 64));
    CHECK(!realmlx5_user_queue_post(dq, 1, 0x08, 64) && dq->pending == 1023 && !realmlx5_user_queue_can_post(dq));
    for (unsigned i = 0; i < 10; ++i) { // Across the ring's end and its owner phase.
        const uint32_t index = 4090 + i;
        uint8_t *e = deep_page + (index & 4095u) * 64;
        memset(e, 0, 64);
        write_be32(e + 56, 0x000042);
        e[60] = (uint8_t)(i >> 8);
        e[61] = (uint8_t)i;
        e[63] = (uint8_t)((index >> 12) & 1u);
        CHECK(realmlx5_cq_entry(deep_page, 12, index, cqe) == 1 &&
              realmlx5_cq_entry_ready(deep_page, 12, index + 1) == 0);
        CHECK(realmlx5_user_decode(cqe, lookup, NULL, &c) == 1 && c.id == 70000 + i && c.qpn == 0x42);
        CHECK(realmlx5_user_decode(cqe, lookup, NULL, &c) == -1); // A duplicate counter is refused.
    }
    CHECK(dq->pending == 1013 && realmlx5_user_queue_post(dq, 80000, 0x08, 64));
    realmlx5_user_queue_rollback(dq, 1);
    CHECK(dq->pending == 1013 && dq->producer == 1023);
    realmlx5_user_queue_clear(dq);
    CHECK(!dq->pending && !dq->producer && dq->deep == storage && realmlx5_user_queue_mask(dq) == 1023);
    realmlx5_user_queue_reset(dq);
    CHECK(!dq->deep && realmlx5_user_queue_mask(dq) == 31);
    // Unsignalled sends in the mirror: the completion of a later request
    // releases them; one that fails completes itself; a skipped signalled
    // request is refused and changes nothing.
    realmlx5_user_queue_reset(q);
    for (unsigned i = 0; i < 6; ++i)
        CHECK(realmlx5_user_queue_post_signal(q, 500 + i, 0x08, 64, i == 5));
    {
        uint8_t e[64] = {0};
        write_be32(e + 56, 0x123456);
        e[60] = 0;
        e[61] = 6;
        e[63] = 0;
        CHECK(realmlx5_user_decode(e, lookup, NULL, &c) == -1 && q->pending == 6);
        e[61] = 5;
        CHECK(realmlx5_user_decode(e, lookup, NULL, &c) == 1 && c.id == 505 && c.opcode == 1 && !q->pending);
        CHECK(realmlx5_user_queue_post_signal(q, 600, 0x08, 64, 0) &&
              realmlx5_user_queue_post_signal(q, 601, 0x08, 64, 0) &&
              realmlx5_user_queue_post_signal(q, 602, 0x08, 64, 1) &&
              realmlx5_user_queue_post_signal(q, 603, 0x08, 64, 1));
        e[61] = 9;
        CHECK(realmlx5_user_decode(e, lookup, NULL, &c) == -1 && q->pending == 4); // 602 still waits.
        e[61] = 7;
        e[63] = 13 << 4;
        e[55] = 0x13;
        CHECK(realmlx5_user_decode(e, lookup, NULL, &c) == 1 && c.id == 601 && c.status == 10 && q->pending == 2);
        e[61] = 8;
        e[55] = 0x05;
        CHECK(realmlx5_user_decode(e, lookup, NULL, &c) == 1 && c.id == 602 && c.status == 5);
        e[61] = 9;
        CHECK(realmlx5_user_decode(e, lookup, NULL, &c) == 1 && c.id == 603 && !q->pending);
    }
    printf("PASS %u userspace completion mirror/decode checks (synthetic CQ page, no hardware)\n", checks);
    return 0;
}
