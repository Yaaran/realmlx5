/* SPDX-License-Identifier: Apache-2.0 */
// Original read-only completion observation ABI, shared by our kernel and
// userspace providers. Observation is only a hint: the kernel consumes CQEs.
#pragma once
#include <stdint.h>

// A completion queue of 2^log entries (64 bytes each) is one buffer: the
// entries, then the doorbell record on the next 4 KiB boundary, then the live
// word 4 KiB after that. The mapping covers whole 16 KiB host pages. At the
// smallest size (log 5) this is the original 16 KiB page with the record at
// 4096 and the live word at 8192.
#define REALMLX5_CQ_MIN_LOG 5u
#define REALMLX5_CQ_MAX_LOG 14u
#define REALMLX5_CQ_LIVE_MAGIC 0x4d434401u
static inline uint32_t realmlx5_cq_dbr_offset(unsigned log) {
    return ((64u << log) + 4095u) & ~4095u;
}
static inline uint32_t realmlx5_cq_live_offset(unsigned log) {
    return realmlx5_cq_dbr_offset(log) + 4096u;
}
static inline uint32_t realmlx5_cq_map_bytes(unsigned log) {
    return (realmlx5_cq_live_offset(log) + 4096u + 16383u) & ~16383u;
}
// Ring size for a request of `entries` completions: one slot always stays
// free, as in the work queues. 0 when the request cannot be served.
static inline unsigned realmlx5_cq_log(uint32_t entries) {
    if (!entries) return 0;
    for (unsigned log = REALMLX5_CQ_MIN_LOG; log <= REALMLX5_CQ_MAX_LOG; ++log)
        if (entries <= (1u << log) - 1u) return log;
    return 0;
}

static inline void realmlx5_cq_set_live(void *buffer, unsigned log, int live) {
    __atomic_store_n((uint32_t *)((uint8_t *)buffer + realmlx5_cq_live_offset(log)), live ? REALMLX5_CQ_LIVE_MAGIC : 0,
                     __ATOMIC_RELEASE);
}
static inline int realmlx5_cq_is_live(const void *buffer, unsigned log) {
    return __atomic_load_n((const uint32_t *)((const uint8_t *)buffer + realmlx5_cq_live_offset(log)),
                           __ATOMIC_ACQUIRE) == REALMLX5_CQ_LIVE_MAGIC;
}
/* In the driver's part of a create request: what the process asks of the
 * queue. Ignore overrun: for a process that will read the queue itself and
 * never write the consumer record (mlx5dv_create_cq passes it on). */
#define REALMLX5_CQ_CREATE_MAGIC 0x31514352u /* "RCQ1" */
#define REALMLX5_CQ_IGNORE_OVERRUN 1u
/* 128-byte entries, only with ignore overrun: the queue is its process's from
 * the start. Its buffer is laid out as a queue of twice the entries of 64
 * bytes is (the record, the live word and the mapping are where that queue
 * has them), so every size above is asked with realmlx5_cq_wide_log. */
#define REALMLX5_CQ_WIDE 2u
static inline unsigned realmlx5_cq_wide_log(uint32_t entries) {
    const unsigned log = realmlx5_cq_log(entries);
    return log ? log + 1u : 0u;
}
struct realmlx5_cq_create {
    uint32_t magic, flags;
};
/* The card's number for this queue, beside the live word: a process that
 * keeps the queue itself needs it to ask for the next event. */
static inline void realmlx5_cq_set_number(void *buffer, unsigned log, uint32_t number) {
    __atomic_store_n((uint32_t *)((uint8_t *)buffer + realmlx5_cq_live_offset(log) + 4u), number, __ATOMIC_RELEASE);
}
static inline uint32_t realmlx5_cq_number(const void *buffer, unsigned log) {
    return __atomic_load_n((const uint32_t *)((const uint8_t *)buffer + realmlx5_cq_live_offset(log) + 4u),
                           __ATOMIC_ACQUIRE);
}
static inline void realmlx5_cq_set_consumer(void *buffer, unsigned log, uint32_t consumer) {
    // The actual NIC doorbell record, in network byte order; one aligned
    // atomic store also makes observation safe across 24-bit wraparound.
    __atomic_store_n((uint32_t *)((uint8_t *)buffer + realmlx5_cq_dbr_offset(log)),
                     __builtin_bswap32(consumer & 0xffffffu), __ATOMIC_RELEASE);
}
// The kernel-published consumer index (24 bits, as the NIC doorbell record).
static inline uint32_t realmlx5_cq_consumer(const void *buffer, unsigned log) {
    return __builtin_bswap32(__atomic_load_n((const uint32_t *)((const uint8_t *)buffer + realmlx5_cq_dbr_offset(log)),
                                             __ATOMIC_ACQUIRE)) &
           0xffffffu;
}
// Whether the hardware has published the entry at ring `index`: 1 when its
// owner phase matches and it is not the invalid opcode, 0 when the slot is
// still empty, -1 when the kernel has retired this CQ or is not ready.
static inline int realmlx5_cq_entry_ready(const void *buffer, unsigned log, uint32_t index) {
    const uint8_t *bytes = (const uint8_t *)buffer;
    if (!realmlx5_cq_is_live(buffer, log)) return -1;
    const uint8_t owner = __atomic_load_n(bytes + (index & ((1u << log) - 1u)) * 64 + 63, __ATOMIC_ACQUIRE);
    return (owner >> 4) != 15 && (owner & 1u) == ((index >> log) & 1u);
}
// Copies one published 64-byte entry after the owner byte has been observed
// with acquire ordering, so the remaining bytes are read after the NIC's write.
static inline int realmlx5_cq_entry(const void *buffer, unsigned log, uint32_t index, uint8_t cqe[64]) {
    const int ready = realmlx5_cq_entry_ready(buffer, log, index);
    if (ready != 1) return ready;
    const volatile uint8_t *entry = (const volatile uint8_t *)buffer + (index & ((1u << log) - 1u)) * 64;
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    for (unsigned i = 0; i < 64; ++i)
        cqe[i] = entry[i];
    return 1;
}
static inline int realmlx5_cq_observe(const void *buffer, unsigned log) {
    if (!realmlx5_cq_is_live(buffer, log)) return -1;
    // The record holds 24 bits; the owner phase needs bit `log`, at most 12.
    return realmlx5_cq_entry_ready(buffer, log, realmlx5_cq_consumer(buffer, log));
}
