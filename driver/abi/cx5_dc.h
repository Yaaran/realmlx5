/* SPDX-License-Identifier: Apache-2.0 */
/* DC (dynamically connected) queue pairs: what the process's provider and
 * the kernel driver say to each other beside the standard verbs. Each record
 * travels in the driver's part of a verbs command or reply, starts with its
 * magic, and is looked for at every four-byte step, so neither side depends
 * on how long the library's own part is. */
#ifndef REALMLX5_CX5_DC_H
#define REALMLX5_CX5_DC_H
#include <stdint.h>
#include <string.h>

#define REALMLX5_DC_CREATE_MAGIC 0x31434452u /* "RDC1": with create_qp of the driver's type */
#define REALMLX5_DC_READY_MAGIC 0x32434452u  /* "RDC2": answers a target's move to ready-to-receive */
#define REALMLX5_AH_MAGIC 0x31484152u        /* "RAH1": answers create_ah */
#define REALMLX5_ECE_MAGIC 0x31434552u /* "REC1": with modify_qp, the connection-establishment options it carries */
#define REALMLX5_DC_INITIATOR 1u
#define REALMLX5_DC_TARGET 2u
#define REALMLX5_QPT_DRIVER 0xffu /* the verbs type both kinds are created as */

struct realmlx5_dc_create {
    uint32_t magic, kind;
    uint64_t access_key;
};
struct realmlx5_dc_ready {
    uint32_t magic, number;
};
struct realmlx5_ece_record {
    uint32_t magic, options;
};
/* With create_qp: how short data may be carried in completion entries. It
 * is, as on Linux, for a queue pair whose completion queue its process
 * reads itself (what it receives; and what its reads and atomics bring back
 * when every request is signalled), unless forbidden here; "allowed" lifts
 * the every-request condition (mlx5dv's two creation flags). */
#define REALMLX5_QP_CREATE_MAGIC 0x31505152u /* "RQP1" */
#define REALMLX5_QP_NO_SCATTER 1u
#define REALMLX5_QP_ALLOW_SCATTER 2u
struct realmlx5_qp_create {
    uint32_t magic, flags;
};
struct realmlx5_ah_reply {
    uint32_t magic;
    uint8_t mac[6];
    uint8_t reserved[2];
};

/* Where a record with `magic` starts in `bytes`, or -1. */
static inline long realmlx5_record_find(const void *bytes, size_t length, uint32_t magic) {
    for (size_t at = 0; at + 4 <= length; at += 4) {
        uint32_t word;
        memcpy(&word, (const uint8_t *)bytes + at, 4);
        if (word == magic) return (long)at;
    }
    return -1;
}
#endif
