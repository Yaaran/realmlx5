/* SPDX-License-Identifier: Apache-2.0 */
/* Verbs that Apple's librdma exports and its <infiniband/verbs.h> does not
 * declare, with the types they take. The layouts and numbers are rdma-core's,
 * which Apple's library follows. With realmlx5 they do what they do on Linux:
 *
 *   ibv_attach_mcast, ibv_detach_mcast
 *                    a datagram queue pair's multicast groups. An address
 *                    handle to a group's address is made as any other.
 *   ibv_modify_cq    event moderation: the completions (cq_count) or the
 *                    microseconds (cq_period, up to 4095) after which an
 *                    armed queue reports its event.
 *   ibv_resize_cq    (declared by Apple) succeeds for a size the queue
 *                    already holds; a queue is not made larger.
 *
 * Shared receive queues, with ibv_modify_srq and its limit event, are in
 * cx5_srq_verbs.h, which this includes; the events are in cx5_async_verbs.h.
 *
 * Include this header, or another of this directory's, BEFORE any
 * <infiniband/verbs.h> of your own: Apple's header names struct
 * ibv_modify_cq_attr without defining it, and ibv_modify_cq takes the
 * structure defined here only if its name was declared first. On other
 * systems this header only includes <infiniband/verbs.h>. */
#ifndef REALMLX5_APPLE_VERBS_MORE_H
#define REALMLX5_APPLE_VERBS_MORE_H
#ifdef __APPLE__
#include <stdint.h>
struct ibv_modify_cq_attr;
#include "cx5_srq_verbs.h" /* Apple's header, then the shared receive queue it also omits. */
struct ibv_moderate_cq {
    uint16_t cq_count;
    uint16_t cq_period;
};
struct ibv_modify_cq_attr {
    uint32_t attr_mask;
    struct ibv_moderate_cq moderate;
};
enum ibv_cq_attr_mask { IBV_CQ_ATTR_MODERATE = 1 << 0, IBV_CQ_ATTR_RESERVED = 1 << 1 };
int ibv_attach_mcast(struct ibv_qp *qp, const union ibv_gid *gid, uint16_t lid);
int ibv_detach_mcast(struct ibv_qp *qp, const union ibv_gid *gid, uint16_t lid);
#else
#include <infiniband/verbs.h>
#endif
#endif
