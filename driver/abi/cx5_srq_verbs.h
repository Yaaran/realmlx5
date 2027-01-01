/* SPDX-License-Identifier: Apache-2.0 */
/* Shared receive queue declarations that Apple's <infiniband/verbs.h> leaves
 * out. Apple's librdma exports the functions (ibv_create_srq and the rest)
 * and its kernel core implements them; only the header is silent. The
 * layouts are rdma-core's, which Apple's library follows; only the leading
 * fields (context, srq_context, pd, handle) are relied on here. Include after
 * <infiniband/verbs.h>. */
#pragma once
#include <stdint.h>
#include <pthread.h>
struct ibv_modify_cq_attr; /* named by Apple's header and defined in apple_verbs_more.h */
#include <infiniband/verbs.h>

struct ibv_srq {
    struct ibv_context *context;
    void *srq_context;
    struct ibv_pd *pd;
    uint32_t handle;
    pthread_mutex_t mutex;
    pthread_cond_t cond;
    uint32_t events_completed;
};
struct ibv_srq_attr {
    uint32_t max_wr, max_sge, srq_limit;
};
/* What ibv_modify_srq changes. With realmlx5 the limit: one
 * IBV_EVENT_SRQ_LIMIT_REACHED once fewer receives than the limit are left
 * (ibv_query_srq reads it as 0 again after that). The size does not change,
 * as with Linux's mlx5. The limit named at creation means nothing. */
enum ibv_srq_attr_mask { IBV_SRQ_MAX_WR = 1 << 0, IBV_SRQ_LIMIT = 1 << 1 };
struct ibv_srq_init_attr {
    void *srq_context;
    struct ibv_srq_attr attr;
};

struct ibv_srq *ibv_create_srq(struct ibv_pd *, struct ibv_srq_init_attr *);
int ibv_destroy_srq(struct ibv_srq *);
int ibv_query_srq(struct ibv_srq *, struct ibv_srq_attr *);
int ibv_modify_srq(struct ibv_srq *, struct ibv_srq_attr *, int);
/* As rdma-core defines it: Apple's context operations have the slot. */
static inline int ibv_post_srq_recv(struct ibv_srq *srq, struct ibv_recv_wr *wr, struct ibv_recv_wr **bad) {
    return srq->context->ops.post_srq_recv(srq, wr, bad);
}
