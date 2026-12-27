/* SPDX-License-Identifier: Apache-2.0 */
/* The mlx5 "direct verbs" an application on macOS can use: the calls that
 * hand it its queues so that it writes requests and reads completions
 * itself. The realmlx5 provider library exports them under rdma-core's names
 * and with rdma-core's structure layouts, so a program written against
 * <infiniband/mlx5dv.h> needs that header and nothing from here. This file
 * declares the same few for a program that has no such header. Link the
 * provider library as `mlx5`.
 *
 * What changes once an object has been through mlx5dv_init_obj:
 *   completion queue  the kernel and ibv_poll_cq no longer read it; the
 *                     caller keeps the consumer record at dbrec[0];
 *   queue pair        ibv_post_send and ibv_post_recv are refused; its
 *                     completion queues must have been handed over first;
 *   shared receive    ibv_post_srq_recv is refused; the caller links the
 *   queue             entries (32 bytes each: a 16-byte header, one buffer).
 * A context must be opened after the first mlx5dv_is_supported call. */
#ifndef REALMLX5_APPLE_VERBS_DV_H
#define REALMLX5_APPLE_VERBS_DV_H
#include "apple_verbs_dc.h"
#ifdef __APPLE__
#include <stdbool.h>
#include <sys/types.h>
#include "cx5_srq_verbs.h"
struct mlx5dv_qp {
    uint32_t *dbrec; /* [0] receives posted, [1] send blocks posted */
    struct {
        void *buf;
        uint32_t wqe_cnt, stride;
    } sq, rq;
    struct {
        void *reg;
        uint32_t size;
    } bf; /* the doorbell register; size 0: no BlueFlame */
    uint64_t comp_mask;
    off_t uar_mmap_offset;
    uint32_t tirn, tisn, rqn, sqn;
    uint64_t tir_icm_addr;
};
struct mlx5dv_cq {
    void *buf;
    uint32_t *dbrec;
    uint32_t cqe_cnt, cqe_size;
    void *cq_uar;
    uint32_t cqn;
    uint64_t comp_mask;
};
struct mlx5dv_srq {
    void *buf;
    uint32_t *dbrec;
    uint32_t stride, head, tail;
    uint64_t comp_mask;
    uint32_t srqn;
};
struct mlx5dv_ah {
    void *av;
    uint64_t comp_mask;
};
struct mlx5dv_pd {
    uint32_t pdn;
    uint64_t comp_mask;
};
struct mlx5dv_obj {
    struct {
        struct ibv_qp *in;
        struct mlx5dv_qp *out;
    } qp;
    struct {
        struct ibv_cq *in;
        struct mlx5dv_cq *out;
    } cq;
    struct {
        struct ibv_srq *in;
        struct mlx5dv_srq *out;
    } srq;
    struct {
        void *in, *out;
    } rwq, dm;
    struct {
        struct ibv_ah *in;
        struct mlx5dv_ah *out;
    } ah;
    struct {
        struct ibv_pd *in;
        struct mlx5dv_pd *out;
    } pd;
    struct {
        void *in, *out;
    } devx;
};
enum {
    MLX5DV_OBJ_QP = 1 << 0,
    MLX5DV_OBJ_CQ = 1 << 1,
    MLX5DV_OBJ_SRQ = 1 << 2,
    MLX5DV_OBJ_AH = 1 << 5,
    MLX5DV_OBJ_PD = 1 << 6
};
/* rdma-core's extended completion-queue attributes, which Apple's header
 * names and does not define, and the mlx5 additions to them. */
struct ibv_cq_init_attr_ex {
    uint32_t cqe;
    void *cq_context;
    struct ibv_comp_channel *channel;
    uint32_t comp_vector;
    uint64_t wc_flags;
    uint32_t comp_mask, flags;
    struct ibv_pd *parent_domain;
};
enum { IBV_CQ_INIT_ATTR_MASK_FLAGS = 1 << 0 };
enum { IBV_CREATE_CQ_ATTR_SINGLE_THREADED = 1 << 0, IBV_CREATE_CQ_ATTR_IGNORE_OVERRUN = 1 << 1 };
enum { MLX5DV_CQ_INIT_ATTR_MASK_CQE_SIZE = 1 << 2 };
struct mlx5dv_cq_init_attr {
    uint64_t comp_mask;
    uint8_t cqe_comp_res_format;
    uint32_t flags;
    uint16_t cqe_size;
};
/* 64-byte entries only. With IBV_CREATE_CQ_ATTR_IGNORE_OVERRUN the queue is
 * the caller's from the start and its consumer record need not be written.
 * rdma-core returns the extended type; here it is the plain queue. */
struct ibv_cq *mlx5dv_create_cq(struct ibv_context *context, struct ibv_cq_init_attr_ex *attr,
                                struct mlx5dv_cq_init_attr *dv);
bool mlx5dv_is_supported(struct ibv_device *device);
int mlx5dv_init_obj(struct mlx5dv_obj *obj, uint64_t type);
/* DevX: commands the program builds itself, as in rdma-core's mlx5dv.h.
 * mlx5dv_open_device with MLX5DV_CONTEXT_FLAGS_DEVX opens a context whose
 * protection domains and queues such commands may name; it needs an
 * administrator and returns NULL otherwise. In that context a completion
 * queue made through verbs cannot have a completion channel, and there is
 * no XRC. mlx5dv_init_obj(MLX5DV_OBJ_PD) gives a domain's number there.
 * Events: completions (event 0) of completion queues and the events of
 * queue pairs made with mlx5dv_devx_obj_create; only the cookie is reported. */
enum { MLX5DV_CONTEXT_FLAGS_DEVX = 1 << 0 };
struct mlx5dv_context_attr {
    uint32_t flags;
    uint64_t comp_mask;
    void *fds;
};
struct ibv_context *mlx5dv_open_device(struct ibv_device *device, struct mlx5dv_context_attr *attr);
struct mlx5dv_devx_obj;
struct mlx5dv_devx_umem {
    uint32_t umem_id;
};
struct mlx5dv_devx_uar {
    void *reg_addr, *base_addr;
    uint32_t page_id;
    off_t mmap_off;
    uint64_t comp_mask;
};
struct mlx5dv_devx_event_channel {
    int fd;
};
struct mlx5dv_devx_async_event_hdr {
    uint64_t cookie;
    uint8_t out_data[];
};
int mlx5dv_devx_general_cmd(struct ibv_context *context, const void *in, size_t inlen, void *out, size_t outlen);
struct mlx5dv_devx_obj *mlx5dv_devx_obj_create(struct ibv_context *context, const void *in, size_t inlen, void *out,
                                               size_t outlen);
int mlx5dv_devx_obj_query(struct mlx5dv_devx_obj *obj, const void *in, size_t inlen, void *out, size_t outlen);
int mlx5dv_devx_obj_modify(struct mlx5dv_devx_obj *obj, const void *in, size_t inlen, void *out, size_t outlen);
int mlx5dv_devx_obj_destroy(struct mlx5dv_devx_obj *obj);
struct mlx5dv_devx_umem *mlx5dv_devx_umem_reg(struct ibv_context *context, void *addr, size_t size, uint32_t access);
int mlx5dv_devx_umem_dereg(struct mlx5dv_devx_umem *umem);
struct mlx5dv_devx_uar *mlx5dv_devx_alloc_uar(struct ibv_context *context, uint32_t flags);
void mlx5dv_devx_free_uar(struct mlx5dv_devx_uar *uar);
int mlx5dv_devx_query_eqn(struct ibv_context *context, uint32_t vector, uint32_t *eqn);
struct mlx5dv_devx_event_channel *mlx5dv_devx_create_event_channel(struct ibv_context *context, int flags);
void mlx5dv_devx_destroy_event_channel(struct mlx5dv_devx_event_channel *channel);
int mlx5dv_devx_subscribe_devx_event(struct mlx5dv_devx_event_channel *channel, struct mlx5dv_devx_obj *obj,
                                     uint16_t events_sz, uint16_t events_num[], uint64_t cookie);
ssize_t mlx5dv_devx_get_event(struct mlx5dv_devx_event_channel *channel, struct mlx5dv_devx_async_event_hdr *event,
                              size_t bytes);
#endif
#endif
