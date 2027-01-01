/* SPDX-License-Identifier: Apache-2.0 */
/* XRC for applications on macOS.
 *
 * Apple's <infiniband/verbs.h> carries the XRC entries of the context table
 * (open_xrcd, create_srq_ex, create_qp_ex, open_qp, get_srq_num) and the
 * remote receive queue number in a send request, but not the types those
 * entries take nor the functions that call them. Include this header INSTEAD
 * of <infiniband/verbs.h>: it declares the types first, so that the table's
 * entries mean these, includes Apple's header, and then defines them.
 *
 * The layouts and names are the public ones of rdma-core's verbs.h (used
 * under its BSD terms); Apple's library reads these structures at the same
 * offsets. On other systems this header only includes <infiniband/verbs.h>. */
#ifndef REALMLX5_APPLE_VERBS_XRC_H
#define REALMLX5_APPLE_VERBS_XRC_H
#ifdef __APPLE__
struct ibv_xrcd;
struct ibv_xrcd_init_attr;
struct ibv_srq_init_attr_ex;
struct ibv_qp_init_attr_ex;
struct ibv_qp_open_attr;
#include "cx5_srq_verbs.h" /* Apple's header, then the shared receive queue it also omits. */
#else
#include <infiniband/verbs.h>
#endif
#ifdef __APPLE__
#include <errno.h>
#include <stdint.h>
struct ibv_xrcd {
    struct ibv_context *context;
};
enum { IBV_XRCD_INIT_ATTR_FD = 1 << 0, IBV_XRCD_INIT_ATTR_OFLAGS = 1 << 1 };
struct ibv_xrcd_init_attr {
    uint32_t comp_mask;
    int fd;
    int oflags;
};
enum ibv_srq_type { IBV_SRQT_BASIC, IBV_SRQT_XRC };
enum {
    IBV_SRQ_INIT_ATTR_TYPE = 1 << 0,
    IBV_SRQ_INIT_ATTR_PD = 1 << 1,
    IBV_SRQ_INIT_ATTR_XRCD = 1 << 2,
    IBV_SRQ_INIT_ATTR_CQ = 1 << 3
};
struct ibv_srq_init_attr_ex {
    void *srq_context;
    struct ibv_srq_attr attr;
    uint32_t comp_mask;
    enum ibv_srq_type srq_type;
    struct ibv_pd *pd;
    struct ibv_xrcd *xrcd;
    struct ibv_cq *cq;
    uint32_t tm_cap[2];
};
enum { IBV_QP_INIT_ATTR_PD = 1 << 0, IBV_QP_INIT_ATTR_XRCD = 1 << 1 };
struct ibv_qp_init_attr_ex {
    void *qp_context;
    struct ibv_cq *send_cq, *recv_cq;
    struct ibv_srq *srq;
    struct ibv_qp_cap cap;
    enum ibv_qp_type qp_type;
    int sq_sig_all;
    uint32_t comp_mask;
    struct ibv_pd *pd;
    struct ibv_xrcd *xrcd;
    /* Not used on macOS; here so that the structure has its public size. */
    uint32_t create_flags;
    uint16_t max_tso_header;
    void *rwq_ind_tbl;
    uint64_t rx_hash_conf[3];
    uint32_t source_qpn;
    uint64_t send_ops_flags;
};
enum {
    IBV_QP_OPEN_ATTR_NUM = 1 << 0,
    IBV_QP_OPEN_ATTR_XRCD = 1 << 1,
    IBV_QP_OPEN_ATTR_CONTEXT = 1 << 2,
    IBV_QP_OPEN_ATTR_TYPE = 1 << 3
};
struct ibv_qp_open_attr {
    uint32_t comp_mask;
    uint32_t qp_num;
    struct ibv_xrcd *xrcd;
    void *qp_context;
    enum ibv_qp_type qp_type;
};

static inline struct ibv_xrcd *ibv_open_xrcd(struct ibv_context *context, struct ibv_xrcd_init_attr *attr) {
    struct verbs_context *v = verbs_get_ctx_op(context, open_xrcd);
    if (!v) {
        errno = ENOSYS;
        return NULL;
    }
    return v->open_xrcd(context, attr);
}
static inline int ibv_close_xrcd(struct ibv_xrcd *xrcd) {
    struct verbs_context *v = verbs_get_ctx_op(xrcd->context, close_xrcd);
    return v ? v->close_xrcd(xrcd) : ENOSYS;
}
static inline struct ibv_srq *ibv_create_srq_ex(struct ibv_context *context, struct ibv_srq_init_attr_ex *attr) {
    struct verbs_context *v = verbs_get_ctx_op(context, create_srq_ex);
    if (!v) {
        errno = ENOSYS;
        return NULL;
    }
    return v->create_srq_ex(context, attr);
}
static inline int ibv_get_srq_num(struct ibv_srq *srq, uint32_t *number) {
    struct verbs_context *v = verbs_get_ctx_op(srq->context, get_srq_num);
    return v ? v->get_srq_num(srq, number) : ENOSYS;
}
static inline struct ibv_qp *ibv_create_qp_ex(struct ibv_context *context, struct ibv_qp_init_attr_ex *attr) {
    struct verbs_context *v = verbs_get_ctx_op(context, create_qp_ex);
    if (!v) {
        errno = ENOSYS;
        return NULL;
    }
    return v->create_qp_ex(context, attr);
}
static inline struct ibv_qp *ibv_open_qp(struct ibv_context *context, struct ibv_qp_open_attr *attr) {
    struct verbs_context *v = verbs_get_ctx_op(context, open_qp);
    if (!v) {
        errno = ENOSYS;
        return NULL;
    }
    return v->open_qp(context, attr);
}
#endif
#endif
