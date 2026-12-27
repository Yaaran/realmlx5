/* SPDX-License-Identifier: Apache-2.0 */
/* DC (dynamically connected) queue pairs for applications on macOS.
 *
 * DC has no place in the standard verbs: on Linux an application reaches it
 * through the mlx5 provider's own calls. The names and layouts below are the
 * public ones of rdma-core's mlx5dv.h (used under its BSD terms), so that
 * code written for them reads the same here. Include this header INSTEAD of
 * <infiniband/verbs.h>; on other systems it includes <infiniband/mlx5dv.h>.
 *
 * A DC target (DCT) receives from any number of initiators through one
 * shared receive queue; it has an access key and, once ready to receive, a
 * number. A DC initiator (DCI) is connected to nobody: every request names
 * its destination, an address handle with the target's number and key.
 *
 * With plain ibv_post_send the destination is set by realmlx5_dc_address and
 * holds for the requests posted after it. (On Linux the destination is set
 * per request with mlx5dv_wr_set_dc_addr, which belongs to the extended
 * posting interface this provider does not have.) An initiator needs
 * userspace posting: REALMLX5_USER_POST=1 and REALMLX5_CQ_MAP=2. */
#ifndef REALMLX5_APPLE_VERBS_DC_H
#define REALMLX5_APPLE_VERBS_DC_H
#include "apple_verbs_xrc.h"
#ifndef __APPLE__
#include <infiniband/mlx5dv.h>
#else
/* Apple's header declares the address-handle calls and leaves the handle
 * itself out; this is rdma-core's, which Apple's library fills in. */
struct ibv_ah {
    struct ibv_context *context;
    struct ibv_pd *pd;
    uint32_t handle;
};
enum mlx5dv_dc_type { MLX5DV_DCTYPE_DCT = 1, MLX5DV_DCTYPE_DCI };
enum { MLX5DV_QP_INIT_ATTR_MASK_QP_CREATE_FLAGS = 1 << 0, MLX5DV_QP_INIT_ATTR_MASK_DC = 1 << 1 };
struct mlx5dv_dci_streams {
    uint8_t log_num_concurent, log_num_errored;
};
struct mlx5dv_dc_init_attr {
    enum mlx5dv_dc_type dc_type;
    union {
        uint64_t dct_access_key;
        struct mlx5dv_dci_streams dci_streams;
    };
};
struct mlx5dv_qp_init_attr {
    uint64_t comp_mask;
    uint32_t create_flags;
    struct mlx5dv_dc_init_attr dc_init_attr;
    uint64_t send_ops_flags;
};
/* What the provider's create_qp_ex is handed for the driver's type: the
 * standard attributes, marked in comp_mask, then which kind and the key. */
#define REALMLX5_QP_INIT_ATTR_DC 0x80000000u
struct realmlx5_dc_init_attr {
    struct ibv_qp_init_attr_ex ex;
    uint32_t kind;
    uint64_t access_key;
};
/* The request that sets an initiator's destination: the key in wr_id, the
 * address handle and the target's number where a datagram has them. */
#define REALMLX5_WR_DC_ADDRESS ((enum ibv_wr_opcode)0x52444341)

/* The provider library exports mlx5dv_create_qp itself (for programs built
 * against rdma-core's mlx5dv.h); it builds with REALMLX5_DV_LIBRARY and this
 * inline under another name. */
#ifdef REALMLX5_DV_LIBRARY
#define mlx5dv_create_qp realmlx5_dc_create_qp
#endif
static inline struct ibv_qp *mlx5dv_create_qp(struct ibv_context *context, struct ibv_qp_init_attr_ex *attr,
                                              struct mlx5dv_qp_init_attr *dv) {
    /* Of the creation flags, only the two about short receives carried in
     * the completion (8 forbids, 16 allows): this device never does that. */
    if (!attr || !dv || !(dv->comp_mask & MLX5DV_QP_INIT_ATTR_MASK_DC) || attr->qp_type != IBV_QPT_DRIVER ||
        (dv->comp_mask & ~(uint64_t)(MLX5DV_QP_INIT_ATTR_MASK_DC | MLX5DV_QP_INIT_ATTR_MASK_QP_CREATE_FLAGS)) ||
        ((dv->comp_mask & MLX5DV_QP_INIT_ATTR_MASK_QP_CREATE_FLAGS) && (dv->create_flags & ~24u))) {
        errno = EOPNOTSUPP;
        return NULL;
    }
    struct realmlx5_dc_init_attr dc;
    memset(&dc, 0, sizeof(dc));
    dc.ex = *attr;
    dc.ex.comp_mask |= REALMLX5_QP_INIT_ATTR_DC;
    dc.kind = dv->dc_init_attr.dc_type == MLX5DV_DCTYPE_DCI   ? 1u
              : dv->dc_init_attr.dc_type == MLX5DV_DCTYPE_DCT ? 2u
                                                              : 0u;
    dc.access_key = dc.kind == 2u ? dv->dc_init_attr.dct_access_key : 0;
    struct ibv_qp *qp = ibv_create_qp_ex(context, &dc.ex);
    if (qp) attr->cap = dc.ex.cap;
    return qp;
}
#ifdef REALMLX5_DV_LIBRARY
#undef mlx5dv_create_qp
#endif
/* Requests posted to `qp` (an initiator) after this go to the target
 * `remote_dctn`, opened with `remote_dc_key`, along `ah`. */
static inline int realmlx5_dc_address(struct ibv_qp *qp, struct ibv_ah *ah, uint32_t remote_dctn,
                                      uint64_t remote_dc_key) {
    struct ibv_send_wr wr, *bad = NULL;
    memset(&wr, 0, sizeof(wr));
    wr.opcode = REALMLX5_WR_DC_ADDRESS;
    wr.wr_id = remote_dc_key;
    wr.wr.ud.ah = ah;
    wr.wr.ud.remote_qpn = remote_dctn;
    return ibv_post_send(qp, &wr, &bad);
}
#endif
#endif
