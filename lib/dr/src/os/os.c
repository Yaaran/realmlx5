/* SPDX-License-Identifier: Linux-OpenIB */
/*
 * realmlx5-dr: what rdma-core's steering engine asks of libibverbs and of
 * the mlx5 provider, given by the realmlx5 DevX shim on macOS.
 *
 * Licensed under the OpenIB.org BSD (MIT variant) license,
 * licenses/COPYING.BSD_MIT.
 */
#include <assert.h>
#include "mlx5.h"
#include "mlx5_ifc.h"
#include "realmlx5_devx_shim.h"
#include "realmlx5_dr.h"

int realmlx5_dr_debug;
static unsigned piece_log = 21;
#ifndef EREMOTEIO
#define EREMOTEIO 121
#endif
#ifndef MLX5_BF_OFFSET
#define MLX5_BF_OFFSET 0x800
#endif
/* verbs.h wraps these two in macros; the functions themselves are below. */
#undef ibv_reg_mr
#undef ibv_query_port

/* ---- helpers ---- */
static void put24(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 16);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)v;
}
static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    put24(p + 1, v);
}
static void put64(uint8_t *p, uint64_t v) {
    put32(p, (uint32_t)(v >> 32));
    put32(p + 4, (uint32_t)v);
}
static uint32_t get24(const uint8_t *p) {
    return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
}
static size_t page_bytes(void) {
    return (size_t)sysconf(_SC_PAGESIZE);
}

/* A command firmware refused comes back as EREMOTEIO with the reply filled in. */
static int status_errno(uint8_t status) {
    switch (status) {
    case 0x00: return 0;
    case 0x02:
    case 0x03:
    case 0x05:
    case 0x50:
    case 0x51: return EINVAL; /* bad op, param, sys state, input/output len */
    case 0x04: return EIO;
    case 0x06: return EBUSY;
    case 0x08:
    case 0x0f: return ENOMEM;
    case 0x09: return ENOENT;
    case 0x0a: return EPERM;
    case 0x10: return EIO;
    case 0x30:
    case 0x40: return EINVAL;
    default: return EIO;
    }
}
int mlx5_get_cmd_status_err(int err, void *out) {
    if (err == EREMOTEIO) err = status_errno(((const uint8_t *)out)[0]);
    return err;
}
/* The shim returns a negative errno, with EIO and the reply's status set
 * when it was firmware that refused. */
static int command_errno(int result, const void *out) {
    if (result >= 0) return 0;
    return ((const uint8_t *)out)[0] ? EREMOTEIO : -result;
}

/* ---- memory registered for queues and keys ---- */
struct os_umem {
    struct mlx5dv_devx_umem dv; /* first */
    struct rmx_umem *rmx;
    unsigned page_log;
    struct mlx5_context *mctx;
    struct list_node entry;
};
static struct os_umem *umem_reg(struct mlx5_context *mctx, void *addr, size_t size) {
    struct os_umem *umem = calloc(1, sizeof(*umem));
    if (!umem) {
        errno = ENOMEM;
        return NULL;
    }
    umem->rmx = rmx_umem_reg(mctx->rmx, addr, size, 1, &umem->dv.umem_id);
    if (!umem->rmx) {
        const int e = errno;
        free(umem);
        errno = e;
        return NULL;
    }
    umem->page_log = (((uintptr_t)addr | size) & 16383) ? 12 : 14; /* as the shim describes it to the device */
    umem->mctx = mctx;
    pthread_mutex_lock(&mctx->lock);
    list_add_tail(&mctx->umems, &umem->entry);
    pthread_mutex_unlock(&mctx->lock);
    return umem;
}
static int umem_dereg(struct os_umem *umem) {
    const int result = rmx_umem_unreg(umem->rmx);
    if (result) return -result;
    pthread_mutex_lock(&umem->mctx->lock);
    list_del(&umem->entry);
    pthread_mutex_unlock(&umem->mctx->lock);
    free(umem);
    return 0;
}
static unsigned umem_page_log(struct mlx5_context *mctx, uint32_t id) {
    struct os_umem *umem;
    unsigned page_log = 12;
    pthread_mutex_lock(&mctx->lock);
    list_for_each(&mctx->umems, umem, entry) if (umem->dv.umem_id == id) {
        page_log = umem->page_log;
        break;
    }
    pthread_mutex_unlock(&mctx->lock);
    return page_log;
}
struct mlx5dv_devx_umem *mlx5dv_devx_umem_reg(struct ibv_context *ctx, void *addr, size_t size, uint32_t access) {
    (void)access;
    struct os_umem *umem = umem_reg(to_mctx(ctx), addr, size);
    return umem ? &umem->dv : NULL;
}
int mlx5dv_devx_umem_dereg(struct mlx5dv_devx_umem *umem) {
    return umem_dereg((struct os_umem *)umem);
}

/* ---- commands and objects ---- */
/* The unit the device hands steering memory out in, asked once. */
static unsigned icm_block_log(struct mlx5_context *mctx) {
    if (mctx->icm_block_log) return mctx->icm_block_log;
    uint32_t in[DEVX_ST_SZ_DW(query_hca_cap_in)] = {0}, out[DEVX_ST_SZ_DW(query_hca_cap_out)] = {0};
    DEVX_SET(query_hca_cap_in, in, opcode, MLX5_CMD_OP_QUERY_HCA_CAP);
    DEVX_SET(query_hca_cap_in, in, op_mod, MLX5_SET_HCA_CAP_OP_MOD_DEVICE_MEMORY | HCA_CAP_OPMOD_GET_CUR);
    if (!command_errno(rmx_cmd(mctx->rmx, in, sizeof(in), out, sizeof(out)), out))
        mctx->icm_block_log = DEVX_GET(query_hca_cap_out, out, capability.device_mem_cap.log_sw_icm_alloc_granularity);
    return mctx->icm_block_log;
}
/* A card with steering format 1 or later (ConnectX-6 Dx on) keeps what a
 * header rewrite does (the pattern) apart from the values it writes (an
 * argument object), and the engine uses both when the card has argument
 * objects. The patterns lie in a third kind of steering memory, which a
 * driver before this one does not hand out and a device may not have: the
 * engine has no way back once it has chosen, so one block is asked for here
 * first and given back. Without it the engine is told there are no argument
 * objects and writes rewrites whole into the rewrite memory, as on a
 * ConnectX-5 and as rdma-core did on these cards before it had patterns.
 * REALMLX5_DR_NO_PATTERN=1 chooses that without asking. */
static bool pattern_memory(struct mlx5_context *mctx) {
    pthread_mutex_lock(&mctx->lock);
    if (!mctx->pattern) {
        const char *off = getenv("REALMLX5_DR_NO_PATTERN");
        const unsigned log = icm_block_log(mctx);
        uint64_t at = 0;
        struct rmx_obj *piece = NULL;
        if (!(off && *off && *off != '0') && log) piece = rmx_icm_alloc(mctx->rmx, RMX_ICM_PATTERN, log, &at);
        const int e = piece ? 0 : errno;
        mctx->pattern = piece ? 1 : -1;
        if (piece) (void)rmx_obj_destroy(piece);
        mlx5_dbg(stderr, MLX5_DBG_DR, "rewrite pattern memory: %s (errno %d)\n",
                 piece ? "there, rewrites use patterns and arguments" : "none, rewrites are written whole", e);
    }
    const bool there = mctx->pattern > 0;
    pthread_mutex_unlock(&mctx->lock);
    return there;
}
int mlx5dv_devx_general_cmd(struct ibv_context *ctx, const void *in, size_t inlen, void *out, size_t outlen) {
    const int e = command_errno(rmx_cmd(to_mctx(ctx)->rmx, in, inlen, out, outlen), out);
    if (e) {
        mlx5_dbg(stderr, MLX5_DBG_DR, "command 0x%x mod 0x%x: errno %d, status 0x%x, syndrome 0x%x\n",
                 DEVX_GET(query_hca_cap_in, in, opcode), DEVX_GET(query_hca_cap_in, in, op_mod), e,
                 outlen ? ((const uint8_t *)out)[0] : 0,
                 outlen >= 8 ? DEVX_GET(general_obj_out_cmd_hdr, out, syndrome) : 0);
        errno = e;
        return e;
    }
    /* This port's function is not given its embedded switch: the engine
	 * is told there is none to manage, so it asks nothing about one and
	 * offers receive and transmit domains only. */
    if (DEVX_GET(query_hca_cap_in, in, opcode) == MLX5_CMD_OP_QUERY_HCA_CAP &&
        (DEVX_GET(query_hca_cap_in, in, op_mod) >> 1) == (MLX5_SET_HCA_CAP_OP_MOD_GENERAL_DEVICE >> 1) &&
        outlen >= DEVX_ST_SZ_BYTES(query_hca_cap_out)) {
        DEVX_SET(query_hca_cap_out, out, capability.cmd_hca_cap.eswitch_manager, 0);
        const uint64_t types = DEVX_GET64(query_hca_cap_out, out, capability.cmd_hca_cap.general_obj_types),
                       argument = 1ULL << MLX5_OBJ_TYPE_HEADER_MODIFY_ARGUMENT;
        if (DEVX_GET(query_hca_cap_out, out, capability.cmd_hca_cap.steering_format_version) >= MLX5_HW_CONNECTX_6DX &&
            (types & argument) && !pattern_memory(to_mctx(ctx)))
            DEVX_SET64(query_hca_cap_out, out, capability.cmd_hca_cap.general_obj_types, types & ~argument);
    }
    /* The engine takes steering memory in pieces of an eighth of what
	 * the device says it has. Firmware backs a piece with host pages
	 * before it answers, and firmware 16.28.2006 never answers for a piece
	 * that takes what a port has out past 16 MiB (the driver refuses that
	 * now). A receive and a transmit domain, each with rules and
	 * rewrites, are four pools: the device is made to look like 16 MiB,
	 * which makes the engine's pieces 2 MiB. REALMLX5_DR_PIECE_LOG (18 to
	 * 24, the piece's size) changes it. */
    if (DEVX_GET(query_hca_cap_in, in, opcode) == MLX5_CMD_OP_QUERY_HCA_CAP &&
        (DEVX_GET(query_hca_cap_in, in, op_mod) >> 1) == (MLX5_SET_HCA_CAP_OP_MOD_DEVICE_MEMORY >> 1) &&
        outlen >= DEVX_ST_SZ_BYTES(query_hca_cap_out)) {
        const unsigned limit = piece_log + 3;
        if (DEVX_GET(query_hca_cap_out, out, capability.device_mem_cap.log_steering_sw_icm_size) > limit)
            DEVX_SET(query_hca_cap_out, out, capability.device_mem_cap.log_steering_sw_icm_size, limit);
        if (DEVX_GET(query_hca_cap_out, out, capability.device_mem_cap.log_header_modify_sw_icm_size) > limit)
            DEVX_SET(query_hca_cap_out, out, capability.device_mem_cap.log_header_modify_sw_icm_size, limit);
        /* Memory for encapsulation headers (newer firmware) is not handed
		 * out here: told there is none, the engine makes a packet reformat
		 * context for each, as it does on a card without it. */
        DEVX_SET(query_hca_cap_out, out, capability.device_mem_cap.log_indirect_encap_sw_icm_size, 0);
        to_mctx(ctx)->icm_block_log =
            DEVX_GET(query_hca_cap_out, out, capability.device_mem_cap.log_sw_icm_alloc_granularity);
    }
    return 0;
}
/* What rdma-core records of an object as it is made (set_devx_obj_info). */
static void set_obj_info(const void *in, const void *out, struct mlx5dv_devx_obj *obj) {
    const uint16_t opcode = DEVX_GET(general_obj_in_cmd_hdr, in, opcode);
    switch (opcode) {
    case MLX5_CMD_OP_CREATE_FLOW_TABLE:
        obj->type = MLX5_DEVX_FLOW_TABLE;
        obj->object_id = DEVX_GET(create_flow_table_out, out, table_id);
        break;
    case MLX5_CMD_OP_CREATE_FLOW_GROUP:
        obj->type = MLX5_DEVX_FLOW_GROUP;
        obj->object_id = DEVX_GET(create_flow_group_out, out, group_id);
        break;
    case MLX5_CMD_OP_SET_FLOW_TABLE_ENTRY:
        obj->type = MLX5_DEVX_FLOW_TABLE_ENTRY;
        obj->object_id = DEVX_GET(set_fte_in, in, flow_index);
        break;
    case MLX5_CMD_OP_CREATE_FLOW_COUNTER:
        obj->type = MLX5_DEVX_FLOW_COUNTER;
        obj->object_id = DEVX_GET(alloc_flow_counter_out, out, flow_counter_id);
        break;
    case MLX5_CMD_OP_CREATE_GENERAL_OBJECT: {
        const uint16_t type = DEVX_GET(general_obj_in_cmd_hdr, in, obj_type);
        if (type == MLX5_OBJ_TYPE_FLOW_METER)
            obj->type = MLX5_DEVX_FLOW_METER;
        else if (type == MLX5_OBJ_TYPE_FLOW_SAMPLER)
            obj->type = MLX5_DEVX_FLOW_SAMPLER;
        else if (type == MLX5_OBJ_TYPE_ASO_FIRST_HIT)
            obj->type = MLX5_DEVX_ASO_FIRST_HIT;
        else if (type == MLX5_OBJ_TYPE_ASO_FLOW_METER)
            obj->type = MLX5_DEVX_ASO_FLOW_METER;
        else if (type == MLX5_OBJ_TYPE_ASO_CT)
            obj->type = MLX5_DEVX_ASO_CT;
        obj->log_obj_range = DEVX_GET(general_obj_in_cmd_hdr, in, log_obj_range);
        obj->object_id = DEVX_GET(general_obj_out_cmd_hdr, out, obj_id);
        break;
    }
    case MLX5_CMD_OP_CREATE_QP:
        obj->type = MLX5_DEVX_QP;
        obj->object_id = DEVX_GET(create_qp_out, out, qpn);
        break;
    case MLX5_CMD_OP_CREATE_TIR:
        obj->type = MLX5_DEVX_TIR;
        obj->object_id = DEVX_GET(create_tir_out, out, tirn);
        obj->rx_icm_addr = DEVX_GET(create_tir_out, out, icm_address_31_0);
        obj->rx_icm_addr |= (uint64_t)DEVX_GET(create_tir_out, out, icm_address_39_32) << 32;
        obj->rx_icm_addr |= (uint64_t)DEVX_GET(create_tir_out, out, icm_address_63_40) << 40;
        break;
    case MLX5_CMD_OP_ALLOC_PACKET_REFORMAT_CONTEXT:
        obj->type = MLX5_DEVX_PKT_REFORMAT_CTX;
        obj->object_id = DEVX_GET(alloc_packet_reformat_context_out, out, packet_reformat_id);
        break;
    default: break;
    }
}
struct mlx5dv_devx_obj *mlx5dv_devx_obj_create(struct ibv_context *ctx, const void *in, size_t inlen, void *out,
                                               size_t outlen) {
    struct mlx5_context *mctx = to_mctx(ctx);
    struct mlx5dv_devx_obj *obj = calloc(1, sizeof(*obj));
    void *copy = NULL;
    if (!obj) {
        errno = ENOMEM;
        return NULL;
    }
    /* A queue pair's buffer is in pages of the size its memory was
	 * registered with; the engine, written for 4 KiB pages, says nothing. */
    if (DEVX_GET(general_obj_in_cmd_hdr, in, opcode) == MLX5_CMD_OP_CREATE_QP &&
        inlen >= DEVX_ST_SZ_BYTES(create_qp_in) && DEVX_GET(create_qp_in, in, wq_umem_valid)) {
        copy = malloc(inlen);
        if (!copy) {
            free(obj);
            errno = ENOMEM;
            return NULL;
        }
        memcpy(copy, in, inlen);
        const unsigned page_log = umem_page_log(mctx, DEVX_GET(create_qp_in, copy, wq_umem_id));
        void *qpc = DEVX_ADDR_OF(create_qp_in, copy, qpc);
        DEVX_SET(qpc, qpc, log_page_size, page_log - 12);
        in = copy;
    }
    /* rdma-core's flow table command is 64 bytes; the driver takes the
	 * 80-byte form current firmware documents. The tail is reserved. */
    uint8_t table[80];
    if (DEVX_GET(general_obj_in_cmd_hdr, in, opcode) == MLX5_CMD_OP_CREATE_FLOW_TABLE && inlen < sizeof(table)) {
        memset(table, 0, sizeof(table));
        memcpy(table, in, inlen);
        in = table;
        inlen = sizeof(table);
    }
    struct rmx_obj *made = rmx_obj_create(mctx->rmx, in, inlen, out, outlen);
    if (!made) {
        const int e = ((const uint8_t *)out)[0] ? EREMOTEIO : errno;
        mlx5_dbg(stderr, MLX5_DBG_DR,
                 "create 0x%x (object type 0x%x, %zu bytes): errno %d, status 0x%x, syndrome 0x%x\n",
                 DEVX_GET(general_obj_in_cmd_hdr, in, opcode), DEVX_GET(general_obj_in_cmd_hdr, in, obj_type), inlen, e,
                 ((const uint8_t *)out)[0], DEVX_GET(general_obj_out_cmd_hdr, out, syndrome));
        free(copy);
        free(obj);
        errno = e;
        return NULL;
    }
    obj->context = ctx;
    obj->priv = made;
    set_obj_info(in, out, obj);
    free(copy);
    return obj;
}
int mlx5dv_devx_obj_destroy(struct mlx5dv_devx_obj *obj) {
    const int result = rmx_obj_destroy(obj->priv);
    if (result) return -result;
    free(obj);
    return 0;
}
int mlx5dv_devx_obj_modify(struct mlx5dv_devx_obj *obj, const void *in, size_t inlen, void *out, size_t outlen) {
    const int e = command_errno(rmx_obj_cmd(obj->priv, in, inlen, out, outlen), out);
    if (e) {
        mlx5_dbg(stderr, MLX5_DBG_DR, "object command 0x%x: errno %d, status 0x%x, syndrome 0x%x\n",
                 DEVX_GET(general_obj_in_cmd_hdr, in, opcode), e, outlen ? ((const uint8_t *)out)[0] : 0,
                 outlen >= 8 ? DEVX_GET(general_obj_out_cmd_hdr, out, syndrome) : 0);
        errno = e;
    }
    return e;
}
int mlx5dv_devx_obj_query(struct mlx5dv_devx_obj *obj, const void *in, size_t inlen, void *out, size_t outlen) {
    return mlx5dv_devx_obj_modify(obj, in, inlen, out, outlen);
}

/* ---- doorbell pages ---- */
struct mlx5dv_devx_uar *mlx5dv_devx_alloc_uar(struct ibv_context *ctx, uint32_t flags) {
    struct mlx5_bf *bf = calloc(1, sizeof(*bf));
    if (!bf) {
        errno = ENOMEM;
        return NULL;
    }
    struct rmx_uar *uar = rmx_alloc_uar(to_mctx(ctx)->rmx, 0);
    (void)flags;
    if (!uar) {
        const int e = errno;
        free(bf);
        errno = e;
        return NULL;
    }
    bf->priv = uar;
    bf->devx_uar.context = ctx;
    /* The page is mapped without write-combining: a doorbell is the eight
	 * bytes written at the blue-flame register, after the record. */
    bf->nc_mode = 1;
    bf->devx_uar.dv_devx_uar.base_addr = uar->uar_page;
    bf->devx_uar.dv_devx_uar.reg_addr = (uint8_t *)uar->uar_page + MLX5_BF_OFFSET;
    bf->devx_uar.dv_devx_uar.page_id = uar->uar_index;
    return &bf->devx_uar.dv_devx_uar;
}
void mlx5dv_devx_free_uar(struct mlx5dv_devx_uar *dv) {
    struct mlx5_bf *bf = container_of(dv, struct mlx5_bf, devx_uar.dv_devx_uar);
    rmx_free_uar(bf->priv);
    free(bf);
}

/* ---- protection domain ---- */
struct os_pd {
    struct ibv_pd ibv_pd;
    struct rmx_obj *obj;
    uint32_t pdn;
};
struct ibv_pd *ibv_alloc_pd(struct ibv_context *ctx) {
    uint8_t in[16] = {0}, out[16] = {0};
    struct os_pd *pd = calloc(1, sizeof(*pd));
    if (!pd) {
        errno = ENOMEM;
        return NULL;
    }
    in[0] = MLX5_CMD_OP_ALLOC_PD >> 8;
    in[1] = MLX5_CMD_OP_ALLOC_PD & 0xff;
    pd->obj = rmx_obj_create(to_mctx(ctx)->rmx, in, sizeof(in), out, sizeof(out));
    if (!pd->obj) {
        const int e = errno;
        free(pd);
        errno = e;
        return NULL;
    }
    pd->pdn = get24(out + 9);
    pd->ibv_pd.context = ctx;
    pd->ibv_pd.handle = pd->pdn;
    return &pd->ibv_pd;
}
int ibv_dealloc_pd(struct ibv_pd *ibv_pd) {
    struct os_pd *pd = (struct os_pd *)ibv_pd;
    const int result = rmx_obj_destroy(pd->obj);
    if (result) return -result;
    free(pd);
    return 0;
}

/* ---- completion queue: only what the engine's own queue needs ---- */
struct os_cq {
    struct ibv_cq ibv_cq;
    struct rmx_obj *obj;
    struct os_umem *umem;
    void *buf;
    uint32_t *db;
    uint32_t cqn, entries;
    size_t bytes;
};
struct ibv_cq *ibv_create_cq(struct ibv_context *ctx, int cqe, void *cq_context, struct ibv_comp_channel *channel,
                             int vector) {
    struct mlx5_context *mctx = to_mctx(ctx);
    (void)channel;
    (void)vector;
    if (cqe < 1 || cqe > (1 << 20)) {
        errno = EINVAL;
        return NULL;
    }
    unsigned log = 0;
    while ((1u << log) < (unsigned)cqe)
        ++log;
    struct os_cq *cq = calloc(1, sizeof(*cq));
    if (!cq) {
        errno = ENOMEM;
        return NULL;
    }
    /* The entries, then the doorbell record in a page of its own. */
    const size_t page = page_bytes(), ring = align((size_t)64 << log, page);
    cq->entries = 1u << log;
    cq->bytes = ring + page;
    if (posix_memalign(&cq->buf, page, cq->bytes)) {
        free(cq);
        errno = ENOMEM;
        return NULL;
    }
    memset(cq->buf, 0, cq->bytes);
    for (uint32_t i = 0; i < cq->entries; ++i)
        ((uint8_t *)cq->buf)[i * 64 + 63] = MLX5_CQE_INVALID << 4; /* op_own: not yet written */
    cq->db = (uint32_t *)((uint8_t *)cq->buf + ring);
    cq->umem = umem_reg(mctx, cq->buf, cq->bytes);
    if (!cq->umem) goto err_buf;
    pthread_mutex_lock(&mctx->lock);
    if (!mctx->cq_uar) {
        mctx->cq_uar = rmx_alloc_uar(mctx->rmx, 0);
        if (mctx->cq_uar && rmx_query_eqn(mctx->rmx, 0, &mctx->eqn)) {
            rmx_free_uar(mctx->cq_uar);
            mctx->cq_uar = NULL;
        }
    }
    struct rmx_uar *uar = mctx->cq_uar;
    pthread_mutex_unlock(&mctx->lock);
    if (!uar) {
        if (!errno) errno = ENODEV;
        goto err_umem;
    }
    /* CREATE_CQ (create_cq_in): the context at 16, then where its buffer is. */
    uint8_t in[272] = {0}, out[16] = {0};
    uint8_t *cqc = in + 16;
    in[0] = MLX5_CMD_OP_CREATE_CQ >> 8;
    in[1] = MLX5_CMD_OP_CREATE_CQ & 0xff;
    cqc[0] = 0x02;                        /* dbr_umem_valid */
    cqc[1] = 0x02;                        /* oi: never armed, never read late; 64-byte entries */
    put32(cqc + 4, cq->umem->dv.umem_id); /* dbr_umem_id */
    cqc[12] = (uint8_t)log;
    put24(cqc + 13, uar->uar_index);
    put32(cqc + 20, mctx->eqn);
    cqc[24] = (uint8_t)(cq->umem->page_log - 12); /* log_page_size */
    put64(cqc + 56, ring);                        /* dbr_addr: its offset in that memory */
    put64(in + 80, 0);                            /* cq_umem_offset */
    put32(in + 88, cq->umem->dv.umem_id);
    in[92] = 0x80;
    cq->obj = rmx_obj_create(mctx->rmx, in, sizeof(in), out, sizeof(out));
    if (!cq->obj) goto err_umem;
    cq->cqn = get24(out + 9);
    cq->ibv_cq.context = ctx;
    cq->ibv_cq.cq_context = cq_context;
    cq->ibv_cq.cqe = (int)cq->entries - 1;
    cq->ibv_cq.handle = cq->cqn;
    return &cq->ibv_cq;
err_umem: {
    const int e = errno;
    umem_dereg(cq->umem);
    errno = e;
}
err_buf: {
    const int e = errno;
    free(cq->buf);
    free(cq);
    errno = e;
}
    return NULL;
}
int ibv_destroy_cq(struct ibv_cq *ibv_cq) {
    struct os_cq *cq = (struct os_cq *)ibv_cq;
    int result = rmx_obj_destroy(cq->obj);
    if (result) return -result;
    result = umem_dereg(cq->umem);
    if (result) return result;
    free(cq->buf);
    free(cq);
    return 0;
}
int mlx5dv_init_obj(struct mlx5dv_obj *obj, uint64_t type) {
    if (type & ~(uint64_t)(MLX5DV_OBJ_PD | MLX5DV_OBJ_CQ)) return errno = EOPNOTSUPP;
    if (type & MLX5DV_OBJ_PD) {
        obj->pd.out->pdn = ((struct os_pd *)obj->pd.in)->pdn;
        obj->pd.out->comp_mask = 0;
    }
    if (type & MLX5DV_OBJ_CQ) {
        const struct os_cq *cq = (const struct os_cq *)obj->cq.in;
        obj->cq.out->buf = cq->buf;
        obj->cq.out->dbrec = cq->db;
        obj->cq.out->cqe_cnt = cq->entries;
        obj->cq.out->cqe_size = 64;
        obj->cq.out->cqn = cq->cqn;
        obj->cq.out->comp_mask = 0;
        obj->cq.out->cq_uar = to_mctx(cq->ibv_cq.context)->cq_uar->uar_page;
    }
    return 0;
}

/* ---- memory keys: over host memory, and over steering memory ---- */
struct os_mr {
    struct ibv_mr ibv_mr;
    struct rmx_obj *obj;
    struct os_umem *umem; /* NULL over steering memory */
};
struct ibv_mr *ibv_reg_mr(struct ibv_pd *pd, void *addr, size_t length, int access) {
    struct mlx5_context *mctx = to_mctx(pd->context);
    const size_t page = page_bytes();
    (void)access; /* the engine asks for everything; so it gets everything */
    if (!length || ((uintptr_t)addr & (page - 1))) {
        errno = EINVAL;
        return NULL;
    }
    struct os_mr *mr = calloc(1, sizeof(*mr));
    if (!mr) {
        errno = ENOMEM;
        return NULL;
    }
    /* Whole pages: the engine's buffers come from posix_memalign of a
	 * page, so the rest of the last page is the allocation's own. */
    const size_t span = align(length, page);
    mr->umem = umem_reg(mctx, addr, span);
    if (!mr->umem) {
        const int e = errno;
        free(mr);
        errno = e;
        return NULL;
    }
    const uint32_t pages = (uint32_t)(span >> mr->umem->page_log), octwords = (pages + 1) / 2;
    uint8_t in[272] = {0}, out[16] = {0};
    uint8_t *mkc = in + 16;
    in[0] = MLX5_CMD_OP_CREATE_MKEY >> 8;
    in[1] = MLX5_CMD_OP_CREATE_MKEY & 0xff;
    in[12] = 0x40;            /* mkey_umem_valid */
    mkc[2] = 0x3c | 0x01;     /* rw rr lw lr; access mode 1: page list */
    put24(mkc + 4, 0xffffff); /* qpn: any */
    put24(mkc + 13, ((struct os_pd *)pd)->pdn);
    put64(mkc + 16, (uint64_t)(uintptr_t)addr);
    put64(mkc + 24, length);
    put32(mkc + 52, octwords);
    mkc[59] = (uint8_t)mr->umem->page_log;
    put32(in + 96, octwords);
    put32(in + 100, mr->umem->dv.umem_id);
    put64(in + 104, 0);
    mr->obj = rmx_obj_create(mctx->rmx, in, sizeof(in), out, sizeof(out));
    if (!mr->obj) {
        const int e = errno;
        umem_dereg(mr->umem);
        free(mr);
        errno = e;
        return NULL;
    }
    mr->ibv_mr.context = pd->context;
    mr->ibv_mr.pd = pd;
    mr->ibv_mr.addr = addr;
    mr->ibv_mr.length = length;
    mr->ibv_mr.lkey = mr->ibv_mr.rkey = get24(out + 9) << 8;
    return &mr->ibv_mr;
}
int ibv_dereg_mr(struct ibv_mr *ibv_mr) {
    struct os_mr *mr = (struct os_mr *)ibv_mr;
    int result = rmx_obj_destroy(mr->obj);
    if (result) return -result;
    if (mr->umem && (result = umem_dereg(mr->umem))) return result;
    free(mr);
    return 0;
}
struct ibv_dm *mlx5dv_alloc_dm(struct ibv_context *ctx, struct ibv_alloc_dm_attr *attr,
                               struct mlx5dv_alloc_dm_attr *mlx5_attr) {
    int kind;
    switch ((int)mlx5_attr->type) {
    case MLX5_IB_UAPI_DM_TYPE_STEERING_SW_ICM: kind = RMX_ICM_ENTRIES; break;
    case MLX5_IB_UAPI_DM_TYPE_HEADER_MODIFY_SW_ICM: kind = RMX_ICM_REWRITE; break;
    case MLX5_IB_UAPI_DM_TYPE_HEADER_MODIFY_PATTERN_SW_ICM: kind = RMX_ICM_PATTERN; break;
    default: errno = EOPNOTSUPP; return NULL; /* encapsulation memory: not handed out */
    }
    if (!attr->length) {
        errno = EINVAL;
        return NULL;
    }
    /* A power of two and a whole number of the device's blocks, as Linux
	 * rounds a request up: the engine's pattern memory is 32 KiB, which
	 * may be less than one block. */
    unsigned log = icm_block_log(to_mctx(ctx));
    while (((size_t)1 << log) < attr->length)
        ++log;
    struct mlx5_dm *dm = calloc(1, sizeof(*dm));
    if (!dm) {
        errno = ENOMEM;
        return NULL;
    }
    dm->priv = rmx_icm_alloc(to_mctx(ctx)->rmx, kind, log, &dm->remote_va);
    if (!dm->priv) {
        const int e = errno;
        mlx5_dbg(stderr, MLX5_DBG_DR, "steering memory kind %d, 2^%u bytes: errno %d\n", kind, log, e);
        free(dm);
        errno = e;
        return NULL;
    }
    dm->length = (size_t)1 << log;
    dm->ibv_dm.context = ctx;
    return &dm->ibv_dm;
}
int mlx5_free_dm(struct ibv_dm *ibv_dm) {
    struct mlx5_dm *dm = to_mdm(ibv_dm);
    const int result = rmx_obj_destroy(dm->priv);
    if (result) return -result;
    free(dm);
    return 0;
}
/* The key covers the whole piece from its start, whatever part was asked
 * for: addresses under it count from the piece's start, as on Linux. */
static struct ibv_mr *reg_dm_mr(struct ibv_pd *pd, struct ibv_dm *ibv_dm, uint64_t offset, size_t length,
                                unsigned int access) {
    struct mlx5_dm *dm = to_mdm(ibv_dm);
    (void)access;
    if (offset || length > dm->length) {
        errno = EINVAL;
        return NULL;
    }
    struct os_mr *mr = calloc(1, sizeof(*mr));
    if (!mr) {
        errno = ENOMEM;
        return NULL;
    }
    uint32_t key = 0;
    mr->obj = rmx_icm_key(dm->priv, ((struct os_pd *)pd)->obj, &key);
    if (!mr->obj) {
        const int e = errno;
        free(mr);
        errno = e;
        return NULL;
    }
    mr->ibv_mr.context = pd->context;
    mr->ibv_mr.pd = pd;
    mr->ibv_mr.addr = NULL;
    mr->ibv_mr.length = length;
    mr->ibv_mr.lkey = mr->ibv_mr.rkey = key;
    return &mr->ibv_mr;
}

/* ---- what the engine asks about the port ---- */
static int query_port(struct ibv_context *ctx, uint8_t port, struct ibv_port_attr *attr, size_t size) {
    (void)ctx;
    (void)port;
    memset(attr, 0, size);
    attr->state = IBV_PORT_ACTIVE;
    attr->link_layer = IBV_LINK_LAYER_ETHERNET;
    return 0;
}
int ibv_query_port(struct ibv_context *ctx, uint8_t port, struct _compat_ibv_port_attr *attr) {
    (void)ctx;
    (void)port;
    (void)attr;
    return ENOSYS; /* never reached: the context has the call above */
}
static int query_device_ex(struct ibv_context *ctx, const struct ibv_query_device_ex_input *input,
                           struct ibv_device_attr_ex *attr, size_t size) {
    (void)ctx;
    (void)input;
    memset(attr, 0, size);
    attr->orig_attr.phys_port_cnt = 1;
    return 0;
}
int ibv_query_device(struct ibv_context *ctx, struct ibv_device_attr *attr) {
    (void)ctx;
    memset(attr, 0, sizeof(*attr));
    attr->phys_port_cnt = 1;
    return 0;
}
const char *ibv_get_device_name(struct ibv_device *device) {
    return device ? device->name : NULL;
}
/* Ports of an embedded switch: there is none here. */
int _mlx5dv_query_port(struct ibv_context *ctx, uint32_t port, struct mlx5dv_port *info, size_t len) {
    (void)ctx;
    (void)port;
    (void)info;
    (void)len;
    return EOPNOTSUPP;
}

/* ---- the port's own first table: rules there are the kernel's to write,
 * and the driver's rule call writes them. It takes the outer headers only,
 * on the receive side, and keeps no order among rules: a matcher's priority
 * is accepted and not acted on. ---- */
struct mlx5dv_flow_matcher {
    struct ibv_context *context;
    uint32_t criteria;
    uint8_t mask[64];
};
struct os_flow {
    struct ibv_flow ibv_flow;
    struct rmx_rule *rule;
};
static int outer_only(const struct mlx5dv_flow_match_parameters *p, uint8_t *out) {
    memset(out, 0, 64);
    if (!p) return 0;
    const uint8_t *bytes = (const uint8_t *)p->match_buf;
    for (size_t i = 64; i < p->match_sz; i++)
        if (bytes[i]) return -1;
    memcpy(out, bytes, p->match_sz < 64 ? p->match_sz : 64);
    return 0;
}
struct mlx5dv_flow_matcher *mlx5dv_create_flow_matcher(struct ibv_context *ctx, struct mlx5dv_flow_matcher_attr *attr) {
    if (!attr || attr->type != IBV_FLOW_ATTR_NORMAL || (attr->match_criteria_enable & ~1u) ||
        ((attr->comp_mask & MLX5DV_FLOW_MATCHER_MASK_FT_TYPE) && attr->ft_type != MLX5DV_FLOW_TABLE_TYPE_NIC_RX)) {
        errno = EOPNOTSUPP;
        return NULL;
    }
    struct mlx5dv_flow_matcher *matcher = calloc(1, sizeof(*matcher));
    if (!matcher) {
        errno = ENOMEM;
        return NULL;
    }
    if (outer_only(attr->match_mask, matcher->mask)) {
        free(matcher);
        errno = EOPNOTSUPP;
        return NULL;
    }
    matcher->context = ctx;
    matcher->criteria = attr->match_criteria_enable;
    return matcher;
}
int mlx5dv_destroy_flow_matcher(struct mlx5dv_flow_matcher *matcher) {
    free(matcher);
    return 0;
}
struct mlx5dv_steering_anchor *mlx5dv_create_steering_anchor(struct ibv_context *ctx,
                                                             struct mlx5dv_steering_anchor_attr *attr) {
    (void)ctx;
    (void)attr;
    errno = EOPNOTSUPP;
    return NULL;
}
int mlx5dv_destroy_steering_anchor(struct mlx5dv_steering_anchor *anchor) {
    (void)anchor;
    return EOPNOTSUPP;
}
struct ibv_flow_action *mlx5dv_create_flow_action_modify_header(struct ibv_context *ctx, size_t bytes,
                                                                uint64_t actions[], enum mlx5dv_flow_table_type type) {
    (void)ctx;
    (void)bytes;
    (void)actions;
    (void)type;
    errno = EOPNOTSUPP;
    return NULL;
}
struct ibv_flow_action *mlx5dv_create_flow_action_packet_reformat(struct ibv_context *ctx, size_t bytes, void *data,
                                                                  enum mlx5dv_flow_action_packet_reformat_type reformat,
                                                                  enum mlx5dv_flow_table_type type) {
    (void)ctx;
    (void)bytes;
    (void)data;
    (void)reformat;
    (void)type;
    errno = EOPNOTSUPP;
    return NULL;
}
struct ibv_flow *__mlx5dv_create_flow(struct mlx5dv_flow_matcher *matcher, struct mlx5dv_flow_match_parameters *value,
                                      size_t count, struct mlx5dv_flow_action_attr actions[], size_t attr_len) {
    (void)attr_len;
    struct rmx_rule_action action = {0};
    int destinations = 0;
    uint8_t bytes[64];
    if (!matcher || outer_only(value, bytes)) {
        errno = EOPNOTSUPP;
        return NULL;
    }
    for (size_t i = 0; i < count; i++) {
        switch (actions[i].type) {
        case MLX5DV_FLOW_ACTION_DEST_DEVX:
            if (!actions[i].obj) {
                errno = EINVAL;
                return NULL;
            }
            if (actions[i].obj->type == MLX5_DEVX_FLOW_TABLE)
                action.table = actions[i].obj->priv;
            else if (actions[i].obj->type == MLX5_DEVX_TIR)
                action.tirn = actions[i].obj->object_id;
            else {
                errno = EOPNOTSUPP;
                return NULL;
            }
            destinations++;
            break;
        case MLX5DV_FLOW_ACTION_COUNTERS_DEVX:
            if (!actions[i].obj || action.counter) {
                errno = EINVAL;
                return NULL;
            }
            action.counter = actions[i].obj->priv;
            break;
        case MLX5DV_FLOW_ACTION_TAG:
            action.tagged = 1;
            action.tag = actions[i].tag_value;
            break;
        case MLX5DV_FLOW_ACTION_DROP:
            action.drop = 1;
            destinations++;
            break;
        default:
            /* A queue pair, a header rewrite, the default miss and a
			 * counter out of a bulk: the driver's rule has none. */
            mlx5_dbg(stderr, MLX5_DBG_DR, "first-table rule: action type %d is not available\n", actions[i].type);
            errno = EOPNOTSUPP;
            return NULL;
        }
    }
    if (destinations != 1) {
        errno = EOPNOTSUPP;
        return NULL;
    }
    struct os_flow *flow = calloc(1, sizeof(*flow));
    if (!flow) {
        errno = ENOMEM;
        return NULL;
    }
    flow->rule = rmx_fs_rule_add_action(to_mctx(matcher->context)->rmx, matcher->criteria, matcher->mask, bytes,
                                        sizeof(bytes), &action);
    if (!flow->rule) {
        const int e = errno;
        mlx5_dbg(stderr, MLX5_DBG_DR, "first-table rule: errno %d\n", e);
        free(flow);
        errno = e;
        return NULL;
    }
    flow->ibv_flow.context = matcher->context;
    return &flow->ibv_flow;
}
int mlx5_destroy_flow_action(struct ibv_flow_action *action) {
    (void)action;
    return EOPNOTSUPP;
}
static int destroy_flow(struct ibv_flow *ibv_flow) {
    struct os_flow *flow = container_of(ibv_flow, struct os_flow, ibv_flow);
    const int result = rmx_fs_rule_del(flow->rule);
    if (result) return errno ? errno : EIO;
    free(flow);
    return 0;
}

/* ---- a caller's own objects ---- */
struct mlx5dv_devx_obj *realmlx5_dr_wrap(struct ibv_context *ctx, struct rmx_obj *object, const void *in,
                                         const void *out) {
    if (!ctx || !object || !in || !out) {
        errno = EINVAL;
        return NULL;
    }
    const uint16_t opcode = DEVX_GET(general_obj_in_cmd_hdr, in, opcode);
    if (opcode != MLX5_CMD_OP_CREATE_TIR && opcode != MLX5_CMD_OP_CREATE_FLOW_COUNTER) {
        errno = EOPNOTSUPP;
        return NULL;
    }
    struct mlx5dv_devx_obj *obj = calloc(1, sizeof(*obj));
    if (!obj) {
        errno = ENOMEM;
        return NULL;
    }
    obj->context = ctx;
    obj->priv = object;
    set_obj_info(in, out, obj);
    return obj;
}
void realmlx5_dr_unwrap(struct mlx5dv_devx_obj *wrapper) {
    free(wrapper);
}

/* ---- the context ---- */
struct ibv_context *realmlx5_dr_open(struct rmx_ctx *port, const char *name) {
    if (!port) {
        errno = EINVAL;
        return NULL;
    }
    struct mlx5_context *mctx = calloc(1, sizeof(*mctx));
    if (!mctx) {
        errno = ENOMEM;
        return NULL;
    }
    const char *debug = getenv("REALMLX5_DR_DEBUG");
    if (debug && *debug && *debug != '0') realmlx5_dr_debug = 1;
    const char *piece = getenv("REALMLX5_DR_PIECE_LOG");
    if (piece && atoi(piece) >= 18 && atoi(piece) <= 24) piece_log = (unsigned)atoi(piece);
    mctx->rmx = port;
    mctx->dbg_fp = stderr;
    pthread_mutex_init(&mctx->lock, NULL);
    list_head_init(&mctx->umems);
    snprintf(mctx->device.name, sizeof(mctx->device.name), "%s", name ? name : "realmlx5");
    mctx->device.node_type = IBV_NODE_CA;
    mctx->device.transport_type = IBV_TRANSPORT_IB;
    mctx->vctx.sz = sizeof(mctx->vctx);
    mctx->vctx.context.device = &mctx->device;
    mctx->vctx.context.abi_compat = __VERBS_ABI_IS_EXTENDED;
    mctx->vctx.context.cmd_fd = -1;
    mctx->vctx.context.async_fd = -1;
    mctx->vctx.query_port = query_port;
    mctx->vctx.query_device_ex = query_device_ex;
    mctx->vctx.reg_dm_mr = reg_dm_mr;
    mctx->vctx.ibv_destroy_flow = destroy_flow;
    return &mctx->vctx.context;
}
void realmlx5_dr_close(struct ibv_context *ctx) {
    if (!ctx) return;
    struct mlx5_context *mctx = to_mctx(ctx);
    if (mctx->cq_uar) rmx_free_uar(mctx->cq_uar);
    pthread_mutex_destroy(&mctx->lock);
    free(mctx);
}
