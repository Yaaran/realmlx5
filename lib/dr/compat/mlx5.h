/* realmlx5-dr: what the steering engine uses of rdma-core's internal mlx5
 * provider header, for a port that has no libibverbs under it. The engine's
 * own files are rdma-core's, unchanged where possible; the objects below are
 * backed by the realmlx5 DevX shim (src/os/). Structure layouts that the
 * engine reads follow rdma-core's providers/mlx5/mlx5.h. */
#ifndef REALMLX5_DR_MLX5_H
#define REALMLX5_DR_MLX5_H
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <pthread.h>
#include <os/lock.h>
#include <sys/types.h>
/* macOS has no pthread spin locks; an unfair lock is its nearest primitive. */
typedef os_unfair_lock pthread_spinlock_t;
static inline int pthread_spin_init(pthread_spinlock_t *lock, int shared) {
    (void)shared;
    *lock = OS_UNFAIR_LOCK_INIT;
    return 0;
}
static inline int pthread_spin_destroy(pthread_spinlock_t *lock) {
    (void)lock;
    return 0;
}
static inline int pthread_spin_lock(pthread_spinlock_t *lock) {
    os_unfair_lock_lock(lock);
    return 0;
}
static inline int pthread_spin_unlock(pthread_spinlock_t *lock) {
    os_unfair_lock_unlock(lock);
    return 0;
}
#ifndef PTHREAD_PROCESS_PRIVATE
#define PTHREAD_PROCESS_PRIVATE 0
#endif

#include <ccan/list.h>
#include <ccan/minmax.h>
#include <ccan/container_of.h>
#include <util/util.h>
#include <util/compiler.h>
#include <util/udma_barrier.h>
#include <util/mmio.h>
#include <infiniband/verbs.h>
#include "mlx5dv.h"

#ifndef __force
#define __force
#endif
#ifndef PACKAGE_VERSION
#define PACKAGE_VERSION "66.0-realmlx5"
#endif

enum { MLX5_DBG_DR = 1 << 6 };
/* Messages go to stderr when REALMLX5_DR_DEBUG is set in the environment. */
extern int realmlx5_dr_debug;
#define mlx5_dbg(fp, mask, fmt, ...)                                                                                   \
    do {                                                                                                               \
        if (realmlx5_dr_debug) fprintf(stderr, "realmlx5-dr: " fmt, ##__VA_ARGS__);                                    \
    } while (0)

enum mlx5_alloc_type { MLX5_ALLOC_TYPE_ANON };
enum { MLX5_CTX_FLAGS_FATAL_STATE = 1 << 0 };
enum { MLX5_CQ_SET_CI = 0, MLX5_CQ_ARM_DB = 1 };

struct ibv_buf {
    void *addr;
    size_t size;
    struct ibv_pd *pd;
    int dmabuf_fd;
};
static inline void ibv_buf_init(struct ibv_buf *buf, struct ibv_pd *pd, void *addr, size_t size) {
    buf->pd = pd;
    buf->addr = addr;
    buf->size = size;
    buf->dmabuf_fd = -1;
}
struct mlx5_buf {
    struct ibv_buf ibv_buf;
    int base;
    enum mlx5_alloc_type type;
};
static inline bool check_comp_mask(uint64_t input, uint64_t supported) {
    return (input & ~supported) == 0;
}
static inline int max_int(int a, int b) {
    return a > b ? a : b;
}

enum mlx5_devx_obj_type {
    MLX5_DEVX_FLOW_TABLE = 1,
    MLX5_DEVX_FLOW_COUNTER = 2,
    MLX5_DEVX_FLOW_METER = 3,
    MLX5_DEVX_QP = 4,
    MLX5_DEVX_PKT_REFORMAT_CTX = 5,
    MLX5_DEVX_TIR = 6,
    MLX5_DEVX_FLOW_GROUP = 7,
    MLX5_DEVX_FLOW_TABLE_ENTRY = 8,
    MLX5_DEVX_FLOW_SAMPLER = 9,
    MLX5_DEVX_ASO_FIRST_HIT = 10,
    MLX5_DEVX_ASO_FLOW_METER = 11,
    MLX5_DEVX_ASO_CT = 12,
};
struct mlx5dv_devx_obj {
    struct ibv_context *context;
    uint32_t handle;
    enum mlx5_devx_obj_type type;
    uint32_t object_id;
    uint64_t rx_icm_addr;
    uint8_t log_obj_range;
    void *priv; /* here: the shim's object */
};

/* The context the engine is given: a port opened through the shim
 * (realmlx5_dr_open in include/realmlx5_dr.h). */
struct rmx_ctx;
struct rmx_uar;
struct mlx5_context {
    struct verbs_context vctx; /* the ibv_context is its last member */
    struct ibv_device device;
    struct rmx_ctx *rmx;
    uint32_t flags;
    FILE *dbg_fp;
    pthread_mutex_t lock;
    struct list_head umems; /* memory registered through it, to tell its page size */
    struct rmx_uar *cq_uar; /* the doorbell page completion queues name */
    uint32_t eqn;
    unsigned icm_block_log; /* the unit steering memory is handed out in; 0 until asked */
    int pattern;            /* rewrite pattern memory: 0 not yet tried, 1 there, -1 not */
};
static inline struct mlx5_context *to_mctx(struct ibv_context *ctx) {
    return container_of(ctx, struct mlx5_context, vctx.context);
}

/* A doorbell page from the shim. The engine only tells a page without
 * write-combining from one with it. */
struct mlx5_devx_uar {
    struct mlx5dv_devx_uar dv_devx_uar;
    struct ibv_context *context;
};
struct mlx5_bf {
    struct mlx5_devx_uar devx_uar;
    uint8_t nc_mode : 1;
    void *priv;
};

/* Steering memory (mlx5dv_alloc_dm) and its key (ibv_reg_dm_mr). */
struct mlx5_dm {
    struct ibv_dm ibv_dm;
    size_t length;
    uint64_t remote_va;
    void *priv;
};
static inline struct mlx5_dm *to_mdm(struct ibv_dm *dm) {
    return (struct mlx5_dm *)dm;
}
int mlx5_free_dm(struct ibv_dm *dm);

/* Only a queue pair made by this library can be a rule's destination. */
struct mlx5_qp {
    struct ibv_qp ibv_qp;
    uint32_t tirn;
    uint64_t tir_icm_addr;
};
static inline struct mlx5_qp *to_mqp(struct ibv_qp *qp) {
    return (struct mlx5_qp *)qp;
}
int mlx5_destroy_flow_action(struct ibv_flow_action *action);
/* A command's failure as rdma-core reports it: errno set from firmware's
 * status in the reply, and returned. */
int mlx5_get_cmd_status_err(int err, void *out);
#endif
