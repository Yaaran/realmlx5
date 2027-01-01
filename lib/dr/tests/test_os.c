/* SPDX-License-Identifier: Linux-OpenIB */
/* realmlx5-dr offline check: what the layer under the engine tells it about a
 * card with steering format 1 (ConnectX-6 Dx and later) and which steering
 * memory it asks the driver for, against the DevX library's stand-in for the
 * driver. No hardware, no privilege.
 *
 * Licensed under the OpenIB.org BSD (MIT variant) license,
 * licenses/COPYING.BSD_MIT. */
#undef NDEBUG
#include <assert.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include "mlx5.h"
#include "mlx5_ifc.h"
#include "realmlx5_devx_shim.h"
#include "realmlx5_dr.h"
#include "fake_backend.h"

/* The card the stand-in answers as. */
static struct {
    unsigned format;      /* steering_format_version */
    uint64_t types;       /* general_obj_types */
    unsigned block_log;   /* log_sw_icm_alloc_granularity */
    unsigned pattern_log; /* log_header_modify_pattern_sw_icm_size */
    unsigned encap_log;   /* log_indirect_encap_sw_icm_size */
    unsigned memory_queries;
} card;
static void answer(const void *in, size_t inlen, void *out, size_t outlen) {
    (void)inlen;
    if (DEVX_GET(query_hca_cap_in, in, opcode) != MLX5_CMD_OP_QUERY_HCA_CAP ||
        outlen < DEVX_ST_SZ_BYTES(query_hca_cap_out))
        return;
    const unsigned what = DEVX_GET(query_hca_cap_in, in, op_mod) >> 1;
    if (what == MLX5_SET_HCA_CAP_OP_MOD_GENERAL_DEVICE >> 1) {
        DEVX_SET(query_hca_cap_out, out, capability.cmd_hca_cap.eswitch_manager, 1);
        DEVX_SET(query_hca_cap_out, out, capability.cmd_hca_cap.steering_format_version, card.format);
        DEVX_SET64(query_hca_cap_out, out, capability.cmd_hca_cap.general_obj_types, card.types);
    }
    if (what == MLX5_SET_HCA_CAP_OP_MOD_DEVICE_MEMORY >> 1) {
        ++card.memory_queries;
        DEVX_SET(query_hca_cap_out, out, capability.device_mem_cap.log_sw_icm_alloc_granularity, card.block_log);
        DEVX_SET(query_hca_cap_out, out, capability.device_mem_cap.log_steering_sw_icm_size, 30);
        DEVX_SET(query_hca_cap_out, out, capability.device_mem_cap.log_header_modify_sw_icm_size, 28);
        DEVX_SET(query_hca_cap_out, out, capability.device_mem_cap.log_header_modify_pattern_sw_icm_size,
                 card.pattern_log);
        DEVX_SET(query_hca_cap_out, out, capability.device_mem_cap.log_indirect_encap_sw_icm_size, card.encap_log);
    }
}
static struct rmx_ctx *open_port(void) {
    size_t count = 0;
    struct rmx_device_bdf *list = NULL;
    assert(rmx_get_device_list(&count, &list) == 0 && count);
    struct rmx_ctx *port = rmx_open_device(&list[0]);
    rmx_free_device_list(list);
    assert(port && rmx_steering(port) == 0);
    return port;
}
static uint64_t general_types(struct ibv_context *ctx, unsigned *eswitch_manager) {
    uint32_t in[DEVX_ST_SZ_DW(query_hca_cap_in)] = {0}, out[DEVX_ST_SZ_DW(query_hca_cap_out)] = {0};
    DEVX_SET(query_hca_cap_in, in, opcode, MLX5_CMD_OP_QUERY_HCA_CAP);
    DEVX_SET(query_hca_cap_in, in, op_mod, MLX5_SET_HCA_CAP_OP_MOD_GENERAL_DEVICE | HCA_CAP_OPMOD_GET_CUR);
    assert(mlx5dv_devx_general_cmd(ctx, in, sizeof(in), out, sizeof(out)) == 0);
    if (eswitch_manager) *eswitch_manager = DEVX_GET(query_hca_cap_out, out, capability.cmd_hca_cap.eswitch_manager);
    return DEVX_GET64(query_hca_cap_out, out, capability.cmd_hca_cap.general_obj_types);
}
static struct ibv_dm *memory(struct ibv_context *ctx, int type, size_t bytes) {
    struct ibv_alloc_dm_attr attr = {.length = bytes};
    struct mlx5dv_alloc_dm_attr mlx5_attr = {.type = type};
    return mlx5dv_alloc_dm(ctx, &attr, &mlx5_attr);
}

int main(void) {
    const uint64_t argument = 1ULL << MLX5_OBJ_TYPE_HEADER_MODIFY_ARGUMENT, other = 1ULL << MLX5_OBJ_TYPE_FLOW_METER;
    rmx_use_backend(&fake_backend);
    unsetenv("REALMLX5_DR_NO_PATTERN");

    /* A ConnectX-5: format 0. Nothing is asked of the driver and nothing hidden but the embedded switch. */
    {
        fake_reset();
        fake.answer = answer;
        card = (typeof(card)){.format = 0, .types = other, .block_log = 16};
        struct rmx_ctx *port = open_port();
        struct ibv_context *ctx = realmlx5_dr_open(port, "test");
        assert(ctx);
        unsigned manager = 1;
        assert(general_types(ctx, &manager) == other && !manager && !fake.icm_pieces && !card.memory_queries);
        /* Format 0 with argument objects is no card there is, and still asks nothing. */
        card.types = other | argument;
        assert(general_types(ctx, NULL) == (other | argument) && !fake.icm_pieces);
        realmlx5_dr_close(ctx);
        assert(rmx_close_device(port) == 0);
    }
    /* Format 1 with argument objects, a driver that hands out pattern memory: one block is asked for
     * once and given back, and the engine is told what the card said. */
    {
        fake_reset();
        fake.answer = answer;
        fake.icm_pattern = 1;
        card =
            (typeof(card)){.format = 1, .types = other | argument, .block_log = 16, .pattern_log = 20, .encap_log = 18};
        struct rmx_ctx *port = open_port();
        struct ibv_context *ctx = realmlx5_dr_open(port, "test");
        assert(ctx);
        const unsigned destroys = fake.destroys;
        assert(general_types(ctx, NULL) == (other | argument));
        assert(fake.icm_pieces == 1 && fake.icm_kind == RMX_ICM_PATTERN && fake.icm_log == 16 &&
               fake.destroys == destroys + 1 && card.memory_queries == 1);
        assert(general_types(ctx, NULL) == (other | argument) && fake.icm_pieces == 1 && card.memory_queries == 1);
        /* Device memory as the engine sees it: no more than 16 MiB of entries and of rewrites, no
         * encapsulation memory, the pattern memory as it is. */
        {
            uint32_t in[DEVX_ST_SZ_DW(query_hca_cap_in)] = {0}, out[DEVX_ST_SZ_DW(query_hca_cap_out)] = {0};
            DEVX_SET(query_hca_cap_in, in, opcode, MLX5_CMD_OP_QUERY_HCA_CAP);
            DEVX_SET(query_hca_cap_in, in, op_mod, MLX5_SET_HCA_CAP_OP_MOD_DEVICE_MEMORY | HCA_CAP_OPMOD_GET_CUR);
            assert(mlx5dv_devx_general_cmd(ctx, in, sizeof(in), out, sizeof(out)) == 0);
            assert(DEVX_GET(query_hca_cap_out, out, capability.device_mem_cap.log_steering_sw_icm_size) == 24 &&
                   DEVX_GET(query_hca_cap_out, out, capability.device_mem_cap.log_header_modify_sw_icm_size) == 24 &&
                   DEVX_GET(query_hca_cap_out, out, capability.device_mem_cap.log_header_modify_pattern_sw_icm_size) ==
                       20 &&
                   !DEVX_GET(query_hca_cap_out, out, capability.device_mem_cap.log_indirect_encap_sw_icm_size));
        }
        /* The engine's pattern memory is 32 KiB: a whole block is asked for. Larger pieces as they are. */
        struct ibv_dm *pattern = memory(ctx, MLX5DV_DM_TYPE_HEADER_MODIFY_PATTERN_SW_ICM, 32768);
        assert(pattern && fake.icm_kind == RMX_ICM_PATTERN && fake.icm_log == 16 && to_mdm(pattern)->remote_va &&
               to_mdm(pattern)->length == 65536);
        struct ibv_dm *entries = memory(ctx, MLX5_IB_UAPI_DM_TYPE_STEERING_SW_ICM, 2u << 20);
        assert(entries && fake.icm_kind == RMX_ICM_ENTRIES && fake.icm_log == 21);
        struct ibv_dm *rewrite = memory(ctx, MLX5_IB_UAPI_DM_TYPE_HEADER_MODIFY_SW_ICM, (1u << 20) + 1);
        assert(rewrite && fake.icm_kind == RMX_ICM_REWRITE && fake.icm_log == 21);
        assert(!memory(ctx, MLX5_IB_UAPI_DM_TYPE_ENCAP_SW_ICM, 32768) && errno == EOPNOTSUPP);
        const unsigned before = fake.destroys;
        assert(mlx5_free_dm(pattern) == 0 && mlx5_free_dm(entries) == 0 && mlx5_free_dm(rewrite) == 0 &&
               fake.destroys == before + 3);
        realmlx5_dr_close(ctx);
        assert(rmx_close_device(port) == 0);
    }
    /* The same card on a driver that hands out two kinds, or a device without pattern memory: the
     * engine is told there are no argument objects, and so keeps rewrites whole in rewrite memory. */
    {
        fake_reset();
        fake.answer = answer;
        card = (typeof(card)){.format = 1, .types = other | argument, .block_log = 16, .pattern_log = 20};
        struct rmx_ctx *port = open_port();
        struct ibv_context *ctx = realmlx5_dr_open(port, "test");
        assert(ctx);
        assert(general_types(ctx, NULL) == other && !fake.icm_pieces);
        assert(general_types(ctx, NULL) == other && card.memory_queries == 1); /* asked once */
        realmlx5_dr_close(ctx);
        assert(rmx_close_device(port) == 0);
    }
    /* And where the user says so, without asking the driver at all. */
    {
        fake_reset();
        fake.answer = answer;
        fake.icm_pattern = 1;
        card = (typeof(card)){.format = 1, .types = other | argument, .block_log = 16, .pattern_log = 20};
        setenv("REALMLX5_DR_NO_PATTERN", "1", 1);
        struct rmx_ctx *port = open_port();
        struct ibv_context *ctx = realmlx5_dr_open(port, "test");
        assert(ctx);
        assert(general_types(ctx, NULL) == other && !fake.icm_pieces);
        unsetenv("REALMLX5_DR_NO_PATTERN");
        realmlx5_dr_close(ctx);
        assert(rmx_close_device(port) == 0);
    }
    return 0;
}
