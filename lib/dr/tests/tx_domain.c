/* SPDX-License-Identifier: Apache-2.0 */
/* Whether the driver and firmware let a process have a transmit steering
 * domain: makes one, a table and a matcher in it, and takes them away.
 * No rule is written and no traffic is touched. Usage: tx_domain IFNAME */
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include "mlx5dv_dr.h"
#include "realmlx5_devx_shim.h"
#include "realmlx5_dr.h"

int main(int argc, char **argv) {
    size_t n = 0;
    struct rmx_device_bdf *list = NULL;
    struct rmx_ctx *port = NULL;
    if (argc < 2 || rmx_get_device_list(&n, &list)) return 3;
    for (size_t i = 0; i < n; ++i)
        if (!strcmp(list[i].ifname, argv[1])) port = rmx_open_device(&list[i]);
    if (!port) {
        perror("open");
        return 4;
    }
    int rc = 1;
    printf("steering capability: %d\n", rmx_steering(port));
    struct ibv_context *ctx = realmlx5_dr_open(port, argv[1]);
    if (!ctx) {
        perror("dr open");
        goto out_port;
    }
    errno = 0;
    struct mlx5dv_dr_domain *dmn = mlx5dv_dr_domain_create(ctx, MLX5DV_DR_DOMAIN_TYPE_NIC_TX);
    printf("transmit domain: %s (errno %d)\n", dmn ? "ok" : "FAILED", dmn ? 0 : errno);
    if (!dmn) goto out_ctx;
    errno = 0;
    struct mlx5dv_dr_table *tbl = mlx5dv_dr_table_create(dmn, 1);
    printf("table level 1: %s (errno %d)\n", tbl ? "ok" : "FAILED", tbl ? 0 : errno);
    if (tbl) {
        union {
            struct mlx5dv_flow_match_parameters p;
            uint8_t raw[sizeof(struct mlx5dv_flow_match_parameters) + DEVX_ST_SZ_BYTES(dr_match_param)];
        } mask = {0};
        mask.p.match_sz = DEVX_ST_SZ_BYTES(dr_match_param);
        struct mlx5dv_flow_match_parameters *m = &mask.p; /* empty criteria: every frame */
        errno = 0;
        struct mlx5dv_dr_matcher *mt = mlx5dv_dr_matcher_create(tbl, 0, 0, m);
        printf("matcher: %s (errno %d)\n", mt ? "ok" : "FAILED", mt ? 0 : errno);
        if (mt) {
            rc = 0;
            printf("matcher destroy: %d\n", mlx5dv_dr_matcher_destroy(mt));
        }
        printf("table destroy: %d\n", mlx5dv_dr_table_destroy(tbl));
    }
    printf("domain destroy: %d\n", mlx5dv_dr_domain_destroy(dmn));
out_ctx:
    realmlx5_dr_close(ctx);
out_port:
    rmx_close_device(port);
    return rc;
}
