/* realmlx5-dr hardware check: one domain, one table, one matcher, one rule.
 * UDP to port 47999 is counted and dropped in a table this process owns; a
 * rule in the port's table sends that traffic there.
 * usage: first_rule IFNAME [seconds to hold the rule] */
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include "mlx5dv_dr.h"
#include "realmlx5_devx_shim.h"
#include "realmlx5_dr.h"

static uint64_t be(const uint8_t *p, int n) {
    uint64_t v = 0;
    for (int i = 0; i < n; ++i)
        v = v << 8 | p[i];
    return v;
}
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
    const int hold = argc > 2 ? atoi(argv[2]) : 0;
    int rc = 1;
    printf("steering capability: %d\n", rmx_steering(port));
    printf("rules ahead of the port's: %d\n", rmx_set_port_mode(port, RMX_PORT_AHEAD));
    struct ibv_context *ctx = realmlx5_dr_open(port, argv[1]);
    if (!ctx) {
        perror("dr open");
        goto out_port;
    }
    struct mlx5dv_dr_domain *dmn = mlx5dv_dr_domain_create(ctx, MLX5DV_DR_DOMAIN_TYPE_NIC_RX);
    printf("domain: %s (errno %d)\n", dmn ? "ok" : "FAILED", dmn ? 0 : errno);
    if (!dmn) goto out_ctx;
    struct mlx5dv_dr_table *tbl = mlx5dv_dr_table_create(dmn, 1);
    printf("table level 1: %s (errno %d)\n", tbl ? "ok" : "FAILED", tbl ? 0 : errno);
    if (!tbl) goto out_dmn;
    /* Outer headers: IPv4, UDP, destination port. */
    union {
        struct mlx5dv_flow_match_parameters p;
        uint8_t raw[sizeof(struct mlx5dv_flow_match_parameters) + DEVX_ST_SZ_BYTES(dr_match_param)];
    } mask = {0}, value = {0};
    mask.p.match_sz = value.p.match_sz = DEVX_ST_SZ_BYTES(dr_match_param);
    void *m = mask.p.match_buf, *v = value.p.match_buf;
    /* The engine picks its IPv4 lookup from the version, not the ethertype. */
    DEVX_SET(dr_match_spec, m, ip_version, 4);
    DEVX_SET(dr_match_spec, v, ip_version, 4); /* mask and value both hold 4 */
    DEVX_SET(dr_match_spec, m, ip_protocol, 0xff);
    DEVX_SET(dr_match_spec, v, ip_protocol, 17);
    DEVX_SET(dr_match_spec, m, udp_dport, 0xffff);
    DEVX_SET(dr_match_spec, v, udp_dport, 47999);
    struct mlx5dv_dr_matcher *matcher = mlx5dv_dr_matcher_create(tbl, 0, 1 /* outer */, &mask.p);
    printf("matcher: %s (errno %d)\n", matcher ? "ok" : "FAILED", matcher ? 0 : errno);
    if (!matcher) goto out_tbl;
    uint8_t in[16] = {0}, out[16] = {0};
    in[0] = 0x09;
    in[1] = 0x39;
    struct mlx5dv_devx_obj *counter = mlx5dv_devx_obj_create(ctx, in, sizeof(in), out, sizeof(out));
    printf("flow counter: %s id %#x\n", counter ? "ok" : "FAILED", counter ? counter->object_id : 0);
    if (!counter) goto out_matcher;
    struct mlx5dv_dr_action *count = mlx5dv_dr_action_create_flow_counter(counter, 0);
    struct mlx5dv_dr_action *drop = mlx5dv_dr_action_create_drop();
    printf("actions: counter %s drop %s\n", count ? "ok" : "FAILED", drop ? "ok" : "FAILED");
    if (!count || !drop) goto out_actions;
    struct mlx5dv_dr_action *actions[2] = {count, drop};
    struct mlx5dv_dr_rule *rule = mlx5dv_dr_rule_create(matcher, &value.p, 2, actions);
    printf("rule: %s (errno %d)\n", rule ? "ok" : "FAILED", rule ? 0 : errno);
    if (!rule) goto out_actions;
    printf("sync: %d\n", mlx5dv_dr_domain_sync(dmn, MLX5DV_DR_DOMAIN_SYNC_FLAGS_SW | MLX5DV_DR_DOMAIN_SYNC_FLAGS_HW));
    /* The port's table: the same traffic goes on to our table. */
    uint8_t root_mask[64] = {0}, root_value[64] = {0};
    memcpy(root_mask, m, 64);
    memcpy(root_value, v, 64);
    DEVX_SET(dr_match_spec, root_mask, ip_version, 0);
    DEVX_SET(dr_match_spec, root_value, ip_version, 0);
    DEVX_SET(dr_match_spec, root_mask, ethertype, 0xffff);
    DEVX_SET(dr_match_spec, root_value, ethertype, 0x0800);
    /* Through the engine: its table 0 is the port's, and a rule there is the driver's. */
    union {
        struct mlx5dv_flow_match_parameters p;
        uint8_t raw[sizeof(struct mlx5dv_flow_match_parameters) + DEVX_ST_SZ_BYTES(dr_match_param)];
    } rm = {0}, rv = {0};
    rm.p.match_sz = rv.p.match_sz = DEVX_ST_SZ_BYTES(dr_match_param);
    memcpy(rm.p.match_buf, root_mask, 64);
    memcpy(rv.p.match_buf, root_value, 64);
    struct mlx5dv_dr_table *first = mlx5dv_dr_table_create(dmn, 0);
    struct mlx5dv_dr_matcher *first_matcher = first ? mlx5dv_dr_matcher_create(first, 0, 1, &rm.p) : NULL;
    struct mlx5dv_dr_action *jump = mlx5dv_dr_action_create_dest_table(tbl);
    printf("table 0 %s, its matcher %s, jump action %s (errno %d)\n", first ? "ok" : "FAILED",
           first_matcher ? "ok" : "FAILED", jump ? "ok" : "FAILED", errno);
    struct mlx5dv_dr_rule *root = first_matcher && jump ? mlx5dv_dr_rule_create(first_matcher, &rv.p, 1, &jump) : NULL;
    printf("root rule to the table: %s (errno %d)\n", root ? "ok" : "FAILED", root ? 0 : errno);
    if (root) {
        rc = 0;
        for (int s = 0; s <= hold; ++s) {
            uint8_t qin[32] = {0}, qout[32] = {0};
            qin[0] = 0x09;
            qin[1] = 0x3b;
            qin[28] = (uint8_t)(counter->object_id >> 24);
            qin[29] = (uint8_t)(counter->object_id >> 16);
            qin[30] = (uint8_t)(counter->object_id >> 8);
            qin[31] = (uint8_t)counter->object_id;
            const int q = mlx5dv_devx_obj_query(counter, qin, sizeof(qin), qout, sizeof(qout));
            printf("t=%d counter: rc %d packets %llu bytes %llu\n", s, q, (unsigned long long)be(qout + 16, 8),
                   (unsigned long long)be(qout + 24, 8));
            fflush(stdout);
            if (s < hold) sleep(1);
        }
        printf("root rule destroy: %d\n", mlx5dv_dr_rule_destroy(root));
    }
    if (jump) printf("jump action destroy: %d\n", mlx5dv_dr_action_destroy(jump));
    if (first_matcher) printf("table 0 matcher destroy: %d\n", mlx5dv_dr_matcher_destroy(first_matcher));
    if (first) printf("table 0 destroy: %d\n", mlx5dv_dr_table_destroy(first));
    printf("rule destroy: %d\n", mlx5dv_dr_rule_destroy(rule));
out_actions:
    if (count) mlx5dv_dr_action_destroy(count);
    if (drop) mlx5dv_dr_action_destroy(drop);
    printf("counter destroy: %d\n", mlx5dv_devx_obj_destroy(counter));
out_matcher:
    printf("matcher destroy: %d\n", mlx5dv_dr_matcher_destroy(matcher));
out_tbl:
    printf("table destroy: %d\n", mlx5dv_dr_table_destroy(tbl));
out_dmn:
    printf("domain destroy: %d\n", mlx5dv_dr_domain_destroy(dmn));
out_ctx:
    realmlx5_dr_close(ctx);
out_port:
    printf("close: %d\n", rmx_close_device(port));
    rmx_free_device_list(list);
    return rc;
}
