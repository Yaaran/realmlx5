/* SPDX-License-Identifier: BSD-3-Clause */
/* realmlx5 hairpin: frames that arrive on one port and match are sent out of
 * a port by the card itself, without the host and without DPDK, for as long
 * as this program runs. The queues and the rule are this process's: when it
 * ends, they end, and the ports are as before.
 *
 *     realmlx5 hairpin IN OUT MATCH... [ACTION...] [--stats SECONDS] [--seconds N] [--shared]
 *
 * IN, OUT: interface names ("en15"); they may be the same port.
 * MATCH (all given must hold; at least one, or --all for every frame):
 *     --vlan VID  --dst-mac M  --src-mac M  --ethertype 0xNNNN
 *     --ipv4  --ipv6  --udp-dst PORT  --tcp-dst PORT
 * ACTION, done before the frame leaves:
 *     --set-dst-mac M  --set-src-mac M  --pop-vlan
 * Rules meet every frame first, whoever it is for, as on Linux; with
 * --shared only frames to addresses macOS does not take are seen.
 *
 * A frame sent out unchanged to a switch that sends it back to IN matches
 * again and goes round for ever: on a switched network rewrite the addresses
 * or match what cannot come back. */
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "mlx5dv_dr.h"
#include "realmlx5_devx_shim.h"
#include "realmlx5_dr.h"

static volatile sig_atomic_t stop;
static void on_signal(int number) {
    (void)number;
    stop = 1;
}
static void put24(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 16);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)v;
}
static uint32_t be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static uint64_t be64(const uint8_t *p) {
    return ((uint64_t)be32(p) << 32) | be32(p + 4);
}
static int mac(const char *text, uint8_t out[6]) {
    unsigned v[6];
    if (!text || sscanf(text, "%x:%x:%x:%x:%x:%x", &v[0], &v[1], &v[2], &v[3], &v[4], &v[5]) != 6) return -1;
    for (int i = 0; i < 6; ++i) {
        if (v[i] > 0xff) return -1;
        out[i] = (uint8_t)v[i];
    }
    return 0;
}
static int usage(void) {
    fprintf(stderr, "usage: realmlx5 hairpin IN OUT MATCH... [ACTION...] [--stats SECONDS] [--seconds N] [--shared]\n"
                    "  match:  --all | --vlan VID --dst-mac M --src-mac M --ethertype 0xNNNN --ipv4 --ipv6 --udp-dst P "
                    "--tcp-dst P\n"
                    "  action: --set-dst-mac M --set-src-mac M --pop-vlan\n");
    return 2;
}

/* An object firmware numbers in the reply; `what` names it when it is refused. */
static struct rmx_obj *make(struct rmx_ctx *ctx, const char *what, uint8_t *in, unsigned opcode, size_t bytes,
                            uint32_t *number) {
    uint8_t out[16] = {0};
    in[0] = (uint8_t)(opcode >> 8);
    in[1] = (uint8_t)opcode;
    struct rmx_obj *obj = rmx_obj_create(ctx, in, bytes, out, sizeof(out));
    if (!obj)
        fprintf(stderr, "realmlx5 hairpin: %s refused: errno %d, firmware status 0x%x syndrome 0x%x\n", what, errno,
                out[0], be32(out + 4));
    if (number) *number = obj ? be32(out + 8) & 0xffffff : 0;
    memset(in, 0, 272);
    return obj;
}
/* The number the card knows this function by (cmd_hca_cap.vhca_id). */
static int vhca(struct rmx_ctx *ctx, uint16_t *id) {
    static uint8_t out[16 + 4096];
    uint8_t in[16] = {0};
    in[0] = 0x01;
    in[7] = 0x01; /* QUERY_HCA_CAP, general, current */
    memset(out, 0, sizeof(out));
    if (rmx_cmd(ctx, in, sizeof(in), out, sizeof(out))) return -1;
    *id = (uint16_t)((out[16 + 6] << 8) | out[16 + 7]);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 4) return usage();
    const char *in_name = argv[1], *out_name = argv[2];
    union {
        struct mlx5dv_flow_match_parameters p;
        uint8_t raw[sizeof(struct mlx5dv_flow_match_parameters) + DEVX_ST_SZ_BYTES(dr_match_param)];
    } mask = {0}, value = {0};
    mask.p.match_sz = value.p.match_sz = DEVX_ST_SZ_BYTES(dr_match_param);
    void *m = mask.p.match_buf, *v = value.p.match_buf;
    int all = 0, matches = 0, shared = 0, pop = 0, stats = 0, seconds = 0, ip = 0, l4 = 0;
    uint8_t set_dst[6], set_src[6], address[6];
    int have_dst = 0, have_src = 0;
    for (int i = 3; i < argc; ++i) {
        const char *o = argv[i], *a = i + 1 < argc ? argv[i + 1] : NULL;
        if (!strcmp(o, "--all"))
            all = 1;
        else if (!strcmp(o, "--shared"))
            shared = 1;
        else if (!strcmp(o, "--pop-vlan"))
            pop = 1;
        else if (!strcmp(o, "--ipv4"))
            ip = 4;
        else if (!strcmp(o, "--ipv6"))
            ip = 6;
        else if (!a)
            return usage();
        else if (!strcmp(o, "--vlan")) {
            DEVX_SET(dr_match_spec, m, cvlan_tag, 1);
            DEVX_SET(dr_match_spec, v, cvlan_tag, 1);
            DEVX_SET(dr_match_spec, m, first_vid, 0xfff);
            DEVX_SET(dr_match_spec, v, first_vid, atoi(a) & 0xfff);
            ++matches;
            ++i;
        } else if (!strcmp(o, "--dst-mac") || !strcmp(o, "--src-mac")) {
            if (mac(a, address)) return usage();
            if (o[2] == 'd') {
                DEVX_SET(dr_match_spec, m, dmac_47_16, 0xffffffff);
                DEVX_SET(dr_match_spec, v, dmac_47_16, be32(address));
                DEVX_SET(dr_match_spec, m, dmac_15_0, 0xffff);
                DEVX_SET(dr_match_spec, v, dmac_15_0, (address[4] << 8) | address[5]);
            } else {
                DEVX_SET(dr_match_spec, m, smac_47_16, 0xffffffff);
                DEVX_SET(dr_match_spec, v, smac_47_16, be32(address));
                DEVX_SET(dr_match_spec, m, smac_15_0, 0xffff);
                DEVX_SET(dr_match_spec, v, smac_15_0, (address[4] << 8) | address[5]);
            }
            ++matches;
            ++i;
        } else if (!strcmp(o, "--ethertype")) {
            DEVX_SET(dr_match_spec, m, ethertype, 0xffff);
            DEVX_SET(dr_match_spec, v, ethertype, strtoul(a, NULL, 0) & 0xffff);
            ++matches;
            ++i;
        } else if (!strcmp(o, "--udp-dst")) {
            DEVX_SET(dr_match_spec, m, udp_dport, 0xffff);
            DEVX_SET(dr_match_spec, v, udp_dport, atoi(a) & 0xffff);
            l4 = 17;
            ++matches;
            ++i;
        } else if (!strcmp(o, "--tcp-dst")) {
            DEVX_SET(dr_match_spec, m, tcp_dport, 0xffff);
            DEVX_SET(dr_match_spec, v, tcp_dport, atoi(a) & 0xffff);
            l4 = 6;
            ++matches;
            ++i;
        } else if (!strcmp(o, "--set-dst-mac")) {
            if (mac(a, set_dst)) return usage();
            have_dst = 1;
            ++i;
        } else if (!strcmp(o, "--set-src-mac")) {
            if (mac(a, set_src)) return usage();
            have_src = 1;
            ++i;
        } else if (!strcmp(o, "--stats")) {
            stats = atoi(a);
            ++i;
        } else if (!strcmp(o, "--seconds")) {
            seconds = atoi(a);
            ++i;
        } else
            return usage();
    }
    if (l4 && !ip) ip = 4;
    if (l4) {
        DEVX_SET(dr_match_spec, m, ip_protocol, 0xff);
        DEVX_SET(dr_match_spec, v, ip_protocol, l4);
    }
    /* The engine picks its lookup from the IP version, the port's own table from the type of the frame. */
    if (ip) {
        DEVX_SET(dr_match_spec, m, ip_version, ip); /* mask and value both hold the version */
        DEVX_SET(dr_match_spec, v, ip_version, ip);
        ++matches;
    }
    if (!all && !matches) {
        fprintf(stderr, "realmlx5 hairpin: nothing to match (--all for every frame)\n");
        return 2;
    }

    size_t n = 0;
    struct rmx_device_bdf *list = NULL;
    struct rmx_ctx *port_in = NULL, *port_out = NULL;
    if (rmx_get_device_list(&n, &list)) {
        perror("realmlx5 hairpin: no ports");
        return 3;
    }
    for (size_t i = 0; i < n; ++i)
        if (!strcmp(list[i].ifname, in_name)) port_in = rmx_open_device(&list[i]);
    if (!port_in) {
        fprintf(stderr, "realmlx5 hairpin: %s: %s\n", in_name, strerror(errno));
        return 4;
    }
    /* Straight after the open: without it firmware hides its steering from the process. */
    if (rmx_steering(port_in)) {
        fprintf(stderr, "realmlx5 hairpin: %s: no steering for this process (%s)\n", in_name, strerror(errno));
        rmx_close_device(port_in);
        return 4;
    }
    const int same = !strcmp(in_name, out_name);
    if (same)
        port_out = port_in;
    else
        for (size_t i = 0; i < n; ++i)
            if (!strcmp(list[i].ifname, out_name)) port_out = rmx_open_device(&list[i]);
    int rc = 1;
    struct ibv_context *ctx = NULL;
    struct mlx5dv_dr_domain *dmn = NULL;
    struct mlx5dv_dr_table *tbl = NULL, *first = NULL;
    struct mlx5dv_dr_matcher *matcher = NULL, *first_matcher = NULL;
    struct mlx5dv_dr_rule *rule = NULL, *root = NULL;
    struct mlx5dv_devx_obj *counter = NULL, *tir = NULL;
    struct mlx5dv_dr_action *act_count = NULL, *act_tir = NULL, *act_rewrite = NULL, *act_pop = NULL, *act_jump = NULL;
    struct rmx_obj *td_out = NULL, *tis = NULL, *sq = NULL, *rq = NULL, *td_in = NULL;
    if (!port_out) {
        fprintf(stderr, "realmlx5 hairpin: %s: %s\n", out_name, strerror(errno));
        goto done;
    }
    if (rmx_set_port_mode(port_in, shared ? RMX_PORT_SHARED : RMX_PORT_AHEAD)) {
        perror("realmlx5 hairpin: port mode");
        goto done;
    }
    if (!same) (void)rmx_set_port_mode(port_out, RMX_PORT_SHARED);
    uint16_t vhca_in = 0, vhca_out = 0;
    if (vhca(port_in, &vhca_in) || vhca(port_out, &vhca_out)) {
        perror("realmlx5 hairpin: capabilities");
        goto done;
    }

    /* The pair: a receive queue on IN and a send queue on OUT with the
	 * card's own buffer between them (64 KiB, 1024 packets), each told
	 * the other. */
    uint8_t in[272] = {0}, out[16];
    uint32_t tdn_out = 0, tisn = 0, sqn = 0, rqn = 0, tdn_in = 0;
    td_out = make(port_out, "transport domain", in, 0x816, 16, &tdn_out);
    put24(in + 32 + 37, tdn_out);
    tis = td_out ? make(port_out, "send interface", in, 0x912, 192, &tisn) : NULL;
    in[33] = 0x02;
    in[65] = 1;
    put24(in + 77, tisn);
    in[116] = 10;
    in[117] = 16;
    sq = tis ? make(port_out, "hairpin send queue", in, 0x904, 272, &sqn) : NULL;
    in[32] = 0x10;
    in[33] = 0x02;
    in[116] = 10;
    in[117] = 16; /* the VLAN tag stays on the frame */
    rq = sq ? make(port_in, "hairpin receive queue", in, 0x908, 272, &rqn) : NULL;
    if (!rq) goto done;
    in[0] = 0x09;
    in[1] = 0x05;
    put24(in + 9, sqn);
    in[33] = 0x10;
    put24(in + 45, rqn);
    in[50] = (uint8_t)(vhca_in >> 8);
    in[51] = (uint8_t)vhca_in;
    memset(out, 0, sizeof(out));
    if (rmx_cmd(port_out, in, sizeof(in), out, sizeof(out))) {
        fprintf(stderr, "realmlx5 hairpin: send queue not bound: errno %d, firmware 0x%x syndrome 0x%x\n", errno,
                out[0], be32(out + 4));
        goto done;
    }
    memset(in, 0, sizeof(in));
    in[0] = 0x09;
    in[1] = 0x09;
    put24(in + 9, rqn);
    in[33] = 0x10;
    put24(in + 53, sqn);
    in[58] = (uint8_t)(vhca_out >> 8);
    in[59] = (uint8_t)vhca_out;
    memset(out, 0, sizeof(out));
    if (rmx_cmd(port_in, in, sizeof(in), out, sizeof(out))) {
        fprintf(stderr, "realmlx5 hairpin: receive queue not bound: errno %d, firmware 0x%x syndrome 0x%x\n", errno,
                out[0], be32(out + 4));
        goto done;
    }
    memset(in, 0, sizeof(in));
    td_in = same ? NULL : make(port_in, "transport domain", in, 0x816, 16, &tdn_in);
    if (same)
        tdn_in = tdn_out;
    else if (!td_in)
        goto done;

    /* The rule, in a table of this process on IN; the port's own table sends what matches there. */
    ctx = realmlx5_dr_open(port_in, in_name);
    if (!ctx) {
        perror("realmlx5 hairpin: steering");
        goto done;
    }
    in[0] = 0x09;
    in[1] = 0x00;
    put24(in + 32 + 29, rqn);
    put24(in + 32 + 37, tdn_in);
    memset(out, 0, sizeof(out));
    tir = mlx5dv_devx_obj_create(ctx, in, sizeof(in), out, sizeof(out));
    memset(in, 0, sizeof(in));
    in[0] = 0x09;
    in[1] = 0x39;
    counter = mlx5dv_devx_obj_create(ctx, in, 16, out, sizeof(out));
    if (!tir || !counter) {
        fprintf(stderr, "realmlx5 hairpin: receive interface or counter refused: errno %d\n", errno);
        goto done;
    }
    dmn = mlx5dv_dr_domain_create(ctx, MLX5DV_DR_DOMAIN_TYPE_NIC_RX);
    tbl = dmn ? mlx5dv_dr_table_create(dmn, 1) : NULL;
    matcher = tbl ? mlx5dv_dr_matcher_create(tbl, 0, matches ? 1 : 0, &mask.p) : NULL;
    if (!matcher) {
        fprintf(stderr, "realmlx5 hairpin: %s refused: %s\n",
                !dmn   ? "steering domain"
                : !tbl ? "table"
                       : "matcher",
                strerror(errno));
        goto done;
    }
    struct mlx5dv_dr_action *actions[5];
    size_t count = 0;
    if (pop) {
        act_pop = mlx5dv_dr_action_create_pop_vlan();
        if (!act_pop) goto done;
        actions[count++] = act_pop;
    }
    if (have_dst || have_src) {
        /* set_action_in: SET, the field, 32 or 16 bits of it, the value. */
        uint8_t set[4][8] = {{0}};
        size_t sets = 0;
        if (have_dst) {
            set[sets][0] = 0x10;
            set[sets][1] = 0x04;
            memcpy(set[sets] + 4, set_dst, 4);
            ++sets; /* DMAC_47_16 */
            set[sets][0] = 0x10;
            set[sets][1] = 0x05;
            set[sets][3] = 16;
            memcpy(set[sets] + 6, set_dst + 4, 2);
            ++sets; /* DMAC_15_0 */
        }
        if (have_src) {
            set[sets][0] = 0x10;
            set[sets][1] = 0x01;
            memcpy(set[sets] + 4, set_src, 4);
            ++sets; /* SMAC_47_16 */
            set[sets][0] = 0x10;
            set[sets][1] = 0x02;
            set[sets][3] = 16;
            memcpy(set[sets] + 6, set_src + 4, 2);
            ++sets; /* SMAC_15_0 */
        }
        act_rewrite = mlx5dv_dr_action_create_modify_header(dmn, 0, sets * 8, (__be64 *)set);
        if (!act_rewrite) {
            fprintf(stderr, "realmlx5 hairpin: address rewrite refused: errno %d\n", errno);
            goto done;
        }
        actions[count++] = act_rewrite;
    }
    act_count = mlx5dv_dr_action_create_flow_counter(counter, 0);
    act_tir = mlx5dv_dr_action_create_dest_devx_tir(tir);
    if (!act_count || !act_tir) goto done;
    actions[count++] = act_count;
    actions[count++] = act_tir;
    rule = mlx5dv_dr_rule_create(matcher, &value.p, count, actions);
    if (!rule) {
        fprintf(stderr, "realmlx5 hairpin: rule refused: errno %d\n", errno);
        goto done;
    }
    (void)mlx5dv_dr_domain_sync(dmn, MLX5DV_DR_DOMAIN_SYNC_FLAGS_SW | MLX5DV_DR_DOMAIN_SYNC_FLAGS_HW);
    union {
        struct mlx5dv_flow_match_parameters p;
        uint8_t raw[sizeof(struct mlx5dv_flow_match_parameters) + DEVX_ST_SZ_BYTES(dr_match_param)];
    } rm = {0}, rv = {0};
    rm.p.match_sz = rv.p.match_sz = DEVX_ST_SZ_BYTES(dr_match_param);
    memcpy(rm.p.match_buf, m, 64);
    memcpy(rv.p.match_buf, v, 64);
    if (ip) {
        DEVX_SET(dr_match_spec, rm.p.match_buf, ip_version, 0);
        DEVX_SET(dr_match_spec, rv.p.match_buf, ip_version, 0);
        DEVX_SET(dr_match_spec, rm.p.match_buf, ethertype, 0xffff);
        DEVX_SET(dr_match_spec, rv.p.match_buf, ethertype, ip == 4 ? 0x0800 : 0x86dd);
    }
    first = mlx5dv_dr_table_create(dmn, 0);
    first_matcher = first ? mlx5dv_dr_matcher_create(first, 0, matches ? 1 : 0, &rm.p) : NULL;
    act_jump = mlx5dv_dr_action_create_dest_table(tbl);
    root = first_matcher && act_jump ? mlx5dv_dr_rule_create(first_matcher, &rv.p, 1, &act_jump) : NULL;
    if (!root) {
        fprintf(stderr, "realmlx5 hairpin: the port's table refused the rule: errno %d\n", errno);
        goto done;
    }
    rc = 0;
    printf("realmlx5 hairpin: %s -> %s, receive queue 0x%x to send queue 0x%x; running until stopped\n", in_name,
           out_name, rqn, sqn);
    fflush(stdout);
    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    signal(SIGHUP, on_signal);
    uint64_t packets = 0, bytes = 0;
    for (int s = 0; !stop && (!seconds || s < seconds); ++s) {
        sleep(1);
        if ((stats && (s + 1) % stats == 0) || stop || (seconds && s + 1 == seconds)) {
            uint8_t qin[32] = {0}, qout[32] = {0};
            qin[0] = 0x09;
            qin[1] = 0x3b;
            qin[28] = (uint8_t)(counter->object_id >> 24);
            qin[29] = (uint8_t)(counter->object_id >> 16);
            qin[30] = (uint8_t)(counter->object_id >> 8);
            qin[31] = (uint8_t)counter->object_id;
            if (!mlx5dv_devx_obj_query(counter, qin, sizeof(qin), qout, sizeof(qout))) {
                packets = be64(qout + 16);
                bytes = be64(qout + 24);
            }
            if (stats) {
                printf("realmlx5 hairpin: %llu packets, %llu bytes\n", (unsigned long long)packets,
                       (unsigned long long)bytes);
                fflush(stdout);
            }
        }
    }
    printf("realmlx5 hairpin: stopping after %llu packets, %llu bytes\n", (unsigned long long)packets,
           (unsigned long long)bytes);
done:
    if (root) mlx5dv_dr_rule_destroy(root);
    if (act_jump) mlx5dv_dr_action_destroy(act_jump);
    if (first_matcher) mlx5dv_dr_matcher_destroy(first_matcher);
    if (first) mlx5dv_dr_table_destroy(first);
    if (rule) mlx5dv_dr_rule_destroy(rule);
    if (act_tir) mlx5dv_dr_action_destroy(act_tir);
    if (act_count) mlx5dv_dr_action_destroy(act_count);
    if (act_rewrite) mlx5dv_dr_action_destroy(act_rewrite);
    if (act_pop) mlx5dv_dr_action_destroy(act_pop);
    if (matcher) mlx5dv_dr_matcher_destroy(matcher);
    if (tbl) mlx5dv_dr_table_destroy(tbl);
    if (dmn) mlx5dv_dr_domain_destroy(dmn);
    if (counter) mlx5dv_devx_obj_destroy(counter);
    if (tir) mlx5dv_devx_obj_destroy(tir);
    if (ctx) realmlx5_dr_close(ctx);
    /* The queues and the rest go with the ports. */
    if (port_out && port_out != port_in) rmx_close_device(port_out);
    rmx_close_device(port_in);
    rmx_free_device_list(list);
    return rc;
}
