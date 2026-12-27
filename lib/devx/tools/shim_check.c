/* SPDX-License-Identifier: BSD-3-Clause */
/* Hardware check of the shim, as root, on a port nothing else needs for the
 * moment (macOS receives nothing on it while the check holds it):
 *
 *     shim-check            lists the ports; needs no privilege
 *     sudo shim-check en15  every call once, then one frame received and one sent through the shim alone
 *
 * For the receive part something must be sending to the port: a ping to its peer is enough. */
#include "realmlx5_devx_shim.h"
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static unsigned failures, passes;
static void check(int ok, const char *what) {
    printf("SHIM_CHECK %s=%s\n", what, ok ? "PASS" : "FAIL");
    if (ok)
        ++passes;
    else
        ++failures;
    fflush(stdout);
}
static void put24(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 16);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)v;
}
static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    put24(p + 1, v);
}
static uint32_t be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static uint8_t in[272], out[16];
static struct rmx_obj *make(struct rmx_ctx *ctx, const char *what, unsigned opcode, size_t bytes, uint32_t *number) {
    in[0] = (uint8_t)(opcode >> 8);
    in[1] = (uint8_t)opcode;
    memset(out, 0, sizeof(out));
    struct rmx_obj *obj = rmx_obj_create(ctx, in, bytes, out, sizeof(out));
    if (!obj)
        printf("SHIM_CHECK_NOTE %s refused: errno %d, firmware 0x%x syndrome 0x%x\n", what, errno, out[0],
               be32(out + 4));
    if (number) *number = obj ? be32(out + 8) & 0xffffff : 0;
    memset(in, 0, sizeof(in));
    return obj;
}
static int ready(struct rmx_ctx *ctx, unsigned opcode, uint32_t number) {
    in[0] = (uint8_t)(opcode >> 8);
    in[1] = (uint8_t)opcode;
    put24(in + 9, number);
    in[33] = 0x10; /* from reset to ready */
    const int result = rmx_cmd(ctx, in, sizeof(in), out, sizeof(out));
    memset(in, 0, sizeof(in));
    return result;
}

enum {
    rq_at = 0,
    rq_record_at = 16384,
    rx_entries_at = 32768,
    rx_cq_record_at = 49152,
    buffers_at = 65536,
    rx_bytes = 131072,
    requests = 16,
    buffer_bytes = 2048,
    tx_entries_at = 0,
    tx_cq_record_at = 16384,
    sq_record_at = 16448,
    sq_at = 32768,
    tx_bytes = 65536,
    frame_bytes = 60
};

int main(int argc, char **argv) {
    size_t count = 0;
    struct rmx_device_bdf *list = NULL;
    const int listed = rmx_get_device_list(&count, &list);
    check(listed == 0, "ports_listed");
    const struct rmx_device_bdf *chosen = NULL;
    for (size_t i = 0; i < count; ++i) {
        printf("SHIM_CHECK_NOTE port %s at %04x:%02x:%02x.%u\n", list[i].ifname, list[i].bus_id >> 8,
               list[i].bus_id & 0xff, list[i].dev_id, list[i].fn_id);
        if (argc > 1 && !strcmp(list[i].ifname, argv[1])) chosen = &list[i];
    }
    if (argc < 2) {
        printf("SHIM_CHECK failures=%u passes=%u\n", failures, passes);
        return failures ? 1 : 0;
    }
    if (!chosen) {
        fprintf(stderr, "no realmlx5 port named %s\n", argv[1]);
        return 2;
    }
    struct rmx_ctx *ctx = rmx_open_device(chosen);
    if (!ctx && errno == EPERM) {
        printf("SHIM_CHECK refused_without_root=PASS\n");
        return 77;
    }
    check(ctx != NULL, "opened");
    if (!ctx) return 1;

    struct rmx_device info;
    check(rmx_query_port(ctx, &info) == 0 && info.mtu_bytes >= 1500 &&
              (info.eth_mac[0] | info.eth_mac[1] | info.eth_mac[2]),
          "port_described");
    printf("SHIM_CHECK_NOTE %s %s mtu=%u speed=%llu bit/s link=%u\n", info.name, info.dev_pnp_id, info.mtu_bytes,
           (unsigned long long)info.link_speed, info.link_state);
    uint32_t mtu = 0;
    uint64_t ticks = 0, later = 0, hz = 0;
    check(rmx_get_mtu(ctx, &mtu) == 0 && mtu == info.mtu_bytes, "mtu_read");
    check(rmx_clock_query(ctx, &ticks, &hz) == 0 && hz > 1000000, "clock_read");
    usleep(100000);
    check(rmx_clock_query(ctx, &later, NULL) == 0 && later > ticks && (double)(later - ticks) > 0.05 * (double)hz &&
              (double)(later - ticks) < 0.5 * (double)hz,
          "clock_runs_at_its_stated_rate");

    uint32_t pd = 0, td = 0, eq = 0;
    struct rmx_obj *pd_obj = make(ctx, "protection_domain", 0x800, 16, &pd),
                   *td_obj = make(ctx, "transport_domain", 0x816, 16, &td);
    struct rmx_uar *uar = rmx_alloc_uar(ctx, 0);
    check(pd_obj && td_obj && uar && uar->uar_page && rmx_query_eqn(ctx, 0, &eq) == 0 && eq,
          "domains_page_and_event_queue");
    if (!pd_obj || !td_obj || !uar) {
        rmx_close_device(ctx);
        return 1;
    }
    volatile uint32_t *doorbell = uar->uar_page;

    /* Receive: sixteen buffers, one queue, one receive interface, a rule for everything. */
    uint8_t *rx = NULL, *tx = NULL;
    uint32_t rx_id = 0, tx_id = 0;
    if (posix_memalign((void **)&rx, 16384, rx_bytes) || posix_memalign((void **)&tx, 16384, tx_bytes)) return 1;
    memset(rx, 0, rx_bytes);
    memset(tx, 0, tx_bytes);
    for (unsigned i = 0; i < 64; ++i)
        rx[rx_entries_at + i * 64 + 63] = tx[tx_entries_at + i * 64 + 63] = 0xf1;
    struct rmx_umem *rx_umem = rmx_umem_reg(ctx, rx, rx_bytes, 1, &rx_id),
                    *tx_umem = rmx_umem_reg(ctx, tx, tx_bytes, 1, &tx_id);
    check(rx_umem && tx_umem && rx_id && tx_id, "memory_registered");

    uint32_t key_index = 0, rx_cqn = 0, rqn = 0, tirn = 0;
    in[12] = 0x80;
    uint8_t *mkc = in + 16;
    mkc[2] = 0x0c | 0x01;
    put24(mkc + 4, 0xffffff);
    mkc[7] = (uint8_t)rx_id;
    put24(mkc + 13, pd);
    put32(mkc + 16, (uint32_t)((uint64_t)(uintptr_t)rx >> 32));
    put32(mkc + 20, (uint32_t)(uintptr_t)rx);
    put32(mkc + 28, rx_bytes);
    put32(mkc + 52, rx_bytes / 16384 / 2);
    mkc[59] = 14;
    put32(in + 96, rx_bytes / 16384 / 2);
    put32(in + 100, rx_id);
    struct rmx_obj *key_obj = make(ctx, "memory_key", 0x200, 272, &key_index);
    const uint32_t key = (key_index << 8) | (uint8_t)rx_id;
    in[16] = 0x02;
    put32(in + 20, rx_id);
    put32(in + 28, (6u << 24) | uar->uar_index);
    in[39] = (uint8_t)eq;
    put32(in + 76, rx_cq_record_at);
    put32(in + 84, rx_entries_at);
    put32(in + 88, rx_id);
    in[92] = 0x80;
    struct rmx_obj *rx_cq = make(ctx, "receive_completion_queue", 0x400, 272, &rx_cqn);
    uint8_t *rqc = in + 32, *wq = in + 80;
    rqc[0] = 0x10;
    rqc[1] = 0x04;
    put24(rqc + 9, rx_cqn);
    wq[0] = 0x12;
    put24(wq + 9, pd);
    put32(wq + 20, rq_record_at);
    wq[33] = 4;
    wq[35] = 4;
    wq[36] = 0xc0;
    put32(wq + 40, rx_id);
    put32(wq + 44, rx_id);
    put32(wq + 52, rq_at);
    struct rmx_obj *rq = make(ctx, "receive_queue", 0x908, 272, &rqn);
    check(key_obj && rx_cq && rq && ready(ctx, 0x909, rqn) == 0, "receive_queue_ready");
    for (unsigned i = 0; i < requests; ++i) {
        uint8_t *request = rx + rq_at + i * 16;
        const uint64_t where = (uint64_t)(uintptr_t)(rx + buffers_at + i * buffer_bytes);
        put32(request, buffer_bytes);
        put32(request + 4, key);
        put32(request + 8, (uint32_t)(where >> 32));
        put32(request + 12, (uint32_t)where);
    }
    uint32_t offered = requests;
    put32(rx + rq_record_at, offered);
    __sync_synchronize();
    put24(in + 32 + 29, rqn);
    put24(in + 32 + 37, td);
    struct rmx_obj *tir = make(ctx, "receive_interface", 0x900, 272, &tirn);
    struct rmx_rule *rule = tir ? rmx_fs_rule_add(ctx, 0, NULL, NULL, 0, tirn) : NULL;
    if (tir && !rule) printf("SHIM_CHECK_NOTE rule refused: errno %d\n", errno);
    check(tir && rule, "rule_added_and_port_taken");
    unsigned frames = 0, to_port = 0;
    if (rule) {
        uint32_t consumer = 0;
        for (unsigned tick = 0; tick < 20000 && frames < 5; ++tick) {
            const uint8_t *entry = rx + rx_entries_at + (consumer & 63) * 64;
            if ((entry[63] >> 4) == 0xf || (entry[63] & 1) != ((consumer >> 6) & 1)) {
                usleep(1000);
                continue;
            }
            if ((entry[63] >> 4) == 2) {
                const unsigned index = ((entry[60] << 8) | entry[61]) & (requests - 1);
                const uint8_t *frame = rx + buffers_at + index * buffer_bytes;
                ++frames;
                if (!memcmp(frame, info.eth_mac, 6)) ++to_port;
                printf("SHIM_CHECK_NOTE frame %u: %u bytes to %02x:%02x:%02x:%02x:%02x:%02x type 0x%02x%02x\n", frames,
                       be32(entry + 44), frame[0], frame[1], frame[2], frame[3], frame[4], frame[5], frame[12],
                       frame[13]);
            }
            ++consumer;
            put32(rx + rx_cq_record_at, consumer & 0xffffff);
            ++offered;
            put32(rx + rq_record_at, offered & 0xffff);
            __sync_synchronize();
        }
        check(frames > 0, "frames_received");
        check(rmx_fs_rule_del(rule) == 0, "rule_removed_and_port_returned");
    }
    printf("SHIM_CHECK_NOTE frames=%u, %u to the port's own address\n", frames, to_port);

    /* Send: one frame, and its completion told through the event descriptor. */
    uint32_t tx_cqn = 0, tisn = 0, sqn = 0;
    in[16] = 0x02;
    put32(in + 20, tx_id);
    put32(in + 28, (6u << 24) | uar->uar_index);
    in[39] = (uint8_t)eq;
    put32(in + 76, tx_cq_record_at);
    put32(in + 84, tx_entries_at);
    put32(in + 88, tx_id);
    in[92] = 0x80;
    struct rmx_obj *tx_cq = make(ctx, "send_completion_queue", 0x400, 272, &tx_cqn);
    const int fd = rmx_event_fd(ctx);
    check(tx_cq && fd >= 0, "event_descriptor_opened");
    if (tx_cq && fd >= 0) {
        put32(tx + tx_cq_record_at + 4, 0);
        __sync_synchronize();
        doorbell[0x20 / 4] = __builtin_bswap32(0);
        doorbell[0x24 / 4] = __builtin_bswap32(tx_cqn);
    }
    put24(in + 32 + 37, td);
    struct rmx_obj *tis = make(ctx, "send_interface", 0x912, 192, &tisn);
    uint8_t *sqc = in + 32;
    wq = in + 80;
    sqc[0] = 0x10;
    put24(sqc + 9, tx_cqn);
    sqc[33] = 1;
    put24(sqc + 45, tisn);
    wq[0] = 0x10;
    put24(wq + 9, pd);
    put24(wq + 13, uar->uar_index);
    put32(wq + 20, sq_record_at);
    wq[33] = 6;
    wq[35] = 6;
    wq[36] = 0xc0;
    put32(wq + 40, tx_id);
    put32(wq + 44, tx_id);
    put32(wq + 52, sq_at);
    struct rmx_obj *sq = make(ctx, "send_queue", 0x904, 272, &sqn);
    check(tis && sq && ready(ctx, 0x905, sqn) == 0, "send_queue_ready");
    if (sq && tx_cq) {
        uint8_t request[128];
        memset(request, 0, sizeof(request));
        put32(request, 0x0a);
        put32(request + 4, (sqn << 8) | 6);
        request[11] = 0x08;
        request[29] = frame_bytes;
        const uint8_t nobody[6] = {0x02, 0xde, 0x7d, 0x00, 0x00, 0x01};
        memcpy(request + 30, nobody, 6);
        memcpy(request + 36, info.eth_mac, 6);
        request[42] = 0x88;
        request[43] = 0xb5;
        memcpy(request + 44, "realmlx5 shim-check", 19);
        memcpy(tx + sq_at, request, 128);
        put32(tx + sq_record_at + 4, 2);
        __sync_synchronize();
        doorbell[0x800 / 4] = *(const uint32_t *)(const void *)request;
        doorbell[0x804 / 4] = *(const uint32_t *)(const void *)(request + 4);
        const uint8_t *entry = tx + tx_entries_at;
        unsigned waited = 0;
        while ((entry[63] >> 4) == 0xf && waited++ < 20000)
            usleep(100);
        check((entry[63] >> 4) == 0, "frame_sent_and_completed");
        struct pollfd wait = {fd, POLLIN, 0};
        struct rmx_event event = {99, 0};
        const int told = poll(&wait, 1, 2000) == 1 && rmx_event_get(ctx, &event) == 0;
        printf("SHIM_CHECK_NOTE event kind=%u number=0x%x\n", event.kind, event.number);
        check(told && event.kind == RMX_EVENT_COMPLETION && event.number == tx_cqn, "completion_event_delivered");
    }

    /* Everything given back, in the order DPDK would. */
    int gone = 1;
    struct rmx_obj *order[] = {sq, tis, tx_cq, tir, rq, rx_cq, key_obj};
    for (unsigned i = 0; i < sizeof(order) / sizeof(order[0]); ++i)
        if (order[i] && rmx_obj_destroy(order[i])) gone = 0;
    if (rmx_umem_unreg(rx_umem) || rmx_umem_unreg(tx_umem)) gone = 0;
    rmx_free_uar(uar);
    if (rmx_obj_destroy(td_obj) || rmx_obj_destroy(pd_obj)) gone = 0;
    check(gone, "everything_given_back");
    check(rmx_close_device(ctx) == 0, "closed");
    rmx_free_device_list(list);
    printf("SHIM_CHECK failures=%u passes=%u\n", failures, passes);
    return failures ? 1 : 0;
}
