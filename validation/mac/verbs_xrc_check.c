/* SPDX-License-Identifier: Apache-2.0 */
/* XRC between this Mac and a Linux peer, both ways.
 *
 * Each side opens an XRC domain, makes two XRC receive queues in it (each
 * with its own completion queue), one target queue pair and one initiator,
 * and connects its initiator to the other side's target. Each side then
 * sends six messages through its one initiator: four addressed to the other
 * side's first receive queue and two to its second, among them an inline
 * one and one gathered from three pieces. The receiver checks that each
 * arrived whole, on the queue it was addressed to.
 *
 * The same source builds on both systems:
 *   Linux:  gcc -std=gnu11 -O2 -Wall -Wextra verbs_xrc_check.c -libverbs -o verbs-xrc-check
 *           ./verbs-xrc-check --peer DEVICE GID_INDEX [PORT]
 *   Mac:    REALMLX5_USER_POST=1 REALMLX5_CQ_MAP=2 verbs-xrc-check DEVICE GID_INDEX PEER_IP [PORT]
 * Prints VERBS_XRC name=PASS|FAIL lines and VERBS_XRC failures=N. */
#ifdef __APPLE__
#include "../../driver/abi/apple_verbs_xrc.h"
#else
#include <infiniband/verbs.h>
#endif
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <unistd.h>
#include <time.h>

#define BYTES (1u << 20)
#define PSN 0x4321u
#define FIRST 4u
#define SECOND 2u
#define SLOT 8192u
static const uint32_t sizes[FIRST + SECOND] = {1, 48, 1000, 4096, 333, 2048};

static unsigned failures;
static void check(int success, const char *name) {
    printf("VERBS_XRC %s=%s\n", name, success ? "PASS" : "FAIL");
    fflush(stdout);
    if (!success) ++failures;
}
static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}
static void pattern(uint8_t *p, size_t n, unsigned seed) {
    for (size_t i = 0; i < n; ++i)
        p[i] = (uint8_t)(i * 13u + seed * 31u + (i >> 8));
}
static int matches(const uint8_t *p, size_t n, unsigned seed) {
    for (size_t i = 0; i < n; ++i)
        if (p[i] != (uint8_t)(i * 13u + seed * 31u + (i >> 8))) return 0;
    return 1;
}

struct side {
    struct ibv_context *ctx;
    struct ibv_pd *pd;
    struct ibv_mr *mr;
    uint8_t *memory;
    struct ibv_xrcd *xrcd;
    struct ibv_cq *send_cq, *cq[2];
    struct ibv_srq *srq[2];
    uint32_t srqn[2];
    struct ibv_qp *initiator, *target;
    union ibv_gid gid, remote_gid;
    unsigned gid_index;
    enum ibv_mtu mtu;
    uint32_t remote_initiator, remote_target, remote_srqn[2], remote_rkey;
    uint64_t remote_address;
};
/* Where a queue's receive `i` lands. */
static uint8_t *landing(const struct side *s, unsigned queue, unsigned i) {
    return s->memory + (queue ? 512u * 1024u : 256u * 1024u) + i * SLOT;
}

/* Open the device and make what one side needs for XRC: the XRC domain,
 * shared receive queues with their numbers, a target and an initiator. */
static int open_side(struct side *s, const char *name, unsigned gid_index) {
    memset(s, 0, sizeof(*s));
    s->gid_index = gid_index;
    int count = 0;
    struct ibv_device **devices = ibv_get_device_list(&count), *device = NULL;
    for (int i = 0; devices && i < count; ++i)
        if (!strcmp(ibv_get_device_name(devices[i]), name)) device = devices[i];
    s->ctx = device ? ibv_open_device(device) : NULL;
    if (!s->ctx) return 0;
    struct ibv_port_attr port;
    if (ibv_query_port(s->ctx, 1, &port) || port.state != IBV_PORT_ACTIVE ||
        ibv_query_gid(s->ctx, 1, (int)gid_index, &s->gid))
        return 0;
    s->mtu = port.active_mtu < IBV_MTU_1024 ? port.active_mtu : IBV_MTU_1024;
    s->pd = ibv_alloc_pd(s->ctx);
    if (!s->pd || posix_memalign((void **)&s->memory, 16384, BYTES)) return 0;
    memset(s->memory, 0, BYTES);
    s->mr =
        ibv_reg_mr(s->pd, s->memory, BYTES, IBV_ACCESS_LOCAL_WRITE | IBV_ACCESS_REMOTE_WRITE | IBV_ACCESS_REMOTE_READ);
    if (!s->mr) return 0;

    struct ibv_xrcd_init_attr domain;
    memset(&domain, 0, sizeof(domain));
    domain.comp_mask = IBV_XRCD_INIT_ATTR_FD | IBV_XRCD_INIT_ATTR_OFLAGS;
    domain.fd = -1;
    domain.oflags = O_CREAT;
    s->xrcd = ibv_open_xrcd(s->ctx, &domain);
    check(s->xrcd != NULL, "domain_opened");
    if (!s->xrcd) {
        printf("VERBS_XRC_NOTE open_xrcd errno=%d\n", errno);
        return 0;
    }

    s->send_cq = ibv_create_cq(s->ctx, 63, NULL, NULL, 0);
    for (unsigned q = 0; q < 2; ++q)
        s->cq[q] = ibv_create_cq(s->ctx, 63, NULL, NULL, 0);
    if (!s->send_cq || !s->cq[0] || !s->cq[1]) return 0;
    int made = 1;
    for (unsigned q = 0; q < 2 && made; ++q) {
        struct ibv_srq_init_attr_ex attr;
        memset(&attr, 0, sizeof(attr));
        attr.attr.max_wr = 15;
        attr.attr.max_sge = 1;
        attr.comp_mask = IBV_SRQ_INIT_ATTR_TYPE | IBV_SRQ_INIT_ATTR_XRCD | IBV_SRQ_INIT_ATTR_CQ | IBV_SRQ_INIT_ATTR_PD;
        attr.srq_type = IBV_SRQT_XRC;
        attr.xrcd = s->xrcd;
        attr.cq = s->cq[q];
        attr.pd = s->pd;
        s->srq[q] = ibv_create_srq_ex(s->ctx, &attr);
        if (!s->srq[q]) {
            printf("VERBS_XRC_NOTE create_srq_ex queue=%u errno=%d\n", q, errno);
            made = 0;
            break;
        }
        if (ibv_get_srq_num(s->srq[q], &s->srqn[q]) || !s->srqn[q]) made = 0;
        for (unsigned i = 0; made && i < (q ? SECOND : FIRST) + 2u; ++i) {
            struct ibv_recv_wr wr, *bad = NULL;
            struct ibv_sge sge;
            memset(&wr, 0, sizeof(wr));
            sge.addr = (uintptr_t)landing(s, q, i);
            sge.length = SLOT;
            sge.lkey = s->mr->lkey;
            wr.wr_id = q * 100u + i;
            wr.sg_list = &sge;
            wr.num_sge = 1;
            if (ibv_post_srq_recv(s->srq[q], &wr, &bad)) made = 0;
        }
    }
    check(made, "receive_queues_made");
    if (!made) return 0;
    printf("VERBS_XRC_NOTE receive queue numbers %u %u\n", s->srqn[0], s->srqn[1]);

    struct ibv_qp_init_attr_ex init;
    memset(&init, 0, sizeof(init));
    init.qp_type = IBV_QPT_XRC_RECV;
    init.comp_mask = IBV_QP_INIT_ATTR_XRCD;
    init.xrcd = s->xrcd;
    /* REALMLX5_XRC_NO_TARGET=1 leaves the target out: this side then only sends. */
    const int no_target = getenv("REALMLX5_XRC_NO_TARGET") && *getenv("REALMLX5_XRC_NO_TARGET");
    if (!no_target) {
        s->target = ibv_create_qp_ex(s->ctx, &init);
        check(s->target != NULL, "target_made");
        if (!s->target) {
            printf("VERBS_XRC_NOTE target errno=%d\n", errno);
            return 0;
        }
    }
    memset(&init, 0, sizeof(init));
    init.qp_type = IBV_QPT_XRC_SEND;
    init.comp_mask = IBV_QP_INIT_ATTR_PD;
    init.pd = s->pd;
    init.send_cq = s->send_cq;
    init.cap.max_send_wr = 16;
    init.cap.max_send_sge = 4;
    init.cap.max_inline_data = 64;
    init.sq_sig_all = 1;
    /* REALMLX5_XRC_NO_INITIATOR=1 leaves the initiator out: this side then only receives. */
    if (!(getenv("REALMLX5_XRC_NO_INITIATOR") && *getenv("REALMLX5_XRC_NO_INITIATOR"))) {
        s->initiator = ibv_create_qp_ex(s->ctx, &init);
        check(s->initiator != NULL, "initiator_made");
        if (!s->initiator) {
            printf("VERBS_XRC_NOTE initiator errno=%d\n", errno);
            return 0;
        }
    }
    printf("VERBS_XRC_NOTE initiator=%u target=%u sends=%u entries=%u inline=%u\n",
           s->initiator ? s->initiator->qp_num : 0, s->target ? s->target->qp_num : 0, init.cap.max_send_wr,
           init.cap.max_send_sge, init.cap.max_inline_data);
    return 1;
}
static void route(const struct side *s, struct ibv_qp_attr *attr, uint32_t remote) {
    memset(attr, 0, sizeof(*attr));
    attr->qp_state = IBV_QPS_RTR;
    attr->path_mtu = s->mtu;
    attr->dest_qp_num = remote;
    attr->rq_psn = PSN;
    attr->ah_attr.is_global = 1;
    attr->ah_attr.port_num = 1;
    attr->ah_attr.grh.sgid_index = (uint8_t)s->gid_index;
    attr->ah_attr.grh.hop_limit = 64;
    attr->ah_attr.grh.dgid = s->remote_gid;
}
/* The initiator to the peer's target, the target to the peer's initiator. */
static int connect_side(const struct side *s) {
    struct ibv_qp_attr attr;
    int rc;
    /* A queue pair is connected when it and its counterpart both exist. */
    const int sends = s->initiator && s->remote_target, receives = s->target && s->remote_initiator;
    for (unsigned t = 0; t < 2u; ++t) {
        if (t ? !receives : !sends) continue;
        memset(&attr, 0, sizeof(attr));
        attr.qp_state = IBV_QPS_INIT;
        attr.port_num = 1;
        attr.qp_access_flags = IBV_ACCESS_REMOTE_READ | IBV_ACCESS_REMOTE_WRITE;
        if ((rc = ibv_modify_qp(t ? s->target : s->initiator, &attr,
                                IBV_QP_STATE | IBV_QP_PKEY_INDEX | IBV_QP_PORT | IBV_QP_ACCESS_FLAGS))) {
            printf("VERBS_XRC_NOTE init %s rc=%d\n", t ? "target" : "initiator", rc);
            return 0;
        }
    }
    route(s, &attr, s->remote_target);
    if (sends && (rc = ibv_modify_qp(s->initiator, &attr,
                                     IBV_QP_STATE | IBV_QP_AV | IBV_QP_PATH_MTU | IBV_QP_DEST_QPN | IBV_QP_RQ_PSN))) {
        printf("VERBS_XRC_NOTE initiator ready-to-receive rc=%d\n", rc);
        return 0;
    }
    memset(&attr, 0, sizeof(attr));
    attr.qp_state = IBV_QPS_RTS;
    attr.timeout = 14;
    attr.retry_cnt = 2;
    attr.rnr_retry = 2;
    attr.sq_psn = PSN;
    attr.max_rd_atomic = 1;
    if (sends && (rc = ibv_modify_qp(s->initiator, &attr,
                                     IBV_QP_STATE | IBV_QP_TIMEOUT | IBV_QP_RETRY_CNT | IBV_QP_RNR_RETRY |
                                         IBV_QP_SQ_PSN | IBV_QP_MAX_QP_RD_ATOMIC))) {
        printf("VERBS_XRC_NOTE initiator ready-to-send rc=%d\n", rc);
        return 0;
    }
    if (!receives) return 1;
    route(s, &attr, s->remote_initiator);
    attr.max_dest_rd_atomic = 1;
    attr.min_rnr_timer = 12;
    if ((rc = ibv_modify_qp(s->target, &attr,
                            IBV_QP_STATE | IBV_QP_AV | IBV_QP_PATH_MTU | IBV_QP_DEST_QPN | IBV_QP_RQ_PSN |
                                IBV_QP_MAX_DEST_RD_ATOMIC | IBV_QP_MIN_RNR_TIMER))) {
        printf("VERBS_XRC_NOTE target ready-to-receive rc=%d\n", rc);
        return 0;
    }
    memset(&attr, 0, sizeof(attr));
    attr.qp_state = IBV_QPS_RTS;
    attr.timeout = 14;
    attr.sq_psn = PSN;
    if ((rc = ibv_modify_qp(s->target, &attr, IBV_QP_STATE | IBV_QP_TIMEOUT | IBV_QP_SQ_PSN))) {
        printf("VERBS_XRC_NOTE target ready-to-send rc=%d\n", rc);
        return 0;
    }
    return 1;
}
/* Waits up to five seconds for one completion; 1 when it came. */
static int one(struct ibv_cq *cq, struct ibv_wc *wc) {
    const double end = now() + 5.0;
    while (now() < end) {
        const int n = ibv_poll_cq(cq, 1, wc);
        if (n) return n;
    }
    return 0;
}
/* The six messages, each waited for. Returns how many completed well. */
static unsigned send_set(struct side *s, unsigned seed) {
    unsigned good = 0;
    for (unsigned k = 0; k < FIRST + SECOND; ++k) {
        uint8_t *from = s->memory + k * SLOT;
        pattern(from, sizes[k], seed + k);
        struct ibv_send_wr wr, *bad = NULL;
        struct ibv_sge sge[3];
        memset(&wr, 0, sizeof(wr));
        wr.wr_id = 1000u + k;
        wr.opcode = IBV_WR_SEND;
        wr.send_flags = IBV_SEND_SIGNALED;
        wr.qp_type.xrc.remote_srqn = s->remote_srqn[k < FIRST ? 0 : 1];
        if (k == 2) {
            const uint32_t part[3] = {300, 300, 400};
            uint32_t at = 0;
            for (unsigned i = 0; i < 3; ++i) {
                sge[i].addr = (uintptr_t)(from + at);
                sge[i].length = part[i];
                sge[i].lkey = s->mr->lkey;
                at += part[i];
            }
            wr.num_sge = 3;
        } else {
            sge[0].addr = (uintptr_t)from;
            sge[0].length = sizes[k];
            sge[0].lkey = s->mr->lkey;
            wr.num_sge = 1;
        }
        if (k == 1) wr.send_flags |= IBV_SEND_INLINE;
        wr.sg_list = sge;
        const int rc = ibv_post_send(s->initiator, &wr, &bad);
        struct ibv_wc wc;
        memset(&wc, 0, sizeof(wc));
        if (rc || one(s->send_cq, &wc) != 1 || wc.status != IBV_WC_SUCCESS || wc.wr_id != 1000u + k) {
            printf("VERBS_XRC_NOTE send %u post=%d status=%d vendor=0x%x id=%llu\n", k, rc, (int)wc.status,
                   wc.vendor_err, (unsigned long long)wc.wr_id);
            break;
        }
        ++good;
    }
    return good;
}
/* What arrived on one queue: how many of the expected messages, whole. */
static unsigned receive_set(struct side *s, unsigned queue, unsigned seed) {
    const unsigned expected = queue ? SECOND : FIRST, base = queue ? FIRST : 0;
    unsigned good = 0;
    for (unsigned n = 0; n < expected; ++n) {
        struct ibv_wc wc;
        memset(&wc, 0, sizeof(wc));
        if (one(s->cq[queue], &wc) != 1) {
            printf("VERBS_XRC_NOTE queue %u receive %u did not arrive\n", queue, n);
            break;
        }
        const unsigned i = (unsigned)(wc.wr_id - queue * 100u);
        if (wc.status != IBV_WC_SUCCESS || wc.wr_id < queue * 100u || i >= expected + 2u || i != n ||
            wc.byte_len != sizes[base + n] || !matches(landing(s, queue, i), sizes[base + n], seed + base + n)) {
            printf("VERBS_XRC_NOTE queue %u receive %u status=%d id=%llu bytes=%u wanted=%u\n", queue, n,
                   (int)wc.status, (unsigned long long)wc.wr_id, wc.byte_len, sizes[base + n]);
            continue;
        }
        if (!s->target || wc.qp_num != s->target->qp_num)
            printf("VERBS_XRC_NOTE queue %u receive %u names queue pair %u\n", queue, n, wc.qp_num);
        ++good;
    }
    return good;
}

/* The TCP conversation: one line each way. */
static FILE *in, *out;
static void say(const char *format, ...) __attribute__((format(printf, 1, 2)));
static void say(const char *format, ...) {
    va_list a;
    va_start(a, format);
    vfprintf(out, format, a);
    va_end(a);
    fputc('\n', out);
    fflush(out);
}
static int hear(char *line, size_t size) {
    if (!fgets(line, (int)size, in)) return 0;
    line[strcspn(line, "\r\n")] = 0;
    return 1;
}
static void hello(const struct side *s) {
    char gid[33];
    for (int i = 0; i < 16; ++i)
        sprintf(gid + i * 2, "%02x", s->gid.raw[i]);
    say("HELLO %s %u %u %u %u", gid, s->initiator ? s->initiator->qp_num : 0, s->target ? s->target->qp_num : 0,
        s->srqn[0], s->srqn[1]);
}
static int hello_back(struct side *s) {
    char line[256], gid[64];
    if (!hear(line, sizeof(line)) ||
        sscanf(line, "HELLO %63s %u %u %u %u", gid, &s->remote_initiator, &s->remote_target, &s->remote_srqn[0],
               &s->remote_srqn[1]) != 5 ||
        strlen(gid) != 32)
        return 0;
    for (int i = 0; i < 16; ++i) {
        unsigned v;
        if (sscanf(gid + i * 2, "%2x", &v) != 1) return 0;
        s->remote_gid.raw[i] = (uint8_t)v;
    }
    return 1;
}
/* This side sends, the other answers with what it received. */
static void send_round(struct side *s, unsigned seed) {
    /* Nothing to send with, or nothing there to send to. */
    if (!s->initiator || !s->remote_target) {
        say("NONE");
        return;
    }
    check(send_set(s, seed) == FIRST + SECOND, "six_sent");
    say("SENT");
    char line[64];
    unsigned first = 0, second = 0;
    const int answered = hear(line, sizeof(line)) && sscanf(line, "GOT %u %u", &first, &second) == 2;
    check(answered && first == FIRST, "other_side_first_queue");
    check(answered && second == SECOND, "other_side_second_queue");
}
static void receive_round(struct side *s, unsigned seed) {
    char line[64];
    if (!hear(line, sizeof(line))) {
        check(0, "other_side_sent");
        return;
    }
    if (!strcmp(line, "NONE")) return;
    if (strcmp(line, "SENT")) {
        check(0, "other_side_sent");
        say("GOT 0 0");
        return;
    }
    const unsigned first = receive_set(s, 0, seed), second = receive_set(s, 1, seed);
    check(first == FIRST, "first_queue_received");
    check(second == SECOND, "second_queue_received");
    struct ibv_wc wc;
    check(ibv_poll_cq(s->cq[0], 1, &wc) == 0 && ibv_poll_cq(s->cq[1], 1, &wc) == 0, "nothing_else_arrived");
    say("GOT %u %u", first, second);
}
static void close_side(struct side *s) {
    int freed = 1;
    if (s->initiator && ibv_destroy_qp(s->initiator)) freed = 0;
    if (s->target && ibv_destroy_qp(s->target)) freed = 0;
    for (unsigned q = 0; q < 2; ++q)
        if (s->srq[q] && ibv_destroy_srq(s->srq[q])) freed = 0;
    for (unsigned q = 0; q < 2; ++q)
        if (s->cq[q] && ibv_destroy_cq(s->cq[q])) freed = 0;
    if (s->send_cq && ibv_destroy_cq(s->send_cq)) freed = 0;
    if (s->xrcd && ibv_close_xrcd(s->xrcd)) freed = 0;
    if (s->mr && ibv_dereg_mr(s->mr)) freed = 0;
    if (s->pd && ibv_dealloc_pd(s->pd)) freed = 0;
    check(freed, "everything_freed");
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    const int peer = argc > 1 && !strcmp(argv[1], "--peer");
    if ((peer && argc < 4) || (!peer && argc < 4)) {
        fprintf(stderr, "usage: %s --peer DEVICE GID_INDEX [PORT] | DEVICE GID_INDEX PEER_IP [PORT]\n", argv[0]);
        return 2;
    }
    const char *device = argv[peer ? 2 : 1];
    const unsigned gid_index = (unsigned)atoi(argv[peer ? 3 : 2]);
    const unsigned port = argc > 4 ? (unsigned)atoi(argv[4]) : 18517u;
    int fd = -1;
    if (peer) {
        const int listener = socket(AF_INET, SOCK_STREAM, 0);
        if (listener < 0) {
            perror("socket");
            return 1;
        }
        int yes = 1;
        setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        struct sockaddr_in a;
        memset(&a, 0, sizeof(a));
        a.sin_family = AF_INET;
        a.sin_port = htons((uint16_t)port);
        if (listener < 0 || bind(listener, (struct sockaddr *)&a, sizeof(a)) || listen(listener, 1)) {
            perror("listen");
            return 2;
        }
        printf("PEER_READY port=%u\n", port);
        fd = accept(listener, NULL, NULL);
        close(listener);
    } else {
        fd = socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) {
            perror("socket");
            return 1;
        }
        struct sockaddr_in a;
        memset(&a, 0, sizeof(a));
        a.sin_family = AF_INET;
        a.sin_port = htons((uint16_t)port);
        if (fd < 0 || inet_pton(AF_INET, argv[3], &a.sin_addr) != 1 || connect(fd, (struct sockaddr *)&a, sizeof(a))) {
            perror("connect");
            return 2;
        }
    }
    if (fd < 0) return 2;
    in = fdopen(fd, "r");
    const int writer = dup(fd);
    out = writer < 0 ? NULL : fdopen(writer, "w");
    if (!in || !out) {
        perror("control connection");
        return 1;
    }
    struct side s;
    const int opened = open_side(&s, device, gid_index);
    if (!opened) {
        check(0, "opened");
        say("FAILED");
        printf("VERBS_XRC failures=%u\n", failures);
        return 1;
    }
    hello(&s);
    if (!hello_back(&s)) {
        check(0, "other_side_opened");
        printf("VERBS_XRC failures=%u\n", failures);
        return 1;
    }
    const int connected = connect_side(&s);
    check(connected, "connected");
    say(connected ? "READY" : "FAILED");
    char line[64];
    if (!hear(line, sizeof(line)) || strcmp(line, "READY") || !connected) {
        check(0, "other_side_connected");
        printf("VERBS_XRC failures=%u\n", failures);
        return 1;
    }
    /* The side that connected sends first. */
    if (peer) {
        receive_round(&s, 10);
        send_round(&s, 20);
    } else {
        send_round(&s, 10);
        receive_round(&s, 20);
    }
    close_side(&s);
    printf("VERBS_XRC failures=%u\n", failures);
    return failures ? 1 : 0;
}
