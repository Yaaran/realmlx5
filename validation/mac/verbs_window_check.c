/* SPDX-License-Identifier: Apache-2.0 */
/* Checks, against a Linux peer, what a queue pair whose owner posts for itself
 * gained: requests larger than one block (many scatter entries, more inline
 * bytes), memory windows of both kinds, and re-registration. One source, two
 * roles:
 *   Linux peer:  verbs-window-check --peer DEVICE GID_INDEX [PORT]
 *   Mac:         REALMLX5_USER_POST=1 REALMLX5_CQ_MAP=2 verbs-window-check DEVICE GID_INDEX PEER_IP [PORT]
 * The Mac side runs the checks and tells the peer, over TCP, what to post and
 * what to report. Every payload is compared byte for byte or by checksum.
 * Three of the four queue pairs end in the error state on purpose (a peer's
 * request outside a window, to a released window, and to an invalidated one);
 * nothing is aborted and no other program is touched. */
#ifdef __APPLE__
struct ibv_mw_bind; /* Named by Apple's header, defined below. */
#endif
#include <infiniband/verbs.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <unistd.h>
#include <time.h>
#ifdef __APPLE__
/* Apple's header leaves these out; the library and the provider have them. */
struct ibv_mw_bind {
    uint64_t wr_id;
    unsigned int send_flags;
    struct ibv_mw_bind_info bind_info;
};
int ibv_rereg_mr(struct ibv_mr *mr, int flags, struct ibv_pd *pd, void *addr, size_t length, int access);
#endif

enum { BYTES = 1 << 16, HALF = 1 << 15, PAIRS = 4, PSN = 0x2000, WINDOW = 4096, WINDOW_AT = 8192 };
static unsigned failures;
static void check(int success, const char *name) {
    printf("VERBS_WINDOW %s=%s\n", name, success ? "PASS" : "FAIL");
    failures += !success;
}
static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}
static uint32_t sum(const uint8_t *p, size_t n) {
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; ++i)
        h = (h ^ p[i]) * 16777619u;
    return h;
}
static void pattern(uint8_t *p, size_t n, unsigned seed) {
    for (size_t i = 0; i < n; ++i)
        p[i] = (uint8_t)(i * 13u + seed * 31u + (i >> 8));
}

struct side {
    struct ibv_context *ctx;
    struct ibv_pd *pd;
    struct ibv_cq *cq;
    struct ibv_mr *mr;
    struct ibv_qp *qp[PAIRS];
    uint8_t *memory;
    union ibv_gid gid;
    unsigned gid_index;
    enum ibv_mtu mtu;
    uint32_t remote_qpn[PAIRS], remote_rkey;
    uint64_t remote_address;
    union ibv_gid remote_gid;
};
/* Open the device and make what one side needs: domain, completion queue,
 * region with the given access, and queue pairs. */
static int open_side(struct side *s, const char *name, unsigned gid_index, int access, unsigned entries,
                     unsigned inline_bytes) {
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
    s->cq = ibv_create_cq(s->ctx, 255, NULL, NULL, 0);
    if (!s->pd || !s->cq || posix_memalign((void **)&s->memory, 16384, BYTES)) return 0;
    memset(s->memory, 0, BYTES);
    s->mr = ibv_reg_mr(s->pd, s->memory, BYTES, access);
    if (!s->mr) return 0;
    for (unsigned i = 0; i < PAIRS; ++i) {
        struct ibv_qp_init_attr init;
        memset(&init, 0, sizeof(init));
        init.send_cq = init.recv_cq = s->cq;
        init.qp_type = IBV_QPT_RC;
        init.cap.max_send_wr = 16;
        init.cap.max_recv_wr = 16;
        init.cap.max_send_sge = entries;
        init.cap.max_recv_sge = 1;
        init.cap.max_inline_data = inline_bytes;
        if (!(s->qp[i] = ibv_create_qp(s->pd, &init))) return 0;
        if (!i)
            printf("VERBS_WINDOW_NOTE granted max_send_wr=%u max_send_sge=%u max_inline=%u\n", init.cap.max_send_wr,
                   init.cap.max_send_sge, init.cap.max_inline_data);
    }
    return 1;
}
/* Move queue pair `i` to ready to send towards the other side's. */
static int connect_qp(const struct side *s, unsigned i) {
    struct ibv_qp_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.qp_state = IBV_QPS_INIT;
    attr.port_num = 1;
    attr.qp_access_flags = IBV_ACCESS_REMOTE_READ | IBV_ACCESS_REMOTE_WRITE;
    int rc = ibv_modify_qp(s->qp[i], &attr, IBV_QP_STATE | IBV_QP_PKEY_INDEX | IBV_QP_PORT | IBV_QP_ACCESS_FLAGS);
    if (rc) return rc;
    memset(&attr, 0, sizeof(attr));
    attr.qp_state = IBV_QPS_RTR;
    attr.path_mtu = s->mtu;
    attr.dest_qp_num = s->remote_qpn[i];
    attr.rq_psn = PSN;
    attr.max_dest_rd_atomic = 1;
    attr.min_rnr_timer = 12;
    attr.ah_attr.is_global = 1;
    attr.ah_attr.port_num = 1;
    attr.ah_attr.grh.sgid_index = (uint8_t)s->gid_index;
    attr.ah_attr.grh.hop_limit = 64;
    attr.ah_attr.grh.dgid = s->remote_gid;
    rc = ibv_modify_qp(s->qp[i], &attr,
                       IBV_QP_STATE | IBV_QP_AV | IBV_QP_PATH_MTU | IBV_QP_DEST_QPN | IBV_QP_RQ_PSN |
                           IBV_QP_MAX_DEST_RD_ATOMIC | IBV_QP_MIN_RNR_TIMER);
    if (rc) return rc;
    memset(&attr, 0, sizeof(attr));
    attr.qp_state = IBV_QPS_RTS;
    attr.timeout = 14;
    attr.retry_cnt = 2;
    attr.rnr_retry = 2;
    attr.sq_psn = PSN;
    attr.max_rd_atomic = 1;
    return ibv_modify_qp(s->qp[i], &attr,
                         IBV_QP_STATE | IBV_QP_TIMEOUT | IBV_QP_RETRY_CNT | IBV_QP_RNR_RETRY | IBV_QP_SQ_PSN |
                             IBV_QP_MAX_QP_RD_ATOMIC);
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
static int post_receive(const struct side *s, unsigned pair, uint64_t id, uint8_t *buffer, uint32_t bytes) {
    struct ibv_recv_wr wr, *bad = NULL;
    struct ibv_sge sge;
    memset(&wr, 0, sizeof(wr));
    sge.addr = (uintptr_t)buffer;
    sge.length = bytes;
    sge.lkey = s->mr->lkey;
    wr.wr_id = id;
    wr.sg_list = &sge;
    wr.num_sge = 1;
    return ibv_post_recv(s->qp[pair], &wr, &bad);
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
static void gid_text(const union ibv_gid *gid, char *text) {
    for (int i = 0; i < 16; ++i)
        sprintf(text + i * 2, "%02x", gid->raw[i]);
}
static int gid_parse(const char *text, union ibv_gid *gid) {
    if (strlen(text) != 32) return 0;
    for (int i = 0; i < 16; ++i) {
        unsigned v;
        if (sscanf(text + i * 2, "%2x", &v) != 1) return 0;
        gid->raw[i] = (uint8_t)v;
    }
    return 1;
}
static void hello(const struct side *s) {
    char gid[33];
    gid_text(&s->gid, gid);
    say("HELLO %s %u %u %u %u %u %llu", gid, s->qp[0]->qp_num, s->qp[1]->qp_num, s->qp[2]->qp_num, s->qp[3]->qp_num,
        s->mr->rkey, (unsigned long long)(uintptr_t)s->memory);
}
static int hello_back(struct side *s) {
    char line[256], gid[64];
    unsigned long long address;
    if (!hear(line, sizeof(line)) ||
        sscanf(line, "HELLO %63s %u %u %u %u %u %llu", gid, &s->remote_qpn[0], &s->remote_qpn[1], &s->remote_qpn[2],
               &s->remote_qpn[3], &s->remote_rkey, &address) != 7 ||
        !gid_parse(gid, &s->remote_gid))
        return 0;
    s->remote_address = address;
    return 1;
}

/* The peer: its region's first half is where it writes from and reads into,
 * the second half where its receives land. */
static int peer_main(const char *device, unsigned gid_index, unsigned port) {
    struct side s;
    if (!open_side(&s, device, gid_index, IBV_ACCESS_LOCAL_WRITE | IBV_ACCESS_REMOTE_WRITE | IBV_ACCESS_REMOTE_READ, 1,
                   0)) {
        fprintf(stderr, "peer: cannot open %s\n", device);
        return 2;
    }
    const int listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0) {
        perror("socket");
        return 1;
    }
    int yes = 1;
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons((uint16_t)port);
    if (bind(listener, (struct sockaddr *)&address, sizeof(address)) || listen(listener, 1)) {
        perror("listen");
        return 2;
    }
    printf("PEER_READY port=%u\n", port);
    fflush(stdout);
    const int fd = accept(listener, NULL, NULL);
    if (fd < 0) return 2;
    in = fdopen(fd, "r");
    const int writer = dup(fd);
    out = writer < 0 ? NULL : fdopen(writer, "w");
    if (!in || !out) {
        perror("control connection");
        return 1;
    }
    if (!hello_back(&s)) return 2;
    hello(&s);
    for (unsigned i = 0; i < PAIRS; ++i)
        if (connect_qp(&s, i)) {
            say("FAILED connect %u", i);
            return 2;
        }
    say("CONNECTED");
    char line[256];
    while (hear(line, sizeof(line))) {
        unsigned pair, key, length, seed;
        unsigned long long address64;
        struct ibv_wc wc;
        if (!strcmp(line, "BYE")) break;
        if (sscanf(line, "RECV %u", &pair) == 1 && pair < PAIRS) {
            say(post_receive(&s, pair, 1, s.memory + HALF, 4096) ? "FAILED" : "OK");
        } else if (!strcmp(line, "POLL")) {
            if (one(s.cq, &wc) != 1)
                say("WC none");
            else
                say("WC %d %d %u %u", (int)wc.status, (int)wc.opcode, wc.byte_len,
                    wc.status || wc.byte_len > 4096 ? 0u : sum(s.memory + HALF, wc.byte_len));
        } else if (sscanf(line, "WRITE %u %u %llu %u %u", &pair, &key, &address64, &length, &seed) == 5 &&
                   pair < PAIRS && length <= HALF) {
            struct ibv_send_wr wr, *bad = NULL;
            struct ibv_sge sge;
            memset(&wr, 0, sizeof(wr));
            pattern(s.memory, length, seed);
            sge.addr = (uintptr_t)s.memory;
            sge.length = length;
            sge.lkey = s.mr->lkey;
            wr.wr_id = 2;
            wr.opcode = IBV_WR_RDMA_WRITE;
            wr.send_flags = IBV_SEND_SIGNALED;
            wr.sg_list = &sge;
            wr.num_sge = 1;
            wr.wr.rdma.remote_addr = address64;
            wr.wr.rdma.rkey = key;
            if (ibv_post_send(s.qp[pair], &wr, &bad) || one(s.cq, &wc) != 1)
                say("DONE -1 0");
            else
                say("DONE %d 0", (int)wc.status);
        } else if (sscanf(line, "READ %u %u %llu %u", &pair, &key, &address64, &length) == 4 && pair < PAIRS &&
                   length <= HALF) {
            struct ibv_send_wr wr, *bad = NULL;
            struct ibv_sge sge;
            memset(&wr, 0, sizeof(wr));
            memset(s.memory, 0, length);
            sge.addr = (uintptr_t)s.memory;
            sge.length = length;
            sge.lkey = s.mr->lkey;
            wr.wr_id = 3;
            wr.opcode = IBV_WR_RDMA_READ;
            wr.send_flags = IBV_SEND_SIGNALED;
            wr.sg_list = &sge;
            wr.num_sge = 1;
            wr.wr.rdma.remote_addr = address64;
            wr.wr.rdma.rkey = key;
            if (ibv_post_send(s.qp[pair], &wr, &bad) || one(s.cq, &wc) != 1)
                say("DONE -1 0");
            else
                say("DONE %d %u", (int)wc.status, wc.status ? 0u : sum(s.memory, length));
        } else if (sscanf(line, "SENDINV %u %u", &pair, &key) == 2 && pair < PAIRS) {
#ifdef __APPLE__
            say("DONE -1 0");
#else
            struct ibv_send_wr wr, *bad = NULL;
            memset(&wr, 0, sizeof(wr));
            wr.wr_id = 4;
            wr.opcode = IBV_WR_SEND_WITH_INV;
            wr.send_flags = IBV_SEND_SIGNALED;
            wr.invalidate_rkey = key;
            if (ibv_post_send(s.qp[pair], &wr, &bad) || one(s.cq, &wc) != 1)
                say("DONE -1 0");
            else
                say("DONE %d 0", (int)wc.status);
#endif
        } else if (sscanf(line, "SUM %u %u", &key, &length) == 2 && key <= BYTES && length <= BYTES - key) {
            say("SUM %u", sum(s.memory + key, length));
        } else
            say("UNKNOWN");
    }
    return 0;
}

#ifdef __APPLE__
static int done(int *status, uint32_t *value) {
    char line[256];
    unsigned v = 0;
    if (!hear(line, sizeof(line)) || sscanf(line, "DONE %d %u", status, &v) != 2) return 0;
    if (value) *value = v;
    return 1;
}
static int told(const char *expect) {
    char line[256];
    return hear(line, sizeof(line)) && !strcmp(line, expect);
}
/* A window request on `pair`: a bind when `length`, else a release. Returns
 * the completion's status, or -1; `opcode` gets the completion's. */
static int window_request(struct side *s, unsigned pair, struct ibv_mw *mw, uint32_t new_key, uint64_t address,
                          uint64_t length, int access, int *opcode) {
    struct ibv_send_wr wr, *bad = NULL;
    struct ibv_wc wc;
    memset(&wr, 0, sizeof(wr));
    wr.wr_id = 77;
    wr.opcode = IBV_WR_BIND_MW;
    wr.send_flags = IBV_SEND_SIGNALED;
    wr.bind_mw.mw = mw;
    wr.bind_mw.rkey = new_key;
    wr.bind_mw.bind_info.mr = s->mr;
    wr.bind_mw.bind_info.addr = address;
    wr.bind_mw.bind_info.length = length;
    wr.bind_mw.bind_info.mw_access_flags = (unsigned)access;
    const int rc = ibv_post_send(s->qp[pair], &wr, &bad);
    if (rc) {
        printf("VERBS_WINDOW_NOTE window_post result=%d\n", rc);
        return -1;
    }
    if (one(s->cq, &wc) != 1 || wc.wr_id != 77) return -1;
    if (opcode) *opcode = (int)wc.opcode;
    if (wc.status)
        printf("VERBS_WINDOW_NOTE window_status=%d vendor=0x%x\n", (int)wc.status, wc.vendor_err);
    else
        mw->rkey = new_key;
    return (int)wc.status;
}
static uint32_t next_key(uint32_t key) {
    return (key & 0xffffff00u) | ((key + 1u) & 0xffu);
}
/* The Mac side: connect to the peer and run the checks in order, one
 * named check per step (inline data, requests of several entries, memory
 * windows of both kinds bound, used and released, re-registration).
 * Returns the exit status. */
static int mac_main(const char *device, unsigned gid_index, const char *peer, unsigned port) {
    struct side s;
    struct ibv_wc wc;
    int status = 0, opcode = 0;
    uint32_t value = 0;
    if (!open_side(&s, device, gid_index,
                   IBV_ACCESS_LOCAL_WRITE | IBV_ACCESS_REMOTE_WRITE | IBV_ACCESS_REMOTE_READ | IBV_ACCESS_MW_BIND, 8,
                   200)) {
        printf("VERBS_WINDOW open=FAIL errno=%d\n", errno);
        return 2;
    }
    const int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("socket");
        return 1;
    }
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, peer, &address.sin_addr) != 1 || connect(fd, (struct sockaddr *)&address, sizeof(address))) {
        perror("connect");
        return 2;
    }
    in = fdopen(fd, "r");
    const int writer2 = dup(fd);
    out = writer2 < 0 ? NULL : fdopen(writer2, "w");
    if (!in || !out) {
        perror("control connection");
        return 1;
    }
    hello(&s);
    if (!hello_back(&s)) return 2;
    for (unsigned i = 0; i < PAIRS; ++i)
        if (connect_qp(&s, i)) {
            printf("VERBS_WINDOW connect=FAIL pair=%u\n", i);
            say("BYE");
            return 2;
        }
    if (!told("CONNECTED")) return 2;
    uint8_t *m = s.memory;

    /* Larger requests: 200 inline bytes, eight scatter entries in a SEND and in a WRITE. */
    {
        struct ibv_send_wr wr, *bad = NULL;
        struct ibv_sge sge[8];
        char line[256];
        int st = 0, op = 0;
        unsigned bytes = 0, peer_sum = 0;
        pattern(m, 8000, 3);
        say("RECV 0");
        (void)told("OK");
        memset(&wr, 0, sizeof(wr));
        sge[0].addr = (uintptr_t)m;
        sge[0].length = 200;
        sge[0].lkey = s.mr->lkey;
        wr.wr_id = 10;
        wr.opcode = IBV_WR_SEND;
        wr.send_flags = IBV_SEND_SIGNALED | IBV_SEND_INLINE;
        wr.sg_list = sge;
        wr.num_sge = 1;
        int rc = ibv_post_send(s.qp[0], &wr, &bad);
        int local = !rc && one(s.cq, &wc) == 1 && !wc.status;
        say("POLL");
        int heard = hear(line, sizeof(line)) && sscanf(line, "WC %d %d %u %u", &st, &op, &bytes, &peer_sum) == 4;
        if (rc) printf("VERBS_WINDOW_NOTE inline_post result=%d\n", rc);
        check(local && heard && !st && bytes == 200 && peer_sum == sum(m, 200), "inline_200_bytes");
        say("RECV 0");
        (void)told("OK");
        for (unsigned i = 0; i < 8; ++i) {
            sge[i].addr = (uintptr_t)m + i * 100u;
            sge[i].length = 100;
            sge[i].lkey = s.mr->lkey;
        }
        wr.wr_id = 11;
        wr.send_flags = IBV_SEND_SIGNALED;
        wr.num_sge = 8;
        rc = ibv_post_send(s.qp[0], &wr, &bad);
        local = !rc && one(s.cq, &wc) == 1 && !wc.status;
        say("POLL");
        heard = hear(line, sizeof(line)) && sscanf(line, "WC %d %d %u %u", &st, &op, &bytes, &peer_sum) == 4;
        if (rc) printf("VERBS_WINDOW_NOTE entries_post result=%d\n", rc);
        check(local && heard && !st && bytes == 800 && peer_sum == sum(m, 800), "send_of_eight_entries");
        for (unsigned i = 0; i < 8; ++i) {
            sge[i].addr = (uintptr_t)m + i * 1000u;
            sge[i].length = 1000;
            sge[i].lkey = s.mr->lkey;
        }
        wr.wr_id = 12;
        wr.opcode = IBV_WR_RDMA_WRITE;
        wr.wr.rdma.remote_addr = s.remote_address + HALF;
        wr.wr.rdma.rkey = s.remote_rkey;
        rc = ibv_post_send(s.qp[0], &wr, &bad);
        local = !rc && one(s.cq, &wc) == 1 && !wc.status;
        say("SUM %u %u", (unsigned)HALF, 8000u);
        heard = hear(line, sizeof(line)) && sscanf(line, "SUM %u", &peer_sum) == 1;
        check(local && heard && peer_sum == sum(m, 8000), "write_of_eight_entries");
    }

    /* A window of the first kind over one page of the region. */
    struct ibv_mw *first = s.ctx->ops.alloc_mw(s.pd, IBV_MW_TYPE_1);
    if (!first) {
        printf("VERBS_WINDOW_NOTE alloc_mw errno=%d\n", errno);
        check(0, "window_made");
        say("BYE");
        printf("VERBS_WINDOW failures=%u\n", failures);
        return 1;
    }
    check(first->rkey != 0, "window_made");
    const uint64_t at = (uintptr_t)m + WINDOW_AT;
    {
        struct ibv_mw_bind bind;
        memset(&bind, 0, sizeof(bind));
        bind.wr_id = 20;
        bind.send_flags = IBV_SEND_SIGNALED;
        bind.bind_info.mr = s.mr;
        bind.bind_info.addr = at;
        bind.bind_info.length = WINDOW;
        bind.bind_info.mw_access_flags = IBV_ACCESS_REMOTE_WRITE | IBV_ACCESS_REMOTE_READ;
        const uint32_t before = first->rkey;
        const int rc = s.ctx->ops.bind_mw(s.qp[1], first, &bind);
        const int got = !rc && one(s.cq, &wc) == 1;
        if (rc || !got || wc.status)
            printf("VERBS_WINDOW_NOTE bind result=%d status=%d vendor=0x%x\n", rc, got ? (int)wc.status : -1,
                   got ? wc.vendor_err : 0);
        check(got && !wc.status && wc.wr_id == 20 && (int)wc.opcode == 5 && first->rkey != before, "window_bound");
    }
    memset(m + WINDOW_AT - WINDOW, 0, 3 * WINDOW);
    say("WRITE 1 %u %llu %u %u", first->rkey, (unsigned long long)at, (unsigned)WINDOW, 5u);
    {
        uint8_t expect[WINDOW];
        pattern(expect, WINDOW, 5);
        check(done(&status, NULL) && !status && !memcmp(m + WINDOW_AT, expect, WINDOW), "window_written_by_peer");
    }
    say("READ 1 %u %llu %u", first->rkey, (unsigned long long)at, (unsigned)WINDOW);
    check(done(&status, &value) && !status && value == sum(m + WINDOW_AT, WINDOW), "window_read_by_peer");
    /* One byte before the window, with the window's key: refused, nothing written. */
    say("WRITE 2 %u %llu %u %u", first->rkey, (unsigned long long)(at - WINDOW), (unsigned)WINDOW, 6u);
    {
        uint8_t zero[WINDOW];
        memset(zero, 0, sizeof(zero));
        check(done(&status, NULL) && status > 0 && !memcmp(m + WINDOW_AT - WINDOW, zero, WINDOW),
              "outside_window_refused");
    }
    /* Released: the key that worked no longer does. */
    {
        struct ibv_mw_bind bind;
        memset(&bind, 0, sizeof(bind));
        bind.wr_id = 21;
        bind.send_flags = IBV_SEND_SIGNALED;
        bind.bind_info.mr = s.mr;
        const uint32_t key = first->rkey;
        const int rc = s.ctx->ops.bind_mw(s.qp[1], first, &bind);
        const int got = !rc && one(s.cq, &wc) == 1;
        check(got && !wc.status && wc.wr_id == 21, "window_released");
        uint8_t kept[WINDOW];
        memcpy(kept, m + WINDOW_AT, WINDOW);
        say("WRITE 3 %u %llu %u %u", key, (unsigned long long)at, (unsigned)WINDOW, 7u);
        check(done(&status, NULL) && status > 0 && !memcmp(m + WINDOW_AT, kept, WINDOW), "released_window_refused");
    }

    /* A window of the second kind: bound by a request on its queue pair,
     * released by the peer's SEND, bound again, released here. */
    struct ibv_mw *second = s.ctx->ops.alloc_mw(s.pd, IBV_MW_TYPE_2);
    check(second && second->rkey, "second_kind_made");
    if (second) {
        status = window_request(&s, 1, second, next_key(second->rkey), at, WINDOW,
                                IBV_ACCESS_REMOTE_WRITE | IBV_ACCESS_REMOTE_READ, &opcode);
        check(!status && opcode == 5, "second_kind_bound");
        say("WRITE 1 %u %llu %u %u", second->rkey, (unsigned long long)at, (unsigned)WINDOW, 8u);
        uint8_t expect[WINDOW];
        pattern(expect, WINDOW, 8);
        check(done(&status, NULL) && !status && !memcmp(m + WINDOW_AT, expect, WINDOW), "second_kind_written_by_peer");
        const uint32_t key = second->rkey;
        /* REALMLX5_WINDOW_NO_PEER_RELEASE=1 leaves this step out (it ends the pair where it fails). */
        if (getenv("REALMLX5_WINDOW_NO_PEER_RELEASE") && *getenv("REALMLX5_WINDOW_NO_PEER_RELEASE")) {
            status = window_request(&s, 1, second, key, 0, 0, 0, &opcode);
            check(!status, "released_by_bind_of_nothing");
        } else {
            (void)post_receive(&s, 1, 30, m + HALF, 64);
            say("SENDINV 1 %u", key);
            const int sent = done(&status, NULL) && !status;
            const int got = one(s.cq, &wc) == 1;
            if (got)
                printf("VERBS_WINDOW_NOTE invalidate_receive status=%d flags=0x%x key=0x%x expected=0x%x\n",
                       (int)wc.status, (unsigned)wc.wc_flags, wc.imm_data, key);
            check(sent && got && !wc.status && wc.wr_id == 30 && ((unsigned)wc.wc_flags & 8u) && wc.imm_data == key,
                  "released_by_peer_send");
        }
        status = window_request(&s, 1, second, next_key(key), at, WINDOW,
                                IBV_ACCESS_REMOTE_WRITE | IBV_ACCESS_REMOTE_READ, &opcode);
        check(!status, "second_kind_bound_again");
        say("WRITE 1 %u %llu %u %u", second->rkey, (unsigned long long)at, (unsigned)WINDOW, 9u);
        pattern(expect, WINDOW, 9);
        check(done(&status, NULL) && !status && !memcmp(m + WINDOW_AT, expect, WINDOW), "written_after_second_bind");
        {
            struct ibv_send_wr wr, *bad = NULL;
            memset(&wr, 0, sizeof(wr));
            wr.wr_id = 31;
            wr.opcode = IBV_WR_LOCAL_INV;
            wr.send_flags = IBV_SEND_SIGNALED;
            wr.invalidate_rkey = second->rkey;
            const int rc = ibv_post_send(s.qp[1], &wr, &bad);
            const int have = !rc && one(s.cq, &wc) == 1;
            if (rc || !have || wc.status)
                printf("VERBS_WINDOW_NOTE local_invalidate result=%d status=%d\n", rc, have ? (int)wc.status : -1);
            check(have && !wc.status && wc.wr_id == 31 && (int)wc.opcode == 6, "released_here");
        }
        say("WRITE 1 %u %llu %u %u", second->rkey, (unsigned long long)at, (unsigned)WINDOW, 10u);
        check(done(&status, NULL) && status > 0 && !memcmp(m + WINDOW_AT, expect, WINDOW), "locally_released_refused");
    }

    /* Re-registration: the same object, read-only now, with a new key the peer can read through. */
    {
        uint8_t *other = NULL;
        if (!posix_memalign((void **)&other, 16384, 16384)) {
            pattern(other, 16384, 11);
            struct ibv_mr *mr = ibv_reg_mr(s.pd, other, 16384,
                                           IBV_ACCESS_LOCAL_WRITE | IBV_ACCESS_REMOTE_WRITE | IBV_ACCESS_REMOTE_READ);
            const uint32_t before = mr ? mr->rkey : 0;
            const int rc = mr ? ibv_rereg_mr(mr, 4, NULL, NULL, 0, IBV_ACCESS_REMOTE_READ) : -1;
            if (rc) printf("VERBS_WINDOW_NOTE rereg result=%d errno=%d\n", rc, errno);
            check(mr && !rc && mr->rkey != before, "reregistered");
            if (mr && !rc) {
                say("READ 0 %u %llu %u", mr->rkey, (unsigned long long)(uintptr_t)other, 4096u);
                check(done(&status, &value) && !status && value == sum(other, 4096), "read_through_new_key");
            }
            if (mr) check(!ibv_dereg_mr(mr), "reregistered_region_freed");
        }
    }
    say("BYE");
    for (unsigned i = 0; i < PAIRS; ++i)
        (void)ibv_destroy_qp(s.qp[i]);
    check(!s.ctx->ops.dealloc_mw(first) && (!second || !s.ctx->ops.dealloc_mw(second)), "windows_freed");
    printf("VERBS_WINDOW failures=%u\n", failures);
    return failures ? 1 : 0;
}
#endif

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc >= 4 && !strcmp(argv[1], "--peer"))
        return peer_main(argv[2], (unsigned)strtoul(argv[3], NULL, 10),
                         argc > 4 ? (unsigned)strtoul(argv[4], NULL, 10) : 18516u);
#ifdef __APPLE__
    if (argc >= 4)
        return mac_main(argv[1], (unsigned)strtoul(argv[2], NULL, 10), argv[3],
                        argc > 4 ? (unsigned)strtoul(argv[4], NULL, 10) : 18516u);
#endif
    fprintf(stderr, "usage: %s --peer DEVICE GID_INDEX [PORT]\n       %s DEVICE GID_INDEX PEER_IP [PORT]   (Mac)\n",
            argv[0], argv[0]);
    return 2;
}
