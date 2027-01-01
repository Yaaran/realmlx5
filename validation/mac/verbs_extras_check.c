/* SPDX-License-Identifier: Apache-2.0 */
/* Checks the verbs a message library expects beyond plain transfers:
 * receives and sends that carry no buffer, ibv_query_qp, async events, and
 * moving a queue pair to the error state. One source, two roles:
 *   Linux peer:  verbs-extras-check --peer DEVICE GID_INDEX [PORT]
 *   Mac:         verbs-extras-check DEVICE GID_INDEX PEER_IP [PORT]
 * The Mac side runs the checks and tells the peer, over TCP, what to post and
 * what to report. A queue pair cannot be connected to its own port on macOS
 * (the address resolver refuses), hence the peer. Honours REALMLX5_USER_POST
 * and REALMLX5_CQ_MAP, so it runs in kernel and direct mode. It moves queue
 * pairs to the error state on purpose (a write with a wrong key, and an
 * explicit request); nothing is aborted and no other program is touched. */
#include <infiniband/verbs.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <unistd.h>
#include <time.h>
#ifdef __APPLE__
#include "../../driver/abi/cx5_async_verbs.h"
#endif

enum { BYTES = 1 << 16, HALF = 1 << 15, PAIRS = 2, PSN = 0x1000 };
static unsigned failures;
static void check(int success, const char *name) {
    printf("VERBS_EXTRAS %s=%s\n", name, success ? "PASS" : "FAIL");
    failures += !success;
}
static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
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
    /* The other side's queue pairs, region and address. */
    uint32_t remote_qpn[PAIRS], remote_rkey;
    uint64_t remote_address;
    union ibv_gid remote_gid;
};
/* Open the device and make what one side needs: domain, completion queue,
 * region and queue pairs. */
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
#ifdef __APPLE__
    /* Before any object exists: each reports to the file its context has then. */
    if (realmlx5_async_open(s->ctx)) printf("VERBS_EXTRAS_NOTE async_open_failed\n");
#endif
    s->pd = ibv_alloc_pd(s->ctx);
    s->cq = ibv_create_cq(s->ctx, 64, NULL, NULL, 0);
    if (!s->pd || !s->cq || posix_memalign((void **)&s->memory, 16384, BYTES)) return 0;
    for (unsigned i = 0; i < BYTES; ++i)
        s->memory[i] = i < HALF ? (uint8_t)(i * 7 + 1) : 0;
    s->mr =
        ibv_reg_mr(s->pd, s->memory, BYTES, IBV_ACCESS_LOCAL_WRITE | IBV_ACCESS_REMOTE_WRITE | IBV_ACCESS_REMOTE_READ);
    if (!s->mr) return 0;
    for (unsigned i = 0; i < PAIRS; ++i) {
        struct ibv_qp_init_attr init;
        memset(&init, 0, sizeof(init));
        init.send_cq = init.recv_cq = s->cq;
        init.qp_type = IBV_QPT_RC;
        init.cap.max_send_wr = 16;
        init.cap.max_recv_wr = 16;
        init.cap.max_send_sge = 1;
        init.cap.max_recv_sge = 1;
        if (!(s->qp[i] = ibv_create_qp(s->pd, &init))) return 0;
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
    if (rc) {
        printf("VERBS_EXTRAS_NOTE modify=init result=%d\n", rc);
        return rc;
    }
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
    if (rc) {
        printf("VERBS_EXTRAS_NOTE modify=rtr result=%d\n", rc);
        return rc;
    }
    memset(&attr, 0, sizeof(attr));
    attr.qp_state = IBV_QPS_RTS;
    attr.timeout = 14;
    attr.retry_cnt = 2;
    attr.rnr_retry = 2;
    attr.sq_psn = PSN;
    attr.max_rd_atomic = 1;
    rc = ibv_modify_qp(s->qp[i], &attr,
                       IBV_QP_STATE | IBV_QP_TIMEOUT | IBV_QP_RETRY_CNT | IBV_QP_RNR_RETRY | IBV_QP_SQ_PSN |
                           IBV_QP_MAX_QP_RD_ATOMIC);
    if (rc) printf("VERBS_EXTRAS_NOTE modify=rts result=%d\n", rc);
    return rc;
}
/* Waits up to five seconds for `want` completions. */
static int collect(struct ibv_cq *cq, struct ibv_wc *out, int want) {
    int have = 0;
    const double end = now() + 5.0;
    while (have < want && now() < end) {
        const int n = ibv_poll_cq(cq, want - have, out + have);
        if (n < 0) return n;
        have += n;
    }
    return have;
}
/* One request in this tool's terms. kind: 'W' WRITE with immediate, 'w' plain
 * WRITE, 'S' SEND. No bytes means no scatter entry, and for a WRITE no key.
 * The data goes from the first half of this side's region to the second half
 * of the other's. */
static int post_request(const struct side *s, unsigned pair, char kind, uint64_t id, uint32_t immediate, uint32_t bytes,
                        int wrong_key) {
    struct ibv_send_wr wr, *bad = NULL;
    struct ibv_sge sge;
    memset(&wr, 0, sizeof(wr));
    sge.addr = (uintptr_t)s->memory;
    sge.length = bytes;
    sge.lkey = s->mr->lkey;
    wr.wr_id = id;
    wr.send_flags = IBV_SEND_SIGNALED;
    wr.opcode = kind == 'W' ? IBV_WR_RDMA_WRITE_WITH_IMM : kind == 'w' ? IBV_WR_RDMA_WRITE : IBV_WR_SEND;
    if (bytes) {
        wr.sg_list = &sge;
        wr.num_sge = 1;
    }
    if (kind == 'W') wr.imm_data = htonl(immediate);
    if (kind != 'S' && bytes) {
        wr.wr.rdma.remote_addr = s->remote_address + HALF;
        wr.wr.rdma.rkey = wrong_key ? s->remote_rkey ^ 0x5a5a00u : s->remote_rkey;
    }
    return ibv_post_send(s->qp[pair], &wr, &bad);
}
/* entries: 0 for no scatter entry, 1 for one entry of no length. */
static int post_empty_receive(const struct side *s, unsigned pair, uint64_t id, int entries) {
    struct ibv_recv_wr wr, *bad = NULL;
    struct ibv_sge sge;
    memset(&wr, 0, sizeof(wr));
    sge.addr = (uintptr_t)s->memory;
    sge.length = 0;
    sge.lkey = s->mr->lkey;
    wr.wr_id = id;
    if (entries) {
        wr.sg_list = &sge;
        wr.num_sge = 1;
    }
    return ibv_post_recv(s->qp[pair], &wr, &bad);
}
static int query_state(struct ibv_qp *qp, int *state) {
    struct ibv_qp_attr attr;
    struct ibv_qp_init_attr init;
    memset(&attr, 0, sizeof(attr));
    memset(&init, 0, sizeof(init));
    const int rc = ibv_query_qp(qp, &attr, IBV_QP_STATE, &init);
    *state = (int)attr.qp_state;
    return rc;
}

/* The TCP conversation: one line each way. */
static FILE *in, *out;
static void say(const char *format, ...) __attribute__((format(printf, 1, 2)));
#include <stdarg.h>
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
    say("HELLO %u %u %s %llu %u", s->qp[0]->qp_num, s->qp[1]->qp_num, gid, (unsigned long long)(uintptr_t)s->memory,
        s->mr->rkey);
}
static int hello_back(struct side *s) {
    char line[256], gid[64];
    unsigned long long address;
    if (!hear(line, sizeof(line)) ||
        sscanf(line, "HELLO %u %u %63s %llu %u", &s->remote_qpn[0], &s->remote_qpn[1], gid, &address,
               &s->remote_rkey) != 5 ||
        !gid_parse(gid, &s->remote_gid))
        return 0;
    s->remote_address = address;
    return 1;
}

/* The Linux side: listen on a TCP port for the Mac, exchange addresses,
 * then do what each line it sends asks for and answer with the result. */
static int peer_main(const char *device, unsigned gid_index, unsigned port) {
    struct side s;
    if (!open_side(&s, device, gid_index)) {
        fprintf(stderr, "peer: device setup failed\n");
        return 1;
    }
    const int listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0) {
        perror("socket");
        return 1;
    }
    int one = 1;
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons((uint16_t)port);
    if (bind(listener, (struct sockaddr *)&address, sizeof(address)) || listen(listener, 1)) {
        perror("peer: listen");
        return 1;
    }
    printf("PEER_READY port=%u\n", port);
    fflush(stdout);
    const int fd = accept(listener, NULL, NULL);
    if (fd < 0) return 1;
    in = fdopen(fd, "r");
    const int writer = dup(fd);
    out = writer < 0 ? NULL : fdopen(writer, "w");
    if (!in || !out) {
        perror("control connection");
        return 1;
    }
    if (!hello_back(&s)) return 1;
    hello(&s);
    for (unsigned i = 0; i < PAIRS; ++i)
        if (connect_qp(&s, i)) {
            say("FAILED connect");
            return 1;
        }
    say("CONNECTED");
    char line[256];
    while (hear(line, sizeof(line))) {
        unsigned pair, bytes, immediate, wrong, entries, offset, want;
        unsigned long long id;
        char kind;
        if (sscanf(line, "RECV %u %llu %u", &pair, &id, &entries) == 3 && pair < PAIRS)
            say("OK %d", post_empty_receive(&s, pair, id, (int)entries));
        else if (sscanf(line, "POST %u %c %llu %u %u %u", &pair, &kind, &id, &immediate, &bytes, &wrong) == 6 &&
                 pair < PAIRS && bytes <= HALF)
            say("OK %d", post_request(&s, pair, kind, id, immediate, bytes, (int)wrong));
        else if (sscanf(line, "POLL %u", &want) == 1 && want <= 4) {
            struct ibv_wc wc[4];
            int n = collect(s.cq, wc, (int)want);
            if (n < 0) n = 0;
            say("WCS %d", n);
            for (int i = 0; i < n; ++i)
                say("WC %llu %d %d %u %u %d", (unsigned long long)wc[i].wr_id, (int)wc[i].status, (int)wc[i].opcode,
                    wc[i].byte_len, ntohl(wc[i].imm_data), (int)wc[i].wc_flags);
        } else if (sscanf(line, "SUM %u %u", &offset, &bytes) == 2 && offset <= BYTES && bytes <= BYTES - offset) {
            uint32_t sum = 0;
            for (unsigned i = 0; i < bytes; ++i)
                sum = sum * 31u + s.memory[offset + i];
            say("SUM %u", sum);
        } else if (sscanf(line, "STATE %u", &pair) == 1 && pair < PAIRS) {
            int state = -1;
            const int rc = query_state(s.qp[pair], &state);
            say("STATE %d %d", rc, state);
        } else if (!strcmp(line, "BYE"))
            break;
        else
            say("WHAT");
    }
    return 0;
}

#ifdef __APPLE__
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t arrived = PTHREAD_COND_INITIALIZER;
static struct ibv_async_event seen[16];
static unsigned seen_count;
static int reader_error;
static void *reader(void *context) {
    for (;;) {
        struct ibv_async_event event;
        if (realmlx5_get_async_event(context, &event)) {
            pthread_mutex_lock(&lock);
            reader_error = errno ? errno : -1;
            pthread_cond_broadcast(&arrived);
            pthread_mutex_unlock(&lock);
            return NULL;
        }
        pthread_mutex_lock(&lock);
        if (seen_count < 16) seen[seen_count++] = event;
        pthread_cond_broadcast(&arrived);
        pthread_mutex_unlock(&lock);
        ibv_ack_async_event(&event);
    }
}
/* Waits up to five seconds for an event of this type naming this queue pair. */
static int wait_event(enum ibv_event_type type, struct ibv_qp *qp) {
    struct timespec until;
    clock_gettime(CLOCK_REALTIME, &until);
    until.tv_sec += 5;
    int found = 0;
    pthread_mutex_lock(&lock);
    for (;;) {
        for (unsigned i = 0; i < seen_count; ++i)
            if (seen[i].event_type == type && seen[i].element.qp == qp) found = 1;
        if (found || reader_error || pthread_cond_timedwait(&arrived, &lock, &until)) break;
    }
    pthread_mutex_unlock(&lock);
    return found;
}
static int told(const char *expect) {
    char line[256];
    return hear(line, sizeof(line)) && !strcmp(line, expect);
}
struct report {
    unsigned long long id;
    int status, opcode;
    unsigned bytes, immediate;
    int flags;
};
/* Asks the peer for `want` completions. */
static int peer_poll(struct report *r, int want) {
    char line[256];
    int n = 0;
    say("POLL %d", want);
    if (!hear(line, sizeof(line)) || sscanf(line, "WCS %d", &n) != 1 || n < 0 || n > 4) return -1;
    for (int i = 0; i < n; ++i)
        if (!hear(line, sizeof(line)) || sscanf(line, "WC %llu %d %d %u %u %d", &r[i].id, &r[i].status, &r[i].opcode,
                                                &r[i].bytes, &r[i].immediate, &r[i].flags) != 6)
            return -1;
    return n;
}
/* The Mac side: connect to the peer and run the checks in order, one
 * named check per step (zero-length messages, immediates in both
 * directions, query_qp, asynchronous events). Returns the exit status. */
static int mac_main(const char *device, unsigned gid_index, const char *peer, unsigned port) {
    struct side s;
    check(open_side(&s, device, gid_index), "device_and_objects");
    if (failures) return 1;
    pthread_t thread;
    check(!pthread_create(&thread, NULL, reader, s.ctx), "async_reader_started");

    /* ibv_query_qp before connecting. */
    struct ibv_qp_attr attr;
    struct ibv_qp_init_attr created;
    memset(&attr, 0, sizeof(attr));
    memset(&created, 0, sizeof(created));
    int rc = ibv_query_qp(s.qp[0], &attr, IBV_QP_STATE | IBV_QP_CAP, &created);
    printf("VERBS_EXTRAS_NOTE query_qp result=%d state=%d max_send_wr=%u max_recv_wr=%u max_send_sge=%u "
           "max_recv_sge=%u max_inline=%u\n",
           rc, (int)attr.qp_state, created.cap.max_send_wr, created.cap.max_recv_wr, created.cap.max_send_sge,
           created.cap.max_recv_sge, created.cap.max_inline_data);
    check(!rc && attr.qp_state == IBV_QPS_RESET, "query_qp_reset");
    check(!rc && created.cap.max_send_wr >= 16 && created.cap.max_recv_wr >= 16 && created.cap.max_send_sge >= 1 &&
              created.cap.max_recv_sge == 1,
          "query_qp_capacities");

    const int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        perror("socket");
        return 1;
    }
    struct sockaddr_in address;
    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_port = htons((uint16_t)port);
    check(inet_pton(AF_INET, peer, &address.sin_addr) == 1 &&
              !connect(fd, (struct sockaddr *)&address, sizeof(address)),
          "peer_reached");
    if (failures) return 1;
    struct timeval limit = {10, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof(limit));
    in = fdopen(fd, "r");
    const int writer2 = dup(fd);
    out = writer2 < 0 ? NULL : fdopen(writer2, "w");
    if (!in || !out) {
        perror("control connection");
        return 1;
    }
    hello(&s);
    int connected = hello_back(&s);
    for (unsigned i = 0; connected && i < PAIRS; ++i)
        connected = !connect_qp(&s, i);
    connected = connected && told("CONNECTED");
    check(connected, "connected");
    if (!connected) return 1;
    memset(&attr, 0, sizeof(attr));
    memset(&created, 0, sizeof(created));
    rc = ibv_query_qp(s.qp[0], &attr,
                      IBV_QP_STATE | IBV_QP_DEST_QPN | IBV_QP_PATH_MTU | IBV_QP_SQ_PSN | IBV_QP_RQ_PSN |
                          IBV_QP_TIMEOUT | IBV_QP_RETRY_CNT,
                      &created);
    check(!rc && attr.qp_state == IBV_QPS_RTS && attr.dest_qp_num == s.remote_qpn[0] && attr.path_mtu == s.mtu &&
              attr.sq_psn == PSN && attr.rq_psn == PSN && attr.timeout == 14 && attr.retry_cnt == 2,
          "query_qp_connected");

    struct ibv_wc wc[4];
    struct report reports[4];
    int n;
    /* 1. A receive with no buffer takes the immediate of the peer's 4 KiB write. */
    check(!post_empty_receive(&s, 0, 100, 0), "post_empty_receive");
    say("POST 0 W 1 %u 4096 0", 0x11223344u);
    check(told("OK 0"), "peer_posts_write_with_immediate");
    n = collect(s.cq, wc, 1);
    if (n == 1)
        printf("VERBS_EXTRAS_NOTE receive status=%d opcode=%d bytes=%u immediate=0x%x\n", (int)wc[0].status,
               (int)wc[0].opcode, wc[0].byte_len, ntohl(wc[0].imm_data));
    check(n == 1 && wc[0].wr_id == 100 && wc[0].status == IBV_WC_SUCCESS && wc[0].opcode == IBV_WC_RECV_RDMA_WITH_IMM &&
              (wc[0].wc_flags & IBV_WC_WITH_IMM) && wc[0].imm_data == htonl(0x11223344) && wc[0].byte_len == 4096,
          "empty_receive_took_immediate");
    check(!memcmp(s.memory, s.memory + HALF, 4096), "written_data_arrived");
    const int delivered = n == 1 && wc[0].status == IBV_WC_SUCCESS;
    n = peer_poll(reports, 1);
    check(n == 1 && reports[0].id == 1 && reports[0].status == 0, "peer_write_completed");
    /* Nothing later can work if this did not. */
    if (!delivered || n != 1) {
        say("BYE");
        printf("VERBS_EXTRAS failures=%u\n", failures);
        return 1;
    }

    /* 2. One entry of no length; the peer's write carries only its immediate. */
    check(!post_empty_receive(&s, 0, 101, 1), "post_zero_length_receive");
    say("POST 0 W 2 77 0 0");
    check(told("OK 0"), "peer_posts_empty_write");
    n = collect(s.cq, wc, 1);
    check(n == 1 && wc[0].wr_id == 101 && wc[0].status == IBV_WC_SUCCESS && wc[0].opcode == IBV_WC_RECV_RDMA_WITH_IMM &&
              wc[0].imm_data == htonl(77) && wc[0].byte_len == 0,
          "empty_write_received");
    n = peer_poll(reports, 1);
    check(n == 1 && reports[0].status == 0, "peer_empty_write_completed");

    /* 3. The peer's zero-length SEND. */
    check(!post_empty_receive(&s, 0, 102, 0), "post_empty_receive_3");
    say("POST 0 S 3 0 0 0");
    check(told("OK 0"), "peer_posts_empty_send");
    n = collect(s.cq, wc, 1);
    check(n == 1 && wc[0].wr_id == 102 && wc[0].status == IBV_WC_SUCCESS && wc[0].opcode == IBV_WC_RECV &&
              wc[0].byte_len == 0,
          "empty_send_received");
    n = peer_poll(reports, 1);
    check(n == 1 && reports[0].status == 0, "peer_empty_send_completed");

    /* 4. The other way: the peer's receive has no buffer; this side writes 4 KiB with an immediate. */
    say("RECV 0 200 0");
    check(told("OK 0"), "peer_posts_empty_receive");
    check(!post_request(&s, 0, 'W', 10, 0x55667788u, 4096, 0), "post_write_with_immediate");
    n = collect(s.cq, wc, 1);
    if (n == 1 && wc[0].status)
        printf("VERBS_EXTRAS_NOTE write_status=%d vendor=0x%x\n", (int)wc[0].status, wc[0].vendor_err);
    check(n == 1 && wc[0].wr_id == 10 && wc[0].status == IBV_WC_SUCCESS, "write_with_immediate_completed");
    n = peer_poll(reports, 1);
    check(n == 1 && reports[0].id == 200 && reports[0].status == 0 &&
              reports[0].opcode == (int)IBV_WC_RECV_RDMA_WITH_IMM && reports[0].bytes == 4096 &&
              reports[0].immediate == 0x55667788u,
          "peer_received_immediate");
    {
        uint32_t sum = 0, theirs = 0;
        char line[64];
        for (unsigned i = 0; i < 4096; ++i)
            sum = sum * 31u + s.memory[i];
        say("SUM %u 4096", (unsigned)HALF);
        check(hear(line, sizeof(line)) && sscanf(line, "SUM %u", &theirs) == 1 && theirs == sum, "peer_has_the_data");
    }

    /* 5. A write with immediate that carries nothing and names no key. */
    say("RECV 0 201 0");
    check(told("OK 0"), "peer_posts_empty_receive_2");
    rc = post_request(&s, 0, 'W', 11, 99, 0, 0);
    check(!rc, "post_empty_write_with_immediate");
    n = collect(s.cq, wc, 1);
    if (n == 1 && wc[0].status)
        printf("VERBS_EXTRAS_NOTE empty_write_status=%d vendor=0x%x\n", (int)wc[0].status, wc[0].vendor_err);
    check(n == 1 && wc[0].wr_id == 11 && wc[0].status == IBV_WC_SUCCESS, "empty_write_completed");
    n = peer_poll(reports, 1);
    check(n == 1 && reports[0].id == 201 && reports[0].status == 0 &&
              reports[0].opcode == (int)IBV_WC_RECV_RDMA_WITH_IMM && reports[0].bytes == 0 &&
              reports[0].immediate == 99,
          "peer_received_empty_write");

    /* 6. A zero-length SEND. */
    say("RECV 0 202 1");
    check(told("OK 0"), "peer_posts_zero_length_receive");
    check(!post_request(&s, 0, 'S', 12, 0, 0, 0), "post_empty_send");
    n = collect(s.cq, wc, 1);
    check(n == 1 && wc[0].wr_id == 12 && wc[0].status == IBV_WC_SUCCESS, "empty_send_completed");
    n = peer_poll(reports, 1);
    check(n == 1 && reports[0].id == 202 && reports[0].status == 0 && reports[0].opcode == (int)IBV_WC_RECV &&
              reports[0].bytes == 0,
          "peer_received_empty_send");

    /* 7. The peer writes with a wrong key: its request fails, and this
     * side's queue pair reports an access error as an async event. */
    say("POST 0 w 4 0 64 1");
    check(told("OK 0"), "peer_posts_write_with_wrong_key");
    n = peer_poll(reports, 1);
    if (n == 1) printf("VERBS_EXTRAS_NOTE peer_wrong_key_status=%d\n", reports[0].status);
    check(n == 1 && reports[0].id == 4 && reports[0].status == (int)IBV_WC_REM_ACCESS_ERR, "wrong_key_refused");
    const int event = wait_event(IBV_EVENT_QP_ACCESS_ERR, s.qp[0]);
    pthread_mutex_lock(&lock);
    for (unsigned i = 0; i < seen_count; ++i)
        printf("VERBS_EXTRAS_NOTE async_event type=%d queue_pair=%s\n", (int)seen[i].event_type,
               seen[i].element.qp == s.qp[0]   ? "first"
               : seen[i].element.qp == s.qp[1] ? "second"
                                               : "other");
    if (reader_error) printf("VERBS_EXTRAS_NOTE async_reader_error=%d\n", reader_error);
    pthread_mutex_unlock(&lock);
    check(event, "access_error_event_delivered");
    int state = -1;
    rc = query_state(s.qp[0], &state);
    printf("VERBS_EXTRAS_NOTE state_after_access_error=%d result=%d\n", state, rc);
    check(!rc && state == IBV_QPS_ERR, "query_qp_reports_error_state");

    /* 8. The second pair: two receives wait, then this side asks for the
     * error state. Both come back flushed, the state reads as error, and
     * the queue pair can be reset. */
    check(!post_empty_receive(&s, 1, 300, 0) && !post_empty_receive(&s, 1, 301, 0), "post_receives_to_flush");
    memset(&attr, 0, sizeof(attr));
    attr.qp_state = IBV_QPS_ERR;
    rc = ibv_modify_qp(s.qp[1], &attr, IBV_QP_STATE);
    printf("VERBS_EXTRAS_NOTE modify_to_error result=%d\n", rc);
    check(!rc, "modify_to_error");
    if (!rc) {
        n = collect(s.cq, wc, 2);
        check(n == 2 && wc[0].status == IBV_WC_WR_FLUSH_ERR && wc[1].status == IBV_WC_WR_FLUSH_ERR &&
                  ((wc[0].wr_id == 300 && wc[1].wr_id == 301) || (wc[0].wr_id == 301 && wc[1].wr_id == 300)),
              "receives_flushed");
        rc = query_state(s.qp[1], &state);
        check(!rc && state == IBV_QPS_ERR, "query_qp_after_modify_to_error");
        /* A send posted now is refused at once or comes back flushed. */
        rc = post_request(&s, 1, 'S', 13, 0, 0, 0);
        if (!rc) {
            n = collect(s.cq, wc, 1);
            check(n == 1 && wc[0].wr_id == 13 && wc[0].status == IBV_WC_WR_FLUSH_ERR, "send_in_error_state_flushed");
        } else {
            printf("VERBS_EXTRAS_NOTE send_in_error_state result=%d\n", rc);
            check(1, "send_in_error_state_refused");
        }
        memset(&attr, 0, sizeof(attr));
        attr.qp_state = IBV_QPS_ERR;
        check(!ibv_modify_qp(s.qp[1], &attr, IBV_QP_STATE), "modify_to_error_again");
        memset(&attr, 0, sizeof(attr));
        attr.qp_state = IBV_QPS_RESET;
        check(!ibv_modify_qp(s.qp[1], &attr, IBV_QP_STATE), "reset_after_error");
        rc = query_state(s.qp[1], &state);
        check(!rc && state == IBV_QPS_RESET, "query_qp_after_reset");
    }
    say("BYE");
    check(!ibv_destroy_qp(s.qp[0]) && !ibv_destroy_qp(s.qp[1]), "destroy_qps");
    check(!ibv_dereg_mr(s.mr) && !ibv_destroy_cq(s.cq) && !ibv_dealloc_pd(s.pd), "destroy_rest");
    /* The reader stays blocked in the kernel; the process ends with it there. */
    printf("VERBS_EXTRAS failures=%u\n", failures);
    fflush(stdout);
    _exit(failures ? 1 : 0);
}
#endif

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc >= 4 && !strcmp(argv[1], "--peer"))
        return peer_main(argv[2], (unsigned)strtoul(argv[3], NULL, 0),
                         argc > 4 ? (unsigned)strtoul(argv[4], NULL, 0) : 18517);
#ifdef __APPLE__
    if (argc >= 4)
        return mac_main(argv[1], (unsigned)strtoul(argv[2], NULL, 0), argv[3],
                        argc > 4 ? (unsigned)strtoul(argv[4], NULL, 0) : 18517);
#endif
    fprintf(stderr, "usage: verbs-extras-check --peer DEVICE GID_INDEX [PORT]\n       verbs-extras-check DEVICE "
                    "GID_INDEX PEER_IP [PORT]   (macOS)\n");
    return 2;
}
