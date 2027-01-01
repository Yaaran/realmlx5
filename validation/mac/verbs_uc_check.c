/* SPDX-License-Identifier: Apache-2.0 */
/* Unreliable connected queue pairs, used the way MLX's JACCL backend uses
 * them (mlx/distributed/jaccl/lib/jaccl/rdma.cpp, read 2026-12-25): one
 * 64-entry completion queue that is polled, a queue pair of 32 sends and 32
 * receives with one piece each, the first IPv4-mapped address of port 1,
 * the three moves with exactly what JACCL names (path size 1024, packet
 * number 7, hop limit 1), page-aligned buffers of 4 KiB to 512 KiB
 * registered for local write, remote read and remote write, and signalled
 * plain sends. The two sides exchange what JACCL exchanges, over TCP.
 *
 * The same source builds on Linux, so a Linux host can stand in for the
 * second Mac. Each side sends and receives at once: one message of every
 * buffer size, then bursts of sixteen 512 KiB messages each way.
 *
 * usage:   ./verbs-uc-check DEVICE [--gid INDEX] [PEER_IPV4]
 *          without PEER_IPV4 it waits for the other side on TCP port 18527.
 *          --gid names the address entry instead of taking the first
 *          IPv4-mapped one (Linux lists a RoCE v1 entry before the v2 one).
 * Prints VERBS_UC name=PASS|FAIL lines and VERBS_UC failures=N. */
#include <infiniband/verbs.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <unistd.h>

#define FRAME 4096u
#define SIZES 8u
#define LARGEST (FRAME << (SIZES - 1))
#define BURST 16u
#define BURSTS 4u
#define TCP_PORT 18527

/* What JACCL sends for each queue pair, as raw bytes. */
struct destination {
    int local_id, queue_pair_number, packet_sequence_number;
    union ibv_gid global_identifier;
};

static unsigned failures;
static void check(int ok, const char *name) {
    printf("VERBS_UC %s=%s\n", name, ok ? "PASS" : "FAIL");
    if (!ok) ++failures;
    fflush(stdout);
}
static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}
static uint8_t pattern(unsigned side, unsigned message, size_t i) {
    return (uint8_t)(i * 31u + (i >> 12) + message * 7u + side * 101u + 1u);
}
static void fill(uint8_t *p, size_t n, unsigned side, unsigned message) {
    for (size_t i = 0; i < n; ++i)
        p[i] = pattern(side, message, i);
}
static int same(const uint8_t *p, size_t n, unsigned side, unsigned message) {
    for (size_t i = 0; i < n; ++i)
        if (p[i] != pattern(side, message, i)) return 0;
    return 1;
}
static int all(int fd, void *p, size_t n, int out) {
    for (size_t done = 0; done < n;) {
        const ssize_t got = out ? send(fd, (char *)p + done, n - done, 0) : recv(fd, (char *)p + done, n - done, 0);
        if (got <= 0) return 0;
        done += (size_t)got;
    }
    return 1;
}
/* Both sides have done what precedes: JACCL's barrier. */
static int barrier(int fd) {
    char mine = 1, theirs = 0;
    return all(fd, &mine, 1, 1) && all(fd, &theirs, 1, 0) && theirs == 1;
}

static struct ibv_cq *cq;
/* Poll until that many sends and receives completed; each receive's length
 * goes to lengths[its number]. */
static int drain(unsigned sends, unsigned receives, uint32_t *lengths, double seconds) {
    const double end = now() + seconds;
    while (sends || receives) {
        struct ibv_wc wc[16];
        const int n = ibv_poll_cq(cq, 16, wc);
        if (n < 0 || now() > end) {
            fprintf(stderr, "left: %u sends, %u receives\n", sends, receives);
            return 0;
        }
        for (int i = 0; i < n; ++i) {
            if (wc[i].status != IBV_WC_SUCCESS) {
                fprintf(stderr, "completion status %d for %llu\n", wc[i].status, (unsigned long long)wc[i].wr_id);
                return 0;
            }
            if (wc[i].wr_id >> 16 == 1) {
                if (!sends) return 0;
                --sends;
            } else {
                if (!receives || wc[i].opcode != IBV_WC_RECV) return 0;
                --receives;
                lengths[wc[i].wr_id & 0xff] = wc[i].byte_len;
            }
        }
    }
    return 1;
}

int main(int argc, char **argv) {
    int forced = -1;
    const char *name = argc > 1 ? argv[1] : NULL, *peer = NULL;
    for (int i = 2; i < argc; ++i) {
        if (!strcmp(argv[i], "--gid") && i + 1 < argc)
            forced = atoi(argv[++i]);
        else
            peer = argv[i];
    }
    if (!name) {
        fprintf(stderr, "usage: %s DEVICE [--gid INDEX] [PEER_IPV4]\n", argv[0]);
        return 2;
    }
    const unsigned side = peer ? 1 : 0;
    int count = 0;
    struct ibv_device **list = ibv_get_device_list(&count), *device = NULL;
    for (int i = 0; list && i < count; ++i)
        if (!strcmp(ibv_get_device_name(list[i]), name)) device = list[i];
    struct ibv_context *ctx = device ? ibv_open_device(device) : NULL;
    check(ctx != NULL, "device_opened");
    if (!ctx) {
        printf("VERBS_UC failures=%u\n", failures);
        return 1;
    }
    struct ibv_pd *pd = ibv_alloc_pd(ctx);
    cq = ibv_create_cq(ctx, 64, NULL, NULL, 0);
    struct ibv_qp_init_attr init;
    memset(&init, 0, sizeof(init));
    init.send_cq = cq;
    init.recv_cq = cq;
    init.cap.max_send_wr = 32;
    init.cap.max_recv_wr = 32;
    init.cap.max_send_sge = 1;
    init.cap.max_recv_sge = 1;
    init.cap.max_inline_data = 0;
    init.qp_type = IBV_QPT_UC;
    init.sq_sig_all = 0;
    errno = 0;
    struct ibv_qp *qp = pd && cq ? ibv_create_qp(pd, &init) : NULL;
    if (!qp) fprintf(stderr, "ibv_create_qp: %s\n", strerror(errno));
    check(qp != NULL, "unreliable_connected_queue_pair_made");
    if (!qp) {
        printf("VERBS_UC failures=%u\n", failures);
        return 1;
    }

    /* The address, as JACCL's Connection::info finds it. */
    struct ibv_port_attr port;
    memset(&port, 0, sizeof(port));
    ibv_query_port(ctx, 1, &port);
    struct destination mine, theirs;
    memset(&mine, 0, sizeof(mine));
    memset(&theirs, 0, sizeof(theirs));
    int sgid_index = -1;
    for (int i = 0; i < port.gid_tbl_len && sgid_index < 0; ++i) {
        union ibv_gid g;
        if (forced >= 0 && i != forced) continue;
        if (ibv_query_gid(ctx, 1, i, &g)) continue;
        uint64_t high;
        uint16_t zero, ones;
        memcpy(&high, g.raw, 8);
        memcpy(&zero, g.raw + 8, 2);
        memcpy(&ones, g.raw + 10, 2);
        if (high == 0 && zero == 0 && ones == 0xffff) {
            sgid_index = i;
            mine.global_identifier = g;
        }
    }
    check(sgid_index >= 0, "ipv4_mapped_address_found");
    mine.local_id = port.lid;
    mine.queue_pair_number = (int)qp->qp_num;
    mine.packet_sequence_number = 7;

    struct ibv_qp_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.qp_state = IBV_QPS_INIT;
    attr.port_num = 1;
    attr.pkey_index = 0;
    attr.qp_access_flags = IBV_ACCESS_LOCAL_WRITE | IBV_ACCESS_REMOTE_READ | IBV_ACCESS_REMOTE_WRITE;
    int error = ibv_modify_qp(qp, &attr, IBV_QP_STATE | IBV_QP_PKEY_INDEX | IBV_QP_PORT | IBV_QP_ACCESS_FLAGS);
    if (error) fprintf(stderr, "to initialized: %s\n", strerror(error));
    check(!error, "initialized");

    /* Buffers: one to send and one to receive of every size, and a burst's
     * worth of the largest each way. */
    uint8_t *out[SIZES], *in[SIZES], *burst_out = NULL, *burst_in = NULL;
    struct ibv_mr *out_mr[SIZES], *in_mr[SIZES];
    const int rights = IBV_ACCESS_LOCAL_WRITE | IBV_ACCESS_REMOTE_READ | IBV_ACCESS_REMOTE_WRITE;
    int registered = 1;
    for (unsigned k = 0; k < SIZES; ++k) {
        void *a = NULL, *b = NULL;
        if (posix_memalign(&a, FRAME, FRAME << k) || posix_memalign(&b, FRAME, FRAME << k)) return 2;
        out[k] = a;
        in[k] = b;
        memset(b, 0, FRAME << k);
        out_mr[k] = ibv_reg_mr(pd, a, FRAME << k, rights);
        in_mr[k] = ibv_reg_mr(pd, b, FRAME << k, rights);
        registered = registered && out_mr[k] && in_mr[k];
    }
    {
        void *a = NULL, *b = NULL;
        if (posix_memalign(&a, FRAME, (size_t)LARGEST * BURST) || posix_memalign(&b, FRAME, (size_t)LARGEST * BURST))
            return 2;
        burst_out = a;
        burst_in = b;
    }
    struct ibv_mr *burst_out_mr = ibv_reg_mr(pd, burst_out, (size_t)LARGEST * BURST, rights);
    struct ibv_mr *burst_in_mr = ibv_reg_mr(pd, burst_in, (size_t)LARGEST * BURST, rights);
    registered = registered && burst_out_mr && burst_in_mr;
    check(registered, "buffers_registered");

    /* The side channel. */
    int fd = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    struct sockaddr_in where;
    memset(&where, 0, sizeof(where));
    where.sin_family = AF_INET;
    where.sin_port = htons(TCP_PORT);
    if (peer) {
        inet_pton(AF_INET, peer, &where.sin_addr);
        int connected = 0;
        for (int attempt = 0; attempt < 20 && !connected; ++attempt) {
            connected = !connect(fd, (struct sockaddr *)&where, sizeof(where));
            if (!connected) usleep(250000);
        }
        if (!connected) {
            perror("connect");
            return 2;
        }
    } else {
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (bind(fd, (struct sockaddr *)&where, sizeof(where)) || listen(fd, 1)) {
            perror("listen");
            return 2;
        }
        const int accepted = accept(fd, NULL, NULL);
        close(fd);
        fd = accepted;
        if (fd < 0) {
            perror("accept");
            return 2;
        }
    }
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    struct timeval patience = {30, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &patience, sizeof(patience));
    const int exchanged = all(fd, &mine, sizeof(mine), 1) && all(fd, &theirs, sizeof(theirs), 0);
    check(exchanged, "queue_pairs_exchanged");

    /* Connection::queue_pair_rtr and queue_pair_rts. */
    memset(&attr, 0, sizeof(attr));
    attr.qp_state = IBV_QPS_RTR;
    attr.path_mtu = IBV_MTU_1024;
    attr.rq_psn = (uint32_t)theirs.packet_sequence_number;
    attr.dest_qp_num = (uint32_t)theirs.queue_pair_number;
    attr.ah_attr.dlid = (uint16_t)theirs.local_id;
    attr.ah_attr.sl = 0;
    attr.ah_attr.src_path_bits = 0;
    attr.ah_attr.port_num = 1;
    attr.ah_attr.is_global = 0;
    if (theirs.global_identifier.global.interface_id) {
        attr.ah_attr.is_global = 1;
        attr.ah_attr.grh.hop_limit = 1;
        attr.ah_attr.grh.dgid = theirs.global_identifier;
        attr.ah_attr.grh.sgid_index = (uint8_t)sgid_index;
    }
    error = exchanged
                ? ibv_modify_qp(qp, &attr, IBV_QP_STATE | IBV_QP_AV | IBV_QP_PATH_MTU | IBV_QP_DEST_QPN | IBV_QP_RQ_PSN)
                : EINVAL;
    if (error) fprintf(stderr, "to ready to receive: %s\n", strerror(error));
    check(!error, "ready_to_receive");
    memset(&attr, 0, sizeof(attr));
    attr.qp_state = IBV_QPS_RTS;
    attr.sq_psn = (uint32_t)mine.packet_sequence_number;
    error = error ? error : ibv_modify_qp(qp, &attr, IBV_QP_STATE | IBV_QP_SQ_PSN);
    if (error) fprintf(stderr, "to ready to send: %s\n", strerror(error));
    check(!error, "ready_to_send");
    if (error) {
        printf("VERBS_UC failures=%u\n", failures);
        return 1;
    }

    /* One message of every size, each way at once. A receive is posted
     * before the other side may send: nothing is sent again. */
    uint32_t lengths[256];
    for (unsigned k = 0; k < SIZES; ++k) {
        const uint32_t bytes = FRAME << k;
        char label[64];
        struct ibv_sge rs = {(uintptr_t)in[k], bytes, in_mr[k]->lkey}, ss = {(uintptr_t)out[k], bytes, out_mr[k]->lkey};
        struct ibv_recv_wr r, *rbad = NULL;
        memset(&r, 0, sizeof(r));
        r.wr_id = (2u << 16) | k;
        r.sg_list = &rs;
        r.num_sge = 1;
        struct ibv_send_wr s, *sbad = NULL;
        memset(&s, 0, sizeof(s));
        s.wr_id = (1u << 16) | k;
        s.sg_list = &ss;
        s.num_sge = 1;
        s.opcode = IBV_WR_SEND;
        s.send_flags = IBV_SEND_SIGNALED;
        fill(out[k], bytes, side, k);
        lengths[k] = 0;
        const int ok = !ibv_post_recv(qp, &r, &rbad) && barrier(fd) && !ibv_post_send(qp, &s, &sbad) &&
                       drain(1, 1, lengths, 10) && lengths[k] == bytes && same(in[k], bytes, side ^ 1u, k);
        snprintf(label, sizeof(label), "message_of_%u_bytes_each_way", bytes);
        check(ok, label);
        if (!ok) break;
    }
    /* Bursts of the largest, each way at once: 8 MiB a side in 1024-byte
     * packets, where one lost packet loses its whole message. */
    for (unsigned round = 0; round < BURSTS && !failures; ++round) {
        int ok = 1;
        char label[64];
        memset(burst_in, 0, (size_t)LARGEST * BURST);
        for (unsigned m = 0; m < BURST && ok; ++m) {
            struct ibv_sge rs = {(uintptr_t)burst_in + (size_t)LARGEST * m, LARGEST, burst_in_mr->lkey};
            struct ibv_recv_wr r, *rbad = NULL;
            memset(&r, 0, sizeof(r));
            r.wr_id = (2u << 16) | m;
            r.sg_list = &rs;
            r.num_sge = 1;
            ok = !ibv_post_recv(qp, &r, &rbad);
            lengths[m] = 0;
            fill(burst_out + (size_t)LARGEST * m, LARGEST, side, 100u + round * BURST + m);
        }
        ok = ok && barrier(fd);
        const double began = now();
        for (unsigned m = 0; m < BURST && ok; ++m) {
            struct ibv_sge ss = {(uintptr_t)burst_out + (size_t)LARGEST * m, LARGEST, burst_out_mr->lkey};
            struct ibv_send_wr s, *sbad = NULL;
            memset(&s, 0, sizeof(s));
            s.wr_id = (1u << 16) | m;
            s.sg_list = &ss;
            s.num_sge = 1;
            s.opcode = IBV_WR_SEND;
            s.send_flags = IBV_SEND_SIGNALED;
            ok = !ibv_post_send(qp, &s, &sbad);
        }
        ok = ok && drain(BURST, BURST, lengths, 20);
        const double took = now() - began;
        for (unsigned m = 0; m < BURST && ok; ++m)
            ok = lengths[m] == LARGEST &&
                 same(burst_in + (size_t)LARGEST * m, LARGEST, side ^ 1u, 100u + round * BURST + m);
        snprintf(label, sizeof(label), "burst_%u_of_%u_messages_each_way", round + 1, BURST);
        check(ok, label);
        if (ok)
            printf("VERBS_UC NOTE burst %u: %.1f MiB each way in %.1f ms\n", round + 1,
                   (double)LARGEST * BURST / 1048576.0, took * 1e3);
    }
    /* Connection::check_queue_pair. */
    struct ibv_qp_attr seen;
    struct ibv_qp_init_attr unused;
    memset(&seen, 0, sizeof(seen));
    check(!ibv_query_qp(qp, &seen, IBV_QP_STATE, &unused) && seen.qp_state == IBV_QPS_RTS,
          "queue_pair_still_ready_to_send");
    (void)barrier(fd);
    close(fd);
    int closed = !ibv_destroy_qp(qp);
    for (unsigned k = 0; k < SIZES; ++k)
        closed = closed && !ibv_dereg_mr(out_mr[k]) && !ibv_dereg_mr(in_mr[k]);
    closed = closed && !ibv_dereg_mr(burst_out_mr) && !ibv_dereg_mr(burst_in_mr) && !ibv_destroy_cq(cq) &&
             !ibv_dealloc_pd(pd) && !ibv_close_device(ctx);
    check(closed, "everything_closed");
    printf("VERBS_UC failures=%u\n", failures);
    return failures ? 1 : 0;
}
