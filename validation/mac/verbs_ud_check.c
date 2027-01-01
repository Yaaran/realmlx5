/* SPDX-License-Identifier: Apache-2.0 */
/* Unreliable-datagram queue pairs through the standard verbs, both ways,
 * against a peer running this same source (Linux with rdma-core, or macOS
 * with realmlx5 where the process posts for itself: REALMLX5_USER_POST=1
 * REALMLX5_CQ_MAP=2).
 *
 * Each side makes one datagram queue pair with its own key, an address
 * handle to the other, and sends four datagrams (one inline, one with an
 * immediate); the other checks the bytes behind the 40-byte network header,
 * the sender's number and the header flag in each completion. Both then
 * join one multicast group and each sends a datagram to the group, which the
 * other receives; after both have left, one more is sent and does not arrive.
 *
 * usage:   ./verbs-ud-check DEVICE GID_INDEX PEER_IP [PORT]
 *          ./verbs-ud-check --peer DEVICE GID_INDEX [PORT]
 * Prints VERBS_UD name=PASS|FAIL lines and VERBS_UD failures=N. */
#ifdef __APPLE__
#include "../../driver/abi/apple_verbs_more.h"
#else
#include <infiniband/verbs.h>
#endif
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <unistd.h>
#include <time.h>

#define BYTES (1u << 20)
#define MESSAGES 4u
#define SLOT 8192u
#define HEADER 40u
static const uint32_t sizes[MESSAGES] = {1, 48, 1000, 4000};

static unsigned failures;
static void check(int success, const char *name) {
    printf("VERBS_UD %s=%s\n", name, success ? "PASS" : "FAIL");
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
    struct ibv_cq *cq;
    struct ibv_qp *qp;
    struct ibv_ah *ah, *group_ah;
    union ibv_gid group;
    union ibv_gid gid, remote_gid;
    unsigned gid_index;
    uint32_t key, remote_key, remote_qpn;
};
static uint8_t *landing(struct side *s, unsigned i) {
    return s->memory + (16u + i) * SLOT;
}

/* Open the device and make an unreliable-datagram queue pair, moved to
 * ready to send with its receives posted. */
static int open_side(struct side *s, const char *device, unsigned gid_index) {
    memset(s, 0, sizeof(*s));
    s->gid_index = gid_index;
    int count = 0;
    struct ibv_device **list = ibv_get_device_list(&count);
    for (int i = 0; list && i < count; ++i)
        if (!strcmp(ibv_get_device_name(list[i]), device)) s->ctx = ibv_open_device(list[i]);
    if (!s->ctx) {
        printf("VERBS_UD_NOTE no device %s\n", device);
        return 0;
    }
    if (ibv_query_gid(s->ctx, 1, (int)gid_index, &s->gid)) return 0;
    s->pd = ibv_alloc_pd(s->ctx);
    if (posix_memalign((void **)&s->memory, 16384, BYTES)) return 0;
    memset(s->memory, 0, BYTES);
    s->mr = s->pd ? ibv_reg_mr(s->pd, s->memory, BYTES, IBV_ACCESS_LOCAL_WRITE) : NULL;
    if (!s->mr) return 0;
    s->cq = ibv_create_cq(s->ctx, 63, NULL, NULL, 0);
    if (!s->cq) return 0;
    struct ibv_qp_init_attr init;
    memset(&init, 0, sizeof(init));
    init.qp_type = IBV_QPT_UD;
    init.send_cq = init.recv_cq = s->cq;
    init.cap.max_send_wr = 16;
    init.cap.max_recv_wr = 16;
    init.cap.max_send_sge = 1;
    init.cap.max_recv_sge = 2;
    init.cap.max_inline_data = 48;
    s->qp = ibv_create_qp(s->pd, &init);
    check(s->qp != NULL, "queue_pair_made");
    if (!s->qp) {
        printf("VERBS_UD_NOTE create errno=%d\n", errno);
        return 0;
    }
    s->key = 0x1ee70000u | ((uint32_t)getpid() & 0xffffu);
    struct ibv_qp_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.qp_state = IBV_QPS_INIT;
    attr.pkey_index = 0;
    attr.port_num = 1;
    attr.qkey = s->key;
    int moved = !ibv_modify_qp(s->qp, &attr, IBV_QP_STATE | IBV_QP_PKEY_INDEX | IBV_QP_PORT | IBV_QP_QKEY);
    check(moved, "initialized");
    for (unsigned i = 0; moved && i < MESSAGES + 2u; ++i) {
        /* Two pieces: the network header, then the payload. */
        struct ibv_recv_wr wr, *bad = NULL;
        struct ibv_sge sge[2];
        memset(&wr, 0, sizeof(wr));
        sge[0].addr = (uintptr_t)landing(s, i);
        sge[0].length = HEADER;
        sge[0].lkey = s->mr->lkey;
        sge[1].addr = (uintptr_t)landing(s, i) + HEADER;
        sge[1].length = SLOT - HEADER;
        sge[1].lkey = s->mr->lkey;
        wr.wr_id = i;
        wr.sg_list = sge;
        wr.num_sge = 2;
        if (ibv_post_recv(s->qp, &wr, &bad)) moved = 0;
    }
    check(moved, "receives_posted");
    memset(&attr, 0, sizeof(attr));
    attr.qp_state = IBV_QPS_RTR;
    moved = moved && !ibv_modify_qp(s->qp, &attr, IBV_QP_STATE);
    check(moved, "ready_to_receive");
    memset(&attr, 0, sizeof(attr));
    attr.qp_state = IBV_QPS_RTS;
    attr.sq_psn = 0x4321;
    moved = moved && !ibv_modify_qp(s->qp, &attr, IBV_QP_STATE | IBV_QP_SQ_PSN);
    check(moved, "ready_to_send");
    struct ibv_qp_attr got;
    struct ibv_qp_init_attr made;
    memset(&got, 0, sizeof(got));
    memset(&made, 0, sizeof(made));
    check(moved && !ibv_query_qp(s->qp, &got, IBV_QP_STATE | IBV_QP_QKEY, &made) && got.qp_state == IBV_QPS_RTS &&
              got.qkey == s->key,
          "state_and_key_read_back");
    return moved;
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
    say("HELLO %s %u %x", gid, s->qp->qp_num, s->key);
}
static int hello_back(struct side *s) {
    char line[256], gid[64];
    if (!hear(line, sizeof(line)) || sscanf(line, "HELLO %63s %u %x", gid, &s->remote_qpn, &s->remote_key) != 3 ||
        strlen(gid) != 32)
        return 0;
    for (int i = 0; i < 16; ++i) {
        unsigned v;
        if (sscanf(gid + i * 2, "%2x", &v) != 1) return 0;
        s->remote_gid.raw[i] = (uint8_t)v;
    }
    return 1;
}
/* This side sends; the other says what it received. */
static void send_round(struct side *s, unsigned seed) {
    unsigned sent = 0;
    for (unsigned i = 0; i < MESSAGES; ++i) {
        uint8_t *from = s->memory + i * SLOT;
        pattern(from, sizes[i], seed + i);
        struct ibv_send_wr wr, *bad = NULL;
        struct ibv_sge sge;
        memset(&wr, 0, sizeof(wr));
        sge.addr = (uintptr_t)from;
        sge.length = sizes[i];
        sge.lkey = s->mr->lkey;
        wr.wr_id = 100 + i;
        wr.sg_list = &sge;
        wr.num_sge = 1;
        wr.send_flags = IBV_SEND_SIGNALED | (i == 1 ? IBV_SEND_INLINE : 0);
        wr.opcode = i == 2 ? IBV_WR_SEND_WITH_IMM : IBV_WR_SEND;
        wr.imm_data = htonl(0xabc00000u | seed);
        wr.wr.ud.ah = s->ah;
        wr.wr.ud.remote_qpn = s->remote_qpn;
        wr.wr.ud.remote_qkey = s->remote_key;
        struct ibv_wc wc;
        memset(&wc, 0, sizeof(wc));
        const int posted = ibv_post_send(s->qp, &wr, &bad);
        if (posted) {
            printf("VERBS_UD_NOTE send %u post error %d\n", i, posted);
            continue;
        }
        if (!one(s->cq, &wc) || wc.wr_id != 100 + i || wc.status != IBV_WC_SUCCESS) {
            printf("VERBS_UD_NOTE send %u wr_id=%llu status=%d vendor=0x%x\n", i, (unsigned long long)wc.wr_id,
                   wc.status, wc.vendor_err);
            continue;
        }
        ++sent;
    }
    check(sent == MESSAGES, "datagrams_sent");
    say("SENT %u", sent);
    char line[64];
    unsigned received = 0;
    check(hear(line, sizeof(line)) && sscanf(line, "RECEIVED %u", &received) == 1 && received == MESSAGES,
          "other_side_received_all");
}
/* The receiving half of a round: take the datagrams and check that each
 * arrived whole, names its sender and carries its immediate. */
static void receive_round(struct side *s, unsigned seed) {
    char line[64];
    unsigned sent = 0;
    if (!hear(line, sizeof(line)) || sscanf(line, "SENT %u", &sent) != 1) {
        check(0, "other_side_sent");
        say("RECEIVED 0");
        return;
    }
    unsigned good = 0, from = 0, header = 0, immediate = 0;
    for (unsigned i = 0; i < sent; ++i) {
        struct ibv_wc wc;
        memset(&wc, 0, sizeof(wc));
        if (!one(s->cq, &wc)) {
            printf("VERBS_UD_NOTE receive %u: none\n", i);
            break;
        }
        if (wc.status != IBV_WC_SUCCESS || wc.wr_id >= MESSAGES + 2u) {
            printf("VERBS_UD_NOTE receive %u status=%d vendor=0x%x\n", i, wc.status, wc.vendor_err);
            continue;
        }
        /* Datagrams of one sender arrive in order here: one queue, one path. */
        if (wc.byte_len == HEADER + sizes[i] && matches(landing(s, (unsigned)wc.wr_id) + HEADER, sizes[i], seed + i))
            ++good;
        else
            printf("VERBS_UD_NOTE receive %u bytes=%u\n", i, wc.byte_len);
        if (wc.src_qp == s->remote_qpn) ++from;
        if (wc.wc_flags & IBV_WC_GRH) ++header;
        if (i == 2 && (wc.wc_flags & IBV_WC_WITH_IMM) && wc.imm_data == htonl(0xabc00000u | seed)) ++immediate;
    }
    check(good == MESSAGES, "datagrams_received_whole");
    check(from == MESSAGES, "sender_named");
    check(header == MESSAGES, "header_flagged");
    check(immediate == 1, "immediate_carried");
    say("RECEIVED %u", good);
}
/* One datagram to the group; 1 when its send completed. */
static int group_send(struct side *s, unsigned seed) {
    uint8_t *from = s->memory + 8u * SLOT;
    pattern(from, 600, seed);
    struct ibv_send_wr wr, *bad = NULL;
    struct ibv_sge sge;
    memset(&wr, 0, sizeof(wr));
    sge.addr = (uintptr_t)from;
    sge.length = 600;
    sge.lkey = s->mr->lkey;
    wr.wr_id = 200 + seed;
    wr.sg_list = &sge;
    wr.num_sge = 1;
    wr.send_flags = IBV_SEND_SIGNALED;
    wr.opcode = IBV_WR_SEND;
    /* To the group's members: the number that means a group, and the key the other member receives with. */
    wr.wr.ud.ah = s->group_ah;
    wr.wr.ud.remote_qpn = 0xffffff;
    wr.wr.ud.remote_qkey = s->remote_key;
    struct ibv_wc wc;
    memset(&wc, 0, sizeof(wc));
    const int posted = ibv_post_send(s->qp, &wr, &bad);
    if (posted) {
        printf("VERBS_UD_NOTE group send post error %d\n", posted);
        return 0;
    }
    /* What this side's own queue pair may have received of it is not a send's completion. */
    for (unsigned tries = 0; tries < 4; ++tries) {
        if (!one(s->cq, &wc)) return 0;
        if (wc.wr_id == 200 + seed) return wc.status == IBV_WC_SUCCESS;
        printf("VERBS_UD_NOTE own group datagram came back\n");
    }
    return 0;
}
/* 1 when the group's datagram arrived whole, from the other side, addressed
 * to the group. A sender that is in the group may be handed its own
 * datagram too (Linux's mlx5 does, whatever key it was sent with): such a
 * one is passed over. */
static int group_receive(struct side *s, unsigned seed) {
    for (unsigned tries = 0; tries < 4; ++tries) {
        struct ibv_wc wc;
        memset(&wc, 0, sizeof(wc));
        if (!one(s->cq, &wc)) {
            printf("VERBS_UD_NOTE group receive: none\n");
            return 0;
        }
        if (wc.status != IBV_WC_SUCCESS || wc.wr_id >= MESSAGES + 6u) {
            printf("VERBS_UD_NOTE group receive wr_id=%llu status=%d\n", (unsigned long long)wc.wr_id, wc.status);
            return 0;
        }
        if (wc.src_qp == s->qp->qp_num) {
            printf("VERBS_UD_NOTE own group datagram came back\n");
            continue;
        }
        const uint8_t *at = landing(s, (unsigned)wc.wr_id);
        const int whole = wc.byte_len == HEADER + 600u && matches(at + HEADER, 600, seed);
        const int named =
            wc.src_qp == s->remote_qpn && (wc.wc_flags & IBV_WC_GRH) && !memcmp(at + 24, s->group.raw, 16);
        if (!whole || !named)
            printf("VERBS_UD_NOTE group receive bytes=%u from=%u flags=0x%x\n", wc.byte_len, wc.src_qp,
                   (unsigned)wc.wc_flags);
        return whole && named;
    }
    return 0;
}
/* Multicast: both sides join a group, each sends to it and receives from
 * it, both leave, and a datagram sent afterwards must not arrive. */
static void group_rounds(struct side *s, int peer) {
    char line[128];
    /* The side that connected names the group: of the kind of its own address. */
    if (!peer) {
        static const uint8_t mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
        memset(&s->group, 0, sizeof(s->group));
        if (!memcmp(s->gid.raw, mapped, 12)) {
            memcpy(s->group.raw, mapped, 12);
            s->group.raw[12] = 239;
            s->group.raw[13] = 81;
            s->group.raw[14] = 81;
            s->group.raw[15] = 81;
        } else {
            s->group.raw[0] = 0xff;
            s->group.raw[1] = 0x12;
            s->group.raw[13] = 0x51;
            s->group.raw[14] = 0x51;
            s->group.raw[15] = 0x01;
        }
        char text[33];
        for (int i = 0; i < 16; ++i)
            sprintf(text + i * 2, "%02x", s->group.raw[i]);
        say("GROUP %s", text);
    } else {
        char text[64];
        if (!hear(line, sizeof(line)) || sscanf(line, "GROUP %63s", text) != 1 || strlen(text) != 32) {
            check(0, "group_named");
            return;
        }
        for (int i = 0; i < 16; ++i) {
            unsigned v = 0;
            sscanf(text + i * 2, "%2x", &v);
            s->group.raw[i] = (uint8_t)v;
        }
    }
    int joined = 1;
    for (unsigned i = MESSAGES + 2u; i < MESSAGES + 6u; ++i) {
        struct ibv_recv_wr wr, *bad = NULL;
        struct ibv_sge sge;
        memset(&wr, 0, sizeof(wr));
        sge.addr = (uintptr_t)landing(s, i);
        sge.length = SLOT;
        sge.lkey = s->mr->lkey;
        wr.wr_id = i;
        wr.sg_list = &sge;
        wr.num_sge = 1;
        if (ibv_post_recv(s->qp, &wr, &bad)) joined = 0;
    }
    const int attached = ibv_attach_mcast(s->qp, &s->group, 0);
    if (attached) printf("VERBS_UD_NOTE attach error %d\n", attached);
    check(joined && !attached, "group_joined");
    struct ibv_ah_attr to;
    memset(&to, 0, sizeof(to));
    to.is_global = 1;
    to.port_num = 1;
    to.grh.dgid = s->group;
    to.grh.sgid_index = (uint8_t)s->gid_index;
    to.grh.hop_limit = 1;
    s->group_ah = ibv_create_ah(s->pd, &to);
    if (!s->group_ah) printf("VERBS_UD_NOTE group address handle errno=%d\n", errno);
    check(s->group_ah != NULL, "group_handle_made");
    const int ready = joined && !attached && s->group_ah;
    say(ready ? "JOINED" : "NOTJOINED");
    if (!hear(line, sizeof(line)) || strcmp(line, "JOINED") || !ready) {
        check(0, "both_joined");
        if (!attached) ibv_detach_mcast(s->qp, &s->group, 0);
        return;
    }
    /* Each way once: the side that connected first. */
    for (unsigned turn = 0; turn < 2; ++turn) {
        const int sender = (turn == 0) != (peer != 0);
        if (sender) {
            check(group_send(s, 30 + turn), turn ? "group_datagram_sent_back" : "group_datagram_sent");
            say("GROUPSENT");
            unsigned got = 0;
            check(hear(line, sizeof(line)) && sscanf(line, "GROUPGOT %u", &got) == 1 && got == 1,
                  "other_side_received_from_group");
        } else {
            int got = 0;
            if (hear(line, sizeof(line)) && !strcmp(line, "GROUPSENT")) got = group_receive(s, 30 + turn);
            check(got, "received_from_group");
            say("GROUPGOT %d", got);
        }
    }
    /* Both leave; what is sent to the group then arrives nowhere. */
    const int detached = ibv_detach_mcast(s->qp, &s->group, 0);
    if (detached) printf("VERBS_UD_NOTE detach error %d\n", detached);
    check(!detached, "group_left");
    check(ibv_detach_mcast(s->qp, &s->group, 0) != 0, "leaving_twice_refused");
    say("LEFT");
    if (!hear(line, sizeof(line)) || strcmp(line, "LEFT")) {
        check(0, "both_left");
        return;
    }
    if (!peer) {
        check(group_send(s, 40), "sent_to_the_group_nobody_is_in");
        say("GROUPSENT");
        unsigned quiet = 0;
        check(hear(line, sizeof(line)) && sscanf(line, "QUIET %u", &quiet) == 1 && quiet == 1,
              "other_side_received_nothing");
    } else {
        int quiet = 0;
        if (hear(line, sizeof(line)) && !strcmp(line, "GROUPSENT")) {
            /* This side's own earlier datagram may still be waiting; nothing of the other side's may come. */
            struct ibv_wc wc;
            const double end = now() + 0.5;
            quiet = 1;
            while (now() < end)
                if (ibv_poll_cq(s->cq, 1, &wc) && wc.src_qp != s->qp->qp_num) {
                    quiet = 0;
                    break;
                }
        }
        check(quiet, "nothing_arrives_after_leaving");
        say("QUIET %d", quiet);
    }
}
static void close_side(struct side *s) {
    int closed = 1;
    if (s->group_ah && ibv_destroy_ah(s->group_ah)) closed = 0;
    if (s->ah && ibv_destroy_ah(s->ah)) closed = 0;
    if (s->qp && ibv_destroy_qp(s->qp)) closed = 0;
    if (s->cq && ibv_destroy_cq(s->cq)) closed = 0;
    if (s->mr && ibv_dereg_mr(s->mr)) closed = 0;
    if (s->pd && ibv_dealloc_pd(s->pd)) closed = 0;
    check(closed, "closed");
    if (s->ctx) ibv_close_device(s->ctx);
}
int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    const int peer = argc > 1 && !strcmp(argv[1], "--peer");
    if (argc < 4) {
        fprintf(stderr, "usage: %s --peer DEVICE GID_INDEX [PORT] | DEVICE GID_INDEX PEER_IP [PORT]\n", argv[0]);
        return 2;
    }
    const char *device = argv[peer ? 2 : 1];
    const unsigned gid_index = (unsigned)atoi(argv[peer ? 3 : 2]);
    const unsigned port = argc > 4 ? (unsigned)atoi(argv[4]) : 18519u;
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
    if (!open_side(&s, device, gid_index)) {
        check(0, "opened");
        say("FAILED");
        printf("VERBS_UD failures=%u\n", failures);
        return 1;
    }
    hello(&s);
    if (!hello_back(&s)) {
        check(0, "other_side_opened");
        printf("VERBS_UD failures=%u\n", failures);
        return 1;
    }
    struct ibv_ah_attr to;
    memset(&to, 0, sizeof(to));
    to.is_global = 1;
    to.port_num = 1;
    to.grh.dgid = s.remote_gid;
    to.grh.sgid_index = (uint8_t)gid_index;
    to.grh.hop_limit = 64;
    s.ah = ibv_create_ah(s.pd, &to);
    check(s.ah != NULL, "address_handle_made");
    if (!s.ah) printf("VERBS_UD_NOTE address handle errno=%d\n", errno);
    say(s.ah ? "READY" : "FAILED");
    char line[64];
    if (!hear(line, sizeof(line)) || strcmp(line, "READY") || !s.ah) {
        check(0, "other_side_ready");
        printf("VERBS_UD failures=%u\n", failures);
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
    group_rounds(&s, peer);
    close_side(&s);
    printf("VERBS_UD failures=%u\n", failures);
    return failures ? 1 : 0;
}
