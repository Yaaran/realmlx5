/* SPDX-License-Identifier: Apache-2.0 */
/* DC (dynamically connected) transport between this Mac and a Linux peer,
 * both ways.
 *
 * Each side makes a basic shared receive queue, a DC target on it with an
 * access key, and a DC initiator. Nothing is connected: each side's
 * initiator addresses the other side's target in every request, with an
 * address handle, the target's number and its key. Each side then sends four
 * messages (among them an inline one and one gathered from three pieces),
 * writes a block into the other side's memory and reads it back. The
 * receiver checks that each message arrived whole and that the block is
 * there. Each side also asks its shared receive queue for the limit event,
 * which the other side's messages bring.
 *
 * The same source builds on both systems:
 *   Linux:  gcc -std=gnu11 -O2 -Wall -Wextra -pthread verbs_dc_check.c -libverbs -lmlx5 -o verbs-dc-check
 *           ./verbs-dc-check --peer DEVICE GID_INDEX [PORT]
 *   Mac:    REALMLX5_USER_POST=1 REALMLX5_CQ_MAP=2 verbs-dc-check DEVICE GID_INDEX PEER_IP [PORT]
 * REALMLX5_DC_NO_TARGET=1 or REALMLX5_DC_NO_INITIATOR=1 leaves that half out
 * on the side it is set for. Prints VERBS_DC name=PASS|FAIL lines and
 * VERBS_DC failures=N. */
#ifdef __APPLE__
#include "../../driver/abi/apple_verbs_dc.h"
#include "../../driver/abi/cx5_async_verbs.h"
#else
#include <infiniband/verbs.h>
#include <infiniband/mlx5dv.h>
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
#include <pthread.h>
#include <unistd.h>
#include <time.h>

#define BYTES (1u << 20)
#define PSN 0x4321u
#define MESSAGES 4u
#define SLOT 8192u
#define BLOCK 2048u
#define WRITTEN (64u * SLOT)   /* where the other side's block lands */
#define READ_BACK (80u * SLOT) /* where this side reads it back to */
static const uint32_t sizes[MESSAGES] = {1, 48, 1000, 4096};

static unsigned failures;
static void check(int success, const char *name) {
    printf("VERBS_DC %s=%s\n", name, success ? "PASS" : "FAIL");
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
    struct ibv_cq *send_cq, *cq;
    struct ibv_srq *srq;
    struct ibv_qp *initiator, *target;
    struct ibv_ah *ah;
    union ibv_gid gid, remote_gid;
    unsigned gid_index;
    enum ibv_mtu mtu;
    uint64_t key;
    uint32_t remote_target, remote_rkey;
    uint64_t remote_key, remote_address;
    unsigned remote_sends;
};
static uint8_t *landing(struct side *s, unsigned i) {
    return s->memory + (16u + i) * SLOT;
}

/* A DC queue pair through mlx5dv_create_qp: a target on the side's shared
 * receive queue, or an initiator. */
static struct ibv_qp *make(struct side *s, int target) {
    struct ibv_qp_init_attr_ex attr;
    struct mlx5dv_qp_init_attr dv;
    memset(&attr, 0, sizeof(attr));
    memset(&dv, 0, sizeof(dv));
    attr.qp_type = IBV_QPT_DRIVER;
    attr.comp_mask = IBV_QP_INIT_ATTR_PD;
    attr.pd = s->pd;
    dv.comp_mask = MLX5DV_QP_INIT_ATTR_MASK_DC;
    if (target) {
        attr.send_cq = s->cq;
        attr.recv_cq = s->cq;
        attr.srq = s->srq;
        dv.dc_init_attr.dc_type = MLX5DV_DCTYPE_DCT;
        dv.dc_init_attr.dct_access_key = s->key;
    } else {
        attr.send_cq = s->send_cq;
        attr.recv_cq = s->send_cq;
        attr.sq_sig_all = 1;
        attr.cap.max_send_wr = 16;
        attr.cap.max_send_sge = 4;
        attr.cap.max_inline_data = 64;
        dv.dc_init_attr.dc_type = MLX5DV_DCTYPE_DCI;
#ifndef __APPLE__
        attr.comp_mask |= IBV_QP_INIT_ATTR_SEND_OPS_FLAGS;
        attr.send_ops_flags = IBV_QP_EX_WITH_SEND | IBV_QP_EX_WITH_RDMA_WRITE | IBV_QP_EX_WITH_RDMA_READ;
#endif
    }
    return mlx5dv_create_qp(s->ctx, &attr, &dv);
}
/* Both are moved to where they can work. Neither names a peer. */
static int ready(struct side *s) {
    struct ibv_qp_attr attr;
    int rc;
    if (s->target) {
        memset(&attr, 0, sizeof(attr));
        attr.qp_state = IBV_QPS_INIT;
        attr.port_num = 1;
        attr.qp_access_flags = IBV_ACCESS_REMOTE_READ | IBV_ACCESS_REMOTE_WRITE;
        if ((rc = ibv_modify_qp(s->target, &attr,
                                IBV_QP_STATE | IBV_QP_PKEY_INDEX | IBV_QP_PORT | IBV_QP_ACCESS_FLAGS))) {
            printf("VERBS_DC_NOTE target init rc=%d\n", rc);
            return 0;
        }
        memset(&attr, 0, sizeof(attr));
        attr.qp_state = IBV_QPS_RTR;
        attr.path_mtu = s->mtu;
        attr.min_rnr_timer = 12;
        attr.ah_attr.is_global = 1;
        attr.ah_attr.port_num = 1;
        attr.ah_attr.grh.sgid_index = (uint8_t)s->gid_index;
        attr.ah_attr.grh.hop_limit = 64;
        if ((rc = ibv_modify_qp(s->target, &attr, IBV_QP_STATE | IBV_QP_PATH_MTU | IBV_QP_MIN_RNR_TIMER | IBV_QP_AV))) {
            printf("VERBS_DC_NOTE target ready-to-receive rc=%d\n", rc);
            return 0;
        }
        if (!s->target->qp_num) {
            printf("VERBS_DC_NOTE target has no number\n");
            return 0;
        }
    }
    if (s->initiator) {
        memset(&attr, 0, sizeof(attr));
        attr.qp_state = IBV_QPS_INIT;
        attr.port_num = 1;
        if ((rc = ibv_modify_qp(s->initiator, &attr, IBV_QP_STATE | IBV_QP_PKEY_INDEX | IBV_QP_PORT))) {
            printf("VERBS_DC_NOTE initiator init rc=%d\n", rc);
            return 0;
        }
        memset(&attr, 0, sizeof(attr));
        attr.qp_state = IBV_QPS_RTR;
        attr.path_mtu = s->mtu;
        attr.ah_attr.is_global = 1;
        attr.ah_attr.port_num = 1;
        attr.ah_attr.grh.sgid_index = (uint8_t)s->gid_index;
        attr.ah_attr.grh.hop_limit = 64;
        if ((rc = ibv_modify_qp(s->initiator, &attr, IBV_QP_STATE | IBV_QP_PATH_MTU | IBV_QP_AV))) {
            printf("VERBS_DC_NOTE initiator ready-to-receive rc=%d\n", rc);
            return 0;
        }
        memset(&attr, 0, sizeof(attr));
        attr.qp_state = IBV_QPS_RTS;
        attr.timeout = 14;
        attr.retry_cnt = 2;
        attr.rnr_retry = 2;
        attr.sq_psn = PSN;
        attr.max_rd_atomic = 1;
        if ((rc = ibv_modify_qp(s->initiator, &attr,
                                IBV_QP_STATE | IBV_QP_TIMEOUT | IBV_QP_RETRY_CNT | IBV_QP_RNR_RETRY | IBV_QP_SQ_PSN |
                                    IBV_QP_MAX_QP_RD_ATOMIC))) {
            printf("VERBS_DC_NOTE initiator ready-to-send rc=%d\n", rc);
            return 0;
        }
    }
    return 1;
}
/* Open the device and make what one side needs: domain, region,
 * completion queue, a shared receive queue with its receives posted and its
 * limit set, a DC target and a DC initiator, both made ready. */
static int open_side(struct side *s, const char *device, unsigned gid_index) {
    memset(s, 0, sizeof(*s));
    s->gid_index = gid_index;
    int count = 0;
    struct ibv_device **list = ibv_get_device_list(&count);
    for (int i = 0; list && i < count; ++i)
        if (!strcmp(ibv_get_device_name(list[i]), device)) s->ctx = ibv_open_device(list[i]);
    if (!s->ctx) {
        printf("VERBS_DC_NOTE no device %s\n", device);
        return 0;
    }
    struct ibv_port_attr port;
    if (ibv_query_port(s->ctx, 1, &port) || ibv_query_gid(s->ctx, 1, (int)gid_index, &s->gid)) return 0;
    s->mtu = port.active_mtu;
    s->pd = ibv_alloc_pd(s->ctx);
    if (posix_memalign((void **)&s->memory, 16384, BYTES)) return 0;
    memset(s->memory, 0, BYTES);
    s->mr = s->pd ? ibv_reg_mr(s->pd, s->memory, BYTES,
                               IBV_ACCESS_LOCAL_WRITE | IBV_ACCESS_REMOTE_READ | IBV_ACCESS_REMOTE_WRITE)
                  : NULL;
    if (!s->mr) return 0;
    s->send_cq = ibv_create_cq(s->ctx, 63, NULL, NULL, 0);
    s->cq = ibv_create_cq(s->ctx, 63, NULL, NULL, 0);
    if (!s->send_cq || !s->cq) return 0;
    struct ibv_srq_init_attr srq;
    memset(&srq, 0, sizeof(srq));
    srq.attr.max_wr = 15;
    srq.attr.max_sge = 1;
    s->srq = ibv_create_srq(s->pd, &srq);
    int filled = s->srq != NULL;
    for (unsigned i = 0; filled && i < MESSAGES + 2u; ++i) {
        struct ibv_recv_wr wr, *bad = NULL;
        struct ibv_sge sge;
        memset(&wr, 0, sizeof(wr));
        sge.addr = (uintptr_t)landing(s, i);
        sge.length = SLOT;
        sge.lkey = s->mr->lkey;
        wr.wr_id = i;
        wr.sg_list = &sge;
        wr.num_sge = 1;
        if (ibv_post_srq_recv(s->srq, &wr, &bad)) filled = 0;
    }
    check(filled, "receive_queue_made");
    if (!filled) return 0;
    /* The limit: one event once fewer than MESSAGES+1 of the MESSAGES+2
     * receives are left, which the other side's second message brings. */
    struct ibv_srq_attr limit;
    memset(&limit, 0xff, sizeof(limit));
    int asked = !ibv_query_srq(s->srq, &limit) && limit.srq_limit == 0;
    memset(&limit, 0, sizeof(limit));
    limit.srq_limit = MESSAGES + 1u;
    const int modified = ibv_modify_srq(s->srq, &limit, IBV_SRQ_LIMIT);
    if (modified) printf("VERBS_DC_NOTE modify_srq error %d\n", modified);
    memset(&limit, 0, sizeof(limit));
    asked = asked && !modified && !ibv_query_srq(s->srq, &limit) && limit.srq_limit == MESSAGES + 1u;
    check(asked, "limit_asked_for");
    s->key = 0x1ee7a33000000000ull | (uint64_t)(uint32_t)getpid();
    if (!(getenv("REALMLX5_DC_NO_TARGET") && *getenv("REALMLX5_DC_NO_TARGET"))) {
        s->target = make(s, 1);
        check(s->target != NULL, "target_made");
        if (!s->target) {
            printf("VERBS_DC_NOTE target errno=%d\n", errno);
            return 0;
        }
    }
    if (!(getenv("REALMLX5_DC_NO_INITIATOR") && *getenv("REALMLX5_DC_NO_INITIATOR"))) {
        s->initiator = make(s, 0);
        check(s->initiator != NULL, "initiator_made");
        if (!s->initiator) {
            printf("VERBS_DC_NOTE initiator errno=%d\n", errno);
            return 0;
        }
    }
    const int moved = ready(s);
    check(moved, "made_ready");
    if (!moved) return 0;
    printf("VERBS_DC_NOTE initiator=%u target=%u\n", s->initiator ? s->initiator->qp_num : 0,
           s->target ? s->target->qp_num : 0);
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
/* One request through the initiator to the other side's target. */
static int post(struct side *s, uint64_t id, enum ibv_wr_opcode opcode, int inlined, struct ibv_sge *sge, int count,
                uint64_t remote) {
#ifdef __APPLE__
    struct ibv_send_wr wr, *bad = NULL;
    memset(&wr, 0, sizeof(wr));
    wr.wr_id = id;
    wr.opcode = opcode;
    wr.send_flags = IBV_SEND_SIGNALED | (inlined ? IBV_SEND_INLINE : 0);
    wr.sg_list = sge;
    wr.num_sge = count;
    if (opcode != IBV_WR_SEND) {
        wr.wr.rdma.remote_addr = remote;
        wr.wr.rdma.rkey = s->remote_rkey;
    }
    const int addressed = realmlx5_dc_address(s->initiator, s->ah, s->remote_target, s->remote_key);
    return addressed ? addressed : ibv_post_send(s->initiator, &wr, &bad);
#else
    struct ibv_qp_ex *qp = ibv_qp_to_qp_ex(s->initiator);
    struct mlx5dv_qp_ex *dv = mlx5dv_qp_ex_from_ibv_qp_ex(qp);
    ibv_wr_start(qp);
    qp->wr_id = id;
    qp->wr_flags = IBV_SEND_SIGNALED;
    if (opcode == IBV_WR_SEND)
        ibv_wr_send(qp);
    else if (opcode == IBV_WR_RDMA_WRITE)
        ibv_wr_rdma_write(qp, s->remote_rkey, remote);
    else
        ibv_wr_rdma_read(qp, s->remote_rkey, remote);
    mlx5dv_wr_set_dc_addr(dv, s->ah, s->remote_target, s->remote_key);
    if (inlined)
        ibv_wr_set_inline_data(qp, (void *)(uintptr_t)sge[0].addr, sge[0].length);
    else
        ibv_wr_set_sge_list(qp, (size_t)count, sge);
    return ibv_wr_complete(qp);
#endif
}
static int done(struct side *s, uint64_t id, const char *what, int posted) {
    struct ibv_wc wc;
    memset(&wc, 0, sizeof(wc));
    if (posted || one(s->send_cq, &wc) != 1 || wc.status != IBV_WC_SUCCESS || wc.wr_id != id) {
        printf("VERBS_DC_NOTE %s post=%d status=%d vendor=0x%x id=%llu\n", what, posted, (int)wc.status, wc.vendor_err,
               (unsigned long long)wc.wr_id);
        return 0;
    }
    return 1;
}
/* The messages, each waited for. Returns how many completed well. */
static unsigned send_set(struct side *s, unsigned seed) {
    unsigned good = 0;
    for (unsigned k = 0; k < MESSAGES; ++k) {
        uint8_t *from = s->memory + k * SLOT;
        pattern(from, sizes[k], seed + k);
        struct ibv_sge sge[3];
        int count = 1;
        if (k == 2) {
            const uint32_t part[3] = {300, 300, 400};
            uint32_t at = 0;
            for (unsigned i = 0; i < 3; ++i) {
                sge[i].addr = (uintptr_t)(from + at);
                sge[i].length = part[i];
                sge[i].lkey = s->mr->lkey;
                at += part[i];
            }
            count = 3;
        } else {
            sge[0].addr = (uintptr_t)from;
            sge[0].length = sizes[k];
            sge[0].lkey = s->mr->lkey;
        }
        if (!done(s, 1000u + k, "send", post(s, 1000u + k, IBV_WR_SEND, k == 1, sge, count, 0))) break;
        ++good;
    }
    return good;
}
/* A block written into the other side's memory and read back from it. */
static int write_and_read(struct side *s, unsigned seed) {
    uint8_t *from = s->memory + 8u * SLOT, *back = s->memory + READ_BACK;
    pattern(from, BLOCK, seed);
    memset(back, 0, BLOCK);
    struct ibv_sge sge;
    sge.addr = (uintptr_t)from;
    sge.length = BLOCK;
    sge.lkey = s->mr->lkey;
    if (!done(s, 2000, "write", post(s, 2000, IBV_WR_RDMA_WRITE, 0, &sge, 1, s->remote_address + WRITTEN))) return 0;
    sge.addr = (uintptr_t)back;
    if (!done(s, 2001, "read", post(s, 2001, IBV_WR_RDMA_READ, 0, &sge, 1, s->remote_address + WRITTEN))) return 0;
    return matches(back, BLOCK, seed);
}
/* What arrived on the shared queue by the target: how many, whole. */
static unsigned receive_set(struct side *s, unsigned seed) {
    unsigned good = 0;
    for (unsigned n = 0; n < MESSAGES; ++n) {
        struct ibv_wc wc;
        memset(&wc, 0, sizeof(wc));
        if (one(s->cq, &wc) != 1) {
            printf("VERBS_DC_NOTE receive %u did not arrive\n", n);
            break;
        }
        const unsigned i = (unsigned)wc.wr_id;
        if (wc.status != IBV_WC_SUCCESS || i >= MESSAGES + 2u || i != n || wc.byte_len != sizes[n] ||
            !matches(landing(s, i), sizes[n], seed + n)) {
            printf("VERBS_DC_NOTE receive %u status=%d id=%llu bytes=%u wanted=%u\n", n, (int)wc.status,
                   (unsigned long long)wc.wr_id, wc.byte_len, sizes[n]);
            continue;
        }
        if (wc.qp_num != s->target->qp_num) printf("VERBS_DC_NOTE receive %u names queue pair %u\n", n, wc.qp_num);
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
    say("HELLO %s %u %llx %u %llx %u", gid, s->target ? s->target->qp_num : 0, (unsigned long long)s->key, s->mr->rkey,
        (unsigned long long)(uintptr_t)s->memory, s->initiator ? 1u : 0u);
}
static int hello_back(struct side *s) {
    char line[256], gid[64];
    unsigned long long key = 0, address = 0;
    if (!hear(line, sizeof(line)) ||
        sscanf(line, "HELLO %63s %u %llx %u %llx %u", gid, &s->remote_target, &key, &s->remote_rkey, &address,
               &s->remote_sends) != 6 ||
        strlen(gid) != 32)
        return 0;
    s->remote_key = key;
    s->remote_address = address;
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
    check(send_set(s, seed) == MESSAGES, "messages_sent");
    check(write_and_read(s, seed + 50), "block_written_and_read_back");
    say("SENT");
    char line[64];
    unsigned got = 0, block = 0;
    const int answered = hear(line, sizeof(line)) && sscanf(line, "GOT %u %u", &got, &block) == 2;
    check(answered && got == MESSAGES, "other_side_received");
    check(answered && block == 1, "other_side_has_the_block");
}
struct waited {
    struct ibv_context *ctx;
    struct ibv_async_event event;
    volatile int done;
};
static void *wait_event(void *arg) {
    struct waited *w = arg;
#ifdef __APPLE__
    w->done = realmlx5_get_async_event(w->ctx, &w->event) ? -1 : 1;
#else
    w->done = ibv_get_async_event(w->ctx, &w->event) ? -1 : 1;
#endif
    return NULL;
}
/* 1 when the shared queue's limit event came within three seconds. */
static int limit_reported(struct side *s) {
    static struct waited w;
    w.ctx = s->ctx;
    w.done = 0;
    pthread_t thread;
    if (pthread_create(&thread, NULL, wait_event, &w)) return 0;
    for (unsigned i = 0; i < 300 && !w.done; ++i)
        usleep(10000);
    if (w.done != 1) {
        pthread_detach(thread);
        return 0;
    }
    pthread_join(thread, NULL);
    const int right = w.event.event_type == IBV_EVENT_SRQ_LIMIT_REACHED && w.event.element.srq == s->srq;
    if (!right) printf("VERBS_DC_NOTE async event %d\n", (int)w.event.event_type);
    ibv_ack_async_event(&w.event);
    return right;
}
/* The receiving half of a round: once the other side says it has sent,
 * take the messages and check them and the block it wrote, then report
 * what arrived. */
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
    const unsigned got = receive_set(s, seed);
    const int block = matches(s->memory + WRITTEN, BLOCK, seed + 50);
    check(got == MESSAGES, "messages_received");
    check(block, "block_arrived");
    if (got == MESSAGES) {
        check(limit_reported(s), "limit_reported");
        struct ibv_srq_attr limit;
        memset(&limit, 0xff, sizeof(limit));
        const int read = !ibv_query_srq(s->srq, &limit);
        printf("VERBS_DC_NOTE limit after its event: %u\n", read ? limit.srq_limit : 0xffffffffu);
#ifdef __APPLE__
        check(read && limit.srq_limit == 0, "limit_spent");
#endif
    }
    struct ibv_wc wc;
    check(ibv_poll_cq(s->cq, 1, &wc) == 0, "nothing_else_arrived");
    say("GOT %u %d", got, block);
}
static void close_side(struct side *s) {
    int freed = 1;
    if (s->ah && ibv_destroy_ah(s->ah)) freed = 0;
    if (s->initiator && ibv_destroy_qp(s->initiator)) freed = 0;
    if (s->target && ibv_destroy_qp(s->target)) freed = 0;
    if (s->srq && ibv_destroy_srq(s->srq)) freed = 0;
    if (s->cq && ibv_destroy_cq(s->cq)) freed = 0;
    if (s->send_cq && ibv_destroy_cq(s->send_cq)) freed = 0;
    if (s->mr && ibv_dereg_mr(s->mr)) freed = 0;
    if (s->pd && ibv_dealloc_pd(s->pd)) freed = 0;
    check(freed, "everything_freed");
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
    const unsigned port = argc > 4 ? (unsigned)atoi(argv[4]) : 18518u;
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
        printf("VERBS_DC failures=%u\n", failures);
        return 1;
    }
    hello(&s);
    if (!hello_back(&s)) {
        check(0, "other_side_opened");
        printf("VERBS_DC failures=%u\n", failures);
        return 1;
    }
    /* Where this side's requests go: the other side, by its address. */
    int routed = 1;
    if (s.initiator && s.remote_target) {
        struct ibv_ah_attr to;
        memset(&to, 0, sizeof(to));
        to.is_global = 1;
        to.port_num = 1;
        to.grh.dgid = s.remote_gid;
        to.grh.sgid_index = (uint8_t)gid_index;
        to.grh.hop_limit = 64;
        s.ah = ibv_create_ah(s.pd, &to);
        routed = s.ah != NULL;
        check(routed, "address_handle_made");
        if (!routed) printf("VERBS_DC_NOTE address handle errno=%d\n", errno);
    }
    say(routed ? "READY" : "FAILED");
    char line[64];
    if (!hear(line, sizeof(line)) || strcmp(line, "READY") || !routed) {
        check(0, "other_side_ready");
        printf("VERBS_DC failures=%u\n", failures);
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
    printf("VERBS_DC failures=%u\n", failures);
    return failures ? 1 : 0;
}
