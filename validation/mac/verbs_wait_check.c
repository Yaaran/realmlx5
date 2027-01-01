/* SPDX-License-Identifier: Apache-2.0 */
/* A completion channel waited on with poll(), through the descriptor of
 * driver/abi/apple_verbs_wait.h. One process and one port: a datagram queue
 * pair sends to itself through an address handle to the port's own address.
 *
 * usage:   ./verbs-wait-check DEVICE GID_INDEX
 * Prints VERBS_WAIT name=PASS|FAIL lines and VERBS_WAIT failures=N. */
#include "../../driver/abi/apple_verbs_more.h"
#include "../../driver/abi/apple_verbs_wait.h"
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define HEADER 40u
#define ROUNDS 5u
static unsigned failures;
static void check(int ok, const char *name) {
    printf("VERBS_WAIT %s=%s\n", name, ok ? "PASS" : "FAIL");
    if (!ok) ++failures;
    fflush(stdout);
}
static int readable(int fd, int ms) {
    struct pollfd p = {fd, POLLIN, 0};
    return poll(&p, 1, ms) == 1 && (p.revents & POLLIN);
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s DEVICE GID_INDEX\n", argv[0]);
        return 2;
    }
    const int gid_index = atoi(argv[2]);
    int count = 0;
    struct ibv_device **list = ibv_get_device_list(&count), *device = NULL;
    for (int i = 0; list && i < count; ++i)
        if (!strcmp(ibv_get_device_name(list[i]), argv[1])) device = list[i];
    struct ibv_context *ctx = device ? ibv_open_device(device) : NULL;
    if (!ctx) {
        fprintf(stderr, "no device %s\n", argv[1]);
        return 2;
    }
    struct ibv_pd *pd = ibv_alloc_pd(ctx);
    struct ibv_comp_channel *channel = ibv_create_comp_channel(ctx);
    /* The receive queue's completions before the descriptor exists, the
     * send queue's after: both must be covered. */
    struct ibv_cq *rcq = channel ? ibv_create_cq(ctx, 64, NULL, channel, 0) : NULL;
    const int fd = channel ? realmlx5_comp_channel_fd(channel) : -1;
    check(pd && channel && rcq && fd >= 0, "descriptor_made");
    if (fd < 0) {
        perror("realmlx5_comp_channel_fd");
        printf("VERBS_WAIT failures=%u\n", failures + 1);
        return 1;
    }
    check(realmlx5_comp_channel_fd(channel) == fd, "descriptor_is_the_channels");
    struct ibv_cq *scq = ibv_create_cq(ctx, 64, NULL, channel, 0);
    static uint8_t memory[65536];
    struct ibv_mr *mr = pd ? ibv_reg_mr(pd, memory, sizeof(memory), IBV_ACCESS_LOCAL_WRITE) : NULL;
    struct ibv_qp_init_attr init;
    memset(&init, 0, sizeof(init));
    init.qp_type = IBV_QPT_UD;
    init.send_cq = scq;
    init.recv_cq = rcq;
    init.cap.max_send_wr = 16;
    init.cap.max_recv_wr = 16;
    init.cap.max_send_sge = 1;
    init.cap.max_recv_sge = 1;
    struct ibv_qp *qp = pd && scq && mr ? ibv_create_qp(pd, &init) : NULL;
    struct ibv_qp_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.qp_state = IBV_QPS_INIT;
    attr.port_num = 1;
    attr.qkey = 0x51515151;
    int ready = qp && !ibv_modify_qp(qp, &attr, IBV_QP_STATE | IBV_QP_PKEY_INDEX | IBV_QP_PORT | IBV_QP_QKEY);
    for (unsigned i = 0; ready && i < ROUNDS; ++i) {
        struct ibv_recv_wr wr, *bad = NULL;
        struct ibv_sge sge = {(uintptr_t)memory + 4096u * i, 4096, mr->lkey};
        memset(&wr, 0, sizeof(wr));
        wr.wr_id = i;
        wr.sg_list = &sge;
        wr.num_sge = 1;
        if (ibv_post_recv(qp, &wr, &bad)) ready = 0;
    }
    memset(&attr, 0, sizeof(attr));
    attr.qp_state = IBV_QPS_RTR;
    ready = ready && !ibv_modify_qp(qp, &attr, IBV_QP_STATE);
    memset(&attr, 0, sizeof(attr));
    attr.qp_state = IBV_QPS_RTS;
    ready = ready && !ibv_modify_qp(qp, &attr, IBV_QP_STATE | IBV_QP_SQ_PSN);
    union ibv_gid gid;
    memset(&gid, 0, sizeof(gid));
    ready = ready && !ibv_query_gid(ctx, 1, gid_index, &gid);
    struct ibv_ah_attr to;
    memset(&to, 0, sizeof(to));
    to.is_global = 1;
    to.port_num = 1;
    to.grh.dgid = gid;
    to.grh.sgid_index = (uint8_t)gid_index;
    to.grh.hop_limit = 1;
    struct ibv_ah *ah = ready ? ibv_create_ah(pd, &to) : NULL;
    check(ready && ah, "queue_pair_to_itself_ready");
    if (!ready || !ah) {
        printf("VERBS_WAIT failures=%u\n", failures);
        return 1;
    }

    unsigned quiet = 0, woke = 0, taken = 0, right = 0, drained = 0, whole = 0;
    for (unsigned round = 0; round < ROUNDS; ++round) {
        /* Armed and nothing sent: not readable. */
        if (ibv_req_notify_cq(rcq, 0)) break;
        if (!readable(fd, 50)) ++quiet;
        const uint32_t bytes = 64 + round * 100;
        uint8_t *payload = memory + 32768;
        for (uint32_t i = 0; i < bytes; ++i)
            payload[i] = (uint8_t)(round * 7 + i);
        struct ibv_send_wr wr, *bad = NULL;
        struct ibv_sge sge = {(uintptr_t)payload, bytes, mr->lkey};
        memset(&wr, 0, sizeof(wr));
        wr.wr_id = 100 + round;
        wr.sg_list = &sge;
        wr.num_sge = 1;
        wr.opcode = IBV_WR_SEND;
        wr.wr.ud.ah = ah;
        wr.wr.ud.remote_qpn = qp->qp_num;
        wr.wr.ud.remote_qkey = 0x51515151;
        if (ibv_post_send(qp, &wr, &bad)) break;
        /* The receive completes: readable within two seconds. */
        if (!readable(fd, 2000)) {
            printf("VERBS_WAIT_NOTE round %u: not readable\n", round);
            break;
        }
        ++woke;
        struct ibv_cq *which = NULL;
        void *context = NULL;
        if (realmlx5_get_cq_event(channel, &which, &context)) break;
        ++taken;
        if (which == rcq) ++right;
        ibv_ack_cq_events(which, 1);
        /* No second event: told so, without waiting. */
        {
            struct ibv_cq *none = NULL;
            if (realmlx5_get_cq_event(channel, &none, &context) != -1 || errno != EAGAIN) --right;
        }
        /* Taken: not readable again until the next event. */
        if (!readable(fd, 50)) ++drained;
        struct ibv_wc wc;
        memset(&wc, 0, sizeof(wc));
        int n = 0;
        for (int tries = 0; tries < 1000000 && !(n = ibv_poll_cq(rcq, 1, &wc)); ++tries) {}
        if (n == 1 && wc.status == IBV_WC_SUCCESS && wc.byte_len == HEADER + bytes && wc.wr_id < ROUNDS &&
            !memcmp(memory + 4096u * wc.wr_id + HEADER, payload, bytes))
            ++whole;
        n = 0;
        for (int tries = 0; tries < 1000000 && !(n = ibv_poll_cq(scq, 1, &wc)); ++tries) {}
    }
    printf("VERBS_WAIT_NOTE quiet=%u woke=%u drained=%u of %u\n", quiet, woke, drained, ROUNDS);
    check(quiet == ROUNDS, "not_readable_while_nothing_arrived");
    check(woke == ROUNDS, "readable_when_a_datagram_arrived");
    check(taken == ROUNDS && right == ROUNDS, "event_taken_names_the_queue");
    check(drained == ROUNDS, "not_readable_once_taken");
    check(whole == ROUNDS, "datagrams_whole");
    /* The queue made after the descriptor: a send's completion wakes it too. */
    int later = 0;
    if (!ibv_req_notify_cq(scq, 0)) {
        struct ibv_send_wr wr, *bad = NULL;
        struct ibv_sge sge = {(uintptr_t)memory + 32768, 64, mr->lkey};
        memset(&wr, 0, sizeof(wr));
        wr.wr_id = 900;
        wr.sg_list = &sge;
        wr.num_sge = 1;
        wr.opcode = IBV_WR_SEND;
        wr.send_flags = IBV_SEND_SIGNALED;
        wr.wr.ud.ah = ah;
        wr.wr.ud.remote_qpn = qp->qp_num + 1;
        wr.wr.ud.remote_qkey = 0x51515151; /* to nobody: only the send completes */
        struct ibv_cq *which = NULL;
        void *context = NULL;
        if (!ibv_post_send(qp, &wr, &bad) && readable(fd, 2000) && !realmlx5_get_cq_event(channel, &which, &context)) {
            later = which == scq;
            ibv_ack_cq_events(which, 1);
        }
    }
    check(later, "queue_made_afterwards_is_covered");
    /* Moderation: the card takes it, an event still comes (the period is
     * at most four milliseconds), and it is taken off again. */
    struct ibv_modify_cq_attr moderate;
    memset(&moderate, 0, sizeof(moderate));
    moderate.attr_mask = IBV_CQ_ATTR_MODERATE;
    moderate.moderate.cq_count = 8;
    moderate.moderate.cq_period = 1000;
    const int moderated = ibv_modify_cq(scq, &moderate);
    if (moderated) printf("VERBS_WAIT_NOTE modify_cq error %d\n", moderated);
    check(!moderated, "moderation_taken");
    int after = 0;
    if (!moderated && !ibv_req_notify_cq(scq, 0)) {
        struct ibv_send_wr wr, *bad = NULL;
        struct ibv_sge sge = {(uintptr_t)memory + 32768, 64, mr->lkey};
        memset(&wr, 0, sizeof(wr));
        wr.wr_id = 901;
        wr.sg_list = &sge;
        wr.num_sge = 1;
        wr.opcode = IBV_WR_SEND;
        wr.send_flags = IBV_SEND_SIGNALED;
        wr.wr.ud.ah = ah;
        wr.wr.ud.remote_qpn = qp->qp_num + 1;
        wr.wr.ud.remote_qkey = 0x51515151;
        struct ibv_cq *which = NULL;
        void *context = NULL;
        if (!ibv_post_send(qp, &wr, &bad) && readable(fd, 2000) && !realmlx5_get_cq_event(channel, &which, &context)) {
            after = which == scq;
            ibv_ack_cq_events(which, 1);
        }
    }
    check(after, "event_comes_with_moderation");
    moderate.moderate.cq_count = 0;
    moderate.moderate.cq_period = 0;
    check(!ibv_modify_cq(scq, &moderate), "moderation_taken_off");
    moderate.moderate.cq_period = 4096;
    check(ibv_modify_cq(scq, &moderate) == EINVAL, "period_too_long_refused");
    check(ibv_resize_cq(scq, 32) == 0 && ibv_resize_cq(scq, 1 << 20) != 0, "size_already_held_or_refused");
    check(!readable(fd, 50), "quiet_at_the_end");
    ibv_destroy_ah(ah);
    int closed = !ibv_destroy_qp(qp) && !ibv_dereg_mr(mr) && !ibv_destroy_cq(scq) && !ibv_destroy_cq(rcq);
    realmlx5_comp_channel_fd_close(channel);
    closed = closed && !ibv_destroy_comp_channel(channel) && !ibv_dealloc_pd(pd) && !ibv_close_device(ctx);
    check(closed, "closed");
    printf("VERBS_WAIT failures=%u\n", failures);
    return failures ? 1 : 0;
}
