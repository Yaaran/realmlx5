/* SPDX-License-Identifier: Apache-2.0 */
/* A queue pair made through verbs and moved with the device's own commands
 * through mlx5dv_devx_qp_modify, as UCX does when it is told to make its
 * queue pairs without DevX objects (UCX_IB_MLX5_DEVX_OBJECTS empty). One
 * process and one port: two reliable connected queue pairs, each connected
 * to the other through the port's own address, exchange a message each way.
 *
 * usage:   ./verbs-devx-move-check DEVICE GID_INDEX
 * Prints DEVX_MOVE name=PASS|FAIL lines and DEVX_MOVE failures=N. */
#include <infiniband/verbs.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>

int mlx5dv_devx_qp_modify(struct ibv_qp *qp, const void *in, size_t inlen, void *out, size_t outlen);

static unsigned failures;
static void check(int ok, const char *name) {
    printf("DEVX_MOVE %s=%s\n", name, ok ? "PASS" : "FAIL");
    if (!ok) ++failures;
    fflush(stdout);
}
static void set(uint8_t *base, unsigned bit, unsigned width, uint32_t value) {
    for (unsigned i = 0; i < width; ++i) {
        const unsigned at = bit + width - 1 - i;
        if ((value >> i) & 1u)
            base[at >> 3] |= (uint8_t)(0x80u >> (at & 7));
        else
            base[at >> 3] &= (uint8_t)~(0x80u >> (at & 7));
    }
}
/* The device's layouts (Linux's mlx5_ifc.h): opcode in the first 16 bits,
 * the queue pair's number at byte 8, optional parameters at byte 12, the
 * context from byte 24, its primary path at bit 0xc0. */
static int move(struct ibv_qp *qp, unsigned opcode, struct ibv_qp *peer, const union ibv_gid *gid, int gid_index) {
    uint8_t in[272], out[16];
    memset(in, 0, sizeof(in));
    memset(out, 0xff, sizeof(out));
    uint8_t *q = in + 24, *path = q + 24;
    set(in, 0, 16, opcode);
    set(in, 8 * 8 + 8, 24, qp->qp_num);
    set(q, 0x13, 2, 3);
    if (opcode == 0x502) {
        set(path, 0x128, 8, 1);
        set(q, 0x490, 1, 1);
        set(q, 0x491, 1, 1);
    } else if (opcode == 0x503) {
        set(q, 0x40, 3, IBV_MTU_1024);
        set(q, 0x43, 5, 30);
        set(q, 0xa8, 24, peer->qp_num);
        set(path, 0x58, 8, 1);
        set(path, 0x48, 8, (uint32_t)gid_index);
        set(path, 0x128, 8, 1);
        memcpy(path + 16, gid->raw, 16);
        set(q, 0x488, 3, 0);
        set(q, 0x490, 1, 1);
        set(q, 0x491, 1, 1);
        set(q, 0x4a3, 5, 12);
        set(q, 0x4a8, 24, 0x1234);
        set(in, 12 * 8, 32, 0x2 | 0x8);
    } else if (opcode == 0x504) {
        set(q, 0x3c8, 24, 0x1234);
        set(q, 0x38d, 3, 7);
        set(q, 0x390, 3, 7);
        set(q, 0x388, 3, 0);
        set(path, 0x40, 5, 14);
    }
    const int error = mlx5dv_devx_qp_modify(qp, in, sizeof(in), out, sizeof(out));
    if (error) fprintf(stderr, "move 0x%x: %s\n", opcode, strerror(error));
    return !error && out[0] == 0;
}
static int wait_for(struct ibv_cq *cq, unsigned wanted, struct ibv_wc *last) {
    struct timespec began, now;
    clock_gettime(CLOCK_MONOTONIC, &began);
    while (wanted) {
        struct ibv_wc wc;
        const int n = ibv_poll_cq(cq, 1, &wc);
        if (n < 0) return 0;
        if (n) {
            if (wc.status != IBV_WC_SUCCESS) {
                fprintf(stderr, "completion status %d\n", wc.status);
                return 0;
            }
            if (last && wc.opcode == IBV_WC_RECV) *last = wc;
            --wanted;
        }
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (now.tv_sec - began.tv_sec > 5) return 0;
    }
    return 1;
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
    struct ibv_cq *cq = ibv_create_cq(ctx, 64, NULL, NULL, 0);
    static uint8_t memory[4][4096];
    struct ibv_mr *mr = pd ? ibv_reg_mr(pd, memory, sizeof(memory), IBV_ACCESS_LOCAL_WRITE) : NULL;
    union ibv_gid gid;
    memset(&gid, 0, sizeof(gid));
    struct ibv_qp *qp[2] = {NULL, NULL};
    for (int i = 0; i < 2 && pd && cq && mr; ++i) {
        struct ibv_qp_init_attr init;
        memset(&init, 0, sizeof(init));
        init.qp_type = IBV_QPT_RC;
        init.send_cq = init.recv_cq = cq;
        init.cap.max_send_wr = 16;
        init.cap.max_recv_wr = 16;
        init.cap.max_send_sge = 1;
        init.cap.max_recv_sge = 1;
        qp[i] = ibv_create_qp(pd, &init);
    }
    check(qp[0] && qp[1] && !ibv_query_gid(ctx, 1, gid_index, &gid), "two_verbs_queue_pairs_made");
    if (!qp[0] || !qp[1]) {
        printf("DEVX_MOVE failures=%u\n", failures);
        return 1;
    }
    check(move(qp[0], 0x502, qp[1], &gid, gid_index) && move(qp[1], 0x502, qp[0], &gid, gid_index),
          "initialized_by_command");
    for (int i = 0; i < 2; ++i) {
        struct ibv_sge sge = {(uintptr_t)memory[2 + i], 4096, mr->lkey};
        struct ibv_recv_wr wr, *bad = NULL;
        memset(&wr, 0, sizeof(wr));
        wr.wr_id = 10u + (uint64_t)i;
        wr.sg_list = &sge;
        wr.num_sge = 1;
        if (ibv_post_recv(qp[i], &wr, &bad)) ++failures;
    }
    check(move(qp[0], 0x503, qp[1], &gid, gid_index) && move(qp[1], 0x503, qp[0], &gid, gid_index),
          "ready_to_receive_by_command");
    check(move(qp[0], 0x504, qp[1], &gid, gid_index) && move(qp[1], 0x504, qp[0], &gid, gid_index),
          "ready_to_send_by_command");
    struct ibv_qp_attr seen;
    struct ibv_qp_init_attr unused;
    memset(&seen, 0, sizeof(seen));
    check(
        !ibv_query_qp(qp[0], &seen, IBV_QP_STATE | IBV_QP_DEST_QPN | IBV_QP_PATH_MTU | IBV_QP_ACCESS_FLAGS, &unused) &&
            seen.qp_state == IBV_QPS_RTS && seen.dest_qp_num == qp[1]->qp_num && seen.path_mtu == IBV_MTU_1024 &&
            (seen.qp_access_flags & (IBV_ACCESS_REMOTE_READ | IBV_ACCESS_REMOTE_WRITE)) ==
                (IBV_ACCESS_REMOTE_READ | IBV_ACCESS_REMOTE_WRITE),
        "verbs_sees_what_the_commands_named");
    int sent = 1;
    for (int i = 0; i < 2; ++i) {
        for (unsigned b = 0; b < 4096; ++b)
            memory[i][b] = (uint8_t)(b * 13u + (unsigned)i * 7u + 1u);
        struct ibv_sge sge = {(uintptr_t)memory[i], 4096, mr->lkey};
        struct ibv_send_wr wr, *bad = NULL;
        memset(&wr, 0, sizeof(wr));
        wr.wr_id = (uint64_t)i;
        wr.sg_list = &sge;
        wr.num_sge = 1;
        wr.opcode = IBV_WR_SEND;
        wr.send_flags = IBV_SEND_SIGNALED;
        sent = sent && !ibv_post_send(qp[i], &wr, &bad);
    }
    check(sent && wait_for(cq, 4, NULL) && !memcmp(memory[3], memory[0], 4096) && !memcmp(memory[2], memory[1], 4096),
          "a_message_each_way");
    check(move(qp[0], 0x507, NULL, NULL, 0) && !ibv_query_qp(qp[0], &seen, IBV_QP_STATE, &unused) &&
              seen.qp_state == IBV_QPS_ERR,
          "to_error_by_command");
    check(move(qp[0], 0x50a, NULL, NULL, 0) && !ibv_query_qp(qp[0], &seen, IBV_QP_STATE, &unused) &&
              seen.qp_state == IBV_QPS_RESET,
          "to_reset_by_command");
    check(!ibv_destroy_qp(qp[0]) && !ibv_destroy_qp(qp[1]) && !ibv_dereg_mr(mr) && !ibv_destroy_cq(cq) &&
              !ibv_dealloc_pd(pd),
          "everything_closed");
    printf("DEVX_MOVE failures=%u\n", failures);
    return failures ? 1 : 0;
}
