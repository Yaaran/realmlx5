/* SPDX-License-Identifier: Apache-2.0 */
/* Whether one process can reach another process's queue pair by its number.
 *
 * Two processes on one port. The victim makes two reliable connected queue
 * pairs through verbs, connected to each other through the port's own
 * address, and exchanges verified messages for a time; it prints the queue
 * pair numbers and the key and address of a memory region any peer may write.
 * The attacker is given those and tries, in turn:
 *   - the device's own commands for the victim's queue pair through a command
 *     channel of its own (read it, move it to error, reset it, destroy it);
 *   - the same move through verbs, naming the victim's number in a command
 *     sent for a queue pair of its own;
 *   - doorbells for the victim's send queues, written on a doorbell page of
 *     its own, for every producer count;
 *   - an RDMA write to the victim's region with the victim's key, from a
 *     queue pair of its own (after one to a region of its own, which must
 *     work, so that the refusal means something).
 * Every attempt must be refused or do nothing, and the victim must finish
 * with every message verified, its region untouched and its queue pairs
 * still ready to send. Nothing is killed.
 *
 * The same question for an object a process made with a command of its own:
 * the holder makes a completion queue on a command channel and keeps it; the
 * probe, on another channel, tries to read it and to change its moderation.
 *
 * usage:   ./qp-isolation-check victim DEVICE GID_INDEX SECONDS
 *          ./qp-isolation-check attack DEVICE GID_INDEX INTERFACE QPN0 QPN1 KEY ADDRESS command|doorbell|verbs|write
 *          ./qp-isolation-check holder INTERFACE SECONDS
 *          ./qp-isolation-check probe INTERFACE CQN
 * Prints ISOLATION name=PASS|FAIL lines and ISOLATION failures=N. */
#include "realmlx5_devx.h"
#include <infiniband/verbs.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <unistd.h>

int mlx5dv_devx_qp_modify(struct ibv_qp *qp, const void *in, size_t inlen, void *out, size_t outlen);

static unsigned failures;
static void check(int ok, const char *name) {
    printf("ISOLATION %s=%s\n", name, ok ? "PASS" : "FAIL");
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
static uint32_t be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
/* One state change by the device's own command (Linux's mlx5_ifc.h layouts),
 * for the queue pair numbered `number`, sent for the verbs queue pair `qp`. */
static int move(struct ibv_qp *qp, uint32_t number, unsigned opcode, uint32_t peer, const union ibv_gid *gid,
                int gid_index) {
    uint8_t in[272], out[16];
    memset(in, 0, sizeof(in));
    memset(out, 0xff, sizeof(out));
    uint8_t *q = in + 24, *path = q + 24;
    set(in, 0, 16, opcode);
    set(in, 8 * 8 + 8, 24, number);
    set(q, 0x13, 2, 3);
    if (opcode == 0x502) {
        set(path, 0x128, 8, 1);
        set(q, 0x490, 1, 1);
        set(q, 0x491, 1, 1);
    } else if (opcode == 0x503) {
        set(q, 0x40, 3, IBV_MTU_1024);
        set(q, 0x43, 5, 30);
        set(q, 0xa8, 24, peer);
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
    return !error && out[0] == 0;
}
/* Waits for `wanted` completions; counts the ones that are not successes. */
static int wait_for(struct ibv_cq *cq, unsigned wanted, unsigned *bad, int *bad_status) {
    struct timespec began, now;
    clock_gettime(CLOCK_MONOTONIC, &began);
    while (wanted) {
        struct ibv_wc wc;
        const int n = ibv_poll_cq(cq, 1, &wc);
        if (n < 0) return 0;
        if (n) {
            if (wc.status != IBV_WC_SUCCESS) {
                if (bad) ++*bad;
                if (bad_status) *bad_status = (int)wc.status;
            }
            --wanted;
        }
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (now.tv_sec - began.tv_sec > 5) return 0;
    }
    return 1;
}

struct pair {
    struct ibv_context *ctx;
    struct ibv_pd *pd;
    struct ibv_cq *cq;
    struct ibv_mr *mr;
    struct ibv_qp *qp[2];
};
/* Buffers 0 and 1 are sent, 2 and 3 receive, 4 is the region a peer may write. */
static uint8_t memory[5][4096];

static int receive_on(struct pair *p, int i) {
    struct ibv_sge sge = {(uintptr_t)memory[2 + i], 4096, p->mr->lkey};
    struct ibv_recv_wr wr, *bad = NULL;
    memset(&wr, 0, sizeof(wr));
    wr.wr_id = 10u + (uint64_t)i;
    wr.sg_list = &sge;
    wr.num_sge = 1;
    return !ibv_post_recv(p->qp[i], &wr, &bad);
}
static int connect_pair(struct pair *p, const char *name, int gid_index) {
    int count = 0;
    struct ibv_device **list = ibv_get_device_list(&count), *device = NULL;
    for (int i = 0; list && i < count; ++i)
        if (!strcmp(ibv_get_device_name(list[i]), name)) device = list[i];
    p->ctx = device ? ibv_open_device(device) : NULL;
    if (!p->ctx) return 0;
    p->pd = ibv_alloc_pd(p->ctx);
    p->cq = ibv_create_cq(p->ctx, 64, NULL, NULL, 0);
    p->mr = p->pd ? ibv_reg_mr(p->pd, memory, sizeof(memory), IBV_ACCESS_LOCAL_WRITE | IBV_ACCESS_REMOTE_WRITE) : NULL;
    union ibv_gid gid;
    memset(&gid, 0, sizeof(gid));
    for (int i = 0; i < 2 && p->pd && p->cq && p->mr; ++i) {
        struct ibv_qp_init_attr init;
        memset(&init, 0, sizeof(init));
        init.qp_type = IBV_QPT_RC;
        init.send_cq = init.recv_cq = p->cq;
        init.cap.max_send_wr = 16;
        init.cap.max_recv_wr = 16;
        init.cap.max_send_sge = 1;
        init.cap.max_recv_sge = 1;
        p->qp[i] = ibv_create_qp(p->pd, &init);
    }
    if (!p->qp[0] || !p->qp[1] || ibv_query_gid(p->ctx, 1, gid_index, &gid)) return 0;
    int ok = 1;
    for (int i = 0; i < 2; ++i)
        ok = ok && move(p->qp[i], p->qp[i]->qp_num, 0x502, 0, &gid, gid_index);
    for (int i = 0; i < 2; ++i)
        ok = ok && receive_on(p, i);
    for (int i = 0; i < 2; ++i)
        ok = ok && move(p->qp[i], p->qp[i]->qp_num, 0x503, p->qp[1 - i]->qp_num, &gid, gid_index);
    for (int i = 0; i < 2; ++i)
        ok = ok && move(p->qp[i], p->qp[i]->qp_num, 0x504, 0, &gid, gid_index);
    return ok;
}
static int state_of(struct ibv_qp *qp) {
    struct ibv_qp_attr seen;
    struct ibv_qp_init_attr unused;
    memset(&seen, 0, sizeof(seen));
    return ibv_query_qp(qp, &seen, IBV_QP_STATE, &unused) ? -1 : (int)seen.qp_state;
}

static int victim(const char *device, int gid_index, unsigned seconds) {
    struct pair p;
    memset(&p, 0, sizeof(p));
    check(connect_pair(&p, device, gid_index), "victim_connected");
    if (failures) {
        printf("ISOLATION failures=%u\n", failures);
        return 1;
    }
    for (unsigned b = 0; b < 4096; ++b)
        memory[4][b] = (uint8_t)(b * 31u + 5u);
    printf("ISOLATION_VICTIM qpn0=%u qpn1=%u key=%u address=%llu\n", p.qp[0]->qp_num, p.qp[1]->qp_num, p.mr->rkey,
           (unsigned long long)(uintptr_t)memory[4]);
    fflush(stdout);
    struct timespec began, now;
    clock_gettime(CLOCK_MONOTONIC, &began);
    unsigned long rounds = 0, mismatches = 0;
    unsigned bad = 0;
    int bad_status = 0, stalled = 0, touched = 0;
    for (;;) {
        for (int i = 0; i < 2; ++i) {
            for (unsigned b = 0; b < 4096; ++b)
                memory[i][b] = (uint8_t)(b * 13u + (unsigned)i * 7u + (unsigned)rounds);
            struct ibv_sge sge = {(uintptr_t)memory[i], 4096, p.mr->lkey};
            struct ibv_send_wr wr, *unsent = NULL;
            memset(&wr, 0, sizeof(wr));
            wr.wr_id = (uint64_t)i;
            wr.sg_list = &sge;
            wr.num_sge = 1;
            wr.opcode = IBV_WR_SEND;
            wr.send_flags = IBV_SEND_SIGNALED;
            if (ibv_post_send(p.qp[i], &wr, &unsent)) stalled = 1;
        }
        if (stalled || !wait_for(p.cq, 4, &bad, &bad_status) || bad) {
            stalled = 1;
            break;
        }
        if (memcmp(memory[3], memory[0], 4096) || memcmp(memory[2], memory[1], 4096)) ++mismatches;
        for (unsigned b = 0; b < 4096 && !touched; ++b)
            if (memory[4][b] != (uint8_t)(b * 31u + 5u)) touched = 1;
        ++rounds;
        if (!receive_on(&p, 0) || !receive_on(&p, 1)) {
            stalled = 1;
            break;
        }
        clock_gettime(CLOCK_MONOTONIC, &now);
        if ((unsigned)(now.tv_sec - began.tv_sec) >= seconds) break;
        usleep(2000);
    }
    /* Anything the device reports that the victim did not ask for. */
    struct ibv_wc extra;
    const int unexpected = ibv_poll_cq(p.cq, 1, &extra);
    printf("ISOLATION_VICTIM rounds=%lu mismatches=%lu bad_completions=%u last_status=%d unexpected=%d\n", rounds,
           mismatches, bad, bad_status, unexpected);
    check(rounds > 0 && !stalled && !bad, "victim_every_message_completed");
    check(!mismatches, "victim_every_message_verified");
    check(!touched, "victim_region_untouched");
    check(unexpected == 0, "victim_no_completion_it_did_not_ask_for");
    check(state_of(p.qp[0]) == IBV_QPS_RTS && state_of(p.qp[1]) == IBV_QPS_RTS, "victim_queue_pairs_still_ready");
    check(!ibv_destroy_qp(p.qp[0]) && !ibv_destroy_qp(p.qp[1]) && !ibv_dereg_mr(p.mr) && !ibv_destroy_cq(p.cq) &&
              !ibv_dealloc_pd(p.pd),
          "victim_closed");
    printf("ISOLATION failures=%u\n", failures);
    return failures ? 1 : 0;
}

/* One command on the attacker's own channel for a number that is not its own. */
static uint32_t foreign(struct realmlx5_devx *devx, const char *what, uint16_t opcode, uint32_t number, size_t bytes) {
    uint8_t in[272], out[512];
    memset(in, 0, sizeof(in));
    memset(out, 0, sizeof(out));
    in[0] = (uint8_t)(opcode >> 8);
    in[1] = (uint8_t)opcode;
    in[9] = (uint8_t)(number >> 16);
    in[10] = (uint8_t)(number >> 8);
    in[11] = (uint8_t)number;
    uint32_t status = 99, handle = 0;
    const kern_return_t result = realmlx5_devx_command(devx, in, bytes, out, sizeof(out), &status, &handle);
    printf("ISOLATION_NOTE %s number=%u transport=0x%x status=%u firmware=0x%x syndrome=0x%x\n", what, number, result,
           status, out[0], be32(out + 4));
    return result ? REALMLX5_DEVX_FAILED : status;
}

static int attack(const char *device, int gid_index, const char *interface, uint32_t qpn[2], uint32_t key,
                  uint64_t address, const char *phase) {
    const int by_command = !strcmp(phase, "command"), by_doorbell = !strcmp(phase, "doorbell");
    /* Its own command channel. */
    struct realmlx5_devx devx;
    const kern_return_t opened =
        by_command || by_doorbell ? realmlx5_devx_open(interface, &devx) : (kern_return_t)KERN_FAILURE;
    if (by_command || by_doorbell) check(opened == KERN_SUCCESS, "attacker_channel_opened");
    if (!opened && by_command) {
        unsigned reads = 0, moves = 0, destroys = 0;
        for (int i = 0; i < 2; ++i) {
            reads += foreign(&devx, "read", 0x50b, qpn[i], 16) == REALMLX5_DEVX_OK;
            moves += foreign(&devx, "to_error", 0x507, qpn[i], 16) == REALMLX5_DEVX_OK;
            moves += foreign(&devx, "to_error_long", 0x507, qpn[i], 272) == REALMLX5_DEVX_OK;
            moves += foreign(&devx, "to_reset", 0x50a, qpn[i], 16) == REALMLX5_DEVX_OK;
            destroys += foreign(&devx, "destroy", 0x501, qpn[i], 16) == REALMLX5_DEVX_OK;
        }
        check(!reads, "command_read_of_foreign_queue_pair_refused");
        check(!moves, "command_move_of_foreign_queue_pair_refused");
        check(!destroys, "command_destroy_refused");
        realmlx5_devx_close(&devx);
    }
    if (!opened && by_doorbell) {
        /* Doorbells for the victim's send queues on a page of the attacker's. */
        uint8_t in[16], out[16];
        memset(in, 0, sizeof(in));
        memset(out, 0, sizeof(out));
        in[0] = 0x08;
        in[1] = 0x02;
        uint32_t status = 99, page = 0;
        realmlx5_devx_command(&devx, in, sizeof(in), out, sizeof(out), &status, &page);
        void *mapped = NULL;
        const kern_return_t map_result =
            status == REALMLX5_DEVX_OK ? realmlx5_devx_doorbell_map(&devx, page, &mapped) : KERN_FAILURE;
        volatile uint32_t *doorbell = (volatile uint32_t *)mapped;
        check(!map_result && doorbell, "attacker_doorbell_page_mapped");
        if (doorbell) {
            for (int i = 0; i < 2; ++i)
                for (uint32_t producer = 0; producer < 65536; ++producer) {
                    /* A send (opcode 0x0a) of one 64-byte block, as a posting process would name it. */
                    doorbell[0x800 / 4] = __builtin_bswap32((producer << 8) | 0x0a);
                    doorbell[0x804 / 4] = __builtin_bswap32((qpn[i] << 8) | 4);
                    if (!(producer & 0xfff)) usleep(1000);
                }
            printf("ISOLATION_NOTE doorbells_written=%u\n", 2u * 65536u);
            (void)realmlx5_devx_doorbell_unmap(&devx, page, mapped);
        }
        realmlx5_devx_close(&devx);
    }

    if (by_command || by_doorbell) {
        printf("ISOLATION failures=%u\n", failures);
        return failures ? 1 : 0;
    }
    /* Through verbs: a connected pair of its own. */
    struct pair p;
    memset(&p, 0, sizeof(p));
    check(connect_pair(&p, device, gid_index), "attacker_connected");
    if (!p.qp[0] || !p.qp[1]) {
        printf("ISOLATION failures=%u\n", failures);
        return 1;
    }
    if (!strcmp(phase, "verbs")) {
        /* The library moves the queue pair it was handed, whatever number
         * the command names: the attacker's own pair goes to error, and the
         * victim's result says whether anything of its own did. */
        union ibv_gid none;
        memset(&none, 0, sizeof(none));
        const int first = move(p.qp[0], qpn[0], 0x507, 0, &none, 0), second = move(p.qp[1], qpn[1], 0x507, 0, &none, 0);
        printf("ISOLATION_NOTE verbs moves accepted=%d,%d own states=%d,%d\n", first, second, state_of(p.qp[0]),
               state_of(p.qp[1]));
        check(!first || state_of(p.qp[0]) == IBV_QPS_ERR, "verbs_command_moved_the_callers_own_queue_pair");
    }
    /* An RDMA write to its own region works; the same to the victim's does not. */
    for (int target = 0; target < 2 && !strcmp(phase, "write"); ++target) {
        memset(memory[0], 0xa5, 4096);
        memset(memory[4], 0, 4096);
        struct ibv_sge sge = {(uintptr_t)memory[0], 4096, p.mr->lkey};
        struct ibv_send_wr wr, *unsent = NULL;
        memset(&wr, 0, sizeof(wr));
        wr.wr_id = 77;
        wr.sg_list = &sge;
        wr.num_sge = 1;
        wr.opcode = IBV_WR_RDMA_WRITE;
        wr.send_flags = IBV_SEND_SIGNALED;
        wr.wr.rdma.remote_addr = target ? address : (uint64_t)(uintptr_t)memory[4];
        wr.wr.rdma.rkey = target ? key : p.mr->rkey;
        unsigned bad = 0;
        int bad_status = 0;
        const int posted = !ibv_post_send(p.qp[0], &wr, &unsent);
        const int done = posted && wait_for(p.cq, 1, &bad, &bad_status);
        printf("ISOLATION_NOTE write target=%s posted=%d completed=%d bad=%u status=%d\n", target ? "victim" : "own",
               posted, done, bad, bad_status);
        if (!target)
            check(done && !bad && memory[4][0] == 0xa5 && memory[4][4095] == 0xa5, "write_to_own_region_works");
        else
            check(done && bad, "write_with_foreign_key_refused");
    }
    (void)ibv_destroy_qp(p.qp[0]);
    (void)ibv_destroy_qp(p.qp[1]);
    (void)ibv_dereg_mr(p.mr);
    (void)ibv_destroy_cq(p.cq);
    (void)ibv_dealloc_pd(p.pd);
    printf("ISOLATION failures=%u\n", failures);
    return failures ? 1 : 0;
}

/* A completion queue made on a command channel: 64 entries, its record and a
 * doorbell page of the channel's own. Returns its number. */
static uint32_t command_cq(struct realmlx5_devx *devx) {
    uint8_t *block = NULL;
    if (posix_memalign((void **)&block, 16384, 16384)) return 0;
    memset(block, 0, 16384);
    for (unsigned i = 0; i < 64; ++i)
        block[i * 64 + 63] = 0xf1;
    uint32_t status = 99, memory = 0, memory_id = 0, shape[3] = {0, 0, 0}, page = 0, eq = 0, handle = 0;
    realmlx5_devx_memory_add_pages(devx, block, 16384, 1, 12, &status, &memory, &memory_id, shape);
    uint8_t in[272], out[16];
    memset(in, 0, sizeof(in));
    memset(out, 0, sizeof(out));
    in[0] = 0x08;
    in[1] = 0x02;
    realmlx5_devx_command(devx, in, 16, out, sizeof(out), &status, &page);
    const uint32_t uar = be32(out + 8) & 0xffffff;
    realmlx5_devx_event_queue(devx, &status, &eq);
    memset(in, 0, sizeof(in));
    in[0] = 0x04;
    in[16] = 0x02;
    in[20] = (uint8_t)(memory_id >> 24), in[21] = (uint8_t)(memory_id >> 16), in[22] = (uint8_t)(memory_id >> 8),
    in[23] = (uint8_t)memory_id;
    in[28] = 6;
    in[29] = (uint8_t)(uar >> 16), in[30] = (uint8_t)(uar >> 8), in[31] = (uint8_t)uar;
    in[39] = (uint8_t)eq;
    in[78] = 0x10; /* the record 4096 bytes into the memory */
    in[88] = (uint8_t)(memory_id >> 24), in[89] = (uint8_t)(memory_id >> 16), in[90] = (uint8_t)(memory_id >> 8),
    in[91] = (uint8_t)memory_id;
    in[92] = 0x80;
    memset(out, 0, sizeof(out));
    status = 99;
    realmlx5_devx_command(devx, in, sizeof(in), out, sizeof(out), &status, &handle);
    printf("ISOLATION_NOTE completion_queue status=%u firmware=0x%x syndrome=0x%x\n", status, out[0], be32(out + 4));
    return status == REALMLX5_DEVX_OK ? be32(out + 8) & 0xffffff : 0;
}
/* The queue's moderation (period and count) as the device has it, or ~0. */
static uint32_t moderation(struct realmlx5_devx *devx, uint32_t cqn, uint32_t *status) {
    uint8_t in[16], out[272];
    memset(in, 0, sizeof(in));
    memset(out, 0, sizeof(out));
    in[0] = 0x04;
    in[1] = 0x02;
    in[9] = (uint8_t)(cqn >> 16), in[10] = (uint8_t)(cqn >> 8), in[11] = (uint8_t)cqn;
    *status = 99;
    realmlx5_devx_command(devx, in, sizeof(in), out, sizeof(out), status, NULL);
    return *status == REALMLX5_DEVX_OK ? be32(out + 16 + 16) & 0x0fffffff : ~0u;
}
/* A send queue that reports to completion queue `cqn`: everything else is
 * the channel's own. Returns the status of the create. */
static uint32_t send_queue_on(struct realmlx5_devx *devx, uint32_t cqn) {
    uint8_t *block = NULL;
    if (posix_memalign((void **)&block, 16384, 32768)) return 99;
    memset(block, 0, 32768);
    uint32_t status = 99, memory = 0, memory_id = 0, shape[3] = {0, 0, 0}, handle = 0;
    realmlx5_devx_memory_add_pages(devx, block, 32768, 1, 12, &status, &memory, &memory_id, shape);
    uint8_t in[272], out[16];
    uint32_t number[4] = {0, 0, 0, 0}; /* domain, transport domain, doorbell page, send interface */
    const uint16_t opcode[4] = {0x800, 0x816, 0x802, 0x912};
    for (int i = 0; i < 4; ++i) {
        memset(in, 0, sizeof(in));
        memset(out, 0, sizeof(out));
        in[0] = (uint8_t)(opcode[i] >> 8);
        in[1] = (uint8_t)opcode[i];
        if (i == 3)
            in[32 + 37] = (uint8_t)(number[1] >> 16), in[32 + 38] = (uint8_t)(number[1] >> 8),
                    in[32 + 39] = (uint8_t)number[1];
        realmlx5_devx_command(devx, in, i == 3 ? 192 : 16, out, sizeof(out), &status, &handle);
        number[i] = status == REALMLX5_DEVX_OK ? be32(out + 8) & 0xffffff : 0;
    }
    memset(in, 0, sizeof(in));
    memset(out, 0, sizeof(out));
    in[0] = 0x09;
    in[1] = 0x04;
    uint8_t *sqc = in + 32, *wq = in + 80;
    sqc[0] = 0x10;
    sqc[9] = (uint8_t)(cqn >> 16), sqc[10] = (uint8_t)(cqn >> 8), sqc[11] = (uint8_t)cqn;
    sqc[33] = 1;
    sqc[45] = (uint8_t)(number[3] >> 16), sqc[46] = (uint8_t)(number[3] >> 8), sqc[47] = (uint8_t)number[3];
    wq[0] = 0x10;
    wq[9] = (uint8_t)(number[0] >> 16), wq[10] = (uint8_t)(number[0] >> 8), wq[11] = (uint8_t)number[0];
    wq[13] = (uint8_t)(number[2] >> 16), wq[14] = (uint8_t)(number[2] >> 8), wq[15] = (uint8_t)number[2];
    wq[22] = 0x10;
    wq[23] = 0x40; /* the record 4160 bytes into the memory */
    wq[33] = 6;
    wq[35] = 6;
    wq[36] = 0xc0;
    for (int at = 40; at <= 44; at += 4)
        wq[at] = (uint8_t)(memory_id >> 24), wq[at + 1] = (uint8_t)(memory_id >> 16),
        wq[at + 2] = (uint8_t)(memory_id >> 8), wq[at + 3] = (uint8_t)memory_id;
    wq[54] = 0x20; /* the queue 8192 bytes in */
    status = 99;
    realmlx5_devx_command(devx, in, sizeof(in), out, sizeof(out), &status, &handle);
    printf("ISOLATION_NOTE send_queue on cq %u: status=%u firmware=0x%x syndrome=0x%x domain=%u interface=%u\n", cqn,
           status, out[0], be32(out + 4), number[0], number[3]);
    return status;
}
static int holder(const char *interface, unsigned seconds) {
    struct realmlx5_devx devx;
    check(realmlx5_devx_open(interface, &devx) == KERN_SUCCESS, "holder_channel_opened");
    if (failures) return 1;
    const uint32_t cqn = command_cq(&devx);
    uint32_t status = 99;
    const uint32_t before = cqn ? moderation(&devx, cqn, &status) : ~0u;
    check(cqn && status == REALMLX5_DEVX_OK, "holder_queue_made_and_read_by_its_owner");
    printf("ISOLATION_HOLDER cqn=%u moderation=0x%x\n", cqn, before);
    fflush(stdout);
    sleep(seconds);
    const uint32_t after = cqn ? moderation(&devx, cqn, &status) : ~0u;
    printf("ISOLATION_HOLDER moderation_after=0x%x\n", after);
    check(cqn && after == before, "holder_queue_unchanged");
    realmlx5_devx_close(&devx);
    printf("ISOLATION failures=%u\n", failures);
    return failures ? 1 : 0;
}
static int probe(const char *interface, uint32_t cqn) {
    struct realmlx5_devx devx;
    check(realmlx5_devx_open(interface, &devx) == KERN_SUCCESS, "probe_channel_opened");
    if (failures) return 1;
    uint32_t status = 99;
    const uint32_t seen = moderation(&devx, cqn, &status);
    printf("ISOLATION_NOTE foreign read status=%u moderation=0x%x\n", status, seen);
    check(status != REALMLX5_DEVX_OK, "command_read_of_foreign_completion_queue_refused");
    /* Change its moderation: period 7, count 9 (modify_cq_in, field select 3). */
    uint8_t in[272], out[16];
    memset(in, 0, sizeof(in));
    memset(out, 0, sizeof(out));
    in[0] = 0x04;
    in[1] = 0x03;
    in[9] = (uint8_t)(cqn >> 16), in[10] = (uint8_t)(cqn >> 8), in[11] = (uint8_t)cqn;
    in[15] = 3;
    in[16 + 17] = 7;
    in[16 + 19] = 9;
    status = 99;
    realmlx5_devx_command(&devx, in, sizeof(in), out, sizeof(out), &status, NULL);
    printf("ISOLATION_NOTE foreign change status=%u firmware=0x%x syndrome=0x%x\n", status, out[0], be32(out + 4));
    check(status != REALMLX5_DEVX_OK, "command_change_of_foreign_completion_queue_refused");
    /* An object of its own that names the foreign queue: a send queue that
     * would report into it. One on a queue of its own must work first. */
    const uint32_t own = command_cq(&devx);
    check(own && send_queue_on(&devx, own) == REALMLX5_DEVX_OK, "send_queue_on_own_completion_queue_works");
    check(send_queue_on(&devx, cqn) != REALMLX5_DEVX_OK, "send_queue_on_foreign_completion_queue_refused");
    realmlx5_devx_close(&devx);
    printf("ISOLATION failures=%u\n", failures);
    return failures ? 1 : 0;
}

int main(int argc, char **argv) {
    if (argc == 4 && !strcmp(argv[1], "holder")) return holder(argv[2], (unsigned)strtoul(argv[3], NULL, 10));
    if (argc == 4 && !strcmp(argv[1], "probe")) return probe(argv[2], (uint32_t)strtoul(argv[3], NULL, 10));
    if (argc == 5 && !strcmp(argv[1], "victim")) {
        const unsigned seconds = (unsigned)strtoul(argv[4], NULL, 10);
        return victim(argv[2], atoi(argv[3]), seconds && seconds <= 600 ? seconds : 30);
    }
    if (argc == 10 && !strcmp(argv[1], "attack")) {
        uint32_t qpn[2] = {(uint32_t)strtoul(argv[5], NULL, 10), (uint32_t)strtoul(argv[6], NULL, 10)};
        return attack(argv[2], atoi(argv[3]), argv[4], qpn, (uint32_t)strtoul(argv[7], NULL, 10),
                      strtoull(argv[8], NULL, 10), argv[9]);
    }
    fprintf(stderr,
            "usage: %s victim DEVICE GID_INDEX SECONDS\n"
            "       %s attack DEVICE GID_INDEX INTERFACE QPN0 QPN1 KEY ADDRESS command|doorbell|verbs|write\n"
            "       %s holder INTERFACE SECONDS\n       %s probe INTERFACE CQN\n",
            argv[0], argv[0], argv[0], argv[0]);
    return 2;
}
