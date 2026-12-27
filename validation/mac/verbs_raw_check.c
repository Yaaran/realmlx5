/* SPDX-License-Identifier: Apache-2.0 */
/* A queue pair driven the way an mlx5 "direct verbs" program drives it: the
 * queues come from mlx5dv_init_obj, and this program writes the receive
 * entries, the send requests and the doorbells itself and reads completions
 * straight from the completion queue's buffer. One RC queue pair on a shared
 * receive queue, as UCX's rc_mlx5 has; then a DC initiator and a DC target
 * on the same queues, as its dc_mlx5 has (RAW_NO_DC=1 leaves those out).
 * Both sides run this program and each sends, receives, writes into the
 * other's memory and checks every byte.
 *
 * On Linux it builds against rdma-core's own libmlx5, so the two sides check
 * each other:
 *   gcc -std=gnu11 -O2 -Wall -Wextra verbs_raw_check.c -libverbs -lmlx5 -o verbs-raw-check
 *   peer:  verbs-raw-check --peer DEVICE GID_INDEX [PORT]
 *   other: verbs-raw-check DEVICE GID_INDEX PEER_IP [PORT] */
#ifdef __APPLE__
#include "../../driver/abi/apple_verbs_dv.h"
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
#include <unistd.h>
#include <fcntl.h>
#include <time.h>
#ifndef __APPLE__
#include <poll.h>
#endif

#define SLOT 8192u
#define RECEIVES 255u /* asked for; the queue is 256 entries */
#define MESSAGES 6u
#define ROUNDS 200u /* enough to wrap the send queue and the completion queue */
#define BLOCK 3000u
static const uint32_t sizes[MESSAGES] = {1, 48, 49, 1000, 4096, 8192};
#define SEND_AREA (300u * SLOT)
#define WRITE_FROM (310u * SLOT)
#define WRITTEN (320u * SLOT)
#define BYTES (330u * SLOT)

static unsigned failures;
static void check(int success, const char *name) {
    printf("%s %s\n", success ? "PASS" : "FAIL", name);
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
static void be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}
static void be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}
static void be64(uint8_t *p, uint64_t v) {
    be32(p, (uint32_t)(v >> 32));
    be32(p + 4, (uint32_t)v);
}
static uint32_t rd32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

struct side {
    struct ibv_context *context;
    struct ibv_pd *pd;
    struct ibv_mr *mr;
    struct ibv_cq *cq;
    struct ibv_srq *srq;
    struct ibv_qp *qp;
    struct ibv_comp_channel *channel;
    unsigned events;
    int devx;           /* RAW_DEVX=1 */
    int ignore_overrun; /* RAW_OI=1: as UCX, the consumer record is never written */
    void *bell;         /* the doorbell register, which alternates as UCX's does */
    uint8_t *memory;
    union ibv_gid gid;
    unsigned gid_index;
    struct mlx5dv_cq dcq;
    struct mlx5dv_srq dsrq;
    struct mlx5dv_qp dqp;
    uint32_t consumer, send_blocks, receives_posted, received;
    uint32_t peer_qpn, peer_rkey;
    uint64_t peer_address;
    union ibv_gid peer_gid;
    /* DC: a target on the same receive queue, an initiator, the way there. */
    int dc;
    struct ibv_qp *target, *initiator;
    struct ibv_ah *ah;
    struct mlx5dv_qp dinitiator;
    uint32_t initiator_blocks, peer_target;
    uint64_t key, peer_key;
    uint8_t av[48];
};
static struct ibv_qp *make_dc(struct side *s, int target) {
    struct ibv_qp_init_attr_ex attr;
    struct mlx5dv_qp_init_attr dv;
    memset(&attr, 0, sizeof(attr));
    memset(&dv, 0, sizeof(dv));
    attr.qp_type = IBV_QPT_DRIVER;
    attr.comp_mask = IBV_QP_INIT_ATTR_PD;
    attr.pd = s->pd;
    attr.send_cq = attr.recv_cq = s->cq;
    dv.comp_mask = MLX5DV_QP_INIT_ATTR_MASK_DC;
    if (target) {
        attr.srq = s->srq;
        dv.dc_init_attr.dc_type = MLX5DV_DCTYPE_DCT;
        dv.dc_init_attr.dct_access_key = s->key;
    } else {
        attr.cap.max_send_wr = 64;
        attr.cap.max_send_sge = 2;
        attr.cap.max_inline_data = 64;
        dv.dc_init_attr.dc_type = MLX5DV_DCTYPE_DCI;
    }
    return mlx5dv_create_qp(s->context, &attr, &dv);
}
/* Move the side's DC target to initialized and then ready to receive. */
static int ready_dc(struct side *s) {
    struct ibv_qp_attr a;
    memset(&a, 0, sizeof(a));
    a.qp_state = IBV_QPS_INIT;
    a.port_num = 1;
    a.qp_access_flags = IBV_ACCESS_REMOTE_READ | IBV_ACCESS_REMOTE_WRITE;
    if (ibv_modify_qp(s->target, &a, IBV_QP_STATE | IBV_QP_PKEY_INDEX | IBV_QP_PORT | IBV_QP_ACCESS_FLAGS)) return 0;
    memset(&a, 0, sizeof(a));
    a.qp_state = IBV_QPS_RTR;
    a.path_mtu = IBV_MTU_1024;
    a.min_rnr_timer = 12;
    a.ah_attr.is_global = 1;
    a.ah_attr.port_num = 1;
    a.ah_attr.grh.sgid_index = (uint8_t)s->gid_index;
    a.ah_attr.grh.hop_limit = 64;
    if (ibv_modify_qp(s->target, &a, IBV_QP_STATE | IBV_QP_PATH_MTU | IBV_QP_MIN_RNR_TIMER | IBV_QP_AV) ||
        !s->target->qp_num)
        return 0;
    memset(&a, 0, sizeof(a));
    a.qp_state = IBV_QPS_INIT;
    a.port_num = 1;
    if (ibv_modify_qp(s->initiator, &a, IBV_QP_STATE | IBV_QP_PKEY_INDEX | IBV_QP_PORT)) return 0;
    memset(&a, 0, sizeof(a));
    a.qp_state = IBV_QPS_RTR;
    a.path_mtu = IBV_MTU_1024;
    a.ah_attr.is_global = 1;
    a.ah_attr.port_num = 1;
    a.ah_attr.grh.sgid_index = (uint8_t)s->gid_index;
    a.ah_attr.grh.hop_limit = 64;
    if (ibv_modify_qp(s->initiator, &a, IBV_QP_STATE | IBV_QP_PATH_MTU | IBV_QP_AV)) return 0;
    memset(&a, 0, sizeof(a));
    a.qp_state = IBV_QPS_RTS;
    a.timeout = 14;
    a.retry_cnt = 7;
    a.rnr_retry = 7;
    a.sq_psn = 0x4321;
    a.max_rd_atomic = 1;
    return !ibv_modify_qp(s->initiator, &a,
                          IBV_QP_STATE | IBV_QP_TIMEOUT | IBV_QP_RETRY_CNT | IBV_QP_RNR_RETRY | IBV_QP_SQ_PSN |
                              IBV_QP_MAX_QP_RD_ATOMIC);
}

#ifdef __APPLE__
/* A command the program builds itself may name what verbs made in the same
 * context: a queue pair created with DevX on the verbs domain and the verbs
 * completion queue. Field places: the device's interface (mlx5_ifc.h). */
static void put_bits(uint8_t *base, unsigned bit, unsigned width, uint64_t value) {
    for (unsigned i = 0; i < width; ++i) {
        const unsigned at = bit + width - 1 - i;
        if ((value >> i) & 1)
            base[at / 8] |= (uint8_t)(0x80u >> (at % 8));
        else
            base[at / 8] &= (uint8_t)~(0x80u >> (at % 8));
    }
}
/* The DevX calls UCX makes at start-up, each checked on the card: the
 * event queue number, a general command, a register page, registered
 * memory, an event channel with a subscription, and an object created,
 * queried and destroyed. */
static void devx_checks(struct side *s) {
    struct mlx5dv_pd pd;
    struct mlx5dv_obj obj;
    memset(&obj, 0, sizeof(obj));
    memset(&pd, 0, sizeof(pd));
    obj.pd.in = s->pd;
    obj.pd.out = &pd;
    check(!mlx5dv_init_obj(&obj, MLX5DV_OBJ_PD) && pd.pdn, "DevX: the domain's number is known");
    uint32_t eqn = 0;
    check(!mlx5dv_devx_query_eqn(s->context, 0, &eqn) && eqn, "DevX: the event queue is named");
    uint8_t cap_in[16] = {0x01, 0x00}, cap_out[16 + 4096];
    memset(cap_out, 0, sizeof(cap_out));
    check(!mlx5dv_devx_general_cmd(s->context, cap_in, sizeof(cap_in), cap_out, sizeof(cap_out)),
          "DevX: the device's limits are read");
    struct mlx5dv_devx_uar *uar = mlx5dv_devx_alloc_uar(s->context, 0);
    check(uar && uar->reg_addr && uar->page_id, "DevX: a doorbell page");
    void *memory = NULL;
    if (posix_memalign(&memory, 16384, 16384)) memory = NULL;
    if (memory) memset(memory, 0, 16384);
    struct mlx5dv_devx_umem *umem =
        memory ? mlx5dv_devx_umem_reg(s->context, memory, 16384, IBV_ACCESS_LOCAL_WRITE) : NULL;
    check(umem && umem->umem_id, "DevX: memory for a queue");
    struct mlx5dv_devx_event_channel *channel = mlx5dv_devx_create_event_channel(s->context, 0);
    check(channel && channel->fd >= 0, "DevX: an event channel");
    struct mlx5dv_devx_obj *qp = NULL;
    uint32_t qpn = 0;
    if (uar && umem) {
        uint8_t in[272], out[16];
        memset(in, 0, sizeof(in));
        memset(out, 0, sizeof(out));
        in[0] = 0x05;
        in[1] = 0x00; /* CREATE_QP */
        uint8_t *qpc = in + 24;
        put_bits(qpc, 0x13, 2, 3); /* path migration state: migrated */
        put_bits(qpc, 0x28, 24, pd.pdn);
        put_bits(qpc, 0x43, 5, 30); /* largest message */
        put_bits(qpc, 0x51, 4, 4);  /* 16 send entries */
        put_bits(qpc, 0x68, 24, uar->page_id);
        put_bits(qpc, 0x3e8, 24, s->dcq.cqn);
        put_bits(qpc, 0x4e8, 24, s->dcq.cqn);
        put_bits(qpc, 0x500, 64, 8192); /* doorbell record: its place in the memory */
        put_bits(qpc, 0x565, 3, 3);     /* no receive queue */
        put_bits(qpc, 0x683, 1, 1);
        put_bits(qpc, 0x720, 32, umem->umem_id);
        put_bits(in, 256 * 8, 64, 0);
        put_bits(in, 264 * 8, 32, umem->umem_id);
        in[268] = 0x80;
        qp = mlx5dv_devx_obj_create(s->context, in, sizeof(in), out, sizeof(out));
        qpn = ((uint32_t)out[9] << 16) | ((uint32_t)out[10] << 8) | out[11];
        if (!qp)
            printf("NOTE DevX create: errno %d status 0x%x syndrome 0x%02x%02x%02x%02x\n", errno, out[0], out[4],
                   out[5], out[6], out[7]);
    }
    check(qp && qpn, "DevX: a queue pair on the verbs domain and the verbs completion queue");
    if (qp && channel) {
        uint16_t event = 0x13;
        check(!mlx5dv_devx_subscribe_devx_event(channel, qp, sizeof(event), &event, 0x1234),
              "DevX: its events are asked for");
        struct mlx5dv_devx_async_event_hdr header;
        (void)fcntl(channel->fd, F_SETFL, O_NONBLOCK);
        check(mlx5dv_devx_get_event(channel, &header, sizeof(header)) < 0 && errno == EAGAIN, "DevX: no event waits");
    }
    if (qp) {
        uint8_t in[16] = {0x05, 0x0b}, out[16 + 256];
        memset(out, 0, sizeof(out)); /* QUERY_QP */
        in[9] = (uint8_t)(qpn >> 16);
        in[10] = (uint8_t)(qpn >> 8);
        in[11] = (uint8_t)qpn;
        check(!mlx5dv_devx_obj_query(qp, in, sizeof(in), out, sizeof(out)), "DevX: the queue pair is read");
        check(!mlx5dv_devx_obj_destroy(qp), "DevX: the queue pair is destroyed");
    }
    if (channel) mlx5dv_devx_destroy_event_channel(channel);
    if (umem) check(!mlx5dv_devx_umem_dereg(umem), "DevX: the memory is given back");
    if (uar) mlx5dv_devx_free_uar(uar);
    free(memory);
}
#endif
/* Open the device (for DevX when RAW_DEVX=1, as UCX does) and make what
 * one side needs, reading the queues' raw layout through mlx5dv_init_obj so
 * that the test can post and poll them itself. */
static int open_side(struct side *s, const char *device, unsigned gid_index) {
    int count = 0;
    struct ibv_device **list = ibv_get_device_list(&count), *found = NULL;
    for (int i = 0; list && i < count; ++i)
        if (!strcmp(ibv_get_device_name(list[i]), device)) found = list[i];
    if (!found) {
        fprintf(stderr, "no device %s\n", device);
        return 0;
    }
    check(mlx5dv_is_supported(found), "the device offers mlx5 direct verbs");
#ifdef __APPLE__
    /* RAW_DEVX=1: the context is opened for DevX, as UCX opens it. */
    if (getenv("RAW_DEVX") && *getenv("RAW_DEVX")) {
        struct mlx5dv_context_attr attr;
        memset(&attr, 0, sizeof(attr));
        attr.flags = MLX5DV_CONTEXT_FLAGS_DEVX;
        s->context = mlx5dv_open_device(found, &attr);
        s->devx = 1;
        check(s->context != NULL, "the device opens for DevX");
    }
#endif
    if (!s->devx) s->context = ibv_open_device(found);
    s->gid_index = gid_index;
    if (!s->context || ibv_query_gid(s->context, 1, (int)gid_index, &s->gid)) return 0;
    s->pd = ibv_alloc_pd(s->context);
    if (posix_memalign((void **)&s->memory, 16384, BYTES)) return 0;
    memset(s->memory, 0, BYTES);
    s->mr = s->pd ? ibv_reg_mr(s->pd, s->memory, BYTES,
                               IBV_ACCESS_LOCAL_WRITE | IBV_ACCESS_REMOTE_WRITE | IBV_ACCESS_REMOTE_READ)
                  : NULL;
    if (s->dc) {
        /* What UCX does when it opens the device, to learn whether DC works:
         * a target on a one-entry queue pair of queues, moved to ready. */
        struct ibv_cq *cq = ibv_create_cq(s->context, 1, NULL, NULL, 0);
        struct ibv_srq_init_attr small;
        memset(&small, 0, sizeof(small));
        small.attr.max_wr = 1;
        small.attr.max_sge = 1;
        struct ibv_srq *srq = ibv_create_srq(s->pd, &small);
        struct ibv_qp_init_attr_ex attr;
        struct mlx5dv_qp_init_attr dv;
        memset(&attr, 0, sizeof(attr));
        memset(&dv, 0, sizeof(dv));
        attr.qp_type = IBV_QPT_DRIVER;
        attr.comp_mask = IBV_QP_INIT_ATTR_PD;
        attr.pd = s->pd;
        attr.send_cq = attr.recv_cq = cq;
        attr.srq = srq;
        dv.comp_mask = MLX5DV_QP_INIT_ATTR_MASK_DC | MLX5DV_QP_INIT_ATTR_MASK_QP_CREATE_FLAGS;
        dv.create_flags = 1u << 3; /* no short receives in completions */
        dv.dc_init_attr.dc_type = MLX5DV_DCTYPE_DCT;
        dv.dc_init_attr.dct_access_key = 0x1ee7a330;
        struct ibv_qp *probe = cq && srq ? mlx5dv_create_qp(s->context, &attr, &dv) : NULL;
        int moved = 0;
        if (probe) {
            struct ibv_qp_attr a;
            memset(&a, 0, sizeof(a));
            a.qp_state = IBV_QPS_INIT;
            a.port_num = 1;
            a.qp_access_flags = IBV_ACCESS_REMOTE_WRITE | IBV_ACCESS_REMOTE_READ | IBV_ACCESS_REMOTE_ATOMIC;
            const int first =
                ibv_modify_qp(probe, &a, IBV_QP_STATE | IBV_QP_PKEY_INDEX | IBV_QP_PORT | IBV_QP_ACCESS_FLAGS);
            memset(&a, 0, sizeof(a));
            a.qp_state = IBV_QPS_RTR;
            a.path_mtu = IBV_MTU_256;
            a.min_rnr_timer = 1;
            a.ah_attr.is_global = 1;
            a.ah_attr.port_num = 1;
            a.ah_attr.grh.sgid_index = 0;
            a.ah_attr.grh.hop_limit = 1;
            const int second =
                first ? -1
                      : ibv_modify_qp(probe, &a, IBV_QP_STATE | IBV_QP_MIN_RNR_TIMER | IBV_QP_AV | IBV_QP_PATH_MTU);
            moved = !first && !second;
            if (!moved)
                printf("DC probe: to INIT %s, to ready %s\n", strerror(first), second < 0 ? "-" : strerror(second));
            ibv_destroy_qp(probe);
        } else
            printf("DC probe: %s: %s\n",
                   !cq    ? "completion queue"
                   : !srq ? "shared receive queue"
                          : "target",
                   strerror(errno));
        check(moved, "UCX's DC probe: a target on one-entry queues, source address 0, the smallest path size");
        if (srq) ibv_destroy_srq(srq);
        if (cq) ibv_destroy_cq(cq);
    }
    /* A verbs queue of a DevX context has no completion channel here. */
    s->channel = s->devx ? NULL : ibv_create_comp_channel(s->context);
    s->ignore_overrun = getenv("RAW_OI") && *getenv("RAW_OI");
    if (s->ignore_overrun) {
        struct ibv_cq_init_attr_ex cq_attr;
        struct mlx5dv_cq_init_attr dv_attr;
        memset(&cq_attr, 0, sizeof(cq_attr));
        memset(&dv_attr, 0, sizeof(dv_attr));
        cq_attr.cqe = 1023;
        cq_attr.channel = s->channel;
        cq_attr.comp_mask = IBV_CQ_INIT_ATTR_MASK_FLAGS;
        cq_attr.flags = IBV_CREATE_CQ_ATTR_IGNORE_OVERRUN;
        dv_attr.comp_mask = MLX5DV_CQ_INIT_ATTR_MASK_CQE_SIZE;
        dv_attr.cqe_size = 64;
        s->cq = (struct ibv_cq *)mlx5dv_create_cq(s->context, &cq_attr, &dv_attr);
        check(s->cq != NULL, "a completion queue that ignores overrun is made through mlx5dv_create_cq");
    } else
        s->cq = ibv_create_cq(s->context, 1023, NULL, s->channel, 0);
    if (!s->mr || !s->cq) return 0;
    struct mlx5dv_obj obj;
    memset(&obj, 0, sizeof(obj));
    obj.cq.in = s->cq;
    obj.cq.out = &s->dcq;
    const int cq_error = mlx5dv_init_obj(&obj, MLX5DV_OBJ_CQ);
    check(!cq_error && s->dcq.buf && s->dcq.dbrec && s->dcq.cqe_size == 64 && s->dcq.cqe_cnt >= 1024 &&
              !(s->dcq.cqe_cnt & (s->dcq.cqe_cnt - 1)) && s->dcq.cqn,
          "the completion queue is handed over: buffer, record, 64-byte entries, its number");
    if (cq_error) return 0;
    /* As UCX does: every entry is the hardware's until it writes one. */
    for (uint32_t i = 0; i < s->dcq.cqe_cnt; ++i) {
        uint8_t *e = (uint8_t *)s->dcq.buf + i * 64u;
        e[63] |= 0xf1u;
        e[62] = 0xff;
    }
    struct ibv_srq_init_attr srq_attr;
    memset(&srq_attr, 0, sizeof(srq_attr));
    srq_attr.attr.max_wr = RECEIVES;
    srq_attr.attr.max_sge = 1;
    s->srq = ibv_create_srq(s->pd, &srq_attr);
    if (!s->srq) return 0;
    memset(&obj, 0, sizeof(obj));
    obj.srq.in = s->srq;
    obj.srq.out = &s->dsrq;
    const int srq_error = mlx5dv_init_obj(&obj, MLX5DV_OBJ_SRQ);
    check(!srq_error && s->dsrq.buf && s->dsrq.dbrec && s->dsrq.stride == 32 && s->dsrq.head == 0 &&
              s->dsrq.tail == RECEIVES,
          "the shared receive queue is handed over: 32-byte entries, head 0, a power of two");
    if (srq_error || s->dsrq.stride != 32 || s->dsrq.tail != RECEIVES) return 0;
    struct ibv_qp_init_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.qp_type = IBV_QPT_RC;
    attr.send_cq = attr.recv_cq = s->cq;
    attr.srq = s->srq;
    attr.cap.max_send_wr = 64;
    attr.cap.max_send_sge = 2;
    attr.cap.max_inline_data = 64;
    s->qp = ibv_create_qp(s->pd, &attr);
    if (!s->qp) return 0;
    memset(&obj, 0, sizeof(obj));
    obj.qp.in = s->qp;
    obj.qp.out = &s->dqp;
    const int qp_error = mlx5dv_init_obj(&obj, MLX5DV_OBJ_QP);
    check(!qp_error && s->dqp.sq.buf && s->dqp.dbrec && s->dqp.sq.stride == 64 && s->dqp.sq.wqe_cnt >= 64 &&
              !(s->dqp.sq.wqe_cnt & (s->dqp.sq.wqe_cnt - 1)) && s->dqp.bf.reg &&
              (s->dqp.bf.size == 0 || s->dqp.bf.size == 256),
          "the queue pair is handed over: send queue of 64-byte blocks, records, the doorbell register");
    if (qp_error) return 0;
    /* The receive entries: a ring of links, each with its buffer; all but one
     * are the hardware's from the start. */
    const uint32_t entries = s->dsrq.tail + 1u;
    for (uint32_t i = 0; i < entries; ++i) {
        uint8_t *entry = (uint8_t *)s->dsrq.buf + i * 32u;
        memset(entry, 0, 32);
        be16(entry + 2, (uint16_t)((i + 1u) & s->dsrq.tail));
        be32(entry + 16, SLOT);
        be32(entry + 20, s->mr->lkey);
        be64(entry + 24, (uint64_t)(uintptr_t)(s->memory + i * SLOT));
    }
    s->receives_posted = entries - 1u;
    __atomic_store_n(s->dsrq.dbrec, htonl(s->receives_posted & 0xffffu), __ATOMIC_SEQ_CST);
    if (s->dc) {
        s->key = 0x1ee7a33000000000ull | (uint64_t)(uint32_t)getpid();
        s->target = make_dc(s, 1);
        s->initiator = make_dc(s, 0);
        check(s->target && s->initiator, "a DC target on the same queues and a DC initiator are made");
        if (!s->target || !s->initiator) {
            printf("DC: %s\n", strerror(errno));
            return 0;
        }
        memset(&obj, 0, sizeof(obj));
        obj.qp.in = s->initiator;
        obj.qp.out = &s->dinitiator;
        const int error = mlx5dv_init_obj(&obj, MLX5DV_OBJ_QP);
        check(!error && s->dinitiator.sq.buf && s->dinitiator.sq.stride == 64 && s->dinitiator.bf.reg,
              "the initiator is handed over");
        if (error) return 0;
        check(ready_dc(s), "target and initiator are made ready, and the target has its number");
    }
    return 1;
}
static int ready(struct side *s) {
    struct ibv_qp_attr a;
    memset(&a, 0, sizeof(a));
    /* As UCX: every access right named, and the move made twice. */
    a.qp_state = IBV_QPS_INIT;
    a.port_num = 1;
    a.qp_access_flags =
        IBV_ACCESS_LOCAL_WRITE | IBV_ACCESS_REMOTE_WRITE | IBV_ACCESS_REMOTE_READ | IBV_ACCESS_REMOTE_ATOMIC;
    int error = ibv_modify_qp(s->qp, &a, IBV_QP_STATE | IBV_QP_PKEY_INDEX | IBV_QP_PORT | IBV_QP_ACCESS_FLAGS);
    if (error) {
        printf("to INIT: %s\n", strerror(error));
        return 0;
    }
    if (!(getenv("RAW_INIT_ONCE") && *getenv("RAW_INIT_ONCE")))
        error = ibv_modify_qp(s->qp, &a, IBV_QP_STATE | IBV_QP_PKEY_INDEX | IBV_QP_PORT | IBV_QP_ACCESS_FLAGS);
    if (error) {
        printf("to INIT again: %s\n", strerror(error));
        return 0;
    }
    memset(&a, 0, sizeof(a));
    a.qp_state = IBV_QPS_RTR;
    a.path_mtu = IBV_MTU_1024;
    a.dest_qp_num = s->peer_qpn;
    a.rq_psn = 0x1234;
    a.max_dest_rd_atomic = 1;
    a.min_rnr_timer = 12;
    a.ah_attr.is_global = 1;
    a.ah_attr.port_num = 1;
    a.ah_attr.grh.dgid = s->peer_gid;
    a.ah_attr.grh.sgid_index = (uint8_t)s->gid_index;
    a.ah_attr.grh.hop_limit = 64;
    error = ibv_modify_qp(s->qp, &a,
                          IBV_QP_STATE | IBV_QP_AV | IBV_QP_PATH_MTU | IBV_QP_DEST_QPN | IBV_QP_RQ_PSN |
                              IBV_QP_MAX_DEST_RD_ATOMIC | IBV_QP_MIN_RNR_TIMER);
    if (error) {
        printf("to ready-to-receive: %s\n", strerror(error));
        return 0;
    }
    memset(&a, 0, sizeof(a));
    a.qp_state = IBV_QPS_RTS;
    a.timeout = 14;
    a.retry_cnt = 7;
    a.rnr_retry = 7;
    a.sq_psn = 0x1234;
    a.max_rd_atomic = 1;
    error = ibv_modify_qp(s->qp, &a,
                          IBV_QP_STATE | IBV_QP_TIMEOUT | IBV_QP_RETRY_CNT | IBV_QP_RNR_RETRY | IBV_QP_SQ_PSN |
                              IBV_QP_MAX_QP_RD_ATOMIC);
    if (error) printf("to ready-to-send: %s\n", strerror(error));
    return !error;
}
/* One request, written where the send queue stands and rung. `remote` 0: a
 * SEND; else an RDMA WRITE there. `inlined`: the bytes travel in the request. */
static void post(struct side *s, int dc, const uint8_t *data, uint32_t length, int inlined, uint64_t remote) {
    struct mlx5dv_qp *q = dc ? &s->dinitiator : &s->dqp;
    uint32_t *produced = dc ? &s->initiator_blocks : &s->send_blocks;
    const uint32_t number = dc ? s->initiator->qp_num : s->qp->qp_num;
    uint8_t wqe[256];
    memset(wqe, 0, sizeof(wqe));
    unsigned at = 16;
    if (dc) {
        /* The way there, then whom: the target's key and its number. */
        memcpy(wqe + 16, s->av, 48);
        be64(wqe + 16, s->peer_key);
        be32(wqe + 24, 0x80000000u | s->peer_target);
        at = 64;
    }
    if (remote) {
        be64(wqe + at, remote);
        be32(wqe + at + 8, s->peer_rkey);
        at += 16;
    }
    if (inlined) {
        be32(wqe + at, 0x80000000u | length);
        memcpy(wqe + at + 4, data, length);
        at += (4u + length + 15u) & ~15u;
    } else {
        be32(wqe + at, length);
        be32(wqe + at + 4, s->mr->lkey);
        be64(wqe + at + 8, (uint64_t)(uintptr_t)data);
        at += 16;
    }
    const unsigned ds = at / 16u, blocks = (at + 63u) / 64u;
    be32(wqe, ((*produced & 0xffffu) << 8) | (remote ? 0x08u : 0x0au));
    be32(wqe + 4, (number << 8) | ds);
    wqe[11] = 8; /* a completion, please */
    const uint32_t mask = q->sq.wqe_cnt - 1u;
    for (unsigned b = 0; b < blocks; ++b)
        memcpy((uint8_t *)q->sq.buf + ((*produced + b) & mask) * 64u, wqe + b * 64u, 64);
    *produced += blocks;
    __atomic_store_n(&q->dbrec[1], htonl(*produced & 0xffffu), __ATOMIC_SEQ_CST);
    /* The register's two halves in turn, as UCX rings them. */
    uint64_t ring;
    memcpy(&ring, wqe, 8);
    s->bell = (s->bell == q->bf.reg) ? (void *)((uint8_t *)q->bf.reg + 0x100) : q->bf.reg;
    *(volatile uint64_t *)s->bell = ring;
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
}
/* The next completion, read from the buffer: 1 and the entry, or 0 in time. */
static int one(struct side *s, uint8_t cqe[64]) {
    const double until = now() + 10.0;
    const uint32_t mask = s->dcq.cqe_cnt - 1u;
    for (;;) {
        const volatile uint8_t *entry = (const volatile uint8_t *)s->dcq.buf + (s->consumer & mask) * 64u;
        const uint8_t own = entry[63];
        if ((own >> 4) != 0xfu && (own & 1u) == (uint8_t)!!(s->consumer & s->dcq.cqe_cnt)) {
            __atomic_thread_fence(__ATOMIC_SEQ_CST);
            for (unsigned i = 0; i < 64; ++i)
                cqe[i] = entry[i];
            ++s->consumer;
            if (!s->ignore_overrun)
                __atomic_store_n(&s->dcq.dbrec[0], htonl(s->consumer & 0xffffffu), __ATOMIC_SEQ_CST);
            return 1;
        }
        if (now() > until) return 0;
    }
}
/* What UCX does to an initiator after an error: to the error state, a
 * request that must come back flushed, then reset and connected again. */
static void recycle_initiator(struct side *s) {
    struct ibv_qp_attr a;
    memset(&a, 0, sizeof(a));
    a.qp_state = IBV_QPS_ERR;
    const int failed = ibv_modify_qp(s->initiator, &a, IBV_QP_STATE);
    uint8_t nop[64];
    memset(nop, 0, sizeof(nop));
    const uint32_t before = s->initiator_blocks;
    be32(nop, (before & 0xffffu) << 8);
    be32(nop + 4, (s->initiator->qp_num << 8) | 1u);
    nop[11] = 8;
    memcpy((uint8_t *)s->dinitiator.sq.buf + (before & (s->dinitiator.sq.wqe_cnt - 1u)) * 64u, nop, 64);
    ++s->initiator_blocks;
    __atomic_store_n(&s->dinitiator.dbrec[1], htonl(s->initiator_blocks & 0xffffu), __ATOMIC_SEQ_CST);
    uint64_t ring;
    memcpy(&ring, nop, 8);
    *(volatile uint64_t *)s->dinitiator.bf.reg = ring;
    uint8_t cqe[64];
    memset(cqe, 0, sizeof(cqe));
    const int flushed = !failed && one(s, cqe) && (cqe[63] >> 4) == 13 && cqe[55] == 0x05 &&
                        (uint16_t)((cqe[60] << 8) | cqe[61]) == (uint16_t)before &&
                        (rd32(cqe + 56) & 0xffffffu) == s->initiator->qp_num;
    if (!flushed)
        printf("recycle: to error %s; opcode %u syndrome 0x%02x counter %u (posted at %u)\n", strerror(failed),
               cqe[63] >> 4, cqe[55], (cqe[60] << 8) | cqe[61], before & 0xffffu);
    check(flushed, "DC: an initiator in the error state returns a request flushed, naming it exactly");
    memset(&a, 0, sizeof(a));
    a.qp_state = IBV_QPS_RESET;
    int error = ibv_modify_qp(s->initiator, &a, IBV_QP_STATE);
    s->initiator_blocks = 0;
    __atomic_store_n(&s->dinitiator.dbrec[1], 0, __ATOMIC_SEQ_CST);
    memset(&a, 0, sizeof(a));
    a.qp_state = IBV_QPS_INIT;
    a.port_num = 1;
    if (!error) error = ibv_modify_qp(s->initiator, &a, IBV_QP_STATE | IBV_QP_PKEY_INDEX | IBV_QP_PORT);
    memset(&a, 0, sizeof(a));
    a.qp_state = IBV_QPS_RTR;
    a.path_mtu = IBV_MTU_1024;
    a.ah_attr.is_global = 1;
    a.ah_attr.port_num = 1;
    a.ah_attr.grh.sgid_index = (uint8_t)s->gid_index;
    a.ah_attr.grh.hop_limit = 64;
    if (!error) error = ibv_modify_qp(s->initiator, &a, IBV_QP_STATE | IBV_QP_PATH_MTU | IBV_QP_AV);
    memset(&a, 0, sizeof(a));
    a.qp_state = IBV_QPS_RTS;
    a.timeout = 14;
    a.retry_cnt = 7;
    a.rnr_retry = 7;
    a.sq_psn = 0x4321;
    a.max_rd_atomic = 1;
    if (!error)
        error = ibv_modify_qp(s->initiator, &a,
                              IBV_QP_STATE | IBV_QP_TIMEOUT | IBV_QP_RETRY_CNT | IBV_QP_RNR_RETRY | IBV_QP_SQ_PSN |
                                  IBV_QP_MAX_QP_RD_ATOMIC);
    if (error) printf("recycle: reset and reconnect: %s\n", strerror(error));
    uint8_t *block = s->memory + WRITE_FROM;
    pattern(block, BLOCK, 4242u);
    if (!error) post(s, 1, block, BLOCK, 0, s->peer_address + WRITTEN);
    memset(cqe, 0, sizeof(cqe));
    check(!error && one(s, cqe) && (cqe[63] >> 4) == 0 && ((cqe[60] << 8) | cqe[61]) == 0,
          "DC: reset and connected again, the same initiator works from the start of its queue");
}
/* An RC queue pair on a shared receive queue, moved to the error state,
 * tells the process when it has taken its last receive. UCX waits for that
 * before it destroys the queue pair. */
static void last_receive_event(struct side *s) {
    struct ibv_qp_attr a;
    memset(&a, 0, sizeof(a));
    a.qp_state = IBV_QPS_ERR;
    if (ibv_modify_qp(s->qp, &a, IBV_QP_STATE)) {
        check(0, "the queue pair is moved to the error state");
        return;
    }
    printf("waiting for the last-receive event\n");
    fflush(stdout);
    struct ibv_async_event event;
    int found = 0;
    for (unsigned i = 0; i < 4 && !found; ++i) {
#ifdef __APPLE__
        if (realmlx5_get_async_event(s->context, &event)) break; /* Apple's own call cannot read the handle */
#else
        if (ibv_get_async_event(s->context, &event)) break;
#endif
        found = event.event_type == IBV_EVENT_QP_LAST_WQE_REACHED && event.element.qp == s->qp;
        if (!found) printf("async event %d\n", (int)event.event_type);
        ibv_ack_async_event(&event);
    }
    check(found, "moved to the error state, the queue pair reports its last receive");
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
    return fgets(line, (int)size, in) != NULL;
}

/* Sends every size ROUNDS times, then writes a block into the peer's memory. */
static void send_all(struct side *s, int dc, unsigned seed) {
    unsigned good = 0, total = 0;
    int wrapped = 0;
    const uint32_t *produced = dc ? &s->initiator_blocks : &s->send_blocks;
    for (unsigned round = 0; round < ROUNDS; ++round)
        for (unsigned i = 0; i < MESSAGES; ++i, ++total) {
            uint8_t *data = s->memory + SEND_AREA + i * SLOT;
            pattern(data, sizes[i], seed + round * MESSAGES + i);
            const uint32_t before = *produced;
            post(s, dc, data, sizes[i], sizes[i] <= 48, 0);
            if (*produced > (dc ? s->dinitiator.sq.wqe_cnt : s->dqp.sq.wqe_cnt)) wrapped = 1;
            uint8_t cqe[64];
            if (one(s, cqe) && (cqe[63] >> 4) == 0 && (uint16_t)((cqe[60] << 8) | cqe[61]) == (uint16_t)before)
                ++good;
            else {
                printf("send %u: opcode %u syndrome 0x%02x counter %u expected %u\n", total, cqe[63] >> 4, cqe[55],
                       (cqe[60] << 8) | cqe[61], before & 0xffffu);
                break;
            }
        }
    check(good == ROUNDS * MESSAGES,
          dc ? "DC: every SEND completed, naming its request" : "every SEND completed, naming its request");
    check(wrapped, dc ? "DC: the send queue wrapped" : "the send queue wrapped");
    uint8_t *block = s->memory + WRITE_FROM;
    pattern(block, BLOCK, seed + 7777u);
    const uint32_t before = *produced;
    post(s, dc, block, BLOCK, 0, s->peer_address + WRITTEN);
    uint8_t cqe[64];
    check(one(s, cqe) && (cqe[63] >> 4) == 0 && (uint16_t)((cqe[60] << 8) | cqe[61]) == (uint16_t)before,
          dc ? "DC: an RDMA WRITE completed" : "an RDMA WRITE completed");
}
/* Sleeps until the completion queue reports. `direct`: asked for the way a
 * program that owns the queue asks, through the record and the doorbell
 * page; otherwise through plain verbs. */
static void sleep_for_event(struct side *s, int direct) {
    if (!s->channel) return;
    int asked;
    if (direct) {
        const uint32_t word = ((s->events & 3u) << 28) | (s->consumer & 0xffffffu);
        __atomic_store_n(&s->dcq.dbrec[1], htonl(word), __ATOMIC_SEQ_CST);
        uint8_t bell[8];
        be32(bell, word);
        be32(bell + 4, s->dcq.cqn);
        uint64_t ring;
        memcpy(&ring, bell, 8);
        *(volatile uint64_t *)((uint8_t *)s->dcq.cq_uar + 0x20) = ring;
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        asked = 1;
    } else
        asked = !ibv_req_notify_cq(s->cq, 0);
    struct ibv_cq *which = NULL;
    void *context = NULL;
    const int came = asked && !ibv_get_cq_event(s->channel, &which, &context) && which == s->cq;
    if (came) {
        ibv_ack_cq_events(s->cq, 1);
        ++s->events;
    }
    check(came, direct ? "asked through the doorbell page, the completion queue woke its sleeper"
                       : "asked through plain verbs, the completion queue woke its sleeper");
}
/* Take every expected message by reading the completion queue's entries
 * directly, check each payload, and hand each receive entry back to the
 * hardware. */
static void receive_all(struct side *s, int dc, unsigned seed) {
    unsigned good = 0, total = 0;
    sleep_for_event(s, dc && s->dcq.cqn);
    for (unsigned round = 0; round < ROUNDS; ++round)
        for (unsigned i = 0; i < MESSAGES; ++i, ++total) {
            uint8_t cqe[64];
            if (!one(s, cqe)) {
                printf("receive %u: nothing arrived\n", total);
                goto done;
            }
            const unsigned opcode = cqe[63] >> 4, entry = (unsigned)((cqe[60] << 8) | cqe[61]);
            const uint32_t length = rd32(cqe + 44);
            /* Receives come in the ring's order, whoever they are for. */
            const unsigned expected = s->received++ & s->dsrq.tail;
            /* A device may put a short message in the completion itself (rdma-core
         * asks for that; bit 2 of the last byte says so). */
            const uint8_t *data = (cqe[63] & 4u) ? cqe : s->memory + entry * SLOT;
            if (opcode == 2 && length == sizes[i] && entry == expected &&
                (rd32(cqe + 56) & 0xffffffu) == (dc ? s->target->qp_num : s->qp->qp_num) &&
                matches(data, length, seed + round * MESSAGES + i))
                ++good;
            else
                printf("receive %u: opcode %u length %u entry %u qp 0x%x\n", total, opcode, length, entry,
                       rd32(cqe + 56) & 0xffffffu);
            /* The entry is free again: one more for the hardware. */
            ++s->receives_posted;
            __atomic_store_n(s->dsrq.dbrec, htonl(s->receives_posted & 0xffffu), __ATOMIC_SEQ_CST);
        }
done:
    check(good == ROUNDS * MESSAGES,
          dc ? "DC: every SEND arrived whole, in its entry, with the right bytes, naming the target"
             : "every SEND arrived whole, in its entry, with the right bytes");
}

int main(int argc, char **argv) {
    const int peer = argc > 1 && !strcmp(argv[1], "--peer");
    if (argc < 4) {
        fprintf(stderr, "usage: %s [--peer] DEVICE GID_INDEX [PEER_IP] [PORT]\n", argv[0]);
        return 2;
    }
    const char *device = argv[peer ? 2 : 1];
    const unsigned gid_index = (unsigned)atoi(argv[peer ? 3 : 2]);
    const char *address = peer ? NULL : argv[3];
    const int port = argc > 4 ? atoi(argv[4]) : 18527;
    static struct side s;
    s.dc = !(getenv("RAW_NO_DC") && *getenv("RAW_NO_DC"));
    if (!open_side(&s, device, gid_index)) {
        fprintf(stderr, "setup failed: %s\n", strerror(errno));
        return 1;
    }
    int fd = socket(AF_INET, SOCK_STREAM, 0), one_ = 1;
    if (fd < 0) {
        perror("socket");
        return 1;
    }
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (peer) {
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one_, sizeof(one_));
        if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) || listen(fd, 1)) {
            perror("listen");
            return 1;
        }
        printf("LISTENING %d\n", port);
        fflush(stdout);
        const int c = accept(fd, NULL, NULL);
        close(fd);
        fd = c;
    } else {
        inet_pton(AF_INET, address, &sa.sin_addr);
        if (connect(fd, (struct sockaddr *)&sa, sizeof(sa))) {
            perror("connect");
            return 1;
        }
    }
    if (fd < 0) return 1;
    in = fdopen(fd, "r");
    const int writer = dup(fd);
    out = writer < 0 ? NULL : fdopen(writer, "w");
    if (!in || !out) {
        perror("control connection");
        return 1;
    }
    char gid[33];
    for (unsigned i = 0; i < 16; ++i)
        sprintf(gid + 2 * i, "%02x", s.gid.raw[i]);
    say("HELLO %u %u %llu %s %u %llu", s.qp->qp_num, s.mr->rkey, (unsigned long long)(uintptr_t)s.memory, gid,
        s.dc ? s.target->qp_num : 0, (unsigned long long)s.key);
    char line[256];
    unsigned long long remote = 0, peer_key = 0;
    char peer_gid[64] = {0};
    if (!hear(line, sizeof(line)) || sscanf(line, "HELLO %u %u %llu %32s %u %llu", &s.peer_qpn, &s.peer_rkey, &remote,
                                            peer_gid, &s.peer_target, &peer_key) != 6) {
        fprintf(stderr, "no hello\n");
        return 1;
    }
    s.peer_address = remote;
    s.peer_key = peer_key;
    if (s.dc && !s.peer_target) {
        printf("the peer has no DC target: DC left out\n");
        s.dc = 0;
    }
    for (unsigned i = 0; i < 16; ++i) {
        unsigned byte = 0;
        sscanf(peer_gid + 2 * i, "%2x", &byte);
        s.peer_gid.raw[i] = (uint8_t)byte;
    }
    check(ready(&s), "the queue pair reached ready-to-send through plain verbs");
    if (s.dc) {
        struct ibv_ah_attr to;
        memset(&to, 0, sizeof(to));
        to.is_global = 1;
        to.port_num = 1;
        to.grh.dgid = s.peer_gid;
        to.grh.sgid_index = (uint8_t)s.gid_index;
        to.grh.hop_limit = 64;
        s.ah = ibv_create_ah(s.pd, &to);
        struct mlx5dv_ah dah;
        struct mlx5dv_obj obj;
        memset(&obj, 0, sizeof(obj));
        memset(&dah, 0, sizeof(dah));
        obj.ah.in = s.ah;
        obj.ah.out = &dah;
        const int found = s.ah && !mlx5dv_init_obj(&obj, MLX5DV_OBJ_AH) && dah.av;
        check(found, "the way to the peer is handed over as the 48 bytes a request carries");
        if (found)
            memcpy(s.av, dah.av, 48);
        else
            s.dc = 0;
    }
    say("READY");
    if (!hear(line, sizeof(line))) return 1;
    /* The connecting side sends first; then the roles swap. */
    for (unsigned turn = 0; turn < (s.dc ? 4u : 2u); ++turn) {
        const unsigned seed = 1000u * (turn + 1u);
        const int dc = turn >= 2;
        if ((turn % 2u == 0) == !peer) {
            send_all(&s, dc, seed);
            say("SENT");
            if (!hear(line, sizeof(line))) break;
        } else {
            receive_all(&s, dc, seed);
            if (!hear(line, sizeof(line))) break;
            check(matches(s.memory + WRITTEN, BLOCK, seed + 7777u),
                  dc ? "DC: the peer's RDMA WRITE landed whole" : "the peer's RDMA WRITE landed whole");
            memset(s.memory + WRITTEN, 0, BLOCK);
            say("CHECKED");
        }
    }
    if (s.dc) recycle_initiator(&s);
    /* Both sides have finished writing into each other before either goes on. */
    say("RECYCLED");
    hear(line, sizeof(line));
    if (!(getenv("RAW_NO_LAST") && *getenv("RAW_NO_LAST"))) last_receive_event(&s);
#ifndef __APPLE__
    /* With everything read and nothing arriving, does asking for an event
     * raise one at once? (The consumer record was never written if RAW_OI.) */
    for (unsigned again = 0; s.channel && again < 4; ++again) {
        if (ibv_req_notify_cq(s.cq, 0)) break;
        struct pollfd wait = {.fd = s.channel->fd, .events = POLLIN};
        const int came = poll(&wait, 1, 700);
        printf("NOTE quiet queue, consumer record %s, request %u: asking for an event %s\n",
               s.ignore_overrun ? "never written" : "current", again, came > 0 ? "RAISED ONE AT ONCE" : "raised none");
        if (came > 0) {
            struct ibv_cq *which;
            void *context;
            if (!ibv_get_cq_event(s.channel, &which, &context)) ibv_ack_cq_events(which, 1);
        }
    }
#endif
    /* Plain verbs must refuse what now belongs to this program. */
    struct ibv_wc wc;
    struct ibv_send_wr wr, *bad = NULL;
    memset(&wr, 0, sizeof(wr));
#ifdef __APPLE__
    check(ibv_poll_cq(s.cq, 1, &wc) == 0, "ibv_poll_cq reports nothing from a queue handed over");
    check(ibv_post_send(s.qp, &wr, &bad) != 0, "ibv_post_send is refused on a queue pair handed over");
#else
    (void)wc;
    (void)wr;
    (void)bad;
#endif
#ifdef __APPLE__
    if (s.devx) devx_checks(&s);
#endif
    if (s.initiator)
        check(!ibv_destroy_qp(s.initiator) && !ibv_destroy_qp(s.target), "initiator and target are destroyed");
    if (s.ah) ibv_destroy_ah(s.ah);
    check(!ibv_destroy_qp(s.qp), "the queue pair is destroyed");
    check(!ibv_destroy_srq(s.srq), "the shared receive queue is destroyed");
    check(!ibv_destroy_cq(s.cq), "the completion queue is destroyed");
    if (s.channel) ibv_destroy_comp_channel(s.channel);
    ibv_dereg_mr(s.mr);
    ibv_dealloc_pd(s.pd);
    ibv_close_device(s.context);
    check(s.consumer > s.dcq.cqe_cnt, "the completion queue wrapped");
    printf("%s: %u failure%s\n", failures ? "FAILED" : "ALL PASS", failures, failures == 1 ? "" : "s");
    return failures ? 1 : 0;
}
