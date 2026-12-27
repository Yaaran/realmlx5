// Exercise the actual provider's error paths with ordinary memory standing
// in for mapped device pages. No hardware commands or MMIO are issued.
#define ibv_cmd_poll_cq test_cmd_poll_cq
#define ibv_cmd_destroy_cq test_cmd_destroy_cq
#define ibv_cmd_destroy_qp test_cmd_destroy_qp
#define darwin_munmap test_munmap
#define darwin_mmap test_mmap
// The neighbour check before an address handle: the test decides.
static int neighbor_known = 1;
static unsigned neighbor_asked;
struct ibv_pd;
struct ibv_ah_attr;
static int test_neighbor_known(struct ibv_pd *pd, const struct ibv_ah_attr *attr) {
    (void)pd;
    (void)attr;
    ++neighbor_asked;
    return neighbor_known;
}
#define realmlx5_neighbor_known test_neighbor_known
#include <string.h>
static int ah_own;
static const unsigned char own_mac[6] = {0xec, 0x0d, 0x9a, 1, 2, 3};
static int test_ah_own(struct ibv_pd *pd, const struct ibv_ah_attr *attr, unsigned char *mac) {
    (void)pd;
    (void)attr;
    if (ah_own) memcpy(mac, own_mac, 6);
    return ah_own;
}
#define realmlx5_ah_own test_ah_own
#define ibv_cmd_create_qp test_cmd_create_qp
#define ibv_cmd_modify_qp test_cmd_modify_qp
#define ibv_cmd_reg_mr test_cmd_reg_mr
#define realmlx5_port_pages test_port_pages
static int test_port_pages(const char *interface) {
    (void)interface;
    return 0;
}
#include "../../driver/provider/user_provider.c"
#undef ibv_cmd_poll_cq
#undef ibv_cmd_destroy_cq
#undef ibv_cmd_destroy_qp
#undef darwin_munmap
#undef darwin_mmap
#undef ibv_cmd_create_qp
#undef ibv_cmd_modify_qp
#undef ibv_cmd_reg_mr
#include <assert.h>

// The smallest queue layout: the original single work-queue page.
static const struct realmlx5_queue_layout L5 = {5, 5, 31, 31, 512, 4096, 8192, 16384, 4};

static unsigned kernel_polls;
static unsigned cq_destroys, qp_destroys, unmaps;
static int cq_destroy_error, qp_destroy_error, unmap_error;
int test_cmd_destroy_cq(struct ibv_cq *cq) {
    (void)cq;
    ++cq_destroys;
    return cq_destroy_error;
}
int test_cmd_destroy_qp(struct ibv_qp *qp) {
    (void)qp;
    ++qp_destroys;
    return qp_destroy_error;
}
int test_munmap(int fd, void *address) {
    (void)fd;
    (void)address;
    ++unmaps;
    return unmap_error;
}
static void *map_result;
static int64_t map_offset;
static size_t map_length;
static int map_protection;
static unsigned maps;
void *test_mmap(void *address, size_t length, int protection, int flags, int fd, int64_t offset) {
    (void)address;
    (void)flags;
    (void)fd;
    ++maps;
    map_offset = offset;
    map_length = length;
    map_protection = protection;
    if (!map_result) {
        errno = EBUSY;
        return MAP_FAILED;
    }
    return map_result;
}
int test_cmd_poll_cq(struct ibv_cq *cq, int maximum, struct ibv_wc *wc) {
    (void)cq;
    ++kernel_polls;
    if (maximum <= 0) return 0;
    memset(wc, 0, sizeof(*wc));
    wc->wr_id = 7; // A raw hardware counter, never the application's WR ID.
    return 1;
}

static void retired_post(void) {
    uint8_t queue[REALMLX5_QUEUE_PAGE_BYTES] = {0}, uar[REALMLX5_QUEUE_PAGE_BYTES] = {0};
    uint8_t cq_page[16384] = {0};
    uint32_t live = REALMLX5_CQ_LIVE_MAGIC;
    memcpy(cq_page + realmlx5_cq_live_offset(5), &live, sizeof(live));
    struct realmlx5_cq cq = {0};
    cq.log = 5;
    cq.observation = cq_page;
    cq.consume = 1;
    cq.retired = 1;
    struct realmlx5_context mc = {0};
    mc.uar = uar;
    struct realmlx5_qp qp = {0};
    qp.layout = L5;
    qp.queue = queue;
    qp.user_posted = 1;
    qp.qp.qp_num = 17;
    qp.qp.send_cq = qp.qp.recv_cq = &cq.cq;
    struct ibv_sge sge = {.addr = 0x10000, .length = 16, .lkey = 123};
    struct ibv_send_wr wr = {0}, *bad = NULL;
    wr.wr_id = 0x1122334455667788ull;
    wr.sg_list = &sge;
    wr.num_sge = 1;
    wr.opcode = IBV_WR_RDMA_WRITE;
    wr.send_flags = IBV_SEND_SIGNALED;
    wr.wr.rdma.remote_addr = 0x20000;
    wr.wr.rdma.rkey = 456;
    assert(user_post_send(&mc, &qp, &wr, &bad) == EIO);
    assert(bad == &wr && qp.sends.producer == 0);
    struct ibv_recv_wr recv = {0}, *bad_recv = NULL;
    recv.sg_list = &sge;
    recv.num_sge = 1;
    assert(user_post_recv(&mc, &qp, &recv, &bad_recv) == EIO);
    assert(bad_recv == &recv && qp.receives.producer == 0);
    for (unsigned i = 0; i < sizeof(queue); ++i)
        assert(queue[i] == 0 && uar[i] == 0);

    // A mismatch discovered in the next post's catch-up must stop that post,
    // not just emit a log and continue writing the device's doorbell.
    cq.retired = 0;
    cq.ahead = cq.pending_count = REALMLX5_ACK_BATCH;
    for (unsigned i = 0; i < REALMLX5_ACK_BATCH; ++i)
        cq.pending[i].id = 100 + i;
    kernel_polls = 0;
    assert(user_post_send(&mc, &qp, &wr, &bad) == EIO);
    assert(cq.retired && kernel_polls && bad == &wr && qp.sends.producer == 0);
    for (unsigned i = 0; i < sizeof(queue); ++i)
        assert(queue[i] == 0 && uar[i] == 0);
}

static void retired_poll(void) {
    struct realmlx5_context mc = {0};
    struct realmlx5_cq cq = {0};
    cq.log = 5;
    cq.retired = 1;
    cq.consume = 1;
    struct ibv_wc wc = {0};
    wc.wr_id = 0x1122334455667788ull;
    kernel_polls = 0;
    assert(user_poll(&mc, &cq, 1, &wc) == -EIO);
    assert(kernel_polls == 0 && wc.wr_id == 0x1122334455667788ull);
    cq.ahead = cq.pending_count = 1;
    assert(user_poll(&mc, &cq, 1, &wc) == -EIO);
    assert(kernel_polls == 0 && cq.ahead == 1 && cq.pending_count == 1);
}

static void fresh_mismatch(void) {
    uint8_t page[16384] = {0};
    struct realmlx5_context mc = {0};
    struct realmlx5_cq cq = {0};
    cq.log = 5;
    cq.observation = page;
    cq.consume = 1;
    struct ibv_wc wc = {0};
    // There is no matching QP/work record for this CQE. The raw command's
    // positive count must not escape as a successful application completion.
    kernel_polls = 0;
    assert(kernel_fresh(&mc, &cq, 1, &wc) == -EIO);
    assert(cq.retired && kernel_polls == 1);
}

static void destroy_retries(void) {
    struct realmlx5_context mc = {0};
    mc.vctx.context.abi_compat = __VERBS_ABI_IS_EXTENDED;
    mc.vctx.context.ops.post_send = realmlx5_post_send;
    assert(!pthread_mutex_init(&mc.lock, NULL));
    struct realmlx5_cq *cq = calloc(1, sizeof(*cq));
    assert(cq);
    cq->log = 5;
    assert(!pthread_mutex_init(&cq->poll_lock, NULL));
    uint8_t cq_page[16384] = {0};
    cq->cq.context = &mc.vctx.context;
    cq->consume = 1;
    cq->observation = cq_page;
    mc.cqs[0] = cq;
    cq_destroys = unmaps = 0;
    cq_destroy_error = EBUSY;
    unmap_error = 0;
    assert(destroy_cq(&cq->cq) == EBUSY);
    assert(cq_destroys == 1 && unmaps == 0 && cq->consume && cq->observation == cq_page && mc.cqs[0] == cq);
    cq_destroy_error = 0;
    unmap_error = EIO;
    assert(destroy_cq(&cq->cq) == EIO);
    assert(cq_destroys == 2 && unmaps == 1 && cq->observation == cq_page);
    struct ibv_wc wc = {0};
    kernel_polls = 0;
    assert(poll_cq(&cq->cq, 1, &wc) == -EIO && kernel_polls == 0);
    unmap_error = 0;
    assert(destroy_cq(&cq->cq) == 0);
    assert(cq_destroys == 2 && unmaps == 2 && mc.cqs[0] == NULL);

    struct realmlx5_qp *qp = calloc(1, sizeof(*qp));
    assert(qp);
    qp->layout = L5;
    uint8_t queue[REALMLX5_QUEUE_PAGE_BYTES] = {0};
    qp->qp.context = &mc.vctx.context;
    qp->queue = queue;
    qp->user_posted = 1;
    assert(register_qp(&mc, qp) && mc.qps[0] == qp && mc.qp_count == 1); // QP number 0 lives in slot 0.
    qp_destroys = unmaps = 0;
    qp_destroy_error = EBUSY;
    assert(destroy_qp(&qp->qp) == EBUSY);
    assert(qp_destroys == 1 && unmaps == 0 && qp->queue == queue && qp->user_posted && mc.qps[0] == qp);
    qp_destroy_error = 0;
    unmap_error = EIO;
    assert(destroy_qp(&qp->qp) == EIO);
    assert(qp_destroys == 2 && unmaps == 1 && qp->queue == queue && qp->user_posted);
    unmap_error = 0;
    assert(destroy_qp(&qp->qp) == 0);
    assert(qp_destroys == 2 && unmaps == 2 && mc.qps[0] == NULL && mc.qp_count == 0);
    pthread_mutex_destroy(&mc.lock);
}

static void blueflame_arms(void) {
    // Environment parsing: every arm needs direct posting; unknown values fail.
    unsetenv("REALMLX5_USER_BF");
    assert(bf_mode_from_environment() == REALMLX5_BF_OFF);
    setenv("REALMLX5_USER_BF", "0", 1);
    assert(bf_mode_from_environment() == REALMLX5_BF_OFF);
    setenv("REALMLX5_USER_BF", "64", 1);
    assert(bf_mode_from_environment() == REALMLX5_BF_64);
    setenv("REALMLX5_USER_BF", "128", 1);
    assert(bf_mode_from_environment() == REALMLX5_BF_128);
    setenv("REALMLX5_USER_BF", "64s", 1);
    assert(bf_mode_from_environment() == REALMLX5_BF_64S);
    setenv("REALMLX5_USER_BF", "db", 1);
    assert(bf_mode_from_environment() == REALMLX5_BF_DOORBELL);
    setenv("REALMLX5_USER_BF", "32", 1);
    assert(bf_mode_from_environment() == -1);
    setenv("REALMLX5_USER_BF", "1", 1);
    assert(bf_mode_from_environment() == -1);
    unsetenv("REALMLX5_USER_BF");
    assert(!strcmp(bf_mode_name(REALMLX5_BF_64), "64") && !strcmp(bf_mode_name(REALMLX5_BF_128), "128") &&
           !strcmp(bf_mode_name(REALMLX5_BF_64S), "64s") && !strcmp(bf_mode_name(REALMLX5_BF_DOORBELL), "db"));

    // Posting through the real provider function with ordinary memory as the
    // mapped pages: a single WQE goes through alternating banks, a list of
    // two rings the ordinary doorbell, and a doorbell-only context never
    // writes beyond the first eight bytes of the register.
    static uint8_t queue[REALMLX5_QUEUE_PAGE_BYTES], uar[REALMLX5_QUEUE_PAGE_BYTES], cq_page[16384];
    memset(queue, 0, sizeof(queue));
    memset(uar, 0, sizeof(uar));
    memset(cq_page, 0, sizeof(cq_page));
    uint32_t live = REALMLX5_CQ_LIVE_MAGIC;
    memcpy(cq_page + realmlx5_cq_live_offset(5), &live, sizeof(live));
    struct realmlx5_cq cq = {0};
    cq.log = 5;
    cq.observation = cq_page;
    cq.consume = 1;
    struct realmlx5_context mc = {0};
    mc.uar = uar;
    mc.uar_wc = 1;
    mc.bf_mode = REALMLX5_BF_64;
    mc.bf_bytes = 64;
    mc.bf_vector = 1;
    mc.bf_bank_bytes = 256;
    struct realmlx5_qp qp = {0};
    qp.layout = L5;
    qp.queue = queue;
    qp.user_posted = 1;
    qp.blueflame = 1;
    qp.qp.qp_num = 17;
    qp.qp.send_cq = qp.qp.recv_cq = &cq.cq;
    struct ibv_sge sge = {.addr = 0x10000, .length = 4096, .lkey = 123};
    struct ibv_send_wr wr = {0}, *bad = NULL;
    wr.wr_id = 1;
    wr.sg_list = &sge;
    wr.num_sge = 1;
    wr.opcode = IBV_WR_RDMA_WRITE;
    wr.send_flags = IBV_SEND_SIGNALED;
    wr.wr.rdma.remote_addr = 0x20000;
    wr.wr.rdma.rkey = 456;
    assert(user_post_send(&mc, &qp, &wr, &bad) == 0 && bad == NULL && qp.sends.producer == 1 && mc.bf_bank == 1);
    assert(!memcmp(uar + REALMLX5_UAR_DOORBELL, queue + L5.sq_offset, 64));
    for (unsigned i = 0; i < sizeof(uar); ++i)
        if (i < REALMLX5_UAR_DOORBELL || i >= REALMLX5_UAR_DOORBELL + 64) assert(uar[i] == 0);
    assert(realmlx5_get_le32(queue + L5.dbr_offset + 4) == 0x01000000u); // Big-endian producer 1.
    memset(uar, 0, sizeof(uar));
    wr.wr_id = 2;
    assert(user_post_send(&mc, &qp, &wr, &bad) == 0 && qp.sends.producer == 2 && mc.bf_bank == 0);
    assert(!memcmp(uar + REALMLX5_UAR_DOORBELL + 256, queue + L5.sq_offset + 64, 64));
    for (unsigned i = 0; i < sizeof(uar); ++i)
        if (i < REALMLX5_UAR_DOORBELL + 256 || i >= REALMLX5_UAR_DOORBELL + 256 + 64) assert(uar[i] == 0);
    // Two requests in one call: ordinary doorbell with the last control qword.
    memset(uar, 0, sizeof(uar));
    struct ibv_send_wr second = wr;
    second.wr_id = 4;
    wr.wr_id = 3;
    wr.next = &second;
    assert(user_post_send(&mc, &qp, &wr, &bad) == 0 && qp.sends.producer == 4 && mc.bf_bank == 1);
    assert(!memcmp(uar + REALMLX5_UAR_DOORBELL, queue + L5.sq_offset + 3 * 64, 8));
    for (unsigned i = 0; i < sizeof(uar); ++i)
        if (i < REALMLX5_UAR_DOORBELL || i >= REALMLX5_UAR_DOORBELL + 8) assert(uar[i] == 0);
    wr.next = NULL;
    // The 128-byte kernel pattern: WQEBB plus zero padding, scalar stores.
    memset(uar, 0x77, sizeof(uar));
    mc.bf_mode = REALMLX5_BF_128;
    mc.bf_bytes = 128;
    mc.bf_vector = 0;
    wr.wr_id = 5;
    assert(user_post_send(&mc, &qp, &wr, &bad) == 0 && qp.sends.producer == 5 && mc.bf_bank == 0);
    assert(!memcmp(uar + REALMLX5_UAR_DOORBELL + 256, queue + L5.sq_offset + 4 * 64, 64));
    for (unsigned i = 64; i < 128; ++i)
        assert(uar[REALMLX5_UAR_DOORBELL + 256 + i] == 0);
    for (unsigned i = 0; i < sizeof(uar); ++i)
        if (i < REALMLX5_UAR_DOORBELL + 256 || i >= REALMLX5_UAR_DOORBELL + 256 + 128) assert(uar[i] == 0x77);
    // An odd number of pushes followed by a list must ring bank 1, then
    // advance once for that doorbell, just as for a full BlueFlame push.
    memset(uar, 0, sizeof(uar));
    mc.bf_bank = 1;
    wr.next = &second;
    assert(user_post_send(&mc, &qp, &wr, &bad) == 0 && qp.sends.producer == 7 && mc.bf_bank == 0);
    assert(!memcmp(uar + REALMLX5_UAR_DOORBELL + 256, queue + L5.sq_offset + 6 * 64, 8));
    for (unsigned i = 0; i < sizeof(uar); ++i)
        if (i < REALMLX5_UAR_DOORBELL + 256 || i >= REALMLX5_UAR_DOORBELL + 256 + 8) assert(uar[i] == 0);
    wr.next = NULL;
    // A write-combined page without BlueFlame (doorbell arm, or no bank).
    memset(uar, 0, sizeof(uar));
    qp.blueflame = 0;
    mc.bf_bank = 0;
    wr.wr_id = 6;
    assert(user_post_send(&mc, &qp, &wr, &bad) == 0 && qp.sends.producer == 8 && mc.bf_bank == 0);
    assert(!memcmp(uar + REALMLX5_UAR_DOORBELL, queue + L5.sq_offset + 7 * 64, 8));
    for (unsigned i = 0; i < sizeof(uar); ++i)
        if (i < REALMLX5_UAR_DOORBELL || i >= REALMLX5_UAR_DOORBELL + 8) assert(uar[i] == 0);
    // Requests that carry nothing: a WRITE with immediate needs no entries
    // and no remote key (two segments), an entry of no length is the same,
    // and a receive with no entry names no memory.
    {
        struct ibv_send_wr notice = {0};
        notice.wr_id = 7;
        notice.opcode = IBV_WR_RDMA_WRITE_WITH_IMM;
        notice.send_flags = IBV_SEND_SIGNALED;
        notice.imm_data = 0x04030201;
        assert(user_post_send(&mc, &qp, &notice, &bad) == 0 && qp.sends.producer == 9);
        const uint8_t *wqe = queue + L5.sq_offset + 8 * 64;
        assert(wqe[3] == REALMLX5_WQE_WRITE_IMM && (wqe[7] & 0x3f) == 2 && !memcmp(wqe + 12, &notice.imm_data, 4));
        struct ibv_sge hollow = {.addr = 0x10000, .length = 0, .lkey = 123};
        notice.opcode = IBV_WR_SEND;
        notice.sg_list = &hollow;
        notice.num_sge = 1;
        notice.send_flags = IBV_SEND_SIGNALED | IBV_SEND_INLINE;
        assert(user_post_send(&mc, &qp, &notice, &bad) == 0 && qp.sends.producer == 10 &&
               (queue[L5.sq_offset + 9 * 64 + 7] & 0x3f) == 1);
        notice.num_sge = -1;
        assert(user_post_send(&mc, &qp, &notice, &bad) == EINVAL && bad == &notice && qp.sends.producer == 10);
        struct ibv_recv_wr bare = {0}, *bad_recv = NULL;
        bare.wr_id = 70;
        assert(user_post_recv(&mc, &qp, &bare, &bad_recv) == 0 && bad_recv == NULL && qp.receives.producer == 1);
        assert(realmlx5_get_le32(queue) == 0 && realmlx5_get_le32(queue + 4) == 0x00010000u &&
               realmlx5_get_le32(queue + 8) == 0 && realmlx5_get_le32(queue + 12) == 0);
        bare.sg_list = &hollow;
        bare.num_sge = 1;
        assert(user_post_recv(&mc, &qp, &bare, &bad_recv) == 0 && qp.receives.producer == 2 &&
               realmlx5_get_le32(queue + 16 + 4) == 0x00010000u);
        bare.num_sge = 2;
        assert(user_post_recv(&mc, &qp, &bare, &bad_recv) == EOPNOTSUPP && bad_recv == &bare &&
               qp.receives.producer == 2);
    }
    // The capability block decides the QP's push eligibility exactly as
    // create_qp evaluates it: a bank only counts on a write-combined page.
    uint32_t flags = 0, bank = 0;
    assert(!realmlx5_info_read(&L5, queue, &flags, &bank));
    realmlx5_info_write(&L5, queue, REALMLX5_INFO_KERNEL_BLUEFLAME, 256);
    assert(realmlx5_info_read(&L5, queue, &flags, &bank) && !(flags & REALMLX5_INFO_UAR_WRITE_COMBINED) && bank == 0);
    realmlx5_info_write(&L5, queue, REALMLX5_INFO_UAR_WRITE_COMBINED | REALMLX5_INFO_KERNEL_BLUEFLAME, 256);
    assert(realmlx5_info_read(&L5, queue, &flags, &bank) && (flags & REALMLX5_INFO_UAR_WRITE_COMBINED) && bank == 256);
}

// The context's QP table at the per-context limit: every completion is
// decoded through this lookup, so it must find each of 1024 QPs, also in a
// cluster that wraps the end of the table, and survive removal in any order.
static void qp_table(void) {
    static struct realmlx5_context mc;
    memset(&mc, 0, sizeof(mc));
    const unsigned limit = REALMLX5_OBJECTS;
    assert(limit == 1024 && REALMLX5_QP_SLOTS == 2048);
    struct realmlx5_qp *nodes = calloc(limit + 2, sizeof(*nodes));
    assert(nodes);
    // 64 numbers that all start in the last slot, then ordinary sequential
    // numbers as the firmware hands them out.
    unsigned made = 0;
    for (uint32_t qpn = 1; made < 64; ++qpn)
        if (qp_slot(qpn) == REALMLX5_QP_SLOTS - 1u) nodes[made++].qp.qp_num = qpn;
    for (uint32_t qpn = 0x4a0; made < limit; ++qpn)
        if (qp_slot(qpn) != REALMLX5_QP_SLOTS - 1u) nodes[made++].qp.qp_num = qpn;
    // A destroyed QP whose unmap is still pending shares its number with a
    // newer one: the lookup must return the live one, in either order.
    struct realmlx5_qp *stale = &nodes[limit + 1];
    stale->qp.qp_num = nodes[0].qp.qp_num;
    stale->kernel_destroyed = 1;
    assert(register_qp(&mc, stale) && lookup_qp(&mc, stale->qp.qp_num).sends == NULL);
    assert(register_qp(&mc, &nodes[0]) && lookup_qp(&mc, nodes[0].qp.qp_num).sends == &nodes[0].sends);
    unregister_qp(&mc, stale);
    unregister_qp(&mc, stale);
    assert(mc.qp_count == 1 && lookup_qp(&mc, nodes[0].qp.qp_num).sends == &nodes[0].sends);
    for (unsigned i = 1; i < limit; ++i) {
        nodes[i].user_posted = (int)(i & 1u);
        assert(register_qp(&mc, &nodes[i]));
    }
    nodes[limit].qp.qp_num = 0x7fffff;
    assert(mc.qp_count == limit && !register_qp(&mc, &nodes[limit]) && mc.qp_count == limit);
    for (unsigned i = 0; i < limit; ++i) {
        const struct realmlx5_user_qp_view view = lookup_qp(&mc, nodes[i].qp.qp_num);
        assert(view.sends == &nodes[i].sends && view.receives == &nodes[i].receives &&
               view.user_posted == nodes[i].user_posted);
    }
    assert(lookup_qp(&mc, 0x7fffff).sends == NULL && lookup_qp(&mc, 0).sends == NULL);
    // One QP leaving makes room for exactly one.
    unregister_qp(&mc, &nodes[5]);
    assert(register_qp(&mc, &nodes[limit]) && lookup_qp(&mc, 0x7fffff).sends == &nodes[limit].sends &&
           !register_qp(&mc, &nodes[5]));
    unregister_qp(&mc, &nodes[limit]);
    assert(lookup_qp(&mc, 0x7fffff).sends == NULL && register_qp(&mc, &nodes[5]) && mc.qp_count == limit);
    // Remove in an order unrelated to insertion; after every removal the
    // gone QP is unknown, and periodically every survivor is still found.
    unsigned *order = calloc(limit, sizeof(*order));
    assert(order);
    for (unsigned i = 0; i < limit; ++i)
        order[i] = i;
    uint32_t seed = 0x4d4c5835u;
    for (unsigned i = limit - 1; i; --i) {
        seed = seed * 1664525u + 1013904223u;
        const unsigned j = (seed >> 8) % (i + 1);
        const unsigned swap = order[i];
        order[i] = order[j];
        order[j] = swap;
    }
    for (unsigned n = 0; n < limit; ++n) {
        unregister_qp(&mc, &nodes[order[n]]);
        assert(mc.qp_count == limit - 1 - n && lookup_qp(&mc, nodes[order[n]].qp.qp_num).sends == NULL);
        if (n % 128 == 127 || n + 1 == limit)
            for (unsigned k = n + 1; k < limit; ++k)
                assert(lookup_qp(&mc, nodes[order[k]].qp.qp_num).sends == &nodes[order[k]].sends);
    }
    assert(mc.qp_count == 0);
    for (unsigned i = 0; i < REALMLX5_QP_SLOTS; ++i)
        assert(!mc.qps[i]);
    free(order);
    free(nodes);
}

// What the provider hands to the kernel for the three commands a standard
// verbs application sends with flags this device does not act on.
static unsigned qp_creates, qp_modifies, mr_registers;
static uint32_t created_inline;
static int create_error, create_whole;
static struct ibv_qp_attr modified;
static int modified_mask;
static int registered_access;
int test_cmd_create_qp(struct ibv_pd *pd, struct ibv_qp *qp, struct ibv_qp_init_attr *attr, void *c, size_t cs, void *r,
                       size_t rs) {
    (void)c;
    (void)cs;
    (void)r;
    (void)rs;
    ++qp_creates;
    created_inline = attr->cap.max_inline_data;
    if (create_error) return create_error;
    qp->context = pd->context;
    qp->pd = pd;
    qp->send_cq = attr->send_cq;
    qp->recv_cq = attr->recv_cq;
    qp->qp_num = 40 + qp_creates;
    // The kernel answers with the queue sizes it granted and leaves the rest.
    // A queue the process posts to is sized as Linux sizes one.
    if (created_inline || create_whole) {
        const unsigned blocks = realmlx5_request_blocks(attr->cap.max_send_sge, created_inline);
        attr->cap.max_send_wr = realmlx5_sq_requests(realmlx5_sq_log(attr->cap.max_send_wr, blocks, 1), blocks, 1);
        attr->cap.max_recv_wr = realmlx5_rq_requests(realmlx5_rq_log(attr->cap.max_recv_wr, 1), 1);
    } else {
        attr->cap.max_send_wr = 31;
        attr->cap.max_recv_wr = 31;
    }
    return 0;
}
int test_cmd_modify_qp(struct ibv_qp *qp, struct ibv_qp_attr *attr, int mask, void *c, size_t cs) {
    (void)qp;
    (void)c;
    (void)cs;
    ++qp_modifies;
    modified = *attr;
    modified_mask = mask;
    return 0;
}
int test_cmd_reg_mr(struct ibv_pd *pd, void *address, size_t length, uint64_t iova, int access, struct realmlx5_vmr *mr,
                    void *c, size_t cs, void *r, size_t rs) {
    (void)address;
    (void)length;
    (void)iova;
    (void)c;
    (void)cs;
    (void)r;
    (void)rs;
    ++mr_registers;
    registered_access = access;
    mr->mr.pd = pd;
    mr->mr.context = NULL;
    return 0;
}
static void standard_application_flags(void) {
    struct realmlx5_context mc = {0};
    mc.vctx.context.abi_compat = __VERBS_ABI_IS_EXTENDED;
    mc.vctx.context.ops.post_send = realmlx5_post_send;
    assert(!pthread_mutex_init(&mc.lock, NULL));
    struct ibv_pd pd = {0};
    pd.context = &mc.vctx.context;
    struct realmlx5_cq cq = {0};
    cq.log = 5;
    cq.cq.context = &mc.vctx.context;

    // Inline data: nothing where the kernel posts; where this process does,
    // what was asked for. The send queue then gives each request what
    // rdma-core would: 192 bytes of fixed part and the 68 of inline data, in
    // five blocks, and the 16 requests asked for become the 25 that fill the
    // next power of two.
    struct ibv_qp_init_attr init = {0};
    init.qp_type = IBV_QPT_RC;
    init.send_cq = init.recv_cq = &cq.cq;
    init.cap.max_send_wr = 16;
    init.cap.max_recv_wr = 16;
    init.cap.max_send_sge = 1;
    init.cap.max_recv_sge = 1;
    init.cap.max_inline_data = 64;
    qp_creates = 0;
    qp_destroys = 0;
    qp_destroy_error = 0;
    create_whole = 0;
    struct ibv_qp *kernel_posted = create_qp(&pd, &init);
    assert(kernel_posted && qp_creates == 1 && created_inline == 0 && init.cap.max_inline_data == 0);
    assert(init.cap.max_send_wr == 31 && init.cap.max_recv_wr == 31);
    mc.user_post = 1;
    create_whole = 1; // no UAR: nothing is mapped here
    init.cap.max_send_wr = 16;
    init.cap.max_recv_wr = 16;
    init.cap.max_inline_data = 64;
    struct ibv_qp *user_posted = create_qp(&pd, &init);
    assert(user_posted && qp_creates == 2 && created_inline == 64 && init.cap.max_inline_data == 64 &&
           ((struct realmlx5_qp *)user_posted)->blocks == 5 &&
           ((struct realmlx5_qp *)user_posted)->layout.log_sq == 7 && init.cap.max_send_wr == 25);
    init.cap.max_send_wr = 16;
    init.cap.max_recv_wr = 16;
    init.cap.max_inline_data = 12; // a smaller request stays as asked
    struct ibv_qp *small = create_qp(&pd, &init);
    assert(small && created_inline == 12 && init.cap.max_inline_data == 12);
    // A refused creation leaves the caller's request as it was.
    init.cap.max_send_wr = 16;
    init.cap.max_recv_wr = 16;
    init.cap.max_inline_data = 64;
    create_error = EIO;
    assert(!create_qp(&pd, &init) && errno == EIO && init.cap.max_inline_data == 64);
    create_error = 0;
    // What is still refused has nothing to do with inline data.
    init.cap.max_send_sge = REALMLX5_USER_MAX_SGE + 1;
    assert(!create_qp(&pd, &init) && errno == EOPNOTSUPP && qp_creates == 4);
    init.cap.max_send_sge = 1;

    // A post with more inline bytes than the WQEBB holds is refused whole:
    // nothing is written and nothing is cut. Up to the room it is encoded.
    {
        static uint8_t queue[REALMLX5_QUEUE_PAGE_BYTES], uar[REALMLX5_QUEUE_PAGE_BYTES], cq_page[16384];
        uint32_t live = REALMLX5_CQ_LIVE_MAGIC;
        memcpy(cq_page + realmlx5_cq_live_offset(5), &live, sizeof(live));
        struct realmlx5_cq posting = {0};
        posting.log = 5;
        posting.observation = cq_page;
        posting.consume = 1;
        struct realmlx5_context direct = {0};
        direct.uar = uar;
        struct realmlx5_qp qp = {0};
        qp.layout = L5;
        qp.queue = queue;
        qp.user_posted = 1;
        qp.qp.qp_num = 17;
        qp.qp.send_cq = qp.qp.recv_cq = &posting.cq;
        uint8_t payload[64];
        for (unsigned i = 0; i < sizeof(payload); ++i)
            payload[i] = (uint8_t)(i + 1);
        struct ibv_sge sge = {.addr = (uintptr_t)payload, .length = 64, .lkey = 0};
        struct ibv_send_wr wr = {0}, *bad = NULL;
        wr.sg_list = &sge;
        wr.num_sge = 1;
        wr.send_flags = IBV_SEND_SIGNALED | IBV_SEND_INLINE;
        wr.opcode = IBV_WR_RDMA_WRITE;
        wr.wr.rdma.remote_addr = 0x20000;
        wr.wr.rdma.rkey = 456;
        assert(user_post_send(&direct, &qp, &wr, &bad) == EINVAL && bad == &wr && qp.sends.producer == 0);
        sge.length = REALMLX5_MAX_INLINE_RDMA + 1;
        assert(user_post_send(&direct, &qp, &wr, &bad) == EINVAL && bad == &wr && qp.sends.producer == 0);
        wr.opcode = IBV_WR_SEND;
        sge.length = REALMLX5_MAX_INLINE_SEND + 1;
        assert(user_post_send(&direct, &qp, &wr, &bad) == EINVAL && bad == &wr && qp.sends.producer == 0);
        for (unsigned i = 0; i < sizeof(queue); ++i)
            assert(queue[i] == 0 && uar[i] == 0);
        wr.opcode = IBV_WR_RDMA_WRITE;
        sge.length = REALMLX5_MAX_INLINE_RDMA;
        assert(user_post_send(&direct, &qp, &wr, &bad) == 0 && bad == NULL && qp.sends.producer == 1);
        const uint8_t *wqe = queue + L5.sq_offset;
        assert(wqe[32] == 0x80 && wqe[35] == REALMLX5_MAX_INLINE_RDMA &&
               !memcmp(wqe + 36, payload, REALMLX5_MAX_INLINE_RDMA));
        // A queue pair made for larger requests: the 64 bytes go in two
        // blocks, five scatter entries too, and a window bind takes three.
        struct realmlx5_qp wide = qp;
        memset(&wide.sends, 0, sizeof(wide.sends));
        wide.blocks = 3;
        memset(queue, 0, sizeof(queue));
        sge.length = 64;
        assert(user_post_send(&direct, &wide, &wr, &bad) == 0 && wide.sends.producer == 2 && wqe[7] == 7 &&
               wqe[35] == 64 && !memcmp(wqe + 36, payload, 64));
        struct ibv_sge many[11];
        for (unsigned i = 0; i < 11; ++i)
            many[i] = (struct ibv_sge){.addr = 0x100000 + i * 4096, .length = 100 + i, .lkey = 0x7700};
        wr.sg_list = many;
        wr.num_sge = 5;
        wr.send_flags = IBV_SEND_SIGNALED;
        assert(user_post_send(&direct, &wide, &wr, &bad) == 0 && wide.sends.producer == 4 && wqe[128 + 7] == 7 &&
               wqe[128 + 32 + 3] == 100 && wqe[128 + 32 + 64 + 3] == 104);
        wr.num_sge = 11;
        wr.sg_list = many;
        assert(user_post_send(&direct, &wide, &wr, &bad) == EOPNOTSUPP && wide.sends.producer == 4);
        struct realmlx5_vmr region = {0};
        region.mr.addr = (void *)0x100000;
        region.mr.length = 8192;
        region.mr.lkey = 0x7700;
        region.access = IBV_ACCESS_LOCAL_WRITE | IBV_ACCESS_MW_BIND;
        struct ibv_mw window = {0};
        window.type = IBV_MW_TYPE_1;
        window.rkey = 0x1234a0;
        struct ibv_send_wr bind = {0};
        bind.wr_id = 9;
        bind.opcode = IBV_WR_BIND_MW;
        bind.send_flags = IBV_SEND_SIGNALED;
        bind.bind_mw.mw = &window;
        bind.bind_mw.rkey = 0x1234a1;
        bind.bind_mw.bind_info =
            (struct ibv_mw_bind_info){&region.mr, 0x100800, 4096, IBV_ACCESS_REMOTE_WRITE | IBV_ACCESS_REMOTE_READ};
        assert(user_post_send(&direct, &wide, &bind, &bad) == 0 && wide.sends.producer == 7 && wide.after_window);
        const uint8_t *u = wqe + 4 * 64;
        assert(u[3] == 0x25 && u[7] == 12 && realmlx5_user_be32(u + 12) == 0x1234a0 && u[16] == 0x90 && u[21] == 4 &&
               realmlx5_user_be32(u + 24) == 0 && realmlx5_user_be32(u + 28) == 0x203c2041 && u[66] == 0x30 &&
               realmlx5_user_be32(u + 68) == 0xffffffa1 && realmlx5_user_be32(u + 84) == 0x100800 &&
               realmlx5_user_be32(u + 92) == 4096 && realmlx5_user_be32(u + 128) == 4096 &&
               realmlx5_user_be32(u + 132) == 0x7700 && realmlx5_user_be32(u + 140) == 0x100800);
        // The request after a window change waits for reads in flight.
        wr.num_sge = 1;
        assert(user_post_send(&direct, &wide, &wr, &bad) == 0 && wide.sends.producer == 8 &&
               (wqe[7 * 64 + 11] & 0x20) && !wide.after_window);
        // Outside the region, beyond its rights, on a region not made for
        // windows, or with another key's index: refused, nothing written.
        bind.bind_mw.bind_info.length = 8192;
        assert(user_post_send(&direct, &wide, &bind, &bad) == EINVAL && wide.sends.producer == 8);
        bind.bind_mw.bind_info.length = 4096;
        region.access = IBV_ACCESS_MW_BIND;
        assert(user_post_send(&direct, &wide, &bind, &bad) == EINVAL);
        region.access = IBV_ACCESS_LOCAL_WRITE;
        assert(user_post_send(&direct, &wide, &bind, &bad) == EINVAL);
        region.access = IBV_ACCESS_LOCAL_WRITE | IBV_ACCESS_MW_BIND;
        bind.bind_mw.rkey = 0x1235a1;
        assert(user_post_send(&direct, &wide, &bind, &bad) == EINVAL && wide.sends.producer == 8);
        // A bind of nothing releases the window: two blocks, the key free again.
        bind.bind_mw.rkey = 0x1234a1;
        bind.bind_mw.bind_info.length = 0;
        assert(user_post_send(&direct, &wide, &bind, &bad) == 0 && wide.sends.producer == 10 && wqe[8 * 64 + 7] == 8 &&
               wqe[8 * 64 + 64] == 0x40);
        // A queue pair of one block per request takes no window request.
        assert(user_post_send(&direct, &qp, &bind, &bad) == EINVAL);
    }

    // To INIT: local write is not passed on; the remote rights (atomic
    // among them, for the kernel to grant or not) and everything else are, and the caller's own
    // attributes are left as given.
    struct ibv_qp_attr attr = {0};
    attr.qp_state = IBV_QPS_INIT;
    attr.port_num = 1;
    attr.qp_access_flags =
        IBV_ACCESS_LOCAL_WRITE | IBV_ACCESS_REMOTE_WRITE | IBV_ACCESS_REMOTE_READ | IBV_ACCESS_REMOTE_ATOMIC;
    const int init_mask = IBV_QP_STATE | IBV_QP_PKEY_INDEX | IBV_QP_PORT | IBV_QP_ACCESS_FLAGS;
    qp_modifies = 0;
    assert(modify_qp(user_posted, &attr, init_mask) == 0 && qp_modifies == 1 && modified_mask == init_mask);
    assert(modified.qp_access_flags == (IBV_ACCESS_REMOTE_WRITE | IBV_ACCESS_REMOTE_READ | IBV_ACCESS_REMOTE_ATOMIC) &&
           modified.port_num == 1 && modified.qp_state == IBV_QPS_INIT);
    assert(attr.qp_access_flags ==
           (IBV_ACCESS_LOCAL_WRITE | IBV_ACCESS_REMOTE_WRITE | IBV_ACCESS_REMOTE_READ | IBV_ACCESS_REMOTE_ATOMIC));
    // To RTR: the flow label and traffic class reach the kernel untouched.
    struct ibv_qp_attr rtr = {0};
    rtr.qp_state = IBV_QPS_RTR;
    rtr.ah_attr.is_global = 1;
    rtr.ah_attr.grh.flow_label = 0xabcde;
    rtr.ah_attr.grh.traffic_class = 106;
    rtr.qp_access_flags = IBV_ACCESS_REMOTE_ATOMIC; // not named by the mask: not looked at
    assert(modify_qp(user_posted, &rtr, IBV_QP_STATE | IBV_QP_AV) == 0 && qp_modifies == 2);
    assert(modified.ah_attr.grh.flow_label == 0xabcde && modified.ah_attr.grh.traffic_class == 106 &&
           modified.qp_access_flags == IBV_ACCESS_REMOTE_ATOMIC);

    // Registration: remote atomic reaches the kernel with the other
    // rights, and what was refused before still is.
    static uint8_t memory[16384];
    mr_registers = 0;
    struct ibv_mr *mr = register_mr(&pd, memory, sizeof(memory), (uintptr_t)memory,
                                    IBV_ACCESS_LOCAL_WRITE | IBV_ACCESS_REMOTE_WRITE | IBV_ACCESS_REMOTE_READ |
                                        IBV_ACCESS_REMOTE_ATOMIC);
    assert(mr && mr_registers == 1 &&
           registered_access ==
               (IBV_ACCESS_LOCAL_WRITE | IBV_ACCESS_REMOTE_WRITE | IBV_ACCESS_REMOTE_READ | IBV_ACCESS_REMOTE_ATOMIC));
    free(mr);
    mr = register_mr(&pd, memory, sizeof(memory), (uintptr_t)memory, IBV_ACCESS_REMOTE_READ | IBV_ACCESS_REMOTE_ATOMIC);
    assert(mr && mr_registers == 2 && registered_access == (IBV_ACCESS_REMOTE_READ | IBV_ACCESS_REMOTE_ATOMIC));
    free(mr);
    // An optional right (relaxed ordering, 1<<20) is ignored, not refused.
    mr = register_mr(&pd, memory, sizeof(memory), (uintptr_t)memory, IBV_ACCESS_REMOTE_READ | (1 << 20));
    assert(mr && mr_registers == 3 && registered_access == IBV_ACCESS_REMOTE_READ);
    free(mr);
    mr_registers = 2;
    assert(!register_mr(&pd, memory, sizeof(memory), (uintptr_t)memory,
                        IBV_ACCESS_REMOTE_WRITE | IBV_ACCESS_REMOTE_ATOMIC) &&
           errno == EINVAL && mr_registers == 2); // remote write still needs local write
    assert(!register_mr(&pd, memory, sizeof(memory), (uintptr_t)memory, IBV_ACCESS_LOCAL_WRITE | (1 << 5)) &&
           errno == EINVAL && mr_registers == 2);

    assert(destroy_qp(kernel_posted) == 0 && destroy_qp(user_posted) == 0 && destroy_qp(small) == 0 &&
           qp_destroys == 3);
    pthread_mutex_destroy(&mc.lock);
    puts("PASS userspace provider grants inline data down, drops local-write and remote-atomic rights, and passes the "
         "flow label and traffic class on");
}

// The mlx5dv calls: what an application is handed, and what plain verbs then
// refuse on the same objects.
static void direct_verbs(void) {
    static struct realmlx5_context mc;
    memset(&mc, 0, sizeof(mc));
    static uint8_t uar[REALMLX5_QUEUE_PAGE_BYTES], queue[REALMLX5_QUEUE_PAGE_BYTES], cq_page[16384], srq_page[32768];
    mc.vctx.context.abi_compat = __VERBS_ABI_IS_EXTENDED;
    mc.vctx.context.ops.post_send = realmlx5_post_send;
    mc.vctx.context.ops.poll_cq = poll_cq;
    assert(!pthread_mutex_init(&mc.lock, NULL));
    struct ibv_context *ctx = &mc.vctx.context;
    struct realmlx5_cq cq = {0};
    cq.log = 5;
    cq.cq.context = ctx;
    cq.cq.handle = 9;
    cq.observation = cq_page;
    cq.consume = 1;
    realmlx5_cq_set_number(cq_page, 5, 0x4d2);
    realmlx5_cq_set_live(cq_page, 5, 1);
    struct realmlx5_dv_cq dcq;
    struct realmlx5_dv_obj obj;
    memset(&obj, 0, sizeof(obj));
    obj.cq.in = &cq.cq;
    obj.cq.out = &dcq;
    // Only where this process posts: there is no doorbell page otherwise.
    assert(mlx5dv_init_obj(&obj, REALMLX5_DV_CQ) == EOPNOTSUPP && errno == EOPNOTSUPP && !maps);
    mc.user_post = 1;
    create_whole = 1;
    mc.uar = uar;
    // The kernel's refusal is the caller's.
    map_result = NULL;
    assert(mlx5dv_init_obj(&obj, REALMLX5_DV_CQ) == EBUSY && maps == 1 && !cq.own);
    // Completions this library reported and the kernel has not consumed.
    cq.pending_count = 1;
    assert(mlx5dv_init_obj(&obj, REALMLX5_DV_CQ) == EBUSY && maps == 1);
    cq.pending_count = 0;
    static uint8_t owned[16384];
    map_result = owned;
    assert(mlx5dv_init_obj(&obj, REALMLX5_DV_CQ) == 0 && maps == 2 && cq.own == owned);
    assert(map_offset == (int64_t)((REALMLX5_CQ_OWN_PAGE_BASE + 9) * REALMLX5_QUEUE_PAGE_BYTES) &&
           map_length == realmlx5_cq_map_bytes(5) && map_protection == (PROT_READ | PROT_WRITE));
    assert(dcq.buf == owned && (uint8_t *)dcq.dbrec == owned + realmlx5_cq_dbr_offset(5) && dcq.cqe_cnt == 32 &&
           dcq.cqe_size == 64 && dcq.cqn == 0x4d2 && dcq.cq_uar == uar);
    // Asked again: the same answer, no second mapping.
    assert(mlx5dv_init_obj(&obj, REALMLX5_DV_CQ) == 0 && maps == 2);
    struct ibv_wc wc;
    kernel_polls = 0;
    assert(poll_cq(&cq.cq, 1, &wc) == 0 && !kernel_polls);

    // A queue pair: only one this process posts to, on queues handed over.
    struct realmlx5_cq other = {0};
    other.log = 5;
    other.cq.context = ctx;
    other.observation = cq_page;
    other.consume = 1;
    struct realmlx5_qp qp = {0};
    qp.layout = L5;
    qp.queue = queue;
    qp.user_posted = 1;
    qp.qp.context = ctx;
    qp.qp.qp_num = 0x55;
    qp.qp.send_cq = &cq.cq;
    qp.qp.recv_cq = &other.cq;
    struct realmlx5_dv_qp dqp;
    memset(&obj, 0, sizeof(obj));
    obj.qp.in = &qp.qp;
    obj.qp.out = &dqp;
    // Asked only for its sizes, on queues not handed over: answered.
    assert(mlx5dv_init_obj(&obj, REALMLX5_DV_QP) == 0 && qp.raw && dqp.sq.wqe_cnt == 32);
    qp.raw = 0;
    qp.qp.recv_cq = &cq.cq;
    qp.sends.producer = 1;
    assert(mlx5dv_init_obj(&obj, REALMLX5_DV_QP) == EBUSY && !qp.raw);
    qp.sends.producer = 0;
    qp.user_posted = 0;
    assert(mlx5dv_init_obj(&obj, REALMLX5_DV_QP) == EOPNOTSUPP);
    qp.user_posted = 1;
    assert(mlx5dv_init_obj(&obj, REALMLX5_DV_QP) == 0 && qp.raw);
    assert((uint8_t *)dqp.dbrec == queue + 4096 && dqp.sq.buf == queue + 512 && dqp.sq.wqe_cnt == 32 &&
           dqp.sq.stride == 64 && dqp.rq.buf == queue && dqp.rq.wqe_cnt == 32 && dqp.rq.stride == 16 &&
           dqp.bf.reg == uar + REALMLX5_UAR_DOORBELL && dqp.bf.size == 0);
    struct ibv_send_wr wr = {0}, *bad = NULL;
    struct ibv_recv_wr recv = {0}, *bad_recv = NULL;
    assert(realmlx5_post_send(&qp.qp, &wr, &bad) == EOPNOTSUPP && bad == &wr &&
           realmlx5_post_recv(&qp.qp, &recv, &bad_recv) == EOPNOTSUPP);
    for (unsigned i = 0; i < sizeof(queue); ++i)
        assert(queue[i] == 0 && uar[i] == 0);
    // A write-combined page with 256-byte banks is named as BlueFlame.
    qp.blueflame = 1;
    mc.bf_bank_bytes = 256;
    assert(mlx5dv_init_obj(&obj, REALMLX5_DV_QP) == 0 && dqp.bf.size == 256);
    mc.bf_bank_bytes = 128;
    assert(mlx5dv_init_obj(&obj, REALMLX5_DV_QP) == 0 && dqp.bf.size == 0);
    // A DC target has no queues.
    struct realmlx5_qp target = {0};
    target.dc = 2;
    target.qp.context = ctx;
    obj.qp.in = &target.qp;
    memset(&dqp, 0xff, sizeof(dqp));
    assert(mlx5dv_init_obj(&obj, REALMLX5_DV_QP) == 0 && !dqp.sq.buf && !dqp.dbrec);

    // A shared receive queue: a list nothing was posted to.
    struct realmlx5_user_record records[32];
    struct realmlx5_srq srq = {0};
    srq.srq.context = ctx;
    srq_page[realmlx5_srq_form_offset(5)] = REALMLX5_SRQ_FORM_RING;
    realmlx5_user_srq_bind(&srq.user, srq_page, records, 5);
    struct realmlx5_dv_srq dsrq;
    memset(&obj, 0, sizeof(obj));
    obj.srq.in = &srq.srq;
    obj.srq.out = &dsrq;
    assert(mlx5dv_init_obj(&obj, REALMLX5_DV_SRQ) == EOPNOTSUPP && !srq.raw);
    srq_page[realmlx5_srq_form_offset(5)] = REALMLX5_SRQ_FORM_LIST;
    realmlx5_user_srq_bind(&srq.user, srq_page, records, 5);
    srq.user.posted = 1;
    assert(mlx5dv_init_obj(&obj, REALMLX5_DV_SRQ) == EBUSY);
    srq.user.posted = 0;
    dsrq.comp_mask = 1;
    assert(mlx5dv_init_obj(&obj, REALMLX5_DV_SRQ) == 0 && srq.raw && dsrq.buf == srq_page &&
           (uint8_t *)dsrq.dbrec == srq_page + realmlx5_srq_dbr_offset(5) && dsrq.stride == 32 && dsrq.head == 0 &&
           dsrq.tail == 31 && dsrq.comp_mask == 0);
    assert(post_srq_recv(&srq.srq, &recv, &bad_recv) == EOPNOTSUPP);

    // An address handle: the 48 bytes a request carries.
    struct realmlx5_ah ah = {0};
    ah.ah.context = ctx;
    struct realmlx5_dv_ah dah = {0};
    memset(&obj, 0, sizeof(obj));
    obj.ah.in = &ah.ah;
    obj.ah.out = &dah;
    assert(mlx5dv_init_obj(&obj, REALMLX5_DV_AH) == 0 && dah.av == ah.av);
    {
        // A destination the interface has no hardware address for is refused
        // here: the kernel is never asked (macOS's own resolver would hand
        // its failure back as a handle).
        struct ibv_pd apd = {0};
        apd.context = ctx;
        struct ibv_ah_attr aa;
        memset(&aa, 0, sizeof(aa));
        aa.is_global = 1;
        aa.port_num = 1;
        neighbor_known = 0;
        neighbor_asked = 0;
        errno = 0;
        assert(create_ah(&apd, &aa) == NULL && errno == EHOSTUNREACH && neighbor_asked == 1);
        neighbor_known = 1;
        // A handle to the port itself is made here, with the port's own
        // hardware address, and the kernel hears of neither it nor its end.
        ah_own = 1;
        neighbor_asked = 0;
        aa.grh.sgid_index = 2;
        aa.grh.hop_limit = 255;
        struct ibv_ah *own = create_ah(&apd, &aa);
        assert(own && !neighbor_asked && ((struct realmlx5_ah *)own)->local &&
               !memcmp(((struct realmlx5_ah *)own)->av + 20, own_mac, 6) &&
               ((struct realmlx5_ah *)own)->av[27] == 255 && destroy_ah(own) == 0);
        ah_own = 0;
    }
    // What is not offered, and somebody else's context.
    assert(mlx5dv_init_obj(&obj, 128) == EOPNOTSUPP && mlx5dv_init_obj(&obj, 0) == EOPNOTSUPP &&
           mlx5dv_init_obj(NULL, REALMLX5_DV_CQ) == EOPNOTSUPP);
    struct ibv_context foreign = {0};
    struct realmlx5_cq theirs = {0};
    theirs.cq.context = &foreign;
    memset(&obj, 0, sizeof(obj));
    obj.cq.in = &theirs.cq;
    obj.cq.out = &dcq;
    assert(mlx5dv_init_obj(&obj, REALMLX5_DV_CQ) == EINVAL);
    // The kernel's copy of a datagram's completion has no header flag: the
    // cross-check compares the rest, and an immediate where there is one.
    {
        struct ibv_wc seen;
        memset(&seen, 0, sizeof(seen));
        seen.wr_id = 7;
        seen.opcode = IBV_WC_RECV;
        seen.imm_data = 0x1234;
        struct realmlx5_user_completion mine;
        memset(&mine, 0, sizeof(mine));
        mine.user = 1;
        mine.counter = 7;
        mine.opcode = 128;
        mine.flags = 1;
        mine.immediate = 0x9999;
        assert(same(&seen, &mine));
        seen.wc_flags = 2;
        mine.flags = 3;
        assert(!same(&seen, &mine));
        mine.immediate = 0x1234;
        assert(same(&seen, &mine));
        mine.flags = 1;
        assert(!same(&seen, &mine));
    }
    // The device query writes its first three members and nothing after.
    struct {
        uint8_t version;
        uint64_t flags, comp_mask;
        uint64_t after;
    } query;
    memset(&query, 0xee, sizeof(query));
    assert(mlx5dv_query_device(ctx, &query) == 0 && query.version == 0 && query.flags == 0 && query.comp_mask == 0 &&
           query.after == 0xeeeeeeeeeeeeeeeeull);
    assert(mlx5dv_query_device(&foreign, &query) == EOPNOTSUPP);
    // A process posts for itself unless it says otherwise; asking about
    // mlx5dv marks it besides.
    raw_wanted = 0;
    assert(!mlx5dv_is_supported(NULL) && !raw_wanted &&
           user_post_requested() == (getenv("REALMLX5_USER_POST") ? user_post_requested() : 1));
    struct realmlx5_device device;
    memset(&device, 0, sizeof(device));
    device.ops = &device_ops;
    assert(mlx5dv_is_supported(&device.device) && raw_wanted);
    if (!getenv("REALMLX5_USER_POST")) assert(user_post_requested() == 1);
    raw_wanted = 0;
    // Destroying the completion queue unmaps both views.
    cq_destroys = 0;
    unmaps = 0;
    cq_destroy_error = 0;
    unmap_error = 0;
    struct realmlx5_cq *heap = calloc(1, sizeof(*heap));
    assert(heap);
    *heap = cq;
    assert(!pthread_mutex_init(&heap->poll_lock, NULL));
    assert(destroy_cq(&heap->cq) == 0 && cq_destroys == 1 && unmaps == 2);
    pthread_mutex_destroy(&mc.lock);
    puts("PASS mlx5dv: completion queue, queue pair, shared receive queue and address handle are handed over once, to "
         "their own context, and plain verbs then leave them alone");
}

// What is asked after creation, as far as the library answers by itself:
// what it refuses never reaches the kernel.
static void later_requests(void) {
    struct realmlx5_srq srq;
    memset(&srq, 0, sizeof(srq));
    srq.user.log = 5;
    struct ibv_srq_attr attr;
    memset(&attr, 0, sizeof(attr));
    assert(modify_srq(&srq.srq, NULL, 2) == EINVAL && modify_srq(&srq.srq, &attr, 4) == EINVAL);
    assert(modify_srq(&srq.srq, &attr, 1) == EINVAL &&
           modify_srq(&srq.srq, &attr, 3) == EINVAL); // the size does not change
    assert(modify_srq(&srq.srq, &attr, 0) == 0);
    attr.srq_limit = 31;
    assert(modify_srq(&srq.srq, &attr, 2) == EINVAL); // not below the whole queue
    srq.raw = 1;
    attr.srq_limit = 4;
    assert(modify_srq(&srq.srq, &attr, 2) == EOPNOTSUPP);
    srq.raw = 0;
    srq.kernel_destroyed = 1;
    assert(modify_srq(&srq.srq, &attr, 2) == EIO);
    // A queue the kernel no longer has answers its size alone.
    memset(&attr, 0xff, sizeof(attr));
    assert(query_srq(&srq.srq, &attr) == 0 && attr.max_wr == 31 && attr.max_sge == 1 && !attr.srq_limit);
    struct ibv_cq cq;
    memset(&cq, 0, sizeof(cq));
    cq.cqe = 255;
    assert(resize_cq(&cq, 0) == EINVAL && resize_cq(&cq, 1) == 0 && resize_cq(&cq, 255) == 0 &&
           resize_cq(&cq, 256) == EOPNOTSUPP);
    struct realmlx5_modify_cq_attr moderate = {2, 1, 1};
    assert(modify_cq(&cq, NULL) == EINVAL && modify_cq(&cq, &moderate) == EINVAL);
    moderate.attr_mask = 1;
    moderate.cq_period = 4096;
    assert(modify_cq(&cq, &moderate) == EINVAL);
    struct realmlx5_qp qp;
    memset(&qp, 0, sizeof(qp));
    qp.kernel_destroyed = 1;
    union ibv_gid group;
    memset(&group, 0xff, sizeof(group));
    assert(attach_mcast(&qp.qp, NULL, 0) == EINVAL && attach_mcast(&qp.qp, &group, 0) == EIO &&
           detach_mcast(&qp.qp, &group, 0) == EIO);
    puts("PASS later requests in the library: a shared queue's limit, a completion queue's size and moderation, and "
         "groups, as far as it answers itself");
}
int main(int argc, char **argv) {
    if (argc == 1 || !strcmp(argv[1], "dv")) direct_verbs();
    if (argc == 1 || !strcmp(argv[1], "blueflame")) blueflame_arms();
    if (argc == 1 || !strcmp(argv[1], "post")) retired_post();
    if (argc == 1 || !strcmp(argv[1], "poll")) retired_poll();
    if (argc == 1 || !strcmp(argv[1], "mismatch")) fresh_mismatch();
    if (argc == 1 || !strcmp(argv[1], "destroy")) destroy_retries();
    if (argc == 1 || !strcmp(argv[1], "later")) later_requests();
    if (argc == 1 || !strcmp(argv[1], "flags")) standard_application_flags();
    if (argc == 1 || !strcmp(argv[1], "table")) {
        qp_table();
        puts("PASS userspace QP table: 1024 QPs found by number, the limit, a wrapped cluster, a reused number and "
             "removal in any order");
    }
    puts("PASS real userspace provider rejects retired-CQ posting and never exposes raw completion counters");
    return 0;
}
