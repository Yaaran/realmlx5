/* SPDX-License-Identifier: Apache-2.0 */
/* Hardware check for the per-context object limits. Creates one protection
 * domain and then the requested number of completion queues, RC queue pairs
 * and 16 KiB memory regions on one device, reports how far each kind got and
 * how long it took, and returns everything. Nothing is connected and no
 * data is sent. With a count equal to the provider's per-context limit it
 * also asks for one more and expects ENOMEM.
 *
 *   object-limit-check <device> [cqs [qps [regions]]] [--exit]
 *
 * --exit leaves every object in place and exits normally, so the kernel has
 * to return them when the process's context is deallocated. Run the check
 * once more afterwards: it only passes if that room came back.
 * REALMLX5_USER_POST=1 makes the queue pairs user-posted, which also maps
 * each queue pair's and completion queue's buffer. Start with small counts. */
#include <infiniband/verbs.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "../../driver/abi/cx5_limits.h"

#define REGION_BYTES 16384u
static int failures;
static void check(int ok, const char *name) {
    printf("OBJECT_LIMIT_CHECK %s=%s\n", name, ok ? "PASS" : "FAIL");
    failures += !ok;
}
static double now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec * 1e3 + (double)t.tv_nsec / 1e6;
}
static struct ibv_qp *make_qp(struct ibv_pd *pd, struct ibv_cq *cq) {
    struct ibv_qp_init_attr attr = {0};
    attr.send_cq = attr.recv_cq = cq;
    attr.qp_type = IBV_QPT_RC;
    attr.sq_sig_all = 1;
    attr.cap.max_send_wr = attr.cap.max_recv_wr = 31;
    attr.cap.max_send_sge = attr.cap.max_recv_sge = 1;
    return ibv_create_qp(pd, &attr);
}
static unsigned count_argument(const char *text, unsigned maximum, int *bad) {
    char *end = NULL;
    const unsigned long value = strtoul(text, &end, 10);
    if (!*text || *end || value < 1 || value > maximum) {
        *bad = 1;
        return 0;
    }
    return (unsigned)value;
}
int main(int argc, char **argv) {
    int leave = 0, bad = 0;
    const char *name = NULL;
    unsigned counts[3] = {64, 64, 64}, given = 0;
    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--exit"))
            leave = 1;
        else if (!name)
            name = argv[i];
        else if (given < 3) {
            counts[given] =
                count_argument(argv[i], given == 2 ? REALMLX5_CONTEXT_REGIONS : REALMLX5_CONTEXT_OBJECTS, &bad);
            ++given;
        } else
            bad = 1;
    }
    if (!name || bad) {
        fprintf(stderr,
                "usage: %s <device> [cqs [qps [regions]]] [--exit]\n"
                "  cqs, qps: 1..%u (default 64); regions: 1..%u (default 64)\n",
                argv[0], REALMLX5_CONTEXT_OBJECTS, REALMLX5_CONTEXT_REGIONS);
        return 2;
    }
    const unsigned cqs = counts[0], qps = counts[1], regions = counts[2];
    int listed = 0;
    struct ibv_device **devices = ibv_get_device_list(&listed), *device = NULL;
    for (int i = 0; devices && i < listed; ++i)
        if (!strcmp(ibv_get_device_name(devices[i]), name)) device = devices[i];
    struct ibv_context *ctx = device ? ibv_open_device(device) : NULL;
    if (!ctx) {
        fprintf(stderr, "cannot open %s\n", name);
        return 1;
    }
    struct ibv_device_attr limits = {0};
    if (!ibv_query_device(ctx, &limits))
        printf("OBJECT_LIMIT_CHECK device max_qp=%d max_cq=%d max_mr=%d max_pd=%d\n", limits.max_qp, limits.max_cq,
               limits.max_mr, limits.max_pd);
    struct ibv_pd *pd = ibv_alloc_pd(ctx);
    if (!pd) {
        fprintf(stderr, "alloc_pd failed: %s\n", strerror(errno));
        return 1;
    }
    struct ibv_cq **cq = calloc(cqs, sizeof(*cq));
    struct ibv_qp **qp = calloc(qps, sizeof(*qp));
    struct ibv_mr **mr = calloc(regions, sizeof(*mr));
    void *memory = NULL;
    if (!cq || !qp || !mr || posix_memalign(&memory, REGION_BYTES, (size_t)regions * REGION_BYTES)) return 1;
    memset(memory, 0, (size_t)regions * REGION_BYTES);

    unsigned made = 0;
    int error = 0;
    double start = now_ms();
    for (; made < cqs; ++made)
        if (!(cq[made] = ibv_create_cq(ctx, 31, NULL, NULL, 0))) {
            error = errno;
            break;
        }
    printf("OBJECT_LIMIT_CHECK cqs=%u/%u ms=%.1f%s%s\n", made, cqs, now_ms() - start, made < cqs ? " error=" : "",
           made < cqs ? strerror(error) : "");
    check(made == cqs, "cqs_created");
    const unsigned made_cqs = made;
    if (made_cqs == REALMLX5_CONTEXT_OBJECTS) {
        errno = 0;
        struct ibv_cq *extra = ibv_create_cq(ctx, 31, NULL, NULL, 0);
        error = errno;
        check(!extra && error == ENOMEM, "cq_one_past_refused");
        if (extra) ibv_destroy_cq(extra);
    }
    made = 0;
    start = now_ms();
    for (; made_cqs && made < qps; ++made)
        if (!(qp[made] = make_qp(pd, cq[made % made_cqs]))) {
            error = errno;
            break;
        }
    printf("OBJECT_LIMIT_CHECK qps=%u/%u ms=%.1f%s%s\n", made, qps, now_ms() - start, made < qps ? " error=" : "",
           made < qps ? strerror(error) : "");
    check(made == qps, "qps_created");
    const unsigned made_qps = made;
    if (made_qps == REALMLX5_CONTEXT_OBJECTS) {
        errno = 0;
        struct ibv_qp *extra = make_qp(pd, cq[0]);
        error = errno;
        check(!extra && error == ENOMEM, "qp_one_past_refused");
        if (extra) ibv_destroy_qp(extra);
    }
    made = 0;
    start = now_ms();
    for (; made < regions; ++made)
        if (!(mr[made] = ibv_reg_mr(pd, (uint8_t *)memory + (size_t)made * REGION_BYTES, REGION_BYTES,
                                    IBV_ACCESS_LOCAL_WRITE | IBV_ACCESS_REMOTE_READ | IBV_ACCESS_REMOTE_WRITE))) {
            error = errno;
            break;
        }
    printf("OBJECT_LIMIT_CHECK regions=%u/%u ms=%.1f%s%s\n", made, regions, now_ms() - start,
           made < regions ? " error=" : "", made < regions ? strerror(error) : "");
    check(made == regions, "regions_created");
    const unsigned made_regions = made;
    if (made_regions == REALMLX5_CONTEXT_REGIONS) {
        errno = 0;
        struct ibv_mr *extra = ibv_reg_mr(pd, memory, REGION_BYTES, IBV_ACCESS_LOCAL_WRITE);
        error = errno;
        check(!extra && error == ENOMEM, "region_one_past_refused");
        if (extra) ibv_dereg_mr(extra);
    }
    if (leave) {
        // The kernel must return all of it when this context goes.
        printf("OBJECT_LIMIT_CHECK result=%s left=%u\n", failures ? "FAIL" : "PASS",
               made_cqs + made_qps + made_regions + 1);
        fflush(stdout);
        return failures ? 1 : 0;
    }
    unsigned refused = 0;
    start = now_ms();
    for (unsigned i = made_qps; i--;)
        refused += ibv_destroy_qp(qp[i]) != 0;
    for (unsigned i = made_regions; i--;)
        refused += ibv_dereg_mr(mr[i]) != 0;
    for (unsigned i = made_cqs; i--;)
        refused += ibv_destroy_cq(cq[i]) != 0;
    refused += ibv_dealloc_pd(pd) != 0;
    printf("OBJECT_LIMIT_CHECK destroyed ms=%.1f refused=%u\n", now_ms() - start, refused);
    check(!refused, "all_destroyed");
    check(ibv_close_device(ctx) == 0, "context_closed");
    ibv_free_device_list(devices);
    free(memory);
    free(cq);
    free(qp);
    free(mr);
    printf("OBJECT_LIMIT_CHECK result=%s\n", failures ? "FAIL" : "PASS");
    return failures ? 1 : 0;
}
