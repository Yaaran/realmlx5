/* SPDX-License-Identifier: Apache-2.0 */
// Original macOS provider using Apple's exported command helpers and public
// verbs.h. No interposition, fake device enumeration or private provider code.
// The ABI-34 offsets below were checked against the owner's Apple binaries;
// the upstream rdma-core API declarations served as a signature reference.
// Apple's header names this type in its operations table without defining
// it. Declared here first so that the table's entry means this one; the
// public layout follows once the header's own types exist.
struct ibv_mw_bind;
// The XRC types are in the same position; this header declares, includes
// Apple's and defines them, for applications as well.
#define REALMLX5_DV_LIBRARY 1
#include "../abi/apple_verbs_dc.h"
#include "../abi/cx5_dc.h"
struct ibv_mw_bind {
    uint64_t wr_id;
    unsigned int send_flags;
    struct ibv_mw_bind_info bind_info;
};
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/sysctl.h>
#include <stddef.h>
#include <pthread.h>
#include <stdio.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include "../abi/cx5_cq_observer.h"
// The lines that say which path a queue took (REALMLX5_USER_POST and the
// like), on standard error: the test runners require them. An application
// that wants its output clean sets REALMLX5_QUIET=1, in the environment or
// in realmlx5.conf.
static void marker(const char *format, ...) __attribute__((format(printf, 1, 2)));
#include "../abi/cx5_srq_verbs.h"
#include "../abi/cx5_user_completion.h"
#include "../abi/cx5_user_post.h"
#include "../abi/realmlx5_qp_report.h"
#include "../abi/apple_build_ids.h"
#include "../abi/cx5_limits.h"
#include "../abi/cx5_context_join.h"

#define REALMLX5_DRIVER_ID 0x4d434435u
// 3: queue and completion-queue buffers sized per object (cx5_user_post.h,
// cx5_cq_observer.h); a provider and a kernel of different numbers never pair.
#define REALMLX5_ABI 3u
// CQ mapping modes selected by REALMLX5_CQ_MAP at context creation:
//   0  kernel polling only, no mapping;
//   1  read-only observation: userspace skips empty kernel polls (default);
//   2  observation plus userspace completion reporting from the mirrored work
//      records, with every reported completion verified against the kernel's
//      own consumption of the same ring entry.
#define REALMLX5_MODE_OFF 0
#define REALMLX5_MODE_OBSERVE 1
#define REALMLX5_MODE_CONSUME 2
// Kernel catch-up cadence for mode 2: acknowledge reported completions at the
// next post once this many are outstanding, and inside poll as a safety valve.
#define REALMLX5_ACK_BATCH 8u
#define REALMLX5_ACK_SAFETY 24u
// Per-context tables mirror the kernel's per-context bound (cx5_limits.h).
// QPs are found by number for every decoded completion, so they sit in an
// open-addressed table of twice as many slots; CQs are only walked by
// control paths.
#define REALMLX5_OBJECTS REALMLX5_CONTEXT_OBJECTS
#define REALMLX5_QP_SLOT_LOG 11u
#define REALMLX5_QP_SLOTS (1u << REALMLX5_QP_SLOT_LOG)
_Static_assert(REALMLX5_QP_SLOTS == 2u * REALMLX5_OBJECTS, "QP table must have two slots per permitted QP");
struct realmlx5_vmr {
    struct ibv_mr mr;
    int type, access;
};
struct realmlx5_cq {
    struct ibv_cq cq;
    void *observation;
    unsigned log; // Ring size the kernel created, from the entries it granted.
    int wide;     // 128-byte entries: half as many as `log`, the buffer's layout, says.
    pthread_mutex_t poll_lock;
    unsigned empty_polls;
    // Mode 2 state, guarded by the owning context lock.
    int consume, retired, kernel_destroyed;
    unsigned ahead; // Reported to the application, not yet consumed by the kernel.
    struct realmlx5_user_completion pending[REALMLX5_USER_SLOTS];
    unsigned pending_head, pending_count;
    // Handed to the application (mlx5dv_init_obj): the whole buffer mapped
    // writable. From then on this library and the kernel leave it alone.
    void *own;
};
// An address handle: the route of a DC request as the device reads it
// (rdma-core's mlx5_wqe_av), without the target and its key.
// `local`: made here without the kernel (a handle to the port itself).
struct realmlx5_ah {
    struct ibv_ah ah;
    uint8_t av[REALMLX5_DC_ADDRESS_BYTES];
    int local;
};
// What Apple's library keeps beside an XRC domain (rdma-core's verbs_xrcd).
struct realmlx5_xrcd {
    struct ibv_xrcd xrcd;
    uint32_t comp_mask, handle;
};
struct realmlx5_srq {
    struct ibv_srq srq;
    // The library's extended creation fills these, in rdma-core's
    // verbs_srq order: the type, the domain, the CQ and the queue's number.
    uint32_t srq_type;
    void *xrcd;
    struct ibv_cq *cq;
    uint32_t srq_num;
    struct realmlx5_user_srq user; // Guarded by the owning context lock.
    unsigned map_bytes;
    int kernel_destroyed;
    int raw; // The application keeps the queue itself.
};
struct realmlx5_qp {
    // The library's extended creation and open write a mask and the domain
    // 0x180 bytes in (rdma-core's verbs_qp, whose first member is larger
    // than Apple's public ibv_qp).
    union {
        struct ibv_qp qp;
        uint8_t verbs_room[0x180];
    };
    uint32_t verbs_mask;
    void *verbs_xrcd;
    // XRC: 1 an initiator, 2 a target, 3 another process's target, opened.
    int xrc;
    // DC: 1 an initiator, 2 a target. An initiator's requests each carry
    // the destination last set (realmlx5_dc_address), in the device's layout.
    int dc, dc_addressed;
    uint8_t dc_address[REALMLX5_DC_ADDRESS_BYTES];
    int datagram; // Unreliable datagram: every request names its destination (wr.ud).
    int uc;       // Unreliable connected: sends and writes only.
    // Connection-establishment options: whether the device takes any, what
    // the next modify carries, and what was last answered or set.
    int ece_offered;
    uint32_t ece_set, ece_got;
    struct realmlx5_srq *shared; // Receives come from this queue when set.
    struct realmlx5_user_queue sends, receives;
    // User-posted QP: its own work-queue page is mapped writable and the
    // kernel refuses to post to it; the mirror producer is the real producer.
    uint8_t *queue;
    int user_posted, kernel_destroyed;
    int signal_all; // Created to signal every send, whatever a request says.
    struct realmlx5_queue_layout layout;
    // Mirror records for queues deeper than the built-in 32 slots.
    struct realmlx5_user_record *records;
    // Single-WQE posts go through a BlueFlame bank of the context's
    // write-combined UAR page when the kernel published a bank size for it.
    int blueflame;
    // Blocks each request has room for, the scatter entries and inline
    // bytes that were granted, and whether the next request follows a
    // window change (it then waits for reads in flight).
    unsigned blocks, send_sge, send_inline;
    int after_window;
    int raw; // The application writes the queues itself (mlx5dv_init_obj).
};
struct realmlx5_mw {
    struct ibv_mw mw;
};
// Userspace BlueFlame arms selected by REALMLX5_USER_BF (requires REALMLX5_USER_POST=1):
//   0    unset: ordinary device-memory UAR page and 8-byte doorbell (0.1.15 behaviour);
//   64   write-combined UAR page, one 64-byte WQEBB per post as a NEON burst;
//   128  write-combined UAR page, the WQEBB plus 64 zero bytes as scalar
//        stores, the kernel path's exact pattern;
//   64s  write-combined UAR page, 64 bytes as scalar stores;
//   db   write-combined UAR page, ordinary 8-byte doorbell (mapping effect only).
#define REALMLX5_BF_OFF 0
#define REALMLX5_BF_64 1
#define REALMLX5_BF_128 2
#define REALMLX5_BF_64S 3
#define REALMLX5_BF_DOORBELL 4
// Apple allocates the verbs context at offset zero of our request; the
// remainder is provider-private state for the mirrored queues of mode 2.
struct realmlx5_context {
    struct verbs_context vctx;
    // A context opened with MLX5DV_CONTEXT_FLAGS_DEVX: the command channel
    // it is joined to (devx_verbs.c), closed with it.
    void *devx;
    int cq_mode;
    // REALMLX5_USER_POST=1: the context's UAR page is mapped writable and every
    // QP created afterwards is posted from userspace with direct doorbells.
    int user_post;
    volatile uint8_t *uar;
    // REALMLX5_USER_BF: the UAR page was mapped write-combined (uar_wc) and
    // BlueFlame posts alternate between the two banks of its register.
    int bf_mode, uar_wc, bf_vector;
    unsigned bf_bytes, bf_bank_bytes, bf_bank;
    pthread_mutex_t lock;
    struct realmlx5_qp *qps[REALMLX5_QP_SLOTS];
    unsigned qp_count;
    struct realmlx5_cq *cqs[REALMLX5_OBJECTS];
    unsigned shared_queues; // Shared receive queues this context has created.
    // XRC receive queues, found by the number a completion names.
    struct realmlx5_srq *xrc_queues[REALMLX5_XRC_QUEUES];
};
// Apple's discovery fast path walks 24-byte entries before match_device;
// a null table is not accepted when a kernel interface has a driver ID.
struct realmlx5_match {
    void *data;
    uint64_t driver_id;
    uint16_t vendor, device;
    uint8_t kind;
};
_Static_assert(sizeof(struct realmlx5_match) == 0x18, "Apple match stride changed");
_Static_assert(offsetof(struct realmlx5_match, kind) == 0x14, "Apple match kind changed");
static const struct realmlx5_match device_matches[] = {{.driver_id = REALMLX5_DRIVER_ID, .kind = 3}, {0}};
struct realmlx5_device_ops {
    const char *name;
    uint32_t minimum, maximum;
    const void *match_table, *static_providers;
    bool (*match_device)(const void *);
    struct verbs_context *(*alloc_context)(struct ibv_device *, int, void *);
    void *import_context;
    void *(*alloc_device)(const void *);
    void (*uninit_device)(void *);
};
struct realmlx5_device {
    struct ibv_device device;
    const struct realmlx5_device_ops *ops;
    int references;
    void *entry[2];
    void *sysfs;
    uint64_t support;
};
_Static_assert(offsetof(struct realmlx5_device, ops) == 0x298, "Apple device ABI changed");
_Static_assert(offsetof(struct realmlx5_device, sysfs) == 0x2b8, "Apple device ABI changed");
_Static_assert(offsetof(struct realmlx5_device_ops, alloc_context) == 0x28, "Apple provider ABI changed");
_Static_assert(offsetof(struct realmlx5_device_ops, alloc_device) == 0x38, "Apple provider ABI changed");
_Static_assert(offsetof(struct verbs_context, context) == 0x140, "Apple context ABI changed");
_Static_assert(sizeof(struct verbs_context) == 0x2a0, "Apple context size changed");
_Static_assert(offsetof(struct realmlx5_context, vctx) == 0, "Provider context must start with the verbs context");
_Static_assert(offsetof(struct realmlx5_vmr, type) == 0x30, "Apple MR ABI changed");

extern void verbs_register_driver_34(const struct realmlx5_device_ops *);
extern void *_verbs_init_and_alloc_context(struct ibv_device *, int, size_t, void *, uint32_t);
extern void verbs_uninit_context(struct verbs_context *);
extern void verbs_set_ops(struct verbs_context *, const void *);
extern int ibv_cmd_get_context(struct verbs_context *, void *, size_t, void *, size_t);
extern int ibv_cmd_query_device_any(struct ibv_context *, const struct ibv_query_device_ex_input *,
                                    struct ibv_device_attr_ex *, size_t, void *, size_t *);
extern int ibv_cmd_query_port(struct ibv_context *, uint8_t, struct ibv_port_attr *, void *, size_t);
extern int ibv_cmd_alloc_pd(struct ibv_context *, struct ibv_pd *, void *, size_t, void *, size_t);
extern int ibv_cmd_dealloc_pd(struct ibv_pd *);
extern int ibv_cmd_create_cq(struct ibv_context *, int, struct ibv_comp_channel *, int, struct ibv_cq *, void *, size_t,
                             void *, size_t);
extern int ibv_cmd_destroy_cq(struct ibv_cq *);
extern int ibv_cmd_create_qp(struct ibv_pd *, struct ibv_qp *, struct ibv_qp_init_attr *, void *, size_t, void *,
                             size_t);
extern int ibv_cmd_modify_qp(struct ibv_qp *, struct ibv_qp_attr *, int, void *, size_t);
extern int ibv_cmd_destroy_qp(struct ibv_qp *);
extern int ibv_cmd_create_ah(struct ibv_pd *, struct ibv_ah *, struct ibv_ah_attr *, void *, size_t);
extern int ibv_cmd_destroy_ah(struct ibv_ah *);
extern int ibv_cmd_alloc_async_fd(struct ibv_context *);
extern int darwin_file_close(int, int);
extern int ibv_cmd_query_qp(struct ibv_qp *, struct ibv_qp_attr *, int, struct ibv_qp_init_attr *, void *, size_t);
extern int ibv_cmd_create_srq(struct ibv_pd *, struct ibv_srq *, struct ibv_srq_init_attr *, void *, size_t, void *,
                              size_t);
extern int ibv_cmd_destroy_srq(struct ibv_srq *);
// As in rdma-core's driver.h. The commands are rdma-core's: 24 bytes for
// the two shared-queue ones, 40 for a completion queue's moderation.
extern int ibv_cmd_modify_srq(struct ibv_srq *, struct ibv_srq_attr *, int, void *, size_t);
extern int ibv_cmd_query_srq(struct ibv_srq *, struct ibv_srq_attr *, void *, size_t);
extern int ibv_cmd_attach_mcast(struct ibv_qp *, const union ibv_gid *, uint16_t);
extern int ibv_cmd_detach_mcast(struct ibv_qp *, const union ibv_gid *, uint16_t);
extern int ibv_cmd_modify_cq(struct ibv_cq *, void *, void *, size_t);
// As in rdma-core's driver.h; read back from Apple's library, which checks
// the same masks and writes the same fields.
extern int ibv_cmd_open_xrcd(struct ibv_context *, struct realmlx5_xrcd *, int, struct ibv_xrcd_init_attr *, void *,
                             size_t, void *, size_t);
extern int ibv_cmd_close_xrcd(struct realmlx5_xrcd *);
extern int ibv_cmd_create_srq_ex(struct ibv_context *, struct realmlx5_srq *, struct ibv_srq_init_attr_ex *, void *,
                                 size_t, void *, size_t);
extern int ibv_cmd_create_qp_ex(struct ibv_context *, struct realmlx5_qp *, struct ibv_qp_init_attr_ex *, void *,
                                size_t, void *, size_t);
extern int ibv_cmd_open_qp(struct ibv_context *, struct realmlx5_qp *, int, struct ibv_qp_open_attr *, void *, size_t,
                           void *, size_t);
extern int ibv_cmd_reg_mr(struct ibv_pd *, void *, size_t, uint64_t, int, struct realmlx5_vmr *, void *, size_t, void *,
                          size_t);
extern int ibv_cmd_dereg_mr(struct realmlx5_vmr *);
extern int ibv_cmd_rereg_mr(struct realmlx5_vmr *, uint32_t, void *, size_t, uint64_t, int, struct ibv_pd *, void *,
                            size_t, void *, size_t);
extern int ibv_cmd_alloc_mw(struct ibv_pd *, enum ibv_mw_type, struct ibv_mw *, void *, size_t, void *, size_t);
extern int ibv_cmd_dealloc_mw(struct ibv_mw *);
extern int ibv_cmd_poll_cq(struct ibv_cq *, int, struct ibv_wc *);
extern int ibv_cmd_post_send(struct ibv_qp *, struct ibv_send_wr *, struct ibv_send_wr **);
extern int ibv_cmd_post_recv(struct ibv_qp *, struct ibv_recv_wr *, struct ibv_recv_wr **);
// Exported Apple helpers, signatures checked in the gated build's binaries.
extern void *darwin_mmap(void *, size_t, int, int, int, int64_t);
extern int darwin_munmap(int, void *);

static void *context_ops[0x260 / 8];
// Set by the first mlx5dv call: contexts opened afterwards post from the
// process, and basic shared receive queues made afterwards are lists.
static int raw_wanted;
// What mlx5dv_create_cq asks of the queue ibv_create_cq is about to make.
static __thread uint32_t cq_create_flags;
// What mlx5dv_create_qp was told about short data in completion entries
// (REALMLX5_QP_NO_SCATTER, REALMLX5_QP_ALLOW_SCATTER), for the creation under way.
static __thread uint32_t qp_create_flags;
int realmlx5_provider_abi_check(void);
static int realmlx5_post_send(struct ibv_qp *, struct ibv_send_wr *, struct ibv_send_wr **);
static int realmlx5_post_recv(struct ibv_qp *, struct ibv_recv_wr *, struct ibv_recv_wr **);
static int poll_cq(struct ibv_cq *, int, struct ibv_wc *);
static int modify_qp(struct ibv_qp *, struct ibv_qp_attr *, int);
// A setting: the environment's value, else the one in the user's
// ~/.config/realmlx5.conf, else the one in /usr/local/etc/realmlx5.conf
// (lines of NAME=VALUE; # starts a comment). The files let a program that
// is started by something else, with an environment nobody chose, be given
// its settings without being changed.
struct realmlx5_setting_entry {
    char name[48], value[80];
};
static struct realmlx5_setting_entry settings[32];
static unsigned settings_count;
static pthread_once_t settings_once = PTHREAD_ONCE_INIT;
// Read NAME=VALUE lines from a settings file into the table: `#` starts a
// comment, blanks around the name and the value are dropped. A missing file
// is no error.
static void settings_file(const char *path) {
    FILE *file = fopen(path, "r");
    char line[256];
    if (!file) return;
    while (fgets(line, sizeof(line), file) && settings_count < sizeof(settings) / sizeof(settings[0])) {
        char *hash = strchr(line, '#');
        if (hash) *hash = 0;
        char *equals = strchr(line, '=');
        if (!equals) continue;
        char *name = line;
        while (*name == ' ' || *name == '\t')
            ++name;
        char *end = equals;
        while (end > name && (end[-1] == ' ' || end[-1] == '\t'))
            --end;
        char *value = equals + 1;
        while (*value == ' ' || *value == '\t')
            ++value;
        char *last = value + strlen(value);
        while (last > value && (last[-1] == '\n' || last[-1] == '\r' || last[-1] == ' ' || last[-1] == '\t'))
            --last;
        const size_t n = (size_t)(end - name), v = (size_t)(last - value);
        if (!n || n >= sizeof(settings[0].name) || v >= sizeof(settings[0].value)) continue;
        int known = 0; // the first file that names a setting decides it
        for (unsigned i = 0; i < settings_count; ++i)
            if (strlen(settings[i].name) == n && !memcmp(settings[i].name, name, n)) known = 1;
        if (known) continue;
        memcpy(settings[settings_count].name, name, n);
        settings[settings_count].name[n] = 0;
        memcpy(settings[settings_count].value, value, v);
        settings[settings_count].value[v] = 0;
        ++settings_count;
    }
    fclose(file);
}
static void settings_read(void) {
    const char *home = getenv("HOME");
    char path[512];
    if (home && snprintf(path, sizeof(path), "%s/.config/realmlx5.conf", home) < (int)sizeof(path)) settings_file(path);
    settings_file("/usr/local/etc/realmlx5.conf");
}
static const char *realmlx5_setting(const char *name) {
    const char *value = getenv(name);
    if (value) return value;
    pthread_once(&settings_once, settings_read);
    for (unsigned i = 0; i < settings_count; ++i)
        if (!strcmp(settings[i].name, name)) return settings[i].value;
    return NULL;
}
static void marker(const char *format, ...) {
    static int quiet = -1;
    if (quiet < 0) {
        const char *value = realmlx5_setting("REALMLX5_QUIET");
        quiet = value && *value && strcmp(value, "0");
    }
    if (quiet) return;
    va_list arguments;
    va_start(arguments, format);
    vfprintf(stderr, format, arguments);
    va_end(arguments);
}
static uint32_t field(const void *object, size_t offset) {
    uint32_t result;
    memcpy(&result, (const uint8_t *)object + offset, 4);
    return result;
}
static bool supported_build(void) {
    char build[32] = {0};
    size_t size = sizeof(build);
    return sysctlbyname("kern.osversion", build, &size, NULL, 0) == 0 && size <= sizeof(build) &&
           realmlx5_supported_apple_build(build, size);
}
static bool match_device(const void *sysfs) {
    // Only our own driver ID and command ABI; never claim Apple's MLX5 or TB.
    return sysfs && supported_build() && field(sysfs, 0x3b0) == REALMLX5_DRIVER_ID &&
           field(sysfs, 0x3c0) == REALMLX5_ABI;
}
static void *alloc_device(const void *sysfs) {
    if (!match_device(sysfs)) {
        errno = ENODEV;
        return NULL;
    }
    return calloc(1, sizeof(struct realmlx5_device));
}
static void uninit_device(void *device) {
    free(device);
}
static struct realmlx5_context *context_of(struct ibv_context *ctx) {
    // Only contexts allocated by alloc_context below carry our private tail.
    struct verbs_context *vctx = ctx ? verbs_get_ctx(ctx) : NULL;
    return vctx && ctx->ops.post_send == realmlx5_post_send ? (struct realmlx5_context *)vctx : NULL;
}
static int cq_mode_from_environment(void) {
    const char *mode = realmlx5_setting("REALMLX5_CQ_MAP");
    if (!mode) return REALMLX5_MODE_OBSERVE;
    if (!strcmp(mode, "0")) return REALMLX5_MODE_OFF;
    if (!strcmp(mode, "1")) return REALMLX5_MODE_OBSERVE;
    if (!strcmp(mode, "2")) return REALMLX5_MODE_CONSUME;
    return -1;
}
static int bf_mode_from_environment(void) {
    const char *value = realmlx5_setting("REALMLX5_USER_BF");
    if (!value || !strcmp(value, "0")) return REALMLX5_BF_OFF;
    if (!strcmp(value, "64")) return REALMLX5_BF_64;
    if (!strcmp(value, "128")) return REALMLX5_BF_128;
    if (!strcmp(value, "64s")) return REALMLX5_BF_64S;
    if (!strcmp(value, "db")) return REALMLX5_BF_DOORBELL;
    return -1;
}
static const char *bf_mode_name(int mode) {
    return mode == REALMLX5_BF_64         ? "64"
           : mode == REALMLX5_BF_128      ? "128"
           : mode == REALMLX5_BF_64S      ? "64s"
           : mode == REALMLX5_BF_DOORBELL ? "db"
                                          : "0";
}
// Whether the driver is paging on this device's port: the port's registry
// entry says whether its key-update queue pair is working, which is what a
// paged registration needs. It changes when the port is started again.
#ifndef realmlx5_port_pages
#include <IOKit/IOKitLib.h>
#include <CoreFoundation/CoreFoundation.h>
static int realmlx5_port_pages(const char *interface) {
    io_iterator_t ports = IO_OBJECT_NULL;
    int pages = 0;
    if (!interface || IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceMatching("RealMLX5CX5Native"),
                                                   &ports) != KERN_SUCCESS)
        return 0;
    for (io_service_t port; (port = IOIteratorNext(ports)); IOObjectRelease(port)) {
        char name[32] = "";
        CFTypeRef is = IORegistryEntryCreateCFProperty(port, CFSTR("RealMLX5AddressInterface"), NULL, 0);
        if (is && CFGetTypeID(is) == CFStringGetTypeID())
            (void)CFStringGetCString(is, name, sizeof(name), kCFStringEncodingUTF8);
        if (is) CFRelease(is);
        if (strcmp(name, interface)) continue;
        CFTypeRef on = IORegistryEntryCreateCFProperty(port, CFSTR("RealMLX5PagingUmr"), NULL, 0);
        pages = on == kCFBooleanTrue;
        if (on) CFRelease(on);
        // 2: faults on queues a process made on the command channel too.
        on = IORegistryEntryCreateCFProperty(port, CFSTR("RealMLX5PagingUserQueues"), NULL, 0);
        if (pages && on == kCFBooleanTrue) pages |= 2;
        if (on) CFRelease(on);
    }
    IOObjectRelease(ports);
    return pages;
}
#endif
static int query_device(struct ibv_context *ctx, const struct ibv_query_device_ex_input *input,
                        struct ibv_device_attr_ex *attr, size_t size) {
    const int error = ibv_cmd_query_device_any(ctx, input, attr, size, NULL, NULL);
    // On-demand paging, where the port has it on: a registration may then
    // ask for it (IBV_ACCESS_ON_DEMAND), and a library that goes by the
    // standard capability (UCX does) learns so here. Explicit regions only:
    // no key over a whole address space. The operations are those whose
    // faults the card reports and the driver resolves (rdma-core's
    // IBV_ODP_SUPPORT_SEND 1, RECV 2, WRITE 4, READ 8, SRQ_RECV 32); a queue
    // pair a process made through the command channel on its own memory has
    // only its remote reads and writes resolved.
    if (!error && attr && size >= offsetof(struct ibv_device_attr_ex, odp_caps) + sizeof(attr->odp_caps)) {
        const char *name = ctx && ctx->device ? ibv_get_device_name(ctx->device) : NULL;
        memset(&attr->odp_caps, 0, sizeof(attr->odp_caps));
        const int pages = name && !strncmp(name, "rdma_", 5) ? realmlx5_port_pages(name + 5) : 0;
        if (pages) {
            // Bit 32: REALMLX5_ODP_DEVX_QUEUES (realmlx5_devx.h).
            attr->odp_caps.general_caps = IBV_ODP_SUPPORT | ((pages & 2) ? 1ull << 32 : 0);
            attr->odp_caps.per_transport_caps.rc_odp_caps = 1 | 2 | 4 | 8 | 32;
            attr->odp_caps.per_transport_caps.ud_odp_caps = 1;
        }
    }
    return error;
}
static int query_port(struct ibv_context *ctx, uint8_t port, struct ibv_port_attr *attr) {
    uint64_t command[3] = {0};
    return ibv_cmd_query_port(ctx, port, attr, command, sizeof(command));
}
// `known`: the domain's number is known (a joined context's only).
struct realmlx5_pd {
    struct ibv_pd pd;
    uint32_t number;
    int known;
};
// Set by devx_verbs.c: the domain a queue pair of the context is in, read
// from the device; 0 if it cannot be read.
__attribute__((visibility("hidden"))) uint32_t (*realmlx5_dvx_pd_hook)(void *devx, uint32_t qpn);
static void *context_devx(struct ibv_context *ctx);
// Where the kernel's answer did not carry the number: a queue pair made in
// the domain for the purpose tells it.
static void pd_number(struct realmlx5_pd *node) {
    void *devx = context_devx(node->pd.context);
    if (!devx || !realmlx5_dvx_pd_hook) return;
    struct ibv_cq *cq = ibv_create_cq(node->pd.context, 1, NULL, NULL, 0);
    if (!cq) return;
    struct ibv_qp_init_attr init;
    memset(&init, 0, sizeof(init));
    init.send_cq = init.recv_cq = cq;
    init.qp_type = IBV_QPT_RC;
    init.cap.max_send_wr = init.cap.max_recv_wr = 1;
    init.cap.max_send_sge = init.cap.max_recv_sge = 1;
    struct ibv_qp *qp = ibv_create_qp(&node->pd, &init);
    if (qp) {
        node->number = realmlx5_dvx_pd_hook(devx, qp->qp_num);
        node->known = node->number != 0;
        (void)ibv_destroy_qp(qp);
    }
    (void)ibv_destroy_cq(cq);
}
static struct ibv_pd *alloc_pd(struct ibv_context *ctx) {
    struct realmlx5_pd *node = calloc(1, sizeof(*node));
    if (!node) return NULL;
    uint64_t command[2] = {0};
    uint32_t response[6] = {0};
    int error = ibv_cmd_alloc_pd(ctx, &node->pd, command, sizeof(command), response, sizeof(response));
    if (error) {
        free(node);
        errno = error;
        return NULL;
    }
    const long at = realmlx5_record_find(response, sizeof(response), REALMLX5_PD_MAGIC);
    if (at >= 0 && (size_t)at + sizeof(struct realmlx5_pd_reply) <= sizeof(response)) {
        struct realmlx5_pd_reply reply;
        memcpy(&reply, (const uint8_t *)response + at, sizeof(reply));
        node->number = reply.number;
        node->known = 1;
    }
    node->pd.context = ctx;
    if (!node->known) pd_number(node);
    return &node->pd;
}
static int dealloc_pd(struct ibv_pd *pd) {
    int error = ibv_cmd_dealloc_pd(pd);
    if (!error) free(pd);
    return error;
}

// ---- Mode 2: userspace completion reporting, kernel-verified -------------
// The QP table: linear probing from a slot derived from the QP number, and
// removal that closes the gap, so a lookup stops at the first empty slot.
// At most half the slots are ever used, so every probe terminates. A QP's
// number is fixed from creation until it leaves the table.
static unsigned qp_slot(uint32_t qpn) {
    return (qpn * 2654435761u) >> (32u - REALMLX5_QP_SLOT_LOG);
}
static int register_qp(struct realmlx5_context *mc, struct realmlx5_qp *node) {
    if (mc->qp_count >= REALMLX5_OBJECTS) return 0;
    unsigned at = qp_slot(node->qp.qp_num);
    while (mc->qps[at])
        at = (at + 1) & (REALMLX5_QP_SLOTS - 1u);
    mc->qps[at] = node;
    ++mc->qp_count;
    return 1;
}
static void unregister_qp(struct realmlx5_context *mc, const struct realmlx5_qp *node) {
    const unsigned mask = REALMLX5_QP_SLOTS - 1u;
    unsigned hole = qp_slot(node->qp.qp_num);
    while (mc->qps[hole] && mc->qps[hole] != node)
        hole = (hole + 1) & mask;
    if (!mc->qps[hole]) return;
    mc->qps[hole] = NULL;
    --mc->qp_count;
    for (unsigned scan = (hole + 1) & mask; mc->qps[scan]; scan = (scan + 1) & mask) {
        const unsigned home = qp_slot(mc->qps[scan]->qp.qp_num);
        if (((scan - home) & mask) >= ((scan - hole) & mask)) {
            mc->qps[hole] = mc->qps[scan];
            mc->qps[scan] = NULL;
            hole = scan;
        }
    }
}
// For the completion decoder: the queues a completion's number names, so
// that it can be matched to the request it completes. Either one of this
// process's queue pairs or, for an XRC receive, a shared receive queue.
static struct realmlx5_user_qp_view lookup_qp(void *context, uint32_t qpn) {
    struct realmlx5_context *mc = context;
    struct realmlx5_user_qp_view view = {NULL, NULL, 0, NULL, 0};
    // An XRC receive names its queue, not a queue pair of this process.
    if (qpn & REALMLX5_LOOKUP_XRC_QUEUE) {
        for (unsigned i = 0; i < REALMLX5_XRC_QUEUES; ++i) {
            struct realmlx5_srq *queue = mc->xrc_queues[i];
            if (queue && !queue->kernel_destroyed && queue->srq_num == (qpn & 0xffffffu)) {
                view.srq = &queue->user;
                view.user_posted = 1;
                break;
            }
        }
        return view;
    }
    // A destroyed QP whose unmap is still being retried can share its number
    // with a newer one; the probe passes over it.
    struct realmlx5_qp *node;
    for (unsigned at = qp_slot(qpn); (node = mc->qps[at]); at = (at + 1) & (REALMLX5_QP_SLOTS - 1u)) {
        if (!node->kernel_destroyed && node->qp.qp_num == qpn) {
            view.sends = node->xrc > 1 || node->dc == 2 ? NULL : &node->sends;
            view.receives = node->xrc || node->dc ? NULL : &node->receives;
            view.user_posted = node->user_posted;
            view.srq = node->shared ? &node->shared->user : NULL;
            view.datagram = node->datagram;
            break;
        }
    }
    return view;
}
static void retire(struct realmlx5_cq *node, const char *reason) {
    // A failed mirror is terminal for this CQ. In user-post mode the kernel
    // returns hardware counters, not application WR IDs, so raw kernel
    // polling cannot safely replace the failed userspace decoder.
    if (!node->retired) marker("REALMLX5_CQ_CONSUME retired cq=%u reason=%s\n", node->cq.handle, reason);
    node->retired = 1;
}
static void publish(struct ibv_wc *wc, const struct realmlx5_user_completion *c) {
    memset(wc, 0, sizeof(*wc));
    wc->wr_id = c->id;
    wc->status = (enum ibv_wc_status)c->status;
    wc->opcode = (enum ibv_wc_opcode)c->opcode;
    wc->vendor_err = c->vendor;
    wc->byte_len = c->bytes;
    wc->qp_num = c->qpn;
    wc->wc_flags = (unsigned)c->flags;
    wc->imm_data = c->immediate;
    wc->src_qp = c->source;
}
static int same(const struct ibv_wc *wc, const struct realmlx5_user_completion *c) {
    if (c->user) {
        // The kernel holds no record for a user-posted QP: it reports the
        // hardware counter, the queue side and the raw byte count only.
        // Nor does it know a datagram's header flag (1), which is this
        // library's reading of the entry.
        return wc->wr_id == c->counter && ((uint32_t)wc->opcode & 128u) == (c->opcode & 128u) &&
               (wc->status == IBV_WC_SUCCESS ? c->status <= 1 : (uint32_t)wc->status == c->status) &&
               (c->status ? 1
                          : ((uint32_t)wc->wc_flags == (c->flags & ~1u) &&
                             (!(c->flags & ~1u) || wc->imm_data == c->immediate)));
    }
    return wc->wr_id == c->id && (uint32_t)wc->status == c->status && (uint32_t)wc->opcode == c->opcode &&
           wc->byte_len == c->bytes &&
           (c->status ? 1 : ((uint32_t)wc->wc_flags == c->flags && (!c->flags || wc->imm_data == c->immediate)));
}
// Public send opcodes to the hardware's: WRITE 0, WRITE_WITH_IMM 1, SEND 2,
// SEND_WITH_IMM 3, READ 4; and where this process posts for itself, compare
// and swap 5, fetch and add 6, local invalidate 7, window bind 8 and SEND
// with invalidate 9.
static uint8_t hardware_opcode(enum ibv_wr_opcode opcode, int direct) {
    switch ((int)opcode) {
    case 0: return REALMLX5_WQE_WRITE;
    case 1: return REALMLX5_WQE_WRITE_IMM;
    case 2: return REALMLX5_WQE_SEND;
    case 3: return REALMLX5_WQE_SEND_IMM;
    case 4: return REALMLX5_WQE_READ;
    case 5: return direct ? REALMLX5_WQE_ATOMIC_CS : 0;
    case 6: return direct ? REALMLX5_WQE_ATOMIC_FA : 0;
    case 7: return direct ? REALMLX5_WQE_UMR_RELEASE : 0;
    case 8: return direct ? REALMLX5_WQE_UMR : 0;
    case 9: return direct ? REALMLX5_WQE_SEND_INVAL : 0;
    default: return 0;
    }
}
// Builds the hardware request for one public WR. Inline bytes are gathered
// from the caller's scatter list into `scratch` (userspace posting only).
// `blocks`: the room each request of the queue pair has (1 where the kernel posts).
static int build_request(const struct ibv_send_wr *w, int allow_inline, int signal_all, uint8_t *scratch,
                         struct realmlx5_send_request *r, unsigned blocks) {
    memset(r, 0, sizeof(*r));
    r->opcode = hardware_opcode(w->opcode, allow_inline);
    if (!r->opcode) return EOPNOTSUPP;
    if (w->send_flags & ~(unsigned)(IBV_SEND_FENCE | IBV_SEND_SIGNALED | IBV_SEND_SOLICITED | IBV_SEND_INLINE))
        return EOPNOTSUPP;
    r->flags = (uint8_t)(w->send_flags & (IBV_SEND_FENCE | IBV_SEND_SOLICITED));
    if (signal_all || (w->send_flags & IBV_SEND_SIGNALED)) r->flags |= REALMLX5_SEND_SIGNALED;
    r->blocks = blocks;
    r->immediate = r->opcode == REALMLX5_WQE_SEND_INVAL ? w->invalidate_rkey : w->imm_data;
    if (realmlx5_atomic_opcode(r->opcode)) {
        // As rdma-core's mlx5: a fetch and add carries its addend where a
        // compare and swap carries what is swapped in.
        if (w->send_flags & IBV_SEND_INLINE) return EINVAL;
        r->remote = w->wr.atomic.remote_addr;
        r->rkey = w->wr.atomic.rkey;
        if (r->opcode == REALMLX5_WQE_ATOMIC_CS) {
            r->atomic_swap_add = w->wr.atomic.swap;
            r->atomic_compare = w->wr.atomic.compare_add;
        } else
            r->atomic_swap_add = w->wr.atomic.compare_add;
    } else if (realmlx5_rdma_opcode(r->opcode)) {
        r->remote = w->wr.rdma.remote_addr;
        r->rkey = w->wr.rdma.rkey;
    }
    if (realmlx5_window_opcode(r->opcode)) {
        uint32_t bytes = 0;
        if (w->num_sge) return EINVAL;
        if (r->opcode == REALMLX5_WQE_UMR_RELEASE) {
            // A local invalidate: the window (of the second kind) is free again.
            r->rkey = w->invalidate_rkey;
            r->window_kind = 2;
        } else {
            const struct ibv_mw *mw = w->bind_mw.mw;
            const struct ibv_mw_bind_info *info = &w->bind_mw.bind_info;
            if (!mw || (mw->type != IBV_MW_TYPE_1 && mw->type != IBV_MW_TYPE_2) || ((w->bind_mw.rkey ^ mw->rkey) >> 8))
                return EINVAL;
            r->rkey = mw->rkey;
            r->window_tag = (uint8_t)w->bind_mw.rkey;
            r->window_kind = (uint8_t)mw->type;
            if (!info->length)
                r->opcode = REALMLX5_WQE_UMR_RELEASE; // A bind of nothing releases it.
            else {
                // Inside a region made for windows, with no right the region lacks.
                const struct realmlx5_vmr *mr = (const struct realmlx5_vmr *)info->mr;
                if (!mr || !(mr->access & IBV_ACCESS_MW_BIND) || (info->mw_access_flags & ~7u) ||
                    ((info->mw_access_flags & 3u) && !(mr->access & IBV_ACCESS_LOCAL_WRITE)) ||
                    info->addr < (uintptr_t)mr->mr.addr || info->length > mr->mr.length ||
                    info->addr - (uintptr_t)mr->mr.addr > mr->mr.length - info->length)
                    return EINVAL;
                r->bound_key = mr->mr.lkey;
                r->bound_address = info->addr;
                r->bound_length = info->length;
                r->window_access = info->mw_access_flags & 7u;
            }
        }
        return realmlx5_request_check(r, &bytes) ? 0 : EINVAL;
    }
    // A request may carry nothing: no entries, or only entries of no length.
    if (w->num_sge < 0 || (w->num_sge && !w->sg_list)) return EINVAL;
    unsigned carried = 0;
    for (int i = 0; i < w->num_sge; ++i)
        if (w->sg_list[i].length) ++carried;
    if (!carried) {
    } else if (w->send_flags & IBV_SEND_INLINE) {
        if (!allow_inline || r->opcode == REALMLX5_WQE_READ) return EOPNOTSUPP;
        const unsigned limit = realmlx5_request_room(r, realmlx5_rdma_opcode(r->opcode)) * 16u - 4u;
        unsigned total = 0;
        for (int i = 0; i < w->num_sge; ++i) {
            if (w->sg_list[i].length > limit - total) return EINVAL;
            memcpy(scratch + total, (const void *)(uintptr_t)w->sg_list[i].addr, w->sg_list[i].length);
            total += w->sg_list[i].length;
        }
        if (!total) return EINVAL;
        r->inline_data = scratch;
        r->inline_bytes = total;
    } else {
        if (carried > realmlx5_request_room(r, realmlx5_rdma_opcode(r->opcode)) || carried > REALMLX5_USER_MAX_SGE)
            return EOPNOTSUPP;
        for (int i = 0; i < w->num_sge; ++i) {
            if (!w->sg_list[i].length) continue;
            r->sge[r->sge_count].address = w->sg_list[i].addr;
            r->sge[r->sge_count].lkey = w->sg_list[i].lkey;
            r->sge[r->sge_count++].length = w->sg_list[i].length;
        }
    }
    uint32_t bytes = 0;
    return realmlx5_request_check(r, &bytes) ? 0 : EINVAL;
}
// One receive in the queue's terms. No entry, or an entry of no length, is a
// receive with no buffer (length 0): it takes a zero-length SEND or the
// immediate of an RDMA WRITE.
static int receive_entry(const struct ibv_recv_wr *w, uint64_t *address, uint32_t *length, uint32_t *lkey) {
    *address = 0;
    *length = 0;
    *lkey = 0;
    if (w->num_sge < 0 || w->num_sge > 1) return EOPNOTSUPP;
    if (!w->num_sge) return 0;
    if (!w->sg_list) return EINVAL;
    if (!w->sg_list->length) return 0;
    if (!w->sg_list->lkey) return EINVAL;
    *address = w->sg_list->addr;
    *length = w->sg_list->length;
    *lkey = w->sg_list->lkey;
    return 0;
}
static int cq_live(const struct realmlx5_cq *node) {
    return node->observation && realmlx5_cq_is_live(node->observation, node->log);
}
// Lets the kernel consume the ring entries already reported to the
// application and checks that it derived the same completion from each.
// Returns 0 once the CQ has been retired; the kernel may have advanced.
static int acknowledge(struct realmlx5_cq *node) {
    struct ibv_wc tmp[REALMLX5_USER_SLOTS];
    if (node->own) return 1;
    while (node->ahead) {
        if (node->retired) {
            // Cleanup may drain already-reported entries, but an application
            // poll on this retired CQ returns EIO instead of raw kernel WCs.
            const int k = ibv_cmd_poll_cq(&node->cq, (int)node->ahead, tmp);
            if (k <= 0) return 0;
            node->ahead -= (unsigned)k;
            node->pending_head += (unsigned)k;
            node->pending_count -= (unsigned)k;
            continue;
        }
        const uint32_t before = realmlx5_cq_consumer(node->observation, node->log);
        const int k = ibv_cmd_poll_cq(&node->cq, (int)node->ahead, tmp);
        if (k <= 0 || (unsigned)k > node->ahead) {
            retire(node, k < 0 ? "kernel_error" : "kernel_disagrees");
            continue;
        }
        for (int i = 0; i < k; ++i) {
            if (!same(&tmp[i], &node->pending[node->pending_head & 31u])) {
                retire(node, "completion_mismatch");
            }
            ++node->pending_head;
            --node->pending_count;
            --node->ahead;
        }
        if (!node->retired &&
            ((realmlx5_cq_consumer(node->observation, node->log) - before) & 0xffffffu) != (uint32_t)k)
            retire(node, "consumer_mismatch");
    }
    return !node->retired;
}
// Ordinary kernel polling with a mirror check on whatever the kernel consumed.
static int kernel_fresh(struct realmlx5_context *mc, struct realmlx5_cq *node, int maximum,
                        struct ibv_wc *completions) {
    const uint32_t base = realmlx5_cq_consumer(node->observation, node->log);
    const int k = ibv_cmd_poll_cq(&node->cq, maximum, completions);
    for (int i = 0; i < k && !node->retired; ++i) {
        uint8_t cqe[64];
        const volatile uint8_t *entry =
            (const volatile uint8_t *)node->observation + ((base + (uint32_t)i) & ((1u << node->log) - 1u)) * 64;
        for (unsigned j = 0; j < 64; ++j)
            cqe[j] = entry[j];
        struct realmlx5_user_completion c;
        if (realmlx5_user_decode(cqe, lookup_qp, mc, &c) != 1 || !same(&completions[i], &c)) {
            retire(node, "mirror_mismatch");
            break;
        }
        // For a user-posted QP only this side knows the request behind the
        // counter the kernel reported; hand the application the real one.
        if (c.user) publish(&completions[i], &c);
    }
    return node->retired ? -EIO : k;
}
// Poll a completion queue the library reads itself: decode up to `maximum`
// entries from the mapped queue without a system call. Returns how many,
// or a negative errno once the queue has been retired after an entry that
// could not be matched.
static int user_poll(struct realmlx5_context *mc, struct realmlx5_cq *node, int maximum, struct ibv_wc *completions) {
    if (node->retired) return -EIO;
    int n = 0;
    const uint32_t base = realmlx5_cq_consumer(node->observation, node->log);
    while (n < maximum && node->ahead < REALMLX5_USER_MAX_PENDING) {
        uint8_t cqe[64];
        const int ready = realmlx5_cq_entry(node->observation, node->log, base + node->ahead, cqe);
        if (ready < 0) {
            retire(node, "cq_not_live");
            break;
        }
        if (ready == 0) break;
        struct realmlx5_user_completion c;
        if (realmlx5_user_decode(cqe, lookup_qp, mc, &c) != 1) {
            retire(node, "unmatched_cqe");
            break;
        }
        node->pending[(node->pending_head + node->pending_count) & 31u] = c;
        ++node->pending_count;
        ++node->ahead;
        publish(&completions[n++], &c);
    }
    if (node->retired) return -EIO;
    if (n) {
        node->empty_polls = 0;
        if (node->ahead >= REALMLX5_ACK_SAFETY && !acknowledge(node)) return -EIO;
        return n;
    }
    // Every 256 empty observations the kernel still checks error/removal
    // state, exactly as in observation mode.
    if (++node->empty_polls < 256) return 0;
    node->empty_polls = 0;
    if (node->ahead) return acknowledge(node) ? 0 : -EIO;
    return kernel_fresh(mc, node, maximum, completions);
}
static void acknowledge_all(struct realmlx5_context *mc) {
    for (unsigned i = 0; i < REALMLX5_OBJECTS; ++i)
        if (mc->cqs[i] && mc->cqs[i]->consume && mc->cqs[i]->ahead) acknowledge(mc->cqs[i]);
}
static void acknowledge_qp(struct realmlx5_qp *node) {
    struct realmlx5_cq *send = (struct realmlx5_cq *)node->qp.send_cq, *recv = (struct realmlx5_cq *)node->qp.recv_cq;
    if (send && send->consume) acknowledge(send);
    if (recv && recv != send && recv->consume) acknowledge(recv);
}
static int register_object(void **table, void *object) {
    for (unsigned i = 0; i < REALMLX5_OBJECTS; ++i)
        if (!table[i]) {
            table[i] = object;
            return 1;
        }
    return 0;
}
static void unregister_object(void **table, const void *object) {
    for (unsigned i = 0; i < REALMLX5_OBJECTS; ++i)
        if (table[i] == object) table[i] = NULL;
}

static int ours(const struct ibv_context *ctx);
// Set by devx_verbs.c (driver/abi/apple_verbs_wait.h): a completion queue
// was made on a channel.
__attribute__((visibility("hidden"))) void (*realmlx5_wait_made_hook)(struct ibv_comp_channel *channel,
                                                                      uint32_t number);
// ibv_create_cq: have the kernel make the queue, then map it so that this
// library can read completions itself where the context allows that.
static struct ibv_cq *create_cq(struct ibv_context *ctx, int cqe, struct ibv_comp_channel *channel, int vector) {
    // One completion vector. A channel is the kernel's business: it refuses
    // one where completion events are unavailable.
    const int wide = (cq_create_flags & REALMLX5_CQ_WIDE) != 0;
    if (vector || cqe < 1 || !(wide ? realmlx5_cq_wide_log((uint32_t)cqe) : realmlx5_cq_log((uint32_t)cqe))) {
        errno = EOPNOTSUPP;
        return NULL;
    }
    struct realmlx5_context *mc = context_of(ctx);
    const int mode = mc ? mc->cq_mode : cq_mode_from_environment();
    if (mode < 0) {
        errno = EINVAL;
        return NULL;
    }
    struct realmlx5_cq *node = calloc(1, sizeof(*node));
    if (!node) return NULL;
    int error = pthread_mutex_init(&node->poll_lock, NULL);
    if (error) {
        free(node);
        errno = error;
        return NULL;
    }
    struct ibv_cq *cq = &node->cq;
    // The library's own part of the request comes first; the driver's
    // record sits well past it.
    uint64_t command[12] = {0}, response = 0;
    if (cq_create_flags) {
        const struct realmlx5_cq_create record = {REALMLX5_CQ_CREATE_MAGIC, cq_create_flags};
        memcpy(command + 8, &record, sizeof(record));
    }
    // Where the library reads completions itself, the consumer index the
    // device sees moves only when they are acknowledged through the kernel,
    // up to REALMLX5_USER_MAX_PENDING entries later. An application that
    // sizes this queue to its receive queue and reposts each receive as it
    // reads its completion would overrun it by that lag (a completion queue
    // error, then every queue pair on it fails). So the queue is made that
    // much deeper than asked, and the extra is not reported.
    const int lag = (int)REALMLX5_USER_MAX_PENDING + 1;
    const int asked =
        mode == REALMLX5_MODE_CONSUME && mc && cqe <= INT32_MAX - lag &&
                (wide ? realmlx5_cq_wide_log((uint32_t)(cqe + lag)) : realmlx5_cq_log((uint32_t)(cqe + lag)))
            ? cqe + lag
            : cqe;
    error = ibv_cmd_create_cq(ctx, asked, channel, 0, cq, command, sizeof(command), &response, sizeof(response));
    if (error) {
        pthread_mutex_destroy(&node->poll_lock);
        free(node);
        errno = error;
        return NULL;
    }
    // The kernel reports the entries it granted: its ring is one slot larger.
    node->wide = wide;
    node->log = wide ? realmlx5_cq_wide_log((uint32_t)cq->cqe) : realmlx5_cq_log((uint32_t)cq->cqe);
    if (cq->cqe < asked || !node->log || (1u << (node->log - (unsigned)wide)) - 1u != (uint32_t)cq->cqe) {
        ibv_cmd_destroy_cq(cq);
        pthread_mutex_destroy(&node->poll_lock);
        free(node);
        errno = EPROTO;
        return NULL;
    }
    const unsigned map_bytes = realmlx5_cq_map_bytes(node->log);
    if (mode != REALMLX5_MODE_OFF) {
        // The page number selects the object; the kernel checks the length.
        const uint64_t offset = ((uint64_t)cq->handle + 1) * REALMLX5_QUEUE_PAGE_BYTES;
        node->observation = darwin_mmap(NULL, map_bytes, PROT_READ, MAP_SHARED, ctx->cmd_fd, (int64_t)offset);
        if (node->observation == MAP_FAILED) {
            node->observation = NULL;
            // Keep a valid CQ and the ordinary kernel path on mapping failure.
            // Benchmarks require the explicit successful mapping marker below.
            marker("REALMLX5_CQ_OBSERVER mapped=0 reason=mmap_failed\n");
        } else if (mode == REALMLX5_MODE_CONSUME && mc) {
            node->consume = 1;
            marker("REALMLX5_CQ_OBSERVER mapped=1 bytes=%u readonly=1 consume=user\n", map_bytes);
        } else
            marker("REALMLX5_CQ_OBSERVER mapped=1 bytes=%u readonly=1\n", map_bytes);
    } else
        marker("REALMLX5_CQ_OBSERVER mapped=0 reason=disabled\n");
    if (mc) {
        pthread_mutex_lock(&mc->lock);
        if (!register_object((void **)mc->cqs, node)) node->consume = 0;
        pthread_mutex_unlock(&mc->lock);
    }
    if (channel && node->observation && realmlx5_wait_made_hook)
        realmlx5_wait_made_hook(channel, realmlx5_cq_number(node->observation, node->log));
    if (asked != cqe) cq->cqe -= lag; // what the application may count on
    return cq;
}
// The numbers of the context's completion queues on `channel`.
__attribute__((visibility("hidden"))) unsigned
realmlx5_channel_queues(struct ibv_context *ctx, struct ibv_comp_channel *channel, uint32_t *numbers, unsigned most) {
    struct realmlx5_context *mc = ctx && ours(ctx) ? context_of(ctx) : NULL;
    unsigned count = 0;
    if (!mc) return 0;
    pthread_mutex_lock(&mc->lock);
    for (size_t i = 0; i < REALMLX5_OBJECTS && count < most; ++i) {
        const struct realmlx5_cq *node = mc->cqs[i];
        if (node && !node->kernel_destroyed && node->cq.channel == channel && node->observation)
            numbers[count++] = realmlx5_cq_number(node->observation, node->log);
    }
    pthread_mutex_unlock(&mc->lock);
    return count;
}
__attribute__((visibility("hidden"))) int realmlx5_context_ours(struct ibv_context *ctx) {
    return ctx && ours(ctx) && context_of(ctx);
}
// ibv_destroy_cq. If the kernel refuses (EBUSY while queue pairs still use
// it), everything stays as it was and the call can be made again.
static int destroy_cq(struct ibv_cq *cq) {
    struct realmlx5_cq *node = (struct realmlx5_cq *)cq;
    struct realmlx5_context *mc = context_of(cq->context);
    // Destruction requires callers to stop polling. Preserve all mappings and
    // mirror state if the kernel refuses destruction (for example, EBUSY).
    if (!node->kernel_destroyed) {
        if (mc) {
            pthread_mutex_lock(&mc->lock);
            if (node->consume && node->ahead) acknowledge(node);
            pthread_mutex_unlock(&mc->lock);
        }
        const int error = ibv_cmd_destroy_cq(cq);
        if (error) return error;
        node->kernel_destroyed = 1;
        node->retired = 1;
    }
    // The hardware object is gone; an unmap failure leaves only cleanup to
    // retry, without issuing destruction for a potentially reused handle.
    if (node->own) {
        int error = darwin_munmap(cq->context->cmd_fd, node->own);
        if (error) return error;
        node->own = NULL;
    }
    if (node->observation) {
        int error = darwin_munmap(cq->context->cmd_fd, node->observation);
        if (error) return error;
        node->observation = NULL;
    }
    if (mc) {
        pthread_mutex_lock(&mc->lock);
        unregister_object((void **)mc->cqs, node);
        pthread_mutex_unlock(&mc->lock);
    }
    pthread_mutex_destroy(&node->poll_lock);
    free(node);
    return 0;
}
// The kernel reports a shared queue's receive by the entry it used. Give the
// application the request it posted there and return the entry.
static int kernel_poll(struct ibv_cq *cq, int maximum, struct ibv_wc *completions) {
    const int k = ibv_cmd_poll_cq(cq, maximum, completions);
    struct realmlx5_context *mc = k > 0 ? context_of(cq->context) : NULL;
    if (!mc || !mc->shared_queues) return k;
    pthread_mutex_lock(&mc->lock);
    for (int i = 0; i < k; ++i) {
        if (!((uint32_t)completions[i].opcode & 128u)) continue;
        struct realmlx5_user_qp_view view = lookup_qp(mc, completions[i].qp_num);
        struct realmlx5_user_record record;
        // An XRC receive: the kernel put the queue's number above the entry.
        if (!view.srq && !view.receives && (completions[i].wr_id >> 32))
            view = lookup_qp(mc, REALMLX5_LOOKUP_XRC_QUEUE | (uint32_t)(completions[i].wr_id >> 32));
        if (!view.srq) continue;
        if (realmlx5_user_srq_complete(view.srq, (uint16_t)completions[i].wr_id, &record))
            completions[i].wr_id = record.id;
        else
            marker("REALMLX5_SRQ unmatched_entry=%llu qp=%u\n", (unsigned long long)completions[i].wr_id,
                   completions[i].qp_num);
    }
    pthread_mutex_unlock(&mc->lock);
    return k;
}
static int poll_cq_plain(struct ibv_cq *cq, int maximum, struct ibv_wc *completions) {
    struct realmlx5_cq *node = (struct realmlx5_cq *)cq;
    if (node->kernel_destroyed) return -EIO;
    if (node->own) return 0; // Its completions are the application's to read.
    if (maximum <= 0 || !completions || !node->observation) return kernel_poll(cq, maximum, completions);
    if (node->consume) {
        struct realmlx5_context *mc = context_of(cq->context);
        if (!mc) return kernel_poll(cq, maximum, completions);
        pthread_mutex_lock(&mc->lock);
        const int result = user_poll(mc, node, maximum, completions);
        pthread_mutex_unlock(&mc->lock);
        return result;
    }
    pthread_mutex_lock(&node->poll_lock);
    int result = 0;
    // Every 256 empty observations still checks kernel error/removal state.
    // A visible CQE always goes through Apple's normal command and our full
    // kernel CQ/WR validation; no completion is manufactured in userspace.
    if (realmlx5_cq_observe(node->observation, node->log) != 0 || ++node->empty_polls >= 256) {
        node->empty_polls = 0;
        result = kernel_poll(cq, maximum, completions);
    }
    pthread_mutex_unlock(&node->poll_lock);
    return result;
}
static struct ibv_qp *create_qp_kind(struct ibv_pd *pd, struct ibv_qp_init_attr *attr, int initiator);
static struct ibv_qp *create_qp(struct ibv_pd *pd, struct ibv_qp_init_attr *attr) {
    return create_qp_kind(pd, attr, 0);
}
// `initiator`: 1 an XRC initiator, 2 a DC initiator; each has a send queue
// and nothing else.
static struct ibv_qp *create_qp_made(struct ibv_pd *pd, struct ibv_qp_init_attr *attr, int initiator) {
    const int dci = initiator == 2;
    struct realmlx5_context *pre = pd ? context_of(pd->context) : NULL;
    // RC only, up to two send scatter entries, one receive entry.
    // With a shared receive queue the receive sizes mean nothing.
    struct realmlx5_srq *shared = attr ? (struct realmlx5_srq *)attr->srq : NULL;
    const int no_receives = shared || initiator;
    // Unreliable datagram: only where this process posts for itself.
    const int datagram = attr && !initiator && attr->qp_type == IBV_QPT_UD && pre && pre->user_post;
    // Unreliable connected: created like a reliable one; the kernel refuses
    // it where the device has none.
    const int uc = attr && !initiator && attr->qp_type == IBV_QPT_UC;
    if (!attr ||
        (!datagram && !uc &&
         attr->qp_type != (dci         ? IBV_QPT_DRIVER
                           : initiator ? IBV_QPT_XRC_SEND
                                       : IBV_QPT_RC)) ||
        (initiator && (shared || !pre || !pre->user_post)) || (shared && shared->srq_type) || !attr->cap.max_send_wr ||
        attr->cap.max_send_wr >
            (1u << ((pre && pre->user_post) ? REALMLX5_USER_QUEUE_MAX_LOG : REALMLX5_QUEUE_MAX_LOG)) - 1u ||
        (!no_receives && !realmlx5_rq_log(attr->cap.max_recv_wr, pre && pre->user_post)) ||
        attr->cap.max_send_sge < 1 ||
        attr->cap.max_send_sge > ((pre && pre->user_post) ? REALMLX5_USER_MAX_SGE : REALMLX5_MAX_RDMA_SGE) ||
        (!no_receives && (attr->cap.max_recv_sge < 1 ||
                          attr->cap.max_recv_sge > ((pre && pre->user_post) ? REALMLX5_USER_MAX_RECV_SGE : 1u)))) {
        errno = EOPNOTSUPP;
        return NULL;
    }
    if (shared && (shared->kernel_destroyed || shared->srq.context != pd->context)) {
        errno = EINVAL;
        return NULL;
    }
    if ((attr->send_cq && ((struct realmlx5_cq *)attr->send_cq)->kernel_destroyed) ||
        (attr->recv_cq && ((struct realmlx5_cq *)attr->recv_cq)->kernel_destroyed)) {
        errno = EIO;
        return NULL;
    }
    struct realmlx5_qp *node = calloc(1, sizeof(*node));
    if (!node) return NULL;
    struct ibv_qp *qp = &node->qp;
    node->signal_all = attr->sq_sig_all != 0;
    node->shared = shared;
    node->xrc = initiator == 1 ? 1 : 0;
    node->dc = dci ? 1 : 0;
    // Inline data is a request: the caller is told what it got. There is
    // room for it only where this process posts directly; the send queue
    // then gives every request the blocks the largest needs (the kernel
    // works out the same sizes). A post beyond the room is refused, not cut.
    const uint32_t inline_wanted = attr->cap.max_inline_data;
    const int direct = pre && pre->user_post;
    const uint32_t inline_granted = !direct                                    ? 0u
                                    : inline_wanted < REALMLX5_USER_MAX_INLINE ? inline_wanted
                                                                               : REALMLX5_USER_MAX_INLINE;
    node->datagram = datagram;
    node->uc = uc;
    const unsigned blocks = !direct     ? 1u
                            : datagram  ? realmlx5_request_blocks_ud(attr->cap.max_send_sge, inline_granted)
                            : dci       ? realmlx5_request_blocks_dc(attr->cap.max_send_sge, inline_granted)
                            : initiator ? realmlx5_request_blocks_xrc(attr->cap.max_send_sge, inline_granted)
                                        : realmlx5_request_blocks(attr->cap.max_send_sge, inline_granted);
    const unsigned log_sq = realmlx5_sq_log(attr->cap.max_send_wr, blocks, direct);
    if (!log_sq) {
        free(node);
        errno = EOPNOTSUPP;
        return NULL;
    }
    node->blocks = blocks;
    node->send_sge = attr->cap.max_send_sge;
    node->send_inline = inline_granted;
    attr->cap.max_inline_data = inline_granted;
    // The library's own part of the extended request is 0x40 bytes; what
    // follows is the driver's, where a DC queue pair says which kind it is.
    // The reply has room behind the library's part for the driver's.
    uint64_t command[12] = {0}, response[8] = {0};
    if (qp_create_flags) {
        const struct realmlx5_qp_create told = {REALMLX5_QP_CREATE_MAGIC, qp_create_flags};
        memcpy(command + 10, &told, sizeof(told));
    }
    int error;
    if (initiator) {
        struct ibv_qp_init_attr_ex ex;
        memset(&ex, 0, sizeof(ex));
        ex.qp_context = attr->qp_context;
        ex.send_cq = attr->send_cq;
        ex.cap = attr->cap;
        ex.qp_type = attr->qp_type;
        ex.sq_sig_all = attr->sq_sig_all;
        ex.comp_mask = IBV_QP_INIT_ATTR_PD;
        ex.pd = pd;
        if (dci) {
            // It receives nothing, but is made like a queue pair that could.
            ex.recv_cq = attr->recv_cq ? attr->recv_cq : attr->send_cq;
            attr->recv_cq = ex.recv_cq;
            const struct realmlx5_dc_create record = {REALMLX5_DC_CREATE_MAGIC, REALMLX5_DC_INITIATOR, 0};
            memcpy(command + 8, &record, sizeof(record));
        }
        error = ibv_cmd_create_qp_ex(pd->context, node, &ex, command, sizeof(command), response, sizeof(response));
        if (!error) attr->cap = ex.cap;
    } else
        error = ibv_cmd_create_qp(pd, qp, attr, command, sizeof(command), response, sizeof(response));
    if (error) {
        attr->cap.max_inline_data = inline_wanted;
        free(node);
        errno = error;
        return NULL;
    }
    attr->cap.max_inline_data = inline_granted;
    // Connection-establishment options, where the kernel posts: the
    // device's offer came back with the creation.
    {
        const long at = realmlx5_record_find(response, sizeof(response), REALMLX5_ECE_MAGIC);
        if (!direct && at >= 0 && (size_t)at + sizeof(struct realmlx5_ece_record) <= sizeof(response)) {
            struct realmlx5_ece_record offered;
            memcpy(&offered, (const uint8_t *)response + at, sizeof(offered));
            node->ece_offered = 1;
            node->ece_got = offered.options;
        }
    }
    // The kernel reports the requests it granted: what the send queue of
    // the size worked out above holds, and a receive queue one slot larger.
    const unsigned log_rq = no_receives ? 0 : realmlx5_rq_log(attr->cap.max_recv_wr, direct);
    if (!realmlx5_queue_layout_make_sge(&node->layout, log_rq, log_sq,
                                        direct && !no_receives ? attr->cap.max_recv_sge : 1u) ||
        realmlx5_sq_requests(log_sq, blocks, direct) != attr->cap.max_send_wr ||
        attr->cap.max_recv_wr != realmlx5_rq_requests(log_rq, direct)) {
        ibv_cmd_destroy_qp(qp);
        free(node);
        errno = EPROTO;
        return NULL;
    }
    if (log_sq > 5 || log_rq > 5) {
        const size_t receive_slots = log_rq > 5 ? (size_t)1 << log_rq : 0,
                     send_slots = log_sq > 5 ? (size_t)1 << log_sq : 0;
        node->records = calloc(receive_slots + send_slots, sizeof(*node->records));
        if (!node->records) {
            ibv_cmd_destroy_qp(qp);
            free(node);
            errno = ENOMEM;
            return NULL;
        }
        if (receive_slots) realmlx5_user_queue_bind(&node->receives, node->records, (uint32_t)receive_slots);
        if (send_slots) realmlx5_user_queue_bind(&node->sends, node->records + receive_slots, (uint32_t)send_slots);
    }
    node->sends.whole = node->receives.whole = direct ? 1u : 0u;
    struct realmlx5_context *mc = context_of(pd->context);
    if (mc) {
        pthread_mutex_lock(&mc->lock);
        const int registered = register_qp(mc, node);
        pthread_mutex_unlock(&mc->lock);
        if (!registered) {
            // The kernel bounds objects per context; mirror the same bound.
            ibv_cmd_destroy_qp(qp);
            free(node->records);
            free(node);
            errno = ENOMEM;
            return NULL;
        }
        if (mc->user_post && mc->uar) {
            // The kernel created this QP on our UAR: map its work queues, or
            // give it back rather than leave a queue nobody can post to.
            struct realmlx5_cq *scq = (struct realmlx5_cq *)qp->send_cq, *rcq = (struct realmlx5_cq *)qp->recv_cq;
            const int64_t offset = (int64_t)((REALMLX5_QUEUE_PAGE_BASE + qp->qp_num) * REALMLX5_QUEUE_PAGE_BYTES);
            const int cqs_read = scq && scq->consume && (initiator == 1 ? !rcq : (rcq && rcq->consume));
            void *queue = cqs_read ? darwin_mmap(NULL, node->layout.map_bytes, PROT_READ | PROT_WRITE, MAP_SHARED,
                                                 pd->context->cmd_fd, offset)
                                   : MAP_FAILED;
            if (queue == MAP_FAILED) {
                marker("REALMLX5_USER_POST qp=%u queue_mapped=0 reason=%s\n", qp->qp_num,
                       cqs_read ? "mmap_failed" : "cq_not_consumed");
                pthread_mutex_lock(&mc->lock);
                unregister_qp(mc, node);
                pthread_mutex_unlock(&mc->lock);
                ibv_cmd_destroy_qp(qp);
                free(node->records);
                free(node);
                errno = EIO;
                return NULL;
            }
            // The kernel's block must describe the layout this side will use.
            uint32_t flags = 0, bank_bytes = 0;
            const int valid = realmlx5_info_read(&node->layout, queue, &flags, &bank_bytes);
            if (!valid) {
                marker("REALMLX5_USER_POST qp=%u queue_mapped=0 reason=layout_mismatch\n", qp->qp_num);
                darwin_munmap(pd->context->cmd_fd, queue);
                pthread_mutex_lock(&mc->lock);
                unregister_qp(mc, node);
                pthread_mutex_unlock(&mc->lock);
                ibv_cmd_destroy_qp(qp);
                free(node->records);
                free(node);
                errno = EPROTO;
                return NULL;
            }
            node->queue = queue;
            node->user_posted = 1;
            if (flags & REALMLX5_INFO_ECE) {
                node->ece_offered = 1;
                node->ece_got = realmlx5_info_ece(&node->layout, queue);
            }
            marker("REALMLX5_USER_POST qp=%u queue_mapped=1 bytes=%u\n", qp->qp_num, node->layout.map_bytes);
            if (mc->bf_mode) {
                // BlueFlame only when the kernel published a bank size for a
                // write-combined UAR page this context actually holds.
                const int push = mc->bf_mode != REALMLX5_BF_DOORBELL;
                node->blueflame = push && valid && mc->uar_wc && (flags & REALMLX5_INFO_UAR_WRITE_COMBINED) &&
                                  bank_bytes >= mc->bf_bytes;
                if (node->blueflame) mc->bf_bank_bytes = bank_bytes;
                marker("REALMLX5_USER_BF qp=%u bank_bytes=%u bytes=%u store=%s\n", qp->qp_num, valid ? bank_bytes : 0u,
                       node->blueflame ? mc->bf_bytes : 0u,
                       node->blueflame ? (mc->bf_vector ? "neon" : "scalar") : "doorbell");
            }
        }
    }
    return qp;
}
// The kernel answers: the state is firmware's own, so a queue pair that an
// error moved to the error state reports it.
static int query_qp(struct ibv_qp *qp, struct ibv_qp_attr *attr, int mask, struct ibv_qp_init_attr *init) {
    if (((struct realmlx5_qp *)qp)->kernel_destroyed) return EIO;
    if (!attr || !init) return EINVAL;
    uint64_t command[3] = {0};
    return ibv_cmd_query_qp(qp, attr, mask, init, command, sizeof(command));
}
// macOS resolves a neighbour's hardware address when something of its own
// is sent there, and the core's lookup for a queue pair sends nothing: an
// address nobody has talked to yet stays unresolved however often it is
// asked for (seen with a link-local address after a restart). One datagram
// to the discard port, out of the port's own interface, starts the lookup.
static void wake_neighbour(const struct ibv_context *context, const uint8_t *gid) {
    const char *name = context && context->device ? ibv_get_device_name(context->device) : NULL;
    const unsigned interface = name && !strncmp(name, "rdma_", 5) ? if_nametoindex(name + 5) : 0;
    if (!interface || gid[0] == 0xff) return;
    static const uint8_t mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    const int four = !memcmp(gid, mapped, 12);
    const int fd = socket(four ? AF_INET : AF_INET6, SOCK_DGRAM, 0);
    if (fd < 0) return;
    const char nothing = 0;
    if (four) {
        struct sockaddr_in to;
        memset(&to, 0, sizeof(to));
        to.sin_len = sizeof(to);
        to.sin_family = AF_INET;
        to.sin_port = htons(9);
        memcpy(&to.sin_addr, gid + 12, 4);
        (void)setsockopt(fd, IPPROTO_IP, IP_BOUND_IF, &interface, sizeof(interface));
        (void)sendto(fd, &nothing, 1, 0, (const struct sockaddr *)&to, sizeof(to));
    } else {
        struct sockaddr_in6 to;
        memset(&to, 0, sizeof(to));
        to.sin6_len = sizeof(to);
        to.sin6_family = AF_INET6;
        to.sin6_port = htons(9);
        memcpy(&to.sin6_addr, gid, 16);
        to.sin6_scope_id = interface;
        (void)setsockopt(fd, IPPROTO_IPV6, IPV6_BOUND_IF, &interface, sizeof(interface));
        (void)sendto(fd, &nothing, 1, 0, (const struct sockaddr *)&to, sizeof(to));
    }
    close(fd);
}
// ibv_modify_qp without the receive-holding layer below: pass the move to
// the kernel with the driver's own part of the request appended, and keep
// the library's view of the queue pair (state, what was acknowledged) in
// step with it.
static int modify_qp_plain(struct ibv_qp *qp, struct ibv_qp_attr *attr, int mask) {
    if (((struct realmlx5_qp *)qp)->kernel_destroyed) return EIO;
    struct realmlx5_context *mc = context_of(qp->context);
    const int reset = attr && (mask & IBV_QP_STATE) && attr->qp_state == IBV_QPS_RESET;
    if (mc && reset) {
        // A kernel RESET purges and compacts this QP's completions: nothing
        // reported from userspace may remain unacknowledged when it happens.
        pthread_mutex_lock(&mc->lock);
        acknowledge_qp((struct realmlx5_qp *)qp);
        pthread_mutex_unlock(&mc->lock);
    }
    // Applications ask for local write, which means nothing for a queue
    // pair: it is not passed on. Remote atomic is, and the kernel grants it
    // where the device does atomics; query_qp reports the rights in force.
    struct ibv_qp_attr passed;
    if (attr && (mask & IBV_QP_ACCESS_FLAGS)) {
        passed = *attr;
        passed.qp_access_flags &= ~(unsigned)IBV_ACCESS_LOCAL_WRITE;
        attr = &passed;
    }
    // The request proper is 120 bytes; the driver's part follows it.
    uint64_t command[16] = {0};
    struct realmlx5_qp *moved = (struct realmlx5_qp *)qp;
    const uint32_t ece = moved->ece_offered ? moved->ece_set : 0;
    if (ece) {
        const struct realmlx5_ece_record record = {REALMLX5_ECE_MAGIC, ece};
        memcpy(command + 15, &record, sizeof(record));
    }
    int error = ibv_cmd_modify_qp(qp, attr, mask, command, ece ? sizeof(command) : 15 * sizeof(command[0]));
    // Towards an address macOS has not resolved yet, the core gives up
    // with EIO before the driver is asked (seen on the first connection
    // after a restart) and starts no lookup of its own. Nothing was
    // changed, so the lookup is started here and the same request is made
    // again, three times at most.
    for (unsigned again = 0; error == EIO && again < 3 && attr && (mask & IBV_QP_STATE) && (mask & IBV_QP_AV) &&
                             attr->qp_state == IBV_QPS_RTR && attr->ah_attr.is_global;
         ++again) {
        wake_neighbour(qp->context, attr->ah_attr.grh.dgid.raw);
        const struct timespec pause = {0, 250000000};
        nanosleep(&pause, NULL);
        memset(command, 0, sizeof(command));
        if (ece) {
            const struct realmlx5_ece_record record = {REALMLX5_ECE_MAGIC, ece};
            memcpy(command + 15, &record, sizeof(record));
        }
        error = ibv_cmd_modify_qp(qp, attr, mask, command, ece ? sizeof(command) : 15 * sizeof(command[0]));
    }
    // As rdma-core's mlx5: named options go with one modify.
    // What the device answered is on the queue's page where this process
    // posts; elsewhere what was named stands for it.
    if (ece && !error) {
        moved->ece_set = 0;
        moved->ece_got = moved->queue ? realmlx5_info_ece(&moved->layout, moved->queue) : ece;
    }
    if (!error && moved->dc == 2 && attr && (mask & IBV_QP_STATE) && attr->qp_state == IBV_QPS_RTR && !qp->qp_num) {
        // The kernel has made the target: its number is what a query
        // reports where another queue pair has its peer's. From now on its
        // receives can be found by it.
        struct ibv_qp_attr now;
        struct ibv_qp_init_attr made;
        uint64_t query[3] = {0};
        memset(&now, 0, sizeof(now));
        memset(&made, 0, sizeof(made));
        error = ibv_cmd_query_qp(qp, &now, IBV_QP_STATE | IBV_QP_DEST_QPN, &made, query, sizeof(query));
        if (!error && !now.dest_qp_num) error = EPROTO;
        if (!error) {
            qp->qp_num = now.dest_qp_num;
            if (mc) {
                pthread_mutex_lock(&mc->lock);
                if (!register_qp(mc, moved)) error = ENOMEM;
                pthread_mutex_unlock(&mc->lock);
            }
        }
    }
    if (mc && reset && !error) {
        struct realmlx5_qp *node = (struct realmlx5_qp *)qp;
        pthread_mutex_lock(&mc->lock);
        realmlx5_user_queue_clear(&node->sends);
        realmlx5_user_queue_clear(&node->receives);
        pthread_mutex_unlock(&mc->lock);
    }
    return error;
}
// The kernel discards a destroyed queue pair's unread completions. Those of
// its receives each hold a shared-queue entry: note them before the destroy
// (the kernel compacts the ring) and return them after it succeeded. Only a
// mapped completion queue can be read; without one the entries stay taken.
static unsigned unread_shared(const struct realmlx5_qp *node, uint16_t *entries, unsigned capacity) {
    const struct realmlx5_cq *cq = (const struct realmlx5_cq *)node->qp.recv_cq;
    if (!node->shared || node->shared->raw || !cq || cq->own || !cq->observation ||
        !realmlx5_cq_is_live(cq->observation, cq->log))
        return 0;
    const uint32_t base = realmlx5_cq_consumer(cq->observation, cq->log) + cq->ahead;
    unsigned found = 0;
    for (uint32_t i = 0; i < (1u << cq->log) && found < capacity; ++i) {
        uint8_t cqe[64];
        if (realmlx5_cq_entry(cq->observation, cq->log, base + i, cqe) != 1) break;
        const uint8_t opcode = cqe[63] >> 4;
        if ((realmlx5_user_be32(cqe + 56) & 0xffffffu) != node->qp.qp_num || opcode == 0 || opcode == 13) continue;
        entries[found++] = (uint16_t)(((uint16_t)cqe[60] << 8) | cqe[61]);
    }
    return found;
}
static struct ibv_srq *create_srq_kind(struct ibv_pd *pd, struct ibv_srq_init_attr *attr,
                                       const struct ibv_srq_init_attr_ex *xrc);
static struct ibv_srq *create_srq(struct ibv_pd *pd, struct ibv_srq_init_attr *attr) {
    return create_srq_kind(pd, attr, NULL);
}
// `xrc`: the extended attributes of an XRC queue (its domain and its CQ).
static struct ibv_srq *create_srq_kind(struct ibv_pd *pd, struct ibv_srq_init_attr *attr,
                                       const struct ibv_srq_init_attr_ex *xrc) {
    struct realmlx5_context *mc = pd ? context_of(pd->context) : NULL;
    // One scatter entry, no limit event, 1 to 4095 receives.
    // The limit named here means nothing (ibv_create_srq(3)); ibv_modify_srq asks for the event.
    if (!mc || !attr || attr->attr.max_sge > 1 || !realmlx5_srq_log(attr->attr.max_wr)) {
        errno = EOPNOTSUPP;
        return NULL;
    }
    struct realmlx5_srq *node = calloc(1, sizeof(*node));
    if (!node) return NULL;
    struct ibv_srq_init_attr wanted = *attr;
    wanted.attr.max_sge = 1;
    // The library's own part of the request comes first and is its to
    // write; the driver's record sits well past it.
    uint64_t command[12] = {0}, response[4] = {0};
    int error;
    if (!xrc && raw_wanted) {
        // Opened for mlx5dv use: such a process links the entries itself.
        const struct realmlx5_srq_create record = {REALMLX5_SRQ_CREATE_MAGIC, REALMLX5_SRQ_FORM_LIST};
        memcpy(command + 8, &record, sizeof(record));
    }
    if (xrc) {
        struct ibv_srq_init_attr_ex ex = *xrc;
        ex.attr = wanted.attr;
        error = ibv_cmd_create_srq_ex(pd->context, node, &ex, command, sizeof(command), response, sizeof(response));
        wanted.attr = ex.attr;
        if (!error && (node->srq_type != IBV_SRQT_XRC || !node->srq_num)) {
            ibv_cmd_destroy_srq(&node->srq);
            error = EPROTO;
        }
    } else
        error = ibv_cmd_create_srq(pd, &node->srq, &wanted, command, sizeof(command), response, sizeof(response));
    if (error) {
        free(node);
        errno = error;
        return NULL;
    }
    // The kernel reports the receives it granted: its queue is one entry larger.
    const unsigned log = realmlx5_srq_log(wanted.attr.max_wr);
    struct realmlx5_user_record *records = NULL;
    void *buffer = MAP_FAILED;
    if (!log || (1u << log) - 1u != wanted.attr.max_wr || wanted.attr.max_wr < attr->attr.max_wr) error = EPROTO;
    if (!error && !(records = calloc((size_t)1 << log, sizeof(*records)))) error = ENOMEM;
    if (!error) {
        // The page number selects the object; the kernel checks the length.
        const int64_t offset = (int64_t)((REALMLX5_SRQ_PAGE_BASE + node->srq.handle) * REALMLX5_QUEUE_PAGE_BYTES);
        node->map_bytes = realmlx5_srq_map_bytes(log);
        buffer = darwin_mmap(NULL, node->map_bytes, PROT_READ | PROT_WRITE, MAP_SHARED, pd->context->cmd_fd, offset);
        if (buffer == MAP_FAILED) error = EIO;
    }
    if (error) {
        marker("REALMLX5_SRQ mapped=0 error=%d\n", error);
        ibv_cmd_destroy_srq(&node->srq);
        free(records);
        free(node);
        errno = error;
        return NULL;
    }
    realmlx5_user_srq_bind(&node->user, buffer, records, log);
    pthread_mutex_lock(&mc->lock);
    int listed = !xrc;
    for (unsigned i = 0; xrc && i < REALMLX5_XRC_QUEUES && !listed; ++i)
        if (!mc->xrc_queues[i]) {
            mc->xrc_queues[i] = node;
            listed = 1;
        }
    if (listed) ++mc->shared_queues;
    pthread_mutex_unlock(&mc->lock);
    if (!listed) {
        darwin_munmap(pd->context->cmd_fd, buffer);
        ibv_cmd_destroy_srq(&node->srq);
        free(records);
        free(node);
        errno = ENOMEM;
        return NULL;
    }
    attr->attr.max_wr = wanted.attr.max_wr;
    attr->attr.max_sge = 1;
    marker("REALMLX5_SRQ mapped=1 bytes=%u receives=%u\n", node->map_bytes, wanted.attr.max_wr);
    return &node->srq;
}
static int destroy_srq(struct ibv_srq *srq) {
    struct realmlx5_srq *node = (struct realmlx5_srq *)srq;
    struct realmlx5_context *owner = node->srq_type ? context_of(srq->context) : NULL;
    if (owner) {
        pthread_mutex_lock(&owner->lock);
        for (unsigned i = 0; i < REALMLX5_XRC_QUEUES; ++i)
            if (owner->xrc_queues[i] == node) owner->xrc_queues[i] = NULL;
        pthread_mutex_unlock(&owner->lock);
    }
    if (!node->kernel_destroyed) {
        const int error = ibv_cmd_destroy_srq(srq);
        if (error) return error;
        node->kernel_destroyed = 1;
    }
    if (node->user.buffer) {
        const int error = darwin_munmap(srq->context->cmd_fd, node->user.buffer);
        if (error) return error;
        node->user.buffer = NULL;
    }
    free(node->user.records);
    free(node);
    return 0;
}
// The extended calls of Apple's context table.
static struct ibv_xrcd *open_xrcd(struct ibv_context *context, struct ibv_xrcd_init_attr *attr) {
    if (!context || !attr) {
        errno = EINVAL;
        return NULL;
    }
    struct realmlx5_xrcd *node = calloc(1, sizeof(*node));
    if (!node) return NULL;
    uint64_t command[4] = {0}, response[2] = {0};
    const int error = ibv_cmd_open_xrcd(context, node, (int)sizeof(*node), attr, command, sizeof(command), response,
                                        sizeof(response));
    if (error) {
        free(node);
        errno = error;
        return NULL;
    }
    return &node->xrcd;
}
static int close_xrcd(struct ibv_xrcd *xrcd) {
    const int error = ibv_cmd_close_xrcd((struct realmlx5_xrcd *)xrcd);
    if (!error) free(xrcd);
    return error;
}
static struct ibv_srq *create_srq_ex(struct ibv_context *context, struct ibv_srq_init_attr_ex *attr) {
    if (!context || !attr || !(attr->comp_mask & IBV_SRQ_INIT_ATTR_PD) || !attr->pd || attr->pd->context != context) {
        errno = EINVAL;
        return NULL;
    }
    const int xrc = (attr->comp_mask & IBV_SRQ_INIT_ATTR_TYPE) && attr->srq_type == IBV_SRQT_XRC;
    if ((attr->comp_mask & IBV_SRQ_INIT_ATTR_TYPE) && attr->srq_type != IBV_SRQT_BASIC && !xrc) {
        errno = EOPNOTSUPP;
        return NULL;
    }
    if (xrc &&
        (!(attr->comp_mask & IBV_SRQ_INIT_ATTR_XRCD) || !attr->xrcd || !(attr->comp_mask & IBV_SRQ_INIT_ATTR_CQ) ||
         !attr->cq || ((struct realmlx5_cq *)attr->cq)->kernel_destroyed)) {
        errno = EINVAL;
        return NULL;
    }
    struct ibv_srq_init_attr basic;
    memset(&basic, 0, sizeof(basic));
    basic.srq_context = attr->srq_context;
    basic.attr = attr->attr;
    struct ibv_srq *srq = create_srq_kind(attr->pd, &basic, xrc ? attr : NULL);
    if (srq) attr->attr = basic.attr;
    return srq;
}
// macOS 26C91's RDMA family resolves an address handle's destination itself,
// before this driver is asked, and when that fails it hands the failure on
// as if it were the new handle: the kernel then writes through it and
// panics (ib_uverbs_create_ah, seen from UCX with a destination it could not
// resolve). The neighbour tables are hidden from ordinary processes, so the
// destination is tried first on the one path that uses the same resolver
// and reports its failure as an error: a queue pair made for the purpose is
// moved towards that destination and destroyed. Only a destination that
// passed is given to the family. A destination that passed is not tried
// again for a second.
// A handle to the port itself (UCX makes one to read the address vector it
// would send with) needs no neighbour: the hardware address is the port's
// own, which its first GID is derived from. macOS's resolver knows the
// port's IPv4 address as its own but not its link-local one, so this is
// answered here for every GID of the port.
#ifndef realmlx5_ah_own
static int realmlx5_ah_own(struct ibv_pd *pd, const struct ibv_ah_attr *wanted, uint8_t mac[6]) {
    union ibv_gid first, gid;
    int own = 0;
    if (ibv_query_gid(pd->context, 1, 0, &first) || first.raw[0] != 0xfe || first.raw[1] != 0x80 ||
        first.raw[11] != 0xff || first.raw[12] != 0xfe)
        return 0;
    for (int index = 0; index < 16 && !own; ++index) // the port's table has 16 entries
        own = !ibv_query_gid(pd->context, 1, index, &gid) && !memcmp(gid.raw, wanted->grh.dgid.raw, 16) &&
              memcmp(gid.raw, (const uint8_t[16]){0}, 16);
    if (!own) return 0;
    mac[0] = first.raw[8] ^ 2u;
    mac[1] = first.raw[9];
    mac[2] = first.raw[10];
    mac[3] = first.raw[13];
    mac[4] = first.raw[14];
    mac[5] = first.raw[15];
    return 1;
}
#endif
#ifndef realmlx5_neighbor_known
// Whether macOS can already resolve the destination an address handle
// names. Found by trying: a throwaway queue pair is moved to ready to
// receive towards it, which the kernel refuses for an unresolved neighbour.
// A yes is remembered for a second.
static int realmlx5_neighbor_known(struct ibv_pd *pd, const struct ibv_ah_attr *wanted) {
    static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    static struct {
        struct ibv_context *context;
        uint8_t gid[16];
        uint8_t index;
        uint64_t when;
    } last;
    const uint64_t now = clock_gettime_nsec_np(CLOCK_MONOTONIC);
    pthread_mutex_lock(&lock);
    const int recent = last.context == pd->context && last.index == wanted->grh.sgid_index &&
                       !memcmp(last.gid, wanted->grh.dgid.raw, 16) && now - last.when < 1000000000ull;
    pthread_mutex_unlock(&lock);
    if (recent) return 1;
    int known = 0;
    struct ibv_cq *cq = ibv_create_cq(pd->context, 1, NULL, NULL, 0);
    if (!cq) return 0;
    struct ibv_qp_init_attr init;
    memset(&init, 0, sizeof(init));
    init.qp_type = IBV_QPT_RC;
    init.send_cq = init.recv_cq = cq;
    init.cap.max_send_wr = init.cap.max_recv_wr = 1;
    init.cap.max_send_sge = init.cap.max_recv_sge = 1;
    struct ibv_qp *qp = ibv_create_qp(pd, &init);
    if (qp) {
        struct ibv_qp_attr a;
        memset(&a, 0, sizeof(a));
        a.qp_state = IBV_QPS_INIT;
        a.port_num = 1;
        if (!ibv_modify_qp(qp, &a, IBV_QP_STATE | IBV_QP_PKEY_INDEX | IBV_QP_PORT | IBV_QP_ACCESS_FLAGS)) {
            memset(&a, 0, sizeof(a));
            a.qp_state = IBV_QPS_RTR;
            a.path_mtu = IBV_MTU_256;
            a.dest_qp_num = 1;
            a.ah_attr = *wanted;
            a.ah_attr.grh.hop_limit = wanted->grh.hop_limit ? wanted->grh.hop_limit : 1;
            known = !ibv_modify_qp(qp, &a,
                                   IBV_QP_STATE | IBV_QP_AV | IBV_QP_PATH_MTU | IBV_QP_DEST_QPN | IBV_QP_RQ_PSN |
                                       IBV_QP_MAX_DEST_RD_ATOMIC | IBV_QP_MIN_RNR_TIMER);
        }
        ibv_destroy_qp(qp);
    }
    ibv_destroy_cq(cq);
    if (known) {
        pthread_mutex_lock(&lock);
        last.context = pd->context;
        last.index = wanted->grh.sgid_index;
        memcpy(last.gid, wanted->grh.dgid.raw, 16);
        last.when = now;
        pthread_mutex_unlock(&lock);
    }
    return known;
}
#endif
// An address handle is made here: the route in the device's layout
// (rdma-core's mlx5_create_ah, for RoCE v2). The kernel is asked for the one
// thing this side cannot know, the destination's hardware address.
static struct ibv_ah *create_ah(struct ibv_pd *pd, struct ibv_ah_attr *attr) {
    if (!pd || !attr || !attr->is_global || attr->port_num != 1) {
        errno = EINVAL;
        return NULL;
    }
    if (!pd->context) {
        errno = EINVAL;
        return NULL;
    }
    struct realmlx5_ah_reply answer;
    memset(&answer, 0, sizeof(answer));
    // A group's hardware address is computed from the group's address by
    // the core (its ib_resolve_eth_dmac, as Linux's): nothing to look up,
    // so nothing that can fail there.
    const uint8_t *to = attr->grh.dgid.raw;
    static const uint8_t mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    const int group = to[0] == 0xff || (!memcmp(to, mapped, 12) && (to[12] & 0xf0) == 0xe0);
    const int local = group ? 0 : realmlx5_ah_own(pd, attr, answer.mac);
    if (!local && !group && !realmlx5_neighbor_known(pd, attr)) {
        errno = EHOSTUNREACH;
        return NULL;
    }
    struct realmlx5_ah *node = calloc(1, sizeof(*node));
    if (!node) return NULL;
    if (local) {
        node->local = 1;
        node->ah.context = pd->context;
        node->ah.pd = pd;
    } else {
        uint32_t reply[8] = {0};
        const int error = ibv_cmd_create_ah(pd, &node->ah, attr, reply, sizeof(reply));
        if (error) {
            free(node);
            errno = error;
            return NULL;
        }
        const long at = realmlx5_record_find(reply, sizeof(reply), REALMLX5_AH_MAGIC);
        if (at < 0 || (size_t)at + sizeof(struct realmlx5_ah_reply) > sizeof(reply)) {
            ibv_cmd_destroy_ah(&node->ah);
            free(node);
            errno = EPROTO;
            return NULL;
        }
        memcpy(&answer, (const uint8_t *)reply + at, sizeof(answer));
    }
    uint8_t *av = node->av;
    const uint32_t label = attr->grh.flow_label & 0xfffffu;
    // The UDP source port: from the flow label when there is one.
    const uint16_t port =
        (uint16_t)(0xc000u | (label ? ((label & 0x3fffu) ^ ((label & 0xfc000u) >> 14)) : (arc4random() & 0x3fffu)));
    av[12] = (uint8_t)((attr->sl & 7u) << 1);
    av[14] = (uint8_t)(port >> 8);
    av[15] = (uint8_t)port;
    memcpy(av + 20, answer.mac, 6);
    av[26] = attr->grh.traffic_class;
    av[27] = attr->grh.hop_limit;
    // Bit 30: the address has a global route (Linux's mlx5 create_ah, and rdma-core's).
    realmlx5_put_be32(av + 28, (1u << 30) | ((uint32_t)attr->grh.sgid_index << 20) | label);
    memcpy(av + 32, attr->grh.dgid.raw, 16);
    return &node->ah;
}
static int destroy_ah(struct ibv_ah *ah) {
    const int error = ((struct realmlx5_ah *)ah)->local ? 0 : ibv_cmd_destroy_ah(ah);
    if (!error) free(ah);
    return error;
}
static int get_srq_num(struct ibv_srq *srq, uint32_t *number) {
    const struct realmlx5_srq *node = (const struct realmlx5_srq *)srq;
    if (!node || !number || node->srq_type != IBV_SRQT_XRC) return EINVAL;
    *number = node->srq_num;
    return 0;
}
static int destroy_qp(struct ibv_qp *qp);
// ibv_create_qp_ex: the extended form, which is how XRC queue pairs and the
// driver's DC initiators and targets are made. Ordinary types go the same
// way as ibv_create_qp.
static struct ibv_qp *create_qp_ex(struct ibv_context *context, struct ibv_qp_init_attr_ex *attr) {
    if (!context || !attr) {
        errno = EINVAL;
        return NULL;
    }
    if (attr->qp_type == IBV_QPT_XRC_RECV) {
        // A target: nothing but its domain. Its receives arrive on the
        // domain's receive queues, by their numbers.
        struct realmlx5_context *mc = context_of(context);
        if (!mc || !(attr->comp_mask & IBV_QP_INIT_ATTR_XRCD) || !attr->xrcd) {
            errno = EINVAL;
            return NULL;
        }
        struct realmlx5_qp *node = calloc(1, sizeof(*node));
        if (!node) return NULL;
        node->xrc = 2;
        uint64_t command[8] = {0}, response[4] = {0};
        const int error =
            ibv_cmd_create_qp_ex(context, node, attr, command, sizeof(command), response, sizeof(response));
        if (error) {
            free(node);
            errno = error;
            return NULL;
        }
        pthread_mutex_lock(&mc->lock);
        const int registered = register_qp(mc, node);
        pthread_mutex_unlock(&mc->lock);
        if (!registered) {
            ibv_cmd_destroy_qp(&node->qp);
            free(node);
            errno = ENOMEM;
            return NULL;
        }
        return &node->qp;
    }
    if (!(attr->comp_mask & IBV_QP_INIT_ATTR_PD) || !attr->pd || attr->pd->context != context) {
        errno = EINVAL;
        return NULL;
    }
    // The driver's own type: a DC initiator or target, as the attributes
    // that follow the standard ones say (mlx5dv_create_qp built them).
    const struct realmlx5_dc_init_attr *dc = NULL;
    if (attr->qp_type == IBV_QPT_DRIVER) {
        if (!(attr->comp_mask & REALMLX5_QP_INIT_ATTR_DC)) {
            errno = EOPNOTSUPP;
            return NULL;
        }
        dc = (const struct realmlx5_dc_init_attr *)attr;
        if (dc->kind != REALMLX5_DC_INITIATOR && dc->kind != REALMLX5_DC_TARGET) {
            errno = EINVAL;
            return NULL;
        }
    }
    if (dc && dc->kind == REALMLX5_DC_TARGET) {
        // A target: a completion queue and a basic shared receive queue of
        // this context. The kernel makes it when it is moved to ready to
        // receive; until then it has no number.
        struct realmlx5_context *mc = context_of(context);
        struct realmlx5_srq *shared = (struct realmlx5_srq *)attr->srq;
        struct realmlx5_cq *cq = (struct realmlx5_cq *)attr->recv_cq;
        if (!mc || !shared || shared->srq_type || shared->kernel_destroyed || shared->srq.context != context || !cq ||
            cq->kernel_destroyed) {
            errno = EINVAL;
            return NULL;
        }
        struct realmlx5_qp *node = calloc(1, sizeof(*node));
        if (!node) return NULL;
        node->dc = 2;
        node->shared = shared;
        struct ibv_qp_init_attr_ex ex = *attr;
        ex.comp_mask = IBV_QP_INIT_ATTR_PD;
        ex.send_cq = attr->recv_cq;
        memset(&ex.cap, 0, sizeof(ex.cap));
        uint64_t command[12] = {0}, response[4] = {0};
        const struct realmlx5_dc_create record = {REALMLX5_DC_CREATE_MAGIC, REALMLX5_DC_TARGET, dc->access_key};
        memcpy(command + 8, &record, sizeof(record));
        const int error =
            ibv_cmd_create_qp_ex(context, node, &ex, command, sizeof(command), response, sizeof(response));
        if (error) {
            free(node);
            errno = error;
            return NULL;
        }
        node->qp.qp_num = 0;
        memset(&attr->cap, 0, sizeof(attr->cap));
        return &node->qp;
    }
    struct ibv_qp_init_attr plain;
    memset(&plain, 0, sizeof(plain));
    plain.qp_context = attr->qp_context;
    plain.send_cq = attr->send_cq;
    plain.recv_cq = attr->recv_cq;
    plain.srq = attr->srq;
    plain.cap = attr->cap;
    plain.qp_type = attr->qp_type;
    plain.sq_sig_all = attr->sq_sig_all;
    const int initiator = dc ? 2 : attr->qp_type == IBV_QPT_XRC_SEND ? 1 : 0;
    if (initiator == 1) plain.recv_cq = NULL;
    if (initiator) {
        plain.srq = NULL;
        plain.cap.max_recv_wr = 0;
        plain.cap.max_recv_sge = 0;
    }
    struct ibv_qp *qp = create_qp_kind(attr->pd, &plain, initiator);
    if (qp) attr->cap = plain.cap;
    return qp;
}
// Another process's target, by its number: enough to move it between
// states and to keep it alive.
static struct ibv_qp *open_qp(struct ibv_context *context, struct ibv_qp_open_attr *attr) {
    if (!context || !attr) {
        errno = EINVAL;
        return NULL;
    }
    struct realmlx5_qp *node = calloc(1, sizeof(*node));
    if (!node) return NULL;
    node->xrc = 3;
    uint64_t command[8] = {0}, response[4] = {0};
    const int error =
        ibv_cmd_open_qp(context, node, (int)sizeof(*node), attr, command, sizeof(command), response, sizeof(response));
    if (error) {
        free(node);
        errno = error;
        return NULL;
    }
    return &node->qp;
}
static int query_srq(struct ibv_srq *srq, struct ibv_srq_attr *attr) {
    const struct realmlx5_srq *node = (const struct realmlx5_srq *)srq;
    if (!attr) return EINVAL;
    attr->max_wr = (1u << node->user.log) - 1u;
    attr->max_sge = 1;
    attr->srq_limit = 0;
    if (node->raw || node->kernel_destroyed) return 0;
    // The limit is the kernel's: asked for, and spent once its event came.
    struct ibv_srq_attr kernel;
    memset(&kernel, 0, sizeof(kernel));
    uint64_t command[3] = {0};
    if (!ibv_cmd_query_srq(srq, &kernel, command, sizeof(command))) attr->srq_limit = kernel.srq_limit;
    return 0;
}
// The limit event (mask 2). The size (mask 1) does not change, as in
// Linux's mlx5.
static int modify_srq(struct ibv_srq *srq, struct ibv_srq_attr *attr, int mask) {
    struct realmlx5_srq *node = (struct realmlx5_srq *)srq;
    if (!attr || (mask & ~3)) return EINVAL;
    if (node->kernel_destroyed) return EIO;
    if (node->raw) return EOPNOTSUPP;
    if (mask & 1) return EINVAL;
    if (!(mask & 2)) return 0;
    if (attr->srq_limit >= (1u << node->user.log) - 1u) return EINVAL;
    uint64_t command[3] = {0};
    return ibv_cmd_modify_srq(srq, attr, mask, command, sizeof(command));
}
// A datagram queue pair's multicast groups: the kernel's.
static int attach_mcast(struct ibv_qp *qp, const union ibv_gid *gid, uint16_t lid) {
    if (!qp || !gid) return EINVAL;
    if (((struct realmlx5_qp *)qp)->kernel_destroyed) return EIO;
    return ibv_cmd_attach_mcast(qp, gid, lid);
}
static int detach_mcast(struct ibv_qp *qp, const union ibv_gid *gid, uint16_t lid) {
    if (!qp || !gid) return EINVAL;
    if (((struct realmlx5_qp *)qp)->kernel_destroyed) return EIO;
    return ibv_cmd_detach_mcast(qp, gid, lid);
}
// Event moderation, as rdma-core's ibv_modify_cq_attr has it (Apple's
// header names the type and does not define it): the mask (1: moderate),
// then the count of completions and the period in microseconds.
struct realmlx5_modify_cq_attr {
    uint32_t attr_mask;
    uint16_t cq_count, cq_period;
};
static int modify_cq(struct ibv_cq *cq, void *attr) {
    const struct realmlx5_modify_cq_attr *wanted = attr;
    if (!cq || !wanted || wanted->attr_mask != 1) return EINVAL;
    if (wanted->cq_period > 0xfff) return EINVAL;
    uint64_t command[5] = {0};
    return ibv_cmd_modify_cq(cq, attr, command, sizeof(command));
}
// A queue is not made larger after creation. One that already holds what
// is asked for does: ibv_resize_cq promises at least that many.
static int resize_cq(struct ibv_cq *cq, int cqe) {
    if (!cq || cqe < 1) return EINVAL;
    return cqe <= cq->cqe ? 0 : EOPNOTSUPP;
}
static int post_srq_recv(struct ibv_srq *srq, struct ibv_recv_wr *wr, struct ibv_recv_wr **bad) {
    struct realmlx5_srq *node = (struct realmlx5_srq *)srq;
    struct realmlx5_context *mc = context_of(srq->context);
    if (bad) *bad = wr;
    if (!mc || node->kernel_destroyed || !node->user.buffer) return EIO;
    if (node->raw) return EOPNOTSUPP;
    int error = 0;
    unsigned posted = 0;
    pthread_mutex_lock(&mc->lock);
    for (struct ibv_recv_wr *w = wr; w; w = w->next) {
        uint64_t address;
        uint32_t length, lkey;
        if ((error = receive_entry(w, &address, &length, &lkey))) {
            if (bad) *bad = w;
            break;
        }
        if (!realmlx5_user_srq_post(&node->user, w->wr_id, address, length, lkey)) {
            error = ENOMEM;
            if (bad) *bad = w;
            break;
        }
        ++posted;
    }
    if (posted) realmlx5_user_srq_publish(&node->user);
    pthread_mutex_unlock(&mc->lock);
    if (!error && bad) *bad = NULL;
    return error;
}
// ibv_destroy_qp without the receive-holding layer: the kernel destroys the
// queue pair, then its mappings are released. An unmap that fails is kept
// for a later try; the queue pair is gone all the same.
static int destroy_qp_plain(struct ibv_qp *qp) {
    struct realmlx5_context *mc = context_of(qp->context);
    struct realmlx5_qp *node = (struct realmlx5_qp *)qp;
    if (!node->kernel_destroyed) {
        uint16_t entries[256];
        unsigned unread = 0;
        if (mc) {
            pthread_mutex_lock(&mc->lock);
            acknowledge_qp(node);
            unread = unread_shared(node, entries, 256);
            pthread_mutex_unlock(&mc->lock);
        }
        const int error = ibv_cmd_destroy_qp(qp);
        if (error) return error;
        node->kernel_destroyed = 1;
        if (mc && unread) {
            struct realmlx5_user_record record;
            pthread_mutex_lock(&mc->lock);
            for (unsigned i = 0; i < unread; ++i)
                realmlx5_user_srq_complete(&node->shared->user, entries[i], &record);
            pthread_mutex_unlock(&mc->lock);
        }
    }
    if (node->queue) {
        // The kernel has stopped this QP; retain a failed unmap for retry.
        const int error = darwin_munmap(qp->context->cmd_fd, node->queue);
        if (error) return error;
        node->queue = NULL;
    }
    if (mc) {
        pthread_mutex_lock(&mc->lock);
        unregister_qp(mc, node);
        pthread_mutex_unlock(&mc->lock);
    }
    free(node->records);
    free(node);
    return 0;
}
// Requests the kernel accepted: on error, those before the reported bad WR;
// an error without a bad WR means the command never reached the kernel.
static unsigned accepted_sends(const struct ibv_send_wr *wr, const struct ibv_send_wr *bad, int error) {
    unsigned n = 0;
    if (error && !bad) return 0;
    for (const struct ibv_send_wr *w = wr; w && !(error && w == bad); w = w->next)
        ++n;
    return n;
}
static unsigned accepted_recvs(const struct ibv_recv_wr *wr, const struct ibv_recv_wr *bad, int error) {
    unsigned n = 0;
    if (error && !bad) return 0;
    for (const struct ibv_recv_wr *w = wr; w && !(error && w == bad); w = w->next)
        ++n;
    return n;
}
// Direct posting for a user-posted QP: the WQE goes into the mapped send
// queue, the doorbell record is updated and the UAR register is rung, all
// from this process. The kernel keeps consuming CQEs and verifying them.
static int user_post_send(struct realmlx5_context *mc, struct realmlx5_qp *node, struct ibv_send_wr *wr,
                          struct ibv_send_wr **bad) {
    struct realmlx5_cq *scq = (struct realmlx5_cq *)node->qp.send_cq;
    if (bad) *bad = wr;
    if (node->kernel_destroyed) return EIO;
    if (scq && scq->retired) return EIO;
    if (!scq || !cq_live(scq)) return ENODEV; // Quiesced, retired or removed device.
    if (scq->ahead >= REALMLX5_ACK_BATCH && !acknowledge(scq)) return EIO;
    unsigned posted = 0;
    uint64_t doorbell = 0;
    int error = 0, single = 0;
    for (struct ibv_send_wr *w = wr; w; w = w->next) {
        uint8_t scratch[REALMLX5_USER_MAX_INLINE];
        struct realmlx5_send_request request;
        if (node->dc == 1 && w->opcode == REALMLX5_WR_DC_ADDRESS) {
            // Not a request: where the ones after it go. The route is the
            // address handle's; the target and its key are added here.
            const struct realmlx5_ah *ah = (const struct realmlx5_ah *)w->wr.ud.ah;
            if (!ah || w->wr.ud.remote_qpn > 0xffffffu) {
                error = EINVAL;
                if (bad) *bad = w;
                break;
            }
            memcpy(node->dc_address, ah->av, sizeof(node->dc_address));
            realmlx5_put_be64(node->dc_address, w->wr_id);
            realmlx5_put_be32(node->dc_address + 8, 0x80000000u | w->wr.ud.remote_qpn);
            node->dc_addressed = 1;
            continue;
        }
        uint8_t to[REALMLX5_DC_ADDRESS_BYTES];
        if (node->datagram && w->opcode != IBV_WR_SEND && w->opcode != IBV_WR_SEND_WITH_IMM) {
            error = EINVAL;
            if (bad) *bad = w;
            break;
        }
        if (node->uc && w->opcode != IBV_WR_SEND && w->opcode != IBV_WR_SEND_WITH_IMM &&
            w->opcode != IBV_WR_RDMA_WRITE && w->opcode != IBV_WR_RDMA_WRITE_WITH_IMM) {
            error = EINVAL;
            if (bad) *bad = w;
            break;
        }
        error = build_request(w, 1, node->signal_all, scratch, &request, node->blocks ? node->blocks : 1u);
        if (error) {
            if (bad) *bad = w;
            break;
        }
        if (node->datagram) {
            // Where it goes, as rdma-core's mlx5 writes a datagram's address:
            // the handle's route, then the peer's key and its number.
            const struct realmlx5_ah *ah = (const struct realmlx5_ah *)w->wr.ud.ah;
            if (!ah || w->wr.ud.remote_qpn > 0xffffffu) {
                error = EINVAL;
                if (bad) *bad = w;
                break;
            }
            memcpy(to, ah->av, sizeof(to));
            realmlx5_put_be32(to, w->wr.ud.remote_qkey);
            realmlx5_put_be32(to + 4, 0);
            realmlx5_put_be32(to + 8, 0x80000000u | w->wr.ud.remote_qpn);
            request.remote = 0;
            request.rkey = 0;
            request.dc_address = to;
        }
        if (node->xrc) {
            request.xrc = 1;
            request.xrc_queue = w->qp_type.xrc.remote_srqn;
        }
        if (node->dc == 1) {
            if (!node->dc_addressed) {
                error = EDESTADDRREQ;
                if (bad) *bad = w;
                break;
            }
            request.dc_address = node->dc_address;
        }
        if (node->after_window) request.flags |= REALMLX5_SEND_SMALL_FENCE;
        const unsigned units = realmlx5_request_units(&request);
        if (!units) {
            error = EINVAL;
            if (bad) *bad = w;
            break;
        }
        if (!realmlx5_user_queue_can_post_blocks(&node->sends, units) && scq->ahead && !acknowledge(scq)) {
            error = EIO;
            if (bad) *bad = w;
            break;
        }
        if (!realmlx5_user_queue_can_post_blocks(&node->sends, units)) {
            error = ENOMEM;
            if (bad) *bad = w;
            break;
        }
        const uint32_t bytes = realmlx5_request_bytes(&request);
        const uint64_t db =
            realmlx5_encode_send_request(&node->layout, node->queue, node->qp.qp_num, node->sends.producer, &request);
        if (!db || !realmlx5_user_queue_post_blocks(&node->sends, w->wr_id, request.opcode, bytes,
                                                    request.flags & REALMLX5_SEND_SIGNALED, units)) {
            error = EINVAL;
            if (bad) *bad = w;
            break;
        }
        node->after_window = realmlx5_window_opcode(request.opcode);
        doorbell = db;
        ++posted;
        single = units == 1;
        // What this queue pair was asked to move, where the driver reads it
        // for `realmlx5 rdma qp`: beside the doorbell record.
        struct realmlx5_qp_counts *counts =
            (struct realmlx5_qp_counts *)(void *)(node->queue + node->layout.dbr_offset + REALMLX5_QP_COUNTS_OFFSET);
        if (request.opcode == REALMLX5_WQE_READ)
            counts->in_bytes += bytes;
        else
            counts->out_bytes += bytes;
        ++counts->requests;
    }
    if (posted == 1 && single && node->blueflame) {
        // One WQE: push it through the next bank; the doorbell record was
        // written first, so a fetch remains correct if the push is not taken.
        realmlx5_ring_send_bf(&node->layout, node->queue, mc->uar, node->sends.producer, node->sends.producer - 1u,
                              REALMLX5_UAR_DOORBELL + mc->bf_bank * mc->bf_bank_bytes, mc->bf_bytes, mc->bf_vector);
        mc->bf_bank ^= 1u;
    } else if (posted && mc->uar_wc) {
        // A list still uses the current BlueFlame bank for its ordinary
        // doorbell, and advances that bank after the WC stores are flushed.
        // Single and list submissions share the same context lock/cadence.
        const uint32_t offset = node->blueflame ? mc->bf_bank * mc->bf_bank_bytes : 0u;
        realmlx5_ring_send_wc(&node->layout, node->queue, mc->uar + offset, node->sends.producer, doorbell);
        if (node->blueflame) mc->bf_bank ^= 1u;
    } else if (posted)
        realmlx5_ring_send(&node->layout, node->queue, mc->uar, node->sends.producer, doorbell);
    if (!error && bad) *bad = NULL;
    return error;
}
// Post receives by writing them into the mapped receive queue and ringing
// its doorbell record: no system call. Stops at the first request that
// does not fit and names it in `bad`.
static int user_post_recv(struct realmlx5_context *mc, struct realmlx5_qp *node, struct ibv_recv_wr *wr,
                          struct ibv_recv_wr **bad) {
    struct realmlx5_cq *rcq = (struct realmlx5_cq *)node->qp.recv_cq;
    if (bad) *bad = wr;
    if (node->kernel_destroyed) return EIO;
    if (rcq && rcq->retired) return EIO;
    if (!rcq || !cq_live(rcq)) return ENODEV;
    if (rcq->ahead >= REALMLX5_ACK_BATCH && !acknowledge(rcq)) return EIO;
    unsigned posted = 0;
    int error = 0;
    for (struct ibv_recv_wr *w = wr; w; w = w->next) {
        uint64_t address = 0;
        uint32_t length = 0, lkey = 0;
        // Several pieces, where the queue pair was made for them.
        struct realmlx5_send_sge piece[REALMLX5_USER_MAX_RECV_SGE];
        const int several = w->num_sge > 1;
        if (several) {
            if ((unsigned)w->num_sge > realmlx5_recv_pieces(&node->layout)) {
                error = EOPNOTSUPP;
                if (bad) *bad = w;
                break;
            }
            if (!w->sg_list) {
                error = EINVAL;
                if (bad) *bad = w;
                break;
            }
            uint64_t total = 0;
            for (int i = 0; i < w->num_sge; ++i) {
                piece[i].address = w->sg_list[i].addr;
                piece[i].lkey = w->sg_list[i].lkey;
                piece[i].length = w->sg_list[i].length;
                total += w->sg_list[i].length;
            }
            if (total > 0x7fffffffu) {
                error = EINVAL;
                if (bad) *bad = w;
                break;
            }
            length = (uint32_t)total;
        } else if ((error = receive_entry(w, &address, &length, &lkey))) {
            if (bad) *bad = w;
            break;
        }
        if (!realmlx5_user_queue_can_post(&node->receives) && rcq->ahead && !acknowledge(rcq)) {
            error = EIO;
            if (bad) *bad = w;
            break;
        }
        if (!realmlx5_user_queue_can_post(&node->receives)) {
            error = ENOMEM;
            if (bad) *bad = w;
            break;
        }
        if (!(several ? realmlx5_encode_recv_pieces(&node->layout, node->queue, node->receives.producer, piece,
                                                    (unsigned)w->num_sge)
                      : realmlx5_encode_recv_wqe(&node->layout, node->queue, node->receives.producer, address, length,
                                                 lkey)) ||
            !realmlx5_user_queue_post(&node->receives, w->wr_id, REALMLX5_WQE_SEND, length)) {
            error = EINVAL;
            if (bad) *bad = w;
            break;
        }
        ++posted;
    }
    (void)mc;
    if (posted) realmlx5_publish_recv(&node->layout, node->queue, node->receives.producer);
    if (!error && bad) *bad = NULL;
    return error;
}
// ibv_post_send without the receive-holding layer. A queue pair the
// library posts to directly is written here (user_post_send). Otherwise
// the kernel posts, and where the library reads completions itself each
// request is also recorded, in the kernel's order, so that its completion
// can be matched later.
static int post_send_plain(struct ibv_qp *qp, struct ibv_send_wr *wr, struct ibv_send_wr **bad) {
    if (((struct realmlx5_qp *)qp)->kernel_destroyed) {
        if (bad) *bad = wr;
        return EIO;
    }
    if (((struct realmlx5_qp *)qp)->raw) {
        if (bad) *bad = wr;
        return EOPNOTSUPP;
    }
    struct realmlx5_context *mc = context_of(qp->context);
    struct realmlx5_cq *scq = (struct realmlx5_cq *)qp->send_cq;
    if (!mc || !scq || !scq->consume) return ibv_cmd_post_send(qp, wr, bad);
    struct realmlx5_qp *node = (struct realmlx5_qp *)qp;
    pthread_mutex_lock(&mc->lock);
    if (scq->retired) {
        if (bad) *bad = wr;
        pthread_mutex_unlock(&mc->lock);
        return EIO;
    }
    if (node->user_posted) {
        const int direct = user_post_send(mc, node, wr, bad);
        pthread_mutex_unlock(&mc->lock);
        return direct;
    }
    if (scq->ahead >= REALMLX5_ACK_BATCH && !acknowledge(scq)) {
        if (bad) *bad = wr;
        pthread_mutex_unlock(&mc->lock);
        return EIO;
    }
    int error = 0;
    for (int attempt = 0; attempt < 2; ++attempt) {
        // Mirror exactly the requests the kernel can accept, in kernel order.
        unsigned recorded = 0;
        for (const struct ibv_send_wr *w = wr; w; w = w->next) {
            struct realmlx5_send_request request;
            if (build_request(w, 0, node->signal_all, NULL, &request, 1) ||
                !realmlx5_user_queue_post_signal(&node->sends, w->wr_id, request.opcode,
                                                 realmlx5_request_bytes(&request),
                                                 request.flags & REALMLX5_SEND_SIGNALED))
                break;
            ++recorded;
        }
        error = ibv_cmd_post_send(qp, wr, bad);
        const unsigned accepted = accepted_sends(wr, bad ? *bad : NULL, error);
        if (accepted < recorded)
            realmlx5_user_queue_rollback(&node->sends, recorded - accepted);
        else if (accepted > recorded)
            retire(scq, "mirror_desync");
        // Kernel credits are held by completions it has not consumed yet;
        // retry only a list that was refused before any request was posted.
        if (error != ENOMEM || attempt || accepted || !scq->ahead) break;
        if (!acknowledge(scq)) {
            error = EIO;
            break;
        }
    }
    pthread_mutex_unlock(&mc->lock);
    return error;
}
// ibv_post_recv without the receive-holding layer, with the same two paths
// as post_send_plain.
static int post_recv_plain(struct ibv_qp *qp, struct ibv_recv_wr *wr, struct ibv_recv_wr **bad) {
    if (((struct realmlx5_qp *)qp)->kernel_destroyed) {
        if (bad) *bad = wr;
        return EIO;
    }
    if (((struct realmlx5_qp *)qp)->raw) {
        if (bad) *bad = wr;
        return EOPNOTSUPP;
    }
    if (((struct realmlx5_qp *)qp)->shared) {
        if (bad) *bad = wr;
        return EINVAL;
    }
    struct realmlx5_context *mc = context_of(qp->context);
    struct realmlx5_cq *rcq = (struct realmlx5_cq *)qp->recv_cq;
    if (!mc || !rcq || !rcq->consume) return ibv_cmd_post_recv(qp, wr, bad);
    struct realmlx5_qp *node = (struct realmlx5_qp *)qp;
    pthread_mutex_lock(&mc->lock);
    if (rcq->retired) {
        if (bad) *bad = wr;
        pthread_mutex_unlock(&mc->lock);
        return EIO;
    }
    if (node->user_posted) {
        const int direct = user_post_recv(mc, node, wr, bad);
        pthread_mutex_unlock(&mc->lock);
        return direct;
    }
    if (rcq->ahead >= REALMLX5_ACK_BATCH && !acknowledge(rcq)) {
        if (bad) *bad = wr;
        pthread_mutex_unlock(&mc->lock);
        return EIO;
    }
    int error = 0;
    for (int attempt = 0; attempt < 2; ++attempt) {
        unsigned recorded = 0;
        for (const struct ibv_recv_wr *w = wr; w; w = w->next) {
            uint64_t address;
            uint32_t length, lkey;
            if (receive_entry(w, &address, &length, &lkey) ||
                !realmlx5_user_queue_post(&node->receives, w->wr_id, 0x0a, length))
                break;
            ++recorded;
        }
        error = ibv_cmd_post_recv(qp, wr, bad);
        const unsigned accepted = accepted_recvs(wr, bad ? *bad : NULL, error);
        if (accepted < recorded)
            realmlx5_user_queue_rollback(&node->receives, recorded - accepted);
        else if (accepted > recorded)
            retire(rcq, "mirror_desync");
        if (error != ENOMEM || attempt || accepted || !rcq->ahead) break;
        if (!acknowledge(rcq)) {
            error = EIO;
            break;
        }
    }
    pthread_mutex_unlock(&mc->lock);
    return error;
}
static struct ibv_mr *register_mr(struct ibv_pd *pd, void *address, size_t length, uint64_t iova, int access) {
    // The kernel decides what a mapping can describe; only the shared 16 KiB
    // page offset of the HCA address and the access bits are checked here.
    // Remote atomic goes into the key where the device takes it; the kernel
    // registers the region without that right where it does not.
    // The optional rights (rdma-core's IBV_ACCESS_OPTIONAL_RANGE, relaxed
    // ordering among them) are a provider's to ignore, never to refuse.
    access &= ~0x3ff00000;
    // On-demand paging (0x40, IBV_ACCESS_ON_DEMAND) is the kernel's to take or refuse.
    if (!length || (uintptr_t)address > UINT64_MAX - length || iova > UINT64_MAX - length ||
        ((iova ^ (uintptr_t)address) & 0x3fff) ||
        (access & ~(7 | IBV_ACCESS_REMOTE_ATOMIC | IBV_ACCESS_MW_BIND | 0x40)) || ((access & 2) && !(access & 1))) {
        errno = EINVAL;
        return NULL;
    }
    struct realmlx5_vmr *mr = calloc(1, sizeof(*mr));
    if (!mr) return NULL;
    uint64_t command[6] = {0};
    uint32_t response[3] = {0};
    int error =
        ibv_cmd_reg_mr(pd, address, length, iova, access, mr, command, sizeof(command), response, sizeof(response));
    if (error) {
        free(mr);
        errno = error;
        return NULL;
    }
    mr->access = access;
    return &mr->mr;
}
// The public re-registration flags (Apple's header leaves them out).
#define REALMLX5_REREG_TRANSLATION 1
#define REALMLX5_REREG_ACCESS 4
// The same object with new memory, protection domain or rights, and new keys.
static int reregister_mr(struct realmlx5_vmr *mr, int flags, struct ibv_pd *pd, void *address, size_t length,
                         int access) {
    struct realmlx5_context *mc = mr->mr.context ? context_of(mr->mr.context) : NULL;
    access &= ~0x3ff00000; // the optional rights, ignored
    if (flags & REALMLX5_REREG_ACCESS) {
        if ((access & ~(7 | IBV_ACCESS_REMOTE_ATOMIC | IBV_ACCESS_MW_BIND)) || ((access & 2) && !(access & 1)))
            return EINVAL;
    }
    if ((flags & REALMLX5_REREG_TRANSLATION) && (!length || (uintptr_t)address > UINT64_MAX - length)) return EINVAL;
    if (mc) {
        pthread_mutex_lock(&mc->lock);
        acknowledge_all(mc);
        pthread_mutex_unlock(&mc->lock);
    }
    uint64_t command[10] = {0};
    uint32_t response[4] = {0};
    const int error = ibv_cmd_rereg_mr(mr, (uint32_t)flags, address, length, (uintptr_t)address, access, pd, command,
                                       sizeof(command), response, sizeof(response));
    if (!error && (flags & REALMLX5_REREG_ACCESS)) mr->access = access;
    return error;
}
// Memory windows. The kernel makes the key; binding is a request this
// process posts, so a context that leaves posting to the kernel has none.
static struct ibv_mw *alloc_mw(struct ibv_pd *pd, enum ibv_mw_type type) {
    struct realmlx5_context *mc = pd ? context_of(pd->context) : NULL;
    if (!mc || !mc->user_post) {
        errno = EOPNOTSUPP;
        return NULL;
    }
    struct realmlx5_mw *node = calloc(1, sizeof(*node));
    if (!node) return NULL;
    uint64_t command[6] = {0};
    uint32_t response[4] = {0};
    const int error = ibv_cmd_alloc_mw(pd, type, &node->mw, command, sizeof(command), response, sizeof(response));
    if (error) {
        free(node);
        errno = error;
        return NULL;
    }
    return &node->mw;
}
static int dealloc_mw(struct ibv_mw *mw) {
    const int error = ibv_cmd_dealloc_mw(mw);
    if (!error) free(mw);
    return error;
}
// A window of the first kind is bound, or with no length released, by a
// request on any queue pair of its protection domain; its key's low byte
// changes with every bind and the window carries the new key once posted.
static int bind_mw(struct ibv_qp *qp, struct ibv_mw *mw, struct ibv_mw_bind *bind) {
    if (!qp || !mw || !bind || mw->type != IBV_MW_TYPE_1) return EINVAL;
    struct ibv_send_wr wr, *bad = NULL;
    memset(&wr, 0, sizeof(wr));
    wr.wr_id = bind->wr_id;
    wr.opcode = IBV_WR_BIND_MW;
    wr.send_flags = bind->send_flags;
    wr.bind_mw.mw = mw;
    wr.bind_mw.bind_info = bind->bind_info;
    wr.bind_mw.rkey = bind->bind_info.length ? ((mw->rkey & 0xffffff00u) | ((mw->rkey + 1u) & 0xffu)) : mw->rkey;
    const int error = realmlx5_post_send(qp, &wr, &bad);
    if (!error) mw->rkey = wr.bind_mw.rkey;
    return error;
}
static int deregister_mr(struct realmlx5_vmr *mr) {
    struct realmlx5_context *mc = mr->mr.context ? context_of(mr->mr.context) : NULL;
    if (mc) {
        // The kernel refuses to deregister a key while work it has not yet
        // consumed still references it; let it consume what we reported.
        pthread_mutex_lock(&mc->lock);
        acknowledge_all(mc);
        pthread_mutex_unlock(&mc->lock);
    }
    int error = ibv_cmd_dereg_mr(mr);
    if (!error) free(mr);
    return error;
}
extern int ibv_cmd_req_notify_cq(struct ibv_cq *, int);
// ibv_req_notify_cq: ask for an event at the next completion. The kernel
// is first told how far this process has read, so that entries already
// read do not raise the event at once.
static int notify_cq(struct ibv_cq *cq, int solicited) {
    // Only a queue created with a completion channel can report. The kernel
    // arms from its own consumer index, so first let it consume what this
    // process has already read ahead of it; otherwise those entries would
    // raise the event at once, every time.
    struct realmlx5_cq *node = (struct realmlx5_cq *)cq;
    if (!cq->channel || node->kernel_destroyed) return EOPNOTSUPP;
    if (node->consume) {
        struct realmlx5_context *mc = context_of(cq->context);
        if (mc) {
            pthread_mutex_lock(&mc->lock);
            if (node->ahead) acknowledge(node);
            pthread_mutex_unlock(&mc->lock);
        }
    }
    const int error = ibv_cmd_req_notify_cq(cq, solicited);
    if (error) return error;
    // A queue of a context with its own register page was made on that
    // page and is armed only through it: the kernel wrote the arm word in
    // the queue's record, and this rings it (rdma-core's mlx5_arm_cq: the
    // word, then the queue's number, one 64-bit store at 0x20).
    struct realmlx5_context *mc = context_of(cq->context);
    if (mc && mc->uar) {
        const uint8_t *buffer = node->own ? (const uint8_t *)node->own : (const uint8_t *)node->observation;
        if (!buffer) return EIO;
        const uint32_t number = realmlx5_cq_number(node->observation ? node->observation : node->own, node->log);
        uint8_t bytes[8];
        memcpy(bytes, buffer + realmlx5_cq_dbr_offset(node->log) + 4u, 4);
        bytes[4] = (uint8_t)(number >> 24);
        bytes[5] = (uint8_t)(number >> 16);
        bytes[6] = (uint8_t)(number >> 8);
        bytes[7] = (uint8_t)number;
        uint64_t value;
        memcpy(&value, bytes, sizeof(value));
        *(volatile uint64_t *)((uintptr_t)mc->uar + 0x20u) = value;
    }
    return 0;
}
static void cq_event(struct ibv_cq *cq) {
    (void)cq;
}
// Set by devx_verbs.c when it is part of the library: opens a command channel
// on the device and returns it with the name a context joins it by; closes one.
__attribute__((visibility("hidden"))) void *(*realmlx5_dvx_open_hook)(const char *device, uint64_t *name);
__attribute__((visibility("hidden"))) void (*realmlx5_dvx_close_hook)(void *devx);
static __thread uint64_t join_name;
static __thread void *join_devx;
static void free_context(struct ibv_context *ctx) {
    struct verbs_context *vctx = verbs_get_ctx(ctx);
    struct realmlx5_context *mc = (struct realmlx5_context *)vctx;
    // The channel goes after the context's objects, which the caller has
    // destroyed; the kernel keeps it for the context until that is closed.
    if (mc->devx && realmlx5_dvx_close_hook) realmlx5_dvx_close_hook(mc->devx);
    mc->devx = NULL;
    pthread_mutex_destroy(&mc->lock);
    // Close the async event file as the file it is. Left in place, Apple's
    // teardown passes the handle to IOServiceClose as if it were a port.
    if (ctx->async_fd != -1) {
        (void)darwin_file_close(ctx->cmd_fd, ctx->async_fd);
        ctx->async_fd = -1;
    }
    verbs_uninit_context(vctx);
    free(vctx);
}
static int user_post_requested(void) {
    const char *value = realmlx5_setting("REALMLX5_USER_POST");
    // A process posts for itself unless it says otherwise, as on Linux:
    // inline data, atomics, datagrams, XRC and DC exist only there.
    // REALMLX5_USER_POST=0 leaves the posting to the kernel. Where the
    // register page cannot be mapped the kernel posts as well.
    if (!value) return 1;
    if (!strcmp(value, "0")) return 0;
    return strcmp(value, "1") ? -1 : 1;
}
// ibv_open_device: open the kernel context, read what the driver offers
// (direct posting, BlueFlame, completion reading) and the settings that
// choose among them, and map the context's register page when it has one.
static struct verbs_context *alloc_context(struct ibv_device *device, int connection, void *private_data) {
    (void)private_data;
    if (!supported_build()) {
        errno = ENODEV;
        return NULL;
    }
    int mode = cq_mode_from_environment();
    const int user_post = user_post_requested();
    const int bf_mode = bf_mode_from_environment();
    // A BlueFlame arm without direct posting would silently measure the
    // kernel path under the wrong label.
    if (mode < 0 || user_post < 0 || bf_mode < 0 || (bf_mode && !user_post)) {
        errno = EINVAL;
        return NULL;
    }
    // Direct posting reports completions from userspace, so it needs mode 2.
    if (user_post) mode = REALMLX5_MODE_CONSUME;
    struct realmlx5_context *mc =
        _verbs_init_and_alloc_context(device, connection, sizeof(*mc), NULL, REALMLX5_DRIVER_ID);
    if (!mc) return NULL;
    struct verbs_context *ctx = &mc->vctx;
    mc->cq_mode = mode;
    mc->user_post = 0;
    mc->uar = NULL;
    mc->devx = NULL;
    mc->bf_mode = bf_mode;
    mc->uar_wc = 0;
    mc->bf_bank = 0;
    mc->bf_bank_bytes = 0;
    mc->bf_bytes = bf_mode == REALMLX5_BF_128                                  ? 128u
                   : (bf_mode == REALMLX5_BF_64 || bf_mode == REALMLX5_BF_64S) ? 64u
                                                                               : 0u;
    mc->bf_vector = bf_mode == REALMLX5_BF_64;
    memset(mc->qps, 0, sizeof(mc->qps));
    mc->qp_count = 0;
    memset(mc->cqs, 0, sizeof(mc->cqs));
    int error = pthread_mutex_init(&mc->lock, NULL);
    if (!error) {
        // The library's part of the request is its first 8 bytes.
        uint64_t command[3] = {0}, response = 0;
        size_t bytes = 16;
        if (join_name) {
            const struct realmlx5_context_join join = {REALMLX5_JOIN_MAGIC, 0, join_name};
            memcpy(command + 1, &join, sizeof(join));
            bytes = sizeof(command);
        }
        error = ibv_cmd_get_context(ctx, command, bytes, &response, sizeof(response));
        if (!error && join_name) {
            // macOS does not hand the driver's part of that request to the
            // driver. A create_cq request does carry it: with the join
            // record it creates nothing and answers EALREADY once joined.
            const struct realmlx5_context_join join = {REALMLX5_JOIN_MAGIC, 0, join_name};
            // The library's own part of that request is longer than
            // rdma-core's: the record sits where create_cq's own does.
            uint64_t ask[12] = {0}, answer[4] = {0};
            struct ibv_cq unused;
            memset(&unused, 0, sizeof(unused));
            memcpy(ask + 8, &join, sizeof(join));
            const int joined =
                ibv_cmd_create_cq(&ctx->context, 1, NULL, 0, &unused, ask, sizeof(ask), answer, sizeof(answer));
            if (joined == EALREADY)
                mc->devx = join_devx;
            else if (!joined)
                (void)ibv_cmd_destroy_cq(&unused); // an older driver made a queue
        }
        if (error) pthread_mutex_destroy(&mc->lock);
        // The context's async event file. Apple's library leaves this to
        // nobody, and an object reports to the file its context has when the
        // object is created, so it must exist before the first one. A
        // refusal only means no async events.
        else if (ctx->context.async_fd == -1)
            (void)ibv_cmd_alloc_async_fd(&ctx->context);
    }
    if (error) {
        // On alloc_context failure Apple's caller closes the command handle.
        ctx->context.cmd_fd = -1;
        verbs_uninit_context(ctx);
        free(ctx);
        errno = error;
        return NULL;
    }
    if (user_post) {
        // Map this context's UAR page before any QP exists: the kernel makes
        // every later QP user-posted on it. Failure keeps kernel posting.
        // A BlueFlame arm asks for the write-combined page first and falls
        // back to the ordinary page (reported, so a run cannot be mislabelled).
        void *uar = MAP_FAILED;
        if (bf_mode) {
            uar = darwin_mmap(NULL, REALMLX5_QUEUE_PAGE_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, ctx->context.cmd_fd,
                              (int64_t)(REALMLX5_UAR_WC_PAGE_NUMBER * REALMLX5_QUEUE_PAGE_BYTES));
            if (uar == MAP_FAILED)
                marker("REALMLX5_USER_BF mode=%s uar_wc=0 reason=wc_mmap_failed\n", bf_mode_name(bf_mode));
            else {
                mc->uar_wc = 1;
                marker("REALMLX5_USER_BF mode=%s uar_wc=1\n", bf_mode_name(bf_mode));
            }
        }
        if (uar == MAP_FAILED)
            uar = darwin_mmap(NULL, REALMLX5_QUEUE_PAGE_BYTES, PROT_READ | PROT_WRITE, MAP_SHARED, ctx->context.cmd_fd,
                              (int64_t)(REALMLX5_UAR_PAGE_NUMBER * REALMLX5_QUEUE_PAGE_BYTES));
        if (uar == MAP_FAILED)
            marker("REALMLX5_USER_POST enabled=0 reason=uar_mmap_failed\n");
        else {
            mc->uar = uar;
            mc->user_post = 1;
            marker("REALMLX5_USER_POST enabled=1 uar_bytes=%u\n", REALMLX5_QUEUE_PAGE_BYTES);
        }
    }
    verbs_set_ops(ctx, context_ops);
    return ctx;
}
static const struct realmlx5_device_ops device_ops = {.name = "realmlx5",
                                                      .minimum = REALMLX5_ABI,
                                                      .maximum = REALMLX5_ABI,
                                                      .match_table = device_matches,
                                                      .match_device = match_device,
                                                      .alloc_context = alloc_context,
                                                      .alloc_device = alloc_device,
                                                      .uninit_device = uninit_device};

// ---- mlx5dv: the calls of rdma-core's <infiniband/mlx5dv.h> that hand an
// application its queues. A program built against that header links this
// library under the name `mlx5`. The structures below have the header's
// layout under names of our own; nothing here is taken from rdma-core.
struct realmlx5_dv_wq {
    void *buf;
    uint32_t wqe_cnt, stride;
};
struct realmlx5_dv_qp {
    uint32_t *dbrec;
    struct realmlx5_dv_wq sq, rq;
    struct {
        void *reg;
        uint32_t size;
    } bf;
    uint64_t comp_mask;
    off_t uar_mmap_offset;
    uint32_t tirn, tisn, rqn, sqn;
    uint64_t tir_icm_addr;
};
struct realmlx5_dv_cq {
    void *buf;
    uint32_t *dbrec;
    uint32_t cqe_cnt, cqe_size;
    void *cq_uar;
    uint32_t cqn;
    uint64_t comp_mask;
};
struct realmlx5_dv_srq {
    void *buf;
    uint32_t *dbrec;
    uint32_t stride, head, tail;
    uint64_t comp_mask;
    uint32_t srqn;
};
struct realmlx5_dv_ah {
    void *av;
    uint64_t comp_mask;
};
struct realmlx5_dv_pd {
    uint32_t pdn;
    uint64_t comp_mask;
};
struct realmlx5_dv_obj {
    struct {
        struct ibv_qp *in;
        struct realmlx5_dv_qp *out;
    } qp;
    struct {
        struct ibv_cq *in;
        struct realmlx5_dv_cq *out;
    } cq;
    struct {
        struct ibv_srq *in;
        struct realmlx5_dv_srq *out;
    } srq;
    struct {
        void *in, *out;
    } rwq, dm;
    struct {
        struct ibv_ah *in;
        struct realmlx5_dv_ah *out;
    } ah;
    struct {
        struct ibv_pd *in;
        struct realmlx5_dv_pd *out;
    } pd;
    struct {
        void *in, *out;
    } devx;
};
_Static_assert(sizeof(struct realmlx5_dv_qp) == 0x60 && offsetof(struct realmlx5_dv_qp, bf) == 0x28,
               "mlx5dv_qp layout");
_Static_assert(sizeof(struct realmlx5_dv_cq) == 0x30 && offsetof(struct realmlx5_dv_cq, cqn) == 0x20,
               "mlx5dv_cq layout");
_Static_assert(sizeof(struct realmlx5_dv_srq) == 0x30 && offsetof(struct realmlx5_dv_srq, srqn) == 0x28,
               "mlx5dv_srq layout");
_Static_assert(offsetof(struct realmlx5_dv_obj, ah) == 0x50, "mlx5dv_obj layout");
enum { REALMLX5_DV_QP = 1, REALMLX5_DV_CQ = 2, REALMLX5_DV_SRQ = 4, REALMLX5_DV_AH = 32, REALMLX5_DV_PD = 64 };
// rdma-core's ibv_cq_init_attr_ex and mlx5dv_cq_init_attr, which Apple's
// header does not define.
struct realmlx5_cq_init_attr_ex {
    uint32_t cqe;
    void *cq_context;
    struct ibv_comp_channel *channel;
    uint32_t comp_vector;
    uint64_t wc_flags;
    uint32_t comp_mask, flags;
    struct ibv_pd *parent_domain;
};
struct realmlx5_dv_cq_init_attr {
    uint64_t comp_mask;
    uint8_t cqe_comp_res_format;
    uint32_t flags;
    uint16_t cqe_size;
};
struct realmlx5_dv_context_attr {
    uint32_t flags;
    uint64_t comp_mask;
    void *fds;
};

static int ours(const struct ibv_context *ctx) {
    return ctx && ctx->ops.poll_cq == poll_cq && ctx->ops.post_send == realmlx5_post_send;
}
static int own_cq(struct realmlx5_context *mc, struct realmlx5_cq *node) {
    int error = 0;
    pthread_mutex_lock(&mc->lock);
    if (!node->own) {
        if (node->ahead && !acknowledge(node))
            error = EIO;
        else if (node->ahead || node->pending_count)
            error = EBUSY;
        else {
            const int64_t offset = (int64_t)((REALMLX5_CQ_OWN_PAGE_BASE + node->cq.handle) * REALMLX5_QUEUE_PAGE_BYTES);
            void *own = darwin_mmap(NULL, realmlx5_cq_map_bytes(node->log), PROT_READ | PROT_WRITE, MAP_SHARED,
                                    node->cq.context->cmd_fd, offset);
            if (own == MAP_FAILED)
                error = errno ? errno : EIO;
            else
                node->own = own;
        }
    }
    pthread_mutex_unlock(&mc->lock);
    return error;
}
// The completion queue becomes the caller's: the kernel maps the whole buffer
// writable and stops reading it. Refused while this library still has
// completions of its own to report from it.
static int raw_cq(struct realmlx5_dv_obj *obj) {
    struct realmlx5_cq *node = (struct realmlx5_cq *)obj->cq.in;
    struct realmlx5_context *mc = node ? context_of(node->cq.context) : NULL;
    if (!node || !obj->cq.out || !mc || !ours(node->cq.context)) return EINVAL;
    if (!mc->user_post || !mc->uar || !node->observation || node->kernel_destroyed || node->retired) return EOPNOTSUPP;
    const int error = own_cq(mc, node);
    if (error) return error;
    struct realmlx5_dv_cq *out = obj->cq.out;
    out->buf = node->own;
    out->dbrec = (uint32_t *)((uint8_t *)node->own + realmlx5_cq_dbr_offset(node->log));
    out->cqe_cnt = 1u << (node->log - (unsigned)node->wide);
    out->cqe_size = node->wide ? 128 : 64;
    out->cq_uar = (void *)(uintptr_t)mc->uar;
    out->cqn = realmlx5_cq_number(node->observation, node->log);
    out->comp_mask = 0;
    return 0;
}
// A queue pair this process posts to. Its completion queues should already
// be the caller's: this library cannot make sense of what the caller posts.
// A caller that only wants the sizes (UCX measures a temporary initiator
// this way) is not held to that.
static int raw_qp(struct realmlx5_dv_obj *obj) {
    struct realmlx5_qp *node = (struct realmlx5_qp *)obj->qp.in;
    struct realmlx5_context *mc = node ? context_of(node->qp.context) : NULL;
    if (!node || !obj->qp.out || !mc || !ours(node->qp.context)) return EINVAL;
    struct realmlx5_dv_qp *out = obj->qp.out;
    const uint64_t wanted = out->comp_mask;
    if (node->dc == 2 || node->xrc >= 2) {
        // A target has no queues of its own.
        memset(out, 0, sizeof(*out));
        (void)wanted;
        return 0;
    }
    if (!node->user_posted || !node->queue || node->kernel_destroyed) return EOPNOTSUPP;
    pthread_mutex_lock(&mc->lock);
    const int used = !node->raw && (node->sends.producer || node->receives.producer);
    if (!used) node->raw = 1;
    pthread_mutex_unlock(&mc->lock);
    if (used) return EBUSY;
    memset(out, 0, sizeof(*out));
    out->dbrec = (uint32_t *)(node->queue + node->layout.dbr_offset);
    out->sq.buf = node->queue + node->layout.sq_offset;
    out->sq.wqe_cnt = 1u << node->layout.log_sq;
    out->sq.stride = 64;
    if (node->layout.log_rq) {
        out->rq.buf = node->queue;
        out->rq.wqe_cnt = 1u << node->layout.log_rq;
        out->rq.stride = 1u << node->layout.rq_shift;
    }
    // The doorbell register. A size is named only for a write-combined page
    // whose banks are the 256 bytes mlx5 programs take for granted.
    out->bf.reg = (void *)(uintptr_t)(mc->uar + REALMLX5_UAR_DOORBELL);
    out->bf.size = node->blueflame && mc->bf_bank_bytes == 256u ? 256u : 0u;
    return 0;
}
static int raw_srq(struct realmlx5_dv_obj *obj) {
    struct realmlx5_srq *node = (struct realmlx5_srq *)obj->srq.in;
    struct realmlx5_context *mc = node ? context_of(node->srq.context) : NULL;
    if (!node || !obj->srq.out || !mc || !ours(node->srq.context)) return EINVAL;
    if (node->kernel_destroyed || !node->user.buffer) return EOPNOTSUPP;
    // The caller links the entries itself, which a ring has no use for; and
    // nothing may have been posted through this library.
    pthread_mutex_lock(&mc->lock);
    const int usable = !node->user.ring && (node->raw || (!node->user.posted && !node->user.pending));
    if (usable) node->raw = 1;
    pthread_mutex_unlock(&mc->lock);
    if (!usable) return node->user.ring ? EOPNOTSUPP : EBUSY;
    struct realmlx5_dv_srq *out = obj->srq.out;
    const uint64_t wanted = out->comp_mask;
    out->buf = node->user.buffer;
    out->dbrec = (uint32_t *)(node->user.buffer + realmlx5_srq_dbr_offset(node->user.log));
    out->stride = REALMLX5_SRQ_ENTRY_BYTES;
    out->head = 0;
    out->tail = (1u << node->user.log) - 1u;
    // The queue's number is known for an XRC queue only.
    out->comp_mask = 0;
    out->srqn = 0;
    if ((wanted & 1u) && node->srq_type) {
        out->srqn = node->srq_num;
        out->comp_mask = 1;
    }
    return 0;
}
int mlx5dv_init_obj(struct realmlx5_dv_obj *obj, uint64_t type) {
    int error = 0;
    if (!obj || !type ||
        (type & ~(uint64_t)(REALMLX5_DV_QP | REALMLX5_DV_CQ | REALMLX5_DV_SRQ | REALMLX5_DV_AH | REALMLX5_DV_PD)))
        error = EOPNOTSUPP;
    // Completion queues first: a queue pair is handed over only on its own.
    if (!error && (type & REALMLX5_DV_CQ)) error = raw_cq(obj);
    if (!error && (type & REALMLX5_DV_SRQ)) error = raw_srq(obj);
    if (!error && (type & REALMLX5_DV_QP)) error = raw_qp(obj);
    if (!error && (type & REALMLX5_DV_AH)) {
        if (!obj->ah.in || !obj->ah.out || !ours(obj->ah.in->context))
            error = EINVAL;
        else {
            obj->ah.out->av = ((struct realmlx5_ah *)obj->ah.in)->av;
            obj->ah.out->comp_mask = 0;
        }
    }
    // A domain's number is known in a context joined to a command channel,
    // whose commands may name it.
    if (!error && (type & REALMLX5_DV_PD)) {
        const struct realmlx5_pd *node = (const struct realmlx5_pd *)obj->pd.in;
        if (!node || !obj->pd.out || !ours(node->pd.context))
            error = EINVAL;
        else if (!node->known)
            error = EOPNOTSUPP;
        else {
            obj->pd.out->pdn = node->number;
            obj->pd.out->comp_mask = 0;
        }
    }
    if (error) errno = error;
    return error;
}
// For devx_verbs.c: the command channel of a context opened for DevX.
__attribute__((visibility("hidden"))) void *realmlx5_context_devx(struct ibv_context *ctx) {
    return ours(ctx) ? context_of(ctx)->devx : NULL;
}
static void *context_devx(struct ibv_context *ctx) {
    return realmlx5_context_devx(ctx);
}
bool mlx5dv_is_supported(struct ibv_device *device) {
    if (!device || ((struct realmlx5_device *)device)->ops != &device_ops) return false;
    raw_wanted = 1;
    return true;
}
struct ibv_context *mlx5dv_open_device(struct ibv_device *device, struct realmlx5_dv_context_attr *attr) {
    // MLX5DV_CONTEXT_FLAGS_DEVX (1): the context joins a command channel
    // opened here for it, which only an administrator may open.
    if (!mlx5dv_is_supported(device) || (attr && ((attr->flags & ~1u) || attr->comp_mask))) {
        errno = EOPNOTSUPP;
        return NULL;
    }
    if (!attr || !attr->flags) return ibv_open_device(device);
    if (!realmlx5_dvx_open_hook) {
        errno = EOPNOTSUPP;
        return NULL;
    }
    uint64_t name = 0;
    void *devx = realmlx5_dvx_open_hook(ibv_get_device_name(device), &name);
    if (!devx) {
        errno = EOPNOTSUPP;
        return NULL;
    }
    join_name = name;
    join_devx = devx;
    struct ibv_context *ctx = ibv_open_device(device);
    const int error = errno;
    join_name = 0;
    join_devx = NULL;
    if (!ctx || !ours(ctx) || context_of(ctx)->devx != devx) {
        if (ctx) {
            if (ours(ctx)) context_of(ctx)->devx = NULL;
            ibv_close_device(ctx);
        }
        realmlx5_dvx_close_hook(devx);
        errno = ctx ? EOPNOTSUPP : error;
        return NULL;
    }
    return ctx;
}
// What the device offers beyond plain verbs: none of the optional features
// the structure describes. Only its first three members are written, so the
// caller's header may be of any age.
// Enhanced connection establishment, as rdma-core's mlx5_set_ece and
// mlx5_query_ece. Apple's library exports ibv_set_ece and ibv_query_ece
// (its header declares neither: driver/abi/apple_verbs_ece.h) and calls
// these through the context's table.
struct realmlx5_ibv_ece {
    uint32_t vendor_id, options, comp_mask;
};
// A DC target has no transition of its own to carry options: as in rdma-core,
// where the calls are taken for every queue pair, they are kept and read back.
static int set_ece(struct ibv_qp *qp, struct realmlx5_ibv_ece *ece) {
    struct realmlx5_qp *node = (struct realmlx5_qp *)qp;
    if (!qp || !ece || !ours(qp->context)) return EOPNOTSUPP;
    const int target = node->dc == 2;
    if (!target && !node->ece_offered) return EOPNOTSUPP;
    if (ece->comp_mask) return EINVAL;
    if (ece->vendor_id != 0x15b3u) return EINVAL;
    node->ece_set = ece->options;
    node->ece_got = target ? ece->options : 0;
    return 0;
}
static int query_ece(struct ibv_qp *qp, struct realmlx5_ibv_ece *ece) {
    struct realmlx5_qp *node = (struct realmlx5_qp *)qp;
    if (!qp || !ece || !ours(qp->context) || (node->dc != 2 && !node->ece_offered)) return EOPNOTSUPP;
    ece->vendor_id = 0x15b3u;
    ece->options = node->ece_got;
    ece->comp_mask = 0;
    return 0;
}
int mlx5dv_query_device(struct ibv_context *ctx, void *attrs) {
    struct {
        uint8_t version;
        uint64_t flags, comp_mask;
    } head;
    if (!ours(ctx) || !attrs) return EOPNOTSUPP;
    memset(&head, 0, sizeof(head));
    memcpy(attrs, &head, sizeof(head));
    return 0;
}
struct ibv_cq *mlx5dv_create_cq(struct ibv_context *ctx, struct realmlx5_cq_init_attr_ex *attr,
                                struct realmlx5_dv_cq_init_attr *dv) {
    // Uncompressed, no extended polling, one vector. Of the flags
    // (comp_mask 1): single-threaded means nothing here (1), and
    // ignore-overrun (2) is for a caller that reads the queue itself and
    // never writes the consumer record, so the queue is its own at once.
    // Entries of 128 bytes are for such a caller alone, since this library
    // reads none: asking for them makes the queue the caller's own too.
    if (!ours(ctx) || !attr || attr->wc_flags & ~(uint64_t)0x7f || (attr->comp_mask & ~1u) || attr->comp_vector ||
        ((attr->comp_mask & 1u) && (attr->flags & ~3u)) ||
        (dv &&
         ((dv->comp_mask & ~(uint64_t)4) || ((dv->comp_mask & 4) && dv->cqe_size != 64 && dv->cqe_size != 128)))) {
        errno = EOPNOTSUPP;
        return NULL;
    }
    const int wide = dv && (dv->comp_mask & 4) && dv->cqe_size == 128;
    const int ignore = wide || ((attr->comp_mask & 1u) && (attr->flags & 2u));
    struct realmlx5_context *mc = context_of(ctx);
    if (ignore && (!mc || !mc->user_post || !mc->uar)) {
        errno = EOPNOTSUPP;
        return NULL;
    }
    cq_create_flags = (ignore ? REALMLX5_CQ_IGNORE_OVERRUN : 0) | (wide ? REALMLX5_CQ_WIDE : 0);
    struct ibv_cq *cq = ibv_create_cq(ctx, (int)attr->cqe, attr->cq_context, attr->channel, 0);
    cq_create_flags = 0;
    if (cq && ignore) {
        const int error = own_cq(mc, (struct realmlx5_cq *)cq);
        if (error) {
            ibv_destroy_cq(cq);
            errno = error;
            return NULL;
        }
    }
    return cq;
}
// Mellanox's "data direct" devices: this is not one.
int mlx5dv_get_data_direct_sysfs_path(struct ibv_context *ctx, char *buffer, size_t length) {
    (void)ctx;
    (void)buffer;
    (void)length;
    return ENOTSUP;
}
struct ibv_qp *mlx5dv_create_qp(struct ibv_context *ctx, struct ibv_qp_init_attr_ex *attr,
                                struct mlx5dv_qp_init_attr *dv) {
    if (!ours(ctx) || !attr) {
        errno = EINVAL;
        return NULL;
    }
    // Of the creation flags, the two about short data carried in the
    // completion entry (8 forbids, 16 allows without every request being
    // signalled) go to the kernel with the request.
    if (dv && (dv->comp_mask & ~(uint64_t)(MLX5DV_QP_INIT_ATTR_MASK_QP_CREATE_FLAGS | MLX5DV_QP_INIT_ATTR_MASK_DC))) {
        errno = EOPNOTSUPP;
        return NULL;
    }
    if (dv && (dv->comp_mask & MLX5DV_QP_INIT_ATTR_MASK_QP_CREATE_FLAGS) && (dv->create_flags & ~24u)) {
        errno = EOPNOTSUPP;
        return NULL;
    }
    if (dv && (dv->comp_mask & MLX5DV_QP_INIT_ATTR_MASK_DC)) {
        struct mlx5dv_qp_init_attr dc = *dv;
        dc.comp_mask = MLX5DV_QP_INIT_ATTR_MASK_DC;
        dc.create_flags = 0;
        if (dv->comp_mask & MLX5DV_QP_INIT_ATTR_MASK_QP_CREATE_FLAGS)
            qp_create_flags = ((dv->create_flags & 8u) ? REALMLX5_QP_NO_SCATTER : 0) |
                              ((dv->create_flags & 16u) ? REALMLX5_QP_ALLOW_SCATTER : 0);
        struct ibv_qp *made = realmlx5_dc_create_qp(ctx, attr, &dc);
        qp_create_flags = 0;
        return made;
    }
    if (dv && (dv->comp_mask & MLX5DV_QP_INIT_ATTR_MASK_QP_CREATE_FLAGS))
        qp_create_flags = ((dv->create_flags & 8u) ? REALMLX5_QP_NO_SCATTER : 0) |
                          ((dv->create_flags & 16u) ? REALMLX5_QP_ALLOW_SCATTER : 0);
    struct ibv_qp *made = ibv_create_qp_ex(ctx, attr);
    qp_create_flags = 0;
    return made;
}

// ---------------------------------------------------------------------------
// Held messages for unreliable connected queue pairs (REALMLX5_UC_HOLD).
//
// On this card, as on any RoCE card, a message for an unreliable connected
// queue pair that arrives while no receive is posted is dropped. Apple's
// Thunderbolt RDMA device holds it instead, until a receive is posted, and
// MLX's JACCL depends on that: it posts each receive only as it enters an
// operation, whatever its peer has sent by then. With REALMLX5_UC_HOLD=N
// such a queue pair is given N receives of its own, each into one of the
// library's buffers of REALMLX5_UC_HOLD_BYTES (524288 unless named). A
// message that arrives is kept there; the application's next receive is
// given it, copied, and that buffer is posted again. The application sees
// its own receives complete, in order, as on the Thunderbolt device.
//
// The Thunderbolt device also makes a sender wait: it sends only what the
// other end has room for, and a send completes when it has gone. So does
// this, between two ends that both hold (REALMLX5_UC_HOLD_CREDIT, on unless
// set to 0): each end may have N messages on their way or kept; a send
// beyond that waits in the library and is posted, and so completes, when
// the other end says buffers are free again. It says so with a send of no
// bytes whose immediate value carries the count, which the library at the
// other end takes for itself. Both ends must use the same settings. Towards
// an end that does not hold, set REALMLX5_UC_HOLD_CREDIT=0: then no sender
// waits and more than N messages ahead of the application are lost.
//
// What it does not do: a message larger than a buffer puts the queue pair
// into error; and a message handed over as its receive is posted raises no
// completion event, so the queue is to be polled. The library acts only
// inside the application's own calls to post and poll.
struct uc_hold_wait {
    uint64_t wr_id;
    unsigned pieces;
    struct ibv_sge sge[REALMLX5_USER_MAX_RECV_SGE];
};
struct uc_hold {
    struct uc_hold *next;
    struct ibv_qp *qp;
    uint32_t qpn;
    unsigned count;
    size_t bytes;
    uint8_t *memory;
    struct ibv_mr *mr;
    int stocked;
    struct ibv_wc *kept;
    unsigned kept_first, kept_count; // messages no receive has asked for yet
    struct uc_hold_wait *waiting;
    unsigned wait_first, wait_count, wait_room; // receives no message has come for yet
    // Credit: what may still be sent, sends waiting for it, and buffers
    // freed that the other end has not been told of.
    int credit;
    unsigned may_send, freed, posted;
    struct uc_hold_send *later_first, *later_last;
};
struct uc_hold_send {
    struct uc_hold_send *next;
    struct ibv_send_wr wr;
    struct ibv_sge sge[REALMLX5_USER_MAX_RECV_SGE];
};
#define UC_HOLD_SPARE 4u                /* receives beyond N, for the other end's credit messages */
#define UC_HOLD_CREDIT_ID 0xffffffu     /* the buffer number that marks the library's own send */
#define UC_HOLD_CREDIT_MARK 0x52480000u /* upper half of a credit message's immediate value */
struct uc_hold_ready {
    struct uc_hold_ready *next;
    struct ibv_cq *cq;
    uint32_t qpn;
    struct ibv_wc wc;
};
static pthread_mutex_t uc_hold_lock = PTHREAD_MUTEX_INITIALIZER;
static struct uc_hold *uc_holds;
static struct uc_hold_ready *uc_ready_first, *uc_ready_last;
static _Atomic unsigned uc_hold_live;
#define UC_HOLD_TAG 0x52484f4c44000000ull /* a held receive's wr_id: the tag and its buffer's number */

static unsigned uc_hold_wanted(const struct ibv_qp_init_attr *attr, int initiator) {
    if (!attr || initiator || attr->qp_type != IBV_QPT_UC || attr->srq) return 0;
    const char *value = realmlx5_setting("REALMLX5_UC_HOLD");
    const long count = value ? strtol(value, NULL, 10) : 0;
    return count > 0 && count <= 1024 ? (unsigned)count : 0;
}
static size_t uc_hold_bytes(void) {
    const char *value = realmlx5_setting("REALMLX5_UC_HOLD_BYTES");
    long long bytes = value ? strtoll(value, NULL, 10) : 524288;
    if (bytes < 4096) bytes = 4096;
    if (bytes > (1ll << 30)) bytes = 1ll << 30;
    return ((size_t)bytes + 16383u) & ~(size_t)16383u;
}
static struct uc_hold *uc_hold_of(const struct ibv_qp *qp) {
    for (struct uc_hold *h = uc_holds; h; h = h->next)
        if (h->qp == qp) return h;
    return NULL;
}
static void uc_hold_free(struct uc_hold *h) {
    while (h->later_first) {
        struct uc_hold_send *gone = h->later_first;
        h->later_first = gone->next;
        free(gone);
    }
    if (h->mr) (void)ibv_dereg_mr(h->mr);
    free(h->memory);
    free(h->kept);
    free(h->waiting);
    free(h);
}
static int uc_hold_post(struct uc_hold *h, unsigned buffer) {
    struct ibv_sge sge = {(uintptr_t)h->memory + h->bytes * buffer, (uint32_t)h->bytes, h->mr->lkey};
    struct ibv_recv_wr wr, *bad = NULL;
    memset(&wr, 0, sizeof(wr));
    wr.wr_id = UC_HOLD_TAG | buffer;
    wr.sg_list = &sge;
    wr.num_sge = 1;
    return post_recv_plain(h->qp, &wr, &bad);
}
// A buffer is free again. Once half of them are, the other end is told, in
// a send of no bytes; if that cannot be posted now, the count stays owed.
static void uc_hold_freed(struct uc_hold *h) {
    if (!h->credit) return;
    ++h->freed;
    if (h->freed < (h->count + 1) / 2) return;
    struct ibv_send_wr wr, *bad = NULL;
    memset(&wr, 0, sizeof(wr));
    wr.wr_id = UC_HOLD_TAG | UC_HOLD_CREDIT_ID;
    wr.opcode = IBV_WR_SEND_WITH_IMM;
    wr.send_flags = IBV_SEND_SIGNALED;
    wr.imm_data = htonl(UC_HOLD_CREDIT_MARK | (h->freed & 0xffffu));
    if (!post_send_plain(h->qp, &wr, &bad)) h->freed = 0;
}
// Sends that waited, for as long as there is credit.
static void uc_hold_send_later(struct uc_hold *h) {
    while (h->later_first && h->may_send) {
        struct uc_hold_send *now = h->later_first;
        struct ibv_send_wr *bad = NULL;
        if (post_send_plain(h->qp, &now->wr, &bad)) return; // no room yet: tried again with the next credit or poll
        --h->may_send;
        h->later_first = now->next;
        if (!h->later_first) h->later_last = NULL;
        free(now);
    }
}
// One kept message to one of the application's receives: `out` becomes the
// completion the application reads. The buffer goes back to the queue.
static void uc_hold_give(struct uc_hold *h, const struct ibv_wc *message, const struct uc_hold_wait *to,
                         struct ibv_wc *out) {
    *out = *message;
    out->wr_id = to->wr_id;
    if (message->status != IBV_WC_SUCCESS) return; // flushed: nothing arrived, nothing to post again
    const unsigned buffer = (unsigned)(message->wr_id & 0xffffffu);
    const uint8_t *from = h->memory + h->bytes * buffer;
    size_t left = message->byte_len;
    for (unsigned i = 0; i < to->pieces && left; ++i) {
        const size_t part = left < to->sge[i].length ? left : to->sge[i].length;
        memcpy((void *)(uintptr_t)to->sge[i].addr, from, part);
        from += part;
        left -= part;
    }
    if (left) out->status = IBV_WC_LOC_LEN_ERR; // longer than the receive it was posted for
    (void)uc_hold_post(h, buffer);
    uc_hold_freed(h);
}
// Make a queue pair and, where the receive-holding layer applies to it
// (REALMLX5_UC_HOLD, described above), give it the library's own receives
// and buffers.
static struct ibv_qp *create_qp_kind(struct ibv_pd *pd, struct ibv_qp_init_attr *attr, int initiator) {
    const unsigned count = uc_hold_wanted(attr, initiator);
    if (!count) return create_qp_made(pd, attr, initiator);
    // Room for the library's own receives; the application's never reach the queue.
    const uint32_t asked = attr->cap.max_recv_wr, sends = attr->cap.max_send_wr;
    const char *credit_setting = realmlx5_setting("REALMLX5_UC_HOLD_CREDIT");
    const int credit = !credit_setting || strcmp(credit_setting, "0");
    const unsigned posted = count + (credit ? UC_HOLD_SPARE : 0);
    if (attr->cap.max_recv_wr < posted) attr->cap.max_recv_wr = posted;
    if (credit) attr->cap.max_send_wr += UC_HOLD_SPARE; // the library's own sends
    struct ibv_qp *qp = create_qp_made(pd, attr, initiator);
    if (!qp) {
        attr->cap.max_recv_wr = asked;
        attr->cap.max_send_wr = sends;
        return NULL;
    }
    struct uc_hold *h = calloc(1, sizeof(*h));
    int error = h ? 0 : ENOMEM;
    if (h) {
        h->qp = qp;
        h->qpn = qp->qp_num;
        h->count = count;
        h->bytes = uc_hold_bytes();
        h->credit = credit;
        h->may_send = count;
        h->posted = posted;
        h->wait_room = asked > attr->cap.max_recv_wr ? asked : attr->cap.max_recv_wr;
        void *memory = NULL;
        if (posix_memalign(&memory, 16384, h->bytes * posted)) error = ENOMEM;
        h->memory = memory;
        h->kept = calloc(posted, sizeof(*h->kept));
        h->waiting = calloc(h->wait_room, sizeof(*h->waiting));
        if (!error && (!h->kept || !h->waiting)) error = ENOMEM;
        if (!error && !(h->mr = ibv_reg_mr(pd, h->memory, h->bytes * posted, IBV_ACCESS_LOCAL_WRITE)))
            error = errno ? errno : ENOMEM;
    }
    if (error) {
        if (h) uc_hold_free(h);
        (void)destroy_qp_plain(qp);
        errno = error;
        return NULL;
    }
    pthread_mutex_lock(&uc_hold_lock);
    h->next = uc_holds;
    uc_holds = h;
    ++uc_hold_live;
    pthread_mutex_unlock(&uc_hold_lock);
    return qp;
}
static void uc_hold_forget_ready(uint32_t qpn) {
    struct uc_hold_ready **at = &uc_ready_first;
    uc_ready_last = NULL;
    while (*at) {
        if ((*at)->qpn == qpn) {
            struct uc_hold_ready *gone = *at;
            *at = gone->next;
            free(gone);
        } else {
            uc_ready_last = *at;
            at = &(*at)->next;
        }
    }
}
// ibv_modify_qp: the move itself (modify_qp_plain), then what it means for
// a queue pair that holds receives: emptied on reset, stocked with the
// library's receives once receives may be posted.
static int modify_qp(struct ibv_qp *qp, struct ibv_qp_attr *attr, int mask) {
    const int error = modify_qp_plain(qp, attr, mask);
    if (error || !uc_hold_live || !attr || !(mask & IBV_QP_STATE)) return error;
    pthread_mutex_lock(&uc_hold_lock);
    struct uc_hold *h = uc_hold_of(qp);
    if (h && attr->qp_state == IBV_QPS_RESET) {
        // Nothing is posted any more and nothing kept means anything.
        h->stocked = 0;
        h->kept_count = h->wait_count = 0;
        h->kept_first = h->wait_first = 0;
        uc_hold_forget_ready(h->qpn);
        h->may_send = h->count;
        h->freed = 0;
        while (h->later_first) {
            struct uc_hold_send *gone = h->later_first;
            h->later_first = gone->next;
            free(gone);
        }
        h->later_last = NULL;
    } else if (h && attr->qp_state == IBV_QPS_INIT && !h->stocked) {
        // From now on receives may be posted: the library's own, all of them.
        int posted = 0;
        for (unsigned i = 0; i < h->posted && !posted; ++i)
            posted = uc_hold_post(h, i);
        h->stocked = 1;
        if (posted) {
            pthread_mutex_unlock(&uc_hold_lock);
            return posted;
        }
    }
    pthread_mutex_unlock(&uc_hold_lock);
    return 0;
}
static int destroy_qp(struct ibv_qp *qp) {
    struct uc_hold *h = NULL;
    if (uc_hold_live) {
        pthread_mutex_lock(&uc_hold_lock);
        for (struct uc_hold **at = &uc_holds; *at; at = &(*at)->next)
            if ((*at)->qp == qp) {
                h = *at;
                *at = h->next;
                --uc_hold_live;
                break;
            }
        if (h) uc_hold_forget_ready(h->qpn);
        pthread_mutex_unlock(&uc_hold_lock);
    }
    const int error = destroy_qp_plain(qp);
    if (h) {
        if (error) {
            pthread_mutex_lock(&uc_hold_lock);
            h->next = uc_holds;
            uc_holds = h;
            ++uc_hold_live;
            pthread_mutex_unlock(&uc_hold_lock);
        } else
            uc_hold_free(h);
    }
    return error;
}
// ibv_post_recv. On a queue pair that holds receives, the application's
// receive is not posted: it completes with a message already kept, or
// waits in the library for the next one.
static int realmlx5_post_recv(struct ibv_qp *qp, struct ibv_recv_wr *wr, struct ibv_recv_wr **bad) {
    if (!uc_hold_live) return post_recv_plain(qp, wr, bad);
    pthread_mutex_lock(&uc_hold_lock);
    struct uc_hold *h = uc_hold_of(qp);
    if (!h) {
        pthread_mutex_unlock(&uc_hold_lock);
        return post_recv_plain(qp, wr, bad);
    }
    int error = 0;
    for (; wr && !error; wr = wr->next) {
        struct uc_hold_wait asked;
        asked.wr_id = wr->wr_id;
        asked.pieces = (unsigned)wr->num_sge;
        if (wr->num_sge < 0 || (unsigned)wr->num_sge > REALMLX5_USER_MAX_RECV_SGE || (wr->num_sge && !wr->sg_list)) {
            error = EINVAL;
            break;
        }
        for (unsigned i = 0; i < asked.pieces; ++i)
            asked.sge[i] = wr->sg_list[i];
        if (h->kept_count) {
            // A message is already here: this receive completes with it.
            struct uc_hold_ready *ready = calloc(1, sizeof(*ready));
            if (!ready) {
                error = ENOMEM;
                break;
            }
            ready->cq = qp->recv_cq;
            ready->qpn = h->qpn;
            uc_hold_give(h, &h->kept[h->kept_first], &asked, &ready->wc);
            h->kept_first = (h->kept_first + 1) % h->posted;
            --h->kept_count;
            if (uc_ready_last)
                uc_ready_last->next = ready;
            else
                uc_ready_first = ready;
            uc_ready_last = ready;
        } else if (h->wait_count == h->wait_room)
            error = ENOMEM;
        else {
            h->waiting[(h->wait_first + h->wait_count) % h->wait_room] = asked;
            ++h->wait_count;
        }
    }
    pthread_mutex_unlock(&uc_hold_lock);
    if (error && bad) *bad = wr;
    return error;
}
// ibv_post_send. On a queue pair that holds receives with credit, a send
// the other end has no room for waits in the library until it says it has.
static int realmlx5_post_send(struct ibv_qp *qp, struct ibv_send_wr *wr, struct ibv_send_wr **bad) {
    if (!uc_hold_live) return post_send_plain(qp, wr, bad);
    pthread_mutex_lock(&uc_hold_lock);
    struct uc_hold *h = uc_hold_of(qp);
    if (!h || !h->credit) {
        pthread_mutex_unlock(&uc_hold_lock);
        return post_send_plain(qp, wr, bad);
    }
    int error = 0;
    for (; wr && !error; wr = wr->next) {
        // Only what takes one of the other end's receives needs room there.
        const int takes =
            wr->opcode == IBV_WR_SEND || wr->opcode == IBV_WR_SEND_WITH_IMM || wr->opcode == IBV_WR_RDMA_WRITE_WITH_IMM;
        if (wr->num_sge < 0 || (unsigned)wr->num_sge > REALMLX5_USER_MAX_RECV_SGE) {
            error = EINVAL;
            break;
        }
        struct uc_hold_send *one = calloc(1, sizeof(*one));
        if (!one) {
            error = ENOMEM;
            break;
        }
        one->wr = *wr;
        one->wr.next = NULL;
        for (int i = 0; i < wr->num_sge; ++i)
            one->sge[i] = wr->sg_list[i];
        one->wr.sg_list = one->sge;
        if (!h->later_first && (!takes || h->may_send)) {
            struct ibv_send_wr *refused = NULL;
            error = post_send_plain(qp, &one->wr, &refused);
            if (!error && takes) --h->may_send;
            free(one);
        } else { // in order, behind what already waits
            if (h->later_last)
                h->later_last->next = one;
            else
                h->later_first = one;
            h->later_last = one;
        }
    }
    pthread_mutex_unlock(&uc_hold_lock);
    if (error && bad) *bad = wr;
    return error;
}
// ibv_poll_cq. Reports, in this order: receives completed as they were
// posted (holding layer), then the queue's own completions, turning the
// library's receives into the application's and taking the other end's
// credit messages for itself.
static int poll_cq(struct ibv_cq *cq, int maximum, struct ibv_wc *completions) {
    if (!uc_hold_live || maximum <= 0 || !completions) return poll_cq_plain(cq, maximum, completions);
    pthread_mutex_lock(&uc_hold_lock);
    int count = 0;
    // First what a receive was given as it was posted.
    for (struct uc_hold_ready **at = &uc_ready_first; *at && count < maximum;) {
        if ((*at)->cq != cq) {
            at = &(*at)->next;
            continue;
        }
        struct uc_hold_ready *ready = *at;
        *at = ready->next;
        completions[count++] = ready->wc;
        free(ready);
    }
    if (count) {
        uc_ready_last = NULL;
        for (struct uc_hold_ready *r = uc_ready_first; r; r = r->next)
            uc_ready_last = r;
    }
    const int polled = count < maximum ? poll_cq_plain(cq, maximum - count, completions + count) : 0;
    if (polled < 0) {
        pthread_mutex_unlock(&uc_hold_lock);
        return count ? count : polled;
    }
    int kept = count;
    for (int i = count; i < count + polled; ++i) {
        const struct ibv_wc seen = completions[i];
        struct uc_hold *h = NULL;
        const unsigned number = (unsigned)(seen.wr_id & 0xffffffu);
        if ((seen.wr_id & ~0xffffffull) == UC_HOLD_TAG)
            for (h = uc_holds; h && !(h->qpn == seen.qp_num &&
                                      (number == UC_HOLD_CREDIT_ID ? h->qp->send_cq == cq
                                                                   : h->qp->recv_cq == cq && number < h->posted));
                 h = h->next) {}
        if (!h) {
            completions[kept++] = seen;
            continue;
        } // not one of the library's own
        if (number == UC_HOLD_CREDIT_ID) continue; // its own credit message has gone
        if (h->credit && seen.status == IBV_WC_SUCCESS && !seen.byte_len && (seen.wc_flags & IBV_WC_WITH_IMM) &&
            (ntohl(seen.imm_data) & 0xffff0000u) == UC_HOLD_CREDIT_MARK) {
            // The other end has room again.
            h->may_send += ntohl(seen.imm_data) & 0xffffu;
            (void)uc_hold_post(h, number);
            uc_hold_send_later(h);
            continue;
        }
        if (h->wait_count) {
            uc_hold_give(h, &seen, &h->waiting[h->wait_first], &completions[kept++]);
            h->wait_first = (h->wait_first + 1) % h->wait_room;
            --h->wait_count;
        } else if (seen.status == IBV_WC_SUCCESS && h->kept_count < h->posted) {
            h->kept[(h->kept_first + h->kept_count) % h->posted] = seen;
            ++h->kept_count;
        } // flushed with nobody waiting: nothing to report
    }
    // Sends that could not be posted for want of room, and a count owed.
    for (struct uc_hold *h = uc_holds; h; h = h->next)
        if (h->credit && (h->qp->send_cq == cq || h->qp->recv_cq == cq)) {
            if (h->later_first) uc_hold_send_later(h);
            if (h->freed >= (h->count + 1) / 2) {
                --h->freed;
                uc_hold_freed(h);
            }
        }
    pthread_mutex_unlock(&uc_hold_lock);
    return kept;
}

#define OP(offset, function) context_ops[(offset) / 8] = (void *)(function)
// Self-test: run Apple's installer of provider functions on scratch storage
// and confirm every function landed at the offset this library expects.
// 0, ENOTSUP on a macOS this was not built for, EPROTO on a mismatch.
int realmlx5_provider_abi_check(void) {
    if (!supported_build()) return ENOTSUP;
    // Exercise the REAL Apple ops installer on isolated storage, without
    // claiming or enumerating a fabricated device and without issuing I/O.
    struct {
        struct verbs_context ctx;
        uint64_t guard;
    } local = {0};
    struct {
        uint8_t bytes[0x278];
        uint64_t guard;
    } private = {0};
    local.guard = private.guard = 0x6d63646d615f6162ull;
    local.ctx.priv = (struct verbs_ex_private *)private.bytes;
    verbs_set_ops(&local.ctx, context_ops);
    int error = 0;
    if (local.guard != 0x6d63646d615f6162ull || private.guard != local.guard ||
        local.ctx.query_device_ex != query_device || local.ctx.context.ops.poll_cq != poll_cq ||
        local.ctx.context.ops.post_send != realmlx5_post_send ||
        local.ctx.context.ops.post_recv != realmlx5_post_recv || local.ctx.context.ops.req_notify_cq != notify_cq ||
        local.ctx.context.ops.alloc_mw != alloc_mw || local.ctx.context.ops.bind_mw != bind_mw ||
        local.ctx.context.ops.dealloc_mw != dealloc_mw)
        error = EPROTO;
    // Private ops begin at +0x18; check every installed entry, including
    // lifecycle and MR functions not exposed as typed public context fields.
    for (size_t i = 0; i < sizeof(context_ops) / sizeof(context_ops[0]); ++i) {
        if (!context_ops[i]) continue;
        void *actual = NULL;
        memcpy(&actual, private.bytes + 0x18 + i * 8, 8);
        if (actual != context_ops[i]) error = EPROTO;
    }
    return error;
}
/* Acceptance tools use this before any raw mmap. The context must have been
 * opened by this build-gated ABI3 provider, not an older or foreign plugin. */
int realmlx5_context_supports_cq_mapping(struct ibv_context *ctx) {
    return supported_build() && REALMLX5_ABI == 3 && ctx && ctx->ops.poll_cq == poll_cq &&
           ctx->ops.post_send == realmlx5_post_send && ctx->ops.post_recv == realmlx5_post_recv;
}
// On load: fill the table of provider functions at the offsets Apple's
// library reads them from, and register the provider with it.
__attribute__((constructor)) static void register_provider(void) {
    if (!supported_build()) return;
    OP(0x028, alloc_pd);
    OP(0x078, create_cq);
    OP(0x098, create_qp);
    OP(0x0d0, dealloc_pd);
    OP(0x0e0, deregister_mr);
    OP(0x0f8, destroy_cq);
    OP(0x110, destroy_qp);
    OP(0x138, free_context);
    OP(0x178, modify_qp);
    OP(0x1a8, poll_cq);
    OP(0x1b0, realmlx5_post_recv);
    OP(0x1b8, realmlx5_post_send);
    OP(0x1d0, query_device);
    OP(0x1d8, query_ece);
    OP(0x240, set_ece);
    OP(0x1e0, query_port);
    OP(0x1e8, query_qp);
    OP(0x220, register_mr);
    OP(0x228, notify_cq);
    // Shared receive queues, in the same alphabetical table.
    OP(0x060, cq_event);
    // Memory windows and re-registration, at the places Apple's table gives
    // them (the names in order: alloc_mw, bind_mw, dealloc_mw, rereg_mr).
    OP(0x010, alloc_mw);
    OP(0x050, bind_mw);
    OP(0x0c8, dealloc_mw);
    OP(0x230, reregister_mr);
    // XRC: these reach the application through the context's extended table.
    OP(0x068, create_ah);
    OP(0x0e8, destroy_ah);
    OP(0x058, close_xrcd);
    OP(0x0a0, create_qp_ex);
    OP(0x0b8, create_srq_ex);
    OP(0x148, get_srq_num);
    OP(0x198, open_qp);
    OP(0x1a0, open_xrcd);
    OP(0x0b0, create_srq);
    OP(0x120, destroy_srq);
    OP(0x188, modify_srq);
    OP(0x1c8, post_srq_recv);
    OP(0x200, query_srq);
    // rdma-core's verbs_context_ops, in its order: attach_mcast, detach_mcast, modify_cq, resize_cq.
    OP(0x048, attach_mcast);
    OP(0x130, detach_mcast);
    OP(0x168, modify_cq);
    OP(0x238, resize_cq);
    if (!realmlx5_provider_abi_check()) verbs_register_driver_34(&device_ops);
}
