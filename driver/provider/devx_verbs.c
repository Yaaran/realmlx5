/* SPDX-License-Identifier: Apache-2.0 */
// rdma-core's mlx5dv_devx_* functions over this driver's command channel
// (driver/abi/realmlx5_devx.h), for a context opened with
// MLX5DV_CONTEXT_FLAGS_DEVX. Such a context is joined to a channel opened
// for it (driver/abi/cx5_context_join.h), so that commands built by the
// program may name the context's protection domains and queues, as on Linux.
// The function signatures and public structures are rdma-core's API; the
// structures are declared here under other names with the same layout.
struct ibv_mw_bind;
#define REALMLX5_DV_LIBRARY 1
#include "../abi/apple_verbs_dc.h"
#include "../abi/apple_verbs_ece.h"
#include "../abi/realmlx5_devx.h"
#include "../abi/apple_verbs_wait.h"
#include <sys/event.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <unistd.h>

extern void *(*realmlx5_dvx_open_hook)(const char *device, uint64_t *name);
extern void (*realmlx5_dvx_close_hook)(void *devx);
extern void *realmlx5_context_devx(struct ibv_context *ctx);
extern uint32_t (*realmlx5_dvx_pd_hook)(void *devx, uint32_t qpn);

struct dvx;
// rdma-core's mlx5dv_devx_event_channel: the descriptor comes first.
struct dvx_channel {
    int fd;
    int write_fd;
    struct dvx *owner;
    struct dvx_channel *next;
};
struct dvx_subscription {
    struct dvx_subscription *next;
    struct dvx_channel *channel;
    uint32_t number;
    uint16_t event;
    uint8_t pair;
    uint64_t cookie;
};
struct dvx {
    struct realmlx5_devx devx;
    pthread_mutex_t lock;
    mach_port_t port;
    pthread_t reader;
    int reading;
    volatile int stop;
    struct dvx_channel *channels;
    struct dvx_subscription *subscriptions;
    struct dvx_uar *spare; // doorbell pages given back, for the next one asked for
};
// rdma-core's mlx5dv_devx_obj is opaque to its callers.
struct dvx_object {
    struct dvx *owner;
    uint32_t handle, number;
    uint16_t opcode;
};
// mlx5dv_devx_umem and mlx5dv_devx_uar: the public members come first.
struct dvx_memory {
    uint32_t umem_id;
    struct dvx *owner;
    uint32_t handle;
};
struct dvx_uar {
    void *reg_addr, *base_addr;
    uint32_t page_id;
    off_t mmap_off;
    uint64_t comp_mask;
    struct dvx *owner;
    uint32_t handle;
    struct dvx_uar *next;
};
struct dvx_event_header {
    uint64_t cookie;
    uint8_t out_data[];
};

static int status_error(kern_return_t result, uint32_t status) {
    if (result) return EIO;
    switch (status) {
    case REALMLX5_DEVX_OK: return 0;
    case REALMLX5_DEVX_REFUSED: return EOPNOTSUPP;
    case REALMLX5_DEVX_FIRMWARE:
        return EIO; // the reply holds status and syndrome (Linux: EREMOTEIO, which macOS lacks)
    case REALMLX5_DEVX_FULL: return ENOSPC;
    case REALMLX5_DEVX_UNKNOWN: return ENOENT;
    default: return EIO;
    }
}
static void *dvx_open(const char *device, uint64_t *name) {
    // The RDMA device is named after its interface: "rdma_en14".
    if (!device || strncmp(device, "rdma_", 5)) return NULL;
    struct dvx *d = calloc(1, sizeof(*d));
    if (!d) return NULL;
    uint32_t status = REALMLX5_DEVX_FAILED;
    if (realmlx5_devx_open(device + 5, &d->devx) || !d->devx.connection) {
        free(d);
        return NULL;
    }
    if (realmlx5_devx_share(&d->devx, &status, name) || status != REALMLX5_DEVX_OK || !*name ||
        pthread_mutex_init(&d->lock, NULL)) {
        realmlx5_devx_close(&d->devx);
        free(d);
        return NULL;
    }
    return d;
}
static void channel_free(struct dvx_channel *channel) {
    if (channel->fd >= 0) close(channel->fd);
    if (channel->write_fd >= 0) close(channel->write_fd);
    free(channel);
}
static void dvx_close(void *devx) {
    struct dvx *d = devx;
    if (!d) return;
    if (d->reading) {
        d->stop = 1;
        pthread_join(d->reader, NULL);
    }
    while (d->subscriptions) {
        struct dvx_subscription *next = d->subscriptions->next;
        free(d->subscriptions);
        d->subscriptions = next;
    }
    // A channel the program never destroyed keeps its descriptors: the
    // program may still hold them. Only the list is given up.
    while (d->channels) {
        struct dvx_channel *next = d->channels->next;
        d->channels->owner = NULL;
        d->channels = next;
    }
    realmlx5_devx_close(&d->devx);
    if (d->port != MACH_PORT_NULL) mach_port_mod_refs(mach_task_self(), d->port, MACH_PORT_RIGHT_RECEIVE, -1);
    while (d->spare) {
        struct dvx_uar *uar = d->spare;
        d->spare = uar->next;
        free(uar);
    }
    pthread_mutex_destroy(&d->lock);
    free(d);
}
// The protection domain of a queue pair, as the device has it (QUERY_QP:
// the context follows 24 bytes of answer; the domain is its bits 0x28-0x3f).
static uint32_t dvx_pd(void *devx, uint32_t qpn) {
    struct dvx *d = devx;
    uint8_t in[16] = {0x05, 0x0b}, out[24 + 256];
    memset(out, 0, sizeof(out));
    in[9] = (uint8_t)(qpn >> 16);
    in[10] = (uint8_t)(qpn >> 8);
    in[11] = (uint8_t)qpn;
    uint32_t status = REALMLX5_DEVX_FAILED;
    if (realmlx5_devx_command(&d->devx, in, sizeof(in), out, sizeof(out), &status, NULL) || status != REALMLX5_DEVX_OK)
        return 0;
    return ((uint32_t)out[29] << 16) | ((uint32_t)out[30] << 8) | out[31];
}
// A completion channel's descriptor (driver/abi/apple_verbs_wait.h): a
// connection of its own whose event port gets one message for each event
// of the channel's completion queues, and a kqueue that watches the port.
// realmlx5_get_cq_event takes one message from the port with each event
// (Apple's ibv_get_cq_event does not call the provider: checked on the card).
extern void (*realmlx5_wait_made_hook)(struct ibv_comp_channel *channel, uint32_t number);
extern unsigned realmlx5_channel_queues(struct ibv_context *ctx, struct ibv_comp_channel *channel, uint32_t *numbers,
                                        unsigned most);
extern int realmlx5_context_ours(struct ibv_context *ctx);
struct wait_channel {
    struct wait_channel *next;
    struct ibv_comp_channel *channel;
    struct realmlx5_devx devx;
    mach_port_t port;
    int fd;
};
static struct wait_channel *waits;
static pthread_mutex_t waits_lock = PTHREAD_MUTEX_INITIALIZER;
static struct wait_channel *wait_of(struct ibv_comp_channel *channel) {
    for (struct wait_channel *w = waits; w; w = w->next)
        if (w->channel == channel) return w;
    return NULL;
}
static void wait_made(struct ibv_comp_channel *channel, uint32_t number) {
    pthread_mutex_lock(&waits_lock);
    struct wait_channel *w = wait_of(channel);
    uint32_t status = 0;
    if (w) (void)realmlx5_devx_watch(&w->devx, number, 1, &status);
    pthread_mutex_unlock(&waits_lock);
}
static void wait_free(struct wait_channel *w) {
    if (w->fd >= 0) close(w->fd);
    realmlx5_devx_close(&w->devx);
    if (w->port != MACH_PORT_NULL) mach_port_mod_refs(mach_task_self(), w->port, MACH_PORT_RIGHT_RECEIVE, -1);
    free(w);
}
// The descriptor for a completion channel, made on first use: see the
// comment above and driver/abi/apple_verbs_wait.h. -1 with errno on failure.
__attribute__((visibility("default"))) int realmlx5_comp_channel_fd(struct ibv_comp_channel *channel) {
    struct ibv_context *ctx = channel ? channel->context : NULL;
    const char *device = ctx && ctx->device ? ibv_get_device_name(ctx->device) : NULL;
    if (!device || strncmp(device, "rdma_", 5) || !realmlx5_context_ours(ctx)) {
        errno = EOPNOTSUPP;
        return -1;
    }
    pthread_mutex_lock(&waits_lock);
    struct wait_channel *w = wait_of(channel);
    if (w) {
        const int fd = w->fd;
        pthread_mutex_unlock(&waits_lock);
        return fd;
    }
    int error = 0;
    uint32_t status = REALMLX5_DEVX_FAILED;
    w = calloc(1, sizeof(*w));
    if (!w) {
        pthread_mutex_unlock(&waits_lock);
        errno = ENOMEM;
        return -1;
    }
    w->channel = channel;
    w->fd = -1;
    w->port = MACH_PORT_NULL;
    if (realmlx5_devx_open(device + 5, &w->devx) || !w->devx.connection)
        error = EMFILE;
    else if (realmlx5_devx_events_open_for(&w->devx, &w->port, &status, 1) || status != REALMLX5_DEVX_OK)
        error = EOPNOTSUPP;
    else {
        // Room for an event of every queue a channel is likely to carry.
        mach_port_limits_t limits = {MACH_PORT_QLIMIT_LARGE};
        (void)mach_port_set_attributes(mach_task_self(), w->port, MACH_PORT_LIMITS_INFO, (mach_port_info_t)&limits,
                                       MACH_PORT_LIMITS_INFO_COUNT);
        struct kevent64_s change;
        memset(&change, 0, sizeof(change));
        change.ident = w->port;
        change.filter = EVFILT_MACHPORT;
        change.flags = EV_ADD | EV_ENABLE;
        if ((w->fd = kqueue()) < 0 || kevent64(w->fd, &change, 1, NULL, 0, 0, NULL))
            error = errno ? errno : EOPNOTSUPP;
        else
            (void)fcntl(w->fd, F_SETFD, FD_CLOEXEC);
    }
    if (error) {
        wait_free(w);
        pthread_mutex_unlock(&waits_lock);
        errno = error;
        return -1;
    }
    w->next = waits;
    waits = w;
    const int fd = w->fd;
    // The queues already on the channel; later ones come through wait_made.
    uint32_t numbers[256];
    const unsigned count = realmlx5_channel_queues(ctx, channel, numbers, 256);
    for (unsigned i = 0; i < count; ++i)
        (void)realmlx5_devx_watch(&w->devx, numbers[i], 1, &status);
    pthread_mutex_unlock(&waits_lock);
    return fd;
}
// One event, or EAGAIN: a message on the port means an event is queued on
// the channel or is about to be, so ibv_get_cq_event does not wait long.
__attribute__((visibility("default"))) int realmlx5_get_cq_event(struct ibv_comp_channel *channel, struct ibv_cq **cq,
                                                                 void **cq_context) {
    pthread_mutex_lock(&waits_lock);
    struct wait_channel *w = wait_of(channel);
    const mach_port_t port = w ? w->port : MACH_PORT_NULL;
    kern_return_t got = KERN_FAILURE;
    if (port != MACH_PORT_NULL) {
        struct {
            mach_msg_header_t header;
            uint8_t body[256];
        } message;
        got = mach_msg(&message.header, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof(message), port, 0, MACH_PORT_NULL);
        // A kqueue stays readable for a port that has since been emptied
        // until it is asked again (seen on the card): ask, taking nothing.
        struct kevent64_s seen;
        (void)kevent64(w->fd, NULL, 0, &seen, 1, KEVENT_FLAG_IMMEDIATE, NULL);
    }
    pthread_mutex_unlock(&waits_lock);
    if (port == MACH_PORT_NULL) {
        errno = EINVAL;
        return -1;
    }
    if (got != KERN_SUCCESS) {
        errno = EAGAIN;
        return -1;
    }
    return ibv_get_cq_event(channel, cq, cq_context);
}
__attribute__((visibility("default"))) void realmlx5_comp_channel_fd_close(struct ibv_comp_channel *channel) {
    pthread_mutex_lock(&waits_lock);
    struct wait_channel *found = NULL;
    for (struct wait_channel **at = &waits; *at; at = &(*at)->next)
        if ((*at)->channel == channel) {
            found = *at;
            *at = found->next;
            break;
        }
    pthread_mutex_unlock(&waits_lock);
    if (found) wait_free(found);
}
__attribute__((constructor)) static void dvx_install(void) {
    realmlx5_wait_made_hook = wait_made;
    realmlx5_dvx_open_hook = dvx_open;
    realmlx5_dvx_close_hook = dvx_close;
    realmlx5_dvx_pd_hook = dvx_pd;
}
static struct dvx *dvx_of(struct ibv_context *ctx) {
    struct dvx *d = realmlx5_context_devx(ctx);
    if (!d) errno = EOPNOTSUPP;
    return d;
}

int mlx5dv_devx_general_cmd(struct ibv_context *ctx, const void *in, size_t inlen, void *out, size_t outlen) {
    struct dvx *d = dvx_of(ctx);
    if (!d) return EOPNOTSUPP;
    uint32_t status = REALMLX5_DEVX_FAILED;
    const int error = status_error(realmlx5_devx_command(&d->devx, in, inlen, out, outlen, &status, NULL), status);
    if (error) errno = error;
    return error;
}
struct dvx_object *mlx5dv_devx_obj_create(struct ibv_context *ctx, const void *in, size_t inlen, void *out,
                                          size_t outlen) {
    struct dvx *d = dvx_of(ctx);
    if (!d) return NULL;
    if (!in || inlen < 16 || !out || outlen < 16) {
        errno = EINVAL;
        return NULL;
    }
    struct dvx_object *object = calloc(1, sizeof(*object));
    if (!object) return NULL;
    uint32_t status = REALMLX5_DEVX_FAILED, handle = 0;
    int error = status_error(realmlx5_devx_command(&d->devx, in, inlen, out, outlen, &status, &handle), status);
    if (!error && !handle) error = EINVAL; // not a command that creates
    if (error) {
        free(object);
        errno = error;
        return NULL;
    }
    const uint8_t *bytes = in, *reply = out;
    object->owner = d;
    object->handle = handle;
    object->opcode = (uint16_t)((bytes[0] << 8) | bytes[1]);
    object->number = ((uint32_t)reply[9] << 16) | ((uint32_t)reply[10] << 8) | reply[11];
    return object;
}
static int object_command(struct dvx_object *object, const void *in, size_t inlen, void *out, size_t outlen) {
    if (!object || !object->owner) return errno = EINVAL;
    uint32_t status = REALMLX5_DEVX_FAILED;
    const int error =
        status_error(realmlx5_devx_command(&object->owner->devx, in, inlen, out, outlen, &status, NULL), status);
    if (error) errno = error;
    return error;
}
int mlx5dv_devx_obj_query(struct dvx_object *object, const void *in, size_t inlen, void *out, size_t outlen) {
    return object_command(object, in, inlen, out, outlen);
}
int mlx5dv_devx_obj_modify(struct dvx_object *object, const void *in, size_t inlen, void *out, size_t outlen) {
    return object_command(object, in, inlen, out, outlen);
}
int mlx5dv_devx_obj_destroy(struct dvx_object *object) {
    if (!object || !object->owner) return errno = EINVAL;
    struct dvx *d = object->owner;
    uint32_t status = REALMLX5_DEVX_FAILED;
    const int error = status_error(realmlx5_devx_destroy(&d->devx, object->handle, &status), status);
    if (error) return errno = error;
    // Its events end with it.
    const int pair = object->opcode == 0x500;
    pthread_mutex_lock(&d->lock);
    for (struct dvx_subscription **at = &d->subscriptions; *at;) {
        struct dvx_subscription *entry = *at;
        if ((object->opcode == 0x500 || object->opcode == 0x400) && entry->number == object->number &&
            entry->pair == pair) {
            *at = entry->next;
            free(entry);
        } else
            at = &entry->next;
    }
    pthread_mutex_unlock(&d->lock);
    free(object);
    return 0;
}

struct dvx_memory *mlx5dv_devx_umem_reg(struct ibv_context *ctx, void *addr, size_t size, uint32_t access) {
    struct dvx *d = dvx_of(ctx);
    if (!d) return NULL;
    struct dvx_memory *memory = calloc(1, sizeof(*memory));
    if (!memory) return NULL;
    uint32_t status = REALMLX5_DEVX_FAILED, handle = 0, id = 0;
    // Described to firmware in pages of the system's size at most, which is
    // what a caller that computes page offsets itself assumes.
    unsigned log = 0;
    for (size_t page = (size_t)getpagesize(); page > 1; page >>= 1)
        ++log;
    const int error =
        status_error(realmlx5_devx_memory_add_pages(&d->devx, addr, size, (access & IBV_ACCESS_LOCAL_WRITE) != 0, log,
                                                    &status, &handle, &id, NULL),
                     status);
    if (error) {
        free(memory);
        errno = error;
        return NULL;
    }
    memory->umem_id = id;
    memory->owner = d;
    memory->handle = handle;
    return memory;
}
int mlx5dv_devx_umem_dereg(struct dvx_memory *memory) {
    if (!memory || !memory->owner) return errno = EINVAL;
    uint32_t status = REALMLX5_DEVX_FAILED;
    const int error = status_error(realmlx5_devx_memory_remove(&memory->owner->devx, memory->handle, &status), status);
    if (error) return errno = error;
    free(memory);
    return 0;
}

// A doorbell page of the channel's own. The flags choose between a
// write-combined and an ordinary mapping on Linux; here there is one kind.
struct dvx_uar *mlx5dv_devx_alloc_uar(struct ibv_context *ctx, uint32_t flags) {
    (void)flags;
    struct dvx *d = dvx_of(ctx);
    if (!d) return NULL;
    // A page that was given back first: the driver frees a mapped page only
    // when the channel closes, and a channel maps a limited number.
    pthread_mutex_lock(&d->lock);
    struct dvx_uar *uar = d->spare;
    if (uar) {
        d->spare = uar->next;
        uar->next = NULL;
    }
    pthread_mutex_unlock(&d->lock);
    if (uar) return uar;
    uar = calloc(1, sizeof(*uar));
    if (!uar) return NULL;
    uint8_t in[16] = {0x08, 0x02}, out[16] = {0}; // ALLOC_UAR
    uint32_t status = REALMLX5_DEVX_FAILED, handle = 0;
    void *page = NULL;
    int error =
        status_error(realmlx5_devx_command(&d->devx, in, sizeof(in), out, sizeof(out), &status, &handle), status);
    if (!error && (!handle || realmlx5_devx_doorbell_map(&d->devx, handle, &page) || !page)) {
        if (handle) (void)realmlx5_devx_destroy(&d->devx, handle, &status);
        error = ENOMEM;
    }
    if (error) {
        free(uar);
        errno = error;
        return NULL;
    }
    uar->base_addr = page;
    uar->reg_addr = (uint8_t *)page + 0x800;
    uar->page_id = ((uint32_t)out[9] << 16) | ((uint32_t)out[10] << 8) | out[11];
    uar->owner = d;
    uar->handle = handle;
    return uar;
}
void mlx5dv_devx_free_uar(struct dvx_uar *uar) {
    if (!uar || !uar->owner) return;
    // Once mapped, the page itself is freed when the channel closes: until
    // then it is kept, mapped, for the next caller.
    struct dvx *d = uar->owner;
    pthread_mutex_lock(&d->lock);
    uar->next = d->spare;
    d->spare = uar;
    pthread_mutex_unlock(&d->lock);
}
int mlx5dv_devx_query_eqn(struct ibv_context *ctx, uint32_t vector, uint32_t *eqn) {
    struct dvx *d = dvx_of(ctx);
    if (!d) return EOPNOTSUPP;
    if (vector || !eqn) return errno = EINVAL;
    uint32_t status = REALMLX5_DEVX_FAILED;
    const int error = status_error(realmlx5_devx_event_queue(&d->devx, &status, eqn), status);
    if (error) errno = error;
    return error;
}

// Events: the channel reports completions of the queues it made and the
// events of its queue pairs on one Mach port. One thread reads it and writes
// the cookie of each matching subscription into that subscription's pipe,
// whose read end is the descriptor the program waits on.
static void *reader(void *argument) {
    struct dvx *d = argument;
    while (!d->stop) {
        uint32_t kind = 0, number = 0;
        const int got = realmlx5_devx_event_read(d->port, 100, &kind, &number);
        if (got < 0) break;
        if (got != 1) continue;
        const int pair = (kind & REALMLX5_DEVX_EVENT_QP) != 0;
        if (!pair && kind != REALMLX5_DEVX_EVENT_COMPLETION) continue;
        const uint16_t event = pair ? (uint16_t)(kind & 0x7f) : 0;
        pthread_mutex_lock(&d->lock);
        for (struct dvx_subscription *entry = d->subscriptions; entry; entry = entry->next)
            if (entry->number == number && entry->pair == pair && entry->event == event)
                (void)write(entry->channel->write_fd, &entry->cookie, sizeof(entry->cookie));
        pthread_mutex_unlock(&d->lock);
    }
    return NULL;
}
struct dvx_channel *mlx5dv_devx_create_event_channel(struct ibv_context *ctx, int flags) {
    (void)flags; // only the cookie is ever reported
    struct dvx *d = dvx_of(ctx);
    if (!d) return NULL;
    struct dvx_channel *channel = calloc(1, sizeof(*channel));
    if (!channel) return NULL;
    int ends[2] = {-1, -1}, error = 0;
    if (pipe(ends)) {
        free(channel);
        return NULL;
    }
    (void)fcntl(ends[1], F_SETFL, O_NONBLOCK);
    (void)fcntl(ends[0], F_SETFD, FD_CLOEXEC);
    (void)fcntl(ends[1], F_SETFD, FD_CLOEXEC);
    channel->fd = ends[0];
    channel->write_fd = ends[1];
    channel->owner = d;
    pthread_mutex_lock(&d->lock);
    if (!d->reading) {
        uint32_t status = REALMLX5_DEVX_FAILED;
        if (d->port == MACH_PORT_NULL &&
            (realmlx5_devx_events_open(&d->devx, &d->port, &status) || status != REALMLX5_DEVX_OK))
            error = EOPNOTSUPP;
        else if (pthread_create(&d->reader, NULL, reader, d))
            error = EAGAIN;
        else
            d->reading = 1;
    }
    if (!error) {
        channel->next = d->channels;
        d->channels = channel;
    }
    pthread_mutex_unlock(&d->lock);
    if (error) {
        channel_free(channel);
        errno = error;
        return NULL;
    }
    return channel;
}
void mlx5dv_devx_destroy_event_channel(struct dvx_channel *channel) {
    if (!channel) return;
    struct dvx *d = channel->owner;
    if (d) {
        pthread_mutex_lock(&d->lock);
        for (struct dvx_subscription **at = &d->subscriptions; *at;) {
            struct dvx_subscription *entry = *at;
            if (entry->channel == channel) {
                *at = entry->next;
                free(entry);
            } else
                at = &entry->next;
        }
        for (struct dvx_channel **at = &d->channels; *at; at = &(*at)->next)
            if (*at == channel) {
                *at = channel->next;
                break;
            }
        pthread_mutex_unlock(&d->lock);
    }
    channel_free(channel);
}
int mlx5dv_devx_subscribe_devx_event(struct dvx_channel *channel, struct dvx_object *object, uint16_t events_sz,
                                     uint16_t events_num[], uint64_t cookie) {
    // Events of a completion queue or a queue pair made on this channel.
    if (!channel || !channel->owner || !object || object->owner != channel->owner || !events_num ||
        events_sz < sizeof(uint16_t) || (object->opcode != 0x400 && object->opcode != 0x500))
        return errno = EINVAL;
    struct dvx *d = channel->owner;
    const unsigned count = events_sz / sizeof(uint16_t);
    for (unsigned i = 0; i < count; ++i) {
        struct dvx_subscription *entry = calloc(1, sizeof(*entry));
        if (!entry) return errno = ENOMEM;
        entry->channel = channel;
        entry->number = object->number;
        entry->event = events_num[i];
        entry->pair = object->opcode == 0x500;
        entry->cookie = cookie;
        pthread_mutex_lock(&d->lock);
        entry->next = d->subscriptions;
        d->subscriptions = entry;
        pthread_mutex_unlock(&d->lock);
    }
    return 0;
}
ssize_t mlx5dv_devx_get_event(struct dvx_channel *channel, struct dvx_event_header *event, size_t bytes) {
    if (!channel || !event || bytes < sizeof(*event)) {
        errno = EINVAL;
        return -1;
    }
    uint64_t cookie = 0;
    const ssize_t got = read(channel->fd, &cookie, sizeof(cookie));
    if (got < 0) return -1; // EAGAIN when nothing waits and the caller made it non-blocking
    if (got != (ssize_t)sizeof(cookie)) {
        errno = EIO;
        return -1;
    }
    event->cookie = cookie;
    return (ssize_t)sizeof(*event);
}

// A queue pair made through verbs, moved with the device's own command
// (rdma-core's mlx5dv_devx_qp_modify, which UCX uses for such queue pairs
// when told to make them without DevX objects). The kernel keeps a verbs
// queue pair's state and its source address, so the command is not passed
// on: what it names is read out of it and asked for through ibv_modify_qp,
// in the terms each move takes here. Offsets are the device's (Linux's
// mlx5_ifc.h, qpc and ads): the context starts at byte 24, the primary path
// at bit 0xc0 of it.
static uint32_t command_bits(const uint8_t *base, unsigned bit, unsigned width) {
    uint32_t value = 0;
    for (unsigned i = 0; i < width; ++i, ++bit)
        value = (value << 1) | ((base[bit >> 3] >> (7 - (bit & 7))) & 1u);
    return value;
}
// mlx5dv_devx_qp_modify: move a verbs queue pair with a firmware command the
// caller built. The command is not sent as it is: the move and the fields
// it names are read from it and made through ibv_modify_qp, so the kernel
// keeps its own account of the queue pair. Returns 0 or an errno.
int mlx5dv_devx_qp_modify(struct ibv_qp *qp, const void *in, size_t inlen, void *out, size_t outlen) {
    const uint8_t *c = in;
    if (!qp || !c || inlen < 16 || (out && outlen < 16)) return errno = EINVAL;
    const unsigned opcode = command_bits(c, 0, 16);
    const int connected = qp->qp_type == IBV_QPT_RC, initiator = qp->qp_type == IBV_QPT_DRIVER;
    struct ibv_qp_attr attr;
    memset(&attr, 0, sizeof(attr));
    int mask = IBV_QP_STATE;
    if (opcode == 0x507)
        attr.qp_state = IBV_QPS_ERR;
    else if (opcode == 0x50a)
        attr.qp_state = IBV_QPS_RESET;
    else {
        // The three moves up carry a context; only a reliable connected
        // queue pair and a DC initiator are moved this way.
        if (opcode < 0x502 || opcode > 0x504 || inlen < 24 + 232 || (!connected && !initiator))
            return errno = EOPNOTSUPP;
        const uint8_t *q = c + 24, *path = q + 24;
        if (opcode == 0x502) {
            attr.qp_state = IBV_QPS_INIT;
            attr.port_num = 1;
            attr.pkey_index = (uint16_t)command_bits(path, 0x10, 16);
            mask |= IBV_QP_PKEY_INDEX | IBV_QP_PORT;
            if (connected) {
                attr.qp_access_flags = (command_bits(q, 0x490, 1) ? IBV_ACCESS_REMOTE_READ : 0) |
                                       (command_bits(q, 0x491, 1) ? IBV_ACCESS_REMOTE_WRITE : 0) |
                                       (command_bits(q, 0x492, 1) ? IBV_ACCESS_REMOTE_ATOMIC : 0);
                mask |= IBV_QP_ACCESS_FLAGS;
            }
        } else if (opcode == 0x503) {
            // The rights a command may name again with this move stay as
            // initialization gave them: they are not changed here later.
            attr.qp_state = IBV_QPS_RTR;
            attr.path_mtu = (enum ibv_mtu)command_bits(q, 0x40, 3);
            attr.ah_attr.is_global = 1;
            attr.ah_attr.port_num = 1;
            attr.ah_attr.grh.sgid_index = (uint8_t)command_bits(path, 0x48, 8);
            attr.ah_attr.grh.hop_limit = (uint8_t)command_bits(path, 0x58, 8);
            attr.ah_attr.grh.traffic_class = (uint8_t)command_bits(path, 0x64, 8);
            attr.ah_attr.grh.flow_label = command_bits(path, 0x6c, 20);
            if (!attr.ah_attr.grh.hop_limit) attr.ah_attr.grh.hop_limit = 64;
            mask |= IBV_QP_PATH_MTU | IBV_QP_AV;
            if (connected) {
                memcpy(attr.ah_attr.grh.dgid.raw, path + 16, 16);
                attr.dest_qp_num = command_bits(q, 0xa8, 24);
                attr.rq_psn = command_bits(q, 0x4a8, 24);
                const unsigned log = command_bits(q, 0x488, 3);
                // log_rra_max is 0 for one read and for none; the read right says which.
                attr.max_dest_rd_atomic =
                    (uint8_t)(log || command_bits(q, 0x490, 1) || !(command_bits(c, 12 * 8, 32) & 2u) ? 1u << log : 0);
                attr.min_rnr_timer = (uint8_t)command_bits(q, 0x4a3, 5);
                mask |= IBV_QP_DEST_QPN | IBV_QP_RQ_PSN | IBV_QP_MAX_DEST_RD_ATOMIC | IBV_QP_MIN_RNR_TIMER;
            }
        } else {
            attr.qp_state = IBV_QPS_RTS;
            attr.sq_psn = command_bits(q, 0x3c8, 24);
            attr.timeout = (uint8_t)command_bits(path, 0x40, 5);
            attr.retry_cnt = (uint8_t)command_bits(q, 0x38d, 3);
            attr.rnr_retry = (uint8_t)command_bits(q, 0x390, 3);
            attr.max_rd_atomic = (uint8_t)(1u << command_bits(q, 0x388, 3));
            mask |= IBV_QP_SQ_PSN | IBV_QP_TIMEOUT | IBV_QP_RETRY_CNT | IBV_QP_RNR_RETRY | IBV_QP_MAX_QP_RD_ATOMIC;
        }
        // Connection-establishment options named with the move.
        const uint32_t options = command_bits(c, 20 * 8, 32);
        if (options) {
            struct ibv_ece ece = {0x15b3, options, 0};
            (void)ibv_set_ece(qp, &ece);
        }
    }
    const int error = ibv_modify_qp(qp, &attr, mask);
    if (out) {
        memset(out, 0, outlen);
        struct ibv_ece answered = {0, 0, 0};
        if (!error && opcode >= 0x502 && opcode <= 0x504 && command_bits(c, 20 * 8, 32) &&
            !ibv_query_ece(qp, &answered)) {
            const uint32_t be = __builtin_bswap32(answered.options);
            memcpy((uint8_t *)out + 12, &be, 4);
        }
        if (error) ((uint8_t *)out)[0] = 1; // refused, with no syndrome of the device's to give
    }
    return error ? (errno = error) : 0;
}

// Other commands about objects made through verbs: their state is the
// kernel's to keep, so a program reads and changes them through verbs.
#define DVX_REFUSED(name, type)                                                                                        \
    int name(type *object, const void *in, size_t inlen, void *out, size_t outlen) {                                   \
        (void)object;                                                                                                  \
        (void)in;                                                                                                      \
        (void)inlen;                                                                                                   \
        (void)out;                                                                                                     \
        (void)outlen;                                                                                                  \
        return errno = EOPNOTSUPP;                                                                                     \
    }
DVX_REFUSED(mlx5dv_devx_qp_query, struct ibv_qp)
DVX_REFUSED(mlx5dv_devx_cq_query, struct ibv_cq)
DVX_REFUSED(mlx5dv_devx_cq_modify, struct ibv_cq)
DVX_REFUSED(mlx5dv_devx_srq_query, struct ibv_srq)
DVX_REFUSED(mlx5dv_devx_srq_modify, struct ibv_srq)

// Memory keys made through the library (rdma-core: indirect keys for
// user-mode registration) are not offered; a program that links the names
// finds them and is told so.
void *mlx5dv_create_mkey(void *attr) {
    (void)attr;
    errno = EOPNOTSUPP;
    return NULL;
}
int mlx5dv_destroy_mkey(void *mkey) {
    (void)mkey;
    return errno = EOPNOTSUPP;
}
// A region over a dma-buf: macOS has none. The name is there for a program
// linked statically against it (rdma-core's signature).
struct ibv_mr *mlx5dv_reg_dmabuf_mr(struct ibv_pd *pd, uint64_t offset, size_t length, uint64_t iova, int fd,
                                    int access, int mlx5_access) {
    (void)pd;
    (void)offset;
    (void)length;
    (void)iova;
    (void)fd;
    (void)access;
    (void)mlx5_access;
    errno = EOPNOTSUPP;
    return NULL;
}
