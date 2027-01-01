/* SPDX-License-Identifier: BSD-3-Clause */
#include "backend.h"
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static const struct rmx_backend *backend = &rmx_backend_iokit;
void rmx_use_backend(const struct rmx_backend *other) {
    backend = other ? other : &rmx_backend_iokit;
}

enum { tir_limit = 256, way_limit = 32 };
enum { sub_limit = 256 };
struct rmx_ctx {
    const struct rmx_backend *be;
    void *channel;
    char ifname[16];
    pthread_mutex_t lock;
    /* Receive interfaces made here: the device's number and the driver's handle. */
    struct {
        uint32_t number, handle;
    } tirs[tir_limit];
    /* Receive rules. */
    int mode, mode_fixed, claimed, lacp_user;
    unsigned rules;
    struct {
        uint8_t mac[6];
        uint32_t flow;
        unsigned users;
    } ways[way_limit]; /* shared port: addresses sent to the rules */
    unsigned live;     /* objects, memory, pages and rules not yet given back */
    uint64_t clock_hz;
    /* Events. */
    void *source;
    int pipe_read, pipe_write, stop;
    pthread_t thread;
    int thread_started;
    /* Completion queues whose events go to a channel of their own. */
    pthread_mutex_t sub_lock;
    struct {
        struct rmx_event_channel *channel;
        uint32_t cqn;
        uint64_t cookie;
    } subs[sub_limit];
};
struct rmx_event_channel {
    struct rmx_ctx *ctx;
    int pipe_read, pipe_write;
};
struct rmx_obj {
    struct rmx_ctx *ctx;
    uint32_t handle, opcode, number;
};
struct rmx_umem {
    struct rmx_ctx *ctx;
    uint32_t handle;
};
struct rmx_rule {
    struct rmx_ctx *ctx;
    uint32_t flow;
    int way;
};
struct rmx_tx_rule {
    struct rmx_ctx *ctx;
    uint32_t flow;
};
struct uar_priv {
    struct rmx_ctx *ctx;
    uint32_t handle;
};

static int status_errno(uint32_t status) {
    switch (status) {
    case RMX_OK: return 0;
    case RMX_REFUSED: return EINVAL;
    case RMX_FIRMWARE: return EIO;
    case RMX_FULL: return ENOSPC;
    case RMX_UNKNOWN: return ENOENT;
    default: return ENODEV;
    }
}
static uint32_t be24(const uint8_t *p) {
    return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
}
static void fill_bdf_unknown(struct rmx_device_bdf *bdf) {
    bdf->bus_id = bdf->dev_id = bdf->fn_id = UINT32_MAX;
}

int rmx_get_device_list(size_t *count, struct rmx_device_bdf **list) {
    if (!count || !list) return -EINVAL;
    *count = 0;
    *list = NULL;
    return -backend->list(count, list);
}
void rmx_free_device_list(struct rmx_device_bdf *list) {
    free(list);
}

static void fill_info(struct rmx_ctx *ctx, const struct rmx_port_info *port, struct rmx_device *info) {
    memset(info, 0, sizeof(*info));
    snprintf(info->name, sizeof(info->name), "%s", ctx->ifname);
    snprintf(info->raw_bdf.ifname, sizeof(info->raw_bdf.ifname), "%s", ctx->ifname);
    fill_bdf_unknown(&info->raw_bdf);
    if (ctx->be->identity(ctx->ifname, &info->vendor_id, &info->device_id, info->fw_version,
                          sizeof(info->fw_version)) == 0)
        snprintf(info->dev_pnp_id, sizeof(info->dev_pnp_id), "PCI\\VEN_%04X&DEV_%04X", info->vendor_id,
                 info->device_id);
    memcpy(info->eth_mac, port->mac, 6);
    info->mtu_bytes = port->mtu;
    info->link_speed = port->carrier ? (uint64_t)port->rate_mbps * 1000000ull : 0;
    info->link_state = port->active ? 1 : 0;
}
int rmx_query_port(struct rmx_ctx *ctx, struct rmx_device *info) {
    if (!ctx || !info) return -EINVAL;
    struct rmx_port_info port;
    uint32_t status = RMX_FAILED;
    memset(&port, 0, sizeof(port));
    const int result = ctx->be->port(ctx->channel, &status, &port);
    if (result) return -result;
    if (status) return -status_errno(status);
    fill_info(ctx, &port, info);
    return 0;
}
struct rmx_ctx *rmx_open_device(const struct rmx_device_bdf *device) {
    if (!device || !device->ifname[0]) {
        errno = EINVAL;
        return NULL;
    }
    struct rmx_ctx *ctx = calloc(1, sizeof(*ctx));
    if (!ctx) {
        errno = ENOMEM;
        return NULL;
    }
    ctx->be = backend;
    ctx->pipe_read = ctx->pipe_write = -1;
    snprintf(ctx->ifname, sizeof(ctx->ifname), "%s", device->ifname);
    const int result = ctx->be->open(ctx->ifname, &ctx->channel);
    if (result) {
        free(ctx);
        errno = result;
        return NULL;
    }
    pthread_mutex_init(&ctx->lock, NULL);
    pthread_mutex_init(&ctx->sub_lock, NULL);
    const char *shared = getenv("REALMLX5_DEVX_SHARED");
    const char *ahead = getenv("REALMLX5_DEVX_AHEAD");
    ctx->mode = ahead && ahead[0] == '1'     ? RMX_PORT_AHEAD
                : shared && shared[0] == '1' ? RMX_PORT_SHARED
                                             : RMX_PORT_WHOLE;
    return ctx;
}
int rmx_query_device(const struct rmx_device_bdf *device, struct rmx_device *info) {
    if (!device || !info) return -EINVAL;
    struct rmx_ctx *ctx = rmx_open_device(device);
    if (!ctx) return -errno;
    const int result = rmx_query_port(ctx, info);
    if (!result) {
        info->raw_bdf.bus_id = device->bus_id;
        info->raw_bdf.dev_id = device->dev_id;
        info->raw_bdf.fn_id = device->fn_id;
    }
    rmx_close_device(ctx);
    return result;
}
static void events_stop(struct rmx_ctx *ctx) {
    if (ctx->thread_started) {
        ctx->stop = 1;
        pthread_join(ctx->thread, NULL);
        ctx->thread_started = 0;
    }
    if (ctx->source) {
        ctx->be->events_close(ctx->source);
        ctx->source = NULL;
    }
    if (ctx->pipe_read >= 0) close(ctx->pipe_read);
    if (ctx->pipe_write >= 0) close(ctx->pipe_write);
    ctx->pipe_read = ctx->pipe_write = -1;
}
int rmx_close_device(struct rmx_ctx *ctx) {
    if (!ctx) return -EINVAL;
    events_stop(ctx);
    /* The driver gives back whatever the process still holds: rules, the port, objects, memory. */
    ctx->be->close(ctx->channel);
    pthread_mutex_destroy(&ctx->lock);
    pthread_mutex_destroy(&ctx->sub_lock);
    free(ctx);
    return 0;
}

static int command(struct rmx_ctx *ctx, const void *in, size_t inlen, void *out, size_t outlen, uint32_t *handle) {
    if (!ctx || !in || inlen < 16 || !out || outlen < 16) return EINVAL;
    uint32_t status = RMX_FAILED, made = 0;
    const int result = ctx->be->command(ctx->channel, in, inlen, out, outlen, &status, &made);
    if (result) return result;
    if (handle) *handle = made;
    return status_errno(status);
}
int rmx_cmd(struct rmx_ctx *ctx, const void *in, size_t inlen, void *out, size_t outlen) {
    uint32_t handle = 0;
    const int result = command(ctx, in, inlen, out, outlen, &handle);
    /* A command that made something has to be given back by handle: only rmx_obj_create keeps one. */
    if (!result && handle) {
        uint32_t status = 0;
        ctx->be->destroy(ctx->channel, handle, &status);
        return -ENOTSUP;
    }
    return -result;
}
struct rmx_obj *rmx_obj_create(struct rmx_ctx *ctx, const void *in, size_t inlen, void *out, size_t outlen) {
    struct rmx_obj *obj = calloc(1, sizeof(*obj));
    if (!obj) {
        errno = ENOMEM;
        return NULL;
    }
    uint32_t handle = 0;
    const int result = command(ctx, in, inlen, out, outlen, &handle);
    if (result || !handle) {
        free(obj);
        errno = result ? result : EPROTO;
        return NULL;
    }
    obj->ctx = ctx;
    obj->handle = handle;
    obj->opcode = ((uint32_t)((const uint8_t *)in)[0] << 8) | ((const uint8_t *)in)[1];
    obj->number = be24((const uint8_t *)out + 9);
    if (obj->opcode == 0x939)
        obj->number |= (uint32_t)((const uint8_t *)out)[8] << 24; /* a flow counter's number is 32 bits */
    if (obj->opcode == 0x900) {                                   /* a receive interface: rules name it by number */
        pthread_mutex_lock(&ctx->lock);
        unsigned slot = 0;
        while (slot < tir_limit && ctx->tirs[slot].handle)
            ++slot;
        if (slot < tir_limit) {
            ctx->tirs[slot].number = obj->number;
            ctx->tirs[slot].handle = handle;
        }
        pthread_mutex_unlock(&ctx->lock);
        if (slot == tir_limit) {
            uint32_t status = 0;
            ctx->be->destroy(ctx->channel, handle, &status);
            free(obj);
            errno = ENOSPC;
            return NULL;
        }
    }
    __sync_fetch_and_add(&ctx->live, 1);
    return obj;
}
int rmx_obj_destroy(struct rmx_obj *obj) {
    if (!obj) return -EINVAL;
    struct rmx_ctx *ctx = obj->ctx;
    uint32_t status = RMX_FAILED;
    const int result = ctx->be->destroy(ctx->channel, obj->handle, &status);
    if (result) return -result;
    if (status && status != RMX_UNKNOWN) return -status_errno(status); /* still there: the caller may try again */
    if (obj->opcode == 0x900) {
        pthread_mutex_lock(&ctx->lock);
        for (unsigned i = 0; i < tir_limit; ++i)
            if (ctx->tirs[i].handle == obj->handle) {
                ctx->tirs[i].handle = ctx->tirs[i].number = 0;
                break;
            }
        pthread_mutex_unlock(&ctx->lock);
    }
    __sync_fetch_and_sub(&ctx->live, 1);
    free(obj);
    return 0;
}
int rmx_obj_cmd(struct rmx_obj *obj, const void *in, size_t inlen, void *out, size_t outlen) {
    return obj ? rmx_cmd(obj->ctx, in, inlen, out, outlen) : -EINVAL;
}

struct rmx_umem *rmx_umem_reg(struct rmx_ctx *ctx, void *addr, size_t size, int writable, uint32_t *id) {
    if (!ctx || !addr || !size || !id) {
        errno = EINVAL;
        return NULL;
    }
    struct rmx_umem *umem = calloc(1, sizeof(*umem));
    if (!umem) {
        errno = ENOMEM;
        return NULL;
    }
    /* Described to the device in 16 KiB pages where the memory allows, which is what queues on this system state. */
    const unsigned page_log = (((uintptr_t)addr | size) & 16383) ? 12 : 14;
    uint32_t status = RMX_FAILED;
    const int result = ctx->be->memory_add(ctx->channel, addr, size, writable, page_log, &status, &umem->handle, id);
    if (result || status) {
        free(umem);
        errno = result ? result : status_errno(status);
        return NULL;
    }
    umem->ctx = ctx;
    __sync_fetch_and_add(&ctx->live, 1);
    return umem;
}
int rmx_umem_unreg(struct rmx_umem *umem) {
    if (!umem) return -EINVAL;
    uint32_t status = RMX_FAILED;
    const int result = umem->ctx->be->memory_remove(umem->ctx->channel, umem->handle, &status);
    if (result) return -result;
    if (status == RMX_REFUSED) return -EBUSY; /* a queue or key still names it */
    if (status && status != RMX_UNKNOWN) return -status_errno(status);
    __sync_fetch_and_sub(&umem->ctx->live, 1);
    free(umem);
    return 0;
}

struct rmx_uar *rmx_alloc_uar(struct rmx_ctx *ctx, uint32_t flags) {
    (void)flags; /* the mapping is whatever the driver gives */
    struct rmx_uar *uar = calloc(1, sizeof(*uar));
    struct uar_priv *priv = calloc(1, sizeof(*priv));
    if (!uar || !priv) {
        free(uar);
        free(priv);
        errno = ENOMEM;
        return NULL;
    }
    uint8_t in[16] = {0x08, 0x02}, out[16] = {0};
    const int result = command(ctx, in, sizeof(in), out, sizeof(out), &priv->handle);
    if (result || !priv->handle) {
        free(uar);
        free(priv);
        errno = result ? result : EPROTO;
        return NULL;
    }
    const int mapped = ctx->be->doorbell_map(ctx->channel, priv->handle, &uar->uar_page);
    if (mapped || !uar->uar_page) {
        uint32_t status = 0;
        ctx->be->destroy(ctx->channel, priv->handle, &status);
        free(uar);
        free(priv);
        errno = mapped ? mapped : ENOMEM;
        return NULL;
    }
    priv->ctx = ctx;
    uar->priv = priv;
    uar->uar_index = be24(out + 9);
    __sync_fetch_and_add(&ctx->live, 1);
    return uar;
}
void rmx_free_uar(struct rmx_uar *uar) {
    if (!uar) return;
    struct uar_priv *priv = uar->priv;
    uint32_t status = 0;
    priv->ctx->be->doorbell_unmap(priv->ctx->channel, priv->handle, uar->uar_page);
    priv->ctx->be->destroy(priv->ctx->channel, priv->handle, &status);
    __sync_fetch_and_sub(&priv->ctx->live, 1);
    free(priv);
    free(uar);
}
int rmx_share(struct rmx_ctx *ctx, uint64_t *name) {
    if (!ctx || !name) return -EINVAL;
    uint32_t status = RMX_FAILED;
    const int result = ctx->be->share(ctx->channel, &status, name);
    return result ? -result : -status_errno(status);
}
struct rmx_ctx *rmx_attach_device(const struct rmx_device_bdf *device, uint64_t name) {
    struct rmx_ctx *ctx = rmx_open_device(device);
    if (!ctx) return NULL;
    uint32_t status = RMX_FAILED;
    int result = ctx->be->attach(ctx->channel, name, &status);
    if (!result) result = status_errno(status);
    if (result) {
        rmx_close_device(ctx);
        errno = result;
        return NULL;
    }
    return ctx;
}
uint32_t rmx_uar_handle(const struct rmx_uar *uar) {
    return uar && uar->priv ? ((const struct uar_priv *)uar->priv)->handle : 0;
}
void *rmx_uar_map(struct rmx_ctx *ctx, uint32_t handle) {
    if (!ctx || !handle) {
        errno = EINVAL;
        return NULL;
    }
    void *page = NULL;
    const int result = ctx->be->doorbell_map(ctx->channel, handle, &page);
    if (result || !page) {
        errno = result ? result : ENOMEM;
        return NULL;
    }
    return page;
}
int rmx_uar_unmap(struct rmx_ctx *ctx, uint32_t handle, void *page) {
    if (!ctx || !handle || !page) return -EINVAL;
    return -ctx->be->doorbell_unmap(ctx->channel, handle, page);
}
int rmx_query_eqn(struct rmx_ctx *ctx, uint32_t cpu, uint32_t *eqn) {
    (void)cpu;
    if (!ctx || !eqn) return -EINVAL;
    uint32_t status = RMX_FAILED;
    const int result = ctx->be->event_queue(ctx->channel, &status, eqn);
    return result ? -result : -status_errno(status);
}

int rmx_set_lacp_by_user(struct rmx_ctx *ctx, int on) {
    int busy;
    if (!ctx) return -EINVAL;
    pthread_mutex_lock(&ctx->lock);
    busy = ctx->mode_fixed || ctx->claimed;
    if (!busy) ctx->lacp_user = on != 0;
    pthread_mutex_unlock(&ctx->lock);
    return busy ? -EBUSY : 0;
}
int rmx_set_port_mode(struct rmx_ctx *ctx, int mode) {
    if (!ctx || (mode != RMX_PORT_WHOLE && mode != RMX_PORT_SHARED && mode != RMX_PORT_AHEAD)) return -EINVAL;
    pthread_mutex_lock(&ctx->lock);
    const int busy = ctx->mode_fixed && ctx->mode != mode;
    if (!busy) ctx->mode = mode;
    pthread_mutex_unlock(&ctx->lock);
    return busy ? -EBUSY : 0;
}
/* Called with the lock held. The way frames reach the rules: the whole
 * port, or on a shared port the rule's destination address (every bit of
 * it matched), or failing that whatever no rule of the port's takes. */
static int way_in(struct rmx_ctx *ctx, const uint8_t mask[64], const uint8_t value[64], int *way) {
    uint32_t status = RMX_FAILED;
    int result;
    *way = -1;
    if (ctx->mode == RMX_PORT_WHOLE) {
        if (ctx->claimed) return 0;
        result = ctx->be->claim(ctx->channel, ctx->lacp_user ? 1u : 0u, &status);
        if (result) return result;
        if (status) return status == RMX_REFUSED ? EBUSY : status_errno(status);
        ctx->claimed = 1;
        return 0;
    }
    if (ctx->mode == RMX_PORT_AHEAD) return 0; /* nothing to ask for: the rule itself goes in front */
    static const uint8_t all[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    uint8_t mac[6] = {0};
    if (!memcmp(mask + 8, all, 6)) memcpy(mac, value + 8, 6);
    int spare = -1;
    for (int i = 0; i < way_limit; ++i) {
        if (!ctx->ways[i].users) {
            if (spare < 0) spare = i;
            continue;
        }
        if (!memcmp(ctx->ways[i].mac, mac, 6)) {
            ++ctx->ways[i].users;
            *way = i;
            return 0;
        }
    }
    if (spare < 0) return ENOSPC;
    uint32_t flow = 0;
    result = ctx->be->flow_add(ctx->channel, 0, mac, 0, &status, &flow);
    if (result) return result;
    if (status)
        return status == RMX_REFUSED ? EADDRINUSE : status_errno(status); /* macOS, or another process, has it */
    memcpy(ctx->ways[spare].mac, mac, 6);
    ctx->ways[spare].flow = flow;
    ctx->ways[spare].users = 1;
    *way = spare;
    return 0;
}
static void way_out(struct rmx_ctx *ctx, int way) {
    uint32_t status = 0;
    if (way >= 0) {
        if (!--ctx->ways[way].users) {
            ctx->be->flow_remove(ctx->channel, ctx->ways[way].flow, &status);
            memset(&ctx->ways[way], 0, sizeof(ctx->ways[way]));
        }
    } else if (!ctx->rules && ctx->claimed) {
        if (ctx->be->release(ctx->channel, &status) == 0 && (!status || status == RMX_UNKNOWN)) ctx->claimed = 0;
    }
}
struct rmx_rule *rmx_fs_rule_add_action(struct rmx_ctx *ctx, uint32_t criteria_enable, const void *match_criteria,
                                        const void *match_value, size_t match_bytes,
                                        const struct rmx_rule_action *action) {
    if (!ctx || !action || (criteria_enable && (!match_criteria || !match_value))) {
        errno = EINVAL;
        return NULL;
    }
    if (criteria_enable & ~1u) {
        errno = ENOTSUP;
        return NULL;
    } /* outer headers only */
    if ((action->tagged && (action->drop || action->tag > 0xffffff)) ||
        (action->counter && (action->counter->ctx != ctx || action->counter->opcode != 0x939)) ||
        (action->table && (action->drop || action->table->ctx != ctx || action->table->opcode != 0x930))) {
        errno = EINVAL;
        return NULL;
    }
    const uint32_t options =
        (action->drop ? 1u : 0) | (action->tagged ? 2u | (action->tag << 8) : 0) | (action->table ? 4u : 0);
    const uint32_t counter = action->counter ? action->counter->handle : 0;
    uint8_t mask[64] = {0}, value[64] = {0};
    if (criteria_enable & 1) {
        const size_t outer = match_bytes < 64 ? match_bytes : 64;
        memcpy(mask, match_criteria, outer);
        memcpy(value, match_value, outer);
        for (size_t i = 64; i < match_bytes; ++i)
            if (((const uint8_t *)match_criteria)[i]) {
                errno = ENOTSUP;
                return NULL;
            }
        for (unsigned i = 0; i < 64; ++i)
            value[i] &= mask[i]; /* firmware refuses a value outside its mask */
    }
    struct rmx_rule *rule = calloc(1, sizeof(*rule));
    if (!rule) {
        errno = ENOMEM;
        return NULL;
    }
    pthread_mutex_lock(&ctx->lock);
    uint32_t handle = action->table ? action->table->handle : 0;
    if (!action->drop && !action->table)
        for (unsigned i = 0; i < tir_limit; ++i)
            if (ctx->tirs[i].handle && ctx->tirs[i].number == action->tirn) {
                handle = ctx->tirs[i].handle;
                break;
            }
    int error = handle || action->drop ? 0 : ENOENT, way = -1;
    if (!error) {
        ctx->mode_fixed = 1;
        error = way_in(ctx, mask, value, &way);
    }
    if (!error) {
        uint32_t status = RMX_FAILED;
        error = ctx->be->match_add(ctx->channel, handle, mask, value, ctx->mode == RMX_PORT_AHEAD, options, counter,
                                   action->counter ? action->counter_offset : 0, &status, &rule->flow);
        if (!error) error = status == RMX_REFUSED && ctx->mode == RMX_PORT_AHEAD ? ENOTSUP : status_errno(status);
        if (error)
            way_out(ctx, way);
        else
            ++ctx->rules;
    }
    pthread_mutex_unlock(&ctx->lock);
    if (error) {
        free(rule);
        errno = error;
        return NULL;
    }
    rule->ctx = ctx;
    rule->way = way;
    __sync_fetch_and_add(&ctx->live, 1);
    return rule;
}
struct rmx_tx_rule *rmx_tx_rule_add(struct rmx_ctx *ctx, struct rmx_obj *sq, struct rmx_obj *table) {
    if (!ctx || !sq || !table || sq->ctx != ctx || table->ctx != ctx || sq->opcode != 0x904 || table->opcode != 0x930) {
        errno = EINVAL;
        return NULL;
    }
    if (!ctx->be->transmit_add) {
        errno = ENOTSUP;
        return NULL;
    }
    struct rmx_tx_rule *rule = calloc(1, sizeof(*rule));
    if (!rule) {
        errno = ENOMEM;
        return NULL;
    }
    uint32_t status = RMX_FAILED;
    pthread_mutex_lock(&ctx->lock);
    int error = ctx->be->transmit_add(ctx->channel, sq->handle, table->handle, &status, &rule->flow);
    pthread_mutex_unlock(&ctx->lock);
    if (!error) error = status == RMX_FULL ? ENOSPC : status_errno(status);
    if (error) {
        free(rule);
        errno = error;
        return NULL;
    }
    rule->ctx = ctx;
    __sync_fetch_and_add(&ctx->live, 1);
    return rule;
}
int rmx_tx_rule_del(struct rmx_tx_rule *rule) {
    if (!rule) return -EINVAL;
    struct rmx_ctx *ctx = rule->ctx;
    uint32_t status = RMX_FAILED;
    pthread_mutex_lock(&ctx->lock);
    int error = ctx->be->transmit_remove(ctx->channel, rule->flow, &status);
    pthread_mutex_unlock(&ctx->lock);
    if (!error && status && status != RMX_UNKNOWN)
        error = status_errno(status); /* the driver took it with the queue or table */
    if (error) return -error;
    __sync_fetch_and_sub(&ctx->live, 1);
    free(rule);
    return 0;
}
struct rmx_rule *rmx_fs_rule_add(struct rmx_ctx *ctx, uint32_t criteria_enable, const void *match_criteria,
                                 const void *match_value, size_t match_bytes, uint32_t tirn) {
    const struct rmx_rule_action action = {.tirn = tirn};
    return rmx_fs_rule_add_action(ctx, criteria_enable, match_criteria, match_value, match_bytes, &action);
}
int rmx_fs_rule_del(struct rmx_rule *rule) {
    if (!rule) return -EINVAL;
    struct rmx_ctx *ctx = rule->ctx;
    uint32_t status = RMX_FAILED;
    pthread_mutex_lock(&ctx->lock);
    int error = ctx->be->match_remove(ctx->channel, rule->flow, &status);
    if (!error && status && status != RMX_UNKNOWN) error = status_errno(status);
    if (!error) {
        --ctx->rules;
        way_out(ctx, rule->way);
    }
    pthread_mutex_unlock(&ctx->lock);
    if (error) return -error;
    __sync_fetch_and_sub(&ctx->live, 1);
    free(rule);
    return 0;
}
int rmx_set_promisc(struct rmx_ctx *ctx, uint32_t type, int enable) {
    (void)type;
    (void)enable;
    if (!ctx) return -EINVAL;
    return ctx->mode == RMX_PORT_WHOLE ? 0 : -ENOTSUP;
}
int rmx_get_mtu(struct rmx_ctx *ctx, uint32_t *mtu) {
    struct rmx_device info;
    if (!mtu) return -EINVAL;
    const int result = rmx_query_port(ctx, &info);
    if (!result) *mtu = info.mtu_bytes;
    return result;
}
int rmx_set_mtu(struct rmx_ctx *ctx, uint32_t mtu) {
    if (!ctx || mtu < 68 || mtu > 9978) return -EINVAL;
    return -ctx->be->set_mtu(ctx->ifname, mtu);
}
int rmx_clock_query(struct rmx_ctx *ctx, uint64_t *ticks, uint64_t *hz) {
    if (!ctx || !ticks) return -EINVAL;
    if (hz && !ctx->clock_hz) {
        /* General capabilities, current: device_frequency_khz. */
        uint8_t in[16] = {0x01, 0x00, 0, 0, 0, 0, 0, 1};
        static _Thread_local uint8_t out[16 + 4096];
        const int result = command(ctx, in, sizeof(in), out, sizeof(out), NULL);
        if (result) return -result;
        const uint8_t *khz = out + 16 + 156;
        ctx->clock_hz =
            1000ull * (((uint32_t)khz[0] << 24) | ((uint32_t)khz[1] << 16) | ((uint32_t)khz[2] << 8) | khz[3]);
    }
    uint32_t status = RMX_FAILED;
    const int result = ctx->be->clock(ctx->channel, &status, ticks);
    if (result) return -result;
    if (status) return -status_errno(status);
    if (hz) *hz = ctx->clock_hz;
    return 0;
}

int rmx_port_counters(struct rmx_ctx *ctx, struct rmx_port_counters *counters) {
    if (!ctx || !counters) return -EINVAL;
    uint32_t status = RMX_FAILED;
    memset(counters, 0, sizeof(*counters));
    const int result = ctx->be->port_counters(ctx->channel, &status, counters);
    if (result) return -result;
    if (status) return -status_errno(status);
    return 0;
}

int rmx_port_discards(struct rmx_ctx *ctx, struct rmx_port_discards *counters) {
    if (!ctx || !counters) return -EINVAL;
    uint32_t status = RMX_FAILED;
    memset(counters, 0, sizeof(*counters));
    const int result = ctx->be->port_discards(ctx->channel, &status, counters);
    if (result) return -result;
    if (status) return -status_errno(status);
    return 0;
}
int rmx_steering(struct rmx_ctx *ctx) {
    if (!ctx) return -EINVAL;
    uint32_t status = RMX_FAILED;
    const int result = ctx->be->steering(ctx->channel, &status);
    if (result) return -result;
    if (status == RMX_REFUSED) return -EPERM;
    return status ? -status_errno(status) : 0;
}
static struct rmx_obj *made(struct rmx_ctx *ctx, int result, uint32_t status, uint32_t handle, uint32_t opcode) {
    if (!result && status) result = status == RMX_FULL ? ENOSPC : status_errno(status);
    if (!result && !handle) result = EPROTO;
    struct rmx_obj *obj = result ? NULL : calloc(1, sizeof(*obj));
    if (!obj) {
        if (!result) {
            uint32_t gone = 0;
            ctx->be->destroy(ctx->channel, handle, &gone);
            result = ENOMEM;
        }
        errno = result;
        return NULL;
    }
    obj->ctx = ctx;
    obj->handle = handle;
    obj->opcode = opcode;
    __sync_fetch_and_add(&ctx->live, 1);
    return obj;
}
/* Not firmware's opcodes: what tells these two from other objects here. */
enum { icm_piece = 0x10008, icm_key = 0x10200 };
struct rmx_obj *rmx_icm_alloc(struct rmx_ctx *ctx, int kind, unsigned log_bytes, uint64_t *address) {
    if (address) *address = 0;
    if (!ctx || !address || kind < 0 || kind > RMX_ICM_PATTERN || log_bytes > 63) {
        errno = EINVAL;
        return NULL;
    }
    uint32_t status = RMX_FAILED, handle = 0;
    const int result = ctx->be->icm_alloc(ctx->channel, (uint32_t)kind, log_bytes, &status, &handle, address);
    struct rmx_obj *obj = made(ctx, result, status, handle, icm_piece);
    if (!obj) *address = 0;
    return obj;
}
struct rmx_obj *rmx_icm_key(struct rmx_obj *memory, struct rmx_obj *domain, uint32_t *key) {
    if (key) *key = 0;
    if (!memory || !domain || !key || memory->ctx != domain->ctx || memory->opcode != icm_piece ||
        domain->opcode != 0x800) {
        errno = EINVAL;
        return NULL;
    }
    struct rmx_ctx *ctx = memory->ctx;
    uint32_t status = RMX_FAILED, handle = 0;
    const int result = ctx->be->icm_key(ctx->channel, memory->handle, domain->handle, &status, &handle, key);
    struct rmx_obj *obj = made(ctx, result, status, handle, icm_key);
    if (obj)
        obj->number = *key >> 8;
    else
        *key = 0;
    return obj;
}
static int group_known(uint32_t group, uint32_t priority) {
    switch (group) {
    case RMX_GROUP_IEEE_8023:
    case RMX_GROUP_RFC_2863:
    case RMX_GROUP_RFC_2819:
    case RMX_GROUP_RFC_3635:
    case RMX_GROUP_EXTENDED:
    case RMX_GROUP_PHYSICAL_LAYER:
    case RMX_GROUP_PHYSICAL_STATISTICS: return priority == 0;
    case RMX_GROUP_PER_PRIORITY:
    case RMX_GROUP_PER_TRAFFIC_CLASS: return priority < 8;
    default: return 0;
    }
}
int rmx_port_group(struct rmx_ctx *ctx, uint32_t group, uint32_t priority, uint8_t out[RMX_PORT_GROUP_BYTES]) {
    if (!ctx || !out || !group_known(group, priority)) return -EINVAL;
    uint32_t status = RMX_FAILED;
    memset(out, 0, RMX_PORT_GROUP_BYTES);
    const int result = ctx->be->port_group(ctx->channel, group, priority, &status, out);
    if (result) {
        memset(out, 0, RMX_PORT_GROUP_BYTES);
        return -result;
    }
    if (status) {
        memset(out, 0, RMX_PORT_GROUP_BYTES);
        return -status_errno(status);
    }
    return 0;
}
int rmx_module_read(struct rmx_ctx *ctx, uint32_t address, uint32_t page, uint32_t offset, uint32_t length,
                    uint8_t *out) {
    if (!ctx || !out || (address != 0x50 && address != 0x51) || page > 255 || !length || offset > 255 ||
        length > 256 - offset)
        return -EINVAL;
    memset(out, 0, length);
    for (uint32_t done = 0; done < length;) {
        const uint32_t piece = length - done > 48 ? 48 : length - done;
        uint32_t status = RMX_FAILED, module_status = 0;
        int result = ctx->be->module_read(ctx->channel, address, page, offset + done, piece, &status, &module_status,
                                          out + done);
        if (!result && status) result = status_errno(status);
        if (!result && module_status) result = ENODEV;
        if (result) {
            memset(out, 0, length);
            return -result;
        }
        done += piece;
    }
    return 0;
}
int rmx_pause_state(struct rmx_ctx *ctx, int *receive, int *transmit) {
    if (!ctx || !receive || !transmit) return -EINVAL;
    struct rmx_port_info port;
    uint32_t status = RMX_FAILED;
    memset(&port, 0, sizeof(port));
    const int result = ctx->be->port(ctx->channel, &status, &port);
    if (result) return -result;
    if (status) return -status_errno(status);
    *receive = port.pause_known ? port.pause_receive : port.pause;
    *transmit = port.pause_known ? port.pause_transmit : port.pause;
    return 0;
}
int rmx_pause_get(struct rmx_ctx *ctx, int *both) {
    if (!ctx || !both) return -EINVAL;
    struct rmx_port_info port;
    uint32_t status = RMX_FAILED;
    memset(&port, 0, sizeof(port));
    const int result = ctx->be->port(ctx->channel, &status, &port);
    if (result) return -result;
    if (status) return -status_errno(status);
    *both = port.pause ? 1 : 0;
    return 0;
}
int rmx_pause_set(struct rmx_ctx *ctx, int receive, int transmit) {
    if (!ctx) return -EINVAL;
    uint32_t status = RMX_FAILED;
    const int result = ctx->be->pause(ctx->channel, receive ? 1 : 0, transmit ? 1 : 0, &status);
    if (result) return -result;
    return status ? -status_errno(status) : 0;
}
int rmx_rate_add(struct rmx_ctx *ctx, const uint8_t context[48], uint32_t *index) {
    if (!ctx || !context || !index) return -EINVAL;
    uint32_t status = RMX_FAILED;
    *index = 0;
    const int result = ctx->be->rate_add(ctx->channel, context, &status, index);
    if (result) return -result;
    if (status == RMX_REFUSED) return -ENOTSUP; /* the device paces nothing */
    if (status) {
        *index = 0;
        return -status_errno(status);
    }
    return 0;
}
int rmx_rate_remove(struct rmx_ctx *ctx, uint32_t index) {
    if (!ctx || !index) return -EINVAL;
    uint32_t status = RMX_FAILED;
    const int result = ctx->be->rate_remove(ctx->channel, index, &status);
    if (result) return -result;
    return status ? -status_errno(status) : 0;
}

static void *event_thread(void *argument) {
    struct rmx_ctx *ctx = argument;
    while (!ctx->stop) {
        struct rmx_event event = {0, 0};
        const int got = ctx->be->event_read(ctx->source, 100, &event.kind, &event.number);
        if (got < 0) break;
        if (got <= 0) continue;
        int taken = 0;
        if (event.kind == RMX_EVENT_COMPLETION) {
            pthread_mutex_lock(&ctx->sub_lock);
            for (unsigned i = 0; i < sub_limit && !taken; ++i)
                if (ctx->subs[i].channel && ctx->subs[i].cqn == event.number) {
                    (void)!write(ctx->subs[i].channel->pipe_write, &ctx->subs[i].cookie, sizeof(uint64_t));
                    taken = 1;
                }
            pthread_mutex_unlock(&ctx->sub_lock);
        }
        if (!taken)
            (void)!write(ctx->pipe_write, &event, sizeof(event)); /* a full pipe drops it, as the driver would */
    }
    return NULL;
}
int rmx_event_fd(struct rmx_ctx *ctx) {
    if (!ctx) return -EINVAL;
    pthread_mutex_lock(&ctx->lock);
    int error = 0;
    if (!ctx->thread_started) {
        int ends[2] = {-1, -1};
        uint32_t status = RMX_FAILED;
        if (pipe(ends)) error = errno;
        if (!error) {
            fcntl(ends[0], F_SETFL, O_NONBLOCK);
            fcntl(ends[1], F_SETFL, O_NONBLOCK);
            fcntl(ends[0], F_SETFD, FD_CLOEXEC);
            fcntl(ends[1], F_SETFD, FD_CLOEXEC);
            error = ctx->be->events_open(ctx->channel, &status, &ctx->source);
            if (!error) error = status_errno(status);
        }
        if (!error) {
            ctx->pipe_read = ends[0];
            ctx->pipe_write = ends[1];
            ctx->stop = 0;
            error = pthread_create(&ctx->thread, NULL, event_thread, ctx);
            if (error) {
                ctx->be->events_close(ctx->source);
                ctx->source = NULL;
                ctx->pipe_read = ctx->pipe_write = -1;
            } else
                ctx->thread_started = 1;
        }
        if (error && ends[0] >= 0) {
            close(ends[0]);
            close(ends[1]);
        }
    }
    const int fd = ctx->pipe_read;
    pthread_mutex_unlock(&ctx->lock);
    return error ? -error : fd;
}
struct rmx_event_channel *rmx_event_channel_create(struct rmx_ctx *ctx) {
    if (!ctx) {
        errno = EINVAL;
        return NULL;
    }
    const int source = rmx_event_fd(ctx); /* starts the reader */
    if (source < 0) {
        errno = -source;
        return NULL;
    }
    struct rmx_event_channel *channel = calloc(1, sizeof(*channel));
    int ends[2];
    if (!channel) {
        errno = ENOMEM;
        return NULL;
    }
    if (pipe(ends)) {
        const int error = errno;
        free(channel);
        errno = error;
        return NULL;
    }
    fcntl(ends[0], F_SETFL, O_NONBLOCK);
    fcntl(ends[1], F_SETFL, O_NONBLOCK);
    fcntl(ends[0], F_SETFD, FD_CLOEXEC);
    fcntl(ends[1], F_SETFD, FD_CLOEXEC);
    channel->ctx = ctx;
    channel->pipe_read = ends[0];
    channel->pipe_write = ends[1];
    return channel;
}
void rmx_event_channel_destroy(struct rmx_event_channel *channel) {
    if (!channel) return;
    struct rmx_ctx *ctx = channel->ctx;
    pthread_mutex_lock(&ctx->sub_lock); /* the reader writes under it: nothing after this */
    for (unsigned i = 0; i < sub_limit; ++i)
        if (ctx->subs[i].channel == channel) memset(&ctx->subs[i], 0, sizeof(ctx->subs[i]));
    pthread_mutex_unlock(&ctx->sub_lock);
    close(channel->pipe_read);
    close(channel->pipe_write);
    free(channel);
}
int rmx_event_channel_fd(struct rmx_event_channel *channel) {
    return channel ? channel->pipe_read : -EINVAL;
}
int rmx_event_channel_subscribe(struct rmx_event_channel *channel, uint32_t cqn, uint64_t cookie) {
    if (!channel) return -EINVAL;
    struct rmx_ctx *ctx = channel->ctx;
    int spare = -1, at = -1;
    pthread_mutex_lock(&ctx->sub_lock);
    for (unsigned i = 0; i < sub_limit; ++i) {
        if (!ctx->subs[i].channel) {
            if (spare < 0) spare = (int)i;
        } else if (ctx->subs[i].cqn == cqn)
            at = (int)i;
    }
    if (at < 0) at = spare;
    if (at >= 0) {
        ctx->subs[at].channel = channel;
        ctx->subs[at].cqn = cqn;
        ctx->subs[at].cookie = cookie;
    }
    pthread_mutex_unlock(&ctx->sub_lock);
    return at < 0 ? -ENOSPC : 0;
}
int rmx_event_channel_subscribe_obj(struct rmx_event_channel *channel, struct rmx_obj *cq, uint64_t cookie) {
    if (!channel || !cq || cq->opcode != 0x400 || cq->ctx != channel->ctx) return -EINVAL;
    return rmx_event_channel_subscribe(channel, cq->number, cookie);
}
int rmx_event_channel_get(struct rmx_event_channel *channel, uint64_t *cookie) {
    if (!channel || !cookie) return -EINVAL;
    const ssize_t got = read(channel->pipe_read, cookie, sizeof(*cookie));
    if (got == (ssize_t)sizeof(*cookie)) return 0;
    return got < 0 && errno != EAGAIN ? -errno : -EAGAIN;
}
int rmx_event_get(struct rmx_ctx *ctx, struct rmx_event *event) {
    if (!ctx || !event || ctx->pipe_read < 0) return -EINVAL;
    const ssize_t got = read(ctx->pipe_read, event, sizeof(*event));
    if (got == (ssize_t)sizeof(*event)) return 0;
    return got < 0 && errno != EAGAIN ? -errno : -EAGAIN;
}
