/* SPDX-License-Identifier: BSD-3-Clause */
/* What the shim asks of the driver's channel. The real one is IOKit
 * (backend_iokit.c); the tests supply another. Every call returns 0 when the
 * channel answered, with the driver's status in *status, and an errno value
 * when it did not. */
#ifndef RMX_BACKEND_H
#define RMX_BACKEND_H
#include "realmlx5_devx_shim.h"

struct rmx_port_info {
    uint8_t mac[6];
    uint16_t mtu;
    uint32_t rate_mbps;
    uint8_t carrier, active, pause;
    uint8_t pause_known, pause_receive, pause_transmit;
};
enum { RMX_OK = 0, RMX_REFUSED = 1, RMX_FIRMWARE = 2, RMX_FAILED = 3, RMX_FULL = 4, RMX_UNKNOWN = 5 };

struct rmx_backend {
    int (*list)(size_t *count, struct rmx_device_bdf **list);
    int (*identity)(const char *ifname, uint16_t *vendor, uint16_t *device, char *firmware, size_t firmware_bytes);
    int (*open)(const char *ifname, void **channel);
    void (*close)(void *channel);
    int (*command)(void *channel, const void *in, size_t inlen, void *out, size_t outlen, uint32_t *status,
                   uint32_t *handle);
    int (*destroy)(void *channel, uint32_t handle, uint32_t *status);
    int (*memory_add)(void *channel, const void *addr, size_t bytes, int writable, unsigned page_log, uint32_t *status,
                      uint32_t *handle, uint32_t *id);
    int (*memory_remove)(void *channel, uint32_t handle, uint32_t *status);
    int (*event_queue)(void *channel, uint32_t *status, uint32_t *number);
    int (*doorbell_map)(void *channel, uint32_t handle, void **address);
    int (*doorbell_unmap)(void *channel, uint32_t handle, void *address);
    int (*flow_add)(void *channel, uint32_t tir, const uint8_t mac[6], uint16_t type, uint32_t *status, uint32_t *flow);
    int (*flow_remove)(void *channel, uint32_t flow, uint32_t *status);
    /* options: 1 drop (tir 0), 2 | tag << 8 tagged; counter: a flow counter's handle or 0, and which counter of a
     * block. ENOTSUP from an older driver. */
    int (*match_add)(void *channel, uint32_t tir, const uint8_t mask[64], const uint8_t value[64], int ahead,
                     uint32_t options, uint32_t counter, uint32_t counter_offset, uint32_t *status, uint32_t *flow);
    int (*match_remove)(void *channel, uint32_t flow, uint32_t *status);
    int (*claim)(void *channel, uint32_t flags, uint32_t *status); /* flags: 1 takes LACP too */
    int (*release)(void *channel, uint32_t *status);
    int (*port)(void *channel, uint32_t *status, struct rmx_port_info *port);
    int (*clock)(void *channel, uint32_t *status, uint64_t *ticks);
    int (*port_counters)(void *channel, uint32_t *status, struct rmx_port_counters *counters);
    int (*port_discards)(void *channel, uint32_t *status,
                         struct rmx_port_discards *counters); /* ENOTSUP from an older driver */
    int (*steering)(void *channel, uint32_t *status);         /* ENOTSUP from an older driver */
    /* Both ENOTSUP from an older driver. */
    int (*icm_alloc)(void *channel, uint32_t kind, uint32_t log_bytes, uint32_t *status, uint32_t *handle,
                     uint64_t *address);
    int (*icm_key)(void *channel, uint32_t memory, uint32_t domain, uint32_t *status, uint32_t *handle, uint32_t *key);
    /* Both ENOTSUP from an older driver. module_read: at most 48 bytes a call. */
    int (*port_group)(void *channel, uint32_t group, uint32_t priority, uint32_t *status,
                      uint8_t out[RMX_PORT_GROUP_BYTES]);
    int (*module_read)(void *channel, uint32_t address, uint32_t page, uint32_t offset, uint32_t length,
                       uint32_t *status, uint32_t *module_status, uint8_t *out);
    int (*pause)(void *channel, int receive, int transmit, uint32_t *status);
    int (*rate_add)(void *channel, const uint8_t context[48], uint32_t *status, uint32_t *index);
    int (*rate_remove)(void *channel, uint32_t index, uint32_t *status);
    int (*set_mtu)(const char *ifname, uint32_t mtu);
    /* A name another connection can attach by; an attached connection is one channel with the first. */
    int (*share)(void *channel, uint32_t *status, uint64_t *name);
    int (*attach)(void *channel, uint64_t name, uint32_t *status);
    /* Events: a source to wait on. event_read: 1 with an event, 0 when the time ran out, -1 when the source is gone. */
    int (*events_open)(void *channel, uint32_t *status, void **source);
    int (*event_read)(void *source, unsigned timeout_ms, uint32_t *kind, uint32_t *number);
    void (*events_close)(void *source);
    /* What a send queue sends goes to a transmit table of the channel's own first. ENOTSUP from an older driver. */
    int (*transmit_add)(void *channel, uint32_t queue, uint32_t table, uint32_t *status, uint32_t *flow);
    int (*transmit_remove)(void *channel, uint32_t flow, uint32_t *status);
};
extern const struct rmx_backend rmx_backend_iokit;
/* For tests: the backend every later rmx_open_device and list call uses. NULL restores IOKit. */
void rmx_use_backend(const struct rmx_backend *backend);
#endif
