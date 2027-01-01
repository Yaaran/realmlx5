/* SPDX-License-Identifier: BSD-3-Clause */
/* The calls DPDK's mlx5 code needs from a "DevX" library, for a ConnectX port
 * driven by the realmlx5 kernel extension on macOS. Modelled on what DPDK's
 * Windows mlx5 glue asks of Mellanox's mlx5devx library; implemented over the
 * extension's command channel, which opens for root and administrator accounts.
 *
 * Calls return 0 or a pointer on success. On failure they return a negative
 * errno value, or NULL with errno set. When firmware refused a command the
 * errno is EIO and the reply buffer holds firmware's status (byte 0) and
 * syndrome (bytes 4-7), as it would after any DevX call. */
#ifndef REALMLX5_DEVX_SHIM_H
#define REALMLX5_DEVX_SHIM_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

struct rmx_ctx;  /* an open port */
struct rmx_obj;  /* a firmware object made through it */
struct rmx_umem; /* registered memory */
struct rmx_rule; /* a receive rule */

/* A port found on this machine. */
struct rmx_device_bdf {
    /* PCI address; all ones when unknown. bus_id is (segment << 8) | bus: each PCIe
       controller numbers its own buses, and the segment says which controller
       (N for the built-in apcie<N>, 0xc0 + N for the Thunderbolt apciec<N>). */
    uint32_t bus_id, dev_id, fn_id;
    char ifname[16]; /* its Ethernet interface, "en15" */
};
struct rmx_device {
    char name[16];       /* the interface name */
    char dev_pnp_id[64]; /* "PCI\VEN_15B3&DEV_1019" */
    struct rmx_device_bdf raw_bdf;
    uint16_t vendor_id, device_id;
    uint8_t eth_mac[6];
    uint32_t mtu_bytes;  /* largest IP packet */
    uint64_t link_speed; /* bits a second; 0 without carrier */
    uint8_t link_state;  /* 1: passes traffic */
    char fw_version[32]; /* the device's firmware, "16.28.2006"; empty when unknown */
};

/* Every realmlx5 port, whether or not this process may open it. Needs no
 * privilege. The list is freed with rmx_free_device_list. */
int rmx_get_device_list(size_t *count, struct rmx_device_bdf **list);
void rmx_free_device_list(struct rmx_device_bdf *list);

/* Root or an account of the admin group (root only with an older driver): EPERM otherwise. */
struct rmx_ctx *rmx_open_device(const struct rmx_device_bdf *device);
int rmx_close_device(struct rmx_ctx *ctx); /* gives back everything made through it */
/* What the port is now. Opens it for the moment of the call. */
int rmx_query_device(const struct rmx_device_bdf *device, struct rmx_device *info);
/* The same for an open port. */
int rmx_query_port(struct rmx_ctx *ctx, struct rmx_device *info);

/* Asks for the capability Linux gives a process with CAP_NET_ADMIN: firmware
 * then answers capability queries in full (steering memory, software-owned
 * tables, link aggregation), which it hides from an ordinary process. Only
 * straight after rmx_open_device, before anything is made, registered or
 * shared: -EPERM otherwise or where the driver does not allow it, -ENOTSUP
 * from an older driver. */
int rmx_steering(struct rmx_ctx *ctx);
/* Steering memory, after rmx_steering: a piece of the device's own memory in
 * which the process writes the entries of the flow tables it owns, as
 * rdma-core's software steering does (there mlx5dv_alloc_dm). 1 << log_bytes
 * bytes, a whole number of the device's blocks; the driver chooses where,
 * and `address` is that device address. rmx_obj_destroy frees it. errno
 * ENOSPC when no such piece is left, ENOTSUP from an older driver.
 * RMX_ICM_PATTERN is the memory a card with steering format 1 or later
 * (ConnectX-6 Dx on) keeps the patterns of header rewriting in: EINVAL
 * where the device has none or the driver does not hand it out.
 * With the capability the port also takes the flow table, flow group and
 * flow entry commands through rmx_obj_create (and a change of an entry
 * through rmx_cmd), for receive and transmit tables of its own. */
enum { RMX_ICM_ENTRIES = 0, RMX_ICM_REWRITE = 1, RMX_ICM_PATTERN = 2 };
struct rmx_obj *rmx_icm_alloc(struct rmx_ctx *ctx, int kind, unsigned log_bytes, uint64_t *address);
/* A memory key over one piece, in a protection domain made with
 * rmx_obj_create through the same port (there ibv_reg_dm_mr): local and
 * remote read and write. Destroyed before the piece. */
struct rmx_obj *rmx_icm_key(struct rmx_obj *memory, struct rmx_obj *domain, uint32_t *key);

/* A command as firmware defines it (big-endian, opcode first). */
int rmx_cmd(struct rmx_ctx *ctx, const void *in, size_t inlen, void *out, size_t outlen);
/* A command that makes an object; destroying the object undoes it. */
struct rmx_obj *rmx_obj_create(struct rmx_ctx *ctx, const void *in, size_t inlen, void *out, size_t outlen);
int rmx_obj_destroy(struct rmx_obj *obj);
int rmx_obj_cmd(struct rmx_obj *obj, const void *in, size_t inlen, void *out, size_t outlen);

/* Memory of this process that queues and keys may name by `id`. */
struct rmx_umem *rmx_umem_reg(struct rmx_ctx *ctx, void *addr, size_t size, int writable, uint32_t *id);
int rmx_umem_unreg(struct rmx_umem *umem);

/* A doorbell page, mapped. */
struct rmx_uar {
    void *uar_page;
    uint32_t uar_index;
    void *priv;
};
struct rmx_uar *rmx_alloc_uar(struct rmx_ctx *ctx, uint32_t flags);
void rmx_free_uar(struct rmx_uar *uar);

/* A second process on the same port. The first asks for the port's name and
 * hands it over by whatever means the two have; the second attaches by it and
 * is then on the first one's channel: the objects, memory and rules made by
 * either are the same ones, and last until both have closed. A doorbell page
 * the first allocated is mapped in the second by its handle. Memory the
 * second registers is its own, and goes when it closes. */
int rmx_share(struct rmx_ctx *ctx, uint64_t *name);
struct rmx_ctx *rmx_attach_device(const struct rmx_device_bdf *device, uint64_t name); /* ENOENT: no such name */
uint32_t rmx_uar_handle(const struct rmx_uar *uar);
void *rmx_uar_map(struct rmx_ctx *ctx, uint32_t handle);
int rmx_uar_unmap(struct rmx_ctx *ctx, uint32_t handle, void *page);

/* The event queue completion queues are to name. `cpu` is not used: there is one. */
int rmx_query_eqn(struct rmx_ctx *ctx, uint32_t cpu, uint32_t *eqn);

/* How receive rules reach the process. */
enum {
    RMX_PORT_WHOLE = 0,  /* the process takes the whole port; macOS receives nothing on it (default) */
    RMX_PORT_SHARED = 1, /* macOS keeps its traffic; rules see frames to addresses macOS does not take */
    RMX_PORT_AHEAD = 2   /* as on Linux: every frame meets the rules first, whoever it is for, and what none
                              takes goes to macOS as before. ENOTSUP from the rule where the device cannot. */
};
/* Before the first rule. EBUSY afterwards. */
int rmx_set_port_mode(struct rmx_ctx *ctx, int mode);
/* For the whole port in a link aggregate (a macOS bond over both ports of
 * the card): by default the aggregate's own frames (LACP) stay with macOS,
 * which keeps the bond. Nonzero takes them as well, as mlx5's lacp_by_user
 * does on Linux; the process then answers them or the bond ends. Before the
 * first rule, EBUSY afterwards. It needs a driver that knows the flag: the
 * first rule fails otherwise. No effect on a shared port, where macOS keeps
 * whatever no rule takes. */
int rmx_set_lacp_by_user(struct rmx_ctx *ctx, int on);

/* A receive rule: frames whose outer headers equal `match_value` under
 * `match_criteria` (firmware's fte_match_param; only its first 64 bytes, the
 * outer headers, may be set) go to the receive interface (TIR) numbered
 * `tirn`, which must have been made through this port. `criteria_enable` is
 * firmware's bit set: 0 (match anything) or 1 (outer headers). */
struct rmx_rule *rmx_fs_rule_add(struct rmx_ctx *ctx, uint32_t criteria_enable, const void *match_criteria,
                                 const void *match_value, size_t match_bytes, uint32_t tirn);
/* A rule that does more than deliver. `drop`: the frame goes nowhere, and
 * `tirn` is not looked at. `tagged`: each frame the rule delivers carries the
 * 24 bits of `tag` in its completion (firmware's flow tag). `counter`: a flow
 * counter made with rmx_obj_create (ALLOC_FLOW_COUNTER) through this port, or
 * NULL; it counts the frames and bytes the rule matched, dropped ones too, and
 * is destroyed after the rules that use it. A rule that drops cannot be
 * tagged. ENOTSUP from a driver that has only plain rules.
 * `table`: a receive flow table made with rmx_obj_create (CREATE_FLOW_TABLE)
 * through this port, or NULL; frames that match go on to that table and
 * `tirn` is not looked at. Not with `drop`. */
struct rmx_rule_action {
    uint32_t tirn;
    int drop, tagged;
    uint32_t tag;
    struct rmx_obj *counter;
    struct rmx_obj *table;
    uint32_t counter_offset; /* which counter, when `counter` was made as a block */
};
struct rmx_rule *rmx_fs_rule_add_action(struct rmx_ctx *ctx, uint32_t criteria_enable, const void *match_criteria,
                                        const void *match_value, size_t match_bytes,
                                        const struct rmx_rule_action *action);
int rmx_fs_rule_del(struct rmx_rule *rule);

/* The way out for what a send queue sends: before the wire, its frames go
 * through `table`, a transmit flow table this context made (a steering
 * engine's). One per send queue; frames of other send queues, macOS's
 * included, are not touched. Delete it before the queue or the table.
 * ENOTSUP from a driver without it. */
struct rmx_tx_rule;
struct rmx_tx_rule *rmx_tx_rule_add(struct rmx_ctx *ctx, struct rmx_obj *sq, struct rmx_obj *table);
int rmx_tx_rule_del(struct rmx_tx_rule *rule);

/* Promiscuous and all-multicast. With the whole port every frame already
 * reaches the rules, so this succeeds and changes nothing; on a shared port
 * it is ENOTSUP. */
int rmx_set_promisc(struct rmx_ctx *ctx, uint32_t type, int enable);
int rmx_get_mtu(struct rmx_ctx *ctx, uint32_t *mtu);
int rmx_set_mtu(struct rmx_ctx *ctx, uint32_t mtu); /* the interface's own setting */

/* The device's free-running clock and how many ticks it makes a second. */
int rmx_clock_query(struct rmx_ctx *ctx, uint64_t *ticks, uint64_t *hz);

/* The port's IEEE 802.3 counters, as the device keeps them since it was last
 * reset. They count every frame on the wire for the port: the system's, every
 * process's and RDMA's. They say nothing of frames the device dropped for want
 * of a receive buffer. */
struct rmx_port_counters {
    uint64_t frames_sent, frames_received, checksum_errors, alignment_errors;
    uint64_t bytes_sent, bytes_received;
    uint64_t multicast_sent, broadcast_sent, multicast_received, broadcast_received;
    uint64_t in_range_length_errors, out_of_range_length, too_long_errors, symbol_errors;
    uint64_t control_sent, control_received, unsupported_control_received;
    uint64_t pause_received, pause_sent;
};
int rmx_port_counters(struct rmx_ctx *ctx, struct rmx_port_counters *counters);

/* Pause frames: whether the port obeys them (receive) and sends them
 * (transmit). This is the port's setting, as `ethtool -A` is on Linux: the
 * system's traffic and RDMA on the port get it too, and it stays as set after
 * the port is closed. The driver reports one thing only, whether pause is on
 * in both directions: rmx_pause_get gives that as *both. */
int rmx_pause_get(struct rmx_ctx *ctx, int *both);
/* Each direction by itself, as it operates on the link. A driver that reports
 * only the two together, or a port without carrier, gives both the same. */
int rmx_pause_state(struct rmx_ctx *ctx, int *receive, int *transmit);

/* The port's interface counters (RFC 2863), since the device was last reset,
 * for everything on the wire for the port. in_discards are frames the port
 * received whole and had no room for: what is lost when the host cannot keep
 * up, before any receive queue sees it. -ENOTSUP from an older driver. */
struct rmx_port_discards {
    uint64_t in_bytes, in_unicast, in_discards, in_errors, in_unknown_protocols;
    uint64_t out_bytes, out_unicast, out_discards, out_errors;
    uint64_t in_multicast, in_broadcast, out_multicast, out_broadcast;
};
int rmx_port_discards(struct rmx_ctx *ctx, struct rmx_port_discards *counters);
/* One counter group of the port, RMX_PORT_GROUP_BYTES big-endian as the device
 * lays it out (the PPCNT register's counter set): RMX_GROUP_* below; `priority`
 * (0-7) for the per-priority and per-traffic-class groups, 0 for the others.
 * -EINVAL for any other group; -ENOTSUP from an older driver. */
enum { RMX_PORT_GROUP_BYTES = 248 };
enum {
    RMX_GROUP_IEEE_8023 = 0,
    RMX_GROUP_RFC_2863 = 1,
    RMX_GROUP_RFC_2819 = 2,
    RMX_GROUP_RFC_3635 = 3,
    RMX_GROUP_EXTENDED = 5,
    RMX_GROUP_PER_PRIORITY = 0x10,
    RMX_GROUP_PER_TRAFFIC_CLASS = 0x11,
    RMX_GROUP_PHYSICAL_LAYER = 0x12,
    RMX_GROUP_PHYSICAL_STATISTICS = 0x16
};
int rmx_port_group(struct rmx_ctx *ctx, uint32_t group, uint32_t priority, uint8_t out[RMX_PORT_GROUP_BYTES]);
/* The memory of the module or cable in the port: `address` 0x50 or 0x51 on its
 * bus, a page, and `length` bytes from `offset` that stay inside the 256-byte
 * page; any length (it is read in pieces). -ENODEV when no module answers,
 * -ENOTSUP from an older driver. */
int rmx_module_read(struct rmx_ctx *ctx, uint32_t address, uint32_t page, uint32_t offset, uint32_t length,
                    uint8_t *out);
int rmx_pause_set(struct rmx_ctx *ctx, int receive, int transmit);

/* Send rate limiting (packet pacing). `context` is firmware's 48-byte rate
 * context, big-endian: the rate in kbit/s at byte 0, an optional burst bound in
 * bytes at byte 4, the mode at byte 9 and a typical packet size at byte 10. The
 * index goes in a send queue's packet_pacing_rate_limit_index. -ENOTSUP where
 * the device paces nothing; up to eight rates for an open port, each removed
 * after the queues that use it, or all with the port. */
int rmx_rate_add(struct rmx_ctx *ctx, const uint8_t context[48], uint32_t *index);
int rmx_rate_remove(struct rmx_ctx *ctx, uint32_t index);

/* Events. The descriptor becomes readable when one is waiting; rmx_event_get
 * takes it (0), or returns -EAGAIN when there is none. */
enum { RMX_EVENT_COMPLETION = 0, RMX_EVENT_LINK_UP = 1, RMX_EVENT_LINK_DOWN = 2, RMX_EVENT_REMOVAL = 3 };
struct rmx_event {
    uint32_t kind, number;
}; /* number: the completion queue, for a completion */
int rmx_event_fd(struct rmx_ctx *ctx);
int rmx_event_get(struct rmx_ctx *ctx, struct rmx_event *event);

/* Completion events sorted by queue, as mlx5dv's event channels do it. A
 * channel has a descriptor of its own (not blocking), readable when a
 * completion queue subscribed to it has had an event; rmx_event_channel_get
 * takes one and gives the cookie the queue was subscribed with (0), or
 * -EAGAIN. A queue is on one channel at a time, and its events then no
 * longer come from rmx_event_get. Up to 256 queues a port. */
struct rmx_event_channel;
struct rmx_event_channel *rmx_event_channel_create(struct rmx_ctx *ctx);
void rmx_event_channel_destroy(struct rmx_event_channel *channel);
int rmx_event_channel_fd(struct rmx_event_channel *channel);
int rmx_event_channel_subscribe(struct rmx_event_channel *channel, uint32_t cqn, uint64_t cookie);
/* The same for a completion queue made with rmx_obj_create. */
int rmx_event_channel_subscribe_obj(struct rmx_event_channel *channel, struct rmx_obj *cq, uint64_t cookie);
int rmx_event_channel_get(struct rmx_event_channel *channel, uint64_t *cookie);

#ifdef __cplusplus
}
#endif
#endif
