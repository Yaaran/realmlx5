/* SPDX-License-Identifier: BSD-3-Clause */
#include <assert.h>
#include <stdio.h>
#include "fake_backend.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct fake fake;
static uint8_t page[16384];
void fake_reset(void) {
    memset(&fake, 0, sizeof(fake));
    fake.next_handle = 1;
    fake.next_number = 0x100;
}

static int f_list(size_t *count, struct rmx_device_bdf **list) {
    *list = calloc(2, sizeof(**list));
    if (!*list) return ENOMEM;
    for (unsigned i = 0; i < 2; ++i) {
        (*list)[i].bus_id = 3;
        (*list)[i].dev_id = 0;
        (*list)[i].fn_id = i;
        strcpy((*list)[i].ifname, i ? "en15" : "en14");
    }
    *count = 2;
    return 0;
}
static int f_identity(const char *ifname, uint16_t *vendor, uint16_t *device, char *firmware, size_t firmware_bytes) {
    (void)ifname;
    *vendor = 0x15b3;
    *device = 0x1019;
    if (firmware && firmware_bytes) snprintf(firmware, firmware_bytes, "16.28.2006");
    return 0;
}
static int f_open(const char *ifname, void **channel) {
    (void)ifname;
    if (fake.open_error) return fake.open_error;
    ++fake.opens;
    *channel = &fake;
    return 0;
}
static void f_close(void *channel) {
    (void)channel;
    ++fake.closes;
    fake.claimed = 0;
}
static int creates(unsigned opcode) {
    return opcode == 0x200 || opcode == 0x400 || opcode == 0x800 || opcode == 0x802 || opcode == 0x816 ||
           opcode == 0x900 || opcode == 0x904 || opcode == 0x908 || opcode == 0x912 || opcode == 0x916 ||
           opcode == 0x939 || opcode == 0x930 || opcode == 0x933 || opcode == 0x93d || opcode == 0x940;
}
/* The fake channel's command: records what was sent, answers with the
 * status a test set beforehand, and gives every create command a new handle
 * and object number. */
static int f_command(void *channel, const void *in, size_t inlen, void *out, size_t outlen, uint32_t *status,
                     uint32_t *handle) {
    (void)channel;
    ++fake.commands;
    fake.last_inlen = inlen;
    memcpy(fake.last_in, in, inlen < sizeof(fake.last_in) ? inlen : sizeof(fake.last_in));
    memset(out, 0, outlen);
    *handle = 0;
    *status = fake.next_status;
    fake.next_status = 0;
    if (*status == RMX_FIRMWARE) {
        ((uint8_t *)out)[0] = 0x03;
        ((uint8_t *)out)[7] = 0x42;
    }
    if (*status) return 0;
    const unsigned opcode = ((unsigned)((const uint8_t *)in)[0] << 8) | ((const uint8_t *)in)[1];
    if (creates(opcode)) {
        *handle = fake.next_handle++;
        const uint32_t number = fake.next_number++;
        ((uint8_t *)out)[9] = (uint8_t)(number >> 16);
        ((uint8_t *)out)[10] = (uint8_t)(number >> 8);
        ((uint8_t *)out)[11] = (uint8_t)number;
    }
    if (opcode == 0x100 && outlen >= 16 + 160) { /* capabilities: 78125 kHz */
        const uint32_t khz = 78125;
        uint8_t *at = (uint8_t *)out + 16 + 156;
        at[0] = (uint8_t)(khz >> 24);
        at[1] = (uint8_t)(khz >> 16);
        at[2] = (uint8_t)(khz >> 8);
        at[3] = (uint8_t)khz;
    }
    if (fake.answer) fake.answer(in, inlen, out, outlen);
    return 0;
}
static int f_destroy(void *channel, uint32_t handle, uint32_t *status) {
    (void)channel;
    ++fake.destroys;
    fake.last_destroyed = handle;
    *status = 0;
    return 0;
}
static int f_memory_add(void *channel, const void *addr, size_t bytes, int writable, unsigned page_log,
                        uint32_t *status, uint32_t *handle, uint32_t *id) {
    (void)channel;
    (void)addr;
    (void)bytes;
    (void)writable;
    fake.last_page_log = page_log;
    *status = fake.next_status;
    fake.next_status = 0;
    if (*status) return 0;
    ++fake.memories;
    *handle = fake.next_handle++;
    *id = 0x70 + fake.memories;
    return 0;
}
static int f_memory_remove(void *channel, uint32_t handle, uint32_t *status) {
    (void)channel;
    (void)handle;
    *status = fake.memory_busy ? RMX_REFUSED : 0;
    if (!*status) --fake.memories;
    return 0;
}
static int f_event_queue(void *channel, uint32_t *status, uint32_t *number) {
    (void)channel;
    *status = 0;
    *number = 8;
    return 0;
}
static int f_map(void *channel, uint32_t handle, void **address) {
    (void)channel;
    (void)handle;
    ++fake.maps;
    *address = page;
    return 0;
}
static int f_unmap(void *channel, uint32_t handle, void *address) {
    (void)channel;
    (void)handle;
    (void)address;
    ++fake.unmaps;
    return 0;
}
static int f_flow_add(void *channel, uint32_t tir, const uint8_t mac[6], uint16_t type, uint32_t *status,
                      uint32_t *flow) {
    (void)channel;
    *status = fake.flow_status;
    *flow = 0;
    if (*status) return 0;
    if (tir || type) {
        *status = RMX_REFUSED;
        return 0;
    }
    for (unsigned i = 0; i < 8; ++i)
        if (!fake.flows[i].used) {
            fake.flows[i].used = 1;
            memcpy(fake.flows[i].mac, mac, 6);
            *flow = i + 1;
            return 0;
        }
    *status = RMX_FULL;
    return 0;
}
static int f_flow_remove(void *channel, uint32_t flow, uint32_t *status) {
    (void)channel;
    if (!flow || flow > 8 || !fake.flows[flow - 1].used) {
        *status = RMX_UNKNOWN;
        return 0;
    }
    fake.flows[flow - 1].used = 0;
    *status = 0;
    return 0;
}
static int f_match_add(void *channel, uint32_t tir, const uint8_t mask[64], const uint8_t value[64], int ahead,
                       uint32_t options, uint32_t counter, uint32_t counter_offset, uint32_t *status, uint32_t *flow) {
    (void)channel;
    fake.last_counter_offset = counter_offset;
    if ((options || counter) && fake.plain_rules_only) return ENOTSUP;
    *status = fake.next_status;
    fake.next_status = 0;
    *flow = 0;
    if (*status) return 0;
    for (unsigned i = 0; i < 64; ++i)
        if (value[i] & ~mask[i]) {
            *status = RMX_REFUSED;
            return 0;
        }
    for (unsigned i = 0; i < 16; ++i)
        if (!fake.matches[i].used) {
            fake.matches[i].used = 1;
            fake.matches[i].ahead = ahead;
            fake.matches[i].tir = tir;
            fake.matches[i].options = options;
            fake.matches[i].counter = counter;
            memcpy(fake.matches[i].mask, mask, 64);
            memcpy(fake.matches[i].value, value, 64);
            *flow = i + 1;
            return 0;
        }
    *status = RMX_FULL;
    return 0;
}
static int f_match_remove(void *channel, uint32_t flow, uint32_t *status) {
    (void)channel;
    if (!flow || flow > 16 || !fake.matches[flow - 1].used) {
        *status = RMX_UNKNOWN;
        return 0;
    }
    fake.matches[flow - 1].used = 0;
    *status = 0;
    return 0;
}
static int f_claim(void *channel, uint32_t flags, uint32_t *status) {
    (void)channel;
    ++fake.claims;
    fake.claim_flags = flags;
    *status = fake.claim_status;
    if (!*status) fake.claimed = 1;
    return 0;
}
static int f_release(void *channel, uint32_t *status) {
    (void)channel;
    ++fake.releases;
    *status = fake.claimed ? 0 : RMX_UNKNOWN;
    fake.claimed = 0;
    return 0;
}
static int f_port(void *channel, uint32_t *status, struct rmx_port_info *port) {
    (void)channel;
    const uint8_t mac[6] = {0xec, 0x0d, 0x9a, 0x01, 0x02, 0x03};
    memcpy(port->mac, mac, 6);
    port->mtu = 9000;
    port->rate_mbps = 100000;
    port->carrier = 1;
    port->active = 1;
    port->pause = fake.pause_receive && fake.pause_transmit;
    port->pause_known = fake.pause_each;
    port->pause_receive = fake.pause_each && fake.pause_receive;
    port->pause_transmit = fake.pause_each && fake.pause_transmit;
    *status = 0;
    return 0;
}
static int f_clock(void *channel, uint32_t *status, uint64_t *ticks) {
    (void)channel;
    *status = 0;
    *ticks = fake.ticks += 1000;
    return 0;
}
static int f_port_counters(void *channel, uint32_t *status, struct rmx_port_counters *counters) {
    (void)channel;
    if (fake.counters_fail) {
        *status = RMX_FAILED;
        return 0;
    }
    memset(counters, 0, sizeof(*counters));
    counters->frames_sent = fake.ticks + 7;
    counters->frames_received = fake.ticks + 11;
    counters->bytes_sent = 64 * (fake.ticks + 7);
    counters->bytes_received = 64 * (fake.ticks + 11);
    counters->pause_sent = 3;
    *status = 0;
    return 0;
}
static int f_steering(void *channel, uint32_t *status) {
    (void)channel;
    if (fake.no_discards) return ENOTSUP;
    *status = fake.steering_refused ? 1 : 0;
    if (!fake.steering_refused) fake.steering = 1;
    return 0;
}
static int f_icm_alloc(void *channel, uint32_t kind, uint32_t log_bytes, uint32_t *status, uint32_t *handle,
                       uint64_t *address) {
    (void)channel;
    if (fake.no_discards) return ENOTSUP;
    *status = fake.next_status;
    fake.next_status = 0;
    *handle = 0;
    *address = 0;
    if (*status) return 0;
    if (!fake.steering) {
        *status = RMX_REFUSED;
        return 0;
    }
    if (kind == RMX_ICM_PATTERN && !fake.icm_pattern) { /* a device, or a driver, without pattern memory */
        *status = RMX_REFUSED;
        return 0;
    }
    static const uint64_t start[] = {0x183800000000ull, 0x0f8000000000ull, 0x2a4000000000ull};
    *handle = fake.next_handle++;
    fake.icm_kind = kind;
    fake.icm_log = log_bytes;
    *address = start[kind] + ((uint64_t)fake.icm_pieces++ << log_bytes);
    return 0;
}
static int f_icm_key(void *channel, uint32_t memory, uint32_t domain, uint32_t *status, uint32_t *handle,
                     uint32_t *key) {
    (void)channel;
    *status = fake.next_status;
    fake.next_status = 0;
    *handle = 0;
    *key = 0;
    if (*status) return 0;
    fake.icm_key_memory = memory;
    fake.icm_key_domain = domain;
    *handle = fake.next_handle++;
    *key = 0x4200;
    return 0;
}
static int f_port_group(void *channel, uint32_t group, uint32_t priority, uint32_t *status,
                        uint8_t out[RMX_PORT_GROUP_BYTES]) {
    (void)channel;
    if (fake.no_discards) return ENOTSUP;
    for (unsigned i = 0; i < RMX_PORT_GROUP_BYTES; ++i)
        out[i] = (uint8_t)i;
    out[0] = (uint8_t)group;
    out[1] = (uint8_t)priority;
    *status = 0;
    return 0;
}
static int f_module_read(void *channel, uint32_t address, uint32_t page, uint32_t offset, uint32_t length,
                         uint32_t *status, uint32_t *module_status, uint8_t *out) {
    (void)channel;
    if (fake.no_discards) return ENOTSUP;
    assert(length && length <= 48 && offset + length <= 256 && (address == 0x50 || address == 0x51));
    ++fake.module_calls;
    *status = 0;
    *module_status = fake.no_module ? 1 : 0;
    if (!fake.no_module)
        for (uint32_t i = 0; i < length; ++i)
            out[i] = (uint8_t)(page * 16 + offset + i);
    return 0;
}
static int f_port_discards(void *channel, uint32_t *status, struct rmx_port_discards *counters) {
    (void)channel;
    if (fake.no_discards) return ENOTSUP;
    memset(counters, 0, sizeof(*counters));
    counters->in_discards = 41;
    counters->out_broadcast = 5;
    *status = 0;
    return 0;
}
static int f_pause(void *channel, int receive, int transmit, uint32_t *status) {
    (void)channel;
    fake.pause_receive = receive;
    fake.pause_transmit = transmit;
    *status = 0;
    return 0;
}
static int f_rate_add(void *channel, const uint8_t context[48], uint32_t *status, uint32_t *index) {
    (void)channel;
    if (fake.no_pacing) {
        *status = RMX_REFUSED;
        return 0;
    }
    if (fake.rates >= 8) {
        *status = RMX_FULL;
        return 0;
    }
    memcpy(fake.rate_context, context, 48);
    *index = ++fake.rates;
    *status = 0;
    return 0;
}
static int f_rate_remove(void *channel, uint32_t index, uint32_t *status) {
    (void)channel;
    if (!index || index > fake.rates) {
        *status = RMX_UNKNOWN;
        return 0;
    }
    --fake.rates;
    *status = 0;
    return 0;
}
static int f_set_mtu(const char *ifname, uint32_t mtu) {
    (void)ifname;
    fake.mtu_set = mtu;
    return 0;
}
static int f_events_open(void *channel, uint32_t *status, void **source) {
    (void)channel;
    *status = 0;
    *source = &fake;
    fake.events_open = 1;
    return 0;
}
static int f_event_read(void *source, unsigned timeout_ms, uint32_t *kind, uint32_t *number) {
    (void)source;
    if (__sync_bool_compare_and_swap(&fake.event_pending, 1, 0)) {
        *kind = fake.event_kind;
        *number = fake.event_number;
        return 1;
    }
    usleep(timeout_ms < 5 ? timeout_ms * 1000 : 5000);
    return 0;
}
static void f_events_close(void *source) {
    (void)source;
    fake.events_open = 0;
}
static int f_share(void *channel, uint32_t *status, uint64_t *name) {
    (void)channel;
    ++fake.shares;
    *status = 0;
    *name = 0x1234abcd5678ull;
    return 0;
}
static int f_attach(void *channel, uint64_t name, uint32_t *status) {
    (void)channel;
    ++fake.attaches;
    *status = name == 0x1234abcd5678ull ? 0 : RMX_UNKNOWN;
    return 0;
}
static int f_transmit_add(void *channel, uint32_t queue, uint32_t table, uint32_t *status, uint32_t *flow) {
    (void)channel;
    *status = fake.next_status;
    fake.next_status = 0;
    *flow = 0;
    if (*status) return 0;
    fake.tx_queue = queue;
    fake.tx_table = table;
    *flow = ++fake.tx_rules;
    return 0;
}
static int f_transmit_remove(void *channel, uint32_t flow, uint32_t *status) {
    (void)channel;
    if (!flow || !fake.tx_rules) {
        *status = RMX_UNKNOWN;
        return 0;
    }
    --fake.tx_rules;
    *status = 0;
    return 0;
}
const struct rmx_backend fake_backend = {
    f_list,          f_identity,        f_open,    f_close,      f_command,     f_destroy,       f_memory_add,
    f_memory_remove, f_event_queue,     f_map,     f_unmap,      f_flow_add,    f_flow_remove,   f_match_add,
    f_match_remove,  f_claim,           f_release, f_port,       f_clock,       f_port_counters, f_port_discards,
    f_steering,      f_icm_alloc,       f_icm_key, f_port_group, f_module_read, f_pause,         f_rate_add,
    f_rate_remove,   f_set_mtu,         f_share,   f_attach,     f_events_open, f_event_read,    f_events_close,
    f_transmit_add,  f_transmit_remove,
};
