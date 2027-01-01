/* SPDX-License-Identifier: BSD-3-Clause */
/* The shim against a channel that is not there. No hardware, no privilege. */
#include "fake_backend.h"
#include <assert.h>
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static struct rmx_ctx *open_port(void) {
    size_t count = 0;
    struct rmx_device_bdf *list = NULL;
    assert(rmx_get_device_list(&count, &list) == 0 && count == 2 && !strcmp(list[1].ifname, "en15") &&
           list[1].fn_id == 1);
    struct rmx_ctx *ctx = rmx_open_device(&list[1]);
    rmx_free_device_list(list);
    return ctx;
}
static struct rmx_obj *make(struct rmx_ctx *ctx, unsigned opcode, uint32_t *number) {
    uint8_t in[32] = {(uint8_t)(opcode >> 8), (uint8_t)opcode}, out[16];
    struct rmx_obj *obj = rmx_obj_create(ctx, in, sizeof(in), out, sizeof(out));
    if (obj && number) *number = ((uint32_t)out[9] << 16) | ((uint32_t)out[10] << 8) | out[11];
    return obj;
}

int main(void) {
    rmx_use_backend(&fake_backend);

    /* Opening: privilege, arguments, what the port says of itself. */
    fake_reset();
    fake.open_error = EPERM;
    assert(!open_port() && errno == EPERM);
    fake.open_error = 0;
    assert(!rmx_open_device(NULL) && errno == EINVAL);
    struct rmx_ctx *ctx = open_port();
    assert(ctx && fake.opens == 1);
    struct rmx_device info;
    assert(rmx_query_port(ctx, &info) == 0 && !strcmp(info.name, "en15") && !strcmp(info.fw_version, "16.28.2006") &&
           info.mtu_bytes == 9000 && info.link_state == 1 && info.link_speed == 100000000000ull &&
           info.eth_mac[0] == 0xec && info.vendor_id == 0x15b3 && info.device_id == 0x1019 &&
           !strcmp(info.dev_pnp_id, "PCI\\VEN_15B3&DEV_1019"));
    {
        size_t n = 0;
        struct rmx_device_bdf *list = NULL;
        struct rmx_device other;
        assert(rmx_get_device_list(&n, &list) == 0);
        assert(rmx_query_device(&list[0], &other) == 0 && !strcmp(other.name, "en14") && other.raw_bdf.bus_id == 3 &&
               fake.opens == 2 && fake.closes == 1);
        rmx_free_device_list(list);
    }
    puts("PASS open and query");

    /* Commands: status becomes errno; firmware's refusal stays readable in the reply. */
    uint8_t in[16] = {0x01, 0x00}, out[16];
    assert(rmx_cmd(ctx, in, sizeof(in), out, sizeof(out)) == 0);
    assert(rmx_cmd(ctx, in, 8, out, sizeof(out)) == -EINVAL &&
           rmx_cmd(NULL, in, sizeof(in), out, sizeof(out)) == -EINVAL);
    fake.next_status = RMX_FIRMWARE;
    assert(rmx_cmd(ctx, in, sizeof(in), out, sizeof(out)) == -EIO && out[0] == 0x03 && out[7] == 0x42);
    fake.next_status = RMX_REFUSED;
    assert(rmx_cmd(ctx, in, sizeof(in), out, sizeof(out)) == -EINVAL);
    fake.next_status = RMX_FAILED;
    assert(rmx_cmd(ctx, in, sizeof(in), out, sizeof(out)) == -ENODEV);
    fake.next_status = RMX_FULL;
    assert(rmx_cmd(ctx, in, sizeof(in), out, sizeof(out)) == -ENOSPC);
    /* A plain command that made something would leak it: given straight back. */
    {
        uint8_t create[16] = {0x08, 0x00};
        const unsigned before = fake.destroys;
        assert(rmx_cmd(ctx, create, sizeof(create), out, sizeof(out)) == -ENOTSUP && fake.destroys == before + 1);
    }
    puts("PASS commands");

    /* Objects: destroyed by the driver's handle, once. */
    uint32_t pdn = 0;
    struct rmx_obj *pd = make(ctx, 0x800, &pdn);
    assert(pd && pdn);
    fake.next_status = RMX_FIRMWARE;
    assert(!make(ctx, 0x400, NULL) && errno == EIO);
    {
        uint8_t query[16] = {0x08, 0x05};
        assert(rmx_obj_cmd(pd, query, sizeof(query), out, sizeof(out)) == 0);
    }
    {
        const unsigned before = fake.destroys;
        assert(rmx_obj_destroy(pd) == 0 && fake.destroys == before + 1);
    }
    assert(rmx_obj_destroy(NULL) == -EINVAL);
    puts("PASS objects");

    /* Memory: 16 KiB pages where it fits, 4 KiB otherwise; a busy one stays. */
    void *block = NULL;
    uint32_t id = 0;
    assert(!posix_memalign(&block, 16384, 65536));
    struct rmx_umem *umem = rmx_umem_reg(ctx, block, 65536, 1, &id);
    assert(umem && id && fake.last_page_log == 14);
    struct rmx_umem *small = rmx_umem_reg(ctx, (uint8_t *)block + 4096, 4096, 0, &id);
    assert(small && fake.last_page_log == 12 && fake.memories == 2);
    fake.memory_busy = 1;
    assert(rmx_umem_unreg(small) == -EBUSY && fake.memories == 2);
    fake.memory_busy = 0;
    assert(rmx_umem_unreg(small) == 0 && rmx_umem_unreg(umem) == 0 && fake.memories == 0);
    fake.next_status = RMX_FULL;
    assert(!rmx_umem_reg(ctx, block, 65536, 1, &id) && errno == ENOSPC);
    puts("PASS memory");

    /* Doorbell page and event queue. */
    struct rmx_uar *uar = rmx_alloc_uar(ctx, 0);
    assert(uar && uar->uar_page && uar->uar_index && fake.maps == 1);
    {
        const unsigned before = fake.destroys;
        rmx_free_uar(uar);
        assert(fake.unmaps == 1 && fake.destroys == before + 1);
    }
    uint32_t eqn = 0;
    assert(rmx_query_eqn(ctx, 3, &eqn) == 0 && eqn == 8);
    puts("PASS doorbell page and event queue");

    /* Rules on the whole port: the first claims it, the last gives it back. */
    uint32_t tirn = 0, other_tirn = 0;
    struct rmx_obj *tir = make(ctx, 0x900, &tirn), *tir2 = make(ctx, 0x900, &other_tirn);
    assert(tir && tir2 && tirn != other_tirn);
    uint8_t mask[512] = {0}, value[512] = {0};
    mask[6] = mask[7] = 0xff;
    value[6] = 0x08;
    value[0] = 0x55; /* a value bit outside the mask is dropped */
    assert(!rmx_fs_rule_add(ctx, 1, mask, value, sizeof(mask), 0x999999) && errno == ENOENT && !fake.claims);
    struct rmx_rule *first = rmx_fs_rule_add(ctx, 1, mask, value, sizeof(mask), tirn);
    assert(!fake.claim_flags && rmx_set_lacp_by_user(ctx, 1) == -EBUSY); /* no flag asked; too late now */
    assert(first && fake.claimed && fake.claims == 1 && fake.matches[0].used && fake.matches[0].value[0] == 0 &&
           fake.matches[0].value[6] == 0x08);
    struct rmx_rule *any = rmx_fs_rule_add(ctx, 0, NULL, NULL, 0, other_tirn);
    assert(any && fake.claims == 1 && fake.matches[1].used && fake.matches[1].tir != fake.matches[0].tir);
    assert(rmx_set_port_mode(ctx, RMX_PORT_SHARED) == -EBUSY && rmx_set_promisc(ctx, 1, 1) == 0);
    mask[100] = 1;
    assert(!rmx_fs_rule_add(ctx, 1, mask, value, sizeof(mask), tirn) && errno == ENOTSUP);
    mask[100] = 0;
    assert(!rmx_fs_rule_add(ctx, 2, mask, value, sizeof(mask), tirn) && errno == ENOTSUP);
    fake.next_status = RMX_FULL;
    assert(!rmx_fs_rule_add(ctx, 1, mask, value, sizeof(mask), tirn) && errno == ENOSPC && fake.claimed);
    assert(rmx_fs_rule_del(first) == 0 && fake.claimed && !fake.releases);
    assert(rmx_fs_rule_del(any) == 0 && !fake.claimed && fake.releases == 1);
    /* Another process holds the port. */
    fake.claim_status = RMX_REFUSED;
    assert(!rmx_fs_rule_add(ctx, 1, mask, value, sizeof(mask), tirn) && errno == EBUSY && !fake.matches[0].used);
    fake.claim_status = 0;
    puts("PASS rules on the whole port");

    /* A shared port: the rule's destination address is the way in, once per address. */
    assert(rmx_close_device(ctx) == 0);
    fake_reset();
    ctx = open_port();
    assert(ctx && rmx_set_port_mode(ctx, RMX_PORT_SHARED) == 0 && rmx_set_promisc(ctx, 1, 1) == -ENOTSUP);
    tir = make(ctx, 0x900, &tirn);
    memset(mask, 0, sizeof(mask));
    memset(value, 0, sizeof(value));
    memset(mask + 8, 0xff, 6);
    value[8] = 0x02;
    value[13] = 0x01;
    struct rmx_rule *a = rmx_fs_rule_add(ctx, 1, mask, value, sizeof(mask), tirn);
    mask[6] = mask[7] = 0xff;
    value[6] = 0x08;
    struct rmx_rule *b = rmx_fs_rule_add(ctx, 1, mask, value, sizeof(mask), tirn);
    assert(a && b && !fake.claims && fake.flows[0].used && fake.flows[0].mac[0] == 0x02 && !fake.flows[1].used);
    memset(mask + 8, 0, 6);
    memset(value + 8, 0, 6); /* no address: whatever the port does not take */
    struct rmx_rule *rest = rmx_fs_rule_add(ctx, 1, mask, value, sizeof(mask), tirn);
    assert(rest && fake.flows[1].used && fake.flows[1].mac[0] == 0);
    assert(rmx_fs_rule_del(a) == 0 && fake.flows[0].used);
    assert(rmx_fs_rule_del(b) == 0 && !fake.flows[0].used);
    assert(rmx_fs_rule_del(rest) == 0 && !fake.flows[1].used);
    fake.flow_status = RMX_REFUSED; /* an address macOS has */
    assert(!rmx_fs_rule_add(ctx, 1, mask, value, sizeof(mask), tirn) && errno == EADDRINUSE && !fake.matches[0].used);
    fake.flow_status = 0;
    puts("PASS rules on a shared port");

    /* Ahead of macOS's own rules, as on Linux: nothing is asked for but the rule itself. */
    assert(rmx_close_device(ctx) == 0);
    fake_reset();
    ctx = open_port();
    assert(ctx && rmx_set_port_mode(ctx, RMX_PORT_AHEAD) == 0 && rmx_set_promisc(ctx, 1, 1) == -ENOTSUP);
    tir = make(ctx, 0x900, &tirn);
    a = rmx_fs_rule_add(ctx, 1, mask, value, sizeof(mask), tirn);
    assert(a && fake.matches[0].used && fake.matches[0].ahead && !fake.claims && !fake.flows[0].used);
    assert(rmx_set_port_mode(ctx, RMX_PORT_WHOLE) == -EBUSY);
    fake.next_status = RMX_REFUSED; /* a device that cannot */
    assert(!rmx_fs_rule_add(ctx, 1, mask, value, sizeof(mask), tirn) && errno == ENOTSUP);
    assert(rmx_fs_rule_del(a) == 0 && !fake.matches[0].used && !fake.claims);
    puts("PASS rules ahead of the port's own");

    /* Rules that mark, count or drop. */
    {
        uint32_t counter_number = 0;
        struct rmx_obj *counter = make(ctx, 0x939, &counter_number);
        struct rmx_rule_action act = {.tirn = tirn, .tagged = 1, .tag = 0xabcdef, .counter = counter};
        assert(counter);
        a = rmx_fs_rule_add_action(ctx, 1, mask, value, sizeof(mask), &act);
        assert(a && fake.matches[0].used && fake.matches[0].options == (2u | (0xabcdefu << 8)) &&
               fake.matches[0].counter && fake.matches[0].tir);
        struct rmx_rule_action drop = {.tirn = 0x999999, .drop = 1, .counter = counter};
        struct rmx_rule *b = rmx_fs_rule_add_action(ctx, 1, mask, value, sizeof(mask), &drop);
        assert(b && fake.matches[1].used && fake.matches[1].options == 1 && !fake.matches[1].tir &&
               fake.matches[1].counter == fake.matches[0].counter);
        struct rmx_rule_action bad = {.tirn = tirn, .tagged = 1, .tag = 0x1000000};
        assert(!rmx_fs_rule_add_action(ctx, 1, mask, value, sizeof(mask), &bad) && errno == EINVAL);
        bad.tag = 1;
        bad.drop = 1;
        assert(!rmx_fs_rule_add_action(ctx, 1, mask, value, sizeof(mask), &bad) && errno == EINVAL);
        bad.drop = 0;
        bad.counter = tir;
        assert(!rmx_fs_rule_add_action(ctx, 1, mask, value, sizeof(mask), &bad) && errno == EINVAL);
        assert(!rmx_fs_rule_add_action(ctx, 1, mask, value, sizeof(mask), NULL) && errno == EINVAL);
        /* One counter of a block; an offset with no counter is not passed on. */
        {
            struct rmx_rule_action third = {.tirn = tirn, .counter = counter, .counter_offset = 7};
            value[30] ^= 1;
            struct rmx_rule *c = rmx_fs_rule_add_action(ctx, 1, mask, value, sizeof(mask), &third);
            assert(c && fake.last_counter_offset == 7 && rmx_fs_rule_del(c) == 0);
            third.counter = NULL;
            c = rmx_fs_rule_add_action(ctx, 1, mask, value, sizeof(mask), &third);
            assert(c && fake.last_counter_offset == 0 && rmx_fs_rule_del(c) == 0);
            value[30] ^= 1;
        }
        /* The way out for a send queue: a send queue and a table, both this context's. */
        {
            struct rmx_obj *sq = make(ctx, 0x904, NULL), *table = make(ctx, 0x930, NULL);
            assert(sq && table);
            assert(!rmx_tx_rule_add(ctx, table, sq) && errno == EINVAL);
            assert(!rmx_tx_rule_add(ctx, sq, counter) && errno == EINVAL);
            assert(!rmx_tx_rule_add(ctx, NULL, table) && errno == EINVAL);
            fake.next_status = RMX_REFUSED;
            assert(!rmx_tx_rule_add(ctx, sq, table) && errno == EINVAL && !fake.tx_rules);
            struct rmx_tx_rule *out = rmx_tx_rule_add(ctx, sq, table);
            assert(out && fake.tx_rules == 1 && fake.tx_queue && fake.tx_table && fake.tx_queue != fake.tx_table);
            assert(rmx_tx_rule_del(NULL) == -EINVAL && rmx_tx_rule_del(out) == 0 && !fake.tx_rules);
            assert(rmx_obj_destroy(sq) == 0 && rmx_obj_destroy(table) == 0);
        }
        fake.plain_rules_only = 1; /* an older driver */
        assert(!rmx_fs_rule_add_action(ctx, 1, mask, value, sizeof(mask), &act) && errno == ENOTSUP);
        struct rmx_rule *plain = rmx_fs_rule_add(ctx, 1, mask, value, sizeof(mask), tirn);
        assert(plain && fake.matches[2].used && !fake.matches[2].options && !fake.matches[2].counter);
        fake.plain_rules_only = 0;
        assert(rmx_fs_rule_del(plain) == 0 && rmx_fs_rule_del(b) == 0 && rmx_fs_rule_del(a) == 0 &&
               !fake.matches[0].used && !fake.matches[1].used);
        assert(rmx_obj_destroy(counter) == 0);
    }
    puts("PASS rules that mark, count and drop");

    /* MTU and clock. */
    uint32_t mtu = 0;
    uint64_t ticks = 0, later = 0, hz = 0;
    assert(rmx_get_mtu(ctx, &mtu) == 0 && mtu == 9000);
    assert(rmx_set_mtu(ctx, 1500) == 0 && fake.mtu_set == 1500 && rmx_set_mtu(ctx, 20) == -EINVAL);
    {
        const unsigned before = fake.commands;
        assert(rmx_clock_query(ctx, &ticks, &hz) == 0 && hz == 78125000ull && rmx_clock_query(ctx, &later, &hz) == 0 &&
               later > ticks);
        assert(fake.commands == before + 1);
    } /* the rate is asked for once */
    puts("PASS mtu and clock");

    /* Port counters. */
    {
        struct rmx_port_counters counters;
        assert(rmx_port_counters(ctx, &counters) == 0 && counters.frames_sent == fake.ticks + 7 &&
               counters.frames_received == fake.ticks + 11);
        assert(counters.bytes_received == 64 * (fake.ticks + 11) && counters.pause_sent == 3 &&
               counters.symbol_errors == 0);
        assert(rmx_port_counters(ctx, NULL) == -EINVAL && rmx_port_counters(NULL, &counters) == -EINVAL);
        fake.counters_fail = 1;
        counters.frames_sent = 99;
        assert(rmx_port_counters(ctx, &counters) < 0 && counters.frames_sent == 0); /* nothing stale on failure */
        fake.counters_fail = 0;
    }
    puts("PASS port counters");

    /* Pause frames and send rates. */
    {
        int both = -1;
        uint32_t index = 0;
        uint8_t rate[48] = {0};
        assert(rmx_pause_get(ctx, &both) == 0 && both == 0);
        assert(rmx_pause_set(ctx, 1, 0) == 0 && fake.pause_receive == 1 && fake.pause_transmit == 0 &&
               rmx_pause_get(ctx, &both) == 0 && both == 0);
        assert(rmx_pause_set(ctx, 7, 7) == 0 && fake.pause_transmit == 1 && rmx_pause_get(ctx, &both) == 0 &&
               both == 1);
        assert(rmx_pause_set(ctx, 0, 0) == 0 && rmx_pause_get(ctx, NULL) == -EINVAL &&
               rmx_pause_set(NULL, 1, 1) == -EINVAL);
        rate[2] = 0x03;
        rate[3] = 0xe8; /* 1000 kbit/s */
        assert(rmx_rate_add(ctx, rate, &index) == 0 && index == 1 && fake.rate_context[3] == 0xe8);
        assert(rmx_rate_remove(ctx, index) == 0 && fake.rates == 0 && rmx_rate_remove(ctx, 5) < 0 &&
               rmx_rate_remove(ctx, 0) == -EINVAL);
        fake.no_pacing = 1;
        index = 9;
        assert(rmx_rate_add(ctx, rate, &index) == -ENOTSUP && index == 0);
        fake.no_pacing = 0;
        assert(rmx_rate_add(ctx, NULL, &index) == -EINVAL && rmx_rate_add(ctx, rate, NULL) == -EINVAL);
    }
    {
        int rx = -1, tx = -1;
        struct rmx_port_discards d;
        assert(rmx_pause_set(ctx, 1, 0) == 0 && rmx_pause_state(ctx, &rx, &tx) == 0 && rx == 0 &&
               tx == 0); /* a driver that says only "both" */
        fake.pause_each = 1;
        assert(rmx_pause_state(ctx, &rx, &tx) == 0 && rx == 1 && tx == 0);
        assert(rmx_pause_set(ctx, 0, 1) == 0 && rmx_pause_state(ctx, &rx, &tx) == 0 && rx == 0 && tx == 1);
        assert(rmx_pause_set(ctx, 0, 0) == 0 && rmx_pause_state(ctx, NULL, &tx) == -EINVAL);
        fake.pause_each = 0;
        assert(rmx_port_discards(ctx, &d) == 0 && d.in_discards == 41 && d.out_broadcast == 5 &&
               rmx_port_discards(ctx, NULL) == -EINVAL);
        fake.no_discards = 1;
        assert(rmx_port_discards(ctx, &d) == -ENOTSUP && d.in_discards == 0);
        fake.no_discards = 0;
    }
    /* The device-resources capability. */
    fake.steering_refused = 1;
    assert(rmx_steering(ctx) == -EPERM && !fake.steering);
    fake.steering_refused = 0;
    assert(rmx_steering(ctx) == 0 && fake.steering == 1 && rmx_steering(NULL) == -EINVAL);
    fake.no_discards = 1;
    assert(rmx_steering(ctx) == -ENOTSUP);
    fake.no_discards = 0;
    { /* Steering memory and its key; a rule that goes on to a table. */
        uint64_t at = 1;
        uint32_t key = 1;
        uint8_t in[80] = {0}, out[16] = {0};
        assert(!rmx_icm_alloc(ctx, 3, 13, &at) && errno == EINVAL && !at);
        /* Pattern memory: refused where there is none, a piece like the others where there is. */
        assert(!rmx_icm_alloc(ctx, RMX_ICM_PATTERN, 13, &at) && errno == EINVAL && !at);
        fake.icm_pattern = 1;
        {
            const unsigned pieces = fake.icm_pieces;
            struct rmx_obj *pattern = rmx_icm_alloc(ctx, RMX_ICM_PATTERN, 13, &at);
            assert(pattern && fake.icm_kind == 2 && at == 0x2a4000000000ull + ((uint64_t)pieces << 13));
            assert(rmx_obj_destroy(pattern) == 0);
            fake.icm_pieces = pieces;
            at = 1;
        }
        fake.icm_pattern = 0;
        assert(!rmx_icm_alloc(ctx, 0, 13, NULL) && errno == EINVAL);
        fake.no_discards = 1;
        assert(!rmx_icm_alloc(ctx, 0, 13, &at) && errno == ENOTSUP);
        fake.no_discards = 0;
        fake.next_status = RMX_FULL;
        assert(!rmx_icm_alloc(ctx, 0, 13, &at) && errno == ENOSPC && !at);
        struct rmx_obj *piece = rmx_icm_alloc(ctx, RMX_ICM_ENTRIES, 13, &at);
        assert(piece && at == 0x183800000000ull);
        in[0] = 0x08;
        in[1] = 0x00;
        struct rmx_obj *domain = rmx_obj_create(ctx, in, 16, out, 16);
        assert(domain);
        assert(!rmx_icm_key(domain, domain, &key) && errno == EINVAL && !key);
        assert(!rmx_icm_key(piece, piece, &key) && errno == EINVAL);
        struct rmx_obj *mkey = rmx_icm_key(piece, domain, &key);
        assert(mkey && key == 0x4200 && fake.icm_key_memory && fake.icm_key_domain);
        in[0] = 0x09;
        in[1] = 0x30;
        struct rmx_obj *table = rmx_obj_create(ctx, in, 80, out, 16);
        assert(table);
        uint8_t mask[64] = {0}, value[64] = {0};
        mask[6] = mask[7] = 0xff;
        value[6] = 0x08;
        struct rmx_rule_action action = {0};
        action.table = table;
        struct rmx_rule *rule = rmx_fs_rule_add_action(ctx, 1, mask, value, 64, &action);
        assert(rule);
        {
            unsigned found = 0;
            for (unsigned i = 0; i < 16; ++i)
                found += fake.matches[i].used && (fake.matches[i].options & 4);
            assert(found == 1);
        }
        action.drop = 1;
        assert(!rmx_fs_rule_add_action(ctx, 1, mask, value, 64, &action) && errno == EINVAL);
        action.drop = 0;
        action.table = domain;
        assert(!rmx_fs_rule_add_action(ctx, 1, mask, value, 64, &action) && errno == EINVAL);
        assert(rmx_fs_rule_del(rule) == 0 && rmx_obj_destroy(table) == 0 && rmx_obj_destroy(mkey) == 0 &&
               rmx_obj_destroy(piece) == 0 && rmx_obj_destroy(domain) == 0);
    }
    /* Any counter group, and the module's memory read in pieces. */
    {
        uint8_t g[RMX_PORT_GROUP_BYTES], m[256];
        assert(rmx_port_group(ctx, RMX_GROUP_PER_PRIORITY, 5, g) == 0 && g[0] == 0x10 && g[1] == 5 && g[247] == 247);
        assert(rmx_port_group(ctx, RMX_GROUP_PHYSICAL_STATISTICS, 0, g) == 0 && g[0] == 0x16);
        assert(rmx_port_group(ctx, RMX_GROUP_PHYSICAL_STATISTICS, 1, g) == -EINVAL &&
               rmx_port_group(ctx, 4, 0, g) == -EINVAL &&
               rmx_port_group(ctx, RMX_GROUP_PER_PRIORITY, 8, g) == -EINVAL &&
               rmx_port_group(ctx, 0, 0, NULL) == -EINVAL);
        fake.module_calls = 0;
        assert(rmx_module_read(ctx, 0x50, 0, 0, 256, m) == 0 && fake.module_calls == 6 && m[0] == 0 && m[100] == 100 &&
               m[255] == 255);
        assert(rmx_module_read(ctx, 0x51, 3, 200, 10, m) == 0 && m[0] == (uint8_t)(48 + 200) && fake.module_calls == 7);
        assert(rmx_module_read(ctx, 0x52, 0, 0, 8, m) == -EINVAL &&
               rmx_module_read(ctx, 0x50, 0, 250, 8, m) == -EINVAL &&
               rmx_module_read(ctx, 0x50, 0, 0, 0, m) == -EINVAL &&
               rmx_module_read(ctx, 0x50, 256, 0, 8, m) == -EINVAL && fake.module_calls == 7);
        fake.no_module = 1;
        m[0] = 9;
        assert(rmx_module_read(ctx, 0x50, 0, 0, 8, m) == -ENODEV && m[0] == 0);
        fake.no_module = 0;
        fake.no_discards = 1;
        assert(rmx_module_read(ctx, 0x50, 0, 0, 8, m) == -ENOTSUP && rmx_port_group(ctx, 0, 0, g) == -ENOTSUP &&
               g[5] == 0);
        fake.no_discards = 0;
    }
    puts("PASS pause frames and send rates");

    /* Events: readable when one waits, each taken once. */
    struct rmx_event event;
    const int fd = rmx_event_fd(ctx);
    assert(fd >= 0 && rmx_event_fd(ctx) == fd && fake.events_open);
    assert(rmx_event_get(ctx, &event) == -EAGAIN);
    fake.event_kind = RMX_EVENT_LINK_DOWN;
    fake.event_number = 0;
    fake.event_pending = 1;
    struct pollfd wait = {fd, POLLIN, 0};
    assert(poll(&wait, 1, 2000) == 1 && rmx_event_get(ctx, &event) == 0 && event.kind == RMX_EVENT_LINK_DOWN);
    fake.event_kind = RMX_EVENT_COMPLETION;
    fake.event_number = 0x410;
    fake.event_pending = 1;
    assert(poll(&wait, 1, 2000) == 1 && rmx_event_get(ctx, &event) == 0 && event.kind == 0 && event.number == 0x410);
    assert(rmx_event_get(ctx, &event) == -EAGAIN);
    /* A queue on a channel of its own: its events come there with its cookie, the others as before. */
    struct rmx_event_channel *channel = rmx_event_channel_create(ctx), *other = rmx_event_channel_create(ctx);
    uint64_t cookie = 0;
    assert(channel && other && rmx_event_channel_fd(channel) >= 0 &&
           rmx_event_channel_get(channel, &cookie) == -EAGAIN);
    assert(rmx_event_channel_subscribe(channel, 0x410, 0xabcd0001) == 0 &&
           rmx_event_channel_subscribe(other, 0x411, 7) == 0);
    struct pollfd mine = {rmx_event_channel_fd(channel), POLLIN, 0};
    fake.event_kind = RMX_EVENT_COMPLETION;
    fake.event_number = 0x410;
    fake.event_pending = 1;
    assert(poll(&mine, 1, 2000) == 1 && rmx_event_channel_get(channel, &cookie) == 0 && cookie == 0xabcd0001);
    assert(rmx_event_channel_get(other, &cookie) == -EAGAIN && rmx_event_get(ctx, &event) == -EAGAIN);
    fake.event_number = 0x999;
    fake.event_pending = 1; /* nobody's: the port's own descriptor */
    assert(poll(&wait, 1, 2000) == 1 && rmx_event_get(ctx, &event) == 0 && event.number == 0x999);
    assert(rmx_event_channel_subscribe(other, 0x410, 9) == 0); /* moved: one channel at a time */
    fake.event_number = 0x410;
    fake.event_pending = 1;
    struct pollfd theirs = {rmx_event_channel_fd(other), POLLIN, 0};
    assert(poll(&theirs, 1, 2000) == 1 && rmx_event_channel_get(other, &cookie) == 0 && cookie == 9);
    assert(rmx_event_channel_get(channel, &cookie) == -EAGAIN);
    rmx_event_channel_destroy(other);
    fake.event_pending = 1; /* its channel gone: the port's again */
    assert(poll(&wait, 1, 2000) == 1 && rmx_event_get(ctx, &event) == 0 && event.number == 0x410);
    rmx_event_channel_destroy(channel);
    assert(rmx_close_device(ctx) == 0 && !fake.events_open);
    puts("PASS events");
    free(block);

    /* A second connection on the first one's channel, and the first one's doorbell page in it. */
    fake_reset();
    ctx = open_port();
    {
        uint64_t name = 0;
        struct rmx_device_bdf port = {0, 0, 1, "en15"};
        assert(rmx_share(ctx, &name) == 0 && name && fake.shares == 1 && rmx_share(NULL, &name) == -EINVAL);
        struct rmx_uar *uar = rmx_alloc_uar(ctx, 0);
        assert(uar && rmx_uar_handle(uar) && !rmx_uar_handle(NULL));
        const unsigned closes = fake.closes;
        assert(!rmx_attach_device(&port, name + 1) && errno == ENOENT && fake.closes == closes + 1);
        struct rmx_ctx *second = rmx_attach_device(&port, name);
        assert(second && fake.attaches == 2);
        const unsigned maps = fake.maps;
        void *page = rmx_uar_map(second, rmx_uar_handle(uar));
        assert(page && fake.maps == maps + 1 && !rmx_uar_map(second, 0) && errno == EINVAL);
        assert(rmx_uar_unmap(second, rmx_uar_handle(uar), page) == 0 && rmx_uar_unmap(second, 0, page) == -EINVAL);
        assert(rmx_close_device(second) == 0);
        rmx_free_uar(uar);
    }
    assert(rmx_close_device(ctx) == 0);
    puts("PASS a second process on the port");
    puts("ALL PASS");
    return 0;
}
