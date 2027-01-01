/* SPDX-License-Identifier: BSD-3-Clause */
/* A channel that is not there: it records what the shim asks and answers as told. */
#ifndef FAKE_BACKEND_H
#define FAKE_BACKEND_H
#include "../src/backend.h"
struct fake {
    int open_error; /* errno for the next open */
    unsigned opens, closes;
    unsigned commands, destroys, last_destroyed;
    uint32_t next_status; /* for the next command, then OK again */
    uint32_t next_handle, next_number;
    uint8_t last_in[64];
    size_t last_inlen;
    unsigned memories;
    unsigned last_page_log;
    int memory_busy;
    unsigned maps, unmaps, shares, attaches;
    int claimed;
    unsigned claims, releases;
    uint32_t claim_status, claim_flags;
    struct {
        int used, ahead;
        uint32_t tir, options, counter;
        uint8_t mask[64], value[64];
    } matches[16];
    int plain_rules_only;
    uint32_t last_counter_offset, tx_queue, tx_table, tx_rules;
    int pause_each, no_discards, no_module, module_calls, steering, steering_refused;
    unsigned icm_pieces, icm_pattern, icm_kind, icm_log;
    /* Called with every command that was not given a status: a test's own answer. */
    void (*answer)(const void *in, size_t inlen, void *out, size_t outlen);
    uint32_t icm_key_memory, icm_key_domain;
    struct {
        int used;
        uint8_t mac[6];
    } flows[8];
    uint32_t flow_status;
    uint32_t mtu_set;
    uint64_t ticks;
    int counters_fail;
    int pause_receive, pause_transmit, no_pacing;
    unsigned rates;
    uint8_t rate_context[48];
    int event_pending;
    uint32_t event_kind, event_number;
    int events_open;
};
extern struct fake fake;
extern const struct rmx_backend fake_backend;
void fake_reset(void);
#endif
