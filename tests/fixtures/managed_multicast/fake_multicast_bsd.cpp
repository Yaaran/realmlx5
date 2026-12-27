/* Fake BSD multicast list, firmware callback and IOSimpleLock for the
 * extracted managed multicast code. No IOKit, no kernel, no firmware: the
 * extracted production functions call exactly these documented entry points,
 * and every call is counted so the fixture can assert the discipline
 * (null lists never freed, rows copied, leaves and joins in order). */
#include "fake_multicast_kernel.hpp"

#include <net/if_dl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <vector>

struct cx5_fake_multicast_addr {
    unsigned len; /* scripted sa_len / sdl_len, may exceed the copy */
    int copy_fail;
    unsigned char bytes[300];
};

static std::vector<FakeRowSpec> g_rows;
static int g_list_fail = 0, g_null_success = 0;
static FakeCounters g_counters = {};
static int g_lock_violations = 0;

struct Deny {
    uint8_t mac[6];
    bool join, consumed;
};
static std::vector<Deny> g_denies;
static std::vector<std::string> g_log;
static std::vector<const char *> g_log_ptrs;

static std::string mac_text(const uint8_t m[6]) {
    char b[18];
    snprintf(b, sizeof b, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
    return b;
}

static unsigned build_row_bytes(const FakeRowSpec &r, unsigned char *out, unsigned cap) {
    memset(out, 0, cap);
    const size_t link_data = offsetof(struct sockaddr_dl, sdl_data);
    const size_t sa_data = offsetof(struct sockaddr, sa_data);
    if (r.family == FR_AF_LINK) {
        unsigned len = r.len_override >= 0 ? unsigned(r.len_override) : unsigned(link_data + r.nlen + r.alen + r.slen);
        out[0] = (unsigned char)(len > 255 ? 255 : len);
        out[1] = AF_LINK;
        out[offsetof(struct sockaddr_dl, sdl_nlen)] = (unsigned char)r.nlen;
        out[offsetof(struct sockaddr_dl, sdl_alen)] = (unsigned char)r.alen;
        out[offsetof(struct sockaddr_dl, sdl_slen)] = (unsigned char)r.slen;
        for (unsigned i = 0; i < 6 && link_data + r.nlen + i < cap; ++i)
            out[link_data + r.nlen + i] = r.mac[i];
        return len;
    }
    if (r.family == FR_AF_UNSPEC) {
        unsigned len = r.len_override >= 0 ? unsigned(r.len_override) : 16u;
        out[0] = (unsigned char)(len > 255 ? 255 : len);
        out[1] = AF_UNSPEC;
        for (unsigned i = 0; i < 6 && sa_data + i < cap; ++i)
            out[sa_data + i] = r.mac[i];
        return len;
    }
    out[0] = (unsigned char)(r.len_override >= 0 ? r.len_override : 16);
    out[1] = (unsigned char)r.other_family;
    return out[0];
}

void fake_reset(void) {
    g_rows.clear();
    g_list_fail = g_null_success = 0;
    memset(&g_counters, 0, sizeof g_counters);
    /* g_lock_violations is deliberately NOT cleared: lock discipline is a
     * process-lifetime property, so the total stays visible to the final
     * aggregate check instead of being erased between cases. */
    g_denies.clear();
    fake_firmware_clear_log();
}

void fake_add_row(const FakeRowSpec *row) {
    g_rows.push_back(*row);
}
void fake_clear_rows(void) {
    g_rows.clear();
}
void fake_list_fail(int on) {
    g_list_fail = on;
}
void fake_list_null_success(int on) {
    g_null_success = on;
}
const FakeCounters *fake_counters(void) {
    return &g_counters;
}

errno_t ifnet_get_multicast_list(ifnet_t, ifmultiaddr_t **list) {
    ++g_counters.get_calls;
    if (g_list_fail) return 17; /* *list untouched, as in BSD */
    if (g_null_success) {
        *list = nullptr;
        return 0;
    }
    const size_t n = g_rows.size();
    ifmultiaddr_t *array = (ifmultiaddr_t *)malloc((n + 1) * sizeof(ifmultiaddr_t));
    if (!array) return 12;
    for (size_t i = 0; i < n; ++i) {
        cx5_fake_multicast_addr *row = (cx5_fake_multicast_addr *)malloc(sizeof *row);
        row->len = build_row_bytes(g_rows[i], row->bytes, sizeof row->bytes);
        row->copy_fail = g_rows[i].copy_fail;
        array[i] = row;
    }
    array[n] = nullptr;
    *list = array;
    return 0;
}

void ifnet_free_multicast_list(ifmultiaddr_t *list) {
    ++g_counters.free_calls;
    if (!list) {
        ++g_counters.free_null_calls;
        return;
    }
    for (ifmultiaddr_t *at = list; *at; ++at)
        free(*at);
    free(list);
}

errno_t ifmaddr_address(ifmultiaddr_t address, struct sockaddr *destination, unsigned int length) {
    ++g_counters.row_copy_calls;
    if (!address || address->copy_fail) return 22;
    unsigned n = address->len;
    if (n > length) n = length;
    memcpy(destination, address->bytes, n);
    if (getenv("REALMLX5_FAKE_DEBUG")) {
        fprintf(stderr, "row copy len=%u bytes:", address->len);
        for (unsigned i = 0; i < n; ++i)
            fprintf(stderr, " %02x", address->bytes[i]);
        fprintf(stderr, "\n");
    }
    return 0;
}

void lock_violate(void) {
    ++g_lock_violations;
}

int fake_lock_violations(void) {
    return g_lock_violations;
}

struct FakeIosimpleLock {
    int depth;
};

IOSimpleLock *IOSimpleLockAlloc(void) {
    IOSimpleLock *l = (IOSimpleLock *)calloc(1, sizeof *l);
    return l;
}
void IOSimpleLockFree(IOSimpleLock *lock) {
    if (lock && lock->depth != 0) lock_violate(); /* disposal while held */
    free(lock);
}
void IOSimpleLockLock(IOSimpleLock *lock) {
    if (!lock) {
        lock_violate();
        return;
    }
    if (lock->depth >= 1) lock_violate(); /* recursive: recorded, not aborted */
    ++lock->depth;
}
void IOSimpleLockUnlock(IOSimpleLock *lock) {
    if (!lock || lock->depth < 1) {
        lock_violate();
        return;
    }
    --lock->depth;
}

void fake_firmware_deny(const uint8_t mac[6], bool join) {
    g_denies.push_back({{mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]}, join, false});
}

const char *const *fake_firmware_log(int *count) {
    g_log_ptrs.clear();
    for (const std::string &s : g_log)
        g_log_ptrs.push_back(s.c_str());
    *count = (int)g_log_ptrs.size();
    return g_log_ptrs.data();
}

void fake_firmware_clear_log(void) {
    g_log.clear();
    g_log_ptrs.clear();
}

bool fixture_multicast_cb(void *, const uint8_t mac[6], bool join) {
    g_log.push_back(std::string(join ? "join " : "leave ") + mac_text(mac));
    for (Deny &d : g_denies) {
        if (d.consumed || d.join != join) continue;
        if (memcmp(d.mac, mac, 6)) continue;
        d.consumed = true;
        return false;
    }
    return true;
}
