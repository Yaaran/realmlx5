#pragma once
/* Kernel-shape shims for the extracted managed multicast code.
 * The fixture owns these types. The BSD list contract mirrors exactly how
 * RdmaNetwork::multicast_snapshot uses it: ifnet_get_multicast_list returns 0
 * with a NULL-terminated array of element references, ifmaddr_address copies
 * the row address into the caller's storage, and the array is freed once via
 * ifnet_free_multicast_list. The IOSimpleLock fake counts recursive locks,
 * unlock underflows and disposal of held locks into a process-wide aggregate
 * that fake_reset deliberately does not clear, so a lost unlock discipline
 * in the extracted code fails the final aggregate assertion instead of
 * deadlocking or being masked between cases. */
#include <stdint.h>
#include <stddef.h>

typedef int errno_t;

typedef void *ifnet_t;

struct cx5_fake_multicast_addr;
typedef struct cx5_fake_multicast_addr *ifmultiaddr_t;

errno_t ifnet_get_multicast_list(ifnet_t interface, ifmultiaddr_t **list);
void ifnet_free_multicast_list(ifmultiaddr_t *list);
errno_t ifmaddr_address(ifmultiaddr_t address, struct sockaddr *destination, unsigned int length);

struct FakeIosimpleLock;
typedef struct FakeIosimpleLock IOSimpleLock;
IOSimpleLock *IOSimpleLockAlloc(void);
void IOSimpleLockFree(IOSimpleLock *lock);
void IOSimpleLockLock(IOSimpleLock *lock);
void IOSimpleLockUnlock(IOSimpleLock *lock);

/* ---------- scripted scenarios for the fakes ---------- */

enum FakeRowFamily { FR_AF_LINK = 0, FR_AF_UNSPEC = 1, FR_OTHER = 2 };

struct FakeRowSpec {
    int family;                /* FakeRowFamily */
    uint8_t mac[6];            /* address bytes placed in the row */
    unsigned alen, nlen, slen; /* AF_LINK fields */
    int len_override;          /* >=0: script sa_len/sdl_len exactly */
    int other_family;          /* FR_OTHER: the sa_family byte */
    int copy_fail;             /* nonzero: ifmaddr_address refuses this row */
};

struct FakeCounters {
    int get_calls, free_calls, free_null_calls, row_copy_calls;
};

/* controls never abort: violations are counted and the fixture asserts zero */
int fake_lock_violations(void);

void fake_reset(void);      /* rows, lists, firmware */
void fake_clear_rows(void); /* scripted rows only */
void fake_add_row(const struct FakeRowSpec *row);
void fake_list_fail(int on);         /* get returns an error */
void fake_list_null_success(int on); /* get 0 with *list = NULL */
const struct FakeCounters *fake_counters(void);

/* firmware scripting: one-shot refusals matched on (mac, join) */
void fake_firmware_deny(const uint8_t mac[6], bool join);
const char *const *fake_firmware_log(int *count); /* "join aa:.." entries */
void fake_firmware_clear_log(void);

/* the callback installed as NetworkDataPath.multicast in the harness */
bool fixture_multicast_cb(void *context, const uint8_t mac[6], bool join);
