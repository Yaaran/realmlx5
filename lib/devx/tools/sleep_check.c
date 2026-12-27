/* SPDX-License-Identifier: BSD-3-Clause */
/* A doorbell page across a sleep of the Mac.
 *
 * Opens a port through the library, maps a doorbell page, and writes send
 * doorbells to it without pause from a second thread, for a queue number
 * that does not exist (the card ignores those). While it runs, put the Mac
 * to sleep and wake it. The library must have replaced the page with plain
 * memory before the sleep: the writer never stops and never faults, the
 * channel's commands fail with ENODEV from then on, a removal event arrives, and the page's address
 * stays writable after the page is given back and the port closed.
 *
 * usage:   sudo ./sleep-check INTERFACE SECONDS
 * Prints SLEEP_CHECK name=PASS|FAIL lines and SLEEP_CHECK failures=N. */
#include "realmlx5_devx_shim.h"
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static unsigned failures;
static void check(int ok, const char *name) {
    printf("SLEEP_CHECK %s=%s\n", name, ok ? "PASS" : "FAIL");
    if (!ok) ++failures;
    fflush(stdout);
}
static volatile uint32_t *doorbell;
static volatile int stop;
static volatile unsigned long long written;
static void *writer(void *unused) {
    (void)unused;
    while (!stop) {
        doorbell[0x800 / 4] = __builtin_bswap32(((uint32_t)(written & 0xffff) << 8) | 0x0a);
        doorbell[0x804 / 4] = __builtin_bswap32((0xfffffeu << 8) | 4);
        ++written;
        if (!(written & 0x3ff)) usleep(100);
    }
    return NULL;
}
static double seconds_now(void) {
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    return (double)now.tv_sec + (double)now.tv_nsec / 1e9;
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: %s INTERFACE SECONDS\n", argv[0]);
        return 2;
    }
    const unsigned seconds = (unsigned)strtoul(argv[2], NULL, 10);
    size_t count = 0;
    struct rmx_device_bdf *list = NULL;
    const struct rmx_device_bdf *chosen = NULL;
    if (rmx_get_device_list(&count, &list)) count = 0;
    for (size_t i = 0; i < count; ++i)
        if (!strcmp(list[i].ifname, argv[1])) chosen = &list[i];
    struct rmx_ctx *ctx = chosen ? rmx_open_device(chosen) : NULL;
    if (!ctx && errno == EPERM) {
        printf("SLEEP_CHECK refused_without_root=PASS\n");
        return 77;
    }
    struct rmx_uar *uar = ctx ? rmx_alloc_uar(ctx, 0) : NULL;
    check(ctx && uar && uar->uar_page, "opened_with_a_doorbell_page");
    if (!ctx || !uar || !uar->uar_page) return 1;
    doorbell = uar->uar_page;
    pthread_t thread;
    check(!pthread_create(&thread, NULL, writer, NULL), "writer_started");

    const int events = rmx_event_fd(ctx); /* starts the reader */
    check(events >= 0, "events_opened");
    /* A capability read every 100 ms says when the channel died. */
    static uint8_t out[16 + 4096];
    const double began = seconds_now();
    double died = 0, last = began, longest_gap = 0;
    int error = 0;
    unsigned long long written_when_died = 0;
    while (seconds_now() - began < (double)seconds) {
        uint8_t in[16] = {0x01, 0x00};
        in[15] = 1;
        const int result = rmx_cmd(ctx, in, sizeof(in), out, sizeof(out));
        const double now = seconds_now();
        if (now - last > longest_gap) longest_gap = now - last; /* the sleep itself */
        last = now;
        if (result && !died) {
            died = now;
            error = -result;
            written_when_died = written;
            printf("SLEEP_CHECK_NOTE channel died %.1f s in: %s; doorbells so far %llu\n", died - began,
                   strerror(error), written_when_died);
            fflush(stdout);
        }
        usleep(100000);
    }
    stop = 1;
    pthread_join(thread, NULL);
    printf("SLEEP_CHECK_NOTE doorbells=%llu longest_gap=%.1f s\n", written, longest_gap);
    check(died != 0, "the_mac_slept_and_the_channel_died");
    check(!died || error == ENODEV, "commands_fail_with_ENODEV");
    check(!died || written > written_when_died + 1000, "writer_ran_on_after_the_sleep");
    int removal = 0;
    for (struct rmx_event event; rmx_event_get(ctx, &event) == 0;)
        if (event.kind == RMX_EVENT_REMOVAL) removal = 1;
    check(removal == (died != 0), "removal_event_only_after_the_sleep");
    /* Only after a sleep is the address still memory once the page is given
     * back: without one the page is unmapped as usual and is not touched. */
    volatile uint32_t *old = doorbell;
    rmx_free_uar(uar);
    if (died) old[0x800 / 4] = 1;
    check(died != 0, "page_writable_after_it_was_given_back");
    rmx_close_device(ctx);
    if (died) old[0x800 / 4] = 2;
    check(died && old[0x800 / 4] == 2, "page_writable_after_the_close");
    rmx_free_device_list(list);
    printf("SLEEP_CHECK failures=%u\n", failures);
    return failures ? 1 : 0;
}
