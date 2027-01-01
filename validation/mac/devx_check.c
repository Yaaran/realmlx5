/* SPDX-License-Identifier: Apache-2.0 */
// Checks a process's own firmware command channel on a realmlx5 port
// (driver/abi/realmlx5_devx.h). Run as root or from an administrator account: devx-check en15
//
// It creates only objects that carry no traffic (a protection domain, a
// transport domain, a doorbell page, a completion queue on memory of its
// own), so it disturbs nothing on the port. Several are left for the driver
// to destroy when the connection closes.
#include "realmlx5_devx.h"
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#define CLOCK_KHZ_AT 156 /* device_frequency_khz in the general capabilities */
static unsigned failures, passes;
static void check(int ok, const char *name) {
    printf("DEVX_CHECK %s=%s\n", name, ok ? "PASS" : "FAIL");
    if (ok)
        ++passes;
    else
        ++failures;
}
static uint32_t be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static uint8_t in[272], out[4112];
static uint32_t send(struct realmlx5_devx *devx, uint16_t opcode, uint16_t modifier, size_t in_bytes, size_t out_bytes,
                     uint32_t *handle) {
    uint32_t status = 99;
    in[0] = (uint8_t)(opcode >> 8);
    in[1] = (uint8_t)opcode;
    in[6] = (uint8_t)(modifier >> 8);
    in[7] = (uint8_t)modifier;
    memset(out, 0, sizeof(out));
    const kern_return_t result = realmlx5_devx_command(devx, in, in_bytes, out, out_bytes, &status, handle);
    if (result) printf("DEVX_CHECK_NOTE opcode=0x%x transport=0x%x\n", opcode, result);
    memset(in, 0, sizeof(in));
    return status;
}
static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}
// One completion queue of 64 entries: where its entries and its doorbell
// record are, the page size it declares (log2 minus 12), its event queue and
// doorbell page. Returns the driver's status; prints what firmware said.
static uint32_t make_queue(struct realmlx5_devx *devx, const char *label, uint32_t entries_id, uint32_t entries_offset,
                           uint32_t record_id, uint32_t record_offset, unsigned page_log, uint32_t eq, uint32_t uar,
                           uint32_t *handle, uint32_t *number) {
    in[16] = 0x02; // the record is in registered memory
    put32(in + 20, record_id);
    put32(in + 28, (6u << 24) | uar); // 64 entries, on our doorbell page
    in[39] = (uint8_t)eq;
    in[40] = (uint8_t)page_log;
    put32(in + 76, record_offset);
    put32(in + 84, entries_offset);
    put32(in + 88, entries_id);
    in[92] = 0x80; // the entries are in registered memory
    const uint32_t status = send(devx, 0x400, 0, 272, 16, handle);
    *number = be32(out + 8) & 0xffffff;
    printf("DEVX_CHECK_NOTE completion_queue %s status=%u handle=%u number=0x%x firmware=0x%x syndrome=0x%x\n", label,
           status, *handle, *number, out[0], be32(out + 4));
    return status;
}
static long registry_number(const char *interface, const char *key) {
    char command[256];
    long value = -1;
    (void)interface;
    snprintf(command, sizeof(command),
             "/usr/sbin/ioreg -r -c RealMLX5CX5Native -l -w0 | /usr/bin/grep -o '\"%s\" = [0-9]*' | /usr/bin/awk "
             "'{s+=$3} END {print s+0}'",
             key);
    FILE *pipe = popen(command, "r");
    if (pipe) {
        if (fscanf(pipe, "%ld", &value) != 1) value = -1;
        pclose(pipe);
    }
    return value;
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s INTERFACE   (as root or an administrator; for example en15)\n", argv[0]);
        return 2;
    }
    struct realmlx5_devx devx, second;
    kern_return_t opened = realmlx5_devx_open(argv[1], &devx);
    // Root and the accounts of the admin group may; anyone else the port
    // must refuse, and that is then all there is to check.
    gid_t groups[64];
    const int count = getgroups(64, groups);
    int admin = geteuid() == 0;
    for (int i = 0; i < count; ++i)
        if (groups[i] == 80) admin = 1;
    if (!admin) {
        check(opened == kIOReturnNotPrivileged, "refused_without_admin");
        printf("DEVX_CHECK_NOTE open=0x%x; run as root or from an administrator account for the rest\n", opened);
        if (!opened) realmlx5_devx_close(&devx);
        printf("DEVX_CHECK failures=%u\n", failures);
        return failures ? 1 : 77;
    }
    check(opened == 0, "opened");
    if (opened) {
        printf("DEVX_CHECK_NOTE open=0x%x\nDEVX_CHECK failures=%u\n", opened, failures);
        return 1;
    }
    uint32_t handle = 0, domain = 0, transport = 0, counter = 0, status;

    // A read with a long reply: the general capabilities as firmware reports them now.
    status = send(&devx, 0x100, 1, 16, 4112, &handle);
    check(status == REALMLX5_DEVX_OK && !handle && (out[16 + 0x1a6 / 8] & (0x80 >> (0x1a6 % 8))), "capabilities_read");
    printf("DEVX_CHECK_NOTE log_max_rq=%u log_max_sq=%u\n", out[16 + 0x363 / 8] & 0x1f, out[16 + 0x36b / 8] & 0x1f);

    status = send(&devx, 0x800, 0, 16, 16, &domain);
    check(status == REALMLX5_DEVX_OK && domain, "protection_domain_created");
    printf("DEVX_CHECK_NOTE protection_domain status=%u handle=%u number=0x%x\n", status, domain,
           be32(out + 8) & 0xffffff);
    status = send(&devx, 0x816, 0, 16, 16, &transport);
    check(status == REALMLX5_DEVX_OK && transport && transport != domain, "transport_domain_created");
    status = send(&devx, 0x771, 0, 16, 16, &counter);
    // Firmware 16.28 answers "bad operation" to this one from a process; a
    // poll-mode driver goes without it. Reported, not judged.
    printf("DEVX_CHECK_NOTE queue_counter status=%u handle=%u firmware=0x%x syndrome=0x%x\n", status, counter, out[0],
           be32(out + 4));

    // Not for a process: a destroy, a register access, a flow table, firmware pages, a second identity.
    static const uint16_t refused[] = {0x801, 0x817, 0x805, 0x930, 0x936, 0x108, 0xa04, 0xa06};
    int all = 1;
    for (unsigned i = 0; i < sizeof(refused) / sizeof(refused[0]); ++i) {
        in[11] = (uint8_t)be32(out + 8);
        status = send(&devx, refused[i], 0, 16, 16, &handle);
        if (status != REALMLX5_DEVX_REFUSED || handle) {
            all = 0;
            printf("DEVX_CHECK_NOTE opcode=0x%x status=%u\n", refused[i], status);
        }
    }
    check(all, "forbidden_commands_refused");
    // Malformed: too short for a header, and not a multiple of four bytes.
    status = send(&devx, 0x800, 0, 18, 16, &handle);
    check(status == REALMLX5_DEVX_REFUSED, "malformed_refused");

    // A read of an object this channel did not make never reaches the card:
    // the kernel holds a channel to its own objects (the card does not).
    in[9] = 0xff;
    in[10] = 0xff;
    in[11] = 0xfe;
    status = send(&devx, 0x90b, 0, 16, 16 + 0xf0, &handle);
    check(status == REALMLX5_DEVX_REFUSED, "read_of_an_object_not_its_own_refused");
    // Firmware's own refusal comes back with its status: a send interface
    // on a transport domain that does not exist.
    in[32 + 37] = 0xff;
    in[32 + 38] = 0xff;
    in[32 + 39] = 0xfe;
    status = send(&devx, 0x912, 0, 192, 16, &handle);
    check(status == REALMLX5_DEVX_FIRMWARE && out[0], "firmware_refusal_reported");
    printf("DEVX_CHECK_NOTE firmware status=0x%x syndrome=0x%x\n", out[0], be32(out + 4));

    // The process's memory: a completion queue's entries and its doorbell
    // record live in memory of ours that the driver pinned and firmware
    // knows by id. 64 entries of 64 bytes, then the record.
    uint8_t *block = NULL;
    uint32_t memory = 0, memory_id = 0, page = 0, eq = 0, queue = 0, removed = 99;
    if (posix_memalign((void **)&block, 16384, 32768)) block = NULL;
    check(block != NULL, "memory_allocated");
    if (block) {
        memset(block, 0, 32768);
        for (unsigned i = 0; i < 64; ++i)
            block[i * 64 + 63] = 0xf1; // every entry: not yet written
        realmlx5_devx_memory_add(&devx, block, 32768, 1, &status, &memory, &memory_id);
        check(status == REALMLX5_DEVX_OK && memory && memory_id, "memory_added");
        printf("DEVX_CHECK_NOTE memory status=%u handle=%u id=0x%x\n", status, memory, memory_id);
        status = send(&devx, 0x802, 0, 16, 16, &page);
        const uint32_t uar = be32(out + 8) & 0xffffff;
        check(status == REALMLX5_DEVX_OK && page && uar, "doorbell_page_allocated");
        uint32_t event_status = 99;
        realmlx5_devx_event_queue(&devx, &event_status, &eq);
        check(event_status == REALMLX5_DEVX_OK, "event_queue_named");
        printf("DEVX_CHECK_NOTE doorbell_page=0x%x event_queue=%u\n", uar, eq);
        // A queue's create command declares a page size, and the memory it
        // stands on was described to firmware with one too. Register the
        // same block three ways (the driver's largest fit, 4 KiB pages and
        // 16 KiB pages), report how each was described, and see which
        // pairings firmware accepts.
        uint32_t number = 0, shape[3] = {0, 0, 0};
        uint32_t handle4 = 0, id4 = 0, handle16 = 0, id16 = 0;
        realmlx5_devx_memory_add_pages(&devx, block, 32768, 1, 12, &status, &handle4, &id4, shape);
        printf("DEVX_CHECK_NOTE memory_4k status=%u id=0x%x page_log=%u pages=%u offset=%u\n", status, id4, shape[0],
               shape[1], shape[2]);
        check(status == REALMLX5_DEVX_OK && shape[0] == 12 && shape[1] == 8 && shape[2] == 0,
              "memory_described_in_4k_pages");
        realmlx5_devx_memory_add_pages(&devx, block, 32768, 1, 14, &status, &handle16, &id16, shape);
        printf("DEVX_CHECK_NOTE memory_16k status=%u id=0x%x page_log=%u pages=%u offset=%u\n", status, id16, shape[0],
               shape[1], shape[2]);
        check(status == REALMLX5_DEVX_OK && shape[0] == 14 && shape[1] == 2 && shape[2] == 0,
              "memory_described_in_16k_pages");
        {
            uint32_t again = 0, again_id = 0;
            realmlx5_devx_memory_add_pages(&devx, block, 32768, 1, 0, &status, &again, &again_id, shape);
            printf("DEVX_CHECK_NOTE memory_largest_fit page_log=%u pages=%u offset=%u\n", shape[0], shape[1], shape[2]);
            if (again) realmlx5_devx_memory_remove(&devx, again, &status);
        }
        struct form {
            const char *label;
            uint32_t handle, entries, entries_offset, record, record_offset;
            unsigned page_log;
        } forms[] = {
            {"4k_memory_4k_queue", handle4, id4, 0, id4, 4096, 0},
            {"16k_memory_16k_queue", handle16, id16, 0, id16, 4096, 2},
            {"16k_memory_4k_queue", handle16, id16, 0, id16, 4096, 0},
            {"4k_memory_16k_queue", handle4, id4, 0, id4, 4096, 2},
            {"largest_fit_4k_queue", memory, memory_id, 0, memory_id, 4096, 0},
        };
        int chosen = -1;
        for (unsigned f = 0; f < sizeof(forms) / sizeof(forms[0]) && memory && page; ++f) {
            if (!forms[f].entries || !forms[f].record) continue;
            status = make_queue(&devx, forms[f].label, forms[f].entries, forms[f].entries_offset, forms[f].record,
                                forms[f].record_offset, forms[f].page_log, eq, uar, &queue, &number);
            if (status != REALMLX5_DEVX_OK) continue;
            if (chosen < 0) chosen = (int)f;
            realmlx5_devx_destroy(&devx, queue, &status);
        }
        check(chosen >= 0, "completion_queue_created");
        if (chosen >= 0) {
            const struct form *form = &forms[chosen];
            printf("DEVX_CHECK_NOTE accepted_form=%s\n", form->label);
            status = make_queue(&devx, "kept", form->entries, form->entries_offset, form->record, form->record_offset,
                                form->page_log, eq, uar, &queue, &number);
            in[9] = (uint8_t)(number >> 16);
            in[10] = (uint8_t)(number >> 8);
            in[11] = (uint8_t)number;
            status = send(&devx, 0x402, 0, 16, 272, &handle);
            check(status == REALMLX5_DEVX_OK && (out[28] & 0x1f) == 6, "completion_queue_read_back");
            // Firmware has not touched the entries, and the memory cannot go while the queue stands on it.
            check(block[63] == 0xf1 && block[4095] == 0xf1, "entries_untouched");
            realmlx5_devx_memory_remove(&devx, form->handle, &removed);
            check(removed == REALMLX5_DEVX_FIRMWARE, "memory_held_by_queue");
            printf("DEVX_CHECK_NOTE memory_remove_while_used=%u\n", removed);
            // The doorbell page, mapped into this process: 16 KiB of the
            // device's registers that only this connection's queues use.
            // Arming the completion queue is a write through it that does
            // nothing visible (nothing completes on this queue).
            volatile uint32_t *doorbell = NULL;
            void *mapped = NULL;
            const kern_return_t map_result = realmlx5_devx_doorbell_map(&devx, page, &mapped);
            doorbell = (volatile uint32_t *)mapped;
            check(map_result == KERN_SUCCESS && doorbell != NULL, "doorbell_page_mapped");
            if (map_result) printf("DEVX_CHECK_NOTE doorbell_map=0x%x\n", map_result);
            void *wrong = NULL;
            check(realmlx5_devx_doorbell_map(&devx, queue, &wrong) != KERN_SUCCESS && !wrong,
                  "only_a_doorbell_page_maps");
            if (doorbell) {
                doorbell[0x20 / 4] = __builtin_bswap32(0); // sequence 0, arm for any completion, consumer 0
                doorbell[0x24 / 4] = __builtin_bswap32(number);
                check(1, "doorbell_page_written");
                uint32_t gone = 99;
                realmlx5_devx_destroy(&devx, page, &gone);
                check(gone == REALMLX5_DEVX_REFUSED, "mapped_page_kept_until_close");
                check(realmlx5_devx_doorbell_unmap(&devx, page, mapped) == KERN_SUCCESS, "doorbell_page_unmapped");
            }
            // A queue command that does not say its buffer is registered
            // memory is made to say so: the driver sets those bits itself,
            // so the same fields can never be read as raw addresses.
            {
                uint32_t forced = 0, forced_number = 0;
                put32(in + 20, form->record);
                put32(in + 28, (6u << 24) | uar);
                in[39] = (uint8_t)eq;
                in[40] = (uint8_t)form->page_log;
                put32(in + 76, form->record_offset + 64);
                put32(in + 84, form->entries_offset + 8192);
                put32(in + 88, form->entries);
                status = send(&devx, 0x400, 0, 272, 16, &forced);
                forced_number = be32(out + 8) & 0xffffff;
                check(status == REALMLX5_DEVX_OK && forced && forced_number, "queue_forced_onto_memory");
                printf("DEVX_CHECK_NOTE forced status=%u firmware=0x%x syndrome=0x%x\n", status, out[0], be32(out + 4));
                in[18] = 0; // a key over raw addresses: never
                status = send(&devx, 0x200, 0, 272, 16, &forced);
                check(status == REALMLX5_DEVX_REFUSED, "raw_address_key_refused");
            }
            // Left for the close to clean up: the queue, three memory ranges, the page.
        }
    }

    // The port as the driver reads it now.
    {
        struct realmlx5_devx_port port;
        uint32_t port_status = 99;
        const kern_return_t port_result = realmlx5_devx_port(&devx, &port_status, &port);
        printf("DEVX_CHECK_NOTE port transport=0x%x status=%u mtu=%u rate_mbps=%u carrier=%u active=%u pause=%u "
               "address_set=%d\n",
               port_result, port_status, port.mtu, port.rate_mbps, port.carrier, port.active, port.pause,
               (port.mac[0] | port.mac[1] | port.mac[2] | port.mac[3] | port.mac[4] | port.mac[5]) != 0);
        check(!port_result && port_status == REALMLX5_DEVX_OK && port.mtu >= 1280 &&
                  (port.mac[0] | port.mac[3] | port.mac[5]) && (!port.carrier || port.rate_mbps),
              "port_described");
    }
    // Its counters: they only go up, and something has been sent and received.
    {
        struct realmlx5_devx_port_counters first, second;
        uint32_t first_status = 99, second_status = 99;
        const kern_return_t one = realmlx5_devx_port_counters(&devx, &first_status, &first);
        const kern_return_t two = realmlx5_devx_port_counters(&devx, &second_status, &second);
        printf("DEVX_CHECK_NOTE counters transport=0x%x status=%u sent=%llu received=%llu bytes_sent=%llu "
               "bytes_received=%llu "
               "checksum_errors=%llu pause_sent=%llu pause_received=%llu\n",
               one, first_status, (unsigned long long)first.frames_sent, (unsigned long long)first.frames_received,
               (unsigned long long)first.bytes_sent, (unsigned long long)first.bytes_received,
               (unsigned long long)first.checksum_errors, (unsigned long long)first.pause_sent,
               (unsigned long long)first.pause_received);
        check(!one && !two && first_status == REALMLX5_DEVX_OK && second_status == REALMLX5_DEVX_OK &&
                  first.frames_sent && first.bytes_sent > first.frames_sent &&
                  second.frames_sent >= first.frames_sent && second.bytes_received >= first.bytes_received,
              "port_counters_read");
    }
    // The device clock moves, at about the rate the device states.
    {
        uint64_t first = 0, second = 0;
        uint32_t first_status = 99, second_status = 99;
        static uint8_t caps[4112];
        uint8_t ask[16] = {0x01, 0x00, 0, 0, 0, 0, 0, 1};
        uint32_t cap_status = 99, none = 0;
        realmlx5_devx_command(&devx, ask, 16, caps, sizeof(caps), &cap_status, &none);
        const uint32_t stated_khz = ((uint32_t)caps[16 + CLOCK_KHZ_AT] << 24) |
                                    ((uint32_t)caps[16 + CLOCK_KHZ_AT + 1] << 16) |
                                    ((uint32_t)caps[16 + CLOCK_KHZ_AT + 2] << 8) | caps[16 + CLOCK_KHZ_AT + 3];
        realmlx5_devx_clock(&devx, &first_status, &first);
        usleep(200000);
        realmlx5_devx_clock(&devx, &second_status, &second);
        const double measured_khz = (double)(second - first) / 200.0;
        printf("DEVX_CHECK_NOTE clock status=%u ticks=%llu then %llu, about %.0f kHz measured, %u kHz stated\n",
               first_status, (unsigned long long)first, (unsigned long long)second, measured_khz, stated_khz);
        check(first_status == REALMLX5_DEVX_OK && second_status == REALMLX5_DEVX_OK && second > first &&
                  (!stated_khz || (measured_khz > 0.8 * stated_khz && measured_khz < 1.5 * stated_khz)),
              "device_clock_runs");
    }
    // Pause frames: asking for what the port already has changes nothing
    // for anyone and shows the call reaches the device.
    {
        struct realmlx5_devx_port before, after;
        uint32_t read_status = 99, set_status = 99;
        realmlx5_devx_port(&devx, &read_status, &before);
        if (read_status == REALMLX5_DEVX_OK && before.pause) {
            const kern_return_t set = realmlx5_devx_pause(&devx, 1, 1, &set_status);
            realmlx5_devx_port(&devx, &read_status, &after);
            printf("DEVX_CHECK_NOTE pause transport=0x%x status=%u before=%u after=%u\n", set, set_status, before.pause,
                   after.pause);
            check(!set && set_status == REALMLX5_DEVX_OK && read_status == REALMLX5_DEVX_OK && after.pause == 1,
                  "pause_set");
        } else
            printf("DEVX_CHECK_NOTE pause is not agreed on this port (status %u); not changed\n", read_status);
    }
    // A send rate limit: an entry of the device's table, given back.
    {
        uint8_t rate[48];
        uint32_t rate_status = 99, index = 0, other = 0, removed = 99, twice = 99;
        memset(rate, 0, sizeof(rate));
        rate[2] = 0x27;
        rate[3] = 0x10; // 10,000 kbit/s
        const kern_return_t added = realmlx5_devx_rate_add(&devx, rate, &rate_status, &index);
        printf("DEVX_CHECK_NOTE rate transport=0x%x status=%u index=%u\n", added, rate_status, index);
        if (!added && rate_status == REALMLX5_DEVX_REFUSED)
            printf("DEVX_CHECK_NOTE this device offers no send rate limiting\n");
        else {
            check(!added && rate_status == REALMLX5_DEVX_OK && index, "rate_limit_added");
            realmlx5_devx_rate_add(&devx, rate, &rate_status, &other);
            check(rate_status == REALMLX5_DEVX_OK && other && other != index, "second_rate_has_its_own_entry");
            realmlx5_devx_rate_remove(&devx, index, &removed);
            realmlx5_devx_rate_remove(&devx, index, &twice);
            check(removed == REALMLX5_DEVX_OK && twice == REALMLX5_DEVX_UNKNOWN, "rate_limit_removed_once");
            // The other one is left for the close to give back.
        }
    }
    // Destroy by handle, once.
    uint32_t destroyed = 99, again = 99, never = 99;
    realmlx5_devx_destroy(&devx, transport, &destroyed);
    realmlx5_devx_destroy(&devx, transport, &again);
    realmlx5_devx_destroy(&devx, 4000, &never);
    check(destroyed == REALMLX5_DEVX_OK && again == REALMLX5_DEVX_UNKNOWN && never == REALMLX5_DEVX_UNKNOWN,
          "destroy_by_handle");

    // A second channel is a second owner with handles of its own.
    opened = realmlx5_devx_open(argv[1], &second);
    check(opened == 0, "second_channel_opened");
    if (!opened) {
        uint32_t other = 0;
        status = send(&second, 0x800, 0, 16, 16, &other);
        check(status == REALMLX5_DEVX_OK && other == 1, "second_channel_creates");
        long counted = -1;
        for (int tries = 0; tries < 30 && counted != 2; ++tries) { // the registry is refreshed about once a second
            counted = registry_number(argv[1], "RealMLX5UserChannels");
            if (counted != 2) usleep(200000);
        }
        check(counted == 2, "two_channels_counted");
        realmlx5_devx_close(&second);
    }
    // A third connection joins the first one's context: same handles, one
    // channel, and the context outlives the first connection's close.
    struct realmlx5_devx third;
    uint64_t name = 0;
    uint32_t shared = 99, attached = 99, self = 99;
    const int joined = !realmlx5_devx_open(argv[1], &third);
    check(joined, "third_connection_opened");
    if (joined) {
        realmlx5_devx_share(&devx, &shared, &name);
        realmlx5_devx_attach(&devx, name, &self);
        realmlx5_devx_attach(&third, name, &attached);
        check(shared == REALMLX5_DEVX_OK && name && self == REALMLX5_DEVX_REFUSED && attached == REALMLX5_DEVX_OK,
              "attached_by_name");
        uint32_t theirs = 0;
        status = send(&third, 0x800, 0, 16, 16, &theirs);
        check(status == REALMLX5_DEVX_OK && theirs > 1, "attached_connection_shares_handles");
        uint32_t gone = 99;
        realmlx5_devx_destroy(&devx, theirs, &gone);
        check(gone == REALMLX5_DEVX_OK, "first_destroys_what_the_other_made");
        long counted = -1;
        for (int tries = 0; tries < 30 && counted != 1; ++tries) {
            counted = registry_number(argv[1], "RealMLX5UserChannels");
            if (counted != 1) usleep(200000);
        }
        check(counted == 1, "one_channel_for_both");
    }
    // The first still holds a protection domain and a queue counter: closing must remove them.
    realmlx5_devx_close(&devx);
    if (joined) {
        uint32_t later = 0;
        status = send(&third, 0x800, 0, 16, 16, &later);
        check(status == REALMLX5_DEVX_OK && later, "context_outlives_first_close");
        realmlx5_devx_close(&third);
    }
    long open_now = -1, held = -1;
    for (int tries = 0; tries < 30; ++tries) { // the registry is refreshed about once a second
        open_now = registry_number(argv[1], "RealMLX5UserChannels");
        held = registry_number(argv[1], "RealMLX5UserChannelsHeld");
        if (!open_now && !held) break;
        usleep(200000);
    }
    check(open_now == 0 && held == 0, "closed_and_cleaned");
    check(registry_number(argv[1], "RealMLX5Quarantined") <= 0, "not_quarantined");
    free(block); // only now: the driver has let go of it
    printf("DEVX_CHECK failures=%u passes=%u\n", failures, passes);
    return failures ? 1 : 0;
}
