/* SPDX-License-Identifier: Apache-2.0 */
// Sends Ethernet frames from a process's own send queue on a realmlx5 port,
// through the command channel (driver/abi/realmlx5_devx.h) and nothing else.
// Run as root: devx-frame en15 [count]
//              devx-frame en14 receive [seconds]
//              devx-frame en14 receive-address [seconds]   (the address, any type)
//              devx-frame en14 receive-rest [seconds]      (whatever no other rule takes)
//              devx-frame en14 receive-pool [seconds]      (buffers from a receive memory pool)
//              devx-frame en14 receive-match [seconds]     (rules matching on protocol and port)
//              devx-frame en14 receive-spread [seconds]    (four queues, flows spread by hash)
//              devx-frame en15 receive-claim [seconds]     (the whole port: macOS receives nothing meanwhile)
//              devx-frame en15 paced                       (a send queue held to a rate)
//
// "receive" is the other half: a receive queue, its buffers and its
// completion queue in this process's memory, and a steering rule that sends
// one multicast group's IPv4 frames (239.1.2.3, a group the Mac itself has
// not joined) to it. It prints what arrives until the time is up.
//
// Everything the queue needs is this process's: a completion queue, a send
// queue and their doorbell records in one block of its memory that the
// driver registered, and a doorbell page mapped into it. The frames carry
// the port's own address as source, an address nobody has as destination,
// and the IEEE local-experimental type, so whatever is on the other end
// drops them. Success is the hardware's completion for each frame.
#include "realmlx5_devx.h"
#include <sys/types.h>
#include <sys/socket.h>
#include <ifaddrs.h>
#include <net/if_dl.h>
#include <stdio.h>
#include <time.h>
#include <stdlib.h>
#include <unistd.h>

static unsigned failures, passes;
static void check(int ok, const char *name) {
    printf("DEVX_FRAME %s=%s\n", name, ok ? "PASS" : "FAIL");
    if (ok)
        ++passes;
    else
        ++failures;
}
static uint32_t be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}
static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}
static void put24(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 16);
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)v;
}
static uint8_t in[512], out[272];
// One command; the reply's object number (bytes 8-11, low 24 bits) on success.
static uint32_t issue(struct realmlx5_devx *devx, const char *what, uint16_t opcode, size_t in_bytes, uint32_t *handle,
                      uint32_t *number) {
    uint32_t status = 99, none = 0;
    in[0] = (uint8_t)(opcode >> 8);
    in[1] = (uint8_t)opcode;
    memset(out, 0, sizeof(out));
    const kern_return_t result = realmlx5_devx_command(devx, in, in_bytes, out, 16, &status, handle ? handle : &none);
    if (number) *number = status == REALMLX5_DEVX_OK ? be32(out + 8) & 0xffffff : 0;
    printf("DEVX_FRAME_NOTE %s status=%u number=0x%x transport=0x%x firmware=0x%x syndrome=0x%x\n", what, status,
           be32(out + 8) & 0xffffff, result, status == REALMLX5_DEVX_OK ? 0 : out[0],
           status == REALMLX5_DEVX_OK ? 0 : be32(out + 4));
    memset(in, 0, sizeof(in));
    return status;
}
static int port_address(const char *name, uint8_t mac[6]) {
    struct ifaddrs *list = NULL;
    int found = 0;
    if (getifaddrs(&list)) return 0;
    for (struct ifaddrs *i = list; i; i = i->ifa_next) {
        if (!i->ifa_addr || i->ifa_addr->sa_family != AF_LINK || strcmp(i->ifa_name, name)) continue;
        const struct sockaddr_dl *link = (const struct sockaddr_dl *)(const void *)i->ifa_addr;
        if (link->sdl_alen == 6) {
            memcpy(mac, LLADDR(link), 6);
            found = 1;
        }
    }
    freeifaddrs(list);
    return found;
}

// The block: completion entries, the two doorbell records, the send queue.
enum {
    entries_at = 0,
    cq_record_at = 4096,
    sq_record_at = 4160,
    queue_at = 8192,
    block_bytes = 32768,
    log_entries = 6,
    log_slots = 6,
    frame_bytes = 60
};

// The receive block: 16 receive requests, their record, 64 completion
// entries, their record, then 16 buffers of 2048 bytes.
enum {
    rq_at = 0,
    rq_record_at = 4096,
    rx_entries_at = 8192,
    rx_cq_record_at = 12288,
    buffers_at = 16384,
    rx_block_bytes = 65536,
    log_requests = 4,
    buffer_bytes = 2048
};
// kind 0: one address and type; 1: one address, any type; 2: whatever no
// other rule took; 3: the address goes to rules with a match of their own,
// and only UDP to port 9999 is asked for; 4: the whole port is taken from
// macOS, and one rule that matches anything takes every frame.
// pool: the receive queue takes its buffers from a receive memory pool, the
// object several queues can share.
static int receive(const char *interface, unsigned seconds, int kind, int pool) {
    struct realmlx5_devx devx;
    const kern_return_t opened = realmlx5_devx_open(interface, &devx);
    if (opened == kIOReturnNotPrivileged) {
        printf("DEVX_FRAME refused_without_root=PASS\n");
        return 77;
    }
    check(opened == KERN_SUCCESS, "opened");
    if (opened) return 1;
    uint8_t *block = NULL;
    if (posix_memalign((void **)&block, 16384, rx_block_bytes)) block = NULL;
    check(block != NULL, "memory_allocated");
    if (!block) return 1;
    memset(block, 0, rx_block_bytes);
    for (unsigned i = 0; i < 64; ++i)
        block[rx_entries_at + i * 64 + 63] = 0xf1;
    uint32_t status = 99, memory = 0, memory_id = 0, shape[3] = {0, 0, 0};
    realmlx5_devx_memory_add_pages(&devx, block, rx_block_bytes, 1, 12, &status, &memory, &memory_id, shape);
    check(status == REALMLX5_DEVX_OK && memory_id && shape[0] == 12, "memory_registered");

    uint32_t pd = 0, td = 0, uar = 0, page = 0, eq = 0, cqn = 0, key_index = 0, rqn = 0, tirn = 0, handle = 0, tir = 0;
    issue(&devx, "protection_domain", 0x800, 16, &handle, &pd);
    issue(&devx, "transport_domain", 0x816, 16, &handle, &td);
    issue(&devx, "doorbell_page", 0x802, 16, &page, &uar);
    realmlx5_devx_event_queue(&devx, &status, &eq);
    check(pd && td && uar && eq, "domain_page_and_event_queue");

    // A key for the block, so receive requests can name buffers in it by
    // this process's own addresses: 16 pages of 4 KiB, read and write.
    in[12] = 0x80; // translation comes from registered memory
    uint8_t *mkc = in + 16;
    mkc[2] = 0x0c | 0x01; // local read, local write; page-table mode
    put24(mkc + 4, 0xffffff);
    mkc[7] = (uint8_t)memory_id;
    put24(mkc + 13, pd);
    put32(mkc + 16, (uint32_t)((uint64_t)(uintptr_t)block >> 32));
    put32(mkc + 20, (uint32_t)(uintptr_t)block);
    put32(mkc + 28, rx_block_bytes);
    put32(mkc + 52, rx_block_bytes / 4096 / 2); // 8-byte entries counted in 16-byte units
    mkc[59] = 12;
    put32(in + 96, rx_block_bytes / 4096 / 2);
    put32(in + 100, memory_id);
    check(issue(&devx, "memory_key", 0x200, 272, &handle, &key_index) == REALMLX5_DEVX_OK, "memory_key_created");
    const uint32_t key = (key_index << 8) | (uint8_t)memory_id;

    in[16] = 0x02;
    put32(in + 20, memory_id);
    put32(in + 28, (6u << 24) | uar);
    in[39] = (uint8_t)eq;
    put32(in + 76, rx_cq_record_at);
    put32(in + 84, rx_entries_at);
    put32(in + 88, memory_id);
    in[92] = 0x80;
    check(issue(&devx, "completion_queue", 0x400, 272, &handle, &cqn) == REALMLX5_DEVX_OK && cqn,
          "completion_queue_created");

    uint8_t *rqc = in + 32, *wq = in + 80;
    uint32_t pool_handle = 0, pool_number = 0;
    if (!pool) {
        rqc[0] = 0x10; // leave VLAN tags in the frame
        rqc[1] = 0x04; // flush in error
        put24(rqc + 9, cqn);
    } else {
        rqc[1] = 0x10; // the pool: ready
        rqc[4] = 0x80; // plain cyclic receive requests
    }
    wq[0] = 0x12; // cyclic, padded to the end of the buffer
    put24(wq + 9, pd);
    put32(wq + 20, rq_record_at);
    wq[33] = 4; // 16-byte requests
    wq[35] = log_requests;
    wq[36] = 0xc0;
    put32(wq + 40, memory_id);
    put32(wq + 44, memory_id);
    put32(wq + 52, rq_at);
    uint32_t rq_handle = 0;
    if (pool) {
        check(issue(&devx, "receive_pool", 0x90c, 272, &pool_handle, &pool_number) == REALMLX5_DEVX_OK && pool_number,
              "receive_pool_created");
        // A pool-fed queue exists only where the device says so (general
        // capabilities, mem_rq_rmp); firmware 16.28.2006 on a ConnectX-5 Ex
        // does not, and refuses the queue with 0x3, 0x71ce3f.
        static uint8_t caps[4112];
        uint8_t ask[16] = {0x01, 0x00, 0, 0, 0, 0, 0, 1};
        uint32_t cap_status = 99, none = 0;
        realmlx5_devx_command(&devx, ask, 16, caps, sizeof(caps), &cap_status, &none);
        const int offered = cap_status == REALMLX5_DEVX_OK && ((caps[16 + 112] >> 5) & 1);
        printf("DEVX_FRAME_NOTE capabilities status=%u cyclic_receive=%u pool_fed_queue=%d\n", cap_status,
               caps[16 + 112] >> 7, offered);
        rqc[0] = 0x11; // VLAN tags left in; buffers from a pool; no flush in error
        put24(rqc + 9, cqn);
        put24(rqc + 17, pool_number);
        const uint32_t made = issue(&devx, "pool_fed_queue", 0x908, 272, &rq_handle, &rqn);
        if (!offered) {
            check(made == REALMLX5_DEVX_FIRMWARE && !rqn, "pool_fed_queue_refused_where_not_offered");
            printf("DEVX_FRAME_NOTE this device offers no pool-fed receive queues\n");
            realmlx5_devx_close(&devx);
            printf("DEVX_FRAME failures=%u passes=%u\n", failures, passes);
            return failures ? 1 : 0;
        }
        check(rqn != 0, "receive_queue_created");
    } else
        check(issue(&devx, "receive_queue", 0x908, 272, &rq_handle, &rqn) == REALMLX5_DEVX_OK && rqn,
              "receive_queue_created");
    put24(in + 9, rqn);
    in[33] = 0x10;
    check(issue(&devx, "receive_queue_ready", 0x909, 272, NULL, NULL) == REALMLX5_DEVX_OK, "receive_queue_ready");

    // Every buffer offered, then the record says so.
    const unsigned requests = 1u << log_requests;
    for (unsigned i = 0; i < requests; ++i) {
        uint8_t *request = block + rq_at + i * 16;
        const uint64_t where = (uint64_t)(uintptr_t)(block + buffers_at + i * buffer_bytes);
        put32(request, buffer_bytes);
        put32(request + 4, key);
        put32(request + 8, (uint32_t)(where >> 32));
        put32(request + 12, (uint32_t)where);
    }
    uint32_t offered = requests;
    put32(block + rq_record_at, offered & 0xffff);
    __sync_synchronize();

    // The receive interface: this one queue, directly.
    put24(in + 32 + 29, rqn);
    put24(in + 32 + 37, td);
    check(issue(&devx, "receive_interface", 0x900, 272, &tir, &tirn) == REALMLX5_DEVX_OK && tir,
          "receive_interface_created");
    const uint8_t group[6] = {0x01, 0x00, 0x5e, 0x01, 0x02, 0x03};
    uint32_t flow = 0;
    const uint8_t nobody[6] = {0};
    const uint8_t *target = kind == 2 ? nobody : group;
    const uint16_t type = kind ? 0 : 0x0800;
    uint8_t mac[6];
    uint32_t taken = 99, none = 0, everything = 0;
    int claimed = 0;
    if (kind == 4) {
        // A rule that matches anything, then the port.
        uint8_t zero[64];
        uint32_t rule_status = 99, claim_status = 99, again = 99;
        memset(zero, 0, sizeof(zero));
        realmlx5_devx_match_add(&devx, tir, zero, zero, &rule_status, &everything);
        check(rule_status == REALMLX5_DEVX_OK && everything, "rule_for_everything_added");
        const kern_return_t result = realmlx5_devx_claim(&devx, &claim_status);
        printf("DEVX_FRAME_NOTE claim transport=0x%x status=%u\n", result, claim_status);
        claimed = !result && claim_status == REALMLX5_DEVX_OK;
        check(claimed, "port_claimed");
        realmlx5_devx_claim(&devx, &again);
        check(again == REALMLX5_DEVX_OK, "claimed_twice_is_once");
        struct realmlx5_devx other;
        uint32_t theirs = 99;
        if (realmlx5_devx_open(interface, &other) == KERN_SUCCESS) {
            realmlx5_devx_claim(&other, &theirs);
            check(theirs == REALMLX5_DEVX_REFUSED, "second_claim_refused");
            realmlx5_devx_close(&other);
        }
    } else {
        const kern_return_t steered = realmlx5_devx_flow_add(&devx, kind == 3 ? 0 : tir, target, type, &status, &flow);
        printf("DEVX_FRAME_NOTE steering transport=0x%x status=%u flow=%u\n", steered, status, flow);
        check(!steered && status == REALMLX5_DEVX_OK && flow, "steering_rule_added");
    }
    // The port's own traffic is not a process's to take.
    if (kind != 4 && port_address(interface, mac)) {
        realmlx5_devx_flow_add(&devx, tir, mac, 0x0800, &taken, &none);
        check(taken == REALMLX5_DEVX_REFUSED && !none, "port_traffic_refused");
    }
    if (kind && kind != 4) {
        // One rule per address, and one catch-all per port.
        taken = 99;
        none = 0;
        realmlx5_devx_flow_add(&devx, tir, target, 0, &taken, &none);
        check(taken == REALMLX5_DEVX_REFUSED && !none, "second_rule_refused");
    }

    unsigned frames = 0, errors = 0;
    uint32_t consumer = 0;
    uint32_t wrong_rule = 0, right_rule = 0;
    if (flow && kind == 3) {
        // IPv4, UDP, destination port: first a port nobody sends to.
        uint8_t mask[64], value[64];
        uint32_t rule_status = 99;
        memset(mask, 0, sizeof(mask));
        memset(value, 0, sizeof(value));
        mask[6] = mask[7] = 0xff;
        value[6] = 0x08;
        mask[16] = 0xff;
        value[16] = 17;
        mask[30] = mask[31] = 0xff;
        value[30] = 9998 >> 8;
        value[31] = 9998 & 0xff;
        realmlx5_devx_match_add(&devx, tir, mask, value, &rule_status, &wrong_rule);
        printf("DEVX_FRAME_NOTE match rule for port 9998 status=%u flow=%u\n", rule_status, wrong_rule);
        check(rule_status == REALMLX5_DEVX_OK && wrong_rule, "match_rule_added");
        fflush(stdout);
        usleep(3000000);
        const uint8_t *first = block + rx_entries_at;
        check((first[63] >> 4) == 0xf, "other_port_not_delivered");
        value[30] = 9999 >> 8;
        value[31] = 9999 & 0xff;
        realmlx5_devx_match_add(&devx, tir, mask, value, &rule_status, &right_rule);
        check(rule_status == REALMLX5_DEVX_OK && right_rule && right_rule != wrong_rule, "second_match_rule_added");
        value[0] = 1; // outside the mask
        uint32_t bad = 0;
        realmlx5_devx_match_add(&devx, tir, mask, value, &rule_status, &bad);
        check(rule_status == REALMLX5_DEVX_REFUSED && !bad, "value_outside_mask_refused");
    }
    unsigned to_port = 0;
    const int have_mac = port_address(interface, mac);
    if (flow || claimed) {
        printf("DEVX_FRAME_NOTE waiting up to %u s for %s\n", seconds,
               kind == 4   ? "any frame the port receives"
               : kind == 2 ? "frames no other rule takes"
                           : "frames to 239.1.2.3");
        fflush(stdout);
        for (unsigned tick = 0; tick < seconds * 1000 && frames < 5; ++tick) {
            const uint8_t *entry = block + rx_entries_at + (consumer & 63) * 64;
            if ((entry[63] >> 4) == 0xf || (entry[63] & 1) != ((consumer >> 6) & 1)) {
                usleep(1000);
                continue;
            }
            const unsigned index = ((entry[60] << 8) | entry[61]) & (requests - 1);
            const uint32_t bytes = be32(entry + 44);
            const uint8_t *frame = block + buffers_at + index * buffer_bytes;
            if ((entry[63] >> 4) != 2) {
                ++errors;
                printf("DEVX_FRAME_NOTE receive completion opcode 0x%x syndrome 0x%x vendor 0x%x\n", entry[63] >> 4,
                       entry[55], entry[54]);
            } else {
                ++frames;
                if (have_mac && !memcmp(frame, mac, 6)) ++to_port;
                char text[33];
                unsigned n = 0;
                for (unsigned i = 42; i < bytes && i < 2048 && n < 32; ++i)
                    text[n++] = frame[i] >= 32 && frame[i] < 127 ? (char)frame[i] : '.';
                text[n] = 0;
                printf("DEVX_FRAME_NOTE frame %u: %u bytes to %02x:%02x:%02x:%02x:%02x:%02x type 0x%02x%02x from "
                       "%u.%u.%u.%u to %u.%u.%u.%u \"%s\"\n",
                       frames, bytes, frame[0], frame[1], frame[2], frame[3], frame[4], frame[5], frame[12], frame[13],
                       frame[26], frame[27], frame[28], frame[29], frame[30], frame[31], frame[32], frame[33], text);
            }
            ++consumer;
            put32(block + rx_cq_record_at, consumer & 0xffffff);
            // The same buffer goes back for the next frame.
            ++offered;
            put32(block + rq_record_at, offered & 0xffff);
            __sync_synchronize();
            if (errors) break;
        }
    }
    printf("DEVX_FRAME_NOTE frames=%u errors=%u\n", frames, errors);
    check(frames > 0 && !errors, "frames_received");
    if (kind == 4) {
        // Frames to the port's own address: macOS's, until the claim.
        printf("DEVX_FRAME_NOTE %u of them to the port's own address\n", to_port);
        check(to_port > 0, "port_traffic_delivered");
        uint32_t released = 99, twice = 99;
        realmlx5_devx_release(&devx, &released);
        realmlx5_devx_release(&devx, &twice);
        check(released == REALMLX5_DEVX_OK && twice == REALMLX5_DEVX_UNKNOWN, "port_released_once");
        // Claimed again and left so: the close gives the port back.
        realmlx5_devx_claim(&devx, &released);
        check(released == REALMLX5_DEVX_OK, "port_claimed_again");
    }
    if (wrong_rule) {
        uint32_t gone = 99, twice = 99;
        realmlx5_devx_match_remove(&devx, wrong_rule, &gone);
        realmlx5_devx_match_remove(&devx, wrong_rule, &twice);
        check(gone == REALMLX5_DEVX_OK && twice == REALMLX5_DEVX_UNKNOWN, "match_rule_removed_once");
        // The other one is left for the close to remove.
    }
    if (flow) {
        realmlx5_devx_flow_remove(&devx, flow, &status);
        check(status == REALMLX5_DEVX_OK, "steering_rule_removed");
        realmlx5_devx_flow_remove(&devx, flow, &status);
        check(status == REALMLX5_DEVX_UNKNOWN, "rule_removed_once");
    }
    realmlx5_devx_close(&devx);
    printf("DEVX_FRAME failures=%u passes=%u\n", failures, passes);
    return failures ? 1 : 0;
}

// Four receive queues behind one hashing receive interface: UDP flows that
// differ in source port must land on more than one queue, and every frame
// of one flow on the same queue.
static int receive_spread(const char *interface, unsigned seconds) {
    // Twice the usual block: each queue has a completion queue of its own
    // (a completion does not say which receive queue it is for).
    enum { queues = 4, per_queue = 4, spread_bytes = 2 * rx_block_bytes };
    const uint32_t cq_at[queues] = {rx_entries_at, 65536, 69632, 73728};
    struct realmlx5_devx devx;
    const kern_return_t opened = realmlx5_devx_open(interface, &devx);
    if (opened == kIOReturnNotPrivileged) {
        printf("DEVX_FRAME refused_without_root=PASS\n");
        return 77;
    }
    check(opened == KERN_SUCCESS, "opened");
    if (opened) return 1;
    uint8_t *block = NULL;
    if (posix_memalign((void **)&block, 16384, spread_bytes)) block = NULL;
    check(block != NULL, "memory_allocated");
    if (!block) return 1;
    memset(block, 0, spread_bytes);
    for (unsigned q = 0; q < queues; ++q)
        for (unsigned i = 0; i < 64; ++i)
            block[cq_at[q] + i * 64 + 63] = 0xf1;
    uint32_t status = 99, memory = 0, memory_id = 0, shape[3] = {0, 0, 0};
    realmlx5_devx_memory_add_pages(&devx, block, spread_bytes, 1, 12, &status, &memory, &memory_id, shape);
    check(status == REALMLX5_DEVX_OK && memory_id && shape[0] == 12, "memory_registered");
    uint32_t pd = 0, td = 0, uar = 0, page = 0, eq = 0, cqn = 0, key_index = 0, handle = 0, tir = 0, tirn = 0,
             table = 0, tablen = 0;
    issue(&devx, "protection_domain", 0x800, 16, &handle, &pd);
    issue(&devx, "transport_domain", 0x816, 16, &handle, &td);
    issue(&devx, "doorbell_page", 0x802, 16, &page, &uar);
    realmlx5_devx_event_queue(&devx, &status, &eq);
    check(pd && td && uar && eq, "domain_page_and_event_queue");
    in[12] = 0x80;
    uint8_t *mkc = in + 16;
    mkc[2] = 0x0c | 0x01;
    put24(mkc + 4, 0xffffff);
    mkc[7] = (uint8_t)memory_id;
    put24(mkc + 13, pd);
    put32(mkc + 16, (uint32_t)((uint64_t)(uintptr_t)block >> 32));
    put32(mkc + 20, (uint32_t)(uintptr_t)block);
    put32(mkc + 28, spread_bytes);
    put32(mkc + 52, spread_bytes / 4096 / 2);
    mkc[59] = 12;
    put32(in + 96, spread_bytes / 4096 / 2);
    put32(in + 100, memory_id);
    check(issue(&devx, "memory_key", 0x200, 272, &handle, &key_index) == REALMLX5_DEVX_OK, "memory_key_created");
    const uint32_t key = (key_index << 8) | (uint8_t)memory_id;
    uint32_t cqns[queues] = {0};
    unsigned cqs = 0;
    for (unsigned q = 0; q < queues; ++q) {
        in[16] = 0x02;
        put32(in + 20, memory_id);
        put32(in + 28, (6u << 24) | uar);
        in[39] = (uint8_t)eq;
        put32(in + 76, rx_cq_record_at + q * 64);
        put32(in + 84, cq_at[q]);
        put32(in + 88, memory_id);
        in[92] = 0x80;
        if (issue(&devx, "completion_queue", 0x400, 272, &handle, &cqns[q]) == REALMLX5_DEVX_OK && cqns[q]) ++cqs;
    }
    cqn = cqns[0];
    check(cqs == queues && cqn, "four_completion_queues_created");

    // Four queues of four requests each, all completing into the one queue.
    // Each queue's requests on a page of its own: the first page, then the
    // three the 16 buffers leave free at the end of the block.
    const uint32_t queue_at_[queues] = {rq_at, 49152, 53248, 57344};
    uint32_t rqn[queues] = {0}, offered[queues] = {0};
    unsigned made = 0;
    for (unsigned q = 0; q < queues; ++q) {
        uint8_t *rqc = in + 32, *wq = in + 80;
        rqc[0] = 0x10;
        rqc[1] = 0x04;
        put24(rqc + 9, cqns[q]);
        wq[0] = 0x12;
        put24(wq + 9, pd);
        put32(wq + 20, rq_record_at + q * 64);
        wq[33] = 4;
        wq[35] = 2;
        wq[36] = 0xc0;
        put32(wq + 40, memory_id);
        put32(wq + 44, memory_id);
        put32(wq + 52, queue_at_[q]);
        if (issue(&devx, "receive_queue", 0x908, 272, &handle, &rqn[q]) != REALMLX5_DEVX_OK || !rqn[q]) break;
        put24(in + 9, rqn[q]);
        in[33] = 0x10;
        if (issue(&devx, "receive_queue_ready", 0x909, 272, NULL, NULL) != REALMLX5_DEVX_OK) break;
        for (unsigned i = 0; i < per_queue; ++i) {
            uint8_t *request = block + queue_at_[q] + i * 16;
            const uint64_t where = (uint64_t)(uintptr_t)(block + buffers_at + (q * per_queue + i) * buffer_bytes);
            put32(request, buffer_bytes);
            put32(request + 4, key);
            put32(request + 8, (uint32_t)(where >> 32));
            put32(request + 12, (uint32_t)where);
        }
        offered[q] = per_queue;
        put32(block + rq_record_at + q * 64, offered[q]);
        ++made;
    }
    __sync_synchronize();
    check(made == queues, "four_receive_queues_ready");

    // The table that lists them, and the interface that hashes into it:
    // IPv4 addresses and UDP ports, Toeplitz.
    uint8_t *rqtc = in + 32;
    rqtc[23] = queues;
    rqtc[27] = queues;
    for (unsigned q = 0; q < queues; ++q)
        put24(in + 272 + q * 4 + 1, rqn[q]);
    check(issue(&devx, "queue_table", 0x916, 272 + queues * 4, &table, &tablen) == REALMLX5_DEVX_OK && table,
          "queue_table_created");
    uint8_t *tirc = in + 32;
    tirc[4] = 0x10; // through a table
    put24(tirc + 33, tablen);
    tirc[36] = 0x20; // Toeplitz
    put24(tirc + 37, td);
    for (unsigned i = 0; i < 40; ++i)
        tirc[40 + i] = (uint8_t)(0x6d + i * 37);
    tirc[80] = 0x40;
    tirc[83] = 0x0f; // IPv4, UDP; both addresses, both ports
    check(issue(&devx, "hashing_interface", 0x900, 272, &tir, &tirn) == REALMLX5_DEVX_OK && tir,
          "hashing_interface_created");

    const uint8_t group[6] = {0x01, 0x00, 0x5e, 0x01, 0x02, 0x03};
    uint32_t flow = 0, rule = 0, rule_status = 99;
    realmlx5_devx_flow_add(&devx, 0, group, 0, &status, &flow);
    uint8_t mask[64], value[64];
    memset(mask, 0, sizeof(mask));
    memset(value, 0, sizeof(value));
    mask[6] = mask[7] = 0xff;
    value[6] = 0x08;
    mask[16] = 0xff;
    value[16] = 17;
    realmlx5_devx_match_add(&devx, tir, mask, value, &rule_status, &rule);
    check(status == REALMLX5_DEVX_OK && flow && rule_status == REALMLX5_DEVX_OK && rule, "rules_added");

    // Which queue each source port's frames arrive on.
    unsigned frames = 0, errors = 0, moved = 0, per[queues] = {0};
    uint32_t consumer[queues] = {0};
    struct {
        uint16_t port;
        uint8_t queue;
    } seen[64];
    unsigned flows = 0;
    if (flow && rule) {
        printf("DEVX_FRAME_NOTE waiting up to %u s for UDP flows to 239.1.2.3\n", seconds);
        fflush(stdout);
        for (unsigned tick = 0; tick < seconds * 1000 && frames < 200 && !errors; ++tick) {
            unsigned got = 0;
            for (unsigned q = 0; q < queues; ++q) {
                const uint8_t *entry = block + cq_at[q] + (consumer[q] & 63) * 64;
                if ((entry[63] >> 4) == 0xf || (entry[63] & 1) != ((consumer[q] >> 6) & 1)) continue;
                ++got;
                if ((entry[63] >> 4) != 2)
                    ++errors;
                else {
                    const unsigned index = ((entry[60] << 8) | entry[61]) & (per_queue - 1);
                    const uint8_t *frame = block + buffers_at + (q * per_queue + index) * buffer_bytes;
                    const uint16_t port = (uint16_t)((frame[34] << 8) | frame[35]);
                    unsigned f = 0;
                    while (f < flows && seen[f].port != port)
                        ++f;
                    if (f == flows && flows < 64) {
                        seen[flows].port = port;
                        seen[flows].queue = (uint8_t)q;
                        ++flows;
                    } else if (f < flows && seen[f].queue != q)
                        ++moved;
                    ++frames;
                    ++per[q];
                    ++offered[q];
                    put32(block + rq_record_at + q * 64, offered[q] & 0xffff);
                }
                ++consumer[q];
                put32(block + rx_cq_record_at + q * 64, consumer[q] & 0xffffff);
                __sync_synchronize();
            }
            if (!got) usleep(1000);
        }
    }
    for (unsigned f = 0; f < flows; ++f)
        printf("DEVX_FRAME_NOTE source port %u on queue %u\n", seen[f].port, seen[f].queue);
    unsigned used = 0;
    for (unsigned q = 0; q < queues; ++q)
        used += per[q] != 0;
    printf("DEVX_FRAME_NOTE frames=%u flows=%u per_queue=%u,%u,%u,%u errors=%u moved=%u\n", frames, flows, per[0],
           per[1], per[2], per[3], errors, moved);
    check(frames >= 50 && !errors, "frames_received");
    check(used >= 2, "flows_spread_over_queues");
    check(flows >= 4 && !moved, "each_flow_stays_on_its_queue");
    realmlx5_devx_close(&devx);
    printf("DEVX_FRAME failures=%u passes=%u\n", failures, passes);
    return failures ? 1 : 0;
}

int main(int argc, char **argv) {
    if (argc >= 3 && !strcmp(argv[2], "receive-spread")) {
        const unsigned seconds = argc == 4 ? (unsigned)strtoul(argv[3], NULL, 10) : 30;
        return receive_spread(argv[1], seconds && seconds <= 600 ? seconds : 30);
    }
    // "paced": the send queue is held to 100 kbit/s, and 20 frames must take far longer than they would unheld.
    const int paced = argc == 3 && !strcmp(argv[2], "paced");
    if (paced) argv[2] = "20";
    const int pool = argc >= 3 && !strcmp(argv[2], "receive-pool");
    const int kind = argc < 3                              ? -1
                     : !strcmp(argv[2], "receive") || pool ? 0
                     : !strcmp(argv[2], "receive-address") ? 1
                     : !strcmp(argv[2], "receive-rest")    ? 2
                     : !strcmp(argv[2], "receive-match")   ? 3
                     : !strcmp(argv[2], "receive-claim")   ? 4
                                                           : -1;
    if (kind >= 0) {
        const unsigned seconds = argc == 4 ? (unsigned)strtoul(argv[3], NULL, 10) : 30;
        return receive(argv[1], seconds && seconds <= 600 ? seconds : 30, kind, pool);
    }
    if (argc < 2 || argc > 3) {
        fprintf(stderr, "usage: devx-frame INTERFACE [COUNT|paced]  |  devx-frame INTERFACE receive-spread [SECONDS]  "
                        "|  devx-frame INTERFACE "
                        "receive|receive-address|receive-rest|receive-pool|receive-match|receive-claim [SECONDS]\n");
        return 2;
    }
    const unsigned count = argc == 3 ? (unsigned)strtoul(argv[2], NULL, 10) : 1;
    if (!count || count > 1000000) {
        fprintf(stderr, "count 1..1000000\n");
        return 2;
    }
    uint8_t mac[6];
    if (!port_address(argv[1], mac)) {
        fprintf(stderr, "no Ethernet address for %s\n", argv[1]);
        return 2;
    }
    struct realmlx5_devx devx;
    const kern_return_t opened = realmlx5_devx_open(argv[1], &devx);
    if (opened == kIOReturnNotPrivileged) {
        printf("DEVX_FRAME refused_without_root=PASS\n");
        return 77;
    }
    check(opened == KERN_SUCCESS, "opened");
    if (opened) return 1;

    uint8_t *block = NULL;
    if (posix_memalign((void **)&block, 16384, block_bytes)) block = NULL;
    check(block != NULL, "memory_allocated");
    if (!block) return 1;
    memset(block, 0, block_bytes);
    for (unsigned i = 0; i < (1u << log_entries); ++i)
        block[entries_at + i * 64 + 63] = 0xf1; // not yet written
    uint32_t status = 99, memory = 0, memory_id = 0, shape[3] = {0, 0, 0};
    realmlx5_devx_memory_add_pages(&devx, block, block_bytes, 1, 12, &status, &memory, &memory_id, shape);
    check(status == REALMLX5_DEVX_OK && memory_id, "memory_registered");

    uint32_t pd = 0, td = 0, uar = 0, page = 0, eq = 0, cqn = 0, tisn = 0, sqn = 0, handle = 0;
    issue(&devx, "protection_domain", 0x800, 16, &handle, &pd);
    issue(&devx, "transport_domain", 0x816, 16, &handle, &td);
    issue(&devx, "doorbell_page", 0x802, 16, &page, &uar);
    realmlx5_devx_event_queue(&devx, &status, &eq);
    void *mapped = NULL;
    const kern_return_t map_result = realmlx5_devx_doorbell_map(&devx, page, &mapped);
    volatile uint32_t *doorbell = (volatile uint32_t *)mapped;
    check(pd && td && uar && eq && !map_result && doorbell, "domain_page_and_event_queue");

    // The completion queue: 64 entries at the start of the block.
    in[16] = 0x02;
    put32(in + 20, memory_id);
    put32(in + 28, ((uint32_t)log_entries << 24) | uar);
    in[39] = (uint8_t)eq;
    put32(in + 76, cq_record_at);
    put32(in + 84, entries_at);
    put32(in + 88, memory_id);
    in[92] = 0x80;
    check(issue(&devx, "completion_queue", 0x400, 272, &handle, &cqn) == REALMLX5_DEVX_OK && cqn,
          "completion_queue_created");
    // Ask to be told when the queue has something, instead of looking: arm
    // it (its arm record, then the doorbell page), and the first completion
    // arrives as a message on a port this process can wait on.
    mach_port_t events = MACH_PORT_NULL;
    uint32_t events_status = 99;
    const kern_return_t events_result = realmlx5_devx_events_open(&devx, &events, &events_status);
    printf("DEVX_FRAME_NOTE events transport=0x%x status=%u\n", events_result, events_status);
    const int told = !events_result && events_status == REALMLX5_DEVX_OK && events != MACH_PORT_NULL;
    if (told && cqn && doorbell) {
        uint32_t nothing = 0;
        check(realmlx5_devx_event_wait(events, 100, &nothing) == 0, "no_event_before_any_completion");
        put32(block + cq_record_at + 4, 0); // sequence 0, any completion, consumer 0
        __sync_synchronize();
        doorbell[0x20 / 4] = __builtin_bswap32(0);
        doorbell[0x24 / 4] = __builtin_bswap32(cqn);
    }

    // The send interface (which transport domain the frames leave by), then
    // the send queue: 64 slots of 64 bytes at queue_at, cyclic.
    put24(in + 32 + 37, td);
    check(issue(&devx, "send_interface", 0x912, 192, &handle, &tisn) == REALMLX5_DEVX_OK, "send_interface_created");
    uint32_t rate_index = 0;
    enum { paced_kbit = 100 };
    if (paced) {
        uint8_t rate[48];
        uint32_t rate_status = 99;
        // With the frame size stated; a device that will not take one counts every frame as a full-sized one.
        memset(rate, 0, sizeof(rate));
        put32(rate, paced_kbit);
        rate[11] = frame_bytes + 24;
        kern_return_t added = realmlx5_devx_rate_add(&devx, rate, &rate_status, &rate_index);
        if (added || rate_status != REALMLX5_DEVX_OK) {
            printf("DEVX_FRAME_NOTE a rate with a stated frame size: status=%u; without one\n", rate_status);
            rate[11] = 0;
            added = realmlx5_devx_rate_add(&devx, rate, &rate_status, &rate_index);
        }
        printf("DEVX_FRAME_NOTE rate %u kbit/s transport=0x%x status=%u index=%u\n", (unsigned)paced_kbit, added,
               rate_status, rate_index);
        check(!added && rate_status == REALMLX5_DEVX_OK && rate_index, "rate_limit_added");
    }
    uint8_t *sqc = in + 32, *wq = in + 80;
    sqc[0] = 0x10; // flush in error
    put24(sqc + 9, cqn);
    sqc[30] = (uint8_t)(rate_index >> 8);
    sqc[31] = (uint8_t)rate_index; // 0: no limit
    sqc[33] = 1;                   // one send interface listed
    put24(sqc + 45, tisn);
    wq[0] = 0x10; // cyclic
    put24(wq + 9, pd);
    put24(wq + 13, uar);
    put32(wq + 20, sq_record_at); // the record's offset in its memory
    wq[33] = 6;                   // 64-byte slots
    wq[35] = log_slots;
    wq[36] = 0xc0; // record and queue are registered memory
    put32(wq + 40, memory_id);
    put32(wq + 44, memory_id);
    put32(wq + 52, queue_at);
    uint32_t sq_handle = 0;
    check(issue(&devx, "send_queue", 0x904, 272, &sq_handle, &sqn) == REALMLX5_DEVX_OK && sqn, "send_queue_created");
    put24(in + 9, sqn);
    in[33] = 0x10; // from reset (0) to ready (1)
    check(issue(&devx, "send_queue_ready", 0x905, 272, NULL, NULL) == REALMLX5_DEVX_OK, "send_queue_ready");

    unsigned sent = 0, completed = 0, errors = 0;
    struct timespec began, ended;
    clock_gettime(CLOCK_MONOTONIC, &began);
    if (sqn && cqn && doorbell && !failures) {
        uint8_t frame[frame_bytes];
        memset(frame, 0, sizeof(frame));
        const uint8_t nobody[6] = {0x02, 0xde, 0x7d, 0x00, 0x00, 0x01};
        memcpy(frame, nobody, 6);
        memcpy(frame + 6, mac, 6);
        frame[12] = 0x88;
        frame[13] = 0xb5;
        memcpy(frame + 14, "realmlx5 devx-frame", 19);
        uint16_t producer = 0;
        uint32_t consumer = 0;
        const unsigned slots = 1u << log_slots, entries = 1u << log_entries;
        for (unsigned n = 0; n < count; ++n) {
            // One request: control, Ethernet segment, the whole frame inline.
            // 30 + 60 bytes, so two slots; six 16-byte units.
            uint8_t request[128];
            memset(request, 0, sizeof(request));
            put32(request, ((uint32_t)producer << 8) | 0x0a);
            put32(request + 4, (sqn << 8) | 6);
            request[11] = 0x08; // report completion
            request[28] = 0;
            request[29] = frame_bytes;
            frame[40] = (uint8_t)(n >> 24);
            frame[41] = (uint8_t)(n >> 16);
            frame[42] = (uint8_t)(n >> 8);
            frame[43] = (uint8_t)n;
            memcpy(request + 30, frame, frame_bytes);
            for (unsigned s = 0; s < 2; ++s)
                memcpy(block + queue_at + ((producer + s) & (slots - 1)) * 64, request + s * 64, 64);
            producer = (uint16_t)(producer + 2);
            put32(block + sq_record_at + 4, producer);
            __sync_synchronize();
            doorbell[0x800 / 4] = *(const uint32_t *)(const void *)request; // already in wire order
            doorbell[0x804 / 4] = *(const uint32_t *)(const void *)(request + 4);
            ++sent;
            // Its completion: the entry's owner bit flips each time round the queue.
            const uint8_t *entry = block + entries_at + (consumer & (entries - 1)) * 64;
            unsigned waited = 0;
            while (((entry[63] >> 4) == 0xf || (entry[63] & 1) != ((consumer >> log_entries) & 1)) && waited < 200000) {
                usleep(5);
                ++waited;
            }
            if ((entry[63] >> 4) == 0xf || (entry[63] & 1) != ((consumer >> log_entries) & 1)) {
                printf("DEVX_FRAME_NOTE no completion for frame %u\n", n);
                break;
            }
            if ((entry[63] >> 4) == 0)
                ++completed;
            else if (!errors++)
                printf("DEVX_FRAME_NOTE frame %u completed with opcode 0x%x syndrome 0x%x vendor 0x%x\n", n,
                       entry[63] >> 4, entry[55], entry[54]);
            if (n == 0)
                printf("DEVX_FRAME_NOTE first completion: queue=0x%x counter=%u opcode=0x%x\n",
                       be32(entry + 56) & 0xffffff, (entry[60] << 8) | entry[61], entry[63] >> 4);
            ++consumer;
            put32(block + cq_record_at, consumer & 0xffffff);
            if (errors) break;
        }
    }
    if (told && sent) {
        uint32_t reported = 0;
        const int event = realmlx5_devx_event_wait(events, 2000, &reported);
        printf("DEVX_FRAME_NOTE event=%d queue=0x%x\n", event, reported);
        check(event == 1 && reported == cqn, "completion_event_delivered");
        check(realmlx5_devx_event_wait(events, 100, &reported) == 0, "one_event_per_arming");
    } else
        printf("DEVX_FRAME_NOTE completion events not available on this build or port\n");
    clock_gettime(CLOCK_MONOTONIC, &ended);
    const double took = (double)(ended.tv_sec - began.tv_sec) + (double)(ended.tv_nsec - began.tv_nsec) / 1e9;
    printf("DEVX_FRAME_NOTE %u frames took %.3f s\n", sent, took);
    if (paced) {
        // 60 bytes a frame; the wire adds 24 (check sequence, preamble, gap).
        const double least = (double)count * frame_bytes * 8 / (paced_kbit * 1000.0),
                     most = (double)count * (frame_bytes + 24) * 8 / (paced_kbit * 1000.0);
        printf("DEVX_FRAME_NOTE at %u kbit/s that is %.2f to %.2f s by the bytes sent; observed %.0f bit/s on the "
               "wire, %.2f frames/s\n",
               (unsigned)paced_kbit, least, most, took > 0 ? count * (frame_bytes + 24) * 8 / took : 0.0,
               took > 0 ? count / took : 0.0);
        // Unheld, twenty frames take a few milliseconds.
        check(completed == count && took > 0.6 * least, "send_queue_held_to_its_rate");
    }
    printf("DEVX_FRAME_NOTE sent=%u completed=%u errors=%u\n", sent, completed, errors);
    check(sent == count && completed == count && !errors, "frames_sent_and_completed");

    realmlx5_devx_close(&devx);
    printf("DEVX_FRAME failures=%u passes=%u\n", failures, passes);
    return failures ? 1 : 0;
}
