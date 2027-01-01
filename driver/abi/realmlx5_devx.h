/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/* A process's own firmware command channel on a realmlx5 port. Any account
 * may open one, as any Linux process that can open the RDMA device may make
 * a DevX context. What Linux keeps for CAP_NET_RAW and CAP_SYS_RAWIO is kept
 * here for root and the accounts of the admin group (those macOS lets
 * administer the computer): without them the channel's identity has no
 * raw-transmit capability, the Ethernet objects (receive and send queues,
 * their interfaces and tables, flow tables, counters) are refused, and so
 * are the calls for the port's frames, rules, rates, settings and steering
 * and for joining another process's channel. The RDMA objects, memory,
 * events and reading the port are there for everyone.
 *
 * This is the interface a poll-mode Ethernet driver builds on (it has the
 * shape of the DevX calls DPDK's mlx5 driver uses). The process builds a
 * firmware command; the driver lets through only the kinds a process may
 * issue, marks it with the process's own identity so that firmware confines
 * it to that process's objects, and remembers what was created. An object
 * is destroyed by its handle, and everything left is destroyed when the
 * connection closes or the process dies.
 *
 * Shared by the driver and by processes. The second half, under __APPLE__
 * and outside the kernel, is the process side. */
#include <stdint.h>

#define REALMLX5_DEVX_CLIENT_TYPE 0x44565831u /* "DVX1": IOServiceOpen type */
#define REALMLX5_DEVX_MAX_BYTES 8192u         /* longest command or reply */
enum {
    REALMLX5_DEVX_COMMAND = 0,
    REALMLX5_DEVX_DESTROY = 1,
    REALMLX5_DEVX_MEMORY_ADD = 2,    /* address, bytes, flags -> status, handle, id[, page log2, entries, offset] */
    REALMLX5_DEVX_MEMORY_REMOVE = 3, /* handle -> status */
    REALMLX5_DEVX_EVENT_QUEUE = 4,   /* -> status, number */
    REALMLX5_DEVX_FLOW_ADD = 5,      /* receive interface handle, destination address, type -> status, flow */
    REALMLX5_DEVX_FLOW_REMOVE = 6,   /* flow -> status */
    REALMLX5_DEVX_PORT = 7,          /* -> status; struct realmlx5_devx_port */
    REALMLX5_DEVX_EVENTS = 8,        /* asynchronous, with a port -> status; then one message per event */
    REALMLX5_DEVX_PORT_COUNTERS = 9, /* -> status; struct realmlx5_devx_port_counters */
    REALMLX5_DEVX_SHARE = 10,        /* -> status, name */
    REALMLX5_DEVX_ATTACH = 11,       /* name -> status */
    REALMLX5_DEVX_RATE_ADD = 12,     /* 48-byte rate context -> status, index */
    REALMLX5_DEVX_RATE_REMOVE = 13,  /* index -> status */
    REALMLX5_DEVX_PAUSE = 14,        /* receive, transmit (0 or 1) -> status */
    REALMLX5_DEVX_MATCH_ADD =
        15, /* tir handle[, 1: ahead of the port's rules[, options, counter handle[, counter offset]]]; 64-byte mask then 64-byte value -> status, flow */
    REALMLX5_DEVX_MATCH_REMOVE = 16,  /* flow -> status */
    REALMLX5_DEVX_CLOCK = 17,         /* -> status, ticks */
    REALMLX5_DEVX_CLAIM = 18,         /* -> status */
    REALMLX5_DEVX_RELEASE = 19,       /* -> status */
    REALMLX5_DEVX_PORT_DISCARDS = 20, /* -> status; struct realmlx5_devx_port_discards */
    REALMLX5_DEVX_PORT_GROUP =
        21, /* group, priority -> status; REALMLX5_DEVX_PORT_GROUP_BYTES as the device lays them out */
    REALMLX5_DEVX_MODULE_READ = 22,     /* bus address, page, offset, length -> status, module status; the bytes */
    REALMLX5_DEVX_STEERING = 23,        /* -> status */
    REALMLX5_DEVX_ICM_ALLOC = 24,       /* kind, log2 of bytes -> status, handle, device address */
    REALMLX5_DEVX_ICM_KEY = 25,         /* steering memory handle, protection domain handle -> status, handle, key */
    REALMLX5_DEVX_TRANSMIT_ADD = 26,    /* send queue handle, transmit flow table handle -> status, flow */
    REALMLX5_DEVX_TRANSMIT_REMOVE = 27, /* flow -> status */
    REALMLX5_DEVX_PORT_ADMIN =
        28, /* a port command as the device lays it out -> status, device status, syndrome; the reply */
    REALMLX5_DEVX_WATCH = 29 /* completion queue number, 1 to watch or 0 to stop -> status */
};
/* Flags of REALMLX5_DEVX_CLAIM, its one optional scalar input. */
enum { REALMLX5_DEVX_CLAIM_LACP = 1 };
/* The port as the driver has it now. */
struct realmlx5_devx_port {
    uint8_t mac[6];
    uint16_t mtu;       /* largest IP packet, bytes */
    uint32_t rate_mbps; /* negotiated rate; 0 without carrier */
    uint8_t carrier;    /* the cable has signal */
    uint8_t active;     /* and the port passes traffic */
    uint8_t pause;      /* pause frames agreed in both directions */
    uint8_t
        pause_each; /* REALMLX5_DEVX_PAUSE_KNOWN and then each direction; 0 from an older driver or without carrier */
};
enum { REALMLX5_DEVX_PAUSE_KNOWN = 1, REALMLX5_DEVX_PAUSE_RECEIVE = 2, REALMLX5_DEVX_PAUSE_TRANSMIT = 4 };
/* The port's interface counters (RFC 2863), as the device keeps them since
 * it was last reset, for everything on the wire for this port. in_discards
 * are frames the port received whole and had no room for: what is lost when
 * the host cannot keep up, before any receive queue sees it. */
struct realmlx5_devx_port_discards {
    uint64_t in_bytes, in_unicast, in_discards, in_errors, in_unknown_protocols;
    uint64_t out_bytes, out_unicast, out_discards, out_errors;
    uint64_t in_multicast, in_broadcast, out_multicast, out_broadcast;
};
/* The port's IEEE 802.3 counters, as the device keeps them since it was
 * last reset. They count every frame on the wire for this port: the
 * system's, every process's, and RDMA. */
struct realmlx5_devx_port_counters {
    uint64_t frames_sent, frames_received, checksum_errors, alignment_errors;
    uint64_t bytes_sent, bytes_received;
    uint64_t multicast_sent, broadcast_sent, multicast_received, broadcast_received;
    uint64_t in_range_length_errors, out_of_range_length, too_long_errors, symbol_errors;
    uint64_t control_sent, control_received, unsupported_control_received;
    uint64_t pause_received, pause_sent;
};
/* What the driver answers for a command it received. */
enum {
    REALMLX5_DEVX_OK = 0,
    REALMLX5_DEVX_REFUSED = 1,  /* not a command a process may issue, or malformed */
    REALMLX5_DEVX_FIRMWARE = 2, /* firmware refused: reply byte 0 is its status, bytes 4-7 its syndrome */
    REALMLX5_DEVX_FAILED = 3,   /* the device did not answer or is going away */
    REALMLX5_DEVX_FULL = 4,     /* no room to record another object */
    REALMLX5_DEVX_UNKNOWN = 5   /* no such object */
};

#if defined(__APPLE__) && !defined(KERNEL)
#include <string.h>
#include <mach/mach.h>
#include <IOKit/IOKitLib.h>
#include <CoreFoundation/CoreFoundation.h>

struct realmlx5_devx {
    io_connect_t connection;
};

/* Opens the port whose Ethernet interface has this BSD name ("en15").
 * 0 on success; an IOReturn otherwise (kIOReturnNotPrivileged unless root or an administrator). */
static inline kern_return_t realmlx5_devx_open(const char *interface, struct realmlx5_devx *devx) {
    io_iterator_t ports = 0;
    kern_return_t result = kIOReturnNotFound;
    devx->connection = 0;
    if (IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceMatching("RealMLX5CX5Native"), &ports))
        return kIOReturnNotFound;
    CFStringRef wanted = CFStringCreateWithCString(kCFAllocatorDefault, interface, kCFStringEncodingUTF8);
    for (io_service_t port; wanted && (port = IOIteratorNext(ports)); IOObjectRelease(port)) {
        CFTypeRef name = IORegistryEntrySearchCFProperty(port, kIOServicePlane, CFSTR("BSD Name"), kCFAllocatorDefault,
                                                         kIORegistryIterateRecursively);
        const int match = name && CFGetTypeID(name) == CFStringGetTypeID() && CFEqual(name, wanted);
        if (name) CFRelease(name);
        if (!match || devx->connection) continue;
        result = IOServiceOpen(port, mach_task_self(), REALMLX5_DEVX_CLIENT_TYPE, &devx->connection);
        if (result) devx->connection = 0;
    }
    if (wanted) CFRelease(wanted);
    IOObjectRelease(ports);
    return result;
}
/* Notes on particular commands.
 * ALLOC_FLOW_COUNTER (0x939) makes one counter, or with flow_counter_bulk a
 * block of 128 times that value, which must have one bit set; the other way
 * of giving a size (flow_counter_bulk_log_size) is REFUSED. Either is one
 * object with one handle. QUERY_FLOW_COUNTER (0x93b) is 32 bytes and may
 * read a run of counters (num_of_counters) that lies inside one object of
 * the connection's; with dump_to_memory the key must be one the connection
 * made itself with CREATE_MKEY over its registered memory. Anything else is
 * REFUSED before it reaches the device.
 * QUERY_LAG (0x842, 16 bytes) returns link aggregation as the card has it. */
/* Sends one command. `status` is a REALMLX5_DEVX_ value; `handle` is nonzero
 * for a successful create. The return value is the transport's: nonzero
 * means the command never reached the driver. */
static inline kern_return_t realmlx5_devx_command(struct realmlx5_devx *devx, const void *in, size_t in_bytes,
                                                  void *out, size_t out_bytes, uint32_t *status, uint32_t *handle) {
    uint64_t scalars[2] = {REALMLX5_DEVX_FAILED, 0};
    uint32_t count = 2;
    size_t replied = out_bytes;
    const kern_return_t result = IOConnectCallMethod(devx->connection, REALMLX5_DEVX_COMMAND, NULL, 0, in, in_bytes,
                                                     scalars, &count, out, &replied);
    if (status) *status = result ? REALMLX5_DEVX_FAILED : (uint32_t)scalars[0];
    if (handle) *handle = result ? 0 : (uint32_t)scalars[1];
    return result;
}
static inline kern_return_t realmlx5_devx_destroy(struct realmlx5_devx *devx, uint32_t handle, uint32_t *status) {
    uint64_t input = handle, scalar = REALMLX5_DEVX_FAILED;
    uint32_t count = 1;
    const kern_return_t result =
        IOConnectCallScalarMethod(devx->connection, REALMLX5_DEVX_DESTROY, &input, 1, &scalar, &count);
    if (status) *status = result ? REALMLX5_DEVX_FAILED : (uint32_t)scalar;
    return result;
}
/* Pins `bytes` at `address` and makes them known to firmware; `id` goes into
 * the create command of a queue that lives there (with an offset). The
 * memory must stay mapped until it is removed or the connection closes. */
static inline kern_return_t realmlx5_devx_memory_add_pages(struct realmlx5_devx *devx, const void *address,
                                                           size_t bytes, int writable, unsigned largest_page_log,
                                                           uint32_t *status, uint32_t *handle, uint32_t *id,
                                                           uint32_t shape[3]) {
    /* `largest_page_log` bounds the page size the memory is described to
     * firmware with: 12 for 4 KiB up to 30, or 0 for the largest that fits.
     * A queue's create command declares a page size too, and it should be
     * this one. `shape`, if given, receives what was used: page size (log2),
     * number of pages, and the offset of `address` in the first. */
    uint64_t input[3] = {(uint64_t)(uintptr_t)address, bytes,
                         (writable ? 1u : 0u) | ((uint64_t)(largest_page_log & 0xff) << 8)};
    uint64_t output[6] = {REALMLX5_DEVX_FAILED, 0, 0, 0, 0, 0};
    uint32_t count = 6;
    const kern_return_t result =
        IOConnectCallScalarMethod(devx->connection, REALMLX5_DEVX_MEMORY_ADD, input, 3, output, &count);
    if (status) *status = result ? REALMLX5_DEVX_FAILED : (uint32_t)output[0];
    if (handle) *handle = result ? 0 : (uint32_t)output[1];
    if (id) *id = result ? 0 : (uint32_t)output[2];
    if (shape)
        for (int i = 0; i < 3; ++i)
            shape[i] = (result || count < 6) ? 0 : (uint32_t)output[3 + i];
    return result;
}
static inline kern_return_t realmlx5_devx_memory_add(struct realmlx5_devx *devx, const void *address, size_t bytes,
                                                     int writable, uint32_t *status, uint32_t *handle, uint32_t *id) {
    return realmlx5_devx_memory_add_pages(devx, address, bytes, writable, 0, status, handle, id, NULL);
}
/* Maps a doorbell page this connection allocated (ALLOC_UAR, by the handle
 * its create returned) into this process: 16 KiB of device registers, the
 * send doorbell at offset 0x800 and the completion-queue arm at 0x20, as in
 * the device's documentation. From then on the page is freed only when the
 * connection closes. Unmap with realmlx5_devx_doorbell_unmap first. */
static inline kern_return_t realmlx5_devx_doorbell_map(struct realmlx5_devx *devx, uint32_t handle, void **address) {
    mach_vm_address_t where = 0;
    mach_vm_size_t size = 0;
    const kern_return_t result =
        IOConnectMapMemory64(devx->connection, handle, mach_task_self(), &where, &size, kIOMapAnywhere);
    if (address) *address = result || size < 16384 ? NULL : (void *)(uintptr_t)where;
    return result;
}
static inline kern_return_t realmlx5_devx_doorbell_unmap(struct realmlx5_devx *devx, uint32_t handle, void *address) {
    return IOConnectUnmapMemory64(devx->connection, handle, mach_task_self(), (mach_vm_address_t)(uintptr_t)address);
}
static inline kern_return_t realmlx5_devx_memory_remove(struct realmlx5_devx *devx, uint32_t handle, uint32_t *status) {
    uint64_t input = handle, scalar = REALMLX5_DEVX_FAILED;
    uint32_t count = 1;
    const kern_return_t result =
        IOConnectCallScalarMethod(devx->connection, REALMLX5_DEVX_MEMORY_REMOVE, &input, 1, &scalar, &count);
    if (status) *status = result ? REALMLX5_DEVX_FAILED : (uint32_t)scalar;
    return result;
}
/* The event queue number a completion queue names when it is created. */
static inline kern_return_t realmlx5_devx_event_queue(struct realmlx5_devx *devx, uint32_t *status, uint32_t *number) {
    uint64_t output[2] = {REALMLX5_DEVX_FAILED, 0};
    uint32_t count = 2;
    const kern_return_t result =
        IOConnectCallScalarMethod(devx->connection, REALMLX5_DEVX_EVENT_QUEUE, NULL, 0, output, &count);
    if (status) *status = result ? REALMLX5_DEVX_FAILED : (uint32_t)output[0];
    if (number) *number = result ? 0 : (uint32_t)output[1];
    return result;
}
/* Receive steering: frames arriving for `destination` with Ethernet type
 * `type` go to the receive interface (TIR) this connection created, named by
 * the handle its create returned. Refused for an address and type the port
 * already receives itself. With type 0 the rule takes every frame to that
 * address that no rule with a type took (one rule per address); with type 0
 * and an all-zero address it takes every frame nothing else took (one per
 * port), which is how a process hears everything on the wire that the port
 * itself does not want. The rule ends with realmlx5_devx_flow_remove or with
 * the connection. */
static inline kern_return_t realmlx5_devx_flow_add(struct realmlx5_devx *devx, uint32_t receive_interface,
                                                   const uint8_t destination[6], uint16_t type, uint32_t *status,
                                                   uint32_t *flow) {
    uint64_t address = 0, output[2] = {REALMLX5_DEVX_FAILED, 0};
    uint32_t count = 2;
    for (int i = 0; i < 6; ++i)
        address = (address << 8) | destination[i];
    uint64_t input[3] = {receive_interface, address, type};
    const kern_return_t result =
        IOConnectCallScalarMethod(devx->connection, REALMLX5_DEVX_FLOW_ADD, input, 3, output, &count);
    if (status) *status = result ? REALMLX5_DEVX_FAILED : (uint32_t)output[0];
    if (flow) *flow = result ? 0 : (uint32_t)output[1];
    return result;
}
static inline kern_return_t realmlx5_devx_flow_remove(struct realmlx5_devx *devx, uint32_t flow, uint32_t *status) {
    uint64_t input = flow, scalar = REALMLX5_DEVX_FAILED;
    uint32_t count = 1;
    const kern_return_t result =
        IOConnectCallScalarMethod(devx->connection, REALMLX5_DEVX_FLOW_REMOVE, &input, 1, &scalar, &count);
    if (status) *status = result ? REALMLX5_DEVX_FAILED : (uint32_t)scalar;
    return result;
}
static inline kern_return_t realmlx5_devx_port_counters(struct realmlx5_devx *devx, uint32_t *status,
                                                        struct realmlx5_devx_port_counters *counters) {
    uint64_t scalar = REALMLX5_DEVX_FAILED;
    uint32_t count = 1;
    size_t bytes = sizeof(*counters);
    memset(counters, 0, sizeof(*counters));
    const kern_return_t result = IOConnectCallMethod(devx->connection, REALMLX5_DEVX_PORT_COUNTERS, NULL, 0, NULL, 0,
                                                     &scalar, &count, counters, &bytes);
    if (status) *status = result || bytes != sizeof(*counters) ? REALMLX5_DEVX_FAILED : (uint32_t)scalar;
    return result;
}
/* Asks for the device-resources capability on this connection's identity:
 * with it firmware answers capability queries in full, as it does the
 * kernel, where an ordinary identity is shown none of what concerns
 * steering memory, software-owned tables or link aggregation. Only before
 * the connection has made any object, registered any memory or been shared;
 * REFUSED otherwise and where the driver is not set to allow it (the
 * personality value RealMLX5UserSteering). It adds no command a process may
 * issue. An older driver has no such call and answers an error. */
static inline kern_return_t realmlx5_devx_steering(struct realmlx5_devx *devx, uint32_t *status) {
    uint64_t scalar = REALMLX5_DEVX_FAILED;
    uint32_t count = 1;
    const kern_return_t result =
        IOConnectCallScalarMethod(devx->connection, REALMLX5_DEVX_STEERING, NULL, 0, &scalar, &count);
    if (status) *status = result ? REALMLX5_DEVX_FAILED : (uint32_t)scalar;
    return result;
}
/* Steering memory, for a connection that has the capability above: a piece
 * of the device's own memory in which the process writes the entries of flow
 * tables it owns, as rdma-core's software steering does. `kind` 0 is for
 * entries, 1 for header rewriting, 2 for the patterns of header rewriting
 * (a card with steering format 1 or later, ConnectX-6 Dx on: refused where
 * the device has no such memory, and by a driver that knows two kinds); the
 * size is a power of two and a whole number of the device's blocks. The
 * driver chooses where it lies. The piece
 * is the connection's object: REALMLX5_DEVX_DESTROY with the handle frees it.
 * The same connection may then also issue the flow table, flow group, flow
 * entry, packet reformat, modify header and steering sync commands, for
 * receive and transmit tables of its own; a group or entry must name a table
 * the connection made, and a table is never at level 0, where it could be
 * the first every frame meets: frames reach a connection's tables through
 * realmlx5_devx_match_add_action (received) and realmlx5_devx_transmit_add
 * (sent). */
enum { REALMLX5_DEVX_ICM_ENTRIES = 0, REALMLX5_DEVX_ICM_REWRITE = 1, REALMLX5_DEVX_ICM_PATTERN = 2 };
static inline kern_return_t realmlx5_devx_icm_alloc(struct realmlx5_devx *devx, uint32_t kind, uint32_t log_bytes,
                                                    uint32_t *status, uint32_t *handle, uint64_t *address) {
    uint64_t in[2] = {kind, log_bytes}, out[3] = {REALMLX5_DEVX_FAILED, 0, 0};
    uint32_t count = 3;
    const kern_return_t result =
        IOConnectCallScalarMethod(devx->connection, REALMLX5_DEVX_ICM_ALLOC, in, 2, out, &count);
    if (status) *status = result ? REALMLX5_DEVX_FAILED : (uint32_t)out[0];
    if (handle) *handle = result ? 0 : (uint32_t)out[1];
    if (address) *address = result ? 0 : out[2];
    return result;
}
/* A memory key over one such piece, in a protection domain the connection
 * made (by its handle): the remote key of the writes that fill the piece.
 * Local and remote read and write. Freed by its handle, before the piece. */
static inline kern_return_t realmlx5_devx_icm_key(struct realmlx5_devx *devx, uint32_t memory, uint32_t domain,
                                                  uint32_t *status, uint32_t *handle, uint32_t *key) {
    uint64_t in[2] = {memory, domain}, out[3] = {REALMLX5_DEVX_FAILED, 0, 0};
    uint32_t count = 3;
    const kern_return_t result = IOConnectCallScalarMethod(devx->connection, REALMLX5_DEVX_ICM_KEY, in, 2, out, &count);
    if (status) *status = result ? REALMLX5_DEVX_FAILED : (uint32_t)out[0];
    if (handle) *handle = result ? 0 : (uint32_t)out[1];
    if (key) *key = result ? 0 : (uint32_t)out[2];
    return result;
}
/* One counter group of the port, big-endian as the device keeps it (the
 * layouts are the PPCNT register's): 0 IEEE 802.3, 1 RFC 2863, 2 RFC 2819,
 * 3 RFC 3635, 5 the physical layer's own, 0x10 one priority (0-7), 0x11 one
 * traffic class (0-7), 0x12 physical layer, 0x16 physical layer statistics
 * with what forward error correction corrected. Any other group is REFUSED. */
enum { REALMLX5_DEVX_PORT_GROUP_BYTES = 248, REALMLX5_DEVX_MODULE_READ_LIMIT = 48 };
static inline kern_return_t realmlx5_devx_port_group(struct realmlx5_devx *devx, uint32_t group, uint32_t priority,
                                                     uint32_t *status, uint8_t out[REALMLX5_DEVX_PORT_GROUP_BYTES]) {
    uint64_t in[2] = {group, priority}, scalar = REALMLX5_DEVX_FAILED;
    uint32_t count = 1;
    size_t bytes = REALMLX5_DEVX_PORT_GROUP_BYTES;
    memset(out, 0, REALMLX5_DEVX_PORT_GROUP_BYTES);
    const kern_return_t result =
        IOConnectCallMethod(devx->connection, REALMLX5_DEVX_PORT_GROUP, in, 2, NULL, 0, &scalar, &count, out, &bytes);
    if (status) *status = result || bytes != REALMLX5_DEVX_PORT_GROUP_BYTES ? REALMLX5_DEVX_FAILED : (uint32_t)scalar;
    return result;
}
/* The memory of the module or cable in the port: bus address 0x50 or 0x51,
 * a page, and up to REALMLX5_DEVX_MODULE_READ_LIMIT bytes that stay inside
 * the 256-byte page. With status OK, *module_status is 0 and the bytes are
 * there, or it is the device's reason for none (no module, no such page). */
static inline kern_return_t realmlx5_devx_module_read(struct realmlx5_devx *devx, uint32_t address, uint32_t page,
                                                      uint32_t offset, uint32_t length, uint32_t *status,
                                                      uint32_t *module_status, uint8_t *out) {
    uint64_t in[4] = {address, page, offset, length}, scalars[2] = {REALMLX5_DEVX_FAILED, 0};
    uint32_t count = 2;
    size_t bytes = length;
    const kern_return_t result =
        IOConnectCallMethod(devx->connection, REALMLX5_DEVX_MODULE_READ, in, 4, NULL, 0, scalars, &count, out, &bytes);
    if (status) *status = result || bytes != length ? REALMLX5_DEVX_FAILED : (uint32_t)scalars[0];
    if (module_status) *module_status = result ? 0 : (uint32_t)scalars[1];
    return result;
}
/* The port's settings that macOS has no control for: one device command,
 * laid out as the device takes it, of a kind the driver lets through. That
 * is ACCESS_REG (0x805) of a port register on the driver's list (link speed
 * and autonegotiation PTYS, error correction PPLM, flow control PFCC,
 * administrative state PAOS, the priority and scheduling registers QETCR,
 * QTCT, QPTS, QPDPM, buffers PBMC and PPTB, and some that only read), and
 * the RoCE congestion commands 0x822 to 0x825. The driver fills in the port.
 * Reading is for whoever may open the channel; a command that changes
 * something is for root (REFUSED otherwise). `in` and `*out_bytes` are
 * multiples of four, 16 to REALMLX5_DEVX_PORT_ADMIN_BYTES. With status
 * FIRMWARE the device refused it and says why in the two words. */
enum { REALMLX5_DEVX_PORT_ADMIN_BYTES = 512 };
static inline kern_return_t realmlx5_devx_port_admin(struct realmlx5_devx *devx, const uint8_t *in, size_t in_bytes,
                                                     uint8_t *out, size_t *out_bytes, uint32_t *status,
                                                     uint32_t *device_status, uint32_t *syndrome) {
    uint64_t scalars[3] = {REALMLX5_DEVX_FAILED, 0, 0};
    uint32_t count = 3;
    const kern_return_t result = IOConnectCallMethod(devx->connection, REALMLX5_DEVX_PORT_ADMIN, NULL, 0, in, in_bytes,
                                                     scalars, &count, out, out_bytes);
    if (status) *status = result ? REALMLX5_DEVX_FAILED : (uint32_t)scalars[0];
    if (device_status) *device_status = result ? 0 : (uint32_t)scalars[1];
    if (syndrome) *syndrome = result ? 0 : (uint32_t)scalars[2];
    return result;
}
/* An older driver has no such call and answers an error; status is then FAILED. */
static inline kern_return_t realmlx5_devx_port_discards(struct realmlx5_devx *devx, uint32_t *status,
                                                        struct realmlx5_devx_port_discards *counters) {
    uint64_t scalar = REALMLX5_DEVX_FAILED;
    uint32_t count = 1;
    size_t bytes = sizeof(*counters);
    memset(counters, 0, sizeof(*counters));
    const kern_return_t result = IOConnectCallMethod(devx->connection, REALMLX5_DEVX_PORT_DISCARDS, NULL, 0, NULL, 0,
                                                     &scalar, &count, counters, &bytes);
    if (status) *status = result || bytes != sizeof(*counters) ? REALMLX5_DEVX_FAILED : (uint32_t)scalar;
    return result;
}
/* Send rate limiting (packet pacing). `context` is firmware's 48-byte rate
 * context, big-endian: the rate in kbit/s at byte 0 (or in send requests
 * per second when the mode at byte 9 is 1), an optional burst bound in bytes
 * at byte 4 and typical packet size at byte 10. The index returned goes in
 * the send queue's packet_pacing_rate_limit_index when the queue is created.
 * REALMLX5_DEVX_REFUSED where the device paces nothing. Up to eight per
 * connection; freed after the queues that use it, or with the connection. */
static inline kern_return_t realmlx5_devx_rate_add(struct realmlx5_devx *devx, const uint8_t context[48],
                                                   uint32_t *status, uint32_t *index) {
    uint64_t scalars[2] = {REALMLX5_DEVX_FAILED, 0};
    uint32_t count = 2;
    const kern_return_t result = IOConnectCallMethod(devx->connection, REALMLX5_DEVX_RATE_ADD, NULL, 0, context, 48,
                                                     scalars, &count, NULL, NULL);
    if (status) *status = result ? REALMLX5_DEVX_FAILED : (uint32_t)scalars[0];
    if (index) *index = result ? 0 : (uint32_t)scalars[1];
    return result;
}
static inline kern_return_t realmlx5_devx_rate_remove(struct realmlx5_devx *devx, uint32_t index, uint32_t *status) {
    uint64_t in = index, scalar = REALMLX5_DEVX_FAILED;
    uint32_t count = 1;
    const kern_return_t result =
        IOConnectCallScalarMethod(devx->connection, REALMLX5_DEVX_RATE_REMOVE, &in, 1, &scalar, &count);
    if (status) *status = result ? REALMLX5_DEVX_FAILED : (uint32_t)scalar;
    return result;
}
/* Rules with a match of the caller's own. `mask` and `value` are firmware's
 * 64-byte outer-header match set (fte_match_set_lyr_2_4: addresses, type,
 * VLAN, IP protocol and addresses, TCP and UDP ports); a frame equal to
 * `value` under `mask` goes to the receive interface. Where two rules both
 * match, the one whose mask covers more bits wins. 64 different masks
 * per port, 64 rules per mask, 256 rules per connection.
 *
 * These rules see only frames sent to them: call realmlx5_devx_flow_add with
 * tir 0 and type 0, for an address (every frame to it that the port does not
 * take) or with an all-zero address (everything nothing else takes). */
static inline kern_return_t realmlx5_devx_match_add(struct realmlx5_devx *devx, uint32_t tir, const uint8_t mask[64],
                                                    const uint8_t value[64], uint32_t *status, uint32_t *flow) {
    uint8_t both[128];
    uint64_t in = tir, scalars[2] = {REALMLX5_DEVX_FAILED, 0};
    uint32_t count = 2;
    memcpy(both, mask, 64);
    memcpy(both + 64, value, 64);
    const kern_return_t result = IOConnectCallMethod(devx->connection, REALMLX5_DEVX_MATCH_ADD, &in, 1, both,
                                                     sizeof(both), scalars, &count, NULL, NULL);
    if (status) *status = result ? REALMLX5_DEVX_FAILED : (uint32_t)scalars[0];
    if (flow) *flow = result ? 0 : (uint32_t)scalars[1];
    return result;
}
/* The same, ahead of the port's own rules, as a process's rules are on
 * Linux: every frame the port receives meets these rules first, whoever it
 * is addressed to, and what none of them takes goes to macOS as before. So
 * a rule can take one flow out of the traffic to the port's own address.
 * Nothing else has to be asked for. Not while a connection holds the whole
 * port (REFUSED), nor on a device that would not take the port's table
 * below the first level (REFUSED; the registry's RealMLX5PortTableLevel is
 * then 0). 63 different masks. */
static inline kern_return_t realmlx5_devx_match_add_ahead(struct realmlx5_devx *devx, uint32_t tir,
                                                          const uint8_t mask[64], const uint8_t value[64],
                                                          uint32_t *status, uint32_t *flow) {
    uint8_t both[128];
    uint64_t in[2] = {tir, 1}, scalars[2] = {REALMLX5_DEVX_FAILED, 0};
    uint32_t count = 2;
    memcpy(both, mask, 64);
    memcpy(both + 64, value, 64);
    const kern_return_t result = IOConnectCallMethod(devx->connection, REALMLX5_DEVX_MATCH_ADD, in, 2, both,
                                                     sizeof(both), scalars, &count, NULL, NULL);
    if (status) *status = result ? REALMLX5_DEVX_FAILED : (uint32_t)scalars[0];
    if (flow) *flow = result ? 0 : (uint32_t)scalars[1];
    return result;
}
/* A rule that does more than deliver. `options`: REALMLX5_DEVX_MATCH_DROP
 * drops the frame (tir is then 0); REALMLX5_DEVX_MATCH_TAG(t) marks what the
 * rule delivers with the 24 bits t, which the completion of each frame
 * carries. `counter` is the handle of a flow counter made with
 * realmlx5_devx_command (ALLOC_FLOW_COUNTER), or 0: it counts the frames and
 * bytes the rule matched, dropped ones too, and is read with
 * QUERY_FLOW_COUNTER. The counter is freed after the rules that use it.
 * `ahead` as realmlx5_devx_match_add_ahead. A driver without this call
 * answers kIOReturnBadArgument. */
#define REALMLX5_DEVX_MATCH_DROP 1u
/* The handle given as the receive interface names instead a receive flow
 * table the connection made: frames that match go on to that table. */
#define REALMLX5_DEVX_MATCH_TO_TABLE 4u
#define REALMLX5_DEVX_MATCH_TAG(tag) (2u | ((uint32_t)(tag) << 8))
static inline kern_return_t realmlx5_devx_match_add_action(struct realmlx5_devx *devx, uint32_t tir, int ahead,
                                                           uint32_t options, uint32_t counter, const uint8_t mask[64],
                                                           const uint8_t value[64], uint32_t *status, uint32_t *flow) {
    uint8_t both[128];
    uint64_t in[4] = {tir, ahead ? 1 : 0, options, counter}, scalars[2] = {REALMLX5_DEVX_FAILED, 0};
    uint32_t count = 2;
    memcpy(both, mask, 64);
    memcpy(both + 64, value, 64);
    const kern_return_t result = IOConnectCallMethod(devx->connection, REALMLX5_DEVX_MATCH_ADD, in, 4, both,
                                                     sizeof(both), scalars, &count, NULL, NULL);
    if (status) *status = result ? REALMLX5_DEVX_FAILED : (uint32_t)scalars[0];
    if (flow) *flow = result ? 0 : (uint32_t)scalars[1];
    return result;
}
/* The same with one counter out of a block. A flow counter made with a
 * block size (ALLOC_FLOW_COUNTER with flow_counter_bulk, one bit set, for
 * 128 times its value) is one object and one handle; `counter_offset`
 * says which of its counters the rule counts in, 0 for the first. An offset
 * past the block is REFUSED, as is any offset but 0 for a single counter.
 * A driver without this form answers kIOReturnBadArgument. */
static inline kern_return_t realmlx5_devx_match_add_counted(struct realmlx5_devx *devx, uint32_t tir, int ahead,
                                                            uint32_t options, uint32_t counter, uint32_t counter_offset,
                                                            const uint8_t mask[64], const uint8_t value[64],
                                                            uint32_t *status, uint32_t *flow) {
    uint8_t both[128];
    uint64_t in[5] = {tir, ahead ? 1 : 0, options, counter, counter_offset}, scalars[2] = {REALMLX5_DEVX_FAILED, 0};
    uint32_t count = 2;
    memcpy(both, mask, 64);
    memcpy(both + 64, value, 64);
    const kern_return_t result = IOConnectCallMethod(devx->connection, REALMLX5_DEVX_MATCH_ADD, in, 5, both,
                                                     sizeof(both), scalars, &count, NULL, NULL);
    if (status) *status = result ? REALMLX5_DEVX_FAILED : (uint32_t)scalars[0];
    if (flow) *flow = result ? 0 : (uint32_t)scalars[1];
    return result;
}
static inline kern_return_t realmlx5_devx_match_remove(struct realmlx5_devx *devx, uint32_t flow, uint32_t *status) {
    uint64_t in = flow, scalar = REALMLX5_DEVX_FAILED;
    uint32_t count = 1;
    const kern_return_t result =
        IOConnectCallScalarMethod(devx->connection, REALMLX5_DEVX_MATCH_REMOVE, &in, 1, &scalar, &count);
    if (status) *status = result ? REALMLX5_DEVX_FAILED : (uint32_t)scalar;
    return result;
}
/* The way into a transmit flow table of the connection's own, for a
 * connection with the steering capability. Frames sent from the send queue
 * named by `queue` (the handle its CREATE_SQ returned) go to the transmit
 * flow table named by `table` (the handle of a CREATE_FLOW_TABLE of type 1,
 * NIC_TX) and from there wherever that table's rules send them; a frame
 * the table's rules do not take leaves the port. Nothing else is steered:
 * not the frames of the connection's other send queues, not another
 * connection's, not the system's and not RDMA. One per send queue, 64 per
 * connection, 256 per port. It is removed by its handle, when the send
 * queue or the table is destroyed (the driver removes it first), or with
 * the connection. A driver without this call answers an error. */
static inline kern_return_t realmlx5_devx_transmit_add(struct realmlx5_devx *devx, uint32_t queue, uint32_t table,
                                                       uint32_t *status, uint32_t *flow) {
    uint64_t in[2] = {queue, table}, out[2] = {REALMLX5_DEVX_FAILED, 0};
    uint32_t count = 2;
    const kern_return_t result =
        IOConnectCallScalarMethod(devx->connection, REALMLX5_DEVX_TRANSMIT_ADD, in, 2, out, &count);
    if (status) *status = result ? REALMLX5_DEVX_FAILED : (uint32_t)out[0];
    if (flow) *flow = result ? 0 : (uint32_t)out[1];
    return result;
}
static inline kern_return_t realmlx5_devx_transmit_remove(struct realmlx5_devx *devx, uint32_t flow, uint32_t *status) {
    uint64_t in = flow, scalar = REALMLX5_DEVX_FAILED;
    uint32_t count = 1;
    const kern_return_t result =
        IOConnectCallScalarMethod(devx->connection, REALMLX5_DEVX_TRANSMIT_REMOVE, &in, 1, &scalar, &count);
    if (status) *status = result ? REALMLX5_DEVX_FAILED : (uint32_t)scalar;
    return result;
}
/* The whole port. While a connection holds it, every frame the port receives
 * goes to the rules written with realmlx5_devx_match_add (a rule whose mask
 * is all zero takes whatever no other rule does) and macOS receives nothing
 * on the interface; what macOS sends still leaves. One connection at a
 * time: REFUSED while another holds it. Closing the connection releases it. */
static inline kern_return_t realmlx5_devx_claim(struct realmlx5_devx *devx, uint32_t *status) {
    uint64_t scalar = REALMLX5_DEVX_FAILED;
    uint32_t count = 1;
    const kern_return_t result =
        IOConnectCallScalarMethod(devx->connection, REALMLX5_DEVX_CLAIM, NULL, 0, &scalar, &count);
    if (status) *status = result ? REALMLX5_DEVX_FAILED : (uint32_t)scalar;
    return result;
}
/* The same with flags, as one scalar input. While the port is in a link
 * aggregate the claim leaves the aggregate's own frames (LACP) to macOS, so
 * that macOS keeps the bond; REALMLX5_DEVX_CLAIM_LACP takes those as well,
 * and the process then has to answer them or the bond ends. A driver from
 * before the flags refuses the input (kIOReturnBadArgument). */
static inline kern_return_t realmlx5_devx_claim_flags(struct realmlx5_devx *devx, uint64_t flags, uint32_t *status) {
    uint64_t scalar = REALMLX5_DEVX_FAILED;
    uint32_t count = 1;
    const kern_return_t result =
        IOConnectCallScalarMethod(devx->connection, REALMLX5_DEVX_CLAIM, &flags, 1, &scalar, &count);
    if (status) *status = result ? REALMLX5_DEVX_FAILED : (uint32_t)scalar;
    return result;
}
static inline kern_return_t realmlx5_devx_release(struct realmlx5_devx *devx, uint32_t *status) {
    uint64_t scalar = REALMLX5_DEVX_FAILED;
    uint32_t count = 1;
    const kern_return_t result =
        IOConnectCallScalarMethod(devx->connection, REALMLX5_DEVX_RELEASE, NULL, 0, &scalar, &count);
    if (status) *status = result ? REALMLX5_DEVX_FAILED : (uint32_t)scalar;
    return result;
}
/* The device's free-running clock, in its own ticks; packet timestamps count
 * the same ticks. The capability device_frequency_khz gives the rate. */
static inline kern_return_t realmlx5_devx_clock(struct realmlx5_devx *devx, uint32_t *status, uint64_t *ticks) {
    uint64_t scalars[2] = {REALMLX5_DEVX_FAILED, 0};
    uint32_t count = 2;
    const kern_return_t result =
        IOConnectCallScalarMethod(devx->connection, REALMLX5_DEVX_CLOCK, NULL, 0, scalars, &count);
    if (status) *status = result ? REALMLX5_DEVX_FAILED : (uint32_t)scalars[0];
    if (ticks) *ticks = result ? 0 : scalars[1];
    return result;
}
/* A completion queue this process made through verbs, with a completion
 * channel: after this the connection's event port (realmlx5_devx_events_open)
 * gets a message each time the queue reports, sent before the event is
 * queued on the channel, so a process can wait on the port (in a kqueue,
 * EVFILT_MACHPORT) and then take the event with ibv_get_cq_event.
 * REALMLX5_DEVX_REFUSED for a queue that is not this process's, has no
 * channel, or does not exist. The watch ends with the queue or the
 * connection. Any account. */
static inline kern_return_t realmlx5_devx_watch(struct realmlx5_devx *devx, uint32_t queue, int watch,
                                                uint32_t *status) {
    uint64_t in[2] = {queue, watch ? 1u : 0u}, scalar = REALMLX5_DEVX_FAILED;
    uint32_t count = 1;
    const kern_return_t result =
        IOConnectCallScalarMethod(devx->connection, REALMLX5_DEVX_WATCH, in, 2, &scalar, &count);
    if (status) *status = result ? REALMLX5_DEVX_FAILED : (uint32_t)scalar;
    return result;
}
/* Pause frames: whether the port obeys them (receive) and sends them
 * (transmit). This is the port's setting, as `ethtool -A` is on Linux: the
 * system's traffic and RDMA on the port get it too, and it stays as set
 * after the connection closes. realmlx5_devx_port reports pause as agreed
 * only when both directions are on. */
static inline kern_return_t realmlx5_devx_pause(struct realmlx5_devx *devx, int receive, int transmit,
                                                uint32_t *status) {
    uint64_t in[2] = {receive ? 1 : 0, transmit ? 1 : 0}, scalar = REALMLX5_DEVX_FAILED;
    uint32_t count = 1;
    const kern_return_t result =
        IOConnectCallScalarMethod(devx->connection, REALMLX5_DEVX_PAUSE, in, 2, &scalar, &count);
    if (status) *status = result ? REALMLX5_DEVX_FAILED : (uint32_t)scalar;
    return result;
}
/* Several processes on one context. The first asks for its connection's
 * name and hands it to the others (it is not a secret: every caller is root or an administrator
 * already). Another process opens a connection of its own to the same port
 * and attaches, before doing anything else with it; from then on its
 * commands, handles, memory ids, rules and doorbell mappings are the same
 * ones. Memory it registers is its own memory. The context and everything
 * made on it last until the last of the connections closes. */
static inline kern_return_t realmlx5_devx_share(struct realmlx5_devx *devx, uint32_t *status, uint64_t *name) {
    uint64_t scalars[2] = {REALMLX5_DEVX_FAILED, 0};
    uint32_t count = 2;
    const kern_return_t result =
        IOConnectCallScalarMethod(devx->connection, REALMLX5_DEVX_SHARE, NULL, 0, scalars, &count);
    if (status) *status = result ? REALMLX5_DEVX_FAILED : (uint32_t)scalars[0];
    if (name) *name = result ? 0 : scalars[1];
    return result;
}
static inline kern_return_t realmlx5_devx_attach(struct realmlx5_devx *devx, uint64_t name, uint32_t *status) {
    uint64_t scalar = REALMLX5_DEVX_FAILED;
    uint32_t count = 1;
    const kern_return_t result =
        IOConnectCallScalarMethod(devx->connection, REALMLX5_DEVX_ATTACH, &name, 1, &scalar, &count);
    if (status) *status = result ? REALMLX5_DEVX_FAILED : (uint32_t)scalar;
    return result;
}
static inline kern_return_t realmlx5_devx_port(struct realmlx5_devx *devx, uint32_t *status,
                                               struct realmlx5_devx_port *port) {
    uint64_t scalar = REALMLX5_DEVX_FAILED;
    uint32_t count = 1;
    size_t bytes = sizeof(*port);
    memset(port, 0, sizeof(*port));
    const kern_return_t result =
        IOConnectCallMethod(devx->connection, REALMLX5_DEVX_PORT, NULL, 0, NULL, 0, &scalar, &count, port, &bytes);
    if (status) *status = result || bytes != sizeof(*port) ? REALMLX5_DEVX_FAILED : (uint32_t)scalar;
    return result;
}
/* Completion events. After this call the driver sends one message to
 * `*port` each time one of this connection's completion queues reports; a
 * queue reports once per arming, which the process does by writing the
 * queue's arm record and its doorbell page, as on any mlx5 device. The port
 * is a Mach receive right: wait on it with realmlx5_devx_event_wait, or put
 * it in a kqueue (EVFILT_MACHPORT) beside file descriptors. Once per
 * connection. REALMLX5_DEVX_FAILED where the device has no interrupt for it. */
static inline kern_return_t realmlx5_devx_events_open_for(struct realmlx5_devx *devx, mach_port_t *port,
                                                          uint32_t *status, int completions_only) {
    uint64_t reference[kOSAsyncRef64Count], scalar = REALMLX5_DEVX_FAILED, only = 1;
    uint32_t count = 1;
    memset(reference, 0, sizeof(reference));
    *port = MACH_PORT_NULL;
    kern_return_t result = mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, port);
    if (result == KERN_SUCCESS)
        result = IOConnectCallAsyncScalarMethod(devx->connection, REALMLX5_DEVX_EVENTS, *port, reference,
                                                kOSAsyncRef64Count, &only, completions_only ? 1 : 0, &scalar, &count);
    if (status) *status = result ? REALMLX5_DEVX_FAILED : (uint32_t)scalar;
    if ((result || scalar != REALMLX5_DEVX_OK) && *port != MACH_PORT_NULL) {
        mach_port_mod_refs(mach_task_self(), *port, MACH_PORT_RIGHT_RECEIVE, -1);
        *port = MACH_PORT_NULL;
    }
    return result;
}
static inline kern_return_t realmlx5_devx_events_open(struct realmlx5_devx *devx, mach_port_t *port, uint32_t *status) {
    return realmlx5_devx_events_open_for(devx, port, status, 0);
}
/* What an event is about. */
enum {
    REALMLX5_DEVX_EVENT_COMPLETION = 0, /* number: the completion queue */
    REALMLX5_DEVX_EVENT_LINK_UP = 1,
    REALMLX5_DEVX_EVENT_LINK_DOWN = 2,
    REALMLX5_DEVX_EVENT_REMOVAL = 3, /* the device is going away: close */
    /* About a queue pair this connection made: the kind is this bit with the
     * device's event number (0x13 the last receive taken, 0x05 fatal, 0x10
     * request error, 0x11 access error, 0x02 communication established,
     * 0x03 send queue drained); number: the queue pair. */
    REALMLX5_DEVX_EVENT_QP = 0x80
};
/* 1 with the event's kind and number, 0 when the time ran out, -1 on error.
 * Link and removal events come to every connection that asked for events. */
static inline int realmlx5_devx_event_read(mach_port_t port, unsigned timeout_ms, uint32_t *kind, uint32_t *queue) {
    struct {
        mach_msg_header_t header;
        uint8_t body[256];
    } message;
    const kern_return_t result = mach_msg(&message.header, MACH_RCV_MSG | MACH_RCV_TIMEOUT, 0, sizeof(message), port,
                                          timeout_ms, MACH_PORT_NULL);
    if (result == MACH_RCV_TIMED_OUT) return 0;
    if (result != KERN_SUCCESS) return -1;
    /* What the kernel sends a 64-bit process: a notification header (two
     * 32-bit words and eight 64-bit reference words), the 32-bit result,
     * then the arguments as 64-bit words with no padding before them. */
    const size_t at = 4 + 4 + 8 * 8 + 4;
    uint64_t number = 0, what = 0;
    if (message.header.msgh_size < sizeof(mach_msg_header_t) + at + sizeof(number)) return -1;
    memcpy(&number, message.body + at, sizeof(number));
    if (message.header.msgh_size >= sizeof(mach_msg_header_t) + at + 2 * sizeof(number))
        memcpy(&what, message.body + at + sizeof(number), sizeof(what));
    if (queue) *queue = (uint32_t)number;
    if (kind) *kind = (uint32_t)what;
    return 1;
}
/* The same for a caller that wants completions only: other events are read and dropped. */
static inline int realmlx5_devx_event_wait(mach_port_t port, unsigned timeout_ms, uint32_t *queue) {
    for (;;) {
        uint32_t kind = 0;
        const int result = realmlx5_devx_event_read(port, timeout_ms, &kind, queue);
        if (result != 1 || kind == REALMLX5_DEVX_EVENT_COMPLETION) return result;
    }
}
/* On-demand paging and queues made on this channel. ibv_query_device_ex
 * reports this bit in odp_caps.general_caps, beside IBV_ODP_SUPPORT, where
 * the driver resolves a page fault on a work request of a queue pair
 * (CREATE_QP) or receive pool (CREATE_RMP) a process made here over its
 * registered memory. Without it only queues made through verbs may send
 * from or receive into paged memory, as with the card's transport fault
 * scheme on Linux; remote reads and writes are resolved either way. */
#define REALMLX5_ODP_DEVX_QUEUES (1ull << 32)
static inline void realmlx5_devx_close(struct realmlx5_devx *devx) {
    if (devx->connection) IOServiceClose(devx->connection);
    devx->connection = 0;
}
#endif
