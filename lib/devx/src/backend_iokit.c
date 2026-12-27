/* SPDX-License-Identifier: BSD-3-Clause */
/* The driver's channel, through IOKit. */
#include "backend.h"
#include "../../../driver/abi/realmlx5_devx.h"
#include <IOKit/IOMessage.h>
#include <IOKit/pwr_mgt/IOPMLib.h>
#include <dispatch/dispatch.h>
#include <errno.h>
#include <net/if.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <unistd.h>

static int transport_errno(kern_return_t result) {
    if (!result) return 0;
    if (result == kIOReturnNotPrivileged) return EPERM;
    if (result == kIOReturnNotFound || result == kIOReturnNoDevice) return ENODEV;
    if (result == kIOReturnBadArgument) return EINVAL;
    if (result == kIOReturnNoMemory) return ENOMEM;
    return EIO;
}
/* The interface name under a port's registry entry. */
static int port_name(io_service_t port, char *name, size_t bytes) {
    CFTypeRef found = IORegistryEntrySearchCFProperty(port, kIOServicePlane, CFSTR("BSD Name"), kCFAllocatorDefault,
                                                      kIORegistryIterateRecursively);
    int ok = 0;
    if (found && CFGetTypeID(found) == CFStringGetTypeID())
        ok = CFStringGetCString((CFStringRef)found, name, (CFIndex)bytes, kCFStringEncodingUTF8) ? 1 : 0;
    if (found) CFRelease(found);
    return ok;
}
static uint32_t parent_number(io_service_t port, CFStringRef key) {
    io_registry_entry_t parent = 0;
    uint32_t value = 0;
    if (IORegistryEntryGetParentEntry(port, kIOServicePlane, &parent)) return 0;
    CFTypeRef data = IORegistryEntryCreateCFProperty(parent, key, kCFAllocatorDefault, 0);
    if (data && CFGetTypeID(data) == CFDataGetTypeID() && CFDataGetLength((CFDataRef)data) >= 2) {
        const UInt8 *bytes = CFDataGetBytePtr((CFDataRef)data);
        value = (uint32_t)bytes[0] | ((uint32_t)bytes[1] << 8);
    }
    if (data) CFRelease(data);
    IOObjectRelease(parent);
    return value;
}
/*
 * Which PCIe controller a device is under. Each controller on Apple Silicon
 * numbers its buses from zero, so "3:0:0" alone can name several devices.
 * The controllers are apcie<N> (built in) and apciec<N> (one for each
 * Thunderbolt port): the segment is N for the first kind and 0xc0 + N for
 * the second. DPDK's PCI scan on macOS uses the same rule for the domain.
 */
static uint32_t pci_segment(io_registry_entry_t device) {
    io_registry_entry_t at = device, up = 0;
    uint32_t segment = 0;
    IOObjectRetain(at);
    for (int depth = 0; depth < 32; ++depth) {
        io_name_t name;
        if (IORegistryEntryGetName(at, name) == KERN_SUCCESS && !strncmp(name, "apcie", 5)) {
            const char *digits = name + 5;
            const int thunderbolt = *digits == 'c';
            if (thunderbolt) ++digits;
            if (*digits >= '0' && *digits <= '9' && !strchr(digits, '-')) {
                segment = (thunderbolt ? 0xc0u : 0u) + (uint32_t)strtoul(digits, NULL, 10);
                break;
            }
        }
        if (IORegistryEntryGetParentEntry(at, kIOServicePlane, &up)) break;
        IOObjectRelease(at);
        at = up;
    }
    IOObjectRelease(at);
    return segment & 0xffffffu;
}
static void parent_address(io_service_t port, struct rmx_device_bdf *bdf) {
    io_registry_entry_t parent = 0;
    bdf->bus_id = bdf->dev_id = bdf->fn_id = UINT32_MAX;
    if (IORegistryEntryGetParentEntry(port, kIOServicePlane, &parent)) return;
    CFTypeRef text = IORegistryEntryCreateCFProperty(parent, CFSTR("pcidebug"), kCFAllocatorDefault, 0);
    char buffer[64];
    unsigned bus = 0, dev = 0, fn = 0;
    if (text && CFGetTypeID(text) == CFStringGetTypeID() &&
        CFStringGetCString((CFStringRef)text, buffer, sizeof(buffer), kCFStringEncodingUTF8) &&
        sscanf(buffer, "%u:%u:%u", &bus, &dev, &fn) == 3 && bus <= 0xff) {
        bdf->bus_id = (pci_segment(parent) << 8) | bus;
        bdf->dev_id = dev;
        bdf->fn_id = fn;
    }
    if (text) CFRelease(text);
    IOObjectRelease(parent);
}
static int iokit_list(size_t *count, struct rmx_device_bdf **list) {
    io_iterator_t ports = 0;
    size_t room = 0;
    *count = 0;
    *list = NULL;
    if (IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceMatching("RealMLX5CX5Native"), &ports)) return 0;
    for (io_service_t port; (port = IOIteratorNext(ports)); IOObjectRelease(port)) {
        struct rmx_device_bdf found;
        memset(&found, 0, sizeof(found));
        if (!port_name(port, found.ifname, sizeof(found.ifname))) continue;
        parent_address(port, &found);
        if (*count == room) {
            room = room ? room * 2 : 4;
            struct rmx_device_bdf *grown = realloc(*list, room * sizeof(**list));
            if (!grown) {
                free(*list);
                *list = NULL;
                *count = 0;
                IOObjectRelease(port);
                IOObjectRelease(ports);
                return ENOMEM;
            }
            *list = grown;
        }
        (*list)[(*count)++] = found;
    }
    IOObjectRelease(ports);
    return 0;
}
static int iokit_identity(const char *ifname, uint16_t *vendor, uint16_t *device, char *firmware,
                          size_t firmware_bytes) {
    io_iterator_t ports = 0;
    int found = ENODEV;
    if (IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceMatching("RealMLX5CX5Native"), &ports)) return ENODEV;
    for (io_service_t port; (port = IOIteratorNext(ports)); IOObjectRelease(port)) {
        char name[16];
        if (!port_name(port, name, sizeof(name)) || strcmp(name, ifname)) continue;
        *vendor = (uint16_t)parent_number(port, CFSTR("vendor-id"));
        *device = (uint16_t)parent_number(port, CFSTR("device-id"));
        found = *vendor ? 0 : ENODEV;
        /* the firmware version the driver read when it started the device, "16.28.2006" */
        if (firmware && firmware_bytes) {
            CFTypeRef text =
                IORegistryEntryCreateCFProperty(port, CFSTR("RealMLX5FirmwareVersion"), kCFAllocatorDefault, 0);
            firmware[0] = 0;
            if (text && CFGetTypeID(text) == CFStringGetTypeID() &&
                !CFStringGetCString((CFStringRef)text, firmware, (CFIndex)firmware_bytes, kCFStringEncodingUTF8))
                firmware[0] = 0;
            if (text) CFRelease(text);
        }
    }
    IOObjectRelease(ports);
    return found;
}
/*
 * A doorbell page is the card's registers mapped into this process, and the
 * card loses power when the Mac sleeps: a write to the page then stops the
 * machine. Nothing in the kernel can take the page back from the process,
 * so the process gives it up: when the system says it will sleep, every
 * doorbell page of every channel is replaced, in one step, by plain memory
 * at the same address, and only then is the sleep allowed. A thread writing
 * a doorbell at that moment writes the card or the plain page, never a hole.
 * The channel is dead from then on (the driver resets the port for the
 * sleep): its calls fail with ENODEV and the caller closes it.
 *
 * Closing the connection makes the kernel take the page's addresses back
 * whatever is there now, so the plain memory is put there again after the
 * close and stays for the life of the process: 16 KiB for each page that
 * was mapped across a sleep, so that a late writer finds memory and no
 * later mapping of the process can land under it.
 */
enum { doorbell_bytes = 16384, doorbell_pages = 64 };
struct iokit_channel {
    struct realmlx5_devx devx; /* first: the driver's calls take this */
    struct iokit_channel *next;
    int asleep; /* under power_lock */
    struct {
        uint32_t handle;
        void *address;
    } page[doorbell_pages];
};
static pthread_mutex_t power_lock = PTHREAD_MUTEX_INITIALIZER;
static struct iokit_channel *power_channels;
static io_connect_t power_root;
static void power_plain(void *address) {
    (void)mmap(address, doorbell_bytes, PROT_READ | PROT_WRITE, MAP_FIXED | MAP_ANON | MAP_PRIVATE, -1, 0);
}
static void power_event(void *context, io_service_t service, natural_t type, void *argument) {
    (void)context;
    (void)service;
    if (type == kIOMessageSystemWillSleep) {
        pthread_mutex_lock(&power_lock);
        for (struct iokit_channel *c = power_channels; c; c = c->next) {
            for (unsigned i = 0; i < doorbell_pages; ++i)
                if (c->page[i].address) power_plain(c->page[i].address);
            c->asleep = 1;
        }
        pthread_mutex_unlock(&power_lock);
    }
    if (type == kIOMessageSystemWillSleep || type == kIOMessageCanSystemSleep)
        (void)IOAllowPowerChange(power_root, (long)argument);
}
static void power_start(void) {
    IONotificationPortRef port = NULL;
    io_object_t notifier = 0;
    power_root = IORegisterForSystemPower(NULL, &port, power_event, &notifier);
    if (power_root && port)
        IONotificationPortSetDispatchQueue(port, dispatch_queue_create("realmlx5.devx.power", DISPATCH_QUEUE_SERIAL));
}
static int channel_asleep(struct iokit_channel *c) {
    pthread_mutex_lock(&power_lock);
    const int asleep = c->asleep;
    pthread_mutex_unlock(&power_lock);
    return asleep;
}
static int iokit_open(const char *ifname, void **channel) {
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    pthread_once(&once, power_start);
    struct iokit_channel *c = calloc(1, sizeof(*c));
    if (!c) return ENOMEM;
    const kern_return_t result = realmlx5_devx_open(ifname, &c->devx);
    if (result) {
        free(c);
        return transport_errno(result);
    }
    pthread_mutex_lock(&power_lock);
    c->next = power_channels;
    power_channels = c;
    pthread_mutex_unlock(&power_lock);
    *channel = c;
    return 0;
}
static void iokit_close(void *channel) {
    struct iokit_channel *c = channel;
    pthread_mutex_lock(&power_lock);
    for (struct iokit_channel **at = &power_channels; *at; at = &(*at)->next)
        if (*at == c) {
            *at = c->next;
            break;
        }
    const int asleep = c->asleep;
    pthread_mutex_unlock(&power_lock);
    realmlx5_devx_close(&c->devx);
    /* The close took the addresses back; a late writer still has them. */
    for (unsigned i = 0; asleep && i < doorbell_pages; ++i)
        if (c->page[i].address) power_plain(c->page[i].address);
    free(c);
}
static int iokit_command(void *channel, const void *in, size_t inlen, void *out, size_t outlen, uint32_t *status,
                         uint32_t *handle) {
    if (channel_asleep(channel)) return ENODEV;
    return transport_errno(realmlx5_devx_command(channel, in, inlen, out, outlen, status, handle));
}
static int iokit_destroy(void *channel, uint32_t handle, uint32_t *status) {
    return transport_errno(realmlx5_devx_destroy(channel, handle, status));
}
static int iokit_memory_add(void *channel, const void *addr, size_t bytes, int writable, unsigned page_log,
                            uint32_t *status, uint32_t *handle, uint32_t *id) {
    uint32_t shape[3] = {0, 0, 0};
    return transport_errno(
        realmlx5_devx_memory_add_pages(channel, addr, bytes, writable, page_log, status, handle, id, shape));
}
static int iokit_memory_remove(void *channel, uint32_t handle, uint32_t *status) {
    return transport_errno(realmlx5_devx_memory_remove(channel, handle, status));
}
static int iokit_event_queue(void *channel, uint32_t *status, uint32_t *number) {
    return transport_errno(realmlx5_devx_event_queue(channel, status, number));
}
static int iokit_doorbell_map(void *channel, uint32_t handle, void **address) {
    struct iokit_channel *c = channel;
    /* Under the lock, so that a sleep finds the page in the list or not mapped. */
    pthread_mutex_lock(&power_lock);
    unsigned slot = 0;
    while (slot < doorbell_pages && c->page[slot].address)
        ++slot;
    int result = c->asleep ? ENODEV : slot == doorbell_pages ? ENOMEM : 0;
    if (!result) result = transport_errno(realmlx5_devx_doorbell_map(&c->devx, handle, address));
    if (!result && *address) {
        c->page[slot].handle = handle;
        c->page[slot].address = *address;
    }
    pthread_mutex_unlock(&power_lock);
    return result;
}
static int iokit_doorbell_unmap(void *channel, uint32_t handle, void *address) {
    struct iokit_channel *c = channel;
    pthread_mutex_lock(&power_lock);
    int result = 0;
    /* After a sleep the page is plain memory that stays (see above). */
    if (!c->asleep) {
        result = transport_errno(realmlx5_devx_doorbell_unmap(&c->devx, handle, address));
        for (unsigned i = 0; i < doorbell_pages; ++i)
            if (c->page[i].address == address) c->page[i].address = NULL, c->page[i].handle = 0;
    }
    pthread_mutex_unlock(&power_lock);
    return result;
}
static int iokit_flow_add(void *channel, uint32_t tir, const uint8_t mac[6], uint16_t type, uint32_t *status,
                          uint32_t *flow) {
    return transport_errno(realmlx5_devx_flow_add(channel, tir, mac, type, status, flow));
}
static int iokit_flow_remove(void *channel, uint32_t flow, uint32_t *status) {
    return transport_errno(realmlx5_devx_flow_remove(channel, flow, status));
}
static int iokit_match_add(void *channel, uint32_t tir, const uint8_t mask[64], const uint8_t value[64], int ahead,
                           uint32_t options, uint32_t counter, uint32_t counter_offset, uint32_t *status,
                           uint32_t *flow) {
    if (counter_offset) {
        /* A driver that knows no counter blocks refuses the longer call still. */
        const kern_return_t result = realmlx5_devx_match_add_counted(channel, tir, ahead, options, counter,
                                                                     counter_offset, mask, value, status, flow);
        return result == kIOReturnBadArgument ? ENOTSUP : transport_errno(result);
    }
    if (options || counter) {
        /* A driver that has only plain rules refuses the longer call. */
        const kern_return_t result =
            realmlx5_devx_match_add_action(channel, tir, ahead, options, counter, mask, value, status, flow);
        return result == kIOReturnBadArgument ? ENOTSUP : transport_errno(result);
    }
    return transport_errno(ahead ? realmlx5_devx_match_add_ahead(channel, tir, mask, value, status, flow)
                                 : realmlx5_devx_match_add(channel, tir, mask, value, status, flow));
}
static int iokit_transmit_add(void *channel, uint32_t queue, uint32_t table, uint32_t *status, uint32_t *flow) {
    const kern_return_t result = realmlx5_devx_transmit_add(channel, queue, table, status, flow);
    return result == kIOReturnBadArgument || result == kIOReturnUnsupported ? ENOTSUP : transport_errno(result);
}
static int iokit_transmit_remove(void *channel, uint32_t flow, uint32_t *status) {
    return transport_errno(realmlx5_devx_transmit_remove(channel, flow, status));
}
static int iokit_match_remove(void *channel, uint32_t flow, uint32_t *status) {
    return transport_errno(realmlx5_devx_match_remove(channel, flow, status));
}
static int iokit_share(void *channel, uint32_t *status, uint64_t *name) {
    return transport_errno(realmlx5_devx_share(channel, status, name));
}
static int iokit_attach(void *channel, uint64_t name, uint32_t *status) {
    return transport_errno(realmlx5_devx_attach(channel, name, status));
}
static int iokit_claim(void *channel, uint32_t flags, uint32_t *status) {
    /* Without flags the call a driver from before them takes too. */
    return transport_errno(flags ? realmlx5_devx_claim_flags(channel, flags, status)
                                 : realmlx5_devx_claim(channel, status));
}
static int iokit_release(void *channel, uint32_t *status) {
    return transport_errno(realmlx5_devx_release(channel, status));
}
static int iokit_port(void *channel, uint32_t *status, struct rmx_port_info *port) {
    struct realmlx5_devx_port raw;
    const kern_return_t result = realmlx5_devx_port(channel, status, &raw);
    if (result) return transport_errno(result);
    memcpy(port->mac, raw.mac, 6);
    port->mtu = raw.mtu;
    port->rate_mbps = raw.rate_mbps;
    port->carrier = raw.carrier;
    port->active = raw.active;
    port->pause = raw.pause;
    port->pause_known = (raw.pause_each & REALMLX5_DEVX_PAUSE_KNOWN) != 0;
    port->pause_receive = (raw.pause_each & REALMLX5_DEVX_PAUSE_RECEIVE) != 0;
    port->pause_transmit = (raw.pause_each & REALMLX5_DEVX_PAUSE_TRANSMIT) != 0;
    return 0;
}
static int iokit_clock(void *channel, uint32_t *status, uint64_t *ticks) {
    return transport_errno(realmlx5_devx_clock(channel, status, ticks));
}
static int iokit_port_counters(void *channel, uint32_t *status, struct rmx_port_counters *counters) {
    struct realmlx5_devx_port_counters raw;
    _Static_assert(sizeof(raw) == sizeof(*counters), "the same counters in the same order");
    memset(&raw, 0, sizeof(raw));
    const kern_return_t result = realmlx5_devx_port_counters(channel, status, &raw);
    if (result) return transport_errno(result);
    memcpy(counters, &raw, sizeof(raw));
    return 0;
}
static int iokit_port_discards(void *channel, uint32_t *status, struct rmx_port_discards *counters) {
    struct realmlx5_devx_port_discards raw;
    _Static_assert(sizeof(raw) == sizeof(*counters), "the same counters in the same order");
    memset(&raw, 0, sizeof(raw));
    const kern_return_t result = realmlx5_devx_port_discards(channel, status, &raw);
    if (result == kIOReturnBadArgument || result == kIOReturnUnsupported)
        return ENOTSUP; /* a driver without the call */
    if (result) return transport_errno(result);
    memcpy(counters, &raw, sizeof(raw));
    return 0;
}
static int iokit_steering(void *channel, uint32_t *status) {
    const kern_return_t result = realmlx5_devx_steering(channel, status);
    if (result == kIOReturnBadArgument || result == kIOReturnUnsupported) return ENOTSUP;
    return transport_errno(result);
}
static int iokit_icm_alloc(void *channel, uint32_t kind, uint32_t log_bytes, uint32_t *status, uint32_t *handle,
                           uint64_t *address) {
    const kern_return_t result = realmlx5_devx_icm_alloc(channel, kind, log_bytes, status, handle, address);
    if (result == kIOReturnBadArgument || result == kIOReturnUnsupported) return ENOTSUP;
    return transport_errno(result);
}
static int iokit_icm_key(void *channel, uint32_t memory, uint32_t domain, uint32_t *status, uint32_t *handle,
                         uint32_t *key) {
    const kern_return_t result = realmlx5_devx_icm_key(channel, memory, domain, status, handle, key);
    if (result == kIOReturnBadArgument || result == kIOReturnUnsupported) return ENOTSUP;
    return transport_errno(result);
}
static int iokit_port_group(void *channel, uint32_t group, uint32_t priority, uint32_t *status,
                            uint8_t out[RMX_PORT_GROUP_BYTES]) {
    _Static_assert(RMX_PORT_GROUP_BYTES == REALMLX5_DEVX_PORT_GROUP_BYTES, "the same counter set");
    const kern_return_t result = realmlx5_devx_port_group(channel, group, priority, status, out);
    if (result == kIOReturnBadArgument || result == kIOReturnUnsupported)
        return ENOTSUP; /* a driver without the call */
    return transport_errno(result);
}
static int iokit_module_read(void *channel, uint32_t address, uint32_t page, uint32_t offset, uint32_t length,
                             uint32_t *status, uint32_t *module_status, uint8_t *out) {
    if (!length || length > REALMLX5_DEVX_MODULE_READ_LIMIT) return EINVAL;
    const kern_return_t result =
        realmlx5_devx_module_read(channel, address, page, offset, length, status, module_status, out);
    if (result == kIOReturnBadArgument || result == kIOReturnUnsupported) return ENOTSUP;
    return transport_errno(result);
}
static int iokit_pause(void *channel, int receive, int transmit, uint32_t *status) {
    return transport_errno(realmlx5_devx_pause(channel, receive, transmit, status));
}
static int iokit_rate_add(void *channel, const uint8_t context[48], uint32_t *status, uint32_t *index) {
    return transport_errno(realmlx5_devx_rate_add(channel, context, status, index));
}
static int iokit_rate_remove(void *channel, uint32_t index, uint32_t *status) {
    return transport_errno(realmlx5_devx_rate_remove(channel, index, status));
}
static int iokit_set_mtu(const char *ifname, uint32_t mtu) {
    struct ifreq request;
    memset(&request, 0, sizeof(request));
    snprintf(request.ifr_name, sizeof(request.ifr_name), "%s", ifname);
    request.ifr_mtu = (int)mtu;
    const int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return errno;
    const int result = ioctl(s, SIOCSIFMTU, &request) ? errno : 0;
    close(s);
    return result;
}
struct source {
    mach_port_t port;
    struct iokit_channel *channel; /* closed after its events */
    int removal_told;
};
static int iokit_events_open(void *channel, uint32_t *status, void **source) {
    struct source *made = calloc(1, sizeof(*made));
    if (!made) return ENOMEM;
    const kern_return_t result = realmlx5_devx_events_open(channel, &made->port, status);
    if (result || *status) {
        free(made);
        return transport_errno(result);
    }
    made->channel = channel;
    *source = made;
    return 0;
}
static int iokit_event_read(void *source, unsigned timeout_ms, uint32_t *kind, uint32_t *number) {
    struct source *from = source;
    /* A channel a sleep ended says so once: the port is gone for its user. */
    if (!from->removal_told && channel_asleep(from->channel)) {
        from->removal_told = 1;
        *kind = REALMLX5_DEVX_EVENT_REMOVAL;
        *number = 0;
        return 1;
    }
    return realmlx5_devx_event_read(from->port, timeout_ms, kind, number);
}
static void iokit_events_close(void *source) {
    struct source *made = source;
    if (made->port != MACH_PORT_NULL) mach_port_mod_refs(mach_task_self(), made->port, MACH_PORT_RIGHT_RECEIVE, -1);
    free(made);
}
const struct rmx_backend rmx_backend_iokit = {
    iokit_list,           iokit_identity,        iokit_open,          iokit_close,       iokit_command,
    iokit_destroy,        iokit_memory_add,      iokit_memory_remove, iokit_event_queue, iokit_doorbell_map,
    iokit_doorbell_unmap, iokit_flow_add,        iokit_flow_remove,   iokit_match_add,   iokit_match_remove,
    iokit_claim,          iokit_release,         iokit_port,          iokit_clock,       iokit_port_counters,
    iokit_port_discards,  iokit_steering,        iokit_icm_alloc,     iokit_icm_key,     iokit_port_group,
    iokit_module_read,    iokit_pause,           iokit_rate_add,      iokit_rate_remove, iokit_set_mtu,
    iokit_share,          iokit_attach,          iokit_events_open,   iokit_event_read,  iokit_events_close,
    iokit_transmit_add,   iokit_transmit_remove,
};
