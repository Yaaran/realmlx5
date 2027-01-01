/* SPDX-License-Identifier: Apache-2.0 */
/* Original lab tool: sets one of the native driver's run-time knobs through
 * the registry (root). No device I/O, no reinstall, no reboot.
 *
 * Usage:
 *   realmlx5 set [--interface enN|mcrdmaN] RealMLX5MaxReadRequestBytes 0|128|256|512|1024|2048|4096
 *   realmlx5 set [--interface enN|mcrdmaN] RealMLX5RelaxedOrdering 0|1
 *   realmlx5 set [--interface enN|mcrdmaN] RealMLX5AckRequestEveryPacket 0|1
 *   realmlx5 set [--interface enN] RealMLX5EthLroHardware 0|1
 *       1: the card merges received TCP/IPv4 segments itself, beside the
 *       driver's own merging; 0 (as at start, and again after an MTU change):
 *       the driver's merging alone. Changed on the running port.
 *   realmlx5 set [--interface enN] RealMLX5EthCqeCompression 0|1|2
 *       Compressed receive completions on the software-merge queues: 0 none,
 *       1 the layout the card prefers, 2 the basic layout (as at start).
 *       Taken when the queues are next created: the interface down and up.
 *   realmlx5 set [--interface enN] RealMLX5EthTxDirect 0|1
 *       1: each send queue is serviced on its own, and a sending thread
 *       posts its own frame (the default); 0: one pass over all of them
 *       at a time.
 *   realmlx5 set [--interface enN] RealMLX5EthTxWorkers 0..8
 *       threads that take send completions and post queued frames, apart
 *       from the receive thread; needs RealMLX5EthTxDirect 1.
 *       (both taken when the interface next goes down and up)
 *   realmlx5 set [--interface enN] RealMLX5EthTxWaitMicroseconds 0..5000
 *       how long a sender whose queue is full is held for room before the
 *       frame is refused; 0 refuses at once. Applies immediately.
 *   realmlx5 set [--interface enN|mcrdmaN] RealMLX5EthRssQueues 1..32
 *   realmlx5 set [--interface enN|mcrdmaN] RealMLX5EthTssQueues 1..32
 *   realmlx5 set [--interface enN|mcrdmaN] RealMLX5EthRxWorkers 1..16
 *       (set independently at Ethernet stage off, then run the stage walk)
 *   realmlx5 set [--interface enN|mcrdmaN] RealMLX5EthRxPrepareMode 0..3
 *       (experimental only: bit 0 times RX, bit 1 distributes buffer preparation)
 *   realmlx5 set [--interface enN|mcrdmaN] RealMLX5EthernetProfile performance|none
 *       (experimental only, clean off: apply the measured selectors, then
 *        issue the existing probe and ip stages; profile actual is live-only)
 *   realmlx5 set [--interface enN|mcrdmaN] --queues
 *       (one completed IP sample of the receive, send and worker counters)
 *   realmlx5 set [--interface enN|mcrdmaN] --rx-prep
 *       (one completed IP sample of experimental receive work and timings)
 *   realmlx5 set [--interface enN|mcrdmaN] RealMLX5EthLroTestFaultOnce 0|1
 *       (experimental builds only; the shipped kext refuses it)
 *   realmlx5 set [--interface enN|mcrdmaN]
 *
 * The enclosure exposes two CX5 functions. These settings affect every user of
 * one function, so a tool must never guess which one: with two functions the
 * interface name is required, and every request must match exactly one native
 * service. Prints the selected function and the driver's resulting registry
 * values for the campaign log. */
#include "realmlx5_sriov.h"

#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <ctype.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_SERVICES 16
#define MAX_RX_WORKERS 16u

struct Candidate {
    io_service_t service;
    char interface[40];
};

static bool copy_interface(io_service_t service, char *name, size_t bytes) {
    name[0] = '\0';
    CFTypeRef value =
        IORegistryEntryCreateCFProperty(service, CFSTR("RealMLX5AddressInterface"), kCFAllocatorDefault, 0);
    if (!value) return false;
    bool converted = false;
    if (CFGetTypeID(value) == CFStringGetTypeID())
        converted = CFStringGetCString(value, name, bytes, kCFStringEncodingUTF8);
    CFRelease(value);
    if (!converted) name[0] = '\0';
    return converted && name[0];
}

static bool system_owned(io_service_t service) {
    CFTypeRef mode = IORegistryEntryCreateCFProperty(service, CFSTR("RealMLX5EthernetMode"), kCFAllocatorDefault, 0);
    bool owned = false;
    if (mode) {
        if (CFGetTypeID(mode) == CFStringGetTypeID()) {
            char text[32];
            owned = CFStringGetCString(mode, text, sizeof text, kCFStringEncodingUTF8) && !strcmp(text, "system");
        }
        CFRelease(mode);
    }
    return owned;
}

static int compare_names(const void *a, const void *b) {
    const struct Candidate *left = a, *right = b;
    return strcmp(left->interface, right->interface);
}

static void list_names(const struct Candidate *found, unsigned count) {
    for (unsigned i = 0; i < count; ++i)
        fprintf(stderr, " %s", found[i].interface[0] ? found[i].interface : "<unnamed>");
    fputc('\n', stderr);
}

// Returns the one matching service, or 0 after explaining why none is unique.
static io_service_t select_service(const char *wanted) {
    io_iterator_t iterator = 0;
    if (IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceMatching("RealMLX5CX5Native"), &iterator) !=
        KERN_SUCCESS)
        return 0;
    struct Candidate found[MAX_SERVICES];
    unsigned count = 0;
    bool overflow = false;
    io_service_t service;
    while ((service = IOIteratorNext(iterator))) {
        if (count == MAX_SERVICES) {
            // Fail closed: selecting from an incomplete set could target the
            // wrong function. Drain the iterator and release everything.
            overflow = true;
            IOObjectRelease(service);
            continue;
        }
        found[count].service = service;
        copy_interface(service, found[count].interface, sizeof found[count].interface);
        ++count;
    }
    IOObjectRelease(iterator);
    if (overflow) {
        fputs("Too many native driver instances; refusing to guess\n", stderr);
        for (unsigned i = 0; i < count; ++i)
            IOObjectRelease(found[i].service);
        return 0;
    }
    if (!count) {
        fputs("Native driver not found\n", stderr);
        return 0;
    }
    qsort(found, count, sizeof found[0], compare_names);
    io_service_t chosen = 0;
    char chosen_name[40] = {0};
    unsigned matches = 0;
    for (unsigned i = 0; i < count; ++i) {
        if (wanted && strcmp(found[i].interface, wanted)) {
            IOObjectRelease(found[i].service);
            continue;
        }
        ++matches;
        if (!chosen) {
            chosen = found[i].service;
            snprintf(chosen_name, sizeof chosen_name, "%s", found[i].interface);
        } else
            IOObjectRelease(found[i].service);
    }
    if (matches == 1) {
        char selected[40] = {0};
        const bool copied = copy_interface(chosen, selected, sizeof selected);
        if (copied && selected[0] && !strcmp(selected, chosen_name) && (!wanted || !strcmp(selected, wanted)))
            return chosen;
        IOObjectRelease(chosen);
        fputs("The selected native function name changed or is unavailable; refusing to select it\n", stderr);
        return 0;
    }
    if (chosen) IOObjectRelease(chosen);
    if (!matches)
        fprintf(stderr, "No native function named %s; available:", wanted);
    else
        fputs("More than one native function matches; select one with --interface:", stderr);
    list_names(found, count);
    return 0;
}

static void usage(void) {
    fprintf(stderr,
            "Usage: realmlx5 set [--interface enN|mcrdmaN] KEY VALUE\n"
            "       realmlx5 set [--interface enN|mcrdmaN] [--queues | --rx-prep]\n"
            "At Ethernet stage off: RealMLX5EthRssQueues and RealMLX5EthTssQueues 1..32,\n"
            "RealMLX5EthRxWorkers 1..%u (at most the receive queue count).\n"
            "Experimental: RealMLX5EthRxPrepareMode 0..3 (1: timing, 2: parallel, 3: both).\n"
            "A change needs root; without KEY VALUE the tool only prints values.\n"
            "       realmlx5 set --boot [KEY [VALUE|default]]\n"
            "Settings read once when the driver starts, kept in the machine's non-volatile\n"
            "variables and used from the next restart: RealMLX5SriovVfs 0..6,\n"
            "RealMLX5SriovVfVectors and RealMLX5SriovPfVectors 0..64 (SR-IOV build only).\n",
            MAX_RX_WORKERS);
}

static bool counter(CFTypeRef value, unsigned long long *out) {
    long long n;
    if (!value || CFGetTypeID(value) != CFNumberGetTypeID() || CFNumberIsFloatType(value) ||
        !CFNumberGetValue(value, kCFNumberLongLongType, &n))
        return false;
    *out = CFNumberGetByteSize(value) <= 4 ? (uint32_t)n : (unsigned long long)n;
    return true;
}

static bool generation(io_service_t service, unsigned long long *gen) {
    CFTypeRef value = IORegistryEntryCreateCFProperty(service, CFSTR("RealMLX5EthRxGen"), NULL, 0);
    bool complete = counter(value, gen) && !(*gen & 1);
    if (value) CFRelease(value);
    return complete;
}

// Fetch the property table once, between two matching even generations.
// Reading hundreds of individual properties could span two publications.
static CFDictionaryRef queue_sample(io_service_t service, unsigned long long *gen) {
    CFMutableDictionaryRef props = NULL;
    unsigned long long first, last;
    if (!generation(service, &first) || IORegistryEntryCreateCFProperties(service, &props, NULL, 0) != KERN_SUCCESS ||
        !props || !generation(service, &last) || first != last ||
        !counter(CFDictionaryGetValue(props, CFSTR("RealMLX5EthRxGen")), gen) || *gen != first) {
        if (props) CFRelease(props);
        return NULL;
    }
    return props;
}

/* Print the per-queue counters of the Ethernet data path from one
 * consistent sample of the driver's registry properties. */
static bool show_queues(io_service_t service) {
    unsigned long long gen, rx, tx, workers, entries, overlaps;
    bool ok = false;
    CFDictionaryRef props = queue_sample(service, &gen);
    if (!props) {
        fputs("No complete queue sample; retry after the next IP statistics update\n", stderr);
        return false;
    }
    if (CFDictionaryGetValue(props, CFSTR("RealMLX5EthIP")) != kCFBooleanTrue ||
        !counter(CFDictionaryGetValue(props, CFSTR("RealMLX5EthRssQueuesActive")), &rx) || !rx || rx > 32 ||
        !counter(CFDictionaryGetValue(props, CFSTR("RealMLX5EthTssQueuesActive")), &tx) || !tx || tx > 32 ||
        !counter(CFDictionaryGetValue(props, CFSTR("RealMLX5EthRxWorkersActive")), &workers) || !workers ||
        workers > MAX_RX_WORKERS || workers > rx ||
        !counter(CFDictionaryGetValue(props, CFSTR("RealMLX5EthRqtEntries")), &entries) ||
        !counter(CFDictionaryGetValue(props, CFSTR("RealMLX5EthRxPollOverlaps")), &overlaps)) {
        fputs("Queue and worker counters require an active IP layout on a supporting driver\n", stderr);
        goto done;
    }
    const struct {
        const char *label, *prefix;
        unsigned count;
        const char *fields[9];
    } groups[] = {{"RQ",
                   "RxQ",
                   (unsigned)rx,
                   {"RQN", "Slots", "Credits", "Completions", "Bytes", "LroAggregates", "Drops", "Errors"}},
                  {"SQ",
                   "TxQ",
                   (unsigned)tx,
                   {"SQN", "Sent", "Completed", "Packets", "Bytes", "OffloadPosted", "LsoPosted", "Errors"}},
                  {"worker", "RxWorker", (unsigned)workers, {"Tid", "Cqes", "HelperCqes", "TakeoverCqes"}}};
    unsigned long long values[3][32][8];
    for (unsigned g = 0; g < 3; ++g) {
        for (unsigned i = 0; i < groups[g].count; ++i) {
            for (unsigned j = 0; groups[g].fields[j]; ++j) {
                CFStringRef key = CFStringCreateWithFormat(NULL, NULL, CFSTR("RealMLX5Eth%s%u%s"), groups[g].prefix, i,
                                                           groups[g].fields[j]);
                bool found = key && counter(CFDictionaryGetValue(props, key), &values[g][i][j]);
                if (key) CFRelease(key);
                if (!found) {
                    fprintf(stderr, "Missing %s%u %s counter\n", groups[g].label, i, groups[g].fields[j]);
                    goto done;
                }
            }
        }
    }
    char interface[40];
    CFTypeRef name = CFDictionaryGetValue(props, CFSTR("RealMLX5AddressInterface"));
    if (!name || CFGetTypeID(name) != CFStringGetTypeID() ||
        !CFStringGetCString(name, interface, sizeof interface, kCFStringEncodingUTF8) || !interface[0]) {
        fputs("Queue sample has no interface name\n", stderr);
        goto done;
    }
    printf("%s generation=%llu RQs=%llu SQs=%llu workers=%llu RQT=%llu poll-overlaps=%llu\n", interface, gen, rx, tx,
           workers, entries, overlaps);
    for (unsigned g = 0; g < 3; ++g) {
        for (unsigned i = 0; i < groups[g].count; ++i) {
            printf("%s%u", groups[g].label, i);
            if (!g) printf(" worker=%u", i % (unsigned)workers);
            for (unsigned j = 0; groups[g].fields[j]; ++j)
                printf(" %s=%llu", groups[g].fields[j], values[g][i][j]);
            putchar('\n');
        }
    }
    ok = true;
done:
    CFRelease(props);
    return ok;
}

// IP can change outside the queue publication. Reject a transitional layout
// even when the completed sample still carries the old configuration.
static bool active_rx_preparation(CFDictionaryRef props) {
    unsigned long long queues, workers, requested, active;
    return CFDictionaryGetValue(props, CFSTR("RealMLX5EthIP")) == kCFBooleanTrue &&
           CFDictionaryGetValue(props, CFSTR("RealMLX5EthRxFault")) == kCFBooleanFalse &&
           CFDictionaryGetValue(props, CFSTR("RealMLX5EthLroRawFault")) == kCFBooleanFalse &&
           counter(CFDictionaryGetValue(props, CFSTR("RealMLX5EthRssQueuesActive")), &queues) && queues &&
           queues <= 32 && counter(CFDictionaryGetValue(props, CFSTR("RealMLX5EthRxWorkersActive")), &workers) &&
           workers && workers <= MAX_RX_WORKERS && workers <= queues &&
           counter(CFDictionaryGetValue(props, CFSTR("RealMLX5EthRxPrepareMode")), &requested) &&
           counter(CFDictionaryGetValue(props, CFSTR("RealMLX5EthRxPrepareModeActive")), &active) &&
           requested == active && active <= 3 &&
           (active < 2 ||
            (workers > 1 && CFDictionaryGetValue(props, CFSTR("RealMLX5EthLroSoftware")) == kCFBooleanTrue));
}

// Report the entire group or nothing. Never mix counters from different
// publications, even if a missing property could be read separately.
static bool show_counters(io_service_t service, const char *prefix, const char *const *fields, unsigned count,
                          bool require_active_rx) {
    unsigned long long gen, values[count];
    CFDictionaryRef props = queue_sample(service, &gen);
    if (!props) return false;
    if (require_active_rx && !active_rx_preparation(props)) {
        CFRelease(props);
        return false;
    }
    for (unsigned i = 0; i < count; ++i) {
        CFStringRef key = CFStringCreateWithFormat(NULL, NULL, CFSTR("RealMLX5Eth%s%s"), prefix, fields[i]);
        bool found = key && counter(CFDictionaryGetValue(props, key), &values[i]);
        if (key) CFRelease(key);
        if (!found) {
            CFRelease(props);
            return false;
        }
    }
    CFRelease(props);
    printf("REALMLX5_SET RealMLX5EthRxGen=%llu\n", gen);
    for (unsigned i = 0; i < count; ++i)
        printf("REALMLX5_SET RealMLX5Eth%s%s=%llu\n", prefix, fields[i], values[i]);
    return true;
}

// Regular status also works before the first sample and on older builds.
static void show_tx_pressure(io_service_t service) {
    const char *fields[] = {"Enqueued",         "Full",
                            "FullDescriptors",  "FullSuper",
                            "FullOther",        "DmaBlocked",
                            "PressureAttempts", "PressureRecovered",
                            "Deferred",         "DeferredEthernet",
                            "DeferredVerbs"};
    (void)show_counters(service, "Tx", fields, sizeof(fields) / sizeof(fields[0]), false);
}

/* Print the receive-preparation counters and timings. */
static bool show_rx_prep(io_service_t service) {
    const char *fields[] = {"PrepareMode",
                            "PrepareModeActive",
                            "WorkersActive",
                            "Delivered",
                            "PrepParentDispatchNs",
                            "PrepParentPollNs",
                            "PrepJoinNs",
                            "PrepParentCopyNs",
                            "PrepParentCopyUnits",
                            "PrepParentCopyBytes",
                            "PrepCopyFailures",
                            "PrepHelperCopyNs",
                            "PrepHelperCopyUnits",
                            "PrepHelperCopyBytes",
                            "PrepHelperCopyFailures",
                            "PrepTakeoverCopyNs",
                            "PrepTakeoverCopyUnits",
                            "PrepTakeoverCopyBytes",
                            "PrepTakeoverCopyFailures",
                            "PrepCacheDiscards",
                            "PrepDeliveryNs",
                            "PrepPreparedUnits",
                            "PrepPreparedBytes",
                            "PrepFailures",
                            "PrepSubmitNs",
                            "PrepSubmitLists",
                            "PrepSubmitUnits",
                            "PrepSubmitFailures"};
    return show_counters(service, "Rx", fields, sizeof(fields) / sizeof(fields[0]), true);
}

static void show(io_service_t service, const char *key) {
    CFStringRef name = CFStringCreateWithCString(kCFAllocatorDefault, key, kCFStringEncodingUTF8);
    CFTypeRef value = IORegistryEntryCreateCFProperty(service, name, kCFAllocatorDefault, 0);
    CFRelease(name);
    if (!value) {
        printf("REALMLX5_SET %s=<absent>\n", key);
        return;
    }
    if (CFGetTypeID(value) == CFBooleanGetTypeID())
        printf("REALMLX5_SET %s=%d\n", key, CFBooleanGetValue(value) ? 1 : 0);
    else if (CFGetTypeID(value) == CFNumberGetTypeID()) {
        long long number = 0;
        CFNumberGetValue(value, kCFNumberLongLongType, &number);
        printf("REALMLX5_SET %s=%lld\n", key, number);
    } else if (CFGetTypeID(value) == CFStringGetTypeID()) {
        char buffer[600];
        if (CFStringGetCString(value, buffer, sizeof(buffer), kCFStringEncodingUTF8))
            printf("REALMLX5_SET %s=%s\n", key, buffer);
    }
    CFRelease(value);
}

/* realmlx5 set --boot: the settings the driver reads once at start. They are
 * kept as non-volatile variables named as the setting, digits only; the
 * driver uses one it finds in place of its personality's value. Nothing is
 * sent to the driver: the change is for the next restart. */
static int boot_settings(int argc, char **argv) {
    static const struct {
        const char *name;
        unsigned most;
    } known[] = {{"RealMLX5SriovVfs", 6},
                 {"RealMLX5SriovVfVectors", 64},
                 {"RealMLX5SriovPfVectors", 64},
                 /* Text, not a number (most 0): the virtual functions made
                  * each time the driver starts, as the arguments of `realmlx5
                  * sriov create` after the port, "6 guest" for one. */
                 {"RealMLX5SriovAtStart", 0}};
    const unsigned count = sizeof(known) / sizeof(known[0]);
    io_registry_entry_t options = IORegistryEntryFromPath(kIOMainPortDefault, "IODeviceTree:/options");
    if (!options) {
        fprintf(stderr, "The non-volatile variables are not available.\n");
        return 1;
    }
    int result = 0;
    if (argc <= 1) {
        for (unsigned i = 0; i < count; ++i) {
            char text[72] = "";
            CFStringRef key = CFStringCreateWithCString(kCFAllocatorDefault, known[i].name, kCFStringEncodingUTF8);
            CFTypeRef value = IORegistryEntryCreateCFProperty(options, key, kCFAllocatorDefault, 0);
            if (value && CFGetTypeID(value) == CFDataGetTypeID()) {
                CFIndex bytes = CFDataGetLength((CFDataRef)value);
                if (bytes > (CFIndex)sizeof(text) - 1) bytes = sizeof(text) - 1;
                memcpy(text, CFDataGetBytePtr((CFDataRef)value), (size_t)bytes);
            } else if (value && CFGetTypeID(value) == CFStringGetTypeID())
                CFStringGetCString((CFStringRef)value, text, sizeof(text), kCFStringEncodingUTF8);
            if (argc == 0 || !strcmp(argv[0], known[i].name))
                printf("%s: %s\n", known[i].name, value ? text : "not set (the build's default)");
            if (value) CFRelease(value);
            CFRelease(key);
        }
    } else {
        unsigned index = count;
        for (unsigned i = 0; i < count; ++i)
            if (!strcmp(argv[0], known[i].name)) index = i;
        const bool clear = !strcmp(argv[1], "default");
        const bool words = index < count && !known[index].most;
        char *end = NULL;
        const unsigned long number = clear || words ? 0 : strtoul(argv[1], &end, 10);
        /* The text of a setting that is one: every argument after the name. */
        char digits[64] = "";
        uint64_t command = 0;
        bool fits = true;
        if (words && !clear)
            for (int i = 1; i < argc; ++i) {
                const size_t used = strlen(digits);
                if (used + strlen(argv[i]) + 2 > sizeof(digits)) {
                    fits = false;
                    break;
                }
                snprintf(digits + used, sizeof(digits) - used, "%s%s", i > 1 ? " " : "", argv[i]);
            }
        if (index == count || (!words && argc != 2) || (clear && argc != 2) ||
            (!clear && !words && (!*argv[1] || *end || number > known[index].most)) ||
            (!clear && words && (!fits || !realmlx5_sriov_at_start(digits, strlen(digits), &command)))) {
            fprintf(stderr, "Not a start setting or not a value for it: %s %s\n", argv[0], argv[1]);
            result = 2;
        } else {
            if (!words) snprintf(digits, sizeof(digits), "%lu", number);
            CFStringRef name = CFStringCreateWithCString(kCFAllocatorDefault, known[index].name, kCFStringEncodingUTF8);
            CFStringRef value = CFStringCreateWithCString(kCFAllocatorDefault, digits, kCFStringEncodingUTF8);
            kern_return_t status = clear ? IORegistryEntrySetCFProperty(options, CFSTR("IONVRAM-DELETE-PROPERTY"), name)
                                         : IORegistryEntrySetCFProperty(options, name, value);
            /* Clearing one that was never set is not a failure. */
            if (clear && status == kIOReturnNotFound) status = KERN_SUCCESS;
            if (status == KERN_SUCCESS)
                (void)IORegistryEntrySetCFProperty(options, CFSTR("IONVRAM-FORCESYNCNOW-PROPERTY"), name);
            if (status != KERN_SUCCESS) {
                fprintf(stderr, "Could not change %s (0x%x); a change needs root.\n", known[index].name, status);
                result = 1;
            } else if (clear)
                printf("%s: back to the build's default from the next restart\n", known[index].name);
            else
                printf("%s: %s from the next restart\n", known[index].name, digits);
            CFRelease(value);
            CFRelease(name);
        }
    }
    IOObjectRelease(options);
    return result;
}

int main(int argc, char **argv) {
    if (argc > 1 && !strcmp(argv[1], "--boot")) {
        /* A name and a value, or a name and the words of a setting that is text. */
        if (argc > 4 && strcmp(argv[2], "RealMLX5SriovAtStart")) {
            usage();
            return 2;
        }
        return boot_settings(argc - 2, argv + 2);
    }
    const char *keys[] = {"RealMLX5MaxReadRequestBytes",
                          "RealMLX5RelaxedOrdering",
                          "RealMLX5AckRequestEveryPacket",
                          "RealMLX5EthernetStage",
                          "RealMLX5EthRun",
                          "RealMLX5EthSequence",
                          "RealMLX5EthFrameBytes",
                          "RealMLX5EthPeerMac",
                          "RealMLX5EthFrameCount",
                          "RealMLX5EthIPv6",
                          "RealMLX5EthRss",
                          "RealMLX5EthTss",
                          "RealMLX5EthLro",
                          "RealMLX5EthLroExperimental",
                          "RealMLX5EthLroLocal",
                          "RealMLX5EthLroPeer",
                          "RealMLX5EthLroPort",
                          "RealMLX5EthLroPeerPort",
                          "RealMLX5EthLroRawKpi",
                          "RealMLX5EthLroGeneral",
                          "RealMLX5EthLroTestFaultOnce",
                          "RealMLX5EthLroSoftware",
                          "RealMLX5EthRssQueues",
                          "RealMLX5EthTssQueues",
                          "RealMLX5EthRxWorkers",
                          "RealMLX5EthRxPrepareMode",
                          "RealMLX5EthernetProfile",
                          "RealMLX5EthLroHardware",
                          "RealMLX5EthProfileQueues",
                          "RealMLX5EthRxTicketRounds",
                          "RealMLX5EthRxWakePending",
                          "RealMLX5EthTxHandoff",
                          "RealMLX5EthTxSingleCopy",
                          "RealMLX5EthRxOwnInput",
                          "RealMLX5EthTxFullQuiet",
                          "RealMLX5EthTxFlowSpread",
                          "RealMLX5EthTxSlotReuse",
                          "RealMLX5EthTxNoCopy",
                          "RealMLX5EthTxNoCopyMapMegabytes",
                          "RealMLX5EthTxNoCopyPieces",
                          "RealMLX5EthTxNoCopySingleMin",
                          "RealMLX5SriovProbeTest",
                          "RealMLX5EthChannelSpare0",
                          "RealMLX5EthTxPollMicroseconds",
                          "RealMLX5EthChannels",
                          "RealMLX5EthRxLoanMinBytes",
                          "RealMLX5EthRxLoanPieceBytes",
                          "RealMLX5EthRxCqPeriodMicroseconds",
                          "RealMLX5EthRxCqCount",
                          "RealMLX5EthTxCqPeriodMicroseconds",
                          "RealMLX5EthTxCqCount",
                          "RealMLX5EthRxOutOfBufferRead",
                          "RealMLX5EthCqeCompression",
                          "RealMLX5KernelBlueFlameBytes",

                          "RealMLX5EthTxDirect",
                          "RealMLX5EthTxWorkers",
                          "RealMLX5EthTxWaitMicroseconds"};
    const unsigned key_count = sizeof(keys) / sizeof(keys[0]);
    const char *stage_names[] = {"off", "probe", "queues", "rx-test", "frame-test", "ip"};
    const char *wanted = NULL;
    int first = 1;
    if (argc > 1 && !strcmp(argv[1], "--interface")) {
        if (argc < 3) {
            usage();
            return 2;
        }
        wanted = argv[2];
        first = 3;
    }
    const int remaining = argc - first;
    const bool queues = remaining == 1 && !strcmp(argv[first], "--queues");
    const bool prep = remaining == 1 && !strcmp(argv[first], "--rx-prep");
    if (!queues && !prep && remaining != 0 && remaining != 2) {
        usage();
        return 2;
    }
    io_service_t service = select_service(wanted);
    if (!service) return 1;
    if (system_owned(service) && remaining == 2) {
        const bool device_wide =
            !strcmp(argv[first], "RealMLX5MaxReadRequestBytes") || !strcmp(argv[first], "RealMLX5RelaxedOrdering") ||
            !strcmp(argv[first], "RealMLX5AckRequestEveryPacket") || !strcmp(argv[first], "RealMLX5EthLroHardware") ||
            !strcmp(argv[first], "RealMLX5EthRxTicketRounds") || !strcmp(argv[first], "RealMLX5EthRxWakePending") ||
            !strcmp(argv[first], "RealMLX5EthTxHandoff") || !strcmp(argv[first], "RealMLX5EthTxSingleCopy") ||
            !strcmp(argv[first], "RealMLX5EthRxOwnInput") || !strcmp(argv[first], "RealMLX5EthTxFullQuiet") ||
            !strcmp(argv[first], "RealMLX5EthTxFlowSpread") || !strcmp(argv[first], "RealMLX5EthTxSlotReuse") ||
            !strcmp(argv[first], "RealMLX5EthTxNoCopy") || !strcmp(argv[first], "RealMLX5EthTxNoCopyMapMegabytes") ||
            !strcmp(argv[first], "RealMLX5EthTxNoCopyPieces") || !strcmp(argv[first], "RealMLX5EthTxNoCopySingleMin") ||
            !strcmp(argv[first], "RealMLX5SriovProbeTest") || !strcmp(argv[first], "RealMLX5EthChannelSpare0") ||
            !strcmp(argv[first], "RealMLX5EthTxPollMicroseconds") || !strcmp(argv[first], "RealMLX5EthChannels") ||
            !strcmp(argv[first], "RealMLX5EthRxLoanMinBytes") || !strcmp(argv[first], "RealMLX5EthRxLoanPieceBytes") ||
            !strncmp(argv[first], "RealMLX5EthRxCq", 15) || !strcmp(argv[first], "RealMLX5EthProfileQueues") ||
            !strcmp(argv[first], "RealMLX5EthRxOutOfBufferRead") || !strcmp(argv[first], "RealMLX5EthCqeCompression") ||
            !strcmp(argv[first], "RealMLX5KernelBlueFlameBytes");
        /* The send path's settings are per port and a managed port takes them. */
        const bool send_setting = !strncmp(argv[first], "RealMLX5EthTx", 13);
        if (!device_wide && !send_setting) {
            fputs("Managed enN: only RealMLX5MaxReadRequestBytes, RealMLX5RelaxedOrdering, "
                  "RealMLX5AckRequestEveryPacket, RealMLX5EthLroHardware, RealMLX5EthRxTicketRounds, "
                  "RealMLX5EthProfileQueues, RealMLX5EthRxOutOfBufferRead and RealMLX5EthCqeCompression are writable\n",
                  stderr);
            IOObjectRelease(service);
            return 2;
        }
    }
    if (queues || prep) {
        bool ok = queues ? show_queues(service) : show_rx_prep(service);
        if (prep && !ok)
            fputs("No complete RX preparation sample; check the experimental IP layout and retry\n", stderr);
        IOObjectRelease(service);
        return ok ? 0 : 1;
    }
    if (remaining == 2) {
        int index = -1;
        for (unsigned i = 0; i < key_count; ++i)
            if (!strcmp(argv[first], keys[i])) index = (int)i;
#if !REALMLX5_DEBUG
        /* Test settings: a debug build of the driver and of this tool takes them. */
        if (index >= 0 &&
            (!strcmp(argv[first], "RealMLX5EthTxNoCopyPieces") ||
             !strcmp(argv[first], "RealMLX5EthTxNoCopySingleMin") || !strcmp(argv[first], "RealMLX5SriovProbeTest") ||
             !strcmp(argv[first], "RealMLX5EthLroTestFaultOnce"))) {
            fputs("A test setting: only a debug build takes it\n", stderr);
            IOObjectRelease(service);
            return 2;
        }
#endif
        if (index < 0) {
            fputs("Unknown key\n", stderr);
            IOObjectRelease(service);
            return 2;
        }
        CFStringRef key = CFStringCreateWithCString(kCFAllocatorDefault, keys[index], kCFStringEncodingUTF8);
        CFTypeRef cf = NULL;
        if (index == 3) {
            bool known = false;
            for (unsigned i = 0; i < sizeof(stage_names) / sizeof(stage_names[0]); ++i)
                known |= !strcmp(argv[first + 1], stage_names[i]);
            if (!known) {
                fputs("Bad stage\n", stderr);
                CFRelease(key);
                IOObjectRelease(service);
                return 2;
            }
            cf = CFStringCreateWithCString(kCFAllocatorDefault, argv[first + 1], kCFStringEncodingUTF8);
        } else if (index == 7) {
            const char *text = argv[first + 1];
            bool ok = strlen(text) == 17;
            for (unsigned i = 0; ok && i < 17; ++i)
                ok = (i % 3 == 2) ? text[i] == ':' : isxdigit((unsigned char)text[i]);
            if (!ok) {
                fputs("Bad MAC\n", stderr);
                CFRelease(key);
                IOObjectRelease(service);
                return 2;
            }
            cf = CFStringCreateWithCString(kCFAllocatorDefault, text, kCFStringEncodingUTF8);
        } else if (index == 9 || !strcmp(keys[index], "RealMLX5EthLroHardware")) {
            if (strcmp(argv[first + 1], "0") && strcmp(argv[first + 1], "1")) {
                fputs("Bad value\n", stderr);
                CFRelease(key);
                IOObjectRelease(service);
                return 2;
            }
            cf = !strcmp(argv[first + 1], "1") ? kCFBooleanTrue : kCFBooleanFalse;
        } else if (!strcmp(keys[index], "RealMLX5EthCqeCompression")) {
            const char *text = argv[first + 1];
            if (strcmp(text, "0") && strcmp(text, "1") && strcmp(text, "2")) {
                fputs("RealMLX5EthCqeCompression must be 0 (none), 1 (the card's layout) or 2 (basic layout)\n",
                      stderr);
                CFRelease(key);
                IOObjectRelease(service);
                return 2;
            }
            const int number = text[0] - '0';
            cf = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &number);
        } else if (!strcmp(keys[index], "RealMLX5EthernetProfile")) {
            if (strcmp(argv[first + 1], "performance") && strcmp(argv[first + 1], "none")) {
                fputs("Profile must be performance or none\n", stderr);
                CFRelease(key);
                IOObjectRelease(service);
                return 2;
            }
            cf = CFStringCreateWithCString(kCFAllocatorDefault, argv[first + 1], kCFStringEncodingUTF8);
        } else if (!strcmp(keys[index], "RealMLX5EthRssQueues") || !strcmp(keys[index], "RealMLX5EthTssQueues") ||
                   !strcmp(keys[index], "RealMLX5EthRxWorkers") || !strcmp(keys[index], "RealMLX5EthRxPrepareMode")) {
            const char *text = argv[first + 1];
            const bool mode = !strcmp(keys[index], "RealMLX5EthRxPrepareMode");
            const unsigned minimum = mode ? 0 : 1;
            const unsigned maximum = mode ? 3 : !strcmp(keys[index], "RealMLX5EthRxWorkers") ? MAX_RX_WORKERS : 32;
            const unsigned long value = strtoul(text, NULL, 10);
            if (!*text || value < minimum || value > maximum || strspn(text, "0123456789") != strlen(text)) {
                fprintf(stderr, "%s must be a decimal integer from %u to %u\n", keys[index], minimum, maximum);
                CFRelease(key);
                IOObjectRelease(service);
                return 2;
            }
            const int number = (int)value;
            cf = CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &number);
        } else if (index >= 4) {
            char *end = NULL;
            unsigned long long value = strtoull(argv[first + 1], &end, 10);
            const bool ok = *argv[first + 1] && !*end &&
                            (index == 6                     ? (value >= 60 && value <= 9014)
                             : index == 8                   ? (value >= 1 && value <= 1000)
                             : (index == 16 || index == 17) ? (value >= 1 && value <= 65535)
                             : (index == 10 || index == 11 || index == 12 || index == 13 || index == 18 ||
                                index == 19 || index == 20 || index == 21)
                                 ? (value <= 1)
                                 /* The test value alone carries a word in its upper half. */
                                 : (value <= 0xffffffffull || !strcmp(argv[first], "RealMLX5SriovProbeTest")));
            if (!ok) {
                fputs("Bad value\n", stderr);
                CFRelease(key);
                IOObjectRelease(service);
                return 2;
            }
            cf = (CFTypeRef)CFNumberCreate(kCFAllocatorDefault, kCFNumberLongLongType, &value);
        } else {
            char *end = NULL;
            long value = strtol(argv[first + 1], &end, 10);
            const bool mrrs = !index && (value == 0 || value == 128 || value == 256 || value == 512 || value == 1024 ||
                                         value == 2048 || value == 4096);
            if (!*argv[first + 1] || *end || value < 0 || (index && value > 1) || (!index && !mrrs)) {
                fputs("Bad value\n", stderr);
                CFRelease(key);
                IOObjectRelease(service);
                return 2;
            }
            cf = index ? (CFTypeRef)(value ? kCFBooleanTrue : kCFBooleanFalse)
                       : (CFTypeRef)CFNumberCreate(kCFAllocatorDefault, kCFNumberLongType, &value);
        }
        CFDictionaryRef dictionary =
            CFDictionaryCreate(kCFAllocatorDefault, (const void **)&key, (const void **)&cf, 1,
                               &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
        kern_return_t result = IORegistryEntrySetCFProperties(service, dictionary);
        printf("REALMLX5_SET result=0x%x\n", result);
        CFRelease(dictionary);
        CFRelease(key);
        CFRelease(cf);
        if (result) {
            if (result == kIOReturnBusy || result == kIOReturnBadArgument || result == kIOReturnUnsupported)
                show(service, "RealMLX5EthernetRefusal");
            IOObjectRelease(service);
            return 1;
        }
    }
    char interface[40];
    copy_interface(service, interface, sizeof interface);
    printf("REALMLX5_SET interface=%s\n", interface[0] ? interface : "<unnamed>");
    show(service, "RealMLX5NativeVersion");
    show(service, "RealMLX5PCIePath");
    show(service, "RealMLX5MaxReadRequestRequested");
    show(service, "RealMLX5MaxReadRequestApplied");
    show(service, "RealMLX5RelaxedOrdering");
    show(service, "RealMLX5RelaxedOrderingRefused");
    show(service, "RealMLX5RelaxedOrderingKeys");
    show(service, "RealMLX5AckRequestEveryPacket");
    show(service, "RealMLX5EthernetStage");
    show(service, "RealMLX5EthernetRefusal");
    show(service, "RealMLX5EthernetProfile");
    show(service, "RealMLX5EthernetProfileActive");
    show(service, "RealMLX5EthQueuesOwned");
    show(service, "RealMLX5EthQueuesLive");
    show(service, "RealMLX5EthNicFlowTable");
    show(service, "RealMLX5EthVportGroupManager");
    show(service, "RealMLX5EthLogMaxRQ");
    show(service, "RealMLX5EthLogMaxSQ");
    show(service, "RealMLX5EthLogMaxTIR");
    show(service, "RealMLX5EthLogMaxTIS");
    show(service, "RealMLX5EthLogMaxWQ");
    show(service, "RealMLX5EthLogMaxRQTSize");
    show(service, "RealMLX5EthRqtEntries");
    show(service, "RealMLX5EthRss");
    show(service, "RealMLX5EthTss");
    show(service, "RealMLX5EthRssQueues");
    show(service, "RealMLX5EthTssQueues");
    show(service, "RealMLX5EthRssQueuesActive");
    show(service, "RealMLX5EthTssQueuesActive");
    show(service, "RealMLX5EthRssQueuesMax");
    show(service, "RealMLX5EthTssQueuesMax");
    show(service, "RealMLX5EthRxWorkers");
    show(service, "RealMLX5EthRxWorkersActive");
    show(service, "RealMLX5EthRxWorkersMax");
    show(service, "RealMLX5EthRxPrepareMode");
    show(service, "RealMLX5EthRxPrepareModeActive");
    show(service, "RealMLX5EthRxRingDropped");
    show(service, "RealMLX5EthRxRetryDrops");
    show(service, "RealMLX5EthRxLastStopDropped");
    show_tx_pressure(service);
    show(service, "RealMLX5EthTxDirect");
    show(service, "RealMLX5EthTxDirectActive");
    show(service, "RealMLX5EthTxWorkers");
    show(service, "RealMLX5EthTxWorkersActive");
    show(service, "RealMLX5EthTxWaitMicroseconds");
    show(service, "RealMLX5EthLro");
    show(service, "RealMLX5EthLroExperimental");
    show(service, "RealMLX5EthLroLocal");
    show(service, "RealMLX5EthLroPeer");
    show(service, "RealMLX5EthLroPort");
    show(service, "RealMLX5EthLroPeerPort");
    show(service, "RealMLX5EthLroRawKpi");
    show(service, "RealMLX5EthLroGeneral");
    show(service, "RealMLX5EthLroRawGuard");
    show(service, "RealMLX5EthLroRawFaults");
    show(service, "RealMLX5EthLroRawFault");
    show(service, "RealMLX5EthLroKpi");
    show(service, "RealMLX5EthLroAdvertised");
    show(service, "RealMLX5EthLroTestFaultOnce");
    show(service, "RealMLX5EthLroSoftware");
    show(service, "RealMLX5EthLroHardware");
    show(service, "RealMLX5EthCqeCompression");
    show(service, "RealMLX5EthCqeCompressionCap");
    show(service, "RealMLX5EthCqeCompressionActive");
    show(service, "RealMLX5EthRxCqeBlocks");
    show(service, "RealMLX5EthRxCqeBlockPackets");
    show(service, "RealMLX5EthRxCqeBlocksRefused");
    show(service, "RealMLX5EthRxHwLroAggregates");
    show(service, "RealMLX5EthRxHwLroSegments");
    show(service, "RealMLX5EthRxHwLroRejected");
    IOObjectRelease(service);
    return 0;
}
