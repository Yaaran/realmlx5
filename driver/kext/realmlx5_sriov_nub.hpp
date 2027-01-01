// SPDX-License-Identifier: Apache-2.0
// TEST ONLY, and only in a build defining REALMLX5_SRIOV. Reaching into the
// PCI family's private per-function record (IOPCIConfigEntry) to learn
// whether a virtual function can be given a macOS device, and with it a
// DART identity, the way an ordinary device gets one. Nothing here is a
// shipping path.
//
// The offsets are those of the arm64e IOPCIFamily that macOS 27.3 (26C62)
// and 27.3.1 (26C91) both ship (one binary, UUID F2B4F229-...), read from
// the debug information in each build's Kernel Debug Kit and checked
// against the code that fills a new device's record. They are NOT those of
// the public IOPCIFamily-726 source, which is older: there the record
// pointer is 8 bytes earlier and the record 8 bytes shorter, and a read
// through those offsets is a memory-tag fault, which is how this was
// learned. The debug information has three architectures; only the arm64e
// one describes the code that runs. On a build not listed in known_builds
// the same offsets are tried, and the registry says so
// (RealMLX5SriovLayoutRead = No).
#pragma once
#ifndef REALMLX5_SRIOV
#define REALMLX5_SRIOV 0
#endif
#if REALMLX5_SRIOV
#include <IOKit/pci/IOPCIDevice.h>
#include <libkern/OSByteOrder.h>
#include <string.h>
#include <libkern/sysctl.h>

extern "C" void *IOMallocTypeImpl(void *view);
extern "C" void IOFreeTypeImpl(void *view, void *address);

namespace realmlx5_pci_private {

// Builds whose IOPCIFamily layout was read from their Kernel Debug Kit.
constexpr const char *known_builds[] = {"26C62", "26C91"};
inline bool layout_known() {
    char build[32]{};
    size_t size = sizeof(build);
    if (sysctlbyname("kern.osversion", build, &size, nullptr, 0) || size > sizeof(build)) return false;
    build[sizeof(build) - 1] = 0;
    for (const char *known : known_builds)
        if (!strcmp(build, known)) return true;
    return false;
}

// IOPCIDevice::reserved, then IOPCIDeviceExpansionData::configEntry.
constexpr unsigned device_reserved = 160, expansion_config_entry = 128;
// IOPCIConfigEntry fields.
constexpr unsigned e_parent = 0, e_child = 8, e_peer = 16, e_host_bridge_entry = 24, e_root_port = 32, e_id = 40,
                   e_class = 44, e_space = 48, e_vendor = 52, e_express_block = 56, e_express_device_caps1 = 60,
                   e_express_device_caps2 = 64, e_host_bridge = 88, e_state = 328, e_header = 333,
                   e_support_hotplug = 337, e_clean64 = 339, e_mfd = 342, e_link_caps = 352, e_express_caps = 356,
                   e_express_payload = 358, e_express_read_request = 360, e_dt_entry = 368, e_dt_nub = 376,
                   e_size = 400;
// deviceState: what adding a child sets on its bridge, and on the root port.
constexpr uint32_t state_child_changed = 0x100, state_child_added = 0x200, state_root_changed = 0x2000;
// deviceState: the function's BARs have been sized. Set on a record made
// here so the family does not size them itself: it would find none on a
// virtual function, whose own BAR registers read zero, and would replace the
// range put there for it.
constexpr uint32_t state_ranges_probed = 0x800;
// IOPCIConfigEntry::ranges, one IOPCIRange pointer per BAR and then the ROM
// and a bridge's windows; and the fields of an IOPCIRange (128 bytes). A
// range's `allocations` starts out pointing at its own `end`, which with the
// zero after it is the end marker of its list of allocations.
constexpr unsigned e_ranges = 96;
constexpr unsigned r_start = 0, r_size = 8, r_total_size = 16, r_proposed_size = 32, r_end = 40, r_alignment = 56,
                   r_min_address = 64, r_max_address = 72, r_type = 80, r_next_sub_range = 96, r_allocations = 104,
                   r_bytes = 128;

inline uint8_t *config_entry(IOPCIDevice *device) {
    if (!device) return nullptr;
    auto *reserved = *reinterpret_cast<uint8_t **>(reinterpret_cast<uint8_t *>(device) + device_reserved);
    if (!reserved) return nullptr;
    return *reinterpret_cast<uint8_t **>(reserved + expansion_config_entry);
}
inline uint32_t u32(const uint8_t *e, unsigned off) {
    return *reinterpret_cast<const uint32_t *>(e + off);
}
inline uint8_t u8(const uint8_t *e, unsigned off) {
    return *(e + off);
}
inline void *ptr(const uint8_t *e, unsigned off) {
    return *reinterpret_cast<void *const *>(e + off);
}

// The family frees a function's record and its ranges into its own typed
// allocation zones, so a record it is to own must come from them: one from
// any other allocator is a wrong-zone free the day the function goes away
// (unplug, sleep, or being asked to). The descriptors of those zones
// (kalloc_type views, 64 bytes each: name pointer at 16, size at 44) sit in
// the family's constant data, the same segment as the exported
// IOPCIDevice::metaClass, at these distances from it in the one binary the
// known builds share. What is found there is checked before it is used: the
// size of the type, the size in the family's own "free" descriptor 64 bytes
// on, then the name.
constexpr intptr_t view_entry = 0x62588 - 0x5f208, view_range = 0x62608 - 0x5f208;
// A descriptor is taken for the one meant when its size is the type's and
// its name is the type's; only a size that already agrees has its name
// pointer followed. Looked for at the distance read and, the descriptors
// being an array, up to sixteen places either side of it.
inline bool view_is(const uint8_t *view, uint32_t bytes, const char *name) {
    // The kernel keeps an index of its own in the top byte of the size
    // once it has assigned the type a zone, which is why the size read
    // from the file was not what was found at run time.
    if ((u32(view, 44) & 0xffffffu) != bytes) return false;
    const auto *site = static_cast<const char *>(ptr(view, 16));
    return (reinterpret_cast<uintptr_t>(site) >> 40) == 0xfffffe && !strncmp(site, name, 32);
}
inline void *family_view(intptr_t distance, uint32_t bytes, const char *name, int *moved = nullptr) {
    const auto *view = reinterpret_cast<const uint8_t *>(&IOPCIDevice::metaClass) + distance;
    for (int step = 0; step <= 16; ++step)
        for (int sign = 1; sign >= -1; sign -= 2) {
            const uint8_t *at = view + intptr_t(sign * step) * 64;
            if (view_is(at, bytes, name)) {
                if (moved) *moved = sign * step;
                return const_cast<uint8_t *>(at);
            }
            if (!step) break;
        }
    return nullptr;
}
// What is at the distance read, for a report when it is not what was read.
inline void family_view_words(intptr_t distance, uint32_t words[6]) {
    const auto *view = reinterpret_cast<const uint8_t *>(&IOPCIDevice::metaClass) + distance;
    words[0] = u32(view, 40);
    words[1] = u32(view, 44);
    words[2] = u32(view, 16);
    words[3] = u32(view, 20);
    words[4] = u32(view + 64, 44);
    words[5] = u32(reinterpret_cast<const uint8_t *>(&IOPCIDevice::metaClass), 4);
}
inline uint32_t entry_rid(const uint8_t *e) {
    // space is bus<<16 | device<<11 | function<<8 in this family.
    const uint32_t space = u32(e, e_space);
    return (space >> 16 & 0xff) << 8 | (space >> 11 & 0x1f) << 3 | (space >> 8 & 7);
}
inline uint32_t device_rid(IOPCIDevice *device) {
    return uint32_t(device->getBusNumber()) << 8 | uint32_t(device->getDeviceNumber()) << 3 |
           device->getFunctionNumber();
}
// The bridge a function sits under, as a device.
inline IOPCIDevice *bridge_of(IOPCIDevice *device) {
    IOService *above = device ? device->getProvider() : nullptr;
    return OSDynamicCast(IOPCIDevice, above ? above->getProvider() : nullptr);
}

// The record's layout is as expected on this machine: the build is one
// whose layout was read, the function's own entry agrees field for field
// with what the public interface reports, and its parent is the very
// record its bridge's device points at.
inline bool layout_agrees(IOPCIDevice *device, char *why, size_t why_bytes) {
    // Not refused on a build whose records have not been read from its
    // debug kit (layout_known): tried, as the rest of the driver is on any
    // macOS 27 build. The checks below catch a record laid out otherwise
    // when its fields read as nonsense; when the pointers themselves have
    // moved, the first read here is a fault and the system panics.
    const uint8_t *e = config_entry(device);
    if (!e) {
        snprintf(why, why_bytes, "no config entry");
        return false;
    }
    const uint32_t rid = device_rid(device), seen = entry_rid(e);
    const uint32_t vendor = u32(e, e_vendor) & 0xffff;
    const uint8_t header = u8(e, e_header);
    const void *parent = ptr(e, e_parent);
    const uint32_t id = u32(e, e_id);
    if (seen != rid) {
        snprintf(why, why_bytes, "rid %#x != %#x", seen, rid);
        return false;
    }
    if (vendor != 0x15b3) {
        snprintf(why, why_bytes, "vendor %#x", vendor);
        return false;
    }
    if (header != 0 || !parent || !id) {
        snprintf(why, why_bytes, "header %u parent %d id %#x", header, parent != nullptr, id);
        return false;
    }
    IOPCIDevice *bridge = bridge_of(device);
    const uint8_t *above = bridge ? config_entry(bridge) : nullptr;
    if (!above || above != parent) {
        snprintf(why, why_bytes, "bridge record %s", above ? "is not this function's parent" : "missing");
        return false;
    }
    if (entry_rid(above) != device_rid(bridge)) {
        snprintf(why, why_bytes, "bridge rid %#x != %#x", entry_rid(above), device_rid(bridge));
        return false;
    }
    snprintf(why, why_bytes, "ok rid %#x id %#x class %#x express %#x; bridge rid %#x id %#x state %#x hotplug %#x",
             seen, id, u32(e, e_class), u32(e, e_express_block), entry_rid(above), u32(above, e_id),
             u32(above, e_state), u8(above, e_support_hotplug));
    return true;
}

} // namespace realmlx5_pci_private
#endif
