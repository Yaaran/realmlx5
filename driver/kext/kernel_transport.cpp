// Transport (declared in kernel_transport.hpp): the PCI function itself. Its
// registers, DMA buffers and their accounting, the PCIe link settings, and
// the command interface a firmware command goes down and its answer comes
// back on.
#include "kernel_transport.hpp"
#include "apple_build.hpp"
#include "command_wait.hpp"
#include "cx5_device.h"
#include "command_queue_ownership.hpp"
#include "pcie_payload.hpp"
#include <IOKit/IOLocks.h>
#include <kern/clock.h>
#include <libkern/OSByteOrder.h>
#include <libkern/c++/OSString.h>
#include <string.h>
#include <stdio.h>

namespace cx5_native {
namespace {
// One line per device function's mapper; a card has two, so eight cards.
struct {
    IOMapper *mapper;
    uint64_t bytes;
} own_books[16];
void own_account(IOMapper *mapper, int64_t change) {
    for (auto &line : own_books) {
        IOMapper *expected = nullptr;
        if (__atomic_load_n(&line.mapper, __ATOMIC_ACQUIRE) == mapper ||
            __atomic_compare_exchange_n(&line.mapper, &expected, mapper, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE) ||
            expected == mapper) {
            __atomic_fetch_add(&line.bytes, uint64_t(change), __ATOMIC_RELAXED);
            return;
        }
    }
}
} // namespace
uint64_t Buffer::mapped(IOMapper *mapper) {
    for (auto &line : own_books)
        if (__atomic_load_n(&line.mapper, __ATOMIC_ACQUIRE) == mapper)
            return __atomic_load_n(&line.bytes, __ATOMIC_RELAXED);
    return 0;
}
// Allocate zeroed memory the card will read or write, rounded up to whole
// 16 KiB pages, and map it for device access: `cpu` is the driver's
// address, `dma` the card's. Leaves nothing behind on failure.
IOReturn Buffer::allocate(IOMapper *mapper, uint64_t bytes) {
    if (memory || mapping || !mapper || !bytes || bytes > max_allocation_bytes) return kIOReturnBadArgument;
    size = (bytes + 16383) & ~uint64_t(16383);
    memory = IOBufferMemoryDescriptor::withOptions(kIODirectionInOut, size, 16384);
    if (!memory) return kIOReturnNoMemory;
    cpu = static_cast<uint8_t *>(memory->getBytesNoCopy());
    if (!cpu) {
        release();
        return kIOReturnNoMemory;
    }
    memset(cpu, 0, size);
    mapping =
        IODMACommand::withSpecification(kIODMACommandOutputHost64, 64, 0, IODMACommand::kMapped, size, 4096, mapper);
    if (!mapping) {
        release();
        return kIOReturnNoMemory;
    }
    auto result = mapping->setMemoryDescriptor(memory, true);
    if (!result) prepared = true;
    IODMACommand::Segment64 segment{};
    UInt64 offset = 0;
    UInt32 count = 1;
    if (!result) result = mapping->gen64IOVMSegments(&offset, &segment, &count);
    if (!result && (count != 1 || segment.fLength < size || offset < size || !segment.fIOVMAddr ||
                    (segment.fIOVMAddr & 4095) || segment.fIOVMAddr > UINT64_MAX - size))
        result = kIOReturnUnsupported;
    if (!result) {
        dma = segment.fIOVMAddr;
        through = mapper;
        own_account(mapper, int64_t(size));
    } else
        release();
    return result;
}

IOReturn Buffer::release() {
    if (mapping) {
        auto result = mapping->clearMemoryDescriptor(prepared);
        if (result) return result;
        prepared = false;
        mapping->release();
        mapping = nullptr;
    }
    if (memory) {
        memory->release();
        memory = nullptr;
    }
    if (through) {
        own_account(through, -int64_t(size));
        through = nullptr;
    }
    cpu = nullptr;
    dma = size = 0;
    return kIOReturnSuccess;
}

IOReturn Transport::attach(IOPCIDevice *device, IOService *owner) {
    if (pci_ || !device || !owner) return kIOReturnBadArgument;
    if (!supported_build()) return kIOReturnUnsupported;
    const uint16_t vendor = device->configRead16(0), part = device->configRead16(2);
    if (!realmlx5_supported_device(vendor, part)) return kIOReturnUnsupported;
    if (!device->open(owner)) return kIOReturnExclusiveAccess;
    pci_ = device;
    pci_->retain();
    owner_ = owner;
    opened_ = true;
    vendor_id_ = vendor;
    device_id_ = part;
    saved_command_ = pci_->configRead16(4);
    if (saved_command_ == UINT16_MAX) {
        close();
        return kIOReturnNoDevice;
    }
    command_saved_ = true;
    // Match the working DriverKit path: fresh functions can have BAR memory
    // decoding disabled. Enable it before any MMIO; defer bus mastering until
    // this driver has installed its own mapped command queue.
    pci_->configWrite16(4, saved_command_ | 2);
    if (!(pci_->configRead16(4) & 2)) {
        close();
        return kIOReturnNotReady;
    }
    bar_memory_ = pci_->getDeviceMemoryWithRegister(0x10);
    if (bar_memory_) {
        bar_memory_->retain();
        bar_bytes_ = bar_memory_->getLength();
        bar_ = map_bar_page(0, false);
    }
    mapper_ = IOMapper::copyMapperForDevice(pci_);
    if (!bar_ || !mapper_) {
        close();
        return kIOReturnNotReady;
    }
    return kIOReturnSuccess;
}

namespace {
// Walks the standard capability list for the PCI Express capability (id 0x10).
uint8_t express_capability(IOPCIDevice *device) {
    if (!device || !(device->configRead16(6) & 0x10)) return 0; // Status: capabilities list.
    uint8_t at = uint8_t(device->configRead8(0x34) & 0xfc);
    for (unsigned hop = 0; hop < 48 && at >= 0x40; ++hop) {
        const uint16_t header = device->configRead16(at);
        if ((header & 0xff) == 0x10) return at;
        at = uint8_t((header >> 8) & 0xfc);
    }
    return 0;
}
bool read_link(IOPCIDevice *device, PcieLink &link) {
    link = PcieLink{};
    if (auto *name = OSDynamicCast(OSString, device->getProperty("pcidebug")))
        strlcpy(link.name, name->getCStringNoCopy(), sizeof(link.name));
    else
        strlcpy(link.name, "?", sizeof(link.name));
    const uint8_t cap = express_capability(device);
    if (!cap) return false;
    const uint16_t control = device->configRead16(cap + 8), link_control = device->configRead16(cap + 0x10);
    if (control == 0xffff) return false;
    link.max_payload = 128u << ((control >> 5) & 7);
    link.max_read_request = 128u << ((control >> 12) & 7);
    link.relaxed_ordering = (control & 0x10) != 0;
    link.aspm_control = uint8_t(link_control & 3);
    link.valid = true;
    return true;
}
} // namespace
namespace {
// What the first function of the card found on the path, for the last one
// to put back. One card: a second card that asks is told no.
struct PayloadNode {
    IOPCIDevice *device;
    uint8_t capability;
    uint16_t control;
    uint32_t supported;
};
constexpr unsigned payload_node_limit = 12;
struct PayloadShared {
    IOLock *lock;
    unsigned users, count;
    uint32_t bytes;
    PayloadNode nodes[payload_node_limit];
    // Functions this driver has taken past this point and not yet closed:
    // the ones that may be doing I/O. The bus master bit does not say so,
    // the platform sets it before any driver starts.
    unsigned started;
};
PayloadShared payload_shared{IOLockAlloc(), 0, 0, 0, {}, 0};

bool is_bridge(IOPCIDevice *device) {
    return (device->configRead32(8) >> 16) == 0x0604;
}
// Each PCI device directly below a bridge: the bridge's driver sits between.
template <typename Each> bool below(IOPCIDevice *bridge, Each each) {
    bool all = true;
    OSIterator *drivers = bridge->getClientIterator();
    if (!drivers) return true;
    while (auto *driver = OSDynamicCast(IOService, drivers->getNextObject())) {
        OSIterator *children = driver->getClientIterator();
        if (!children) continue;
        while (auto *object = children->getNextObject())
            if (auto *child = OSDynamicCast(IOPCIDevice, object))
                if (!each(child)) all = false;
        children->release();
    }
    drivers->release();
    return all;
}
// A bridge with nothing but empty bridges below it: no device that could be
// left with a smaller payload size than the path above it.
bool empty_bridge(IOPCIDevice *device, unsigned depth) {
    if (depth > 6 || !is_bridge(device)) return false;
    return below(device, [depth](IOPCIDevice *child) { return empty_bridge(child, depth + 1); });
}
bool payload_add(IOPCIDevice *device, uint32_t bytes, const char *&why) {
    if (payload_shared.count >= payload_node_limit) {
        why = "path too long";
        return false;
    }
    const uint8_t cap = express_capability(device);
    if (!cap) {
        why = "a device on the path has no PCI Express capability";
        return false;
    }
    const uint32_t capabilities = device->configRead32(cap + 4);
    const uint16_t control = device->configRead16(cap + 8);
    if (capabilities == UINT32_MAX || control == 0xffff) {
        why = "a device on the path does not answer";
        return false;
    }
    if (bytes != cx5::payload_auto && cx5::payload_supported(capabilities) < bytes) {
        why = "a device on the path does not support the size";
        return false;
    }
    payload_shared.nodes[payload_shared.count++] =
        PayloadNode{device, cap, control, cx5::payload_supported(capabilities)};
    return true;
}
} // namespace
bool Transport::raise_payload(uint32_t bytes, char *note, size_t note_bytes) {
    const char *why = "";
    bool done = false;
    if (note && note_bytes) note[0] = 0;
    if (!pci_ || !payload_shared.lock) return !bytes;
    if (bytes && bytes != cx5::payload_auto && !cx5::payload_size_valid(bytes)) {
        why = "bad size";
        bytes = 0;
        IOLockLock(payload_shared.lock);
        if (!payload_counted_) {
            ++payload_shared.started;
            payload_counted_ = true;
        }
        IOLockUnlock(payload_shared.lock);
    } else {
        IOLockLock(payload_shared.lock);
        PayloadShared &shared = payload_shared;
        const bool others = shared.started > 0;
        if (!payload_counted_) {
            ++shared.started;
            payload_counted_ = true;
        }
        if (!bytes)
            done = true;
        else if (shared.users) {
            // The card's other function did it: join if this one was included.
            bool mine = false;
            for (unsigned i = 0; i < shared.count; ++i)
                mine = mine || shared.nodes[i].device == pci_;
            const uint8_t cap = express_capability(pci_);
            if (!mine || (bytes != cx5::payload_auto && shared.bytes != bytes))
                why = "another card holds the setting";
            else if (!cap || cx5::payload_set(pci_->configRead16(cap + 8)) != shared.bytes)
                why = "this function lost the setting";
            else {
                ++shared.users;
                bytes = shared.bytes;
                done = true;
            }
        } else if (others)
            why = "a function of the card is already running";
        else {
            shared.count = 0;
            shared.bytes = bytes;
            bool ok = true;
            // The card's functions: all of them, none doing I/O yet.
            IOService *parent = pci_->getProvider();
            OSIterator *functions = parent ? parent->getClientIterator() : nullptr;
            if (!functions) {
                ok = false;
                why = "no parent bridge";
            }
            while (ok && functions) {
                OSObject *object = functions->getNextObject();
                if (!object) break;
                auto *function = OSDynamicCast(IOPCIDevice, object);
                if (!function) continue;
                if (function->configRead16(0) != 0x15b3) {
                    ok = false;
                    why = "another device beside the card";
                } else
                    ok = payload_add(function, bytes, why);
            }
            if (functions) functions->release();
            const unsigned function_count = shared.count;
            // Every bridge above, and nothing else in use below any of them.
            IOPCIDevice *under = nullptr;
            for (IOService *node = parent; ok && node; node = node->getProvider()) {
                auto *bridge = OSDynamicCast(IOPCIDevice, node);
                if (!bridge) continue;
                IOPCIDevice *path = under;
                const PayloadNode *nodes = shared.nodes;
                if (!below(bridge, [path, nodes, function_count](IOPCIDevice *child) {
                        if (child == path) return true;
                        for (unsigned i = 0; !path && i < function_count; ++i)
                            if (nodes[i].device == child) return true;
                        return empty_bridge(child, 0);
                    })) {
                    ok = false;
                    why = "another device below the same root port";
                    break;
                }
                ok = payload_add(bridge, bytes, why);
                under = bridge;
            }
            if (ok && shared.count <= function_count) {
                ok = false;
                why = "no bridge above the card";
            }
            if (ok && bytes == cx5::payload_auto) {
                // The most the whole path supports; nothing to do when every
                // device is there already, and never a step down.
                uint32_t most = 4096, least_set = 4096;
                bool same = true;
                for (unsigned i = 0; i < shared.count; ++i) {
                    const uint32_t set = cx5::payload_set(shared.nodes[i].control);
                    if (shared.nodes[i].supported < most) most = shared.nodes[i].supported;
                    if (set < least_set) least_set = set;
                    same = same && set == cx5::payload_set(shared.nodes[0].control);
                }
                if (same && least_set >= most) {
                    ok = false;
                    why = "already the most the path supports";
                } else if (!same && least_set > most) {
                    ok = false;
                    why = "the path's sizes differ";
                } else
                    bytes = shared.bytes = most;
            }
            unsigned written = 0;
            for (; ok && written < shared.count; ++written) {
                const PayloadNode &node = shared.nodes[written];
                const uint16_t wanted = cx5::payload_control(node.control, bytes);
                node.device->configWrite16(node.capability + 8, wanted);
                if (node.device->configRead16(node.capability + 8) != wanted) {
                    ok = false;
                    why = "a device did not keep the size";
                    ++written;
                }
            }
            if (ok) {
                for (unsigned i = 0; i < shared.count; ++i)
                    shared.nodes[i].device->retain();
                shared.users = 1;
                done = true;
            } else {
                for (unsigned i = 0; i < written; ++i)
                    shared.nodes[i].device->configWrite16(shared.nodes[i].capability + 8, shared.nodes[i].control);
                shared.count = 0;
                shared.bytes = 0;
            }
        }
        IOLockUnlock(payload_shared.lock);
    }
    if (done) payload_applied_ = bytes;
    if (note && note_bytes) strlcpy(note, !done ? why : bytes ? "applied" : "", note_bytes);
    if (!done && !strcmp(why, "already the most the path supports")) return true;
    return done;
}
// Give up this function's part in the PCIe payload-size change. When the
// last function of the card lets go, every bridge on the path gets its own
// setting back.
void Transport::restore_payload() {
    if (!payload_shared.lock || (!payload_applied_ && !payload_counted_)) return;
    IOLockLock(payload_shared.lock);
    PayloadShared &shared = payload_shared;
    if (payload_counted_) {
        payload_counted_ = false;
        if (shared.started) --shared.started;
    }
    const bool held = payload_applied_ != 0;
    payload_applied_ = 0;
    if (held && shared.users && !--shared.users) {
        // The last function is closing and neither is doing I/O. A device
        // that has gone is skipped; the bridges that stay get their own
        // size back, so that whatever is plugged in next finds a path that
        // agrees with itself.
        for (unsigned i = 0; i < shared.count; ++i) {
            PayloadNode &node = shared.nodes[i];
            if (!node.device->isInactive()) {
                const uint16_t current = node.device->configRead16(node.capability + 8);
                if (current != 0xffff)
                    node.device->configWrite16(node.capability + 8, cx5::payload_restored(current, node.control));
            }
            node.device->release();
            node.device = nullptr;
        }
        shared.count = 0;
        shared.bytes = 0;
    }
    IOLockUnlock(payload_shared.lock);
}
bool Transport::configure_pcie(uint32_t bytes, char *text, size_t text_bytes) {
    if (!pci_ || !opened_ || !text || !text_bytes) return false;
    text[0] = 0;
    express_capability_ = express_capability(pci_);
    if (bytes) {
        if (bytes < 128 || bytes > 4096 || (bytes & (bytes - 1)) || !express_capability_) return false;
        const uint16_t control = pci_->configRead16(express_capability_ + 8);
        if (control == 0xffff) return false;
        if (!device_control_saved_) {
            saved_device_control_ = control;
            device_control_saved_ = true;
        }
        unsigned code = 0;
        while ((128u << code) < bytes)
            ++code;
        const uint16_t wanted = uint16_t((control & ~uint16_t(7u << 12)) | uint16_t(code << 12));
        pci_->configWrite16(express_capability_ + 8, wanted);
        if (pci_->configRead16(express_capability_ + 8) != wanted) return false;
        mrrs_applied_ = bytes;
    }
    // Device first, then each bridge up to the host bridge: the tunnel's
    // negotiated sizes are what a read across it is really limited by.
    size_t used = 0;
    unsigned depth = 0;
    IOService *node = pci_;
    while (node && depth < 8 && used < text_bytes) {
        if (auto *device = OSDynamicCast(IOPCIDevice, node)) {
            PcieLink link{};
            const bool ok = read_link(device, link);
            const int n = snprintf(text + used, text_bytes - used, "%s%s mps=%u mrrs=%u ro=%u aspm=%u%s",
                                   used ? " | " : "", link.name, link.max_payload, link.max_read_request,
                                   link.relaxed_ordering, link.aspm_control, ok ? "" : " (no express capability)");
            if (n < 0) break;
            used += size_t(n);
            ++depth;
        }
        node = node->getProvider();
    }
    return true;
}
IOMemoryMap *Transport::map_bar_page(uint64_t page_offset, bool write_combine) {
    // Only PCI BAR MMIO is mapped physically here; DMA buffers still use IOMapper.
    // A fresh, bounded descriptor avoids changing the PCI descriptor's named
    // entry cache mode. Never create a whole-BAR mapping or overlap UC and WC.
    constexpr uint64_t page_bytes = 16384;
    if (!bar_memory_ || (page_offset & (page_bytes - 1)) || bar_bytes_ < page_bytes ||
        page_offset > bar_bytes_ - page_bytes || (write_combine && !page_offset))
        return nullptr;
    IOByteCount contiguous = 0;
    const uint64_t physical = bar_memory_->getPhysicalSegment(page_offset, &contiguous, kIOMemoryMapperNone);
    if (!physical || (physical & (page_bytes - 1)) || contiguous < page_bytes || physical > UINT64_MAX - page_bytes)
        return nullptr;
    IOAddressRange range{physical, page_bytes};
    auto *memory = IOMemoryDescriptor::withOptions(&range, 1, 0, nullptr,
                                                   kIOMemoryTypePhysical64 | kIODirectionInOut | kIOMemoryMapperNone);
    if (!memory) return nullptr;
    const auto cache = write_combine ? kIOMapWriteCombineCache : kIOMapInhibitCache;
    auto *mapping = memory->createMappingInTask(kernel_task, 0, kIOMapAnywhere | cache, 0, page_bytes);
    memory->release(); // The successful mapping retains its bounded descriptor.
    if (!mapping) return nullptr;
    const auto options = mapping->getMapOptions();
    if (mapping->getLength() != page_bytes || !mapping->getVirtualAddress() || (options & kIOMapCacheMask) != cache ||
        (options & kIOMapReadOnly)) {
        mapping->release();
        return nullptr;
    }
    return mapping;
}

IOMemoryDescriptor *Transport::bar_page_descriptor(uint64_t page_offset) {
    constexpr uint64_t page_bytes = 16384;
    if (!ready() || !bar_memory_ || (page_offset & (page_bytes - 1)) || page_offset < page_bytes ||
        bar_bytes_ < page_bytes || page_offset > bar_bytes_ - page_bytes || page_offset == bf_base_)
        return nullptr;
    IOByteCount contiguous = 0;
    const uint64_t physical = bar_memory_->getPhysicalSegment(page_offset, &contiguous, kIOMemoryMapperNone);
    if (!physical || (physical & (page_bytes - 1)) || contiguous < page_bytes || physical > UINT64_MAX - page_bytes)
        return nullptr;
    IOAddressRange range{physical, page_bytes};
    return IOMemoryDescriptor::withOptions(&range, 1, 0, nullptr,
                                           kIOMemoryTypePhysical64 | kIODirectionInOut | kIOMemoryMapperNone);
}

bool Transport::configure_eth_uar(uint64_t uar_offset) {
    // Configured once per open; the page is released with the transport.
    if (!ready() || !bar_ || eth_map_ || uar_offset < 16384 || (uar_offset & 4095) || bar_bytes_ < 4096 ||
        uar_offset > bar_bytes_ - 4096)
        return false;
    auto *mapping = map_bar_page(uar_offset & ~uint64_t(16383), false);
    if (!mapping) return false;
    eth_map_ = mapping;
    eth_base_ = uar_offset & ~uint64_t(16383);
    eth_uar_ = uar_offset;
    return true;
}

bool Transport::configure_eth_uar2(uint64_t uar_offset) {
    // Same validation as the first page, and independent of it: a second
    // mapping is needed when the two pages do not share a 16 KiB window.
    if (!ready() || !bar_ || eth_map2_ || uar_offset < 16384 || (uar_offset & 4095) || bar_bytes_ < 4096 ||
        uar_offset > bar_bytes_ - 4096)
        return false;
    auto *mapping = map_bar_page(uar_offset & ~uint64_t(16383), false);
    if (!mapping) return false;
    eth_map2_ = mapping;
    eth_base2_ = uar_offset & ~uint64_t(16383);
    eth_uar2_ = uar_offset;
    return true;
}

bool Transport::map_uar(uint64_t page_offset, bool write_combine) {
    if (bf_map_ || page_offset < 16384) return false;
    auto *mapping = map_bar_page(page_offset, write_combine);
    if (!mapping) return false;
    bf_map_ = mapping;
    bf_base_ = page_offset;
    bf_options_ = mapping->getMapOptions();
    return true;
}

uint32_t Transport::read32(uint64_t offset) const {
    if (!pci_ || pci_->isInactive() || asleep || detached() || !bar_ || bar_->getLength() < 4 || (offset & 3) ||
        offset > bar_->getLength() - 4)
        return UINT32_MAX;
    auto address = reinterpret_cast<volatile uint32_t *>(bar_->getVirtualAddress() + offset);
    return OSSwapBigToHostInt32(*address);
}

bool Transport::write32(uint64_t offset, uint32_t value) {
    if (!pci_ || pci_->isInactive() || asleep || detached() || !bar_ || bar_->getLength() < 4 || (offset & 3) ||
        offset > bar_->getLength() - 4)
        return false;
    auto address = reinterpret_cast<volatile uint32_t *>(bar_->getVirtualAddress() + offset);
    *address = OSSwapHostToBigInt32(value);
    publish_dma();
    return true;
}

// Start the command channel: allocate the command queue, switch on memory
// space and bus mastering, hand the queue's address to the firmware and
// wait up to a second for it to report ready.
IOReturn Transport::open() {
    if (detached() || queue_.memory || quarantined) return kIOReturnNotReady;
    // A card that has just been powered (a wake from sleep) or reset is still
    // starting its firmware and does not keep a queue address written to it
    // until that is done. Wait for it first, as Linux does (wait_fw_init
    // before the command interface is enabled); it is a single read on a
    // card that is already up.
    for (unsigned i = 0;; ++i) {
        const uint32_t starting = read32(0x1fc);
        if (starting != UINT32_MAX && !(starting & 0x80000000)) break;
        if (i >= 20000 || !pci_ || pci_->isInactive()) return kIOReturnNotReady;
        IOSleep(1);
    }
    const uint32_t high = read32(0x10), low = read32(0x14);
    pci_->setProperty("RealMLX5NativeCommandQueueHigh", high, 32);
    pci_->setProperty("RealMLX5NativeCommandQueueLow", low, 32);
    if (high == UINT32_MAX || low == UINT32_MAX) return kIOReturnNoDevice;
    if (!command_queue_available(high, low)) return kIOReturnBusy;
    // The queue register's low byte names its geometry: 2^n entries in the
    // high nibble, 2^n bytes each in the low one. A second entry carries the
    // page commands that answer firmware while the first is still waiting.
    {
        const unsigned log_slots = (low >> 4) & 0xf, log_stride = low & 0xf;
        side_offset_ = log_slots >= 1 && log_stride >= 6 && log_stride <= 11 ? uint32_t(1) << log_stride : 0;
    }
    auto result = queue_.allocate(mapper_, 65536);
    if (result) return result;
    publish_dma();
    // Enable memory space and bus mastering before handing the queue address
    // to firmware, as Linux mlx5 does. A ConnectX-5 (15b3:1017) leaves the
    // address unlatched otherwise; the CX5 Ex accepted either order.
    pci_->configWrite16(4, saved_command_ | 2 | 4);
    if (!(pci_->configRead16(4) & 4)) return kIOReturnNotReady;
    if (!write32(0x10, uint32_t(queue_.dma >> 32)) || !write32(0x14, uint32_t(queue_.dma))) {
        quarantined = true;
        return kIOReturnNoDevice;
    }
    bound_ = true;
    if (read32(0x10) != uint32_t(queue_.dma >> 32) || (read32(0x14) & 0xfffff000) != uint32_t(queue_.dma))
        return kIOReturnIOError;
    for (unsigned i = 0; i < 1000; ++i) {
        if (!(read32(0x1fc) & 0x80000000)) return kIOReturnSuccess;
        IOSleep(1);
    }
    return kIOReturnNotReady;
}

bool Transport::execute(const uint8_t *in, size_t in_bytes, uint8_t *out, size_t out_bytes) {
    return run(in, in_bytes, out, out_bytes, nullptr);
}

bool Transport::execute_long(const uint8_t *in, size_t in_bytes, uint8_t *out, size_t out_bytes) {
    if (in_bytes <= cx5::max_command_bytes) return run(in, in_bytes, out, out_bytes, nullptr);
    last = {};
    if (!in || !out || out_bytes != 16 || in_bytes > cx5::max_long_command_bytes || !ready() || !mapper_) {
        last.transport_error = uint32_t(cx5::Error::invalid_length);
        return false;
    }
    auto *chain = new Buffer{};
    if (!chain) {
        last.transport_error = uint32_t(cx5::Error::busy);
        return false;
    }
    if (chain->allocate(mapper_, uint64_t(cx5::mailbox_count(in_bytes)) * cx5::mailbox_stride)) {
        delete chain;
        last.transport_error = uint32_t(cx5::Error::busy);
        return false;
    }
    const bool ok = run(in, in_bytes, out, out_bytes, chain);
    // Quarantine means the command's fate is unknown: leave the chain mapped
    // for the life of the device rather than unmap memory firmware may read.
    if (!quarantined && chain->release() == kIOReturnSuccess) delete chain;
    return ok;
}

bool Transport::run(const uint8_t *in, size_t in_bytes, uint8_t *out, size_t out_bytes, Buffer *long_chain) {
    last = {};
    if (!in || !out || in_bytes < 16 || out_bytes < 16 || !ready()) return false;
    last.opcode = uint16_t(cx5::read_be32(in) >> 16);
    // Requests that arrived while no command was waiting are answered first.
    // The service may run a command of its own on this slot (pages going
    // back to firmware): this command's record starts after it.
    if (service_ && !servicing_) {
        servicing_ = true;
        service_(service_context_);
        servicing_ = false;
        last = {};
        last.opcode = uint16_t(cx5::read_be32(in) >> 16);
    }
    if (quarantined) {
        last.transport_error = uint32_t(cx5::Error::timeout);
        return false;
    }
    // The token is this command's own: a page command issued during the wait
    // takes the next one.
    if (++token_ == 0) ++token_;
    const uint8_t token = token_;
    constexpr size_t chain = cx5::max_mailboxes * cx5::mailbox_stride;
    auto error = cx5::Error::none;
    const uint64_t input_dma = long_chain ? long_chain->dma : queue_.dma + 0x1000;
    if (long_chain)
        error = cx5::prepare_mailboxes(long_chain->cpu, long_chain->size, long_chain->dma, in + 16, in_bytes - 16,
                                       token, true);
    else if (in_bytes > 16)
        error = cx5::prepare_mailboxes(queue_.cpu + 0x1000, chain, queue_.dma + 0x1000, in + 16, in_bytes - 16, token);
    if (out_bytes > 16 && error == cx5::Error::none)
        error = cx5::prepare_mailboxes(queue_.cpu + 0x5000, chain, queue_.dma + 0x5000, nullptr, out_bytes - 16, token);
    if (error == cx5::Error::none)
        error = cx5::encode_command(queue_.cpu, in, in_bytes, out_bytes, token, in_bytes > 16 ? input_dma : 0,
                                    out_bytes > 16 ? queue_.dma + 0x5000 : 0, long_chain != nullptr);
    if (error != cx5::Error::none) {
        last.transport_error = uint32_t(error);
        return false;
    }
    publish_dma();
    if (!write32(0x18, 1) || read32(0) == UINT32_MAX) {
        last.transport_error = uint32_t(cx5::Error::removed);
        quarantined = true;
        return false;
    }
    in_flight_ = true;
    const auto waited = cx5::wait_command(
        [&] {
            if (!(static_cast<volatile uint8_t *>(queue_.cpu)[63] & 1)) return true;
            if (service_ && !servicing_ && !quarantined) {
                servicing_ = true;
                service_(service_context_);
                servicing_ = false;
            }
            return false;
        },
        [&] { return !pci_ || pci_->isInactive(); }, [](unsigned us) { IODelay(us); }, [](unsigned ms) { IOSleep(ms); },
        last.polls,
        // A minute, as Linux gives every command (MLX5_CMD_TIMEOUT_MSEC):
        // a timeout quarantines the device, and firmware that is slow under
        // load has still answered within it.
        60040u);
    in_flight_ = false;
    auto fault = [&] {
        if (!fault_opcode) {
            fault_opcode = last.opcode;
            fault_error = last.transport_error;
            fault_polls = last.polls;
            fault_stamp();
        }
    };
    if (waited == cx5::CommandWait::complete) {
        acquire_dma();
        last.completed = 1;
        if (queue_.cpu[60] != token)
            error = cx5::Error::token_mismatch;
        else if ((last.delivery_status = queue_.cpu[63] >> 1))
            error = cx5::Error::delivery;
        else if (cx5::read_be32(queue_.cpu + 56) != out_bytes)
            error = cx5::Error::invalid_length;
        if (error == cx5::Error::none) {
            last.firmware_status = queue_.cpu[32];
            last.syndrome = cx5::read_be32(queue_.cpu + 36);
            memcpy(out, queue_.cpu + 32, 16);
            if (out_bytes > 16 && !last.firmware_status)
                error = cx5::collect_mailboxes(queue_.cpu + 0x5000, chain, queue_.dma + 0x5000, out + 16,
                                               out_bytes - 16, token);
        }
        last.transport_error = uint32_t(error);
        if (error != cx5::Error::none) {
            quarantined = true;
            fault();
        }
        const bool ok = error == cx5::Error::none && !last.firmware_status;
        if (ok && last.opcode == 0x104) enabled = true;
        if (ok && last.opcode == 0x105) enabled = false;
        if (ok && last.opcode == 0x102) initialized = true;
        if (ok && last.opcode == 0x103) initialized = false;
        return ok;
    }
    last.transport_error = uint32_t(waited == cx5::CommandWait::removed ? cx5::Error::removed : cx5::Error::timeout);
    quarantined = true; // Preserve all possibly live DMA until confirmed teardown.
    fault();
    return false;
}

bool Transport::execute_side(const uint8_t *in, size_t in_bytes, uint8_t *out, size_t out_bytes) {
    if (in_bytes > 16 + 2048) return false;
    return side(in, in_bytes, out, out_bytes, nullptr);
}
bool Transport::execute_side_long(const uint8_t *in, size_t in_bytes, uint8_t *out) {
    if (in_bytes <= 16 + 2048) return side(in, in_bytes, out, 16, nullptr);
    side_status = 0;
    if (!in || !out || in_bytes > cx5::max_long_command_bytes || !side_offset_ || !ready() || quarantined || !mapper_)
        return false;
    auto *chain = new Buffer{};
    if (!chain) return false;
    if (chain->allocate(mapper_, uint64_t(cx5::mailbox_count(in_bytes)) * cx5::mailbox_stride)) {
        delete chain;
        return false;
    }
    const bool ok = side(in, in_bytes, out, 16, chain);
    // Quarantine means the command's fate is unknown: the chain stays mapped
    // rather than unmap memory firmware may read.
    if (!quarantined && chain->release() == kIOReturnSuccess) delete chain;
    return ok;
}
// Run one command on the second command slot while the first is still
// waiting for its answer. Used for the page commands that answer the
// firmware; `chain` carries an input too long for the slot's own area.
// False with side_status set on a fault.
bool Transport::side(const uint8_t *in, size_t in_bytes, uint8_t *out, size_t out_bytes, Buffer *chain) {
    side_status = 0;
    constexpr size_t area = 0x9000, capacity = 4 * cx5::mailbox_stride;
    if (!in || !out || in_bytes < 16 || (!chain && in_bytes > 16 + 2048) || out_bytes < 16 || out_bytes > 16 + 2048 ||
        (in_bytes > 16 && out_bytes > 16) || !side_offset_ || !ready() || quarantined)
        return false;
    if (++token_ == 0) ++token_;
    const uint8_t token = token_;
    auto *entry = queue_.cpu + side_offset_;
    auto error = cx5::Error::none;
    if (chain)
        error = cx5::prepare_mailboxes(chain->cpu, chain->size, chain->dma, in + 16, in_bytes - 16, token, true);
    else if (in_bytes > 16)
        error = cx5::prepare_mailboxes(queue_.cpu + area, capacity, queue_.dma + area, in + 16, in_bytes - 16, token);
    if (out_bytes > 16)
        error = cx5::prepare_mailboxes(queue_.cpu + area, capacity, queue_.dma + area, nullptr, out_bytes - 16, token);
    if (error == cx5::Error::none)
        error = cx5::encode_command(entry, in, in_bytes, out_bytes, token,
                                    chain           ? chain->dma
                                    : in_bytes > 16 ? queue_.dma + area
                                                    : 0,
                                    out_bytes > 16 ? queue_.dma + area : 0, chain != nullptr);
    if (error != cx5::Error::none) return false;
    publish_dma();
    // The second slot's own faults: bit 16 marks them, the error is which of
    // the three checks below it was (removed, timeout, bad completion).
    auto fault = [&](cx5::Error why, uint32_t polls) {
        if (!fault_opcode) {
            fault_opcode = 0x10000u | (uint32_t(in[0]) << 8) | in[1];
            fault_error = uint32_t(why);
            fault_polls = polls;
            fault_stamp();
        }
        quarantined = true;
        return false;
    };
    if (!write32(0x18, 2) || read32(0) == UINT32_MAX) return fault(cx5::Error::removed, 0);
    uint32_t polls = 0;
    const auto waited = cx5::wait_command([&] { return !(static_cast<volatile uint8_t *>(entry)[63] & 1); },
                                          [&] { return !pci_ || pci_->isInactive(); }, [](unsigned us) { IODelay(us); },
                                          [](unsigned ms) { IOSleep(ms); }, polls, 60040u);
    if (waited != cx5::CommandWait::complete)
        return fault(waited == cx5::CommandWait::removed ? cx5::Error::removed : cx5::Error::timeout, polls);
    acquire_dma();
    if (entry[60] != token) return fault(cx5::Error::token_mismatch, polls);
    if ((entry[63] >> 1) || cx5::read_be32(entry + 56) != out_bytes) return fault(cx5::Error::delivery, polls);
    side_status = entry[32];
    memcpy(out, entry + 32, 16);
    if (side_status) return false;
    if (out_bytes > 16 && cx5::collect_mailboxes(queue_.cpu + area, capacity, queue_.dma + area, out + 16,
                                                 out_bytes - 16, token) != cx5::Error::none)
        return fault(cx5::Error::delivery, polls);
    return true;
}

void Transport::fault_stamp() {
    clock_sec_t seconds = 0;
    clock_usec_t micro = 0;
    clock_get_calendar_microtime(&seconds, &micro);
    fault_time = uint64_t(seconds);
}

IOReturn Transport::reset_function() {
    // Stages, published as RealMLX5ResetStage: 1 not open, 2 gone, 3 the
    // function has no function-level reset, 4 the device did not come back,
    // 5 its configuration space shows no reset, 6 firmware still starting
    // after ten seconds, 7 it would not let go of the command queue
    // address, 8 done.
    reset_stage = 1;
    if (!pci_ || !opened_ || !bar_ || bar_->getLength() < 0x200) return kIOReturnNotReady;
    if (reset_done_) {
        reset_stage = 8;
        return kIOReturnSuccess;
    }
    reset_stage = 2;
    if (pci_->configRead16(0) == 0xffff) return kIOReturnNoDevice;
    reset_stage = 3;
    // Device Capabilities bit 28: Function Level Reset Capability.
    if (!express_capability_ || !(pci_->configRead32(express_capability_ + 4) & (uint32_t(1) << 28)))
        return kIOReturnUnsupported;
    // Nothing more goes to the device from here: ready() is false.
    quarantined = true;
    auto *base = reinterpret_cast<volatile uint32_t *>(bar_->getVirtualAddress());
    // MSI-X vectors live in device memory and a reset clears them. Where the
    // table is inside the control mapping, keep it and put back what the
    // system's restore leaves different.
    constexpr unsigned kept_vectors = 64;
    uint32_t vectors[kept_vectors * 4];
    unsigned kept = 0;
    uint32_t table = 0;
    uint8_t msix = 0;
    if (pci_->findPCICapability(0x11, &msix) && msix) {
        const uint32_t where = pci_->configRead32(msix + 4);
        const unsigned count = (pci_->configRead16(msix + 2) & 0x7ff) + 1;
        table = where & ~uint32_t(7);
        const unsigned keep = count < kept_vectors ? count : kept_vectors;
        if (!(where & 7) && uint64_t(table) + keep * 16 <= bar_->getLength()) {
            kept = keep;
            for (unsigned i = 0; i < kept * 4; ++i)
                vectors[i] = base[table / 4 + i];
        }
    }
    // Bus mastering off: the function can no longer read or write memory.
    // Then wait out its transactions (Device Status bit 5), as pcie_flr does.
    const uint16_t command = pci_->configRead16(4);
    pci_->configWrite16(4, uint16_t(command & ~4));
    // What a reset clears in configuration space and this driver depends
    // on: the six address registers, cache line and interrupt line, and the
    // MSI-X control word. The system's own save and restore is used as
    // well; these are compared afterwards and written back where it left
    // them different.
    uint32_t bars[6];
    for (unsigned i = 0; i < 6; ++i)
        bars[i] = pci_->configRead32(uint8_t(0x10 + i * 4));
    const uint8_t cache_line = pci_->configRead8(0x0c), interrupt_line = pci_->configRead8(0x3c);
    const uint16_t msix_control = msix ? pci_->configRead16(msix + 2) : 0;
    const uint16_t link_control = pci_->configRead16(express_capability_ + 0x10);
    for (unsigned i = 0; i < 50 && (pci_->configRead16(express_capability_ + 10) & 0x20); ++i)
        IOSleep(10);
    (void)pci_->saveDeviceState();
    // Device Control bit 15: Initiate Function Level Reset.
    pci_->configWrite16(express_capability_ + 8, uint16_t(pci_->configRead16(express_capability_ + 8) | 0x8000));
    IOSleep(150);
    reset_stage = 4;
    bool back = false;
    for (unsigned i = 0; i < 300 && !back; ++i) {
        const uint16_t id = pci_->configRead16(0);
        back = id != 0xffff && id == vendor_id_;
        if (!back) IOSleep(10);
    }
    if (!back) return kIOReturnNoDevice;
    // A function-level reset clears the command register and the address
    // registers (PCIe: all of the function's state that is not sticky).
    // Memory decoding was on before it; that it is off now, or the first
    // address register changed, is the proof that the reset happened. The
    // device's own queue register is not: it returns to a value of its own
    // (0x80000156 on the ConnectX-5 Ex), not to zero.
    reset_stage = 5;
    {
        const uint16_t command_after = pci_->configRead16(4);
        const uint32_t bar_after = pci_->configRead32(0x10);
        pci_->setProperty("RealMLX5ResetCommandAfter", command_after, 16);
        pci_->setProperty("RealMLX5ResetAddressAfter", bar_after, 32);
        if ((command_after & 2) && bar_after == bars[0]) {
            // Not reset. Bus mastering stays off and the port quarantined.
            return kIOReturnIOError;
        }
    }
    (void)pci_->restoreDeviceState();
    {
        unsigned rewritten = 0;
        for (unsigned i = 0; i < 6; ++i)
            if (pci_->configRead32(uint8_t(0x10 + i * 4)) != bars[i]) {
                pci_->configWrite32(uint8_t(0x10 + i * 4), bars[i]);
                ++rewritten;
            }
        if (pci_->configRead8(0x0c) != cache_line) {
            pci_->configWrite8(0x0c, cache_line);
            ++rewritten;
        }
        if (pci_->configRead8(0x3c) != interrupt_line) {
            pci_->configWrite8(0x3c, interrupt_line);
            ++rewritten;
        }
        if (pci_->configRead16(express_capability_ + 0x10) != link_control) {
            pci_->configWrite16(express_capability_ + 0x10, link_control);
            ++rewritten;
        }
        if (msix && pci_->configRead16(msix + 2) != msix_control) {
            pci_->configWrite16(msix + 2, msix_control);
            ++rewritten;
        }
        pci_->setProperty("RealMLX5ResetConfigRewritten", rewritten, 32);
    }
    // Memory decoding on for the checks below; bus mastering stays off until
    // a driver starts on the function again.
    pci_->configWrite16(4, uint16_t((pci_->configRead16(4) | 2) & ~4));
    // Firmware's own start-up after the reset (initializing, bit 31 of
    // 0x1fc): Linux waits for it before its first command (wait_fw_init).
    reset_stage = 6;
    {
        bool started = false;
        for (unsigned i = 0; i < 10000 && !started; ++i) {
            const uint32_t word = OSSwapBigToHostInt32(base[0x1fc / 4]);
            started = word != UINT32_MAX && !(word & 0x80000000);
            if (!started) IOSleep(1);
        }
        if (!started) return kIOReturnNotReady;
    }
    // The function is reset and cannot reach memory. Take the old command
    // queue address out of its register, as close() does for an orderly
    // stop, so that the next start finds a function nobody owns and
    // nothing is ever answered at the old address.
    reset_stage = 7;
    {
        const uint32_t high = OSSwapBigToHostInt32(base[0x10 / 4]), low = OSSwapBigToHostInt32(base[0x14 / 4]);
        pci_->setProperty("RealMLX5ResetQueueHigh", high, 32);
        pci_->setProperty("RealMLX5ResetQueueLow", low, 32);
        if (high == UINT32_MAX || low == UINT32_MAX) return kIOReturnNoDevice;
        base[0x10 / 4] = 0;
        base[0x14 / 4] = 0;
        publish_dma();
        IOSleep(1);
        if (OSSwapBigToHostInt32(base[0x10 / 4]) || (OSSwapBigToHostInt32(base[0x14 / 4]) & 0xfffff000))
            return kIOReturnIOError;
    }
    reset_done_ = true;
    if (kept) {
        bool same = true;
        for (unsigned i = 0; i < kept * 4; ++i)
            same = same && base[table / 4 + i] == vectors[i];
        if (!same) {
            // Address and data first, the mask word last.
            for (unsigned i = 0; i < kept; ++i) {
                base[table / 4 + i * 4] = vectors[i * 4];
                base[table / 4 + i * 4 + 1] = vectors[i * 4 + 1];
                base[table / 4 + i * 4 + 2] = vectors[i * 4 + 2];
            }
            for (unsigned i = 0; i < kept; ++i)
                base[table / 4 + i * 4 + 3] = vectors[i * 4 + 3];
            publish_dma();
            pci_->setProperty("RealMLX5ResetVectorsRestored", kept, 32);
        }
    }
    // Leave the device's original command and control words for the next
    // start: close() skips them once detached() is true.
    if (device_control_saved_) {
        pci_->configWrite16(express_capability_ + 8, saved_device_control_);
        device_control_saved_ = false;
        mrrs_applied_ = 0;
    }
    if (command_saved_) pci_->configWrite16(4, uint16_t((saved_command_ | 2) & ~4));
    reset_stage = 8;
    return kIOReturnSuccess;
}

IOReturn Transport::close() {
    if (resources) return kIOReturnBusy;
    if (!detached()) {
        if (quarantined || enabled || initialized || resources) return kIOReturnBusy;
        if (bound_) {
            if (!write32(0x10, 0) || !write32(0x14, 0) || read32(0x10) || (read32(0x14) & 0xfffff000))
                return kIOReturnNotReady;
        }
        // Also undo memory decoding when startup failed before binding our
        // queue; never overwrite or clear a foreign command queue.
        if (device_control_saved_) {
            pci_->configWrite16(express_capability_ + 8, saved_device_control_);
            device_control_saved_ = false;
            mrrs_applied_ = 0;
        }
        if (command_saved_) {
            pci_->configWrite16(4, saved_command_);
            if (pci_->configRead16(4) != saved_command_) return kIOReturnNotReady;
        }
    }
    // Bus mastering is off again, or the card is gone: the path's payload
    // size goes back when this was the last function using it.
    restore_payload();
    auto result = queue_.release();
    if (result) return result;
    if (mapper_) {
        mapper_->release();
        mapper_ = nullptr;
    }
    if (bf_map_) {
        bf_map_->release();
        bf_map_ = nullptr;
    }
    if (eth_map_) {
        eth_map_->release();
        eth_map_ = nullptr;
        eth_base_ = eth_uar_ = 0;
    }
    if (eth_map2_) {
        eth_map2_->release();
        eth_map2_ = nullptr;
        eth_base2_ = eth_uar2_ = 0;
    }
    bf_base_ = bf_uar_ = 0;
    bf_buffer_ = bf_options_ = 0;
    if (bar_) {
        bar_->release();
        bar_ = nullptr;
    }
    if (bar_memory_) {
        bar_memory_->release();
        bar_memory_ = nullptr;
    }
    bar_bytes_ = 0;
    if (pci_) {
        if (opened_) pci_->close(owner_);
        pci_->release();
        pci_ = nullptr;
    }
    owner_ = nullptr;
    bound_ = opened_ = command_saved_ = false;
    vendor_id_ = device_id_ = 0;
    enabled = false;
    initialized = false;
    quarantined = false;
    reset_done_ = false;
    return kIOReturnSuccess;
}
} // namespace cx5_native
