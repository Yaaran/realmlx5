// SPDX-License-Identifier: Apache-2.0
// Transport (declared in kernel_transport.hpp): the PCI function itself. Its
// registers, DMA buffers and their accounting, the PCIe link settings, and
// the command interface a firmware command goes down and its answer comes
// back on.
#include "kernel_transport.hpp"
#include "apple_umem.hpp"
#include "apple_build.hpp"
#include "command_wait.hpp"
#include "cx5_device.h"
#include "command_queue_ownership.hpp"
#include "pcie_payload.hpp"
#include "realmlx5_sriov.h"
#include "realmlx5_sriov_nub.hpp"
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
    if (!mapper) return; // No IOMMU: there is no window to account for.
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
// Without a mapper (a virtual machine whose host isolates the card) the
// card uses physical addresses, so the memory itself must be contiguous.
bool Buffer::contiguous_first = false;
uint32_t Buffer::pieced = 0, Buffer::pieced_bytes = 0;
IOReturn Buffer::allocate(IOMapper *mapper, uint64_t bytes) {
    if (memory || joined || mapping || !bytes || bytes > max_allocation_bytes) return kIOReturnBadArgument;
    size = (bytes + 16383) & ~uint64_t(16383);
    IOBufferMemoryDescriptor *whole = nullptr;
    if (mapper && contiguous_first) {
        whole = IOBufferMemoryDescriptor::withOptions(kIODirectionInOut | kIOMemoryPhysicallyContiguous, size, 16384);
        for (uint64_t piece = 2ull << 20; !whole && !joined && piece >= 65536; piece >>= 2)
            if (may_piece && size > pieces_above && (size + piece - 1) / piece <= most_pieces)
                (void)allocate_pieces(piece);
    }
    if (!whole && !joined)
        whole = IOBufferMemoryDescriptor::withOptions(kIODirectionInOut | (mapper ? 0 : kIOMemoryPhysicallyContiguous),
                                                      size, 16384);
    if (whole) {
        memory = whole;
        cpu = static_cast<uint8_t *>(whole->getBytesNoCopy());
    }
    if (!descriptor()) {
        size = 0;
        return kIOReturnNoMemory;
    }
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
    auto result = mapping->setMemoryDescriptor(descriptor(), true);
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

// `size` bytes as pieces of `piece` bytes, each physically in one run, joined
// in order and mapped as one run of kernel addresses. All or nothing.
IOReturn Buffer::allocate_pieces(uint64_t piece) {
    const uint32_t count = uint32_t((size + piece - 1) / piece);
    auto **parts = IONew(IOMemoryDescriptor *, count);
    if (!parts) return kIOReturnNoMemory;
    uint32_t made = 0;
    for (uint64_t at = 0; made < count; at += piece, ++made) {
        const uint64_t bytes = size - at < piece ? size - at : piece;
        parts[made] =
            IOBufferMemoryDescriptor::withOptions(kIODirectionInOut | kIOMemoryPhysicallyContiguous, bytes, 16384);
        if (!parts[made]) break;
    }
    IOMemoryDescriptor *all = nullptr;
    if (made == count) all = IOMultiMemoryDescriptor::withDescriptors(parts, count, kIODirectionInOut, false);
    // The joined descriptor holds its own references.
    for (uint32_t i = 0; i < made; ++i)
        parts[i]->release();
    IODelete(parts, IOMemoryDescriptor *, count);
    if (!all) return kIOReturnNoMemory;
    IOMemoryMap *map = all->map();
    if (!map || !map->getVirtualAddress() || map->getLength() < size) {
        if (map) map->release();
        all->release();
        return kIOReturnNoMemory;
    }
    joined = all;
    view = map;
    cpu = reinterpret_cast<uint8_t *>(map->getVirtualAddress());
    __atomic_add_fetch(&pieced, 1, __ATOMIC_RELAXED);
    __atomic_store_n(&pieced_bytes, uint32_t(piece), __ATOMIC_RELAXED);
    return kIOReturnSuccess;
}

namespace {
struct SendPage {
    IOMemoryDescriptor *memory = nullptr;
    IODMACommand *mapping = nullptr;
    IOMapper *through = nullptr;
    uint64_t bytes = 0;
};
} // namespace

bool Transport::send_page_map(uint64_t physical, uint64_t bytes, uint64_t &dma, void *&handle) {
    dma = 0;
    handle = nullptr;
    if (!mapper_ || !physical || !bytes || (physical & 4095) || (bytes & 4095)) return false;
    auto *page = IONew(SendPage, 1);
    if (!page) return false;
    *page = SendPage{};
    page->bytes = bytes;
    // The card only reads these pages.
    page->memory =
        IOMemoryDescriptor::withPhysicalAddress(IOPhysicalAddress(physical), IOByteCount(bytes), kIODirectionOut);
    page->mapping = page->memory ? IODMACommand::withSpecification(kIODMACommandOutputHost64, 64, 0,
                                                                   IODMACommand::kMapped, bytes, 4096, mapper_)
                                 : nullptr;
    bool prepared = false;
    IOReturn result = page->mapping ? page->mapping->setMemoryDescriptor(page->memory, true) : kIOReturnNoMemory;
    if (!result) prepared = true;
    IODMACommand::Segment64 segment{};
    UInt64 offset = 0;
    UInt32 count = 1;
    if (!result) result = page->mapping->gen64IOVMSegments(&offset, &segment, &count);
    if (!result && (count != 1 || segment.fLength < bytes || offset < bytes || !segment.fIOVMAddr ||
                    (segment.fIOVMAddr & 4095) || segment.fIOVMAddr > UINT64_MAX - bytes))
        result = kIOReturnUnsupported;
    if (result) {
        if (page->mapping) {
            if (prepared) (void)page->mapping->clearMemoryDescriptor(true);
            page->mapping->release();
        }
        if (page->memory) page->memory->release();
        IODelete(page, SendPage, 1);
        return false;
    }
    page->through = mapper_;
    own_account(mapper_, int64_t(bytes));
    dma = segment.fIOVMAddr;
    handle = page;
    return true;
}

void Transport::send_page_unmap(void *handle) {
    auto *page = static_cast<SendPage *>(handle);
    if (!page) return;
    if (page->mapping) {
        (void)page->mapping->clearMemoryDescriptor(true);
        page->mapping->release();
    }
    if (page->memory) page->memory->release();
    if (page->through) own_account(page->through, -int64_t(page->bytes));
    IODelete(page, SendPage, 1);
}

namespace {
struct SendRun {
    IOMemoryDescriptor *memory = nullptr;
    IODMACommand *mapping = nullptr;
    SendRun *next = nullptr;
    uint64_t counted = 0;
    bool set = false;
    IOAddressRange ranges[Transport::send_run_pages];
};
} // namespace

namespace {
// The IOMMU a virtual machine gives a guest it passes a function through to
// (virtio device 23, PCI 1af4:1057). On a Mac, and in a virtual machine with
// no function passed through, there is none, and nothing waits for it.
bool guest_iommu_there() {
    OSDictionary *matching = IOService::serviceMatching("IOPCIDevice");
    if (!matching) return false;
    bool there = false;
    if (OSString *ids = OSString::withCString("0x10571af4")) {
        matching->setObject("IOPCIMatch", ids);
        ids->release();
        if (IOService *device = IOService::copyMatchingService(matching)) {
            there = true;
            device->release();
        }
    }
    matching->release();
    return there;
}
} // namespace

void *Transport::send_pages_map(const uint64_t *pages, uint32_t count, uint64_t *dma) {
    if (!mapper_ || !send_pool_lock_ || !pages || !dma || !count || count > send_run_pages) return nullptr;
    SendRun *run = nullptr;
    IOSimpleLockLock(send_pool_lock_);
    if (send_pool_) {
        run = static_cast<SendRun *>(send_pool_);
        send_pool_ = run->next;
    }
    IOSimpleLockUnlock(send_pool_lock_);
    if (!run) {
        run = IONew(SendRun, 1);
        if (!run) return nullptr;
        *run = SendRun{};
        run->mapping =
            IODMACommand::withSpecification(kIODMACommandOutputHost64, 64, 0, IODMACommand::kMapped, 0, 1, mapper_);
        if (!run->mapping) {
            IODelete(run, SendRun, 1);
            return nullptr;
        }
    }
    run->next = nullptr;
    IOReturn result = kIOReturnSuccess;
    for (uint32_t i = 0; i < count; ++i) {
        if (!pages[i] || (pages[i] & PAGE_MASK)) result = kIOReturnBadArgument;
        run->ranges[i].address = pages[i];
        run->ranges[i].length = PAGE_SIZE;
    }
    // The card only reads these pages. The descriptor points at the ranges
    // kept here, and is pointed at new ones for each packet.
    const IOOptionBits options = kIOMemoryTypePhysical64 | kIODirectionOut | kIOMemoryAsReference;
    if (!result && run->memory && !run->memory->initWithOptions(run->ranges, count, 0, nullptr, options)) {
        run->memory->release();
        run->memory = nullptr;
    }
    if (!result && !run->memory) run->memory = IOMemoryDescriptor::withOptions(run->ranges, count, 0, nullptr, options);
    if (!result && !run->memory) result = kIOReturnNoMemory;
    if (!result) result = run->mapping->setMemoryDescriptor(run->memory, true);
    if (!result) run->set = true;
    const UInt64 total = UInt64(count) * PAGE_SIZE;
    UInt64 offset = 0;
    uint32_t page = 0;
    while (!result && offset < total) {
        IODMACommand::Segment64 segment{};
        UInt32 segments = 1;
        const UInt64 at = offset;
        result = run->mapping->gen64IOVMSegments(&offset, &segment, &segments);
        if (!result && (segments != 1 || offset <= at || (at & PAGE_MASK) || !segment.fIOVMAddr ||
                        (segment.fIOVMAddr & PAGE_MASK) || !segment.fLength || (segment.fLength & PAGE_MASK)))
            result = kIOReturnUnsupported;
        for (UInt64 done = 0; !result && done < segment.fLength && page < count; done += PAGE_SIZE)
            dma[page++] = segment.fIOVMAddr + done;
    }
    if (!result && page != count) result = kIOReturnUnsupported;
    if (result) {
        send_pages_unmap(run);
        return nullptr;
    }
    run->counted = total;
    own_account(mapper_, int64_t(total));
    return run;
}

void Transport::send_pages_unmap(void *handle) {
    auto *run = static_cast<SendRun *>(handle);
    if (!run) return;
    if (run->set) (void)run->mapping->clearMemoryDescriptor(true);
    run->set = false;
    if (run->counted) own_account(mapper_, -int64_t(run->counted));
    run->counted = 0;
    if (!send_pool_lock_) {
        if (run->mapping) run->mapping->release();
        if (run->memory) run->memory->release();
        IODelete(run, SendRun, 1);
        return;
    }
    IOSimpleLockLock(send_pool_lock_);
    run->next = static_cast<SendRun *>(send_pool_);
    send_pool_ = run;
    IOSimpleLockUnlock(send_pool_lock_);
}

void Transport::send_pages_drain() {
    for (;;) {
        SendRun *run = nullptr;
        if (send_pool_lock_) IOSimpleLockLock(send_pool_lock_);
        run = static_cast<SendRun *>(send_pool_);
        if (run) send_pool_ = run->next;
        if (send_pool_lock_) IOSimpleLockUnlock(send_pool_lock_);
        if (!run) break;
        if (run->mapping) run->mapping->release();
        if (run->memory) run->memory->release();
        IODelete(run, SendRun, 1);
    }
}

#if REALMLX5_SRIOV
// TEST ONLY, to be removed once it has answered. Can a virtual function be
// used on this Mac at all, whichever way it is later presented? Function 0
// only. In order: firmware enables the function (ENABLE_HCA, function 1);
// its BAR 0 is sized and given a place in the bridge's window that neither
// port uses; it is turned on at function 2 with its memory space; its
// firmware header is read through a mapping made here; it is given a
// command queue in memory mapped through this function's mapper, and one
// ENABLE_HCA is put on it and waited for. A completion means the IOMMU
// translates for the virtual function as it does for this one. Everything
// is then turned off again.
#if REALMLX5_DEBUG // a test of the PCI path, asked for by RealMLX5SriovProbeTest
void Transport::vf_probe(uint32_t at, VfProbe &probe) {
    probe = {};
    if (!pci_ || pci_->isInactive() || !mapper_ || !bar_memory_ || !ready() || pci_->getFunctionNumber() || !at ||
        (pci_->extendedConfigRead16(at + 0x08) & REALMLX5_SRIOV_PCI_VF_ENABLE))
        return;
    probe.stage = 1;
    uint8_t in[16] = {}, out[16] = {};
    if (realmlx5_sriov_enable_hca(in, sizeof(in), 1, 1) != sizeof(in)) return;
    const bool enabled_in_firmware = execute(in, sizeof(in), out, sizeof(out));
    probe.enable_status = last.firmware_status;
    probe.enable_syndrome = last.syndrome;
    // enabled/initialized track this function's own commands: that one was
    // for another function.
    enabled = true;
    if (!enabled_in_firmware) return;
    probe.stage = 2;
    IOMemoryMap *map = nullptr;
    Buffer queue;
    IOPCIAddressSpace vf{};
    vf.s.busNum = pci_->getBusNumber();
    vf.s.deviceNum = pci_->getDeviceNumber();
    vf.s.functionNum = 2;
    const uint16_t control = pci_->extendedConfigRead16(at + 0x08);
    IOPCIDevice *window_bridge = nullptr;
    do {
        // Where things are: the bridge's prefetchable window and both ports.
        IOService *above = pci_->getProvider();
        auto *bridge = OSDynamicCast(IOPCIDevice, above ? above->getProvider() : nullptr);
        if (!bridge) break;
        const uint32_t window = bridge->configRead32(0x24);
        probe.window_base = uint64_t(bridge->configRead32(0x28)) << 32 | uint64_t(window & 0xfff0) << 16;
        probe.window_limit =
            (uint64_t(bridge->configRead32(0x2c)) << 32 | uint64_t((window >> 16) & 0xfff0) << 16) + 0xfffff;
        probe.own_bar = uint64_t(pci_->configRead32(0x14)) << 32 | (pci_->configRead32(0x10) & ~0xfu);
        IOPCIAddressSpace other = vf;
        other.s.functionNum = 1;
        const uint32_t other_low = pci_->configRead32(other, 0x10);
        probe.other_bar =
            other_low == UINT32_MAX ? 0 : uint64_t(pci_->configRead32(other, 0x14)) << 32 | (other_low & ~0xfu);
        IOByteCount contiguous = 0;
        probe.own_physical = bar_memory_->getPhysicalSegment(0, &contiguous, kIOMemoryMapperNone);
        if (!probe.own_physical || probe.own_bar < probe.window_base || probe.own_bar > probe.window_limit) break;
        probe.stage = 3;
        // The size of a virtual function's BAR 0, asked the usual way.
        pci_->extendedConfigWrite16(at + 0x08, control | REALMLX5_SRIOV_PCI_ARI_HIERARCHY);
        pci_->extendedConfigWrite16(at + 0x10, 1);
        pci_->extendedConfigWrite32(at + 0x24, UINT32_MAX);
        pci_->extendedConfigWrite32(at + 0x28, UINT32_MAX);
        const uint64_t mask =
            uint64_t(pci_->extendedConfigRead32(at + 0x28)) << 32 | (pci_->extendedConfigRead32(at + 0x24) & ~0xfu);
        probe.vf_bar_bytes = mask ? ~mask + 1 : 0;
        const uint64_t bytes = probe.vf_bar_bytes;
        if (bytes < 16384 || bytes > (uint64_t(1) << 30) || (bytes & (bytes - 1))) break;
        // The highest place of that size in the window that touches neither
        // port's BAR (taken to be bar_bytes_ long each).
        uint64_t place = 0;
        for (uint64_t candidate = (probe.window_limit + 1 - bytes) & ~(bytes - 1);
             candidate >= probe.window_base && candidate <= probe.window_limit; candidate -= bytes) {
            const auto clear = [&](uint64_t bar) {
                return !bar || candidate + bytes <= bar || bar + bar_bytes_ <= candidate;
            };
            if (clear(probe.own_bar) && clear(probe.other_bar)) {
                place = candidate;
                break;
            }
            if (candidate < bytes) break;
        }
        probe.bridge_memory = bridge->configRead32(0x20);
        IOService *higher = bridge->getProvider();
        auto *parent = OSDynamicCast(IOPCIDevice, higher ? higher->getProvider() : nullptr);
        if (parent) probe.parent_memory = parent->configRead32(0x20);
        if (!place && parent) {
            // No room there (seen: the window is exactly the two ports).
            // A prefetchable BAR may also sit in the 32-bit window. The
            // bridge has none of its own here, and its parent has one that
            // nothing uses: the top of that is given to the bridge for the
            // test and taken back afterwards.
            const uint64_t parent_base = uint64_t(probe.parent_memory & 0xfff0) << 16;
            const uint64_t parent_limit = (uint64_t((probe.parent_memory >> 16) & 0xfff0) << 16) + 0xfffff;
            const uint64_t own_base = uint64_t(probe.bridge_memory & 0xfff0) << 16;
            const uint64_t own_limit = (uint64_t((probe.bridge_memory >> 16) & 0xfff0) << 16) + 0xfffff;
            const uint64_t span = bytes < 0x100000 ? 0x100000 : bytes;
            if (own_base > own_limit && parent_base < parent_limit && parent_limit - parent_base + 1 >= span) {
                place = (parent_limit + 1 - span) & ~(span - 1);
                if (place < parent_base) place = 0;
            }
            if (place) {
                probe.bridge_memory_set =
                    uint32_t((place >> 16) & 0xfff0) | uint32_t(((place + span - 1) >> 16) & 0xfff0) << 16;
                bridge->configWrite32(0x20, probe.bridge_memory_set);
                window_bridge = bridge;
                if (bridge->configRead32(0x20) != probe.bridge_memory_set) place = 0;
            }
        }
        if (!place) break;
        probe.vf_bar = place;
        probe.stage = 4;
        pci_->extendedConfigWrite32(at + 0x24, uint32_t(place));
        pci_->extendedConfigWrite32(at + 0x28, uint32_t(place >> 32));
        pci_->extendedConfigWrite16(at + 0x08, control | REALMLX5_SRIOV_PCI_ARI_HIERARCHY |
                                                   REALMLX5_SRIOV_PCI_VF_ENABLE | REALMLX5_SRIOV_PCI_VF_MEMORY);
        IOSleep(200);
        probe.control = pci_->extendedConfigRead16(at + 0x08);
        // The virtual function may be the origin of memory requests.
        pci_->configWrite16(vf, 4, uint16_t(pci_->configRead16(vf, 4) | 4));
        probe.vf_command = pci_->configRead16(vf, 4);
        if (pci_->configRead32(vf, 8) == UINT32_MAX) break;
        probe.stage = 5;
        // Its first page, at the processor's address for that place.
        IOAddressRange range{probe.own_physical + (place - probe.own_bar), 16384};
        auto *memory = IOMemoryDescriptor::withOptions(
            &range, 1, 0, nullptr, kIOMemoryTypePhysical64 | kIODirectionInOut | kIOMemoryMapperNone);
        if (!memory) break;
        map = memory->createMappingInTask(kernel_task, 0, kIOMapAnywhere | kIOMapInhibitCache, 0, 16384);
        memory->release();
        if (!map || !map->getVirtualAddress()) break;
        probe.stage = 6;
        auto *registers = reinterpret_cast<volatile uint32_t *>(map->getVirtualAddress());
        const auto read = [&](unsigned offset) {
            return OSSwapBigToHostInt32(registers[offset / 4]);
        };
        const auto write = [&](unsigned offset, uint32_t value) {
            registers[offset / 4] = OSSwapHostToBigInt32(value);
        };
        probe.segment[0] = read(0);
        probe.segment[1] = read(4);
        probe.segment[2] = read(0x10);
        probe.segment[3] = read(0x14);
        probe.segment[4] = read(0x1fc);
        if (probe.segment[0] == UINT32_MAX || !probe.segment[0]) break;
        probe.stage = 7;
        for (unsigned i = 0; i < 3000 && (read(0x1fc) & 0x80000000); ++i)
            IOSleep(1);
        if (read(0x1fc) & 0x80000000) break;
        probe.stage = 8;
        if (queue.allocate(mapper_, 65536) || !queue.cpu) break;
        memset(queue.cpu, 0, 65536);
        probe.queue_dma = queue.dma;
        write(0x10, uint32_t(queue.dma >> 32));
        write(0x14, uint32_t(queue.dma));
        probe.queue_read[0] = read(0x10);
        probe.queue_read[1] = read(0x14);
        for (unsigned i = 0; i < 3000 && (read(0x1fc) & 0x80000000); ++i)
            IOSleep(1);
        probe.starting = read(0x1fc);
        if (probe.starting & 0x80000000) break;
        probe.stage = 9;
        // The virtual function's first command, for itself.
        uint8_t first[16] = {};
        if (realmlx5_command_begin(first, sizeof(first), 16, REALMLX5_OP_ENABLE_HCA, 0) != sizeof(first)) break;
        if (cx5::encode_command(queue.cpu, first, sizeof(first), 16, 0x5a, 0, 0) != cx5::Error::none) break;
        publish_dma();
        write(0x18, 1);
        probe.stage = 10;
        for (probe.polls = 0; probe.polls < 3000; ++probe.polls) {
            if (!(static_cast<volatile uint8_t *>(queue.cpu)[63] & 1)) break;
            IOSleep(1);
        }
        if (static_cast<volatile uint8_t *>(queue.cpu)[63] & 1) break;
        acquire_dma();
        probe.completed = 1;
        probe.delivery = queue.cpu[63] >> 1;
        probe.status = queue.cpu[32];
        probe.syndrome = cx5::read_be32(queue.cpu + 36);
        probe.stage = 11;
        if (!probe.delivery && !probe.status) {
            // Undone the way it was done.
            uint8_t undo[16] = {};
            if (realmlx5_command_begin(undo, sizeof(undo), 16, REALMLX5_OP_DISABLE_HCA, 0) == sizeof(undo) &&
                cx5::encode_command(queue.cpu, undo, sizeof(undo), 16, 0x5b, 0, 0) == cx5::Error::none) {
                publish_dma();
                write(0x18, 1);
                for (unsigned i = 0; i < 3000 && (static_cast<volatile uint8_t *>(queue.cpu)[63] & 1); ++i)
                    IOSleep(1);
            }
            probe.stage = 12;
        }
    } while (false);
    // Off again, in the order Linux takes them down: PCI, then firmware.
    if (map) map->release();
    pci_->configWrite16(vf, 4, uint16_t(pci_->configRead16(vf, 4) & ~4));
    pci_->extendedConfigWrite16(at + 0x08,
                                control & ~uint16_t(REALMLX5_SRIOV_PCI_VF_ENABLE | REALMLX5_SRIOV_PCI_VF_MEMORY |
                                                    REALMLX5_SRIOV_PCI_ARI_HIERARCHY));
    IOSleep(1000);
    pci_->extendedConfigWrite16(at + 0x10, 0);
    pci_->extendedConfigWrite32(at + 0x24, 0);
    pci_->extendedConfigWrite32(at + 0x28, 0);
    if (window_bridge) window_bridge->configWrite32(0x20, probe.bridge_memory);
    if (queue.memory) (void)queue.release();
    if (realmlx5_sriov_enable_hca(in, sizeof(in), 1, 0) == sizeof(in)) (void)execute(in, sizeof(in), out, sizeof(out));
    // That DISABLE_HCA was for the other function too.
    enabled = true;
}
#endif

// TEST ONLY. The virtual function's first command, as in vf_probe, but with
// its command queue mapped through the mapper macOS gave the device it made
// for the virtual function. Without such a device this is a DART exception.
unsigned Transport::vf_first_command(IOPCIDevice *device, char *text, size_t text_bytes) {
    unsigned stage = 0;
    uint32_t initializing = 0, delivery = 0, status = 0, syndrome = 0, polls = 0, first_word = 0;
    uint64_t dma = 0;
    // What the function and the card say when the command does not finish.
    uint32_t health = 0, severity = 0, doorbell = 0, queue_read[2] = {}, entry_tail = 0;
    uint16_t pci_command = 0, pci_status = 0, express_status = 0;
    IOMapper *mapper = device ? IOMapper::copyMapperForDevice(device) : nullptr;
    IOMemoryMap *map = nullptr;
    Buffer queue;
    do {
        if (!mapper) break;
        stage = 1;
        // The device as macOS knows it may send memory requests.
        device->setBusLeadEnable(true);
        // The function's memory as macOS itself hands it out: the range the
        // family placed for its BAR 0.
        map = device->mapDeviceMemoryWithIndex(0);
        if (!map || !map->getVirtualAddress() || map->getLength() < 16384) break;
        stage = 2;
        auto *registers = reinterpret_cast<volatile uint32_t *>(map->getVirtualAddress());
        const auto read = [&](unsigned offset) {
            return OSSwapBigToHostInt32(registers[offset / 4]);
        };
        const auto write = [&](unsigned offset, uint32_t value) {
            registers[offset / 4] = OSSwapHostToBigInt32(value);
        };
        first_word = read(0);
        if (first_word == UINT32_MAX || !first_word) break;
        stage = 3;
        for (unsigned i = 0; i < 3000 && (read(0x1fc) & 0x80000000); ++i)
            IOSleep(1);
        if (read(0x1fc) & 0x80000000) break;
        stage = 4;
        if (queue.allocate(mapper, 65536) || !queue.cpu) break;
        dma = queue.dma;
        write(0x10, uint32_t(queue.dma >> 32));
        write(0x14, uint32_t(queue.dma));
        for (unsigned i = 0; i < 3000 && (read(0x1fc) & 0x80000000); ++i)
            IOSleep(1);
        initializing = read(0x1fc);
        if (initializing & 0x80000000) break;
        stage = 5;
        uint8_t first[16] = {};
        if (realmlx5_command_begin(first, sizeof(first), 16, REALMLX5_OP_ENABLE_HCA, 0) != sizeof(first)) break;
        if (cx5::encode_command(queue.cpu, first, sizeof(first), 16, 0x5a, 0, 0) != cx5::Error::none) break;
        publish_dma();
        write(0x18, 1);
        stage = 6;
        IOLog("realmlx5 vf test: doorbell written, command %#x\n", device->configRead16(kIOPCIConfigCommand));
        // The card does not answer a virtual function's ENABLE_HCA by
        // itself: it first asks the physical function for the memory pages
        // the new function needs (a page request naming that function), and
        // waits. Seen without this: the command sat for as long as the test
        // held this function's command path, and was answered the moment
        // the test returned and the request was served, by which time the
        // queue was unmapped. So the physical function's events are served
        // while waiting, as they are while one of its own commands waits.
        for (polls = 0; polls < 5000; ++polls) {
            if (!(static_cast<volatile uint8_t *>(queue.cpu)[63] & 1)) break;
            if (service_ && !servicing_ && !quarantined) {
                servicing_ = true;
                service_(service_context_);
                servicing_ = false;
            }
            IOSleep(1);
        }
        IOLog("realmlx5 vf test: %s after %u polls\n",
              static_cast<volatile uint8_t *>(queue.cpu)[63] & 1 ? "not finished" : "finished", polls);
        // As the function holds them, finished or not: a memory request
        // the root refused shows as an abort in its status word.
        pci_command = device->configRead16(kIOPCIConfigCommand);
        pci_status = device->configRead16(kIOPCIConfigStatus);
        express_status = device->configRead16(0x60 + 0x0a);
        severity = read(0x238);
        health = read(0x23c);
        doorbell = read(0x18);
        queue_read[0] = read(0x10);
        queue_read[1] = read(0x14);
        entry_tail = cx5::read_be32(queue.cpu + 60);
        if (static_cast<volatile uint8_t *>(queue.cpu)[63] & 1) break;
        acquire_dma();
        delivery = queue.cpu[63] >> 1;
        status = queue.cpu[32];
        syndrome = cx5::read_be32(queue.cpu + 36);
        stage = 7;
        if (!delivery && !status) {
            uint8_t undo[16] = {};
            if (realmlx5_command_begin(undo, sizeof(undo), 16, REALMLX5_OP_DISABLE_HCA, 0) == sizeof(undo) &&
                cx5::encode_command(queue.cpu, undo, sizeof(undo), 16, 0x5b, 0, 0) == cx5::Error::none) {
                publish_dma();
                write(0x18, 1);
                // The card takes the function's pages back through the
                // physical function too.
                for (unsigned i = 0; i < 5000 && (static_cast<volatile uint8_t *>(queue.cpu)[63] & 1); ++i) {
                    if (service_ && !servicing_ && !quarantined) {
                        servicing_ = true;
                        service_(service_context_);
                        servicing_ = false;
                    }
                    IOSleep(1);
                }
                if (!(static_cast<volatile uint8_t *>(queue.cpu)[63] & 1)) stage = 8;
            }
        }
    } while (false);
    snprintf(text, text_bytes,
             "command stage %u of 8, mapper %s%s, first word %#x, queue dma %#llx, initializing %#x, polls %u, "
             "delivery %u status %#x syndrome %#x; function command %#x status %#x express status %#x; card health %#x "
             "severity %#x doorbell %#x queue %#x:%#x entry end %#x",
             stage, mapper ? "yes" : "none", mapper && mapper == mapper_ ? " (the physical function's)" : "",
             first_word, dma, initializing, polls, delivery, status, syndrome, pci_command, pci_status, express_status,
             health, severity, doorbell, queue_read[0], queue_read[1], entry_tail);
    if (map) map->release();
    if (queue.memory) (void)queue.release();
    if (mapper) mapper->release();
    return stage;
}

// The name a virtual function's device carries says who is to drive it, and
// is there before macOS looks for a driver: a driver's personality matches
// it with IONameMatch. All virtual functions of a card have the same ids, so
// nothing else can tell two of them apart. The names are provisional.
static const char *vf_owner_name(uint32_t code) {
    switch (code & 3) {
    case 1: return "realmlx5-vf-kext";
    case 2: return "realmlx5-vf-dext";
    // This driver's own second personality (SR-IOV build): the same driver
    // on the virtual function, as a guest would run it.
    case 3: return "realmlx5-vf-self";
    default: return "realmlx5-vf";
    }
}

// The device-tree entry the family takes a new device's first properties
// from, ahead of the ones it works out itself: the owner's name, and, under
// this driver's own property names, the ids the function would have if a
// virtual function's own id registers did not read all ones (they are in
// the physical function's SR-IOV capability).
static IORegistryEntry *vf_tree_entry(const char *owner, uint32_t vendor, uint32_t device, uint32_t class_code,
                                      unsigned index, unsigned vectors) {
    auto *properties = OSDictionary::withCapacity(8);
    auto *entry = OSTypeAlloc(IORegistryEntry);
    char compatible[96];
    int used = snprintf(compatible, sizeof(compatible), "%s", owner) + 1;
    used += snprintf(compatible + used, sizeof(compatible) - used, "pciclass,%06x", class_code) + 1;
    auto *vendor_data = OSData::withBytes(&vendor, sizeof(vendor));
    auto *device_data = OSData::withBytes(&device, sizeof(device));
    auto *compatible_data = OSData::withBytes(compatible, unsigned(used));
    auto *owner_string = OSString::withCString(owner);
    auto *index_number = OSNumber::withNumber(index, 32);
    bool ok = properties && entry && vendor_data && device_data && compatible_data && owner_string && index_number;
    if (ok) {
        // Not as "vendor-id" and "device-id", nor in "compatible": the
        // family matches drivers by those, and Apple's own Mellanox driver
        // (any function of vendor 15b3) then starts on the device beside
        // its owner, writes its own command queue address and turns bus
        // mastering off. Seen with three: one owner found the queue taken,
        // another's first command timed out.
        properties->setObject("RealMLX5VfVendorId", vendor_data);
        properties->setObject("RealMLX5VfDeviceId", device_data);
        properties->setObject("compatible", compatible_data);
        properties->setObject("RealMLX5VfOwner", owner_string);
        properties->setObject("RealMLX5VfIndex", index_number);
        if (vectors)
            if (auto *vectors_number = OSNumber::withNumber(vectors, 32)) {
                properties->setObject("RealMLX5VfVectors", vectors_number);
                vectors_number->release();
            }
        ok = entry->init(properties);
        if (ok) entry->setName(owner);
    }
    OSSafeReleaseNULL(vendor_data);
    OSSafeReleaseNULL(device_data);
    OSSafeReleaseNULL(compatible_data);
    OSSafeReleaseNULL(owner_string);
    OSSafeReleaseNULL(index_number);
    OSSafeReleaseNULL(properties);
    if (!ok) OSSafeReleaseNULL(entry);
    return entry;
}

unsigned Transport::vf_switch_on(const uint8_t own_mac[6], unsigned count) {
    constexpr unsigned log_size = 6, size = 1u << log_size, room = 2048;
    auto *in = static_cast<uint8_t *>(IOMallocZeroData(room));
    if (!in || !own_mac || vf_table_made_) {
        if (in) IOFreeData(in, room);
        return 0;
    }
    uint8_t out[16] = {};
    unsigned stage = 1;
    const auto send = [&](size_t bytes) {
        memset(out, 0, sizeof(out));
        const bool ok =
            bytes && (bytes > 512 ? execute_long(in, bytes, out, sizeof(out)) : execute(in, bytes, out, sizeof(out)));
        enabled = true;
        if (!ok) {
            vf_switch_status_ = out[0];
            vf_switch_syndrome_ = uint32_t(out[4]) << 24 | uint32_t(out[5]) << 16 | uint32_t(out[6]) << 8 | out[7];
        }
        return ok;
    };
    const auto clear = [&]() {
        memset(in, 0, room);
    };
    do {
        // Each virtual function's address, before it starts: this
        // function's with the locally administered bit and its number.
        bool addressed = true;
        for (unsigned i = 0; i < count && addressed; ++i) {
            uint8_t *mac = vf_macs_[i];
            memcpy(mac, own_mac, 6);
            mac[0] = uint8_t((mac[0] | 2) & 0xfe);
            mac[5] = uint8_t(mac[5] + 1 + i);
            vf_links_[i] = REALMLX5_VPORT_FOLLOW;
            clear();
            addressed = send(realmlx5_sriov_set_vf_mac(in, room, realmlx5_sriov_vf_vport(i), mac));
        }
        if (!addressed) break;
        stage = 2;
        clear();
        if (!send(realmlx5_fdb_table_create(in, room, 0, log_size))) break;
        vf_table_ = realmlx5_fdb_created(out);
        vf_table_made_ = true;
        stage = 3;
        static const realmlx5_fdb_group kinds[3] = {REALMLX5_FDB_ADDRESSES, REALMLX5_FDB_MULTICAST,
                                                    REALMLX5_FDB_EVERYTHING};
        for (vf_group_count_ = 0; vf_group_count_ < 3; ++vf_group_count_) {
            clear();
            if (!send(realmlx5_fdb_group_create(in, room, vf_table_, log_size, kinds[vf_group_count_]))) break;
            vf_groups_[vf_group_count_] = realmlx5_fdb_group_created(out);
        }
        if (vf_group_count_ < 3) break;
        stage = 4;
        // This function's own address first: nothing of its traffic may
        // depend on an entry made after the table is where frames start.
        uint16_t one = 0;
        clear();
        if (!send(realmlx5_fdb_entry_set(in, room, vf_table_, vf_groups_[0], 0, REALMLX5_FDB_ADDRESSES, own_mac, 0,
                                         &one, 1)))
            break;
        vf_entries_ = 1;
        stage = 5;
        bool entered = true;
        for (unsigned i = 0; i < count && entered; ++i) {
            const uint8_t *mac = vf_macs_[i];
            one = realmlx5_sriov_vf_vport(i);
            clear();
            entered = send(realmlx5_fdb_entry_set(in, room, vf_table_, vf_groups_[0], 1 + i, REALMLX5_FDB_ADDRESSES,
                                                  mac, 0, &one, 1));
            if (entered) vf_entries_ = 2 + i;
        }
        if (!entered) break;
        stage = 6;
        // Group addresses: every port and the wire.
        uint16_t all[8] = {0};
        unsigned ports = 1;
        for (unsigned i = 0; i < count; ++i)
            all[ports++] = realmlx5_sriov_vf_vport(i);
        all[ports++] = REALMLX5_VPORT_UPLINK;
        clear();
        if (!send(realmlx5_fdb_entry_set(in, room, vf_table_, vf_groups_[1], size - 2, REALMLX5_FDB_MULTICAST, nullptr,
                                         0, all, ports)))
            break;
        stage = 7;
        // Whatever else the wire brings is this function's, as before
        // there was a table.
        one = 0;
        clear();
        if (!send(realmlx5_fdb_entry_set(in, room, vf_table_, vf_groups_[2], size - 1, REALMLX5_FDB_EVERYTHING, nullptr,
                                         1, &one, 1)))
            break;
        stage = 8;
        clear();
        if (!send(realmlx5_fdb_table_root(in, room, vf_table_))) break;
        stage = 9;
    } while (false);
    IOFreeData(in, room);
    if (stage != 9) vf_switch_off();
    return stage;
}

void Transport::vf_switch_off() {
    if (!vf_table_made_) return;
    constexpr unsigned size = 64;
    uint8_t in[64], out[16];
    const auto send = [&](size_t bytes) {
        if (bytes) (void)execute(in, bytes, out, sizeof(out));
        enabled = true;
    };
    memset(in, 0, sizeof(in));
    send(realmlx5_fdb_entry_delete(in, sizeof(in), vf_table_, size - 1));
    memset(in, 0, sizeof(in));
    send(realmlx5_fdb_entry_delete(in, sizeof(in), vf_table_, size - 2));
    for (unsigned i = vf_entries_; i-- > 0;) {
        memset(in, 0, sizeof(in));
        send(realmlx5_fdb_entry_delete(in, sizeof(in), vf_table_, i));
    }
    for (unsigned i = vf_group_count_; i-- > 0;) {
        memset(in, 0, sizeof(in));
        send(realmlx5_fdb_group_destroy(in, sizeof(in), vf_table_, vf_groups_[i]));
    }
    memset(in, 0, sizeof(in));
    send(realmlx5_fdb_table_destroy(in, sizeof(in), vf_table_));
    vf_table_made_ = false;
    vf_group_count_ = vf_entries_ = 0;
}

bool Transport::vf_set_mac(unsigned index, const uint8_t mac[6]) {
    constexpr unsigned room = 2048;
    if (index >= vf_made_ || !vf_table_made_ || !mac || (mac[0] & 1) || quarantined) return false;
    for (unsigned i = 0; i < vf_made_; ++i)
        if (i != index && !memcmp(vf_macs_[i], mac, 6)) return false;
    auto *in = static_cast<uint8_t *>(IOMallocZeroData(room));
    if (!in) return false;
    uint8_t out[16] = {};
    const uint16_t port = realmlx5_sriov_vf_vport(index);
    // The function is given the address, then its entry in the table is
    // replaced: for the moment between, frames for it go nowhere.
    bool ok = execute(in, realmlx5_sriov_set_vf_mac(in, room, port, mac), out, sizeof(out));
    if (ok) {
        memset(in, 0, room);
        (void)execute(in, realmlx5_fdb_entry_delete(in, room, vf_table_, 1 + index), out, sizeof(out));
        memset(in, 0, room);
        ok = execute_long(in,
                          realmlx5_fdb_entry_set(in, room, vf_table_, vf_groups_[0], 1 + index, REALMLX5_FDB_ADDRESSES,
                                                 mac, 0, &port, 1),
                          out, sizeof(out));
        if (!ok) {
            // The old entry back, so the function is not left unreachable.
            memset(in, 0, room);
            (void)execute(in, realmlx5_sriov_set_vf_mac(in, room, port, vf_macs_[index]), out, sizeof(out));
            memset(in, 0, room);
            (void)execute_long(in,
                               realmlx5_fdb_entry_set(in, room, vf_table_, vf_groups_[0], 1 + index,
                                                      REALMLX5_FDB_ADDRESSES, vf_macs_[index], 0, &port, 1),
                               out, sizeof(out));
        }
    }
    enabled = true;
    IOFreeData(in, room);
    if (!ok) return false;
    memcpy(vf_macs_[index], mac, 6);
    if (vf_devices_[index].nub) vf_devices_[index].nub->setProperty("RealMLX5VfMac", vf_macs_[index], 6);
    // The address check is of the old address: made again for the new one.
    if (vf_spoof_checks_[index]) return vf_set_policy(index, vf_vlans_[index], vf_vlan_priorities_[index], true);
    return true;
}

bool Transport::vf_set_link(unsigned index, unsigned admin) {
    if (index >= vf_made_ || admin > REALMLX5_VPORT_FOLLOW || quarantined) return false;
    uint8_t set[20] = {}, reply[16] = {};
    const bool ok =
        realmlx5_sriov_modify_vport_state(set, sizeof(set), realmlx5_sriov_vf_vport(index), admin) == sizeof(set) &&
        execute(set, sizeof(set), reply, sizeof(reply));
    enabled = true;
    if (!ok) return false;
    vf_links_[index] = uint8_t(admin);
    if (vf_devices_[index].nub) vf_devices_[index].nub->setProperty("RealMLX5VfLink", admin, 8);
    return true;
}

void Transport::vf_filters_off(unsigned index) {
    constexpr unsigned room = 256;
    if (index >= 6) return;
    const uint16_t port = realmlx5_sriov_vf_vport(index);
    uint8_t in[room], out[16];
    for (int egress = 0; egress < 2; ++egress) {
        VfFilter &filter = vf_filters_[index][egress];
        if (!filter.made) continue;
        for (unsigned i = 0; i < filter.entry_count; ++i) {
            memset(in, 0, room);
            (void)execute(in,
                          realmlx5_acl_place(in, realmlx5_fdb_entry_delete(in, room, filter.table, filter.entries[i]),
                                             port, egress),
                          out, sizeof(out));
        }
        for (unsigned i = 0; i < filter.group_count; ++i) {
            memset(in, 0, room);
            (void)execute(in,
                          realmlx5_acl_place(in, realmlx5_fdb_group_destroy(in, room, filter.table, filter.groups[i]),
                                             port, egress),
                          out, sizeof(out));
        }
        memset(in, 0, room);
        (void)execute(in, realmlx5_acl_place(in, realmlx5_fdb_table_destroy(in, room, filter.table), port, egress), out,
                      sizeof(out));
        filter = {};
    }
    enabled = true;
}

bool Transport::vf_set_policy(unsigned index, uint16_t vlan, unsigned priority, bool spoof_check) {
    constexpr unsigned room = 2048;
    if (index >= vf_made_ || vlan > 4095 || priority > 7 || quarantined) return false;
    auto *in = static_cast<uint8_t *>(IOMallocZeroData(room));
    if (!in) return false;
    const uint16_t port = realmlx5_sriov_vf_vport(index);
    uint8_t out[16] = {};
    vf_policy_status_ = vf_policy_syndrome_ = 0;
    const auto send = [&](size_t bytes) {
        memset(out, 0, sizeof(out));
        const bool ok =
            bytes && (bytes > 512 ? execute_long(in, bytes, out, sizeof(out)) : execute(in, bytes, out, sizeof(out)));
        enabled = true;
        if (!ok) {
            vf_policy_status_ = out[0];
            vf_policy_syndrome_ = uint32_t(out[4]) << 24 | uint32_t(out[5]) << 16 | uint32_t(out[6]) << 8 | out[7];
        }
        memset(in, 0, room);
        return ok;
    };
    // One table: its entry that passes, then the one that drops the rest.
    const auto filter = [&](int egress, unsigned index_in_table, unsigned match) {
        VfFilter &made = vf_filters_[index][egress];
        if (!send(realmlx5_acl_table_create(in, room, port, egress))) return false;
        made.table = realmlx5_fdb_created(out);
        made.made = true;
        const unsigned places[2] = {index_in_table, REALMLX5_ACL_DROP_INDEX}, matches[2] = {match, 0};
        for (unsigned i = 0; i < 2; ++i) {
            if (!send(realmlx5_acl_group_create(in, room, port, egress, made.table, places[i], matches[i])))
                return false;
            made.groups[i] = realmlx5_fdb_group_created(out);
            made.group_count = uint8_t(i + 1);
        }
        for (unsigned i = 0; i < 2; ++i) {
            if (!send(realmlx5_acl_entry_set(in, room, port, egress, made.table, made.groups[i], places[i], i == 0,
                                             matches[i], vf_macs_[index], vlan)))
                return false;
            made.entries[i] = uint8_t(places[i]);
            made.entry_count = uint8_t(i + 1);
        }
        return true;
    };
    // What was there goes first: between, the function is held to nothing.
    vf_filters_off(index);
    vf_policy_stage_ = 1;
    bool ok = send(realmlx5_sriov_set_vf_vlan(in, room, port, vlan, vlan ? priority : 0));
    if (ok && (vlan || spoof_check)) {
        vf_policy_stage_ = 2;
        const unsigned match = (spoof_check ? unsigned(REALMLX5_ACL_MATCH_SOURCE) : 0u) |
                               (vlan ? unsigned(REALMLX5_ACL_MATCH_UNTAGGED) : 0u);
        ok = filter(0, vlan && spoof_check ? 0 : vlan ? 1 : 2, match);
    }
    if (ok && vlan) {
        vf_policy_stage_ = 3;
        ok = filter(1, 0, REALMLX5_ACL_MATCH_VLAN);
    }
    if (!ok) {
        // Refused part way: nothing of it is left, the VLAN neither.
        const uint32_t status = vf_policy_status_, syndrome = vf_policy_syndrome_;
        vf_filters_off(index);
        (void)send(realmlx5_sriov_set_vf_vlan(in, room, port, 0, 0));
        vf_policy_status_ = status;
        vf_policy_syndrome_ = syndrome;
        vlan = 0;
        priority = 0;
        spoof_check = false;
    } else {
        vf_policy_stage_ = 0;
    }
    IOFreeData(in, room);
    vf_vlans_[index] = vlan;
    vf_vlan_priorities_[index] = uint8_t(vlan ? priority : 0);
    vf_spoof_checks_[index] = spoof_check;
    if (vf_devices_[index].nub) {
        vf_devices_[index].nub->setProperty("RealMLX5VfVlan", uint32_t(vlan) | uint32_t(vlan ? priority : 0) << 12, 32);
        vf_devices_[index].nub->setProperty("RealMLX5VfSpoofCheck", spoof_check);
    }
    return ok;
}

bool Transport::vf_set_rate(unsigned index, uint32_t most, uint32_t share) {
    if (index >= vf_made_ || quarantined) return false;
    uint8_t in[REALMLX5_SCHEDULING_BYTES], out[REALMLX5_SCHEDULING_REPLY_BYTES];
    vf_policy_status_ = vf_policy_syndrome_ = 0;
    const auto send = [&](size_t bytes) {
        memset(out, 0, sizeof(out));
        const bool ok = bytes && execute(in, bytes, out, sizeof(out));
        enabled = true;
        if (!ok) {
            vf_policy_status_ = out[0];
            vf_policy_syndrome_ = uint32_t(out[4]) << 24 | uint32_t(out[5]) << 16 | uint32_t(out[6]) << 8 | out[7];
        }
        return ok;
    };
    bool ok = true;
    if (!most && !share) {
        if (vf_rate_made_[index]) {
            ok = send(realmlx5_scheduling_destroy(in, sizeof(in), vf_rate_elements_[index]));
            if (ok) vf_rate_made_[index] = false;
        }
    } else {
        if (!vf_rate_root_made_) {
            ok = send(realmlx5_scheduling_root(in, sizeof(in)));
            if (ok) {
                vf_rate_root_ = realmlx5_scheduling_created(out);
                vf_rate_root_made_ = true;
            }
        }
        if (ok && vf_rate_made_[index]) {
            ok = send(realmlx5_scheduling_modify(in, sizeof(in), vf_rate_elements_[index], most, share));
        } else if (ok) {
            ok = send(
                realmlx5_scheduling_vport(in, sizeof(in), realmlx5_sriov_vf_vport(index), vf_rate_root_, most, share));
            if (ok) {
                vf_rate_elements_[index] = realmlx5_scheduling_created(out);
                vf_rate_made_[index] = true;
            }
        }
    }
    if (ok) {
        vf_rate_most_[index] = most;
        vf_rate_shares_[index] = share;
        if (vf_devices_[index].nub)
            vf_devices_[index].nub->setProperty("RealMLX5VfRate", uint64_t(share) << 32 | most, 64);
    }
    // The arbiter goes with the last function held to anything.
    bool any = false;
    for (unsigned i = 0; i < 6; ++i)
        any = any || vf_rate_made_[i];
    if (!any && vf_rate_root_made_) {
        const uint32_t status = vf_policy_status_, syndrome = vf_policy_syndrome_;
        if (send(realmlx5_scheduling_destroy(in, sizeof(in), vf_rate_root_))) vf_rate_root_made_ = false;
        vf_policy_status_ = status;
        vf_policy_syndrome_ = syndrome;
    }
    return ok;
}

bool Transport::vf_counters_step() {
    if (!vf_made_ || vf_counters_refused_ || quarantined) return false;
    const unsigned index = vf_counter_next_ < vf_made_ ? vf_counter_next_ : 0;
    vf_counter_next_ = index + 1;
    uint8_t ask[32] = {}, reply[REALMLX5_VPORT_COUNTER_REPLY_BYTES] = {};
    realmlx5_sriov_vport_counters now{};
    if (realmlx5_sriov_query_vport_counter(ask, sizeof(ask), realmlx5_sriov_vf_vport(index)) != sizeof(ask) ||
        !execute(ask, sizeof(ask), reply, sizeof(reply)) ||
        !realmlx5_sriov_vport_counters_decode(reply, sizeof(reply), &now)) {
        // Only the card's own refusal ends the asking.
        if (last.completed == 1 && last.firmware_status) {
            vf_counters_refused_ = true;
            vf_counters_status_ = last.firmware_status;
            vf_counters_syndrome_ = last.syndrome;
        }
        return false;
    }
    static_assert(sizeof(now) == sizeof(vf_counters_[0]), "ten counters");
    if (memcmp(&now, vf_counters_[index], sizeof(now)) && vf_devices_[index].nub) {
        memcpy(vf_counters_[index], &now, sizeof(now));
        vf_devices_[index].nub->setProperty("RealMLX5VfCounters", vf_counters_[index], sizeof(now));
    }
    return true;
}

void Transport::vf_make(uint32_t at, unsigned count, uint32_t owners, bool command, const uint8_t own_mac[6],
                        char *text, size_t text_bytes) {
    using namespace realmlx5_pci_private;
    snprintf(text, text_bytes, "no start");
    if (!pci_ || pci_->isInactive() || !ready() || pci_->getFunctionNumber() || !at) return;
    if (vf_made_) {
        snprintf(text, text_bytes, "%u already made; remove them first", vf_made_);
        return;
    }
    // Nothing read yet for these: the first reading is left on each, zeros too.
    memset(vf_counters_, 0xff, sizeof(vf_counters_));
    if (!count || count > 6) {
        snprintf(text, text_bytes, "count %u: one to six", count);
        return;
    }
    char why[128];
    if (!layout_agrees(pci_, why, sizeof(why))) {
        snprintf(text, text_bytes, "layout mismatch: %s", why);
        return;
    }
    void *entry_zone = family_view(view_entry, e_size, "site.IOPCIConfigEntry");
    void *range_zone = family_view(view_range, r_bytes, "site.IOPCIRange");
    if (!entry_zone || !range_zone) {
        uint32_t e[6], r[6];
        family_view_words(view_entry, e);
        family_view_words(view_range, r);
        snprintf(text, text_bytes,
                 "the PCI family's allocation descriptors are not where they were read (%d %d): record flags %#x "
                 "size %#x name %#x:%#x next size %#x; range flags %#x size %#x name %#x:%#x next size %#x; meta "
                 "high %#x",
                 entry_zone != nullptr, range_zone != nullptr, e[0], e[1], e[3], e[2], e[4], r[0], r[1], r[3], r[2],
                 r[4], e[5]);
        return;
    }
    uint8_t *own = config_entry(pci_);
    auto *bridge_entry = static_cast<uint8_t *>(ptr(own, e_parent));
    IOPCIDevice *bridge = bridge_of(pci_);
    if (!bridge_entry || !bridge) {
        snprintf(text, text_bytes, "no bridge");
        return;
    }
    const uint16_t control = pci_->extendedConfigRead16(at + 0x08);
    if (control & REALMLX5_SRIOV_PCI_VF_ENABLE) {
        snprintf(text, text_bytes, "virtual functions are already on (control %#x); restart first", control);
        return;
    }
    const uint16_t on = uint16_t(control | REALMLX5_SRIOV_PCI_ARI_HIERARCHY);
    // The card puts its virtual functions where the count and the width of
    // function numbers say, so those are set before the places are read.
    pci_->extendedConfigWrite16(at + 0x08, on);
    pci_->extendedConfigWrite16(at + 0x10, uint16_t(count));
    const uint16_t first = pci_->extendedConfigRead16(at + 0x14), stride = pci_->extendedConfigRead16(at + 0x16);
    const uint32_t device_id = pci_->extendedConfigRead16(at + 0x1a);
    pci_->extendedConfigWrite32(at + 0x24, UINT32_MAX);
    pci_->extendedConfigWrite32(at + 0x28, UINT32_MAX);
    const uint64_t mask =
        uint64_t(pci_->extendedConfigRead32(at + 0x28)) << 32 | (pci_->extendedConfigRead32(at + 0x24) & ~0xfu);
    const uint64_t bytes = mask ? ~mask + 1 : 0;
    pci_->extendedConfigWrite32(at + 0x24, 0);
    pci_->extendedConfigWrite32(at + 0x28, 0);
    unsigned firmware_on = 0;
    uint8_t in[16] = {}, out[16] = {};
    const auto card_off = [&]() {
        pci_->extendedConfigWrite16(at + 0x08,
                                    control & ~uint16_t(REALMLX5_SRIOV_PCI_VF_ENABLE | REALMLX5_SRIOV_PCI_VF_MEMORY |
                                                        REALMLX5_SRIOV_PCI_ARI_HIERARCHY));
        IOSleep(500);
        pci_->extendedConfigWrite16(at + 0x10, 0);
        pci_->extendedConfigWrite32(at + 0x24, 0);
        pci_->extendedConfigWrite32(at + 0x28, 0);
        for (unsigned i = 0; i < firmware_on; ++i)
            if (realmlx5_sriov_enable_hca(in, sizeof(in), uint16_t(i + 1), 0) == sizeof(in))
                (void)execute(in, sizeof(in), out, sizeof(out));
        enabled = true;
    };
    // Without ARI forwarding in the bridge above, only device 0 is reached,
    // so a virtual function must be one of its eight functions.
    if (!stride || first + (count - 1) * stride > 7 || bytes < 0x100000 || bytes > (uint64_t(1) << 30) ||
        (bytes & (bytes - 1))) {
        snprintf(text, text_bytes, "cannot place %u: first offset %u stride %u BAR bytes %#llx", count, first, stride,
                 bytes);
        card_off();
        return;
    }
    for (; firmware_on < count; ++firmware_on) {
        if (realmlx5_sriov_enable_hca(in, sizeof(in), uint16_t(firmware_on + 1), 1) != sizeof(in) ||
            !execute(in, sizeof(in), out, sizeof(out)))
            break;
    }
    enabled = true;
    if (firmware_on < count) {
        snprintf(text, text_bytes, "firmware refused to enable function %u", firmware_on + 1);
        card_off();
        return;
    }
    // Each one's port in the card's switch set to follow the wire, which is
    // where Linux's legacy switch starts a virtual function; and what the
    // card then says of the first. Without the switch's table a virtual
    // function still passes nothing: this is only whether the card takes
    // the commands.
    unsigned ports_set = 0;
    uint8_t port_admin = 0xff, port_state = 0xff;
    {
        uint8_t set[20] = {}, query[16] = {}, reply[16] = {};
        for (unsigned i = 0; i < count; ++i)
            if (realmlx5_sriov_modify_vport_state(set, sizeof(set), realmlx5_sriov_vf_vport(i),
                                                  REALMLX5_VPORT_FOLLOW) == sizeof(set) &&
                execute(set, sizeof(set), reply, sizeof(reply)))
                ++ports_set;
        if (realmlx5_sriov_query_vport_state(query, sizeof(query), realmlx5_sriov_vf_vport(0)) == sizeof(query) &&
            execute(query, sizeof(query), reply, sizeof(reply)))
            realmlx5_sriov_vport_state_decode(reply, &port_admin, &port_state);
        enabled = true;
    }
    const unsigned switch_stage = own_mac ? vf_switch_on(own_mac, count) : 0;
    // On, but not their memory: where that goes is the family's to say.
    pci_->extendedConfigWrite16(at + 0x08, on | REALMLX5_SRIOV_PCI_VF_ENABLE);
    IOSleep(200);

    uint8_t *records[6] = {};
    uint8_t *ranges[6] = {};
    IORegistryEntry *entries[6] = {};
    unsigned built = 0;
    const char *failed = nullptr;
    for (; built < count; ++built) {
        IOPCIAddressSpace vf{};
        vf.s.busNum = pci_->getBusNumber();
        vf.s.deviceNum = pci_->getDeviceNumber();
        vf.s.functionNum = uint8_t(first + built * stride);
        // A virtual function's vendor and device ids read all ones by
        // design; its class code is what says something is there.
        const uint32_t class_word = pci_->configRead32(vf, 8);
        if (class_word == UINT32_MAX) {
            failed = "a virtual function does not answer";
            break;
        }
        auto *record = static_cast<uint8_t *>(IOMallocTypeImpl(entry_zone));
        auto *range = static_cast<uint8_t *>(IOMallocTypeImpl(range_zone));
        IORegistryEntry *entry = vf_tree_entry(vf_owner_name(owners >> (2 * built)), pci_->configRead16(0), device_id,
                                               class_word >> 8, built, vf_vectors_each_);
        records[built] = record;
        ranges[built] = range;
        entries[built] = entry;
        if (!record || !range || !entry) {
            failed = "no memory";
            ++built;
            break;
        }
        const uint32_t space =
            (uint32_t(vf.s.busNum) << 16) | (uint32_t(vf.s.deviceNum) << 11) | (uint32_t(vf.s.functionNum) << 8);
        auto put32 = [&](unsigned off, uint32_t value) {
            *reinterpret_cast<uint32_t *>(record + off) = value;
        };
        auto put16 = [&](unsigned off, uint16_t value) {
            *reinterpret_cast<uint16_t *>(record + off) = value;
        };
        auto put_ptr = [&](unsigned off, void *value) {
            *reinterpret_cast<void **>(record + off) = value;
        };
        // The record the family's scan would have made for this function
        // had its vendor id read as a device's, with what the scan reads
        // from the function and what it copies from the bridge.
        put_ptr(e_parent, bridge_entry);
        put_ptr(e_host_bridge_entry, ptr(bridge_entry, e_host_bridge_entry));
        put_ptr(e_root_port, ptr(bridge_entry, e_root_port));
        put_ptr(e_host_bridge, ptr(bridge_entry, e_host_bridge));
        // The family numbers records from a counter of its own; one far
        // above anything it has handed out.
        put32(e_id, 0x7f00u | vf.s.functionNum);
        put32(e_class, class_word >> 8);
        put32(e_space, space);
        // The scan keeps a record whose stored vendor and device equal what
        // the function reads now, and a virtual function reads all ones.
        put32(e_vendor, pci_->configRead32(vf, 0));
        record[e_header] = uint8_t(pci_->configRead8(vf, 0x0e) & 0x7f);
        record[e_support_hotplug] = u8(own, e_support_hotplug);
        record[e_clean64] = u8(own, e_clean64);
        record[e_mfd] = 1;
        const uint32_t express = u32(own, e_express_block);
        if (express && pci_->configRead8(vf, uint8_t(express)) == 0x10) {
            put32(e_express_block, express);
            put32(e_express_device_caps1, pci_->configRead32(vf, uint8_t(express + 0x04)));
            put32(e_express_device_caps2, pci_->configRead32(vf, uint8_t(express + 0x24)));
            put32(e_link_caps, pci_->configRead32(vf, uint8_t(express + 0x0c)));
            put16(e_express_caps, pci_->configRead16(vf, uint8_t(express + 0x02)));
            put16(e_express_payload, *reinterpret_cast<const uint16_t *>(own + e_express_payload));
            put16(e_express_read_request, *reinterpret_cast<const uint16_t *>(own + e_express_read_request));
        }
        // Its BAR 0 as the family would have recorded it had it been able
        // to size it: memory below 4 GiB of this size, not yet placed. The
        // family places it, opens the bridges above for it, and publishes
        // it as the device's memory. A virtual function's BAR is 64-bit and
        // prefetchable, and may sit in the 32-bit window, which is where
        // this path has room: the 64-bit window is exactly the two physical
        // functions.
        *reinterpret_cast<uint64_t *>(range + r_total_size) = bytes;
        *reinterpret_cast<uint64_t *>(range + r_proposed_size) = bytes;
        *reinterpret_cast<uint64_t *>(range + r_alignment) = bytes;
        *reinterpret_cast<uint64_t *>(range + r_min_address) = 0x100000;
        *reinterpret_cast<uint64_t *>(range + r_max_address) = 0xffffffffu;
        *reinterpret_cast<uint8_t **>(range + r_allocations) = range + r_end;
        put_ptr(e_ranges, range);
        put_ptr(e_dt_entry, entry);
        put32(e_state, state_ranges_probed);
    }
    if (failed) {
        for (unsigned i = 0; i < built; ++i) {
            if (records[i]) IOFreeTypeImpl(entry_zone, records[i]);
            if (ranges[i]) IOFreeTypeImpl(range_zone, ranges[i]);
            OSSafeReleaseNULL(entries[i]);
        }
        snprintf(text, text_bytes, "%s", failed);
        card_off();
        return;
    }
    // What the family's own "add child" does: the tail of the bridge's list
    // and the bridge marked changed. Not its third step, the root port marked
    // as having a changed domain: all that mark does is have the family write
    // its own payload and read request sizes to every device below the root
    // port again, on a path that is carrying traffic, which took the payload
    // size this driver raised back to the platform's. A virtual function's
    // sizes are its physical function's, so there is nothing to write for it.
    uint8_t *tail = bridge_entry;
    unsigned link = e_child;
    while (auto *next = *reinterpret_cast<uint8_t **>(tail + link)) {
        tail = next;
        link = e_peer;
    }
    // Last first: the family places a bridge's new children from the end of
    // its list back (seen: six came out in descending order), and the card
    // has one BAR for all of them, each one's memory following the last.
    for (unsigned i = count; i-- > 0;) {
        *reinterpret_cast<uint8_t **>(tail + link) = records[i];
        tail = records[i];
        link = e_peer;
    }
    *reinterpret_cast<uint32_t *>(bridge_entry + e_state) |= state_child_changed | state_child_added;
    // From here the records and ranges are the family's.
    vf_made_ = count;
    for (unsigned i = 0; i < count; ++i) {
        vf_devices_[i].record = records[i];
        vf_devices_[i].entry = entries[i];
    }
    const IOReturn asked = bridge->kernelRequestProbe(kIOPCIProbeOptionNeedsScan | kIOPCIProbeOptionDone);
    // The family fills in the device it made. Look without touching the
    // list, which is the family's while a scan may be running.
    unsigned devices = 0;
    for (unsigned waited = 0; waited < 30 && devices < count; ++waited) {
        IOSleep(100);
        devices = 0;
        for (unsigned i = 0; i < count; ++i)
            if (ptr(records[i], e_dt_nub)) ++devices;
    }
    if (devices < count) {
        snprintf(text, text_bytes, "scan %#x made %u of %u devices (first record state %#x); restart to clear", asked,
                 devices, count, u32(records[0], e_state));
        return;
    }
    uint64_t start[6] = {};
    bool together = true;
    for (unsigned i = 0; i < count; ++i) {
        auto *nub = OSDynamicCast(IOPCIDevice, static_cast<OSObject *>(ptr(records[i], e_dt_nub)));
        if (nub) nub->retain();
        vf_devices_[i].nub = nub;
        start[i] = *reinterpret_cast<const uint64_t *>(ranges[i] + r_start);
        if (!nub || !start[i] || start[i] != start[0] + i * bytes ||
            *reinterpret_cast<const uint64_t *>(ranges[i] + r_size) != bytes)
            together = false;
    }
    // The card has one BAR for all its virtual functions, each one's memory
    // following the last, so the family's placements must be in a row from
    // the first. It is written with their memory still off.
    if (together) {
        pci_->extendedConfigWrite32(at + 0x24, uint32_t(start[0]));
        pci_->extendedConfigWrite32(at + 0x28, uint32_t(start[0] >> 32));
        pci_->extendedConfigWrite16(at + 0x08, on | REALMLX5_SRIOV_PCI_VF_ENABLE | REALMLX5_SRIOV_PCI_VF_MEMORY);
        IOSleep(200);
        // The devices exist, and a driver may have been matched to one,
        // from the scan above, before their memory was on. A driver that
        // sent its first command the moment the memory answered had it
        // lost (seen: the first to start of four, and of three started
        // together; ENABLE_HCA unanswered and no pages asked for it). So
        // each is told when its memory has been on for a while, and this
        // driver on one waits to be told.
        for (unsigned i = 0; i < count; ++i)
            if (vf_devices_[i].nub) {
                if (vf_table_made_) {
                    vf_devices_[i].nub->setProperty("RealMLX5VfMac", vf_macs_[i], 6);
                    vf_devices_[i].nub->setProperty("RealMLX5VfLink", vf_links_[i], 8);
                }
                vf_devices_[i].nub->setProperty("RealMLX5VfMemoryOn", kOSBooleanTrue);
            }
    }
    IOPCIDevice *one = vf_devices_[0].nub;
    snprintf(
        text, text_bytes,
        "%u devices made (scan %#x, record state %#x); BAR 0 %#llx each at %#llx %#llx %#llx %#llx %#llx %#llx, %s; "
        "bridge window %#x, card BAR reads %#x, control %#x; first device %s with %u memory ranges; switch ports "
        "set %u, first admin %#x state %#x; switch table stage %u of 9 (status %#x syndrome %#x)",
        count, asked, u32(records[0], e_state), bytes, start[0], start[1], start[2], start[3], start[4], start[5],
        together ? "in a row, memory on" : "NOT in a row, memory left off", bridge->configRead32(0x20),
        pci_->extendedConfigRead32(at + 0x24), pci_->extendedConfigRead16(at + 0x08), one ? one->getName() : "?",
        one ? one->getDeviceMemoryCount() : 0, ports_set, port_admin, port_state, switch_stage, vf_switch_status_,
        vf_switch_syndrome_);
    // The card asks this function for the pages each new function starts
    // with, and a virtual function answers nothing until it has them. They
    // are given here, before this returns to whoever waits to start one,
    // and not left to this function's next command.
    for (unsigned round = 0; round < 50 && service_; ++round) {
        if (!servicing_ && !quarantined) {
            servicing_ = true;
            service_(service_context_);
            servicing_ = false;
        }
        IOSleep(10);
    }
    enabled = true;
    // TEST: is each device's memory its own function's? A mark is written
    // to the last entry of each one's MSI-X table (in its memory, not in
    // use: a virtual function is asked for three vectors of eight) through
    // that device's own mapping, then all are read back. Marks that come
    // back the same, or not at all, say two devices reach one function.
    // With it, each one's command queue register as it is now.
    if (together) {
        size_t used = strnlen(text, text_bytes);
        used += size_t(snprintf(text + used, text_bytes - used, "; marks"));
        IOMemoryMap *maps[6] = {};
        uint32_t tables[6] = {};
        for (unsigned i = 0; i < count; ++i) {
            IOPCIDevice *nub = vf_devices_[i].nub;
            UInt8 msix = 0;
            if (!nub->findPCICapability(0x11, &msix) || !msix) continue;
            const uint32_t place = nub->configRead32(msix + 4);
            const unsigned last = nub->configRead16(msix + 2) & 0x7ff;
            maps[i] = (place & 7) ? nullptr : nub->mapDeviceMemoryWithIndex(0);
            tables[i] = (place & ~7u) + last * 16 + 8;
            if (maps[i] && maps[i]->getLength() >= tables[i] + 4)
                *reinterpret_cast<volatile uint32_t *>(maps[i]->getVirtualAddress() + tables[i]) = 0xa5a50000u + i;
        }
        for (unsigned i = 0; i < count && used < text_bytes; ++i) {
            if (!maps[i]) {
                used += size_t(snprintf(text + used, text_bytes - used, " -"));
                continue;
            }
            auto *base = reinterpret_cast<volatile uint32_t *>(maps[i]->getVirtualAddress());
            used += size_t(snprintf(text + used, text_bytes - used, " %x/%x", base[tables[i] / 4],
                                    OSSwapBigToHostInt32(base[0x14 / 4])));
        }
        for (unsigned i = 0; i < count; ++i)
            OSSafeReleaseNULL(maps[i]);
    }
    if (!command || !together) return;
    char detail[400] = "";
    char first_detail[400] = "";
    bool all = true;
    size_t used = strnlen(text, text_bytes);
    used += size_t(snprintf(text + used, text_bytes - used, "; command stages"));
    for (unsigned i = 0; i < count && used < text_bytes; ++i) {
        // One this driver itself is to drive is its driver's from the
        // moment its device appears.
        if (((owners >> (2 * i)) & 3) == 3) {
            used += size_t(snprintf(text + used, text_bytes - used, " own"));
            continue;
        }
        const unsigned stage = vf_first_command(vf_devices_[i].nub, detail, sizeof(detail));
        used += size_t(snprintf(text + used, text_bytes - used, " %u", stage));
        if (used > text_bytes) used = text_bytes;
        if ((stage != 8 && all) || (!i && all)) strlcpy(first_detail, detail, sizeof(first_detail));
        if (stage != 8) all = false;
    }
    if (used < text_bytes)
        snprintf(text + used, text_bytes - used, " of 8; %s: %s", all ? "the first" : "the first not to finish",
                 first_detail);
}

// Taken away the way an unplugged function goes: each record is made to
// disagree with what its function reads, and the family is asked to scan. It
// finds the function "changed", ends the device and whatever drives it,
// gives the BAR's range back to the bridge and frees the record and range
// into the zones they came from. Only then is the card told.
void Transport::vf_remove(uint32_t at, char *text, size_t text_bytes) {
    using namespace realmlx5_pci_private;
    snprintf(text, text_bytes, "no start");
    if (!pci_ || pci_->isInactive() || !ready() || !at) return;
    if (!vf_made_) {
        snprintf(text, text_bytes, "none made");
        return;
    }
    IOPCIDevice *bridge = bridge_of(pci_);
    for (unsigned i = 0; i < vf_made_; ++i)
        if (!vf_devices_[i].nub || !bridge) {
            snprintf(text, text_bytes, "function %u has no device; restart to clear", i);
            return;
        }
    const uint16_t control = pci_->extendedConfigRead16(at + 0x08);
    const uint32_t window_before = bridge->configRead32(0x20);
    // Nothing more is to arrive at a virtual function before its device
    // goes: its port in the switch is set down and the forwarding table
    // taken away first. A frame delivered after its driver has let its
    // buffers go is a write to memory no longer mapped for it, which the
    // platform answers with a panic (seen once: a DART exception at an
    // address of that kind, in a removal).
    {
        uint8_t set[20], reply[16];
        for (unsigned i = 0; i < vf_made_; ++i) {
            memset(set, 0, sizeof(set));
            if (realmlx5_sriov_modify_vport_state(set, sizeof(set), realmlx5_sriov_vf_vport(i), REALMLX5_VPORT_DOWN) ==
                sizeof(set))
                (void)execute(set, sizeof(set), reply, sizeof(reply));
        }
        // Each one's own filters, VLAN and rate go with it.
        for (unsigned i = 0; i < vf_made_; ++i)
            if (vf_rate_made_[i]) (void)vf_set_rate(i, 0, 0);
        for (unsigned i = 0; i < vf_made_; ++i)
            if (vf_vlans_[i] || vf_spoof_checks_[i]) (void)vf_set_policy(i, 0, 0, false);
        vf_switch_off();
        enabled = true;
        IOSleep(50);
    }
    for (unsigned i = 0; i < vf_made_; ++i) {
        // A removal asked for again while the first still waits (a driver
        // stuck in a command holds its device for up to a minute) finds
        // the records already handed over: it only waits again.
        if (!vf_devices_[i].record) continue;
        *reinterpret_cast<uint32_t *>(vf_devices_[i].record + e_vendor) = 0;
        vf_devices_[i].record = nullptr; // the family's to free from here
    }
    const IOReturn asked = bridge->kernelRequestProbe(kIOPCIProbeOptionNeedsScan | kIOPCIProbeOptionDone);
    unsigned gone = 0, waited = 0;
    for (; waited < 100 && gone < vf_made_; ++waited) {
        IOSleep(100);
        gone = 0;
        for (unsigned i = 0; i < vf_made_; ++i)
            if (vf_devices_[i].nub->isInactive() && !vf_devices_[i].nub->inPlane(gIOServicePlane)) ++gone;
    }
    if (gone < vf_made_) {
        snprintf(text, text_bytes, "scan %#x ended %u of %u devices in %u ms; restart to clear", asked, gone, vf_made_,
                 waited * 100);
        return;
    }
    // The family frees the records as each device's end is reported to it.
    IOSleep(500);
    pci_->extendedConfigWrite16(at + 0x08,
                                control & ~uint16_t(REALMLX5_SRIOV_PCI_VF_ENABLE | REALMLX5_SRIOV_PCI_VF_MEMORY |
                                                    REALMLX5_SRIOV_PCI_ARI_HIERARCHY));
    IOSleep(500);
    pci_->extendedConfigWrite16(at + 0x10, 0);
    pci_->extendedConfigWrite32(at + 0x24, 0);
    pci_->extendedConfigWrite32(at + 0x28, 0);
    uint8_t in[16] = {}, out[16] = {};
    unsigned firmware_off = 0;
    for (unsigned i = 0; i < vf_made_; ++i) {
        if (realmlx5_sriov_enable_hca(in, sizeof(in), uint16_t(i + 1), 0) == sizeof(in) &&
            execute(in, sizeof(in), out, sizeof(out)))
            ++firmware_off;
        OSSafeReleaseNULL(vf_devices_[i].nub);
        OSSafeReleaseNULL(vf_devices_[i].entry);
    }
    vf_switch_off();
    enabled = true;
    snprintf(
        text, text_bytes,
        "%u devices ended in %u ms (scan %#x), firmware off for %u; bridge window %#x before, %#x now; control %#x",
        vf_made_, waited * 100, asked, firmware_off, window_before, bridge->configRead32(0x20),
        pci_->extendedConfigRead16(at + 0x08));
    vf_made_ = 0;
}
#endif

IOReturn Buffer::release() {
    if (mapping) {
        auto result = mapping->clearMemoryDescriptor(prepared);
        if (result) return result;
        prepared = false;
        mapping->release();
        mapping = nullptr;
    }
    if (view) {
        view->release();
        view = nullptr;
    }
    if (memory) {
        memory->release();
        memory = nullptr;
    }
    if (joined) {
        joined->release();
        joined = nullptr;
    }
    if (through) {
        own_account(through, -int64_t(size));
        through = nullptr;
    }
    cpu = nullptr;
    dma = size = 0;
    return kIOReturnSuccess;
}

uint32_t Transport::identity(IOPCIDevice *device, bool *recorded) {
    if (recorded) *recorded = false;
    if (!device) return UINT32_MAX;
    const uint32_t read = device->configRead32(0);
    // A virtual function handed into a virtual machine under another
    // vendor's number, so that no driver of the guest system's own matches
    // it (Apple's matches every device of the card's vendor, and comes up
    // before this one can): the device number is the card's, and the vendor
    // is read as the card's.
    if (uint16_t(read) == cx5::pci_guest_vendor && cx5::pci_device_virtual(uint16_t(read >> 16)))
        return (read & 0xffff0000u) | 0x15b3u;
    if (read != UINT32_MAX || device->configRead32(8) == UINT32_MAX) return read;
    auto *vendor = OSDynamicCast(OSData, device->getProperty("RealMLX5VfVendorId"));
    auto *part = OSDynamicCast(OSData, device->getProperty("RealMLX5VfDeviceId"));
    if (!vendor || !part || vendor->getLength() < 2 || part->getLength() < 2) return read;
    const uint16_t v = *static_cast<const uint16_t *>(vendor->getBytesNoCopy());
    const uint16_t d = *static_cast<const uint16_t *>(part->getBytesNoCopy());
    // Only what is a virtual function's by the list is taken on a record's
    // word.
    if (v != 0x15b3 || !cx5::pci_device_virtual(d)) return read;
    if (recorded) *recorded = true;
    return uint32_t(d) << 16 | v;
}

void Transport::await_memory() {
    if (!ids_recorded_) return;
    for (unsigned i = 0; i < 3000 && read32(0) == UINT32_MAX; ++i)
        IOSleep(1);
}

size_t Transport::system_seed(uint8_t *seed, size_t bytes) const {
    if (!seed || bytes < 8) return 0;
    size_t used = 0;
    if (auto *root = IORegistryEntry::fromPath("/", gIOServicePlane)) {
        if (auto *uuid = OSDynamicCast(OSString, root->getProperty("IOPlatformUUID")))
            used = strlcpy(reinterpret_cast<char *>(seed), uuid->getCStringNoCopy(), bytes - 4);
        root->release();
    }
    if (used > bytes - 5) used = bytes - 5;
    const uint32_t place =
        pci_ ? uint32_t(pci_->getBusNumber()) << 8 | uint32_t(pci_->getDeviceNumber()) << 3 | pci_->getFunctionNumber()
             : 0;
    memcpy(seed + used, &place, sizeof(place));
    return used + sizeof(place);
}

IOReturn Transport::attach(IOPCIDevice *device, IOService *owner) {
    if (pci_ || !device || !owner) return kIOReturnBadArgument;
    if (!supported_build()) return kIOReturnUnsupported;
    bool recorded = false;
    const uint32_t both = identity(device, &recorded);
    const uint16_t vendor = uint16_t(both), part = uint16_t(both >> 16);
    if (!realmlx5_supported_device(vendor, part)) return kIOReturnUnsupported;
    if (!device->open(owner)) return kIOReturnExclusiveAccess;
    pci_ = device;
    pci_->retain();
    owner_ = owner;
    opened_ = true;
    vendor_id_ = vendor;
    config_vendor_ = recorded ? vendor : device->configRead16(0);
    device_id_ = part;
    ids_recorded_ = recorded;
    saved_command_ = pci_->configRead16(4);
    if (saved_command_ == UINT16_MAX) {
        close();
        return kIOReturnNoDevice;
    }
    command_saved_ = true;
    // Match the working DriverKit path: fresh functions can have BAR memory
    // decoding disabled. Enable it before any MMIO; defer bus mastering until
    // this driver has installed its own mapped command queue.
    // Through the family's own 32-bit read and write of the command and
    // status words, as its setMemoryEnable does: Apple's virtual machine
    // answers a write to the command register only at some widths, and a
    // guest's write at another ends the machine.
    pci_->setConfigBits(kIOPCIConfigCommand, 2, 2);
    // A virtual function has no memory-space bit of its own: it reads zero
    // whatever is written, and its memory is switched on in the physical
    // function's SR-IOV capability. (A hypervisor may show its guest the
    // bit; the function on its own machine does not.)
    if (!(pci_->configRead16(4) & 2) && !cx5::pci_device_virtual(part)) {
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
    if (!mapper_ && guest_iommu_there()) {
        // In a virtual machine that passes a function through, the function's
        // mapper is given by the driver of the machine's IOMMU device, which
        // is another extension (VFIOGuestIommu) and starts on its
        // own device at about the same time. It says when every function
        // there has been dealt with, and writes on each what became of it.
        const char *state = "no IOMMU driver (VFIOGuestIommu) answered in 10 s";
        if (OSDictionary *matching = IOService::resourceMatching("VFIOGuestIommu")) {
            if (IOService *there = IOService::waitForMatchingService(matching, 10ull * 1000 * 1000 * 1000)) {
                // False: that driver could not bring the IOMMU device up.
                OSObject *came_up = there->copyProperty("VFIOGuestIommu");
                state = came_up == kOSBooleanFalse ? "the IOMMU driver could not start its device" : nullptr;
                if (came_up) came_up->release();
                there->release();
            }
            matching->release();
        }
        bool refused = state != nullptr;
        if (!refused) {
            OSObject *said = pci_->copyProperty("VFIOGuestIommuState");
            auto *text = OSDynamicCast(OSString, said);
            if (text && text->isEqualTo("mapped")) {
                mapper_ = IOMapper::copyMapperForDevice(pci_);
                if (!mapper_) state = "the IOMMU driver says mapped and gave no mapper";
            } else if (text) {
                state = "the IOMMU driver refused this function";
            } else if (config_vendor_ == cx5::pci_guest_vendor) {
                // A function shown with the hypervisor's vendor number is a
                // passed-through one: with no mapper nothing it does reaches
                // memory.
                state = "the IOMMU driver left this function alone";
            }
            if (said) said->release();
            refused = state != nullptr;
        }
        if (refused) {
            owner_->setProperty("RealMLX5GuestIommuRefusal", state);
            if (OSObject *status = pci_->copyProperty("VFIOGuestIommuStatus")) {
                owner_->setProperty("RealMLX5GuestIommuStatus", status);
                status->release();
            }
            close();
            return kIOReturnNotReady;
        }
    }
    // A mapper in a virtual machine is the guest IOMMU's, whichever of the
    // two drivers started first.
    if (mapper_ && config_vendor_ == cx5::pci_guest_vendor) {
        Buffer::contiguous_first = true;
        // 8 MiB of a process's memory is at most 512 runs of 16 KiB.
        UserMemory::set_map_piece(8ull << 20);
    }
    if (!send_pool_lock_) send_pool_lock_ = IOSimpleLockAlloc();
    if (!bar_) {
        close();
        return kIOReturnNotReady;
    }
    // Null only where the Mac has no IOMMU for the card, as in a virtual machine.
    owner_->setProperty("RealMLX5NoIOMMU", mapper_ ? kOSBooleanFalse : kOSBooleanTrue);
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
// The system's PCI family keeps its own figure for a root port's payload
// size and writes it to every device below when it configures the bus again,
// which making or removing a virtual function has it do: the size this
// driver raised is then back at the platform's on the whole path, and
// stays there. This looks at the function's own setting and, when it is no
// longer the one applied, writes the applied size to each recorded device
// again. The bridges between first, which only pass packets on; then the
// card's functions and the root port, which make them, one after the other.
// Returns how many devices were written.
unsigned Transport::reassert_payload() {
    if (!payload_applied_ || !pci_ || !payload_shared.lock) return 0;
    const uint8_t own = express_capability(pci_);
    if (!own || cx5::payload_set(pci_->configRead16(own + 8)) == payload_applied_) return 0;
    unsigned written = 0;
    IOLockLock(payload_shared.lock);
    PayloadShared &shared = payload_shared;
    if (shared.users && shared.count >= 2 && shared.bytes == payload_applied_) {
        auto write = [&](PayloadNode &node) {
            if (!node.device || node.device->isInactive()) return;
            const uint16_t current = node.device->configRead16(node.capability + 8);
            if (current == 0xffff || cx5::payload_set(current) == shared.bytes) return;
            node.device->configWrite16(node.capability + 8, cx5::payload_control(current, shared.bytes));
            ++written;
        };
        const unsigned top = shared.count - 1;
        for (unsigned i = 0; i < top; ++i)
            if (shared.nodes[i].device && is_bridge(shared.nodes[i].device)) write(shared.nodes[i]);
        for (unsigned i = 0; i < top; ++i)
            if (shared.nodes[i].device && !is_bridge(shared.nodes[i].device)) write(shared.nodes[i]);
        write(shared.nodes[top]);
    }
    IOLockUnlock(payload_shared.lock);
    return written;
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
    await_memory();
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
    // A virtual function is its host's to give, and whoever was given it
    // takes its queue as Linux does, without asking what the register
    // shows: one no driver has touched reads 0x80000056, full-driver mode
    // with an address, beside one that reads the 0x156 of a function at
    // rest (seen on three made together).
    if (!command_queue_available(high, low) && !cx5::pci_device_virtual(device_id())) return kIOReturnBusy;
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
    pci_->setConfigBits(kIOPCIConfigCommand, 2 | 4, 2 | 4);
    if (!(pci_->configRead16(4) & 4)) {
        pci_->setProperty("RealMLX5NativeOpenRefused", "bus mastering did not stay on");
        return kIOReturnNotReady;
    }
    if (!write32(0x10, uint32_t(queue_.dma >> 32)) || !write32(0x14, uint32_t(queue_.dma))) {
        quarantined = true;
        return kIOReturnNoDevice;
    }
    bound_ = true;
    if (read32(0x10) != uint32_t(queue_.dma >> 32) || (read32(0x14) & 0xfffff000) != uint32_t(queue_.dma))
        return kIOReturnIOError;
    // Firmware takes the queue: a single read on a card at rest, and seconds
    // on a virtual function first given to a guest (one start there was
    // refused when this waited one second, and the next, after a restart of
    // the guest, was not).
    for (unsigned i = 0; i < 10000; ++i) {
        if (!(read32(0x1fc) & 0x80000000)) {
            pci_->setProperty("RealMLX5NativeOpenWaitMs", i, 32);
            return kIOReturnSuccess;
        }
        IOSleep(1);
    }
    pci_->setProperty("RealMLX5NativeOpenRefused", "firmware still initializing ten seconds after the queue was given");
    return kIOReturnNotReady;
}

bool Transport::execute(const uint8_t *in, size_t in_bytes, uint8_t *out, size_t out_bytes) {
    return run(in, in_bytes, out, out_bytes, nullptr);
}

bool Transport::execute_long(const uint8_t *in, size_t in_bytes, uint8_t *out, size_t out_bytes) {
    if (in_bytes <= cx5::max_command_bytes) return run(in, in_bytes, out, out_bytes, nullptr);
    last = {};
    if (!in || !out || out_bytes != 16 || in_bytes > cx5::max_long_command_bytes || !ready()) {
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
    if (!in || !out || in_bytes > cx5::max_long_command_bytes || !side_offset_ || !ready() || quarantined) return false;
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
    if (absent()) return kIOReturnNoDevice;
    reset_stage = 3;
    // In a virtual machine the reset is not ours to ask for: Apple's VM
    // service stops the whole machine on the configuration writes that
    // follow one. The function reports the reset as unsupported there.
    if (config_vendor_ == cx5::pci_guest_vendor) return kIOReturnUnsupported;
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
        back = ids_recorded_ ? !absent() : id != 0xffff && id == config_vendor_;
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
    ids_recorded_ = false;
    enabled = false;
    initialized = false;
    quarantined = false;
    reset_done_ = false;
    return kIOReturnSuccess;
}
} // namespace cx5_native
