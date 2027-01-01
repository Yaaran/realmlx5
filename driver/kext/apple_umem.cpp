// SPDX-License-Identifier: Apache-2.0
// UserMemory (declared in apple_umem.hpp): a range of a process's memory as
// the driver holds it. Pinning it, finding its physical pages, reading from
// it and letting it go.
#include "apple_umem.hpp"
#include "apple_build.hpp"
#include "cx5_verbs.hpp"
#include <string.h>

extern "C" IOReturn ib_umem_get(ib_ucontext *, uint64_t, uint64_t, int, ib_umem **);
extern "C" void ib_umem_release(ib_umem *);

namespace cx5_native {
namespace {
// How many times wiring or mapping was refused, and the last refusal: the
// step (1 Apple's call, 2 wiring, 3 mapping for the device) and the result.
// Published in the registry (RealMLX5PinFailures, RealMLX5PinFailureLast).
uint32_t pin_failures = 0;
uint64_t map_piece = 0;
uint64_t pin_failure_last = 0;
// The smallest piece a range had to be mapped in, and how often a piece was
// made smaller because the mapper would not take the larger.
uint64_t map_piece_least = 0;
uint32_t map_piece_halved = 0;
// Below this a refusal is not about how much one request carries.
constexpr uint64_t map_piece_floor = 256u << 10;
bool too_much_at_once(IOReturn result) {
    return result == kIOReturnNoSpace || result == kIOReturnNoResources;
}
IOReturn pin_failed(unsigned step, IOReturn result) {
    __atomic_fetch_add(&pin_failures, 1u, __ATOMIC_RELAXED);
    __atomic_store_n(&pin_failure_last, (uint64_t(step) << 32) | uint32_t(result), __ATOMIC_RELAXED);
    return result;
}
} // namespace
namespace {
// Whether pinned registrations go through Apple's ib_umem_get instead of the
// driver's own wiring. Off unless switched on at run time (RealMLX5ApplePin).
bool pin_by_apple = false;
} // namespace
bool UserMemory::apple_pin() {
    return __atomic_load_n(&pin_by_apple, __ATOMIC_RELAXED);
}
void UserMemory::set_apple_pin(bool yes) {
    __atomic_store_n(&pin_by_apple, yes, __ATOMIC_RELAXED);
}
void UserMemory::set_map_piece(uint64_t bytes) {
    __atomic_store_n(&map_piece, bytes & ~uint64_t(0x3fff), __ATOMIC_RELAXED);
}
uint32_t UserMemory::failures() {
    return __atomic_load_n(&pin_failures, __ATOMIC_RELAXED);
}
uint64_t UserMemory::piece_least() {
    return __atomic_load_n(&map_piece_least, __ATOMIC_RELAXED);
}
uint32_t UserMemory::piece_halved() {
    return __atomic_load_n(&map_piece_halved, __ATOMIC_RELAXED);
}
uint64_t UserMemory::last_failure() {
    return __atomic_load_n(&pin_failure_last, __ATOMIC_RELAXED);
}
// Pin through Apple's RDMA family: it wires the range and maps it for the
// device, within its own registration limit.
IOReturn UserMemory::pin(ib_ucontext *context, uint64_t start, uint64_t length, uint32_t access) {
    if (!supported_build() || !context || umem_ || !length || length > max_mr_bytes || start > UINT64_MAX - length ||
        (access & ~7u) || ((access & 2) && !(access & 1)))
        return kIOReturnBadArgument;
    // Core registration also requires the HCA VA and process VA to have equal
    // native-page offsets; the provider enforces that before calling us.
    const auto result = ib_umem_get(context, start, length, int(access), &umem_);
    if (result) {
        umem_ = nullptr;
        return pin_failed(1, result);
    }
    if (!umem_) return kIOReturnNoMemory;
    start_ = start;
    length_ = length;
    return kIOReturnSuccess;
}
// Pin a range of `task` ourselves: wire its pages, then map them for the
// device through `mapper`. Used for the command channel's memory, for paged
// chunks, and for verbs registrations unless Apple's path is selected.
IOReturn UserMemory::pin_task(task_t task, IOMapper *mapper, uint64_t start, uint64_t length, bool writable) {
    if (!supported_build() || !task || umem_ || own_ || parts_ || !length || length > max_mr_bytes ||
        start > UINT64_MAX - length)
        return kIOReturnBadArgument;
    // Whole 16 KiB pages, so that the mapping begins at the page holding
    // `start`, as Apple's does and translate expects.
    const uint64_t base = start & ~uint64_t(0x3fff);
    const uint64_t span = ((start - base) + length + 0x3fff) & ~uint64_t(0x3fff);
    IOMemoryDescriptor *memory =
        IOMemoryDescriptor::withAddressRange(base, span, writable ? kIODirectionInOut : kIODirectionOut, task);
    if (!memory) return kIOReturnNoMemory;
    IODMACommand *mapping =
        IODMACommand::withSpecification(kIODMACommandOutputHost64, 64, 0, IODMACommand::kMapped, 0, 4096, mapper);
    if (!mapping) {
        memory->release();
        return kIOReturnNoMemory;
    }
    // Wire the pages first: the DMA command maps for the device only memory
    // that is already wired, and the kernel panics on anything else. An
    // address range the task does not have fails here, cleanly.
    IOReturn result = memory->prepare();
    if (result) {
        memory->release();
        mapping->release();
        // Wiring for writing what the task may only read fails with the
        // kernel's own protection failure (2), not an I/O Kit code: recorded
        // as it came, and named for the caller, who may ask again for reading.
        const IOReturn recorded = pin_failed(2, result);
        return writable && result == 2 ? kIOReturnNotWritable : recorded;
    }
    // Behind a machine's IOMMU one request carries only so many separate
    // runs of memory, and how many a piece holds depends on how scattered
    // the pages are: a piece the mapper will not take is tried again at half
    // the size, down to the floor.
    const uint64_t configured = __atomic_load_n(&map_piece, __ATOMIC_RELAXED);
    uint64_t piece = configured;
    if (configured && span <= piece) {
        // In one piece first.
        result = mapping->setMemoryDescriptor(memory, true);
        if (!result) {
            own_ = mapping;
            own_memory_ = memory;
            start_ = start;
            length_ = length;
            return kIOReturnSuccess;
        }
        if (!too_much_at_once(result) || span <= map_piece_floor) {
            memory->complete();
            memory->release();
            mapping->release();
            return pin_failed(3, result);
        }
        while (piece >= span && piece > map_piece_floor)
            piece >>= 1;
        __atomic_fetch_add(&map_piece_halved, 1u, __ATOMIC_RELAXED);
        result = kIOReturnSuccess;
    }
    while (piece && span > piece) {
        // The whole range stays wired through `memory` (read and physical
        // use it); the device sees it through one mapping per piece.
        if (mapping) mapping->release();
        mapping = nullptr;
        const uint32_t count = uint32_t((span + piece - 1) / piece);
        parts_ = IONew(Part, count);
        parts_allocated_ = parts_ ? count : 0;
        if (!parts_) {
            memory->complete();
            memory->release();
            return kIOReturnNoMemory;
        }
        piece_ = piece;
        for (part_count_ = 0; part_count_ < count && !result; ++part_count_) {
            Part &part = parts_[part_count_];
            const uint64_t at = uint64_t(part_count_) * piece;
            part.memory = IOMemoryDescriptor::withAddressRange(base + at, span - at < piece ? span - at : piece,
                                                               writable ? kIODirectionInOut : kIODirectionOut, task);
            part.mapping = IODMACommand::withSpecification(kIODMACommandOutputHost64, 64, 0, IODMACommand::kMapped, 0,
                                                           4096, mapper);
            result = part.memory && part.mapping ? part.memory->prepare() : kIOReturnNoMemory;
            if (!result) {
                result = part.mapping->setMemoryDescriptor(part.memory, true);
                if (result) part.memory->complete();
            }
            if (result) {
                if (part.mapping) part.mapping->release();
                if (part.memory) part.memory->release();
                break; // this one is not counted
            }
        }
        if (result) {
            release_parts();
            if (too_much_at_once(result) && piece > map_piece_floor) {
                piece >>= 1;
                __atomic_fetch_add(&map_piece_halved, 1u, __ATOMIC_RELAXED);
                result = kIOReturnSuccess;
                continue;
            }
            memory->complete();
            memory->release();
            return pin_failed(3, result);
        }
        const uint64_t least = __atomic_load_n(&map_piece_least, __ATOMIC_RELAXED);
        if (!least || piece < least) __atomic_store_n(&map_piece_least, piece, __ATOMIC_RELAXED);
        own_memory_ = memory;
        start_ = start;
        length_ = length;
        return kIOReturnSuccess;
    }
    result = mapping->setMemoryDescriptor(memory, true);
    if (result) {
        memory->complete();
        memory->release();
        mapping->release();
        return pin_failed(3, result);
    }
    own_ = mapping;
    own_memory_ = memory;
    start_ = start;
    length_ = length;
    return kIOReturnSuccess;
}
// The physical address behind `offset` in a range we pinned ourselves; 0
// otherwise. Measurement only.
uint64_t UserMemory::physical(uint64_t offset) const {
    if (!own_memory_) return 0;
    IOByteCount length = 0;
    return own_memory_->getPhysicalSegment(offset, &length, kIOMemoryMapperNone);
}
// Copy bytes out of a range we pinned ourselves, by its wired pages: the
// page-fault path reads a process's work request this way.
bool UserMemory::read(uint64_t offset, void *to, size_t bytes) const {
    if (!own_memory_ || !to || offset > length_ || bytes > length_ - offset) return false;
    return own_memory_->readBytes(IOByteCount((start_ & 0x3fff) + offset), to, bytes) == bytes;
}
// The pinned range as a list of device pages for a memory key: `count`
// entries of 2^log_page bytes each, with the largest page size, no larger
// than `largest_log_page`, that the device addresses and `alias` (the
// address the key will answer to) allow within `capacity` entries.
IOReturn UserMemory::translate(uint64_t alias, uint64_t *pages, size_t capacity, size_t &count, unsigned &log_page,
                               unsigned largest_log_page) const {
    count = 0;
    log_page = 0;
    if ((!umem_ && !own_ && !parts_) || !pages || !capacity) return kIOReturnBadArgument;
    // ib_umem +8 embeds memory_mapping; its +8 is the mapped IODMACommand.
    // This is verified in ib_umem_get and memory_mapping_map_to_device, and
    // only accessed on the exact OS build accepted by pin().
    IODMACommand *mapping = own_;
    if (!mapping && umem_) memcpy(&mapping, reinterpret_cast<const uint8_t *>(umem_) + 0x10, sizeof(mapping));
    if (!mapping && !parts_) return kIOReturnNotReady;
    // The mapping begins at the 16 KiB page holding start_. Walk it from the
    // first 4 KiB page of the range as the IOMMU reports it, merging device
    // contiguous pieces, and let the portable page-size selection decide.
    // The IOMMU usually returns one run; a fragmented mapping of a large
    // region may not.
    constexpr size_t max_segments = 4096;
    auto *segments = static_cast<cx5::Segment *>(IOMallocData(max_segments * sizeof(cx5::Segment)));
    if (!segments) return kIOReturnNoMemory;
    const uint64_t base = start_ & ~uint64_t(0x3fff);
    const uint64_t first = (start_ & 0x3fff) & ~uint64_t(4095);
    const uint64_t end = first + (((start_ & 4095) + length_ + 4095) & ~uint64_t(4095));
    UInt64 offset = first;
    size_t n = 0;
    IOReturn result = kIOReturnSuccess;
    // With pieces, `offset` runs over the whole range all the same; each
    // piece's mapping is asked with the offset inside that piece.
    while (offset < end && !result) {
        IODMACommand::Segment64 raw[8]{};
        UInt32 got = 8;
        UInt64 cursor = offset;
        if (parts_) {
            const uint64_t index = offset / piece_;
            if (index >= part_count_) {
                result = kIOReturnUnsupported;
                break;
            }
            UInt64 inside = offset - index * piece_;
            result = parts_[index].mapping->gen64IOVMSegments(&inside, raw, &got);
            offset = index * piece_ + inside;
        } else
            result = mapping->gen64IOVMSegments(&offset, raw, &got);
        if (result) break;
        if (!got || offset <= cursor) {
            result = kIOReturnUnsupported;
            break;
        }
        for (UInt32 i = 0; i < got; ++i) {
            if (!raw[i].fIOVMAddr || (raw[i].fIOVMAddr & 4095) || !raw[i].fLength ||
                raw[i].fIOVMAddr > UINT64_MAX - raw[i].fLength) {
                result = kIOReturnUnsupported;
                break;
            }
            if (n && segments[n - 1].iova + segments[n - 1].length == raw[i].fIOVMAddr)
                segments[n - 1].length += raw[i].fLength;
            else if (n == max_segments) {
                result = kIOReturnNoSpace;
                break;
            } else
                segments[n++] = {base + cursor, raw[i].fIOVMAddr, raw[i].fLength};
            cursor += raw[i].fLength;
        }
    }
    if (!result) {
        // A final piece may run past the range; trim it to whole pages.
        if (n && segments[n - 1].va + segments[n - 1].length > base + end)
            segments[n - 1].length = base + end - segments[n - 1].va;
        log_page = cx5::choose_log_page(segments, n, start_, length_, alias, capacity);
        // A smaller page satisfies every alignment a larger one does; only
        // the number of entries grows, and page_list refuses if they do not fit.
        if (log_page && largest_log_page >= 12 && log_page > largest_log_page) log_page = largest_log_page;
        if (!log_page)
            result = kIOReturnNoSpace;
        else {
            count = cx5::page_list(segments, n, start_, length_, log_page, pages, capacity);
            if (!count) {
                log_page = 0;
                result = kIOReturnUnsupported;
            }
        }
    }
    IOFreeData(segments, max_segments * sizeof(cx5::Segment));
    return result;
}
void UserMemory::release_parts() {
    if (!parts_) return;
    for (uint32_t i = 0; i < part_count_; ++i) {
        parts_[i].mapping->clearMemoryDescriptor(true);
        parts_[i].mapping->release();
        parts_[i].memory->complete();
        parts_[i].memory->release();
    }
    IODelete(parts_, Part, parts_allocated_);
    parts_ = nullptr;
    part_count_ = parts_allocated_ = 0;
    piece_ = 0;
}
// Undo either kind of pin. Safe to call on an object that holds nothing.
void UserMemory::release() {
    if (umem_) ib_umem_release(umem_);
    if (own_) {
        own_->clearMemoryDescriptor(true);
        own_->release();
    }
    release_parts();
    // Unwire only after the device mapping is gone.
    if (own_memory_) {
        own_memory_->complete();
        own_memory_->release();
    }
    umem_ = nullptr;
    own_ = nullptr;
    own_memory_ = nullptr;
    start_ = length_ = 0;
}
} // namespace cx5_native
