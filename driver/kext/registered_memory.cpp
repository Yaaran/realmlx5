// SPDX-License-Identifier: Apache-2.0
// RegisteredMemory (declared in registered_memory.hpp): one memory region's
// pages and its key on the card, pinned whole or, for a paged region, mapped
// and unmapped a chunk at a time.
#include "registered_memory.hpp"
#ifndef CX5_NATIVE_TEST
#include <kern/clock.h>
#endif

namespace cx5_native {
// A pinned region: wire the whole range, translate it to device addresses and
// make its key. On failure nothing is left behind, except after an uncertain
// answer from the card, when the pages stay until the hardware is gone.
IOReturn RegisteredMemory::create(Hca &hca, ib_ucontext *context, uint32_t pd, uint64_t start, uint64_t length,
                                  uint64_t iova, uint32_t access) {
    if (needs_retention() || object_.live || !hca.transport.ready() || pd > 0xffffff || ((start ^ iova) & 0x3fff) ||
        !length || length > max_mr_bytes || start > UINT64_MAX - length || iova > UINT64_MAX - length ||
        (access & ~15u) || ((access & 2) && !(access & 1)))
        return kIOReturnBadArgument;
    // Remote atomic (8) is a right of the key, not of the pinning.
#ifdef CX5_NATIVE_TEST
    auto result = memory_.pin(context, start, length, access & 7u);
#else
    // The driver wires and maps the caller's range itself, as it does for a
    // process on the command channel; Apple's ib_umem_get remains selectable.
    auto result = UserMemory::apple_pin()
                      ? memory_.pin(context, start, length, access & 7u)
                      : memory_.pin_task(current_task(), hca.transport.mapper(), start, length, (access & 3u) != 0);
#endif
    if (result) return result;
    // Room for the region at the smallest page size, so alignment never
    // decides whether it can be registered; small regions keep the list that
    // fits one ordinary command. Never on the kernel stack.
    size_t capacity = cx5::max_mkey_pages;
    const uint64_t smallest = (length >> 12) + 8;
    if (smallest > capacity)
        capacity = smallest < cx5::max_long_mkey_pages ? size_t(smallest) : cx5::max_long_mkey_pages;
    auto *pages = static_cast<uint64_t *>(IOMallocData(capacity * sizeof(uint64_t)));
    if (!pages) {
        memory_.release();
        return kIOReturnNoMemory;
    }
    size_t count = 0;
    unsigned log_page = 0;
    result = memory_.translate(iova, pages, capacity, count, log_page);
    if (!result && !hca.register_mr(object_, pd, iova, length, pages, count, access, key_, log_page))
        result = kIOReturnIOError;
    IOFreeData(pages, capacity * sizeof(uint64_t));
    if (result && !hca.transport.quarantined) memory_.release();
    // An uncertain CREATE_MKEY completion may still have installed translation
    // state. The provider must retain this object until hardware is removed.
    return result;
}
// Measurement only: the last chunks mapped, and how often two chunks of one
// region were given the same device or physical address.
RegisteredMemory::Mapped RegisteredMemory::log[RegisteredMemory::mapped_log]{};
uint32_t RegisteredMemory::logged = 0, RegisteredMemory::same_device = 0, RegisteredMemory::same_physical = 0;
// Destroy the key, then let the pages go. Busy while the card cannot be
// asked, so that memory the card may still name is never released.
IOReturn RegisteredMemory::destroy(Hca &hca) {
    if (!needs_retention()) return kIOReturnSuccess;
    if (!hca.transport.detached() && hca.transport.quarantined) return kIOReturnBusy;
    if (!hca.deregister_mr(object_, key_)) return kIOReturnBusy;
    if (chunks_)
        drop_paged();
    else
        memory_.release();
    key_ = 0;
    return kIOReturnSuccess;
}
// Only once the key is gone: nothing names the pages any more.
void RegisteredMemory::drop_paged() {
    for (uint32_t i = 0; i < chunk_count_; ++i)
        if (chunks_[i].memory.pinned()) chunks_[i].memory.release();
    delete[] chunks_;
    chunks_ = nullptr;
    chunk_count_ = mapped_ = 0;
    if (scratch_) {
        IOFreeData(scratch_, (size_t(chunk_entries_) + 8) * sizeof(uint64_t));
        scratch_ = nullptr;
    }
    chunk_entries_ = 0;
#ifndef CX5_NATIVE_TEST
    if (task_) task_deallocate(task_);
#endif
    task_ = nullptr;
    mapper_ = nullptr;
}
// The chunk size new paged regions take (realmlx5 odp chunk), and the time
// spent in each step of mapping and unmapping, for the tool's report.
uint64_t RegisteredMemory::chunk_setting = RegisteredMemory::default_chunk_bytes;
RegisteredMemory::Times RegisteredMemory::times{};
uint64_t RegisteredMemory::read_only_chunks = 0;
// Nanoseconds since start-up; a counter in the offline tests.
uint64_t RegisteredMemory::now() {
#ifdef CX5_NATIVE_TEST
    static uint64_t tick = 0;
    return tick += 1000;
#else
    uint64_t absolute = 0, nanoseconds = 0;
    clock_get_uptime(&absolute);
    absolutetime_to_nanoseconds(absolute, &nanoseconds);
    return nanoseconds;
#endif
}
// The card takes so many entries in one request; a chunk may be more.
bool RegisteredMemory::write(Hca &hca, uint64_t first, uint64_t count) {
    static constexpr uint64_t most = 4096;
    for (uint64_t done = 0; done < count; done += most)
        if (!hca.umr_write(paged_key(), first + done, scratch_ + done,
                           unsigned(count - done < most ? count - done : most), false))
            return false;
    return true;
}
// The address at which the chunk holding `address` begins; 0 if this is not
// a paged region or the address is below it.
uint64_t RegisteredMemory::chunk_begin(uint64_t address) const {
    const uint64_t base = iova_ & ~page_mask;
    if (!chunks_ || address < base) return 0;
    return base + (address - base) / chunk_bytes() * chunk_bytes();
}
// The address at which the next chunk begins; 0 at the end of the region.
uint64_t RegisteredMemory::chunk_after(uint64_t address) const {
    const uint64_t base = iova_ & ~page_mask;
    if (!chunks_ || address < base) return 0;
    const uint64_t next = base + ((address - base) / chunk_bytes() + 1) * chunk_bytes();
    return next < iova_ + length_ ? next : 0;
}
// A paged region: nothing is wired. The range is divided into chunks, the
// key is made with every page absent, and page_in maps chunks as the card
// faults on them.
IOReturn RegisteredMemory::create_paged(Hca &hca, task_t task, IOMapper *mapper, uint32_t pd, uint64_t start,
                                        uint64_t length, uint64_t iova, uint32_t access) {
    if (needs_retention() || object_.live || !hca.transport.ready() || !hca.paging_umr || !task || pd > 0xffffff ||
        ((start ^ iova) & 0x3fff) || !length || length > max_paged_mr_bytes || start > UINT64_MAX - length ||
        iova > UINT64_MAX - length || (access & ~15u) || ((access & 2) && !(access & 1)))
        return kIOReturnBadArgument;
    const uint64_t setting = chunk_setting;
    const uint32_t per = uint32_t((chunk_valid(setting) ? setting : default_chunk_bytes) >> log_page);
    const uint64_t span = (start & page_mask) + length;
    const uint64_t pages = (span + page_mask) >> log_page, entries = (pages + 7) & ~uint64_t(7);
    const uint64_t count = (pages + per - 1) / per;
    if (count > UINT32_MAX) return kIOReturnBadArgument;
    auto *chunks = new Chunk[size_t(count)];
    auto *scratch = static_cast<uint64_t *>(IOMallocData((size_t(per) + 8) * sizeof(uint64_t)));
    if (!chunks || !scratch) {
        delete[] chunks;
        if (scratch) IOFreeData(scratch, (size_t(per) + 8) * sizeof(uint64_t));
        return kIOReturnNoMemory;
    }
    chunks_ = chunks;
    chunk_count_ = uint32_t(count);
    mapped_ = 0;
    scratch_ = scratch;
    chunk_entries_ = per;
    task_ = task;
    mapper_ = mapper;
    start_ = start;
    length_ = length;
    iova_ = iova;
    pd_ = pd;
    access_ = access;
#ifndef CX5_NATIVE_TEST
    task_reference(task_);
#endif
    // Made free, then brought to life with every page absent. Every entry is
    // written, as Linux writes them (mlx5_ib_init_odp_mr): the card does not
    // empty a new key's table, and an entry left from an earlier key would
    // be used without a fault, for memory that is no longer this key's.
    // Nobody has the key until this returns.
    if (!hca.create_paged_key(object_, entries, log_page, key_)) {
        drop_paged();
        key_ = 0;
        return kIOReturnIOError;
    }
    memset(scratch_, 0, size_t(per) * sizeof(uint64_t));
    bool written = hca.umr_write(paged_key(), 0, scratch_, 8, true);
    for (uint64_t done = 0; written && done < entries; done += per)
        written = write(hca, done, entries - done < per ? entries - done : per);
    if (!written) {
        // The key exists and nothing is mapped: destroy it if the card still answers.
        if (hca.deregister_mr(object_, key_)) {
            drop_paged();
            key_ = 0;
        }
        return kIOReturnIOError;
    }
    return kIOReturnSuccess;
}
// Map every absent chunk that [address, address + length) touches: wire it,
// translate it and write its entries into the key. `tick` marks the chunks
// this fault used, so they are not the ones evicted for it; `mapped` is how
// many chunks were newly mapped. Stops at the first chunk that cannot be
// wired, leaving the earlier ones mapped.
IOReturn RegisteredMemory::page_in(Hca &hca, uint64_t address, uint64_t length, uint64_t tick, unsigned &mapped,
                                   bool writes) {
    mapped = 0;
    if (!chunks_ || !length || address < iova_ || address - iova_ >= length_) return kIOReturnBadArgument;
    if (length > length_ - (address - iova_)) length = length_ - (address - iova_);
    const uint64_t base = iova_ & ~page_mask, per = chunk_entries_, size = chunk_bytes();
    const uint64_t first = (address - base) >> log_page, last = (address + length - 1 - base) >> log_page;
    const bool writable = (access_ & 3u) != 0;
    for (uint64_t k = first / per; k <= last / per; ++k) {
        Chunk &chunk = chunks_[k];
        if (chunk.memory.pinned()) {
            // The card has the pages without the right to write: resumed, it
            // would report the same fault again without end.
            if (writes && chunk.read_only) return kIOReturnNotWritable;
            chunk.used = tick;
            continue;
        }
        // The chunk's part of the process's range, from a 16 KiB boundary:
        // the first chunk begins with the page that holds the region's start.
        const uint64_t from = (start_ & ~page_mask) + k * size, end = start_ + length_;
        const uint64_t bytes = end - from < size ? end - from : size;
        uint64_t then = now();
        IOReturn result = chunk.memory.pin_task(task_, mapper_, from, bytes, writable);
        // The process may not write these pages. What only reads them can still be
        // served: the chunk is wired and given to the card for reading alone.
        bool read_only = false;
        if (writable && !writes && result == kIOReturnNotWritable) {
            result = chunk.memory.pin_task(task_, mapper_, from, bytes, false);
            read_only = !result;
        }
        if (result) return result;
        chunk.read_only = read_only;
        if (read_only) ++read_only_chunks;
        uint64_t at = now();
        times.wire += at - then;
        then = at;
        size_t count = 0;
        unsigned chosen = 0;
        result = chunk.memory.translate(base + k * size, scratch_, size_t(per), count, chosen, log_page);
        if (!result && (chosen != log_page || count != ((bytes + page_mask) >> log_page)))
            result = kIOReturnUnsupported;
        if (result) {
            chunk.memory.release();
            return result;
        }
        {
            chunk.device = scratch_[0];
            chunk.physical = chunk.memory.physical(0);
            uint64_t pieces = 1;
            for (size_t i = 1; i < count; ++i)
                if (scratch_[i] != scratch_[i - 1] + (uint64_t(1) << log_page)) ++pieces;
            for (uint32_t other = 0; other < chunk_count_; ++other) {
                if (other == k || !chunks_[other].memory.pinned()) continue;
                if (chunks_[other].device == chunk.device) ++same_device;
                if (chunk.physical && chunks_[other].physical == chunk.physical) ++same_physical;
            }
            log[logged++ % mapped_log] = {
                (uint64_t(key_) << 32) | k,       scratch_[0], scratch_[count - 1], chunk.physical,
                chunk.memory.physical(bytes / 2), pieces};
        }
        for (size_t i = 0; i < count; ++i)
            scratch_[i] |= writable && !read_only ? 3u : 1u;
        while (count & 7)
            scratch_[count++] = 0;
        at = now();
        times.translate += at - then;
        then = at;
        const bool written = write(hca, k * per, count);
        times.write_in += now() - then;
        if (!written) {
            // Unknown whether the card took it: with the queue pair failed
            // nothing more is written, and the pages stay until the key goes.
            if (!hca.paging_umr) {
                chunk.used = tick;
                ++mapped_;
                ++mapped;
            } else
                chunk.memory.release();
            return kIOReturnIOError;
        }
        chunk.used = tick;
        ++mapped_;
        ++mapped;
    }
    return kIOReturnSuccess;
}
// How many chunks of the range are not mapped.
unsigned RegisteredMemory::absent(uint64_t address, uint64_t length) const {
    if (!chunks_ || !length || address < iova_ || address - iova_ >= length_) return 0;
    if (length > length_ - (address - iova_)) length = length_ - (address - iova_);
    const uint64_t base = iova_ & ~page_mask;
    unsigned count = 0;
    for (uint64_t k = ((address - base) >> log_page) / chunk_entries_;
         k <= ((address + length - 1 - base) >> log_page) / chunk_entries_; ++k)
        if (!chunks_[k].memory.pinned()) ++count;
    return count;
}
// The mapped chunk used longest ago, leaving out those the fault being
// resolved (`tick`) is using. False if there is none.
bool RegisteredMemory::oldest(uint64_t tick, uint32_t &chunk, uint64_t &used) const {
    bool found = false;
    for (uint32_t i = 0; i < chunk_count_; ++i) {
        if (!chunks_[i].memory.pinned() || chunks_[i].used == tick) continue;
        if (!found || chunks_[i].used < used) {
            found = true;
            chunk = i;
            used = chunks_[i].used;
        }
    }
    return found;
}
// Unmap chunk k: mark its entries absent in the key, and only when the card
// has answered release its pages.
IOReturn RegisteredMemory::page_out(Hca &hca, uint32_t k) {
    if (!chunks_ || k >= chunk_count_ || !chunks_[k].memory.pinned()) return kIOReturnBadArgument;
    const uint64_t pages = ((start_ & page_mask) + length_ + page_mask) >> log_page, per = chunk_entries_;
    uint64_t count = pages - uint64_t(k) * per < per ? pages - uint64_t(k) * per : per;
    count = (count + 7) & ~uint64_t(7);
    memset(scratch_, 0, size_t(count) * sizeof(uint64_t));
    // Only an answered write lets the pages go.
    uint64_t then = now();
    if (!write(hca, uint64_t(k) * per, count)) return kIOReturnIOError;
    uint64_t at = now();
    times.write_out += at - then;
    then = at;
    chunks_[k].memory.release();
    chunks_[k].used = 0;
    --mapped_;
    times.unwire += now() - then;
    return kIOReturnSuccess;
}
} // namespace cx5_native
