// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "apple_umem.hpp"
#include "kernel_hca.hpp"

namespace cx5_native {
// Connects Apple's task-owned pinned memory to the real CX5 MTT/MKey command.
// There is deliberately no automatic destructor: a timeout cannot authorize
// unpinning pages which the NIC may still own.
class RegisteredMemory {
public:
    IOReturn create(Hca &hca, ib_ucontext *context, uint32_t pd, uint64_t start, uint64_t length, uint64_t iova,
                    uint32_t access);
    IOReturn destroy(Hca &hca);
    bool needs_retention() const { return memory_.pinned() || chunks_; }
    uint32_t key() const { return key_; }
    // A region whose memory is wired and mapped only while the card uses it
    // (on-demand paging). The key is made with every page absent; the card
    // reports a fault on first use and page_in maps the pieces it names:
    // whole chunks, each wired and mapped on its own, so that one can be
    // given up again while the others stay. A region keeps the chunk size
    // that was set when it was made (`chunk_setting`: a power of two from
    // 1 MiB to 256 MiB, 16 MiB unless changed).
    static constexpr uint64_t default_chunk_bytes = uint64_t(16) << 20;
    static uint64_t chunk_setting;
    static bool chunk_valid(uint64_t bytes) {
        return bytes >= (uint64_t(1) << 20) && bytes <= (uint64_t(256) << 20) && !(bytes & (bytes - 1));
    }
    // The key's pages are the system's, 16 KiB: a quarter of the table that
    // 4 KiB pages would need, which the card keeps in host memory it asks
    // for (8 bytes a page), and a quarter of what each chunk writes.
    static constexpr unsigned log_page = 14;
    static constexpr uint64_t page_mask = (uint64_t(1) << log_page) - 1;
    // What a region of so many bytes costs in the card's table.
    static uint64_t table_bytes(uint64_t length) { return ((length + 2 * page_mask) >> log_page) * 8; }
    uint64_t table_bytes() const { return chunks_ ? table_bytes(length_) : 0; }
    uint64_t chunk_bytes() const { return uint64_t(chunk_entries_) << log_page; }
    uint64_t mapped_bytes() const { return uint64_t(mapped_) * chunk_bytes(); }
    // Where, in the key's own addresses, the chunk holding `address` begins,
    // and where the one after it begins (0: the region ends first).
    uint64_t chunk_begin(uint64_t address) const;
    uint64_t chunk_after(uint64_t address) const;
    // Nanoseconds spent, on every port together: wiring and mapping chunks,
    // reading their device addresses, writing them to the card, writing a
    // chunk absent, and letting its pages go.
    struct Times {
        uint64_t wire, translate, write_in, write_out, unwire;
    };
    static Times times;
    static uint64_t now();
    IOReturn create_paged(Hca &hca, task_t task, IOMapper *mapper, uint32_t pd, uint64_t start, uint64_t length,
                          uint64_t iova, uint32_t access);
    bool paged() const { return chunks_ != nullptr; }
    // Maps what is absent of [address, address+length) of the key's own
    // addresses and marks it used at `tick`. kIOReturnNoMemory when the
    // mapping window is full: the caller gives up a chunk somewhere and
    // asks again. `mapped` counts the chunks this call mapped. `writes`: the
    // access that wants the pages writes to them. A chunk of a writable
    // region that the system will not wire for writing (PROT_READ memory, a
    // read-only file mapping) is mapped for reading alone when the access
    // only reads, so that such memory can be sent from; an access that
    // writes to it is refused (kIOReturnNotWritable).
    IOReturn page_in(Hca &hca, uint64_t address, uint64_t length, uint64_t tick, unsigned &mapped, bool writes = false);
    // Chunks mapped for reading alone in a writable region, on every port.
    static uint64_t read_only_chunks;
    // The mapped chunk least recently used and not used at `tick`, or false.
    bool oldest(uint64_t tick, uint32_t &chunk, uint64_t &used) const;
    // Takes one chunk's pages from the card, then lets them go.
    IOReturn page_out(Hca &hca, uint32_t chunk);
    uint32_t chunks_mapped() const { return mapped_; }
    // For diagnosis: the last chunks mapped on any port (key, chunk, its
    // first and last device address, the physical address of its first and
    // middle page, how many pieces the device mapping came in), and how
    // often a chunk was given a device address or a physical page that
    // another mapped chunk of the same region already had.
    struct Mapped {
        uint64_t key_chunk, first, last, physical, middle, pieces;
    };
    static constexpr unsigned mapped_log = 64;
    static Mapped log[mapped_log];
    static uint32_t logged, same_device, same_physical;
    // Chunks of [address, address+length) that page_in would have to map.
    unsigned absent(uint64_t address, uint64_t length) const;

private:
    struct Chunk {
        UserMemory memory{};
        uint64_t used = 0, device = 0, physical = 0;
        bool read_only = false; // wired for reading alone though the region is writable
    };
    Chunk *chunks_ = nullptr;
    uint32_t chunk_count_ = 0, mapped_ = 0, chunk_entries_ = 0; // last: pages in a chunk
    bool write(Hca &hca, uint64_t first, uint64_t count);       // scratch_ to the key's entries from `first`
    task_t task_ = nullptr;
    IOMapper *mapper_ = nullptr;
    uint64_t start_ = 0, length_ = 0, iova_ = 0;
    uint32_t pd_ = 0, access_ = 0;
    uint64_t *scratch_ = nullptr; // one chunk's entries
    Hca::PagedKey paged_key() const { return {key_, pd_, access_, iova_, length_, log_page}; }
    void drop_paged();
    UserMemory memory_{};
    HardwareObject object_{};
    uint32_t key_ = 0;
};
} // namespace cx5_native
