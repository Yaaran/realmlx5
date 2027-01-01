// SPDX-License-Identifier: Apache-2.0
#pragma once

#include <stddef.h>
#include <stdint.h>

// NOT USED IN ORDINARY BUILDS. Keeping a mapping of a page the driver does
// not own is unsafe on macOS: the stack can free the page while it is still
// mapped, and the kernel panics when it recycles it. See
// REALMLX5_SEND_MAP_CACHE in driver/kext/RealMLX5CX5Native.cpp, which is the
// only switch that brings this back, and docs/ethernet-queue-scaling.md
// ("Open: the send copy behind an IOMMU") for what was measured.
namespace cx5 {

// Where the card reads pages of memory the driver did not allocate: the
// network stack's buffers, for a send that leaves its payload in them.
// Behind an IOMMU such a page has no address for the card until it is
// mapped, and mapping one for each frame would cost more than the copy it
// saves. So mappings are kept: a table from physical page to the page's
// device address, read by senders without a lock and changed by one
// maintainer.
//
// A sender that finds its page gets the address. One that does not leaves
// the page's number for the maintainer and sends that frame by the copy;
// the page is mapped a moment later, for the frames that follow.
//
// A mapping leaves the table in three steps, so that the card is never
// reading through one that has gone. The maintainer marks it; no sender
// uses a marked mapping. It waits until every sender that was under way at
// that moment has finished posting (`quiet`), then starts a new generation
// of sends (`advance`) and waits until every send of the old one has
// completed (`drained`). Only then is the page unmapped. A sender must look
// up and post inside one of the sections `quiet` reports on.
//
// What it costs: a page stays readable by the card after the stack has
// given it up, until it has gone unused for `idle_ticks` or the table is
// emptied; and the mappings take room in the IOMMU's window that memory
// registered for RDMA also needs, so `limit` bounds them and `shed` empties
// the table for a registration that found no room.
class SendMap {
public:
    static constexpr unsigned log_entries = 17, entries = 1u << log_entries; // half of them usable
    static constexpr unsigned probe = 8;                                     // slots a page may be in
    static constexpr unsigned requests = 256;                                // pages waiting to be mapped
    static constexpr uint32_t idle_ticks = 600, wait_ticks = 20;
    static constexpr uint32_t all_quiet = 0xffffffffu;

    struct Ops {
        void *context = nullptr;
        // Map one whole page for the card to read; `handle` undoes it.
        bool (*map)(void *context, uint64_t physical, uint64_t &dma, void *&handle) = nullptr;
        void (*unmap)(void *context, void *handle) = nullptr;
        // One bit for each group of senders with nobody under way now.
        uint32_t (*quiet)(void *context) = nullptr;
        // Start a new generation of sends that hold the stack's memory and
        // name the old one; whether every send of a generation has finished.
        uint32_t (*advance)(void *context) = nullptr;
        bool (*drained)(void *context, uint32_t generation) = nullptr;
        // Optional: a page was asked for and there is room to map it, so
        // the maintainer should run now and not at its next turn. Called
        // by a sender, at most once between two runs; must not wait.
        void (*wanted)(void *context) = nullptr;
    };

    struct Counters {
        uint64_t mapped = 0, unmapped = 0, map_failed = 0, kept_out = 0, gave_up = 0;
        uint32_t live = 0;
    };

    // Before any lookup. `page_shift` is the size the caller cuts runs at.
    void bind(const Ops &ops, unsigned page_shift) {
        ops_ = ops;
        shift_ = page_shift;
    }
    // The most pages mapped at once; 0 maps none and lets the table drain.
    void limit(uint32_t pages) {
        __atomic_store_n(&limit_, pages > entries / 2 ? entries / 2 : pages, __ATOMIC_RELAXED);
    }
    uint32_t limit() const { return __atomic_load_n(&limit_, __ATOMIC_RELAXED); }
    // Empty the table as soon as the sends using it allow.
    void shed() { __atomic_store_n(&shed_, true, __ATOMIC_RELEASE); }
    uint32_t live() const { return __atomic_load_n(&live_, __ATOMIC_RELAXED); }
    Counters counters() const {
        Counters c;
        c.mapped = __atomic_load_n(&mapped_, __ATOMIC_RELAXED);
        c.unmapped = __atomic_load_n(&unmapped_, __ATOMIC_RELAXED);
        c.map_failed = __atomic_load_n(&map_failed_, __ATOMIC_RELAXED);
        c.kept_out = __atomic_load_n(&kept_out_, __ATOMIC_RELAXED);
        c.gave_up = __atomic_load_n(&gave_up_, __ATOMIC_RELAXED);
        c.live = live();
        return c;
    }

    // A sender, inside its section: the card's address for `bytes` at
    // `physical`, all in one page. False: copy this frame.
    bool lookup(uint64_t physical, uint32_t bytes, uint64_t &dma) {
        if (!shift_ || !bytes || !__atomic_load_n(&limit_, __ATOMIC_RELAXED)) return false;
        const uint64_t page = physical >> shift_, offset = physical & ((uint64_t(1) << shift_) - 1);
        if (!page || offset + bytes > (uint64_t(1) << shift_)) return false;
        const uint64_t want = (page << 2) | live_state;
        const unsigned home = slot_of(page);
        for (unsigned i = 0; i < probe; ++i) {
            Entry &e = table_[(home + i) & (entries - 1)];
            // Fully ordered against the maintainer's mark: see the class.
            if (__atomic_load_n(&e.word, __ATOMIC_SEQ_CST) != want) continue;
            dma = e.dma + offset;
            const uint32_t now = __atomic_load_n(&tick_, __ATOMIC_RELAXED);
            if (__atomic_load_n(&e.stamp, __ATOMIC_RELAXED) != now) __atomic_store_n(&e.stamp, now, __ATOMIC_RELAXED);
            return true;
        }
        // Lossy on purpose: a page asked for again is asked for again.
        const uint32_t at = __atomic_fetch_add(&request_head_, 1, __ATOMIC_RELAXED);
        __atomic_store_n(&request_[at % requests], page, __ATOMIC_RELAXED);
        // Without this a transfer shorter than a few of the maintainer's
        // turns would be over before its pages were mapped.
        if (ops_.wanted && __atomic_load_n(&live_, __ATOMIC_RELAXED) < __atomic_load_n(&limit_, __ATOMIC_RELAXED) &&
            !__atomic_exchange_n(&wanted_, true, __ATOMIC_RELAXED))
            ops_.wanted(ops_.context);
        return false;
    }

    // The maintainer, one thread at a time, some times a second. Never
    // waits: what is not ready is looked at again on the next call.
    void service(uint32_t now) {
        __atomic_store_n(&tick_, now, __ATOMIC_RELAXED);
        __atomic_store_n(&wanted_, false, __ATOMIC_RELAXED);
        if (!ops_.map || !ops_.unmap || !ops_.quiet || !ops_.advance || !ops_.drained) return;
        if (state_ == State::marked) {
            quiet_seen_ |= ops_.quiet(ops_.context);
            if (quiet_seen_ == all_quiet) {
                // Every sender that could have read a marked mapping has
                // posted, in the generation that ends here.
                old_generation_ = ops_.advance(ops_.context);
                state_ = State::waiting;
            } else if (now - since_ > wait_ticks) {
                restore();
            }
            if (state_ != State::waiting) return;
        }
        if (state_ == State::waiting) {
            if (ops_.drained(ops_.context, old_generation_))
                release();
            else if (now - since_ > 2 * wait_ticks)
                restore();
            return;
        }
        const bool shed = __atomic_exchange_n(&shed_, false, __ATOMIC_ACQ_REL);
        const uint32_t limit = __atomic_load_n(&limit_, __ATOMIC_RELAXED);
        unsigned marked = 0;
        for (unsigned i = 0; i < entries; ++i) {
            Entry &e = table_[i];
            if ((e.word & 3) != live_state) continue;
            if (shed || !limit || now - __atomic_load_n(&e.stamp, __ATOMIC_RELAXED) > idle_ticks) marked += mark(e);
        }
        if (!shed && limit) marked += admit(now, limit);
        // What was asked for while the table could not take it is stale.
        if (shed || !limit) forget_requests();
        if (marked) {
            state_ = State::marked;
            quiet_seen_ = 0;
            since_ = now;
        }
    }

    // Stop: nothing is mapped from here on and what is mapped goes. The
    // caller has stopped the senders and destroyed the send queues, calls
    // service() until live() is 0, and may then let go of the object.
    void close() {
        limit(0);
        shed();
    }

private:
    static constexpr uint64_t live_state = 1, dying_state = 2;
    enum class State : uint8_t { idle, marked, waiting };
    struct Entry {
        uint64_t word = 0; // page << 2 | state; 0 is empty
        uint64_t dma = 0;
        void *handle = nullptr;
        uint32_t stamp = 0;
    };

    static unsigned slot_of(uint64_t page) { return unsigned((page * 0x9e3779b97f4a7c15ull) >> (64 - log_entries)); }
    unsigned mark(Entry &e) {
        __atomic_store_n(&e.word, (e.word & ~uint64_t(3)) | dying_state, __ATOMIC_SEQ_CST);
        return 1;
    }
    // The marked mappings come back: the senders did not all pass, or the
    // sends did not all complete, in the time allowed. Nothing was unmapped.
    void restore() {
        for (unsigned i = 0; i < entries; ++i) {
            Entry &e = table_[i];
            if ((e.word & 3) == dying_state)
                __atomic_store_n(&e.word, (e.word & ~uint64_t(3)) | live_state, __ATOMIC_SEQ_CST);
        }
        __atomic_fetch_add(&gave_up_, 1, __ATOMIC_RELAXED);
        state_ = State::idle;
    }
    void release() {
        for (unsigned i = 0; i < entries; ++i) {
            Entry &e = table_[i];
            if ((e.word & 3) != dying_state) continue;
            void *handle = e.handle;
            e.handle = nullptr;
            e.dma = 0;
            __atomic_store_n(&e.word, uint64_t(0), __ATOMIC_SEQ_CST);
            ops_.unmap(ops_.context, handle);
            __atomic_fetch_sub(&live_, 1, __ATOMIC_RELAXED);
            __atomic_fetch_add(&unmapped_, 1, __ATOMIC_RELAXED);
        }
        state_ = State::idle;
    }
    void forget_requests() {
        for (auto &page : request_)
            __atomic_store_n(&page, uint64_t(0), __ATOMIC_RELAXED);
    }
    // Map the pages asked for. A page with no free slot, or one over the
    // limit, marks the mapping in its slots longest unused, and is asked
    // for again by the sender that still wants it.
    unsigned admit(uint32_t now, uint32_t limit) {
        unsigned marked = 0;
        for (unsigned r = 0; r < requests; ++r) {
            const uint64_t page = __atomic_exchange_n(&request_[r], uint64_t(0), __ATOMIC_RELAXED);
            if (!page) continue;
            const unsigned home = slot_of(page);
            Entry *free_slot = nullptr, *oldest = nullptr;
            bool present = false;
            for (unsigned i = 0; i < probe; ++i) {
                Entry &e = table_[(home + i) & (entries - 1)];
                if (!e.word) {
                    if (!free_slot) free_slot = &e;
                } else if ((e.word >> 2) == page) {
                    present = true;
                } else if ((e.word & 3) == live_state && (!oldest || now - e.stamp > now - oldest->stamp)) {
                    oldest = &e;
                }
            }
            if (present) continue;
            if (!free_slot || __atomic_load_n(&live_, __ATOMIC_RELAXED) >= limit) {
                __atomic_fetch_add(&kept_out_, 1, __ATOMIC_RELAXED);
                // Make room only at the cost of a mapping not in use now.
                if (oldest && now != oldest->stamp) marked += mark(*oldest);
                continue;
            }
            uint64_t dma = 0;
            void *handle = nullptr;
            if (!ops_.map(ops_.context, page << shift_, dma, handle) || !dma || !handle) {
                __atomic_fetch_add(&map_failed_, 1, __ATOMIC_RELAXED);
                continue;
            }
            free_slot->dma = dma;
            free_slot->handle = handle;
            free_slot->stamp = now;
            __atomic_store_n(&free_slot->word, (page << 2) | live_state, __ATOMIC_SEQ_CST);
            __atomic_fetch_add(&live_, 1, __ATOMIC_RELAXED);
            __atomic_fetch_add(&mapped_, 1, __ATOMIC_RELAXED);
        }
        return marked;
    }

    Ops ops_{};
    unsigned shift_ = 0;
    uint32_t limit_ = 0, live_ = 0, tick_ = 0;
    bool wanted_ = false;
    bool shed_ = false;
    State state_ = State::idle;
    uint32_t quiet_seen_ = 0, since_ = 0;
    uint32_t old_generation_ = 0;
    uint64_t mapped_ = 0, unmapped_ = 0, map_failed_ = 0, kept_out_ = 0, gave_up_ = 0;
    uint32_t request_head_ = 0;
    uint64_t request_[requests]{};
    Entry table_[entries]{};
};

} // namespace cx5
