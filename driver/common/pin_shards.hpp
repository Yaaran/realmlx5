// SPDX-License-Identifier: Apache-2.0
// A count of threads inside a region, kept so that threads entering and
// leaving do not write the same memory: each thread uses the counter its
// own identity selects. One shared counter is written by every sender for
// every frame, and the processors spend their time passing it around.
//
// The pattern it serves: a thread raises its counter and then reads the
// flag that says the region is open; whoever closes the region sets the
// flag and then waits for idle(). Both sides are fully ordered, so one of
// them sees the other. A thread that finds the region closed lowers the
// counter it raised. A thread that got in may lower another counter than
// it raised (it may have moved): only the sum has a meaning, and a sum
// read while threads leave can be too high for a moment, never too low,
// because every raise that counts happened before the flag was set.
#pragma once
#include <stdint.h>
#ifdef CX5_NATIVE_TEST
#include <functional>
#include <thread>
#else
#include <kern/thread.h>
#endif

namespace cx5 {
class PinShards {
public:
    static constexpr unsigned shards = 32;
    PinShards() = default;
    PinShards(const PinShards &) = delete;
    PinShards &operator=(const PinShards &) = delete;
    // The calling thread's counter.
    static unsigned here() {
#ifdef CX5_NATIVE_TEST
        return unsigned(std::hash<std::thread::id>()(std::this_thread::get_id()) % shards);
#else
        // Thread structures are far larger than 256 bytes and aligned.
        const uintptr_t self = reinterpret_cast<uintptr_t>(current_thread());
        return unsigned(((self >> 8) ^ (self >> 16)) % shards);
#endif
    }
    void raise(unsigned shard) { __atomic_fetch_add(&slot_[shard % shards].pins, int64_t(1), __ATOMIC_SEQ_CST); }
    void lower(unsigned shard) { __atomic_fetch_sub(&slot_[shard % shards].pins, int64_t(1), __ATOMIC_SEQ_CST); }
    void lower() { lower(here()); }
    int64_t count() const {
        int64_t sum = 0;
        for (const auto &slot : slot_)
            sum += __atomic_load_n(&slot.pins, __ATOMIC_SEQ_CST);
        return sum;
    }
    bool idle() const { return count() == 0; }
    // One bit for each counter at zero now. It has a meaning only where
    // every thread lowers the counter it raised: such a counter at zero,
    // read after a flag was set, says that everyone who raised it before
    // the flag has left.
    uint32_t quiet() const {
        uint32_t bits = 0;
        for (unsigned i = 0; i < shards; ++i)
            if (!__atomic_load_n(&slot_[i].pins, __ATOMIC_SEQ_CST)) bits |= uint32_t(1) << i;
        return bits;
    }

private:
    // Padded apart by hand: the object this sits in may come from an
    // allocator that does not honour a larger alignment.
    struct Slot {
        int64_t pins = 0;
        uint8_t apart[120]{};
    };
    Slot slot_[shards]{};
};
} // namespace cx5
