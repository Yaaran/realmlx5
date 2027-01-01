// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <stdint.h>
#include "pin_shards.hpp"

namespace cx5_native {

// Single publisher, one pending or active ioctl. A pending caller blocks
// activation but never the initial binding it needs. No owner sleeps with
// a lock held; a cancelled request carries no work for the publisher.
class ManagedMtuGate {
    enum : uint32_t { publishing = 1, bound = 2, requested = 4, changing = 8, terminal = 16 };
    uint32_t state_ = 0;

public:
    ManagedMtuGate() = default;
    ManagedMtuGate(const ManagedMtuGate &) = delete;
    ManagedMtuGate &operator=(const ManagedMtuGate &) = delete;

    bool enterPublisher() {
        uint32_t value = __atomic_load_n(&state_, __ATOMIC_ACQUIRE);
        for (;;) {
            if (value & (publishing | changing | terminal)) return false;
            if ((value & (requested | bound)) == (requested | bound)) return false;
            if (__atomic_compare_exchange_n(&state_, &value, value | publishing, false, __ATOMIC_ACQ_REL,
                                            __ATOMIC_ACQUIRE))
                return true;
        }
    }
    void leavePublisher(bool ready, bool failed) {
        if (failed)
            close();
        else if (ready)
            __atomic_fetch_or(&state_, bound, __ATOMIC_RELEASE);
        __atomic_fetch_and(&state_, ~publishing, __ATOMIC_RELEASE);
    }
    bool request() {
        uint32_t value = __atomic_load_n(&state_, __ATOMIC_ACQUIRE);
        for (;;) {
            if (value & (requested | changing | terminal)) return false;
            if (__atomic_compare_exchange_n(&state_, &value, value | requested, false, __ATOMIC_ACQ_REL,
                                            __ATOMIC_ACQUIRE))
                return true;
        }
    }
    bool tryEnter() {
        uint32_t expected = bound | requested;
        return __atomic_compare_exchange_n(&state_, &expected, expected | changing, false, __ATOMIC_ACQ_REL,
                                           __ATOMIC_ACQUIRE);
    }
    bool active() const { return __atomic_load_n(&state_, __ATOMIC_ACQUIRE) == (bound | requested | changing); }
    void finish() { __atomic_fetch_and(&state_, ~(changing | requested), __ATOMIC_RELEASE); }
    void close() { __atomic_fetch_or(&state_, terminal, __ATOMIC_ACQ_REL); }
    bool closed() const { return (__atomic_load_n(&state_, __ATOMIC_ACQUIRE) & terminal) != 0; }
    bool pending() const { return (__atomic_load_n(&state_, __ATOMIC_ACQUIRE) & requested) != 0; }
    bool publisherBusy() const { return (__atomic_load_n(&state_, __ATOMIC_ACQUIRE) & publishing) != 0; }
};

// Only a compare/exchange against the original UP watermark can open TX.
// DOWN also invalidates an in-flight activation if UP is immediately reissued.
class ManagedAdminGate {
    static constexpr uint64_t up = 1, tx = 2, terminal = 4, step = 8;
    uint64_t state_ = 0;
    uint32_t disabling_ = 0;

public:
    uint64_t state() const { return __atomic_load_n(&state_, __ATOMIC_ACQUIRE); }
    bool enable() {
        uint64_t value = state();
        while (!(value & terminal))
            if (__atomic_compare_exchange_n(&state_, &value, value | up, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        return false;
    }
    void beginDown() {
        __atomic_add_fetch(&disabling_, 1, __ATOMIC_ACQ_REL);
        uint64_t value = state();
        for (;;) {
            const uint64_t next = value > UINT64_MAX - step ? terminal : (value & ~(up | tx)) + step;
            if (__atomic_compare_exchange_n(&state_, &value, next, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return;
        }
    }
    void endDown() { __atomic_sub_fetch(&disabling_, 1, __ATOMIC_RELEASE); }
    bool pendingDown() const { return __atomic_load_n(&disabling_, __ATOMIC_ACQUIRE) != 0; }
    bool openAt(uint64_t intent) {
        if ((intent & (up | tx | terminal)) != up || pendingDown()) return false;
        return __atomic_compare_exchange_n(&state_, &intent, intent | tx, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
    }
    void stopTx() { __atomic_fetch_and(&state_, ~tx, __ATOMIC_ACQ_REL); }
    void close() { __atomic_store_n(&state_, terminal, __ATOMIC_RELEASE); }
};

// Independent of the permanent callback drain: administrative callbacks,
// notably DOWN, must still be able to run while the engine is fenced.
class ManagedPacketGate {
    // High word distinguishes admission generations. An entry that loses
    // a CAS to fence/reopen must never retry against the next queue set.
    static constexpr uint64_t closed = 1ull << 31, terminal = 1ull << 30;
    static constexpr uint64_t step = 1ull << 32;
    // Generation and the two flags. Written only to fence, reopen and
    // close; every packet reads it.
    uint64_t state_ = 0;
    // The threads inside, each on its own counter: every sent frame and
    // every interrupt enters and leaves, and none writes memory another
    // thread writes.
    cx5::PinShards pins_;
    uint64_t load() const { return __atomic_load_n(&state_, __ATOMIC_SEQ_CST); }
    // Raise, then read: a fence sets its flag and then waits for no pins,
    // so one of the two sees the other.
    bool enter(uint32_t generation) {
        const unsigned shard = cx5::PinShards::here();
        pins_.raise(shard);
        const uint64_t value = load();
        if ((value >> 32) == generation && !(value & (closed | terminal))) return true;
        pins_.lower(shard);
        return false;
    }

public:
    uint32_t generation() const { return uint32_t(load() >> 32); }
    class Pin {
        ManagedPacketGate *gate_;
        bool entered_;

    public:
        explicit Pin(ManagedPacketGate *gate) : Pin(gate, gate ? gate->generation() : 0) {}
        Pin(ManagedPacketGate *gate, uint32_t generation) : gate_(gate), entered_(!gate || gate->enter(generation)) {}
        Pin(const Pin &) = delete;
        Pin &operator=(const Pin &) = delete;
        ~Pin() {
            if (gate_ && entered_) gate_->pins_.lower();
        }
        explicit operator bool() const { return entered_; }
    };
    void fence() { __atomic_fetch_or(&state_, closed, __ATOMIC_SEQ_CST); }
    void close() { __atomic_fetch_or(&state_, closed | terminal, __ATOMIC_SEQ_CST); }
    bool stopped() const { return (load() & terminal) != 0; }
    // Closed for a while, to open again: an MTU change, not the end.
    bool fenced() const { return (load() & (closed | terminal)) == closed; }
    bool drained() const { return (load() & closed) != 0 && pins_.idle(); }
    void reopen() {
        uint64_t value = load();
        while ((value & (closed | terminal)) == closed) {
            if ((value >> 32) == UINT32_MAX) {
                close();
                return;
            }
            if (__atomic_compare_exchange_n(&state_, &value, (value & ~closed) + step, false, __ATOMIC_SEQ_CST,
                                            __ATOMIC_SEQ_CST))
                return;
        }
    }
};

} // namespace cx5_native
