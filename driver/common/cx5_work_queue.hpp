// SPDX-License-Identifier: Apache-2.0
// The record the driver keeps for each posted work request until its
// completion arrives, and the ring of them.
#pragma once
#include <stdint.h>
#include <stddef.h>

namespace cx5 {
struct WorkRecord {
    uint64_t id = 0;
    uint32_t length = 0, lkey = 0;
    uint16_t counter = 0;
    uint8_t opcode = 0;
    bool occupied = false;
    // Every memory key the request references (up to three scatter entries);
    // lkey mirrors the first for the original single-entry callers.
    uint32_t lkeys[3] = {0, 0, 0};
    uint8_t lkey_count = 0;
    // An unsignalled send produces no completion of its own when it succeeds:
    // the next completion of its queue covers it.
    bool signaled = true;
};
// Firmware reports a 16-bit WQE counter, whereas software's producer is 32-bit.
// A slot cannot be reused until that exact work request has completed.
// One slot always stays free. The built-in 32 slots serve the smallest queue;
// a deeper queue's records belong to the owner, who binds them before the
// first post and unbinds them before freeing the storage.
class WorkQueue {
public:
    // `slots` is a power of two; `storage` holds that many records.
    void bind(WorkRecord *storage, uint32_t slots) {
        external_ = storage;
        mask_ = slots - 1;
        removed();
    }
    void unbind() {
        external_ = nullptr;
        mask_ = 31;
        removed();
    }
    uint32_t capacity() const { return mask_; }
    bool can_post(uint32_t producer) const { return pending_ < mask_ && !slot(producer).occupied; }
    bool post(uint32_t producer, uint64_t id, uint8_t opcode, uint32_t length, const uint32_t *lkeys, unsigned count,
              bool signaled = true) {
        // A request with no memory has no length and names no key.
        if (!can_post(producer) || count > 3 || (count ? !lkeys || !length : length != 0)) return false;
        for (unsigned i = 0; i < count; ++i)
            if (!lkeys[i]) return false;
        WorkRecord record{
            id, length, count ? lkeys[0] : 0, uint16_t(producer), opcode, true, {0, 0, 0}, uint8_t(count), signaled};
        for (unsigned i = 0; i < count; ++i)
            record.lkeys[i] = lkeys[i];
        slot(producer) = record;
        if (!pending_) head_ = producer;
        ++pending_;
        return true;
    }
    bool post(uint32_t producer, uint64_t id, uint8_t opcode, uint32_t length, uint32_t lkey) {
        return post(producer, id, opcode, length, &lkey, length ? 1 : 0);
    }
    bool complete(uint16_t counter, WorkRecord &result) {
        auto &record = slot(counter);
        if (!record.occupied || record.counter != counter) return false;
        result = record;
        record = {};
        --pending_;
        advance();
        return true;
    }
    // A send queue completes in order. The completion for `counter` also
    // covers every unsignalled request posted before it: those are released
    // with it and `released` counts them all. A signalled request still
    // waiting before `counter`, or a counter that is not outstanding, is a
    // completion this queue cannot have produced; nothing changes then.
    bool complete_through(uint16_t counter, WorkRecord &result, uint32_t &released) {
        released = 0;
        auto &target = slot(counter);
        if (!target.occupied || target.counter != counter) return false;
        uint32_t index = head_, covered = 0;
        for (; uint16_t(index) != counter; ++index, ++covered) {
            const auto &record = slot(index);
            if (covered >= pending_ || !record.occupied || record.counter != uint16_t(index) || record.signaled)
                return false;
        }
        for (uint32_t earlier = head_; earlier != index; ++earlier)
            slot(earlier) = {};
        result = target;
        target = {};
        released = covered + 1;
        pending_ -= released;
        head_ = index + 1;
        advance();
        return true;
    }
    bool references(uint32_t lkey) const {
        if (!pending_) return false;
        for (uint32_t index = 0; index <= mask_; ++index) {
            const auto &record = slot(index);
            if (record.occupied)
                for (unsigned i = 0; i < record.lkey_count; ++i)
                    if (record.lkeys[i] == lkey) return true;
        }
        return false;
    }
    uint32_t pending() const { return pending_; }
    void removed() {
        for (uint32_t index = 0; index <= mask_; ++index)
            slot(index) = {};
        pending_ = 0;
        head_ = 0;
    }

private:
    WorkRecord &slot(uint32_t index) { return (external_ ? external_ : records_)[index & mask_]; }
    const WorkRecord &slot(uint32_t index) const { return (external_ ? external_ : records_)[index & mask_]; }
    // The oldest outstanding request, past any already completed out of order.
    void advance() {
        for (uint32_t steps = 0; pending_ && !slot(head_).occupied && steps <= mask_; ++steps)
            ++head_;
    }
    WorkRecord records_[32]{};
    WorkRecord *external_ = nullptr;
    uint32_t mask_ = 31, pending_ = 0, head_ = 0;
};
} // namespace cx5
