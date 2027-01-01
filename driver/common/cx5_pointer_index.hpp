// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace cx5 {
// Original fixed storage index for at most `Limit` live driver objects (a
// power of two; twice as many slots keep probes short). Callers retain
// ownership and serialize all accesses; this adds no allocation or lock.
// Empty slots use the pointer, so every key, including zero, is valid.
// The key is a 32-bit firmware number by default; `const void *` indexes
// objects by the address of a wrapper somebody else owns.
template <class T, size_t Limit = 64, class Key = uint32_t> class PointerIndex {
    static_assert(Limit >= 2 && (Limit & (Limit - 1)) == 0, "limit must be a power of two");
    static constexpr size_t slots = Limit * 2;
    static constexpr unsigned log2_slots() {
        unsigned n = 0;
        for (size_t s = slots; s > 1; s >>= 1)
            ++n;
        return n;
    }
    static constexpr unsigned shift = 32 - log2_slots();
    static constexpr size_t mask = slots - 1;
    struct Slot {
        Key key{};
        T *value = nullptr;
    } slots_[slots]{};
    size_t size_ = 0;
    static size_t bucket(uint32_t key) { return (key * uint32_t(2654435761u)) >> shift; }
    // Addresses share their low alignment bits and often their high ones;
    // the 64-bit multiply moves the varying middle into the top bits used.
    static size_t bucket(const void *key) {
        return size_t((uint64_t(reinterpret_cast<uintptr_t>(key)) * UINT64_C(0x9e3779b97f4a7c15)) >> (shift + 32));
    }

public:
    static constexpr size_t limit = Limit;
    size_t size() const { return size_; }
    T *find(Key key) const {
        size_t at = bucket(key);
        for (size_t n = 0; n < slots; ++n, at = (at + 1) & mask) {
            if (!slots_[at].value) return nullptr;
            if (slots_[at].key == key) return slots_[at].value;
        }
        return nullptr;
    }
    bool insert(Key key, T *value) {
        if (!value || size_ == limit) return false;
        size_t at = bucket(key);
        for (size_t n = 0; n < slots; ++n, at = (at + 1) & mask) {
            if (!slots_[at].value) {
                slots_[at] = {key, value};
                ++size_;
                return true;
            }
            if (slots_[at].key == key) return false;
        }
        return false;
    }
    bool erase(Key key, T *expected) {
        size_t hole = bucket(key);
        for (size_t n = 0; n < slots; ++n, hole = (hole + 1) & mask) {
            if (!slots_[hole].value) return false;
            if (slots_[hole].key != key) continue;
            if (slots_[hole].value != expected) return false;
            slots_[hole] = {};
            --size_;
            // Close the cluster without tombstones, including wrap at the last slot.
            for (size_t scan = (hole + 1) & mask; slots_[scan].value; scan = (scan + 1) & mask) {
                size_t home = bucket(slots_[scan].key);
                if (((scan - home) & mask) >= ((scan - hole) & mask)) {
                    slots_[hole] = slots_[scan];
                    slots_[scan] = {};
                    hole = scan;
                }
            }
            return true;
        }
        return false;
    }
};
// The same index with its table in one allocation of its own, for limits
// whose table is too large to embed in the owner. `reserve` is the only
// call that allocates; an owner that reserves before its first insert (and
// refuses the object when that fails) never meets an allocation failure in
// insert. Without a table the index is empty. The table is kept until
// `release` or destruction.
template <class T, size_t Limit, class Key = uint32_t> class HeapPointerIndex {
    using Table = PointerIndex<T, Limit, Key>;
    Table *table_ = nullptr;

public:
    static constexpr size_t limit = Limit;
    HeapPointerIndex() = default;
    HeapPointerIndex(const HeapPointerIndex &) = delete;
    HeapPointerIndex &operator=(const HeapPointerIndex &) = delete;
    ~HeapPointerIndex() { release(); }
    bool reserve() {
        if (!table_) table_ = new Table{};
        return table_ != nullptr;
    }
    void release() {
        delete table_;
        table_ = nullptr;
    }
    size_t size() const { return table_ ? table_->size() : 0; }
    T *find(Key key) const { return table_ ? table_->find(key) : nullptr; }
    bool insert(Key key, T *value) { return reserve() && table_->insert(key, value); }
    bool erase(Key key, T *expected) { return table_ && table_->erase(key, expected); }
};
} // namespace cx5
