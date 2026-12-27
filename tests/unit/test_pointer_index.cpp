#include "cx5_pointer_index.hpp"
#include <assert.h>
#include <algorithm>
#include <map>
#include <random>
#include <stdio.h>
#include <vector>
// The driver's largest tables: 4096 objects keyed by the address of a
// wrapper, as the provider indexes QPs and CQs, with the table in its own
// allocation. Wrappers are packed like one allocator zone would pack them.
static void large_address_index() {
    constexpr size_t limit = 4096;
    struct Wrapper {
        alignas(8) uint8_t bytes[0x120];
    };
    static Wrapper wrappers[limit + 1];
    static int values[limit + 1];
    cx5::HeapPointerIndex<int, limit, const void *> index;
    // Empty and unallocated: every query answers, nothing is found.
    assert(index.size() == 0 && !index.find(&wrappers[0]) && !index.erase(&wrappers[0], &values[0]));
    assert(index.reserve() && index.size() == 0 && !index.find(nullptr));
    for (size_t i = 0; i < limit; ++i)
        assert(index.insert(&wrappers[i], &values[i]));
    assert(index.size() == limit && !index.insert(&wrappers[limit], &values[limit]));
    assert(!index.insert(&wrappers[7], &values[limit]));
    for (size_t i = 0; i < limit; ++i)
        assert(index.find(&wrappers[i]) == &values[i]);
    // An address inside a wrapper is not the wrapper.
    assert(!index.find(wrappers[5].bytes + 8) && !index.find(&wrappers[limit]));
    // Remove every other entry, in an order unrelated to insertion, and
    // check the survivors after each few hundred removals and at the end.
    std::mt19937 random(0x4d4c5835);
    std::vector<size_t> order(limit);
    for (size_t i = 0; i < limit; ++i)
        order[i] = i;
    std::shuffle(order.begin(), order.end(), random);
    std::vector<bool> present(limit, true);
    for (size_t n = 0; n < limit / 2; ++n) {
        const size_t i = order[n];
        assert(!index.erase(&wrappers[i], &values[limit]));
        assert(index.erase(&wrappers[i], &values[i]) && !index.erase(&wrappers[i], &values[i]));
        present[i] = false;
        if (n % 256 == 255 || n + 1 == limit / 2)
            for (size_t k = 0; k < limit; ++k)
                assert(index.find(&wrappers[k]) == (present[k] ? &values[k] : nullptr));
    }
    assert(index.size() == limit / 2);
    // The freed room is usable again, by the same addresses.
    for (size_t n = 0; n < limit / 2; ++n)
        assert(index.insert(&wrappers[order[n]], &values[order[n]]));
    assert(index.size() == limit && !index.insert(&wrappers[limit], &values[limit]));
    for (size_t i = 0; i < limit; ++i)
        assert(index.erase(&wrappers[i], &values[i]));
    assert(index.size() == 0);
    // Sequential firmware numbers at the same size, as the HCA indexes QPs.
    cx5::HeapPointerIndex<int, limit> numbers;
    for (uint32_t n = 0; n < limit; ++n)
        assert(numbers.insert(0x1000 + n, &values[n]));
    assert(!numbers.insert(0x1000 + limit, &values[limit]));
    for (uint32_t n = 0; n < limit; ++n)
        assert(numbers.find(0x1000 + n) == &values[n]);
    assert(!numbers.find(0x1000 + limit) && !numbers.find(0xfff));
    for (uint32_t n = 0; n < limit; n += 2)
        assert(numbers.erase(0x1000 + n, &values[n]));
    for (uint32_t n = 0; n < limit; ++n)
        assert(numbers.find(0x1000 + n) == (n & 1 ? &values[n] : nullptr));
    numbers.release();
    assert(numbers.size() == 0 && !numbers.find(0x1001));
    puts("PASS 4096-entry index by wrapper address and by firmware number: limit, lookups, shuffled removal, reuse, "
         "separately allocated table");
}
int main() {
    cx5::PointerIndex<int> index;
    int values[65]{};
    // Force a 64-item cluster across the end of the array, then remove every
    // possible position and verify all surviving keys and reclaimed capacity.
    std::vector<uint32_t> keys;
    for (uint32_t key = 0; keys.size() < 64; ++key)
        if ((key * uint32_t(2654435761u) >> 25) == 127) keys.push_back(key);
    for (size_t removed = 0; removed < keys.size(); ++removed) {
        for (size_t i = 0; i < 64; ++i)
            assert(index.insert(keys[i], &values[i]));
        assert(!index.insert(123456, &values[64]));
        assert(!index.erase(keys[removed], &values[64]));
        assert(index.erase(keys[removed], &values[removed]));
        for (size_t i = 0; i < 64; ++i)
            assert(index.find(keys[i]) == (i == removed ? nullptr : &values[i]));
        assert(index.insert(keys[removed], &values[removed]));
        for (size_t i = 0; i < 64; ++i)
            assert(index.erase(keys[i], &values[i]));
        assert(index.size() == 0);
    }
    // Deterministic model-based churn catches stale aliases and failed erases.
    std::mt19937 random(0x435835);
    std::map<uint32_t, int *> model;
    for (unsigned i = 0; i < 20000; ++i) {
        uint32_t key = random() % 96;
        int *value = &values[key % 65];
        if (random() & 1) {
            bool expected = !model.count(key) && model.size() < 64;
            assert(index.insert(key, value) == expected);
            if (expected) model[key] = value;
        } else {
            bool expected = model.count(key);
            assert(index.erase(key, value) == expected);
            model.erase(key);
        }
        for (uint32_t key2 = 0; key2 < 96; ++key2) {
            auto at = model.find(key2);
            assert(index.find(key2) == (at == model.end() ? nullptr : at->second));
        }
        assert(index.size() == model.size());
    }
    for (auto entry : model)
        assert(index.erase(entry.first, entry.second));
    assert(index.insert(0, &values[0]) && index.insert(UINT32_MAX, &values[1]));
    assert(!index.insert(0, &values[2]) && !index.insert(17, nullptr));
    assert(index.find(0) == &values[0] && index.find(UINT32_MAX) == &values[1]);
    puts("PASS object index collisions, cluster wrap, limits, stale-pointer rejection and model-based churn");
    large_address_index();
}
