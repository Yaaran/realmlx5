#include "cx5_work_queue.hpp"
#include <assert.h>
#include <stdio.h>

int main() {
    cx5::WorkQueue queue;
    cx5::WorkRecord completion;
    assert(!queue.complete(0, completion));
    // A request with no memory has no length and references no key.
    assert(queue.post(0, 42, 0x0a, 0, 7) && !queue.references(7));
    assert(queue.complete(0, completion) && completion.id == 42 && completion.length == 0 && !completion.lkey_count);
    {
        const uint32_t key = 7;
        assert(!queue.post(0, 42, 0x08, 0, &key, 1) && !queue.post(0, 42, 0x08, 4096, nullptr, 0));
    }
    assert(!queue.post(0, 42, 0x08, 4096, 0));
    for (unsigned i = 0; i < 31; ++i)
        assert(queue.post(i, 1000 + i, 0x08, 4096, 7));
    assert(!queue.post(31, 2000, 0x10, 4096, 8));
    assert(queue.references(7) && !queue.references(8));
    assert(!queue.complete(32, completion));
    assert(queue.complete(0, completion) && completion.id == 1000 && completion.length == 4096);
    assert(!queue.complete(0, completion));
    assert(queue.post(31, 2000, 0x10, 4096, 8));
    for (unsigned i = 1; i < 31; ++i)
        assert(queue.complete(uint16_t(i), completion) && completion.id == 1000 + i);
    assert(queue.complete(31, completion) && completion.id == 2000 && completion.opcode == 0x10);
    assert(!queue.pending() && !queue.references(7));
    // Cross both the hardware counter rollover and the 32-bit producer rollover.
    const uint32_t starts[] = {65500, UINT32_MAX - 64};
    for (uint32_t start : starts)
        for (uint32_t i = 0; i < 200; ++i) {
            const uint32_t producer = start + i;
            const uint64_t id = (uint64_t(start) << 32) | i;
            assert(queue.post(producer, id, 0x10, 1024, 99));
            assert(!queue.post(producer, id, 0x10, 1024, 99));
            assert(queue.complete(uint16_t(producer), completion));
            assert(completion.id == id && completion.counter == uint16_t(producer));
            assert(!queue.complete(uint16_t(producer), completion));
        }
    assert(queue.post(0, 1, 0x0a, 16, 22));
    queue.removed();
    assert(!queue.pending() && !queue.references(22));
    // Bound storage: 1024 slots take 1023 requests, wrap with the 16-bit
    // counter, and unbinding returns to the built-in 32 slots.
    static cx5::WorkRecord storage[1024];
    cx5::WorkQueue deep;
    deep.bind(storage, 1024);
    assert(deep.capacity() == 1023 && !deep.pending());
    for (uint32_t i = 0; i < 1023; ++i)
        assert(deep.post(65000 + i, i, 0x08, 64, 7 + (i & 1)));
    assert(!deep.post(65000 + 1023, 0, 0x08, 64, 7) && deep.pending() == 1023);
    assert(deep.references(7) && deep.references(8) && !deep.references(9));
    assert(!deep.complete(uint16_t(65000 + 1023), completion) && !deep.complete(uint16_t(65000 - 1), completion));
    for (uint32_t i = 0; i < 1023; ++i) {
        assert(deep.complete(uint16_t(65000 + i), completion) && completion.id == i);
        assert(!deep.complete(uint16_t(65000 + i), completion));
        assert(deep.post(65000 + 1023 + i, 5000 + i, 0x10, 64, 9));
    }
    assert(deep.pending() == 1023 && !deep.references(7) && deep.references(9));
    deep.removed();
    assert(!deep.pending() && !deep.references(9) && deep.capacity() == 1023);
    assert(deep.post(0, 1, 0x08, 64, 7));
    deep.unbind();
    assert(deep.capacity() == 31 && !deep.pending() && !deep.references(7));
    for (unsigned i = 0; i < 31; ++i)
        assert(deep.post(i, i, 0x08, 64, 7));
    assert(!deep.post(31, 31, 0x08, 64, 7));
    // Unsignalled sends: a completion releases the unsignalled requests before
    // it, in order, and refuses to skip a signalled one or an unknown counter.
    {
        cx5::WorkQueue q;
        uint32_t released = 9;
        const uint32_t key = 7;
        for (uint32_t i = 0; i < 5; ++i)
            assert(q.post(65534 + i, i, 0x08, 64, &key, 1, i == 4));
        assert(!q.complete_through(uint16_t(65534 + 5), completion, released) && !released && q.pending() == 5);
        assert(q.complete_through(uint16_t(65534 + 4), completion, released) && released == 5 && completion.id == 4);
        assert(!q.pending() && !q.references(7));
        assert(q.post(70000, 10, 0x08, 64, &key, 1, true) && q.post(70001, 11, 0x08, 64, &key, 1, false) &&
               q.post(70002, 12, 0x08, 64, &key, 1, true));
        assert(!q.complete_through(uint16_t(70002), completion, released) && q.pending() == 3); // 70000 still waits.
        assert(!q.complete_through(uint16_t(70001), completion, released) && q.pending() == 3);
        assert(q.complete_through(uint16_t(70000), completion, released) && released == 1 && completion.id == 10);
        // An unsignalled request may complete itself (a failure does).
        assert(q.complete_through(uint16_t(70001), completion, released) && released == 1 && completion.id == 11 &&
               !completion.signaled);
        assert(q.complete_through(uint16_t(70002), completion, released) && released == 1 && !q.pending());
        // Receives complete by exact counter, in any order; the oldest is tracked past the holes.
        for (uint32_t i = 0; i < 4; ++i)
            assert(q.post(80000 + i, i, 0x0a, 64, 7));
        assert(q.complete(uint16_t(80001), completion) && q.complete(uint16_t(80000), completion));
        assert(q.complete_through(uint16_t(80002), completion, released) && released == 1 && q.pending() == 1);
    }
    puts("PASS work IDs, unsignalled release, queue exhaustion, stale/duplicate completions, counter rollover, removal "
         "and bound deep storage");
}
