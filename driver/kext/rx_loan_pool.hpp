// SPDX-License-Identifier: Apache-2.0
// Receive buffers that can be lent to the network stack.
//
// A received frame is copied once from the card's receive buffer into a
// buffer of this pool (several segments into one when they are merged). A
// buffer holding a frame can then be given to the stack as the packet's
// storage, with no second copy, and comes back through piece_free() whenever
// the stack is done with it, on any thread. One pool for the driver, shared
// by its ports. Its buffers are never freed and, once the pool exists, the
// driver's code is kept loaded: a buffer may come back long after a port is
// gone.
#pragma once
#include <stdint.h>
#include <sys/types.h>

namespace cx5_native {

class RxLoanPool {
public:
    // One frame of the largest size the receive ring holds. Each buffer is
    // followed by a count of the packet pieces that point into it.
    static constexpr uint32_t buffer_bytes = 65536;
    static constexpr uint32_t allocation_bytes = buffer_bytes + 16;
    // The stack refuses (by panic) an arriving mbuf longer than its largest
    // cluster, kern.ipc.njclbytes, so a lent frame goes up as a chain of
    // pieces of at most this many bytes, all inside the one buffer.
    static constexpr uint32_t piece_bytes_default = 16384;
    static constexpr uint32_t piece_bytes_min = 2048;
    static constexpr uint32_t pieces(uint32_t bytes, uint32_t piece) { return (bytes + piece - 1) / piece; }
    static constexpr uint32_t buffers_max = 16384; // 1 GiB
    // Make the pool hold at least `buffers` in all. False when memory ran
    // out before that; what was made stays.
    static bool prepare(uint32_t buffers);
    // A free buffer, or nullptr. give() returns one that was never lent.
    static uint8_t *take();
    static void give(uint8_t *buffer);
    // The count of holds on a buffer: one per piece the stack has, and one
    // for whoever is building the chain.
    static uint32_t &holds(uint8_t *buffer) { return *reinterpret_cast<uint32_t *>(buffer + buffer_bytes); }
    // Count a buffer as out with the stack. piece_free, a piece's free
    // routine (context: the buffer), is its way back when the last goes.
    static void lent();
    static void piece_free(caddr_t piece, u_int bytes, caddr_t buffer);
    static uint32_t total();
    static uint32_t available();
    static uint64_t out();

private:
    static bool grow(uint32_t buffers);
};

static_assert(RxLoanPool::pieces(16384, 16384) == 1 && RxLoanPool::pieces(16385, 16384) == 2);
static_assert(RxLoanPool::pieces(32768, 16384) == 2 && RxLoanPool::pieces(65535, 16384) == 4);
static_assert(RxLoanPool::pieces(1, 16384) == 1 && RxLoanPool::pieces(65535, 2048) == 32);

} // namespace cx5_native
