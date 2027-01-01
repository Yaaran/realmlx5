// SPDX-License-Identifier: Apache-2.0
#include "rx_loan_pool.hpp"
#include <IOKit/IOLib.h>
#include <IOKit/IOLocks.h>
#include <libkern/OSKextLib.h>

namespace cx5_native {
namespace {
// The free buffers as a stack under a lock that may be taken wherever the
// stack frees a packet.
IOSimpleLock *lock_ = nullptr;
uint8_t **stack_ = nullptr;
uint32_t free_ = 0, total_ = 0;
uint64_t out_ = 0;
bool retained_ = false;
uint32_t preparing_ = 0; // one prepare() at a time: two ports may start together
} // namespace

bool RxLoanPool::prepare(uint32_t buffers) {
    if (buffers > buffers_max) buffers = buffers_max;
    while (__atomic_exchange_n(&preparing_, 1, __ATOMIC_ACQUIRE))
        IOSleep(1);
    const bool ok = grow(buffers);
    __atomic_store_n(&preparing_, 0, __ATOMIC_RELEASE);
    return ok;
}

bool RxLoanPool::grow(uint32_t buffers) {
    if (!lock_) {
        lock_ = IOSimpleLockAlloc();
        stack_ = static_cast<uint8_t **>(IOMalloc(sizeof(uint8_t *) * buffers_max));
        if (!lock_ || !stack_) return false;
    }
    // From here a buffer's way back runs through this code for as long as
    // the system is up.
    if (!retained_) retained_ = OSKextRetainKextWithLoadTag(OSKextGetCurrentLoadTag()) == kOSReturnSuccess;
    if (!retained_) return false;
    while (__atomic_load_n(&total_, __ATOMIC_ACQUIRE) < buffers) {
        auto *buffer = static_cast<uint8_t *>(IOMallocData(allocation_bytes));
        if (!buffer) return false;
        holds(buffer) = 0;
        const IOInterruptState state = IOSimpleLockLockDisableInterrupt(lock_);
        stack_[free_++] = buffer;
        __atomic_add_fetch(&total_, 1, __ATOMIC_RELEASE);
        IOSimpleLockUnlockEnableInterrupt(lock_, state);
    }
    return true;
}

uint8_t *RxLoanPool::take() {
    if (!lock_ || !stack_) return nullptr;
    const IOInterruptState state = IOSimpleLockLockDisableInterrupt(lock_);
    uint8_t *buffer = free_ ? stack_[--free_] : nullptr;
    IOSimpleLockUnlockEnableInterrupt(lock_, state);
    return buffer;
}

void RxLoanPool::give(uint8_t *buffer) {
    if (!buffer || !lock_ || !stack_) return;
    const IOInterruptState state = IOSimpleLockLockDisableInterrupt(lock_);
    if (free_ < buffers_max) stack_[free_++] = buffer;
    IOSimpleLockUnlockEnableInterrupt(lock_, state);
}

void RxLoanPool::lent() {
    __atomic_add_fetch(&out_, 1, __ATOMIC_RELAXED);
}

void RxLoanPool::piece_free(caddr_t, u_int, caddr_t context) {
    auto *buffer = reinterpret_cast<uint8_t *>(context);
    if (!buffer || __atomic_sub_fetch(&holds(buffer), 1, __ATOMIC_ACQ_REL)) return;
    __atomic_sub_fetch(&out_, 1, __ATOMIC_RELAXED);
    give(buffer);
}

uint32_t RxLoanPool::total() {
    return __atomic_load_n(&total_, __ATOMIC_ACQUIRE);
}
uint32_t RxLoanPool::available() {
    return __atomic_load_n(&free_, __ATOMIC_RELAXED);
}
uint64_t RxLoanPool::out() {
    return __atomic_load_n(&out_, __ATOMIC_RELAXED);
}

} // namespace cx5_native
