#pragma once
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <thread>
#include <functional>
#include <vector>
using IOReturn = uint32_t;
constexpr IOReturn kIOReturnSuccess = 0;
constexpr IOReturn kIOReturnError = 1;
constexpr IOReturn kIOReturnBusy = 2;
constexpr IOReturn kIOReturnBadArgument = 3;
constexpr IOReturn kIOReturnNoMemory = 4;
constexpr IOReturn kIOReturnIOError = 5;
constexpr IOReturn kIOReturnNoSpace = 6;
constexpr IOReturn kIOReturnNoResources = 0x7e;
constexpr IOReturn kIOReturnUnsupported = 7;
constexpr IOReturn kIOReturnNotReady = 8;
constexpr IOReturn kIOReturnNotWritable = 9;
using IOLock = std::mutex;
inline IOLock *IOLockAlloc() {
    return new IOLock;
}
inline void IOLockFree(IOLock *lock) {
    delete lock;
}
inline thread_local std::vector<IOLock *> test_held_locks;
inline std::function<void(IOLock *)> test_lock_attempt;
inline void IOLockLock(IOLock *lock) {
    if (test_lock_attempt) test_lock_attempt(lock);
    lock->lock();
    test_held_locks.push_back(lock);
}
inline bool IOLockTryLock(IOLock *lock) {
    if (test_lock_attempt) test_lock_attempt(lock);
    if (!lock->try_lock()) return false;
    test_held_locks.push_back(lock);
    return true;
}
inline void IOLockUnlock(IOLock *lock) {
    test_held_locks.pop_back();
    lock->unlock();
}
// Sleeping on an event under a lock, and waking its sleepers. One condition
// for every event: a wakeup for another event is a spurious one, which the
// callers recheck for anyway.
using AbsoluteTime = uint64_t;
constexpr uint32_t kMicrosecondScale = 1000;
constexpr int THREAD_AWAKENED = 0, THREAD_TIMED_OUT = 1, THREAD_UNINT = 0;
inline std::condition_variable_any test_sleep_condition;
inline void clock_interval_to_deadline(uint32_t interval, uint32_t scale, uint64_t *deadline) {
    const auto now = std::chrono::steady_clock::now().time_since_epoch();
    *deadline =
        uint64_t(std::chrono::duration_cast<std::chrono::nanoseconds>(now).count()) + uint64_t(interval) * scale;
}
inline int IOLockSleepDeadline(IOLock *lock, void *, AbsoluteTime deadline, uint32_t) {
    const std::chrono::steady_clock::time_point until{std::chrono::nanoseconds(deadline)};
    return test_sleep_condition.wait_until(*lock, until) == std::cv_status::timeout ? THREAD_TIMED_OUT
                                                                                    : THREAD_AWAKENED;
}
inline void IOLockWakeup(IOLock *, void *, bool) {
    test_sleep_condition.notify_all();
}
// The kernel serializes the short Ethernet FIFO sections with a spinlock. The
// offline harness only needs mutual exclusion, never interrupt semantics.
using IOSimpleLock = std::mutex;
inline IOSimpleLock *IOSimpleLockAlloc() {
    return new IOSimpleLock;
}
inline void IOSimpleLockFree(IOSimpleLock *lock) {
    delete lock;
}
inline void IOSimpleLockLock(IOSimpleLock *lock) {
    lock->lock();
}
inline void IOSimpleLockUnlock(IOSimpleLock *lock) {
    lock->unlock();
}
// The calling process, as the kernel names it; a test changes it to be another.
inline void *test_task = reinterpret_cast<void *>(uintptr_t(0x7a51));
inline void *current_task() {
    return test_task;
}
// Who that process is.
inline int proc_selfpid() {
    return 4242;
}
inline void proc_selfname(char *name, int room) {
    if (room > 0) snprintf(name, size_t(room), "test-process");
}
inline void IODelay(unsigned) {}
inline void IOSleep(unsigned milliseconds) {
    std::this_thread::sleep_for(std::chrono::milliseconds(milliseconds));
}
inline void *IOMallocData(size_t size) {
    return malloc(size);
}
inline void *IOMallocZeroData(size_t size) {
    return calloc(1, size);
}
inline void IOFreeData(void *data, size_t) {
    free(data);
}
class IOMemoryDescriptor {
public:
    uint8_t *bytes = nullptr;
    unsigned references = 1;
    virtual ~IOMemoryDescriptor() = default;
    void retain() { ++references; }
    void release() {
        if (!--references) free();
    }
    virtual void free() { delete this; }
};
class IOBufferMemoryDescriptor : public IOMemoryDescriptor {
public:
    unsigned *live_buffers = nullptr;
    void free() override {
        ::free(bytes);
        --*live_buffers;
        IOMemoryDescriptor::free();
    }
};
using IODirection = unsigned;
constexpr unsigned kIODirectionOut = 1, kIODirectionInOut = 3;
// Mapping option bits as in IOKit/IOTypes.h (cache mode in bits 8..11).
using task_t = void *;
using IOVirtualAddress = uint64_t;
using IOOptionBits = uint32_t;
using IOByteCount = uint64_t;
constexpr IOOptionBits kIOMapAnywhere = 1, kIOMapCacheMask = 0xf00, kIOMapInhibitCache = 0x100,
                       kIOMapWriteCombineCache = 0x400, kIOMapReadOnly = 0x1000;
class IOMemoryMap;
class IOSubMemoryDescriptor : public IOMemoryDescriptor {
    IOMemoryDescriptor *parent_ = nullptr;

public:
    static inline bool fail_init = false;
    // The base class records what a subclass forwards for the task mapping;
    // the real one hands these options to the parent descriptor's doMap.
    static inline IOOptionBits last_map_options = 0;
    static inline unsigned map_calls = 0;
    bool writable = false;
    virtual IOMemoryMap *makeMapping(IOMemoryDescriptor *, task_t, IOVirtualAddress, IOOptionBits options, IOByteCount,
                                     IOByteCount) {
        last_map_options = options;
        ++map_calls;
        return nullptr;
    }
    bool initSubRange(IOMemoryDescriptor *parent, uint64_t offset, uint64_t length, unsigned direction) {
        if (fail_init) return false;
        if (!parent || offset || !length || (length & 16383) ||
            (direction != kIODirectionOut && direction != kIODirectionInOut))
            return false;
        writable = direction == kIODirectionInOut;
        parent_ = parent;
        parent->retain();
        bytes = parent->bytes;
        return true;
    }
    void free() override {
        if (parent_) parent_->release();
        IOMemoryDescriptor::free();
    }
};
class IODMACommand;
// Only the access methods used by the real transport fast path are simulated.
class IOPCIDevice {
public:
    bool *inactive = nullptr;
    uint16_t vendor = 0x15b3;
    bool logically_inactive = false;
    unsigned config_reads = 0;
    bool isInactive() const { return logically_inactive || (inactive && *inactive); }
    uint16_t configRead16(unsigned) {
        ++config_reads;
        return inactive && *inactive ? 0xffff : vendor;
    }
};
class IOService;
// Doorbell stores are counted every time the fake transport hands out the UAR
// address. The rearm-loop rig runs its drain/arm passes on a worker thread
// while the test thread reads the count, so the counter must be atomic; a
// bare std::atomic would break the `sim=Simulation{}` reset, so wrap it in a
// copy-assignable type.
struct DoorbellCount {
    std::atomic<unsigned> count{0};
    DoorbellCount() = default;
    DoorbellCount(const DoorbellCount &other) : count(other.count.load()) {}
    DoorbellCount &operator=(const DoorbellCount &other) {
        count.store(other.count.load());
        return *this;
    }
    operator unsigned() const { return count.load(); }
    DoorbellCount &operator++() {
        count.fetch_add(1);
        return *this;
    }
};
class IOMemoryMap {
public:
    std::vector<uint64_t> words = std::vector<uint64_t>(262144);
    DoorbellCount *writes = nullptr;
    uint64_t length = words.size() * sizeof(uint64_t);
    uint64_t getLength() const { return length; }
    uintptr_t getVirtualAddress() {
        if (writes) ++*writes;
        return reinterpret_cast<uintptr_t>(words.data());
    }
};
class IOMapper;
