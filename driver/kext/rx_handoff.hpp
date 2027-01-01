// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <IOKit/IOLib.h>
#include <kern/thread.h>
#include <sys/kpi_mbuf.h>

namespace cx5_native {
// Per-queue receive delivery for an interface in synchronous input mode.
//
// In that mode ifnet_input() runs the protocol stack on the calling thread,
// which can come straight back into this driver: a TCP reply enters output, a
// router advertisement joins multicast groups through the controller gate. The
// receive workers and the service parent hold driver locks when they submit, so
// they only append here. One thread per lane calls the stack with no driver
// lock held. A lane is a FIFO with one consumer, so a flow, which hashing keeps
// on one receive queue, stays in order.
class RxHandoff {
public:
    static constexpr unsigned lane_limit = 8;
    // A lane that falls behind drops new packets instead of pinning memory.
    static constexpr unsigned packet_limit = 4096;
    static constexpr uint32_t byte_limit = 32u * 1024u * 1024u;
    // Owns and consumes the list.
    using Deliver = void (*)(void *context, mbuf_t head, unsigned packets, uint32_t bytes);
    struct Totals {
        uint64_t lists = 0, packets = 0, dropped = 0, peak = 0;
    };

    bool start(unsigned lanes, Deliver deliver, void *context) {
        if (required_ || !lanes || lanes > lane_limit || !deliver) return false;
        deliver_ = deliver;
        context_ = context;
        required_ = true;
        for (unsigned i = 0; i < lanes; ++i) {
            Lane &lane = lanes_[i];
            lane = Lane{};
            lane.owner = this;
            lane.lock = IOLockAlloc();
            if (!lane.lock) {
                stop();
                required_ = false;
                return false;
            }
            count_ = i + 1;
            thread_t thread = nullptr;
            lane.running = true;
            if (kernel_thread_start(run, &lane, &thread) != KERN_SUCCESS) {
                lane.running = false;
                stop();
                required_ = false;
                return false;
            }
            thread_deallocate(thread);
        }
        return true;
    }
    // Once started, a packet may only reach the stack through a lane. This
    // stays set after stop(), so a late submitter drops instead of calling in.
    bool required() const { return required_; }
    // Interface never entered synchronous mode: join and permit direct calls.
    void cancel() {
        stop();
        required_ = false;
    }
    // Joins every lane. Packets not yet handed over are freed. No caller may
    // still be in push(), and the caller holds nothing a delivery can wait for.
    void stop() {
        for (unsigned i = 0; i < count_; ++i) {
            Lane &lane = lanes_[i];
            IOLockLock(lane.lock);
            lane.stopping = true;
            IOLockWakeup(lane.lock, &lane.head, false);
            IOLockUnlock(lane.lock);
        }
        for (unsigned i = 0; i < count_; ++i) {
            Lane &lane = lanes_[i];
            IOLockLock(lane.lock);
            while (lane.running)
                IOLockSleep(lane.lock, &lane.running, THREAD_UNINT);
            mbuf_t rest = lane.head;
            lane.head = lane.tail = nullptr;
            IOLockUnlock(lane.lock);
            if (rest) mbuf_freem_list(rest);
            IOLockFree(lane.lock);
            lane.lock = nullptr;
        }
        count_ = 0;
    }
    // Takes the list on success. On false the caller still owns it.
    bool push(unsigned index, mbuf_t head, mbuf_t tail, unsigned packets, uint32_t bytes) {
        if (!count_ || !head || !tail || !packets) return false;
        Lane &lane = lanes_[index % count_];
        IOLockLock(lane.lock);
        if (lane.stopping || lane.packets + packets > packet_limit || uint64_t(lane.bytes) + bytes > byte_limit) {
            add(lane.totals.dropped, packets);
            IOLockUnlock(lane.lock);
            return false;
        }
        if (lane.tail)
            mbuf_setnextpkt(lane.tail, head);
        else
            lane.head = head;
        lane.tail = tail;
        lane.packets += packets;
        lane.bytes += bytes;
        if (lane.packets > lane.totals.peak)
            __atomic_store_n(&lane.totals.peak, uint64_t(lane.packets), __ATOMIC_RELAXED);
        if (lane.waiting) IOLockWakeup(lane.lock, &lane.head, true);
        IOLockUnlock(lane.lock);
        return true;
    }
    // Lock-free: a sampler may overlap stop(), which frees the lane locks.
    Totals totals() const {
        Totals out;
        for (const Lane &lane : lanes_) {
            out.lists += __atomic_load_n(&lane.totals.lists, __ATOMIC_RELAXED);
            out.packets += __atomic_load_n(&lane.totals.packets, __ATOMIC_RELAXED);
            out.dropped += __atomic_load_n(&lane.totals.dropped, __ATOMIC_RELAXED);
            const uint64_t peak = __atomic_load_n(&lane.totals.peak, __ATOMIC_RELAXED);
            if (peak > out.peak) out.peak = peak;
        }
        return out;
    }

private:
    // Written only under the lane lock.
    static void add(uint64_t &counter, uint64_t amount) {
        __atomic_store_n(&counter, counter + amount, __ATOMIC_RELAXED);
    }
    struct Lane {
        RxHandoff *owner = nullptr;
        IOLock *lock = nullptr;
        mbuf_t head = nullptr, tail = nullptr;
        unsigned packets = 0;
        uint32_t bytes = 0;
        bool waiting = false, stopping = false, running = false;
        Totals totals{};
    };
    static void run(void *argument, wait_result_t) {
        Lane &lane = *static_cast<Lane *>(argument);
        RxHandoff &owner = *lane.owner;
        IOLockLock(lane.lock);
        for (;;) {
            while (!lane.head && !lane.stopping) {
                lane.waiting = true;
                IOLockSleep(lane.lock, &lane.head, THREAD_UNINT);
                lane.waiting = false;
            }
            if (lane.stopping) break;
            mbuf_t head = lane.head;
            const unsigned packets = lane.packets;
            const uint32_t bytes = lane.bytes;
            lane.head = lane.tail = nullptr;
            lane.packets = 0;
            lane.bytes = 0;
            add(lane.totals.lists, 1);
            add(lane.totals.packets, packets);
            IOLockUnlock(lane.lock);
            owner.deliver_(owner.context_, head, packets, bytes);
            IOLockLock(lane.lock);
        }
        lane.running = false;
        IOLockWakeup(lane.lock, &lane.running, false);
        IOLockUnlock(lane.lock);
        thread_terminate(current_thread());
    }
    Lane lanes_[lane_limit]{};
    unsigned count_ = 0;
    bool required_ = false;
    Deliver deliver_ = nullptr;
    void *context_ = nullptr;
};
} // namespace cx5_native
