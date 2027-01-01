// SPDX-License-Identifier: Apache-2.0
// The provider Apple's RDMA family calls (AppleProvider, declared in
// apple_provider.hpp): verbs contexts, protection domains, memory regions,
// queue pairs, completion queues and shared receive queues over KernelHca; the
// objects of a process's own command channel; and on-demand paging.
#include "managed_media.hpp"
#include "apple_provider.hpp"
#include "apple_build.hpp"
#include "cx5_cq_observer.h"
#include "cx5_context_join.h"
#include "cx5_user_post.h"
#include "cx5_dc.h"
#include "realmlx5_qp_report.h"
#include <string.h>
#include <sys/errno.h>
#ifndef CX5_NATIVE_TEST
#include <ptrauth.h>
#include <sys/systm.h>
#include <kern/clock.h>
#include <sys/proc.h>
#define realmlx5_log IOLog
#else
#define realmlx5_log(...) ((void)0)
#include <time.h>
// The tests have no kernel clock; the same unit is close enough for them.
static inline uint64_t mach_absolute_time() {
    return clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
}
// The tests' "process" is the test itself.
static inline int copyin(uint64_t from, void *to, size_t bytes) {
    memcpy(to, reinterpret_cast<const void *>(from), bytes);
    return 0;
}
static inline int copyout(const void *from, uint64_t to, size_t bytes) {
    memcpy(reinterpret_cast<void *>(to), from, bytes);
    return 0;
}
#endif

extern "C" ib_device *_ib_alloc_device(size_t);
extern "C" void ib_dealloc_device(ib_device *);
extern "C" void ib_set_device_ops(ib_device *, const void *);
extern "C" void *alloc_netdev(const char *);
extern "C" void free_netdev(void *);
extern "C" int ib_device_set_netdev(ib_device *, void *, uint32_t);
extern "C" void ib_cache_gid_set_default_gid(ib_device *, uint32_t, void *, uint64_t, int);
extern "C" void ib_dispatch_event(const void *);
extern "C" void ib_cache_cleanup_one(ib_device *);
extern "C" void rdma_roce_rescan_device(ib_device *);

namespace cx5_native {
namespace {
// Offsets are from our inspection of the owner's 26A5425a core, not imported
// private headers. These helpers are NEVER used on raw userspace addresses.
template <class T> T read(const void *object, size_t offset) {
    T value{};
    if (object) memcpy(&value, static_cast<const uint8_t *>(object) + offset, sizeof(value));
    return value;
}
template <class T> void write(void *object, size_t offset, T value) {
    memcpy(static_cast<uint8_t *>(object) + offset, &value, sizeof(value));
}
template <uint16_t discriminator, class F> void callback(void *table, size_t offset, F function) {
#ifdef CX5_NATIVE_TEST
    (void)discriminator;
    const auto pointer = reinterpret_cast<void *>(function);
#else
    // ib_set_device_ops copies pointer bits; call sites use these observed
    // type discriminators without storage-address diversity.
    const auto pointer =
        ptrauth_sign_unauthenticated(ptrauth_strip(reinterpret_cast<void *>(function), ptrauth_key_function_pointer),
                                     ptrauth_key_asia, discriminator);
#endif
    write(table, offset, pointer);
}
template <class T> T *find(T *head, const void *core) {
    if (!core) return nullptr;
    for (; head; head = head->next)
        if (head->core == core) return head;
    return nullptr;
}
template <class T> unsigned count(T *head) {
    unsigned n = 0;
    for (; head; head = head->next)
        ++n;
    return n;
}
template <class T, class Predicate> unsigned count_if(T *head, Predicate matches) {
    unsigned n = 0;
    for (; head; head = head->next)
        n += matches(head);
    return n;
}
template <class T> void unlink(T *&head, T *node) {
    T **at = &head;
    while (*at && *at != node)
        at = &(*at)->next;
    if (*at) *at = node->next;
}
bool range(uint64_t address, uint32_t length, uint64_t base, uint64_t size) {
    return length && address >= base && uint64_t(length) <= size && address - base <= size - length;
}
int io_error(IOReturn error) {
    if (error == kIOReturnBadArgument) return -EINVAL;
    if (error == kIOReturnNoMemory) return -ENOMEM;
    if (error == kIOReturnBusy) return -EBUSY;
    return error ? -EIO : 0;
}
} // namespace
struct AppleProvider::Context {
    void *core = nullptr;
    unsigned references = 0;
    Context *next = nullptr;
    // Memory regions this context holds: kept, not counted from the list.
    unsigned regions = 0;
    CQMappingQuota *mapping_quota = nullptr;
    // Context-owned UAR for userspace doorbells; QPs created after its page
    // has been mapped are user-posted on it.
    UarLease *uar = nullptr;
    bool uar_mapped = false, uar_wc = false;
    // Joined to a process's command channel (cx5_context_join.h): the
    // channel it holds open, and the firmware identity its objects take.
    UserChannel *joined = nullptr;
    uint16_t uid = 0;
    void *task = nullptr; // the process that opened it
    // That process as `realmlx5 rdma procs` names it.
    int32_t owner_pid = 0;
    char owner_name[16] = {};
    ~Context() {
        if (mapping_quota) mapping_quota->release();
    }
};
namespace {
// Objects made while this lives take the context's identity.
struct Identity {
    Hca *hca;
    Identity(Hca *h, uint16_t uid) : hca(h) {
        if (hca) hca->create_uid = uid;
    }
    ~Identity() {
        if (hca) hca->create_uid = 0;
    }
};
} // namespace
struct AppleProvider::PD {
    void *core = nullptr;
    Context *context = nullptr;
    HardwareObject hardware{};
    unsigned references = 0;
    PD *next = nullptr;
};
struct AppleProvider::CQ {
    unsigned pins = 0; // DC targets that name it, made in firmware or not yet
    void *core = nullptr;
    Context *context = nullptr;
    HardwareCQ hardware{};
    CQ *next = nullptr;
    CQ *event_next = nullptr;
    bool listed = false; // event_cqs_, under events_lock_
};
// An XRC domain belongs to the device, not to the process that made it:
// the core shares one among every process that opens the same file, and it
// lasts until the last of them closes it. So do its target queue pairs.
struct AppleProvider::XRCD {
    void *core = nullptr;
    HardwareObject hardware{};
    unsigned references = 0;
    XRCD *next = nullptr;
};
struct AppleProvider::SRQ {
    unsigned pins = 0; // DC targets that name it, made in firmware or not yet
    XRCD *xrcd = nullptr;
    void *core = nullptr;
    PD *pd = nullptr;
    HardwareSRQ hardware{};
    SRQ *next = nullptr;
    SRQ *event_next = nullptr;
    bool listed = false; // event_srqs_, under events_lock_
    uint32_t limit = 0;  // asked for and not yet reported
};
struct AppleProvider::QP {
    // An XRC target has a domain and no protection domain of its own.
    XRCD *xrcd = nullptr;
    void *core = nullptr;
    PD *pd = nullptr;
    HardwareQP hardware{};
    cx5::RCConnection connection{};
    bool signal_all = false;
    QP *next = nullptr;
    uint32_t send_requests = 0, send_sge = 0, send_inline = 0; // As granted at creation.
    uint8_t reached = 0;                                       // the last of INIT, RTR, RTS asked for
    uint32_t datagram_key = 0;
    uint8_t datagram_port = 0; // an unreliable-datagram queue pair's key and aggregate port
    QP *event_next = nullptr;
    bool listed = false; // event_qps_, under events_lock_
    // A DC target: firmware has nothing until it is ready to receive, so
    // what it will be made from is kept here, with what it will receive on.
    bool dct = false;
    DcTarget target{};
    CQ *target_cq = nullptr;
    SRQ *target_srq = nullptr;
    // The multicast groups a datagram queue pair receives for.
    struct Group {
        uint8_t gid[16];
        Group *next;
    };
    Group *groups = nullptr;
};
namespace {
// The driver's part of a verbs call, as the core hands it over at the start
// of its bundle: where the process's bytes are (+0), where its reply goes
// (+8) and how long each is (+0x10, +0x18). Both are the process's addresses.
bool driver_record(const void *udata, uint32_t magic, void *record, size_t bytes) {
    if (!udata) return false;
    const uint64_t from = read<uint64_t>(udata, 0), length = read<uint64_t>(udata, 0x10);
    uint8_t buffer[128];
    if (!from || length < bytes || length > 4096) return false;
    const size_t take = length < sizeof(buffer) ? size_t(length) : sizeof(buffer);
    if (copyin(from, buffer, take)) return false;
    const long at = realmlx5_record_find(buffer, take, magic);
    if (at < 0 || size_t(at) + bytes > take) return false;
    memcpy(record, buffer + at, bytes);
    return true;
}
bool driver_reply(const void *udata, const void *record, size_t bytes) {
    if (!udata) return false;
    const uint64_t to = read<uint64_t>(udata, 8), room = read<uint64_t>(udata, 0x18);
    return to && room >= bytes && !copyout(record, to, bytes);
}
} // namespace
struct AppleProvider::MR {
    void *core = nullptr;
    PD *pd = nullptr;
    RegisteredMemory hardware{};
    uint64_t address = 0, length = 0, start = 0;
    uint32_t access = 0, index_key = 0;
    MR *next = nullptr;
    uint64_t counted = 0; // its bytes in mr_bytes_: whole 16 KiB pages
    uint64_t shared = 0;  // of its bytes, those its context already had registered when it was made
    // Paged: where its last fault began, how far it is mapped ahead of that,
    // and how much is read ahead after the next fault that follows on.
    uint64_t ahead_from = 0, ahead_to = 0, ahead_window = 0;
};
struct AppleProvider::MW {
    void *core = nullptr;
    PD *pd = nullptr;
    HardwareObject hardware{};
    MW *next = nullptr;
};
struct AppleProvider::Guard {
    AppleProvider *provider;
    explicit Guard(AppleProvider *p) : provider(p) {
        if (p) IOLockLock(p->lock_);
    }
    ~Guard() {
        if (!provider) return;
        if (provider->hca_ && !provider->ready()) {
            for (auto *cq = provider->cqs_; cq; cq = cq->next)
                if (cq->hardware.buffer.cpu && cq->hardware.observer)
                    realmlx5_cq_set_live(cq->hardware.buffer.cpu, cq->hardware.log_entries, 0);
        }
        IOLockUnlock(provider->lock_);
    }
};
// Serializes firmware commands (Hca input_/output_ scratch, the command queue
// and next_key_). Acquired before Guard in resource callbacks and by the sampler.
// Waiting for firmware ownership must never hold the data-path Guard.
struct AppleProvider::CommandGuard {
    AppleProvider *provider;
    explicit CommandGuard(AppleProvider *p) : provider(p) {
        if (p) IOLockLock(p->command_lock_);
    }
    ~CommandGuard() {
        if (provider) IOLockUnlock(provider->command_lock_);
    }
};
bool AppleProvider::ready() const {
    return !quiescing_ && hca_ && hca_->transport.ready() && hca_->transport.initialized;
}
AppleProvider *AppleProvider::owner(const void *device) {
    return read<AppleProvider *>(device, 0x9a8);
}
AppleProvider::Context *AppleProvider::context(const void *udata) {
    // The core passes its uverbs bundle; +0x48 is the context established by
    // ib_alloc_ucontext, also used by its alloc_pd and create_cq paths.
    // None for an object the core makes for no process (an XRC target).
    return udata ? find(contexts_, read<void *>(udata, 0x48)) : nullptr;
}
void AppleProvider::put_context(Context *node) {
    if (node->references) --node->references;
    if (!node->core && !node->references) {
        // The last object made under the channel's identity is gone by now.
        if (auto *channel = node->joined) {
            node->joined = nullptr;
            if (channel->holders > 1)
                --channel->holders;
            else {
                channel->open = false;
                channel->holders = 0;
                if (user_channel_close(*channel)) user_release(*channel);
            }
        }
        unlink(contexts_, node);
        delete node;
    }
}
// Command lock held. A UAR still referenced by a mapping descriptor cannot be
// returned to firmware yet: park it and retry when the descriptor is gone.
void AppleProvider::release_uar(Context *node) {
    auto *lease = node->uar;
    node->uar = nullptr;
    node->uar_mapped = false;
    if (!lease) return;
    if (lease->count() == 1 && hca_ && hca_->dealloc_uar(lease->uar)) {
        delete lease;
        return;
    }
    lease->orphan = true;
    lease->next = orphan_uars_;
    orphan_uars_ = lease;
}
void AppleProvider::sweep_orphan_uars() {
    UarLease **at = &orphan_uars_;
    while (*at) {
        auto *lease = *at;
        if (lease->count() == 1 && hca_ && hca_->dealloc_uar(lease->uar)) {
            *at = lease->next;
            delete lease;
            continue;
        }
        if (lease->count() == 1) ++uar_leaks_; // Firmware refused; retried on later sweeps.
        at = &lease->next;
    }
}
size_t AppleProvider::orphan_uar_count() const {
    return count(orphan_uars_);
}
void AppleProvider::forget(PD *node) {
    unlink(pds_, node);
    put_context(node->context);
    delete node;
}
namespace {
// events_lock_ is a leaf: held only for a list change, an arming or one
// pass over the event queue, never across a firmware command, so the
// interrupt that takes it does not wait behind one. An object is on its
// list exactly while the core's wrapper for it may be handed an event.
template <class T> void relist(IOLock *lock, T *&head, T *node, bool listed) {
    if (!lock || node->listed == listed) return;
    IOLockLock(lock);
    if (listed) {
        node->event_next = head;
        head = node;
    } else
        for (T **link = &head; *link; link = &(*link)->event_next)
            if (*link == node) {
                *link = node->event_next;
                break;
            }
    node->listed = listed;
    IOLockUnlock(lock);
}
} // namespace
void AppleProvider::event_list(CQ *node, bool listed) {
    relist(events_lock_, event_cqs_, node, listed);
}
void AppleProvider::event_list(QP *node, bool listed) {
    relist(events_lock_, event_qps_, node, listed);
}
void AppleProvider::event_list(SRQ *node, bool listed) {
    relist(events_lock_, event_srqs_, node, listed);
}
void AppleProvider::forget(CQ *node) {
    event_list(node, false);
    if (node->core) cq_cores_.erase(node->core, node);
    unlink(cqs_, node);
    put_context(node->context);
    delete node;
}
void AppleProvider::forget(QP *node) {
    event_list(node, false);
    if (node->core) qp_cores_.erase(node->core, node);
    unlink(qps_, node);
    if (node->pd) --node->pd->references;
    if (node->xrcd) --node->xrcd->references;
    if (node->target_cq) --node->target_cq->pins;
    if (node->target_srq) --node->target_srq->pins;
    while (auto *group = node->groups) {
        node->groups = group->next;
        delete group;
    }
    delete node;
}
void AppleProvider::forget(SRQ *node) {
    event_list(node, false);
    unlink(srqs_, node);
    --node->pd->references;
    if (node->xrcd) --node->xrcd->references;
    delete node;
}
void AppleProvider::forget(XRCD *node) {
    unlink(xrcds_, node);
    delete node;
}
void AppleProvider::forget(MR *node) {
    mr_index_.erase(node->index_key, node);
    mr_bytes_ -= node->counted;
    mr_shared_now_ -= node->shared;
    unlink(mrs_, node);
    --node->pd->references;
    --node->pd->context->regions;
    --mr_count_;
    delete node;
}
void AppleProvider::forget(MW *node) {
    unlink(mws_, node);
    --node->pd->references;
    delete node;
}

void AppleProvider::release_locks() {
    // One unwind for a failed prepare and for dispose, so no allocation
    // failure can leak a lock.
    if (command_lock_) {
        IOLockFree(command_lock_);
        command_lock_ = nullptr;
    }
    if (address_lock_) {
        IOLockFree(address_lock_);
        address_lock_ = nullptr;
    }
    // The steering memory maps go with the provider; the device they
    // describe is the same port's and goes with it too.
    for (unsigned i = 0; i < Hca::icm_kinds; ++i)
        if (icm_bits_[i]) {
            IOFreeData(icm_bits_[i], Hca::icm_map_bytes(icm_blocks_[i]));
            icm_bits_[i] = nullptr;
            icm_blocks_[i] = 0;
        }
    if (events_lock_) {
        IOLockFree(events_lock_);
        events_lock_ = nullptr;
    }
    if (eth_fifo_lock_) {
        IOSimpleLockFree(eth_fifo_lock_);
        eth_fifo_lock_ = nullptr;
    }
    for (auto &lock : eth_txq_lock_) {
        if (lock) IOSimpleLockFree(lock);
        lock = nullptr;
    }
    if (eth_wait_lock_) {
        IOLockFree(eth_wait_lock_);
        eth_wait_lock_ = nullptr;
    }
    if (eth_lock_) {
        IOLockFree(eth_lock_);
        eth_lock_ = nullptr;
    }
    if (lock_) {
        IOLockFree(lock_);
        lock_ = nullptr;
    }
}

// First step of bringing a port's RDMA side up: the locks, the device
// structure Apple's family will register, and the lookup tables, all
// allocated here so that nothing later depends on an allocation. Leaves
// nothing behind when it returns false.
bool AppleProvider::prepare(Hca &hca) {
    if (device_ || lock_ || eth_lock_ || eth_fifo_lock_ || command_lock_ || address_lock_ || !supported_build() ||
        !hca.transport.ready() || !hca.transport.initialized)
        return false;
    // Provider lock order, for every path: command_lock_ -> eth_lock_ ->
    // lock_. eth_fifo_lock_ is a leaf: it is taken alone, or while eth_lock_
    // and lock_ are held, and nothing is acquired while it is held. No holder
    // of eth_lock_ waits for lock_ or issues a firmware command.
    //
    // The send path adds two things to that order.
    // eth_wait_lock_ (senders asleep for room) is taken with no other
    // provider lock held; eth_fifo_lock_ may be taken inside it, nothing
    // else. A sender sleeps on it only from the stack's output call, which
    // runs on a thread that may sleep (the sending process, a TCP timer
    // call or the interface's input thread), never from the workloop.
    // TxQueue::busy (per-queue send service) is not a lock in this order:
    // it is only ever tried, by a thread holding no spinlock, and its owner
    // takes nothing but eth_fifo_lock_ (briefly, per frame) and, after
    // letting go, eth_wait_lock_. An owner cannot outlive the engine: it
    // holds an eth_tx_pins_ pin, which a stop and a quiesce wait out
    // after closing admission.
    lock_ = IOLockAlloc();
    eth_lock_ = IOLockAlloc();
    command_lock_ = IOLockAlloc();
    eth_fifo_lock_ = IOSimpleLockAlloc();
    bool queue_locks = true;
    for (auto &lock : eth_txq_lock_) {
        lock = IOSimpleLockAlloc();
        queue_locks = queue_locks && lock;
    }
    eth_wait_lock_ = IOLockAlloc();
    events_lock_ = IOLockAlloc();
    address_lock_ = IOLockAlloc();
    if (!lock_ || !eth_lock_ || !command_lock_ || !eth_fifo_lock_ || !queue_locks || !eth_wait_lock_ || !events_lock_ ||
        !address_lock_) {
        release_locks();
        return false;
    }
    device_ = _ib_alloc_device(device_bytes);
    if (!device_) {
        release_locks();
        return false;
    }
    mapping_quota_ = new CQMappingQuota;
    // The lookup tables are allocated here, once, so no create, post or
    // poll ever depends on an allocation for them.
    if (!mapping_quota_ || !mr_index_.reserve() || !qp_cores_.reserve() || !cq_cores_.reserve()) {
        if (mapping_quota_) {
            mapping_quota_->release();
            mapping_quota_ = nullptr;
        }
        mr_index_.release();
        qp_cores_.release();
        cq_cores_.release();
        ib_dealloc_device(device_);
        device_ = nullptr;
        release_locks();
        return false;
    }
    hca_ = &hca;
    hca.faults_elsewhere = hca.paging_umr; // faults are resolved here, on a thread
    quiescing_ = false;
    completion_closed_ = false;
    port_active_ = false;
    port_valid_ = false;
    port_rate_mbps_ = 0;
    aggregate_ = Aggregate::own;
    memset(aggregate_source_, 0, sizeof(aggregate_source_));
    partner_link_ = false;
    aggregate_turn_ = 0;
    mtu_current_ = hca.ethernet_mtu;
    mtu_maximum_ = hca.max_ethernet_mtu;
    mtu_target_ = 0;
    mtu_stage_ = MtuStage::none;
    mtu_restored_generation_ = 0;
    mtu_attempted_ = false;
    mtu_hw_touched_ = false;
    mtu_original_valid_ = false;
    mtu_original_maximum_ = 0;
    mtu_original_admin_ = 0;
    mtu_original_oper_ = 0;
    mtu_original_vport_ = 0;
    mtu_target_readback_ = {};
    mtu_claim_valid_ = false;
    mtu_claim_token_ = 0;
    mtu_claim_binding_generation_ = 0;
    mtu_claim_settle_generation_ = 0;
    mtu_claim_bytes_ = 0;
    mtu_claim_readback_ = {};
    fill_device(device_, hca);
    return true;
}
// What every device object of this provider carries before it is registered.
void AppleProvider::fill_device(ib_device *device, const Hca &hca) {
    // 26A5425a _ib_alloc_device supplies a legacy command mask that omits
    // POLL_CQ (21), REQ_NOTIFY_CQ (23), POST_SEND (28) and POST_RECV (29); uapi_merge_def filters
    // them before our real callbacks can run. These command IDs are observed
    // in Apple's ibv_cmd_* helpers, not inferred from callback-table slots.
    // Preserve the core's other command bits.
    write<uint64_t>(device, 0x690,
                    read<uint64_t>(device, 0x690) | (uint64_t(1) << 21) | (uint64_t(1) << 23) | (uint64_t(1) << 28) |
                        (uint64_t(1) << 29));
    write(device, 0x9a8, this);
    write(operations_, 0x08, driver_id);
    write(operations_, 0x0c, abi_version);
    callback<0xbcad>(operations_, 0x070, query_device);
    callback<0x392e>(operations_, 0x090, query_port);
    callback<0x392e>(operations_, 0x0a0, immutable);
    callback<0x50c7>(operations_, 0x0a8, link_layer);
    callback<0x54f7>(operations_, 0x0c8, query_gid);
    callback<0xe4fe>(operations_, 0x0d0, add_gid);
    callback<0xe4fe>(operations_, 0x0d8, del_gid);
    callback<0x54f7>(operations_, 0x0e0, query_pkey);
    callback<0xe4fe>(operations_, 0x0e8, alloc_context);
    callback<0x2abe>(operations_, 0x0f0, dealloc_context);
    callback<0xe4fe>(operations_, 0x0f8, mmap);
    callback<0xe4fe>(operations_, 0x110, alloc_pd);
    callback<0xe4fe>(operations_, 0x118, dealloc_pd);
    callback<0xbcad>(operations_, 0x168, create_qp);
    callback<0x0e2e>(operations_, 0x170, modify_qp);
    // ib_query_qp calls the slot between modify and destroy with modify's
    // pointer signature: (queue pair, attributes, mask, creation attributes).
    callback<0x0e2e>(operations_, 0x178, query_qp);
    callback<0xe4fe>(operations_, 0x180, destroy_qp);
    // Shared receive queues: the same slots and pointer signatures as the
    // core's own ib_create_srq_user, ib_query_srq, ib_destroy_srq_user and
    // ib_uverbs_post_srq_recv use. No modify (the core answers for a missing
    // one). The core allocates its wrapper with the size named here.
    callback<0xbcad>(operations_, 0x148, create_srq);
    callback<0xe4fe>(operations_, 0x158, query_srq);
    // The limit event: ib_modify_srq's slot, with modify_qp's signature.
    callback<0x0e2e>(operations_, 0x150, modify_srq);
    callback<0xe4fe>(operations_, 0x160, destroy_srq);
    callback<0xbcad>(operations_, 0x060, post_srq_recv);
    write<uint64_t>(operations_, 0x3e8, 0x78); // SRQ core bytes
    callback<0xbcad>(operations_, 0x028, post_send);
    callback<0xbcad>(operations_, 0x030, post_recv);
    callback<0xbcad>(operations_, 0x188, create_cq);
    callback<0xe4fe>(operations_, 0x198, destroy_cq);
    callback<0x392e>(operations_, 0x048, poll_cq);
    callback<0x50c7>(operations_, 0x058, notify_cq);
    // Event moderation: rdma_set_cq_moderation's slot (queue, count, period).
    callback<0xfee3>(operations_, 0x190, modify_cq);
    // Multicast groups of a datagram queue pair: ib_attach_mcast's and
    // ib_detach_mcast's slots (queue pair, group address, LID). The core
    // has checked that the address is a multicast one and the type by then,
    // and detaches what a process left attached before destroying.
    callback<0x6827>(operations_, 0x208, attach_mcast);
    callback<0x6827>(operations_, 0x210, detach_mcast);
    callback<0x392e>(operations_, 0x1a8, dma_mr);
    callback<0xd725>(operations_, 0x1b0, register_mr);
    callback<0xe4fe>(operations_, 0x1c8, deregister_mr);
    // Re-registration, and memory windows: the slots and pointer signatures
    // the core's ib_uverbs_rereg_mr, ib_uverbs_alloc_mw and uverbs_dealloc_mw
    // use. The core allocates a window's wrapper with the size named here.
    callback<0xe19f>(operations_, 0x1c0, reregister_mr);
    callback<0xe4fe>(operations_, 0x1f8, alloc_mw);
    // XRC domains: the core's ib_alloc_xrcd_user and ib_dealloc_xrcd_user.
    callback<0xe4fe>(operations_, 0x218, alloc_xrcd);
    callback<0xe4fe>(operations_, 0x220, dealloc_xrcd);
    write<uint64_t>(operations_, 0x3f8, 0x50); // XRCD core bytes
    // Address handles, for a process only (the core's rdma_create_user_ah,
    // which has resolved the destination's hardware address by then).
    callback<0xbcad>(operations_, 0x128, create_ah);
    callback<0x50c7>(operations_, 0x140, destroy_ah);
    write<uint64_t>(operations_, 0x3b0, 0x28); // AH core bytes
    callback<0x307a>(operations_, 0x200, dealloc_mw);
    write<uint64_t>(operations_, 0x3c8, 0x20);  // MW core bytes
    write<uint64_t>(operations_, 0x3c0, 0xc8);  // CQ core bytes
    write<uint64_t>(operations_, 0x3d0, 0x58);  // PD
    write<uint64_t>(operations_, 0x3d8, 0x120); // QP
    write<uint64_t>(operations_, 0x3f0, 0x68);  // context
    ib_set_device_ops(device, operations_);
    constexpr char description[] = "realmlx5 ConnectX-5 Ex polled RC provider";
    memcpy(static_cast<uint8_t *>(static_cast<void *>(device)) + 0x698, description, sizeof(description));
    memcpy(static_cast<uint8_t *>(static_cast<void *>(device)) + 0x6d8, hca.gid + 8, 8);
    write<uint8_t>(device, 0x6e5, 1); // IB_NODE_CA, Ethernet link layer below
    write<uint32_t>(device, 0x6e8, 1);
    write<uint32_t>(device, 0x4e8, 1);
}
// A device object is registered once in its life, as in Linux, whose mlx5
// frees the second port's device and makes another when a bond ends. The old
// one is unregistered already (the caller's), so the family calls nothing
// back for it; the family is called with the address lock alone, which is
// how the refill calls it. Nothing may still hang off the old one.
bool AppleProvider::renew_device() {
    if (!device_ || !hca_ || !address_lock_ || !supported_build()) return false;
    IOLockLock(address_lock_);
    bool free_of_objects = false;
    {
        CommandGuard command(this);
        Guard guard(this);
        free_of_objects = !contexts_ && !pds_ && !cqs_ && !qps_ && !mrs_ && !xrcds_ && !orphan_uars_ && !mtu_target_ &&
                          mtu_stage_ == MtuStage::none;
        for (const auto &channel : user_channels_)
            if (channel.context.objects) free_of_objects = false;
    }
    ib_device *fresh = free_of_objects ? _ib_alloc_device(device_bytes) : nullptr;
    if (!fresh) {
        IOLockUnlock(address_lock_);
        return false;
    }
    fill_device(fresh, *hca_);
    // The bound interface is made again as at the start, not moved over:
    // moved over (first try, 2026-12-24) the new device was registered and
    // active but heard of no address and of no MTU change. The old binding
    // goes first; if the new one cannot be made, the next round starts
    // from a device with none.
    if (network_) {
        if (ib_device_set_netdev(device_, nullptr, 1)) {
            ib_dealloc_device(fresh);
            IOLockUnlock(address_lock_);
            return false;
        }
        void *gone = nullptr;
        {
            CommandGuard command(this);
            Guard guard(this);
            gone = network_;
            network_ = nullptr;
            gid_live_ = false;
        }
        free_netdev(gone);
    }
    auto *network = network_name_[0] ? alloc_netdev(network_name_) : nullptr;
    if (!network || read<uint32_t>(network, 0x28) != mtu_index_ || read<void *>(network, 0x38) != mtu_ifnet_ ||
        memcmp(static_cast<uint8_t *>(network) + 0x10, hca_->mac, 6) || ib_device_set_netdev(fresh, network, 1)) {
        if (network) free_netdev(network);
        ib_dealloc_device(fresh);
        IOLockUnlock(address_lock_);
        return false;
    }
    ib_device *old = nullptr;
    {
        CommandGuard command(this);
        Guard guard(this);
        // The role stays what it was: the change back to the port's own
        // addresses is what fills the new one's table. No entry of the old
        // one's table stands in the way of the new one's.
        old = device_;
        device_ = fresh;
        network_ = network;
        ++device_renewals_;
        for (unsigned i = 1; i < gid_slots; ++i)
            if (!gid_in_use_locked(i)) gid_table_[i] = GidSlot{};
    }
    ib_dealloc_device(old);
    IOLockUnlock(address_lock_);
    return true;
}
bool AppleProvider::bind_network(const char *name) {
    if (!device_ || network_ || !name || !*name || !supported_build()) return false;
    auto *network = alloc_netdev(name);
    if (!network) return false;
    if (memcmp(static_cast<uint8_t *>(network) + 0x10, hca_->mac, 6) || ib_device_set_netdev(device_, network, 1)) {
        free_netdev(network);
        return false;
    }
    memset(network_name_, 0, sizeof(network_name_));
    strlcpy(network_name_, name, sizeof(network_name_));
    network_ = network;
    return true;
}
bool AppleProvider::bind_network(const char *name, const void *expected_ifnet, uint32_t expected_index) {
    if (!expected_ifnet || expected_index == 0) return false;
    if (!device_ || network_ || !name || !*name || !supported_build()) return false;
    const size_t length = strlen(name);
    if (length >= 16) return false;
    auto *network = alloc_netdev(name);
    if (!network) return false;
    const uint32_t index = read<uint32_t>(network, 0x28);
    const void *bound_ifnet = read<void *>(network, 0x38);
    if (index != expected_index || bound_ifnet != expected_ifnet ||
        strncmp(static_cast<const char *>(network), name, 16) ||
        memcmp(static_cast<uint8_t *>(network) + 0x10, hca_->mac, 6) || ib_device_set_netdev(device_, network, 1)) {
        free_netdev(network);
        return false;
    }
    // Set once, before registration. attachManaged establishes generation 1.
    mtu_ifnet_ = expected_ifnet;
    mtu_index_ = expected_index;
    mtu_generation_ = 1;
    memset(network_name_, 0, sizeof(network_name_));
    memcpy(network_name_, name, length);
    network_ = network;
    return true;
}
bool AppleProvider::mtu_control_binding_locked() const {
    return device_ && hca_ && network_ && mtu_ifnet_ && mtu_index_ && mtu_generation_ && mtu_current_ >= 1280 &&
           mtu_current_ <= 9000 && mtu_maximum_ >= mtu_current_ && read<void *>(network_, 0x38) == mtu_ifnet_ &&
           read<uint32_t>(network_, 0x28) == mtu_index_ &&
           !memcmp(static_cast<const uint8_t *>(network_) + 0x10, hca_->mac, 6) &&
           hca_->max_ethernet_mtu == mtu_maximum_ && hca_->mtu_confirmed(mtu_current_);
}
bool AppleProvider::mtu_binding_locked() const {
    // A stepped-back second function has no address and is asked for none
    // (the driver's own checks say the same); its MTU changes all the same,
    // with the bond's and when the bond ends. Refused, the interface kept
    // 1500 after a bond while its setting said 9000 (seen 2026-12-24).
    return mtu_control_binding_locked() && ready() && (gid_live_ || aggregate_ == Aggregate::withdrawn) && port_valid_;
}
bool AppleProvider::mtu_lease_control_locked(const MtuLease &lease) const {
    return lease.owner_ == this && lease.token_ != 0 && lease.token_ == mtu_serial_ && mtu_target_ != 0 &&
           mtu_stage_ != MtuStage::none && lease.ifnet_ == mtu_ifnet_ && lease.index_ == mtu_index_ &&
           lease.generation_ == mtu_generation_ && lease.current_ == mtu_current_ && lease.target_ == mtu_target_ &&
           mtu_control_binding_locked() && hca_->mtu_qps_idle();
}
bool AppleProvider::mtu_lease_locked(const MtuLease &lease) const {
    return mtu_lease_control_locked(lease) && mtu_binding_locked() && lease.adds_ == gid_adds_ &&
           lease.deletes_ == gid_deletes_;
}
bool AppleProvider::mtu_authority_locked(const MtuLease &lease, const MtuWriteAuthority &authority) const {
    return (authority.scope == MtuPhysicalScope::dedicated_pair ||
            authority.scope == MtuPhysicalScope::single_function) &&
           authority.engine == MtuEngineRetirement::complete && authority.binding_generation != 0 &&
           authority.binding_generation == lease.generation_ && authority.binding_generation == mtu_generation_ &&
           authority.guard.current();
}
bool AppleProvider::mtu_readback_matches(const Hca::MtuReadback &readback, uint16_t maximum_mtu, uint16_t bytes) const {
    if (bytes < 1280 || bytes > 9000 || maximum_mtu < bytes) return false;
    const uint32_t frame = uint32_t(bytes) + 22;
    const uint32_t maximum = uint32_t(maximum_mtu) + 22;
    return maximum >= 1522 && maximum <= 65535 && readback.maximum == maximum && readback.admin == frame &&
           readback.vport == frame && readback.oper >= frame && readback.oper <= maximum;
}
void AppleProvider::mtu_clear_claim_locked() {
    mtu_claim_valid_ = false;
    mtu_claim_token_ = 0;
    mtu_claim_binding_generation_ = 0;
    mtu_claim_settle_generation_ = 0;
    mtu_claim_bytes_ = 0;
    mtu_claim_readback_ = {};
}
// Ask to change the port's MTU. Admitted only for the interface and
// generation the port is bound to, with no other change under way; open
// queue pairs are closed, since any MTU change ends them. On `reserved` the
// lease names this one attempt, and every later step must present it.
AppleProvider::MtuAdmission AppleProvider::reserve_mtu(const void *ifnet, uint32_t index, uint64_t generation,
                                                       uint32_t current, uint32_t target, MtuLease &lease) {
    if (!ifnet || !index || !generation || lease.owner_ || target < 1280 || target > 9000) return MtuAdmission::invalid;
    if (!command_lock_ || !lock_) return MtuAdmission::stale;
    // How long each of the two locks was waited for, in clock ticks, for
    // the record of a slow change.
    const uint64_t asked = mach_absolute_time();
    CommandGuard command(this);
    const uint64_t commanded = mach_absolute_time();
    Guard guard(this);
    mtu_reserve_waits_[0] = commanded - asked;
    mtu_reserve_waits_[1] = mach_absolute_time() - commanded;
    if (mtu_target_ || mtu_stage_ != MtuStage::none || mtu_claim_valid_) return MtuAdmission::busy;
    if (!mtu_binding_locked() || ifnet != mtu_ifnet_ || index != mtu_index_ || generation != mtu_generation_ ||
        current != mtu_current_ || !hca_->mtu_confirmed(current))
        return MtuAdmission::stale;
    if (target > mtu_maximum_) return MtuAdmission::invalid;
    if (current == target) return MtuAdmission::unchanged;
    // A changed transition needs a legal successor binding generation. At
    // UINT64_MAX-1 or beyond none exists, so reject before reserving or
    // disrupting the engine. This binding generation is distinct from driver
    // capability/engine generations.
    if (generation >= UINT64_MAX - 1) return MtuAdmission::stale;
    // Provider nodes can survive a failed DMA release after HCA unlink.
    // Open queue pairs are closed, not waited for; one that will not close
    // still stands in the way.
    if (!hca_->mtu_qps_idle()) mtu_closed_ += close_queue_pairs_locked(hca_);
    if (!hca_->mtu_qps_idle()) return MtuAdmission::busy;
    if (mtu_serial_ == UINT64_MAX) return MtuAdmission::stale;
    mtu_target_ = uint16_t(target);
    mtu_stage_ = MtuStage::reserved;
    mtu_restored_generation_ = 0;
    mtu_attempted_ = false;
    mtu_hw_touched_ = false;
    mtu_original_valid_ = false;
    mtu_original_maximum_ = 0;
    mtu_original_admin_ = 0;
    mtu_original_oper_ = 0;
    mtu_original_vport_ = 0;
    mtu_target_readback_ = {};
    mtu_clear_claim_locked();
    lease = {};
    lease.owner_ = this;
    lease.token_ = ++mtu_serial_;
    lease.ifnet_ = mtu_ifnet_;
    lease.index_ = mtu_index_;
    lease.generation_ = mtu_generation_;
    lease.adds_ = gid_adds_;
    lease.deletes_ = gid_deletes_;
    lease.current_ = mtu_current_;
    lease.target_ = uint16_t(target);
    return MtuAdmission::reserved;
}
void AppleProvider::fence_unwritten_mtu(const MtuLease &lease) {
    if (!command_lock_ || !lock_) return;
    CommandGuard command(this);
    Guard guard(this);
    // A failed scope refresh can strand a reservation after queue retirement.
    // Do not release exclusion, issue a command, or erase a rollback obligation.
    if (mtu_stage_ != MtuStage::reserved || mtu_hw_touched_ || !mtu_lease_control_locked(lease)) return;
    mtu_clear_claim_locked();
    mtu_stage_ = MtuStage::faulted;
}
bool AppleProvider::capture_scope(const Hca &expected, const managed_scope::ScopeAcquisitionInput &input,
                                  managed_scope::ScopeAcquisitionOutput &out, const MtuGuard &admission) {
    out = {};
    if (!command_lock_ || !lock_) return false;
    CommandGuard command(this);
    Hca *local = nullptr;
    {
        Guard guard(this);
        if (hca_ != &expected || !ready() || !device_ || !admission.current()) return false;
        local = hca_;
    }
    // Only this function's command lock is held while firmware owns its
    // mailboxes. The synchronous pair pin protects the lifetime of local.
    const bool ok = local->acquire_scope_observation(input, out);
    Guard guard(this);
    if (ok && local == hca_ && ready() && device_ && admission.current()) return true;
    out = {};
    return false;
}
bool AppleProvider::mtu_link(const MtuLease &lease, bool &physical, bool &active) {
    physical = active = false;
    if (!command_lock_ || !lock_) return false;
    CommandGuard command(this);
    Hca *hca = nullptr;
    {
        Guard guard(this);
        if (!mtu_lease_control_locked(lease) || !ready() || !(gid_live_ || aggregate_ == Aggregate::withdrawn) ||
            lease.adds_ != gid_adds_ || lease.deletes_ != gid_deletes_)
            return false;
        mtu_clear_claim_locked();
        hca = hca_;
    }
    bool raw = false, carrier = false, valid = false;
    const bool sampled = hca->port_active(raw, carrier, valid);
    Guard guard(this);
    if (hca_ != hca || !mtu_lease_control_locked(lease)) return false;
    port_valid_ = sampled && valid && ready();
    port_active_ = port_valid_ && raw;
    if (!mtu_lease_locked(lease)) return false;
    physical = carrier;
    active = raw;
    return true;
}
AppleProvider::MtuReadResult AppleProvider::read_mtu(const MtuLease &lease, Hca::MtuReadback &out) {
    out = {};
    if (!command_lock_ || !lock_) return MtuReadResult::stale;
    CommandGuard command(this);
    Hca *hca = nullptr;
    {
        Guard guard(this);
        // A stale/foreign lease must not withdraw the active lease's state.
        if (!mtu_lease_control_locked(lease)) return MtuReadResult::stale;
        // Any intervening standalone read by the matching active lease
        // supersedes earlier prepublication evidence, even before readiness
        // checks. Only verify_mtu may create a settlement claim.
        mtu_clear_claim_locked();
        const bool reserved = mtu_stage_ == MtuStage::reserved;
        if (hca_->transport.quarantined) {
            if (reserved) mtu_stage_ = MtuStage::faulted;
            return MtuReadResult::quarantined;
        }
        if (!hca_->transport.ready() || !hca_->transport.initialized || !mtu_lease_locked(lease)) {
            // Failed/unavailable baseline observation under a reserved lease
            // fences rather than permitting a later no-write cancel.
            if (reserved) mtu_stage_ = MtuStage::faulted;
            return MtuReadResult::failed;
        }
        hca = hca_;
    }
    Hca::MtuReadback raw{};
    const bool ok = hca->read_mtu(raw);
    const bool quarantined = hca->transport.quarantined;
    {
        Guard guard(this);
        if (mtu_lease_control_locked(lease)) {
            if ((!ok || quarantined) && mtu_stage_ == MtuStage::reserved)
                mtu_stage_ = MtuStage::faulted;
            else if (ok && !quarantined && mtu_stage_ == MtuStage::reserved &&
                     !mtu_readback_matches(raw, mtu_maximum_, mtu_current_))
                mtu_stage_ = MtuStage::faulted;
        }
    }
    if (quarantined) return MtuReadResult::quarantined;
    if (!ok) return MtuReadResult::failed;
    out = raw;
    return MtuReadResult::ok;
}
AppleProvider::MtuApplyResult AppleProvider::apply_mtu(const MtuLease &lease, const MtuWriteAuthority &authority) {
    if (!command_lock_ || !lock_) return MtuApplyResult::stale;
    CommandGuard command(this);
    Hca *hca = nullptr;
    uint16_t current = 0, maximum = 0, target = 0;
    {
        Guard guard(this);
        if (!mtu_lease_locked(lease)) return MtuApplyResult::stale;
        if (!mtu_authority_locked(lease, authority)) return MtuApplyResult::unauthorized;
        if (mtu_stage_ != MtuStage::reserved || mtu_attempted_) return MtuApplyResult::stale;
        if (mtu_target_ < 1280 || mtu_target_ > mtu_maximum_ || mtu_target_ == mtu_current_ || mtu_current_ < 1280 ||
            mtu_current_ > 9000)
            return MtuApplyResult::invalid;
        if (hca_->transport.quarantined) return MtuApplyResult::quarantined;
        if (!hca_->transport.ready() || !hca_->transport.initialized) return MtuApplyResult::unavailable;
        current = mtu_current_;
        maximum = mtu_maximum_;
        target = mtu_target_;
        mtu_clear_claim_locked();
        mtu_attempted_ = true; // one apply per reservation, even on read failure
        hca = hca_;
    }
    auto usable = [&]() {
        return hca->transport.ready() && hca->transport.initialized && !hca->transport.quarantined;
    };
    if (!usable()) {
        const bool quarantined = hca->transport.quarantined;
        Guard guard(this);
        if (mtu_lease_control_locked(lease)) {
            mtu_stage_ = MtuStage::faulted;
            mtu_clear_claim_locked();
        }
        return quarantined ? MtuApplyResult::quarantined : MtuApplyResult::unavailable;
    }
    Hca::MtuReadback original{};
    if (!hca->read_mtu(original)) {
        const bool quarantined = hca->transport.quarantined;
        Guard guard(this);
        if (mtu_lease_control_locked(lease)) {
            mtu_stage_ = MtuStage::faulted;
            mtu_clear_claim_locked();
        }
        return quarantined ? MtuApplyResult::quarantined : MtuApplyResult::read_failed;
    }
    {
        Guard guard(this);
        if (!mtu_lease_locked(lease)) {
            if (mtu_lease_control_locked(lease)) {
                mtu_stage_ = MtuStage::faulted;
                mtu_clear_claim_locked();
            }
            return MtuApplyResult::stale;
        }
        if (!mtu_readback_matches(original, maximum, current)) {
            // Failed or contradictory original hardware is a fenced fault,
            // never a no-write cancellation that can reactivate the port.
            mtu_stage_ = MtuStage::faulted;
            mtu_clear_claim_locked();
            return MtuApplyResult::invalid;
        }
        mtu_original_maximum_ = original.maximum;
        mtu_original_admin_ = original.admin;
        mtu_original_oper_ = original.oper;
        mtu_original_vport_ = original.vport;
        mtu_original_valid_ = true;
        mtu_stage_ = MtuStage::staging;
        mtu_clear_claim_locked();
        // Set before releasing the lock for the first write. A late worker or
        // timeout therefore leaves a rollback obligation, never a hidden write.
        mtu_hw_touched_ = true;
    }
    const uint16_t target_frame = uint16_t(target + 22);
    if (!usable()) return hca->transport.quarantined ? MtuApplyResult::quarantined : MtuApplyResult::unavailable;
    {
        Guard guard(this);
        if (!mtu_lease_locked(lease)) return MtuApplyResult::stale;
        if (!usable()) return hca->transport.quarantined ? MtuApplyResult::quarantined : MtuApplyResult::unavailable;
    }
    if (!authority.guard.current()) return MtuApplyResult::unauthorized;
    if (!hca->write_mtu_admin(target_frame))
        return hca->transport.quarantined ? MtuApplyResult::quarantined : MtuApplyResult::write_failed;
    if (!usable()) return hca->transport.quarantined ? MtuApplyResult::quarantined : MtuApplyResult::unavailable;
    {
        Guard guard(this);
        if (!mtu_lease_locked(lease)) return MtuApplyResult::stale;
        if (!usable()) return hca->transport.quarantined ? MtuApplyResult::quarantined : MtuApplyResult::unavailable;
    }
    if (!authority.guard.current()) return MtuApplyResult::unauthorized;
    if (!hca->write_mtu_vport(target_frame))
        return hca->transport.quarantined ? MtuApplyResult::quarantined : MtuApplyResult::write_failed;
    if (!usable()) return hca->transport.quarantined ? MtuApplyResult::quarantined : MtuApplyResult::unavailable;
    Hca::MtuReadback after{};
    if (!hca->read_mtu(after))
        return hca->transport.quarantined ? MtuApplyResult::quarantined : MtuApplyResult::verify_failed;
    const bool matches = mtu_readback_matches(after, maximum, target);
    {
        Guard guard(this);
        if (!mtu_lease_locked(lease)) return MtuApplyResult::stale;
        if (!usable()) return hca->transport.quarantined ? MtuApplyResult::quarantined : MtuApplyResult::unavailable;
        if (!matches) return MtuApplyResult::verify_failed;
        mtu_target_readback_ = after;
        mtu_stage_ = MtuStage::applied;
    }
    return MtuApplyResult::applied;
}
bool AppleProvider::verify_mtu(const MtuLease &lease, uint32_t bytes) {
    return verify_mtu_impl(lease, bytes, 0, false);
}
bool AppleProvider::verify_mtu(const MtuLease &lease, uint32_t bytes, uint64_t generation) {
    return verify_mtu_impl(lease, bytes, generation, true);
}
// The last step of an MTU change: read the port back from the card and
// accept the lease's claim only if the card reports exactly the size that
// was applied (or, after a failure, the size that was restored).
bool AppleProvider::verify_mtu_impl(const MtuLease &lease, uint32_t bytes, uint64_t generation,
                                    bool explicit_generation) {
    if (!command_lock_ || !lock_) return false;
    CommandGuard command(this);
    Hca *hca = nullptr;
    uint16_t current = 0, maximum = 0, target = 0, original_maximum = 0;
    bool checking_target = false;
    uint64_t settle_generation = 0;
    {
        Guard guard(this);
        if (!mtu_lease_control_locked(lease)) return false;
        // A final verification attempt replaces earlier eligibility. Clear it
        // before the firmware read so a failed or contradictory read can never
        // leave a stale promotion claim alive.
        mtu_clear_claim_locked();
        if (!mtu_lease_locked(lease)) return false;
        if (mtu_stage_ == MtuStage::applied) {
            if (bytes != mtu_target_ || !mtu_original_valid_) return false;
            checking_target = true;
            original_maximum = mtu_original_maximum_;
            target = mtu_target_;
            if (explicit_generation) {
                if (generation == UINT64_MAX || generation <= mtu_generation_) return false;
                settle_generation = generation;
            } else {
                if (mtu_generation_ >= UINT64_MAX - 1) return false;
                settle_generation = mtu_generation_ + 1;
            }
        } else if (mtu_stage_ == MtuStage::restored) {
            if (bytes != mtu_current_ || mtu_restored_generation_ == 0 || mtu_restored_generation_ == UINT64_MAX ||
                mtu_restored_generation_ <= mtu_generation_)
                return false;
            // The restoration generation reserved by rollback is immutable;
            // an explicit verification cannot substitute another value.
            if (explicit_generation && generation != mtu_restored_generation_) return false;
            settle_generation = mtu_restored_generation_;
        } else
            return false;
        current = mtu_current_;
        maximum = mtu_maximum_;
        hca = hca_;
    }
    if (hca->transport.quarantined || !hca->transport.ready() || !hca->transport.initialized) return false;
    Hca::MtuReadback read{};
    if (!hca->read_mtu(read)) return false;
    const bool ok = checking_target ? (read.maximum == original_maximum && mtu_readback_matches(read, maximum, target))
                                    : mtu_readback_matches(read, maximum, current);
    if (!ok) return false;
    Guard guard(this);
    if (!mtu_lease_locked(lease)) return false;
    if (checking_target) {
        if (mtu_stage_ != MtuStage::applied || bytes != mtu_target_ || !mtu_original_valid_ ||
            original_maximum != mtu_original_maximum_ || target != mtu_target_)
            return false;
    } else {
        if (mtu_stage_ != MtuStage::restored || bytes != mtu_current_ || mtu_restored_generation_ != settle_generation)
            return false;
    }
    mtu_claim_valid_ = true;
    mtu_claim_token_ = lease.token_;
    mtu_claim_binding_generation_ = lease.generation_;
    mtu_claim_settle_generation_ = settle_generation;
    mtu_claim_bytes_ = uint16_t(bytes);
    mtu_claim_readback_ = read;
    if (checking_target) mtu_target_readback_ = read;
    return true;
}
AppleProvider::MtuRollbackResult AppleProvider::rollback_mtu(const MtuLease &lease, const MtuWriteAuthority &authority,
                                                             uint64_t generation) {
    if (!command_lock_ || !lock_) return MtuRollbackResult::stale;
    CommandGuard command(this);
    Hca *hca = nullptr;
    uint16_t original_maximum = 0, original_admin = 0, original_vport = 0;
    {
        Guard guard(this);
        if (!mtu_lease_control_locked(lease)) return MtuRollbackResult::stale;
        if (generation == UINT64_MAX || generation < mtu_generation_) return MtuRollbackResult::stale;
        if (mtu_stage_ == MtuStage::restored) return MtuRollbackResult::stale;
        if (mtu_stage_ == MtuStage::faulted || (mtu_attempted_ && !mtu_hw_touched_ && !mtu_original_valid_)) {
            // Apply sampled original hardware and failed or contradicted the
            // committed baseline before any write. Cancellation must not make
            // that port active again.
            mtu_stage_ = MtuStage::faulted;
            mtu_clear_claim_locked();
            return hca_->transport.quarantined ? MtuRollbackResult::quarantined : MtuRollbackResult::fenced;
        }
        if (!mtu_hw_touched_) {
            // With no engine retirement this is a simple cancellation. A
            // caller that retired queues must retain exclusion across the
            // reconstruction even when it did not reach the hardware write.
            if (mtu_stage_ != MtuStage::reserved || mtu_attempted_ || mtu_original_valid_ || mtu_claim_valid_)
                return MtuRollbackResult::stale;
            if (authority.engine == MtuEngineRetirement::complete) {
                if (generation <= mtu_generation_ || !mtu_authority_locked(lease, authority))
                    return MtuRollbackResult::unauthorized;
                mtu_stage_ = MtuStage::restored;
                mtu_restored_generation_ = generation;
                return MtuRollbackResult::restored;
            }
            if (generation != mtu_generation_) return MtuRollbackResult::stale;
            mtu_generation_ = generation;
            mtu_target_ = 0;
            mtu_stage_ = MtuStage::none;
            mtu_restored_generation_ = 0;
            mtu_attempted_ = false;
            mtu_hw_touched_ = false;
            mtu_original_valid_ = false;
            mtu_original_maximum_ = 0;
            mtu_original_admin_ = 0;
            mtu_original_oper_ = 0;
            mtu_original_vport_ = 0;
            mtu_target_readback_ = {};
            mtu_clear_claim_locked();
            return MtuRollbackResult::released;
        }
        if (!mtu_authority_locked(lease, authority)) return MtuRollbackResult::unauthorized;
        if (!mtu_original_valid_) return MtuRollbackResult::restore_failed;
        if (generation <= mtu_generation_) return MtuRollbackResult::stale;
        // Authorized rollback abandons target publication eligibility before
        // any firmware call, including when quarantine prevents restoration.
        mtu_clear_claim_locked();
        mtu_restored_generation_ = 0;
        if (hca_->transport.quarantined) return MtuRollbackResult::quarantined;
        if (!hca_->transport.ready() || !hca_->transport.initialized) return MtuRollbackResult::unavailable;
        original_maximum = mtu_original_maximum_;
        original_admin = mtu_original_admin_;
        original_vport = mtu_original_vport_;
        // Never let a failed or partial restoration be promoted by settle.
        mtu_stage_ = MtuStage::staging;
        hca = hca_;
    }
    auto usable = [&]() {
        return hca->transport.ready() && hca->transport.initialized && !hca->transport.quarantined;
    };
    bool admin_ok = false, vport_ok = false, read_ok = false;
    // Restore both independent hardware values. Do not short-circuit the
    // second write on the first failure. Revocation or quarantine stops both.
    if (usable() && authority.guard.current()) admin_ok = hca->write_mtu_admin(original_admin);
    if (usable() && authority.guard.current()) vport_ok = hca->write_mtu_vport(original_vport);
    Hca::MtuReadback restored{};
    if (usable() && authority.guard.current()) read_ok = hca->read_mtu(restored);
    const bool quarantined = hca->transport.quarantined;
    Guard guard(this);
    if (!mtu_lease_control_locked(lease))
        return quarantined ? MtuRollbackResult::quarantined : MtuRollbackResult::stale;
    const bool exact = admin_ok && vport_ok && read_ok && restored.maximum == mtu_original_maximum_ &&
                       restored.admin == mtu_original_admin_ && restored.vport == mtu_original_vport_ &&
                       restored.oper >= mtu_original_admin_ && restored.oper <= mtu_original_maximum_ &&
                       mtu_original_oper_ >= mtu_original_admin_ && mtu_original_oper_ <= mtu_original_maximum_ &&
                       restored.maximum == original_maximum &&
                       mtu_readback_matches(restored, mtu_maximum_, mtu_current_);
    if (exact && !quarantined) {
        // Verified restoration remains fenced and creates no settlement claim.
        // After the caller rebuilds the old engine, a fresh final verify_mtu
        // at the exact restored generation is required before old settlement.
        mtu_stage_ = MtuStage::restored;
        mtu_restored_generation_ = generation;
        mtu_target_readback_ = {};
        mtu_clear_claim_locked();
        return MtuRollbackResult::restored;
    }
    return quarantined ? MtuRollbackResult::quarantined : MtuRollbackResult::restore_failed;
}
bool AppleProvider::settle_mtu(const MtuLease &lease, uint32_t bytes, uint64_t generation, const MtuGuard &admission) {
    if (!command_lock_ || !lock_) return false;
    CommandGuard command(this);
    Guard guard(this);
    if (!mtu_lease_control_locked(lease)) return false;
    // A stale foreign lease cannot touch the active claim. For the matching
    // active lease, failed readiness/binding invalidates prepublication
    // evidence and retains the fence; settlement remains command-free.
    if (!mtu_lease_locked(lease) || !admission.current()) {
        mtu_clear_claim_locked();
        return false;
    }
    const bool claim_exact =
        mtu_claim_valid_ && mtu_claim_token_ == lease.token_ && mtu_claim_binding_generation_ == lease.generation_ &&
        mtu_claim_binding_generation_ == mtu_generation_ && mtu_claim_settle_generation_ == generation &&
        generation != UINT64_MAX && generation > mtu_generation_ && bytes == mtu_claim_bytes_;
    if (!claim_exact) {
        // Exact final claim is required; a failed settlement invalidates it.
        mtu_clear_claim_locked();
        return false;
    }
    const Hca::MtuReadback verified = mtu_claim_readback_;
    bool ok = false;
    if (mtu_stage_ == MtuStage::applied) {
        if (bytes == mtu_target_ && mtu_original_valid_ && mtu_original_maximum_ == uint32_t(mtu_maximum_) + 22 &&
            verified.maximum == mtu_original_maximum_ && bytes >= 1280 && bytes <= 9000 &&
            mtu_readback_matches(verified, mtu_maximum_, uint16_t(bytes)) &&
            hca_->commit_mtu(uint16_t(bytes), verified)) {
            mtu_generation_ = generation;
            mtu_current_ = uint16_t(bytes);
            mtu_target_ = 0;
            mtu_stage_ = MtuStage::none;
            mtu_restored_generation_ = 0;
            mtu_attempted_ = false;
            mtu_hw_touched_ = false;
            mtu_original_valid_ = false;
            mtu_original_maximum_ = 0;
            mtu_original_admin_ = 0;
            mtu_original_oper_ = 0;
            mtu_original_vport_ = 0;
            mtu_target_readback_ = {};
            mtu_clear_claim_locked();
            ok = true;
        }
    } else if (mtu_stage_ == MtuStage::restored) {
        if (bytes == mtu_current_ && mtu_restored_generation_ == generation && bytes >= 1280 && bytes <= 9000 &&
            mtu_readback_matches(verified, mtu_maximum_, uint16_t(bytes)) &&
            hca_->commit_mtu(uint16_t(bytes), verified)) {
            mtu_generation_ = generation;
            mtu_current_ = uint16_t(bytes);
            mtu_target_ = 0;
            mtu_stage_ = MtuStage::none;
            mtu_restored_generation_ = 0;
            mtu_attempted_ = false;
            mtu_hw_touched_ = false;
            mtu_original_valid_ = false;
            mtu_original_maximum_ = 0;
            mtu_original_admin_ = 0;
            mtu_original_oper_ = 0;
            mtu_original_vport_ = 0;
            mtu_target_readback_ = {};
            mtu_clear_claim_locked();
            ok = true;
        }
    }
    if (!ok) mtu_clear_claim_locked();
    return ok;
}
bool AppleProvider::install_default_gid() {
    if (!device_ || !network_) return false;
    ib_cache_gid_set_default_gid(device_, 1, network_, uint64_t(1) << 2, 0);
    Guard guard(this);
    gid_wanted_ = gid_live_;
    return gid_live_;
}
bool AppleProvider::gid_in_use_locked(unsigned index) const {
    // The path, and so its source entry, is in the adapter from RTR on.
    for (const QP *qp = qps_; qp; qp = qp->next)
        if (qp->hardware.state >= 2 && qp->connection.source_index == index) return true;
    return false;
}
void AppleProvider::release_gid_locked(unsigned index) {
    if (index >= gid_slots || !gid_table_[index].retained || gid_in_use_locked(index)) return;
    // A refused command leaves the flag set; the next add overwrites the entry.
    if (hca_->transport.detached() || (index ? hca_->source_gid_entry(index, nullptr, false) : hca_->source_gid(false)))
        gid_table_[index] = GidSlot{};
}
bool AppleProvider::restore_default_gid() {
    {
        Guard guard(this);
        if (!gid_wanted_ || gid_live_ || !device_ || !network_ || !ready() || gid_in_use_locked(0)) return false;
        if (mtu_target_ || address_changing_ || aggregate_ == Aggregate::withdrawn) return false;
    }
    // Nothing happens here if the family still holds the old entry.
    ib_cache_gid_set_default_gid(device_, 1, network_, uint64_t(1) << 2, 0);
    Guard guard(this);
    return gid_live_;
}
void AppleProvider::remove_default_gid() {
    if (lock_) {
        Guard guard(this);
        gid_wanted_ = false;
    }
    if (device_ && network_) ib_cache_gid_set_default_gid(device_, 1, network_, uint64_t(1) << 2, 1);
}
// Caller holds the state lock. Without link the rate is forgotten; with
// link, a media reading (also one firmware refused, all zero) replaces it.
// This firmware leaves the data-rate field empty; the rate is then the one
// the operational mode names.
void AppleProvider::port_rate_locked(bool link, const Hca::PortMedia *media) {
    if (!link) {
        port_rate_mbps_ = 0;
        return;
    }
    if (!media) return;
    port_rate_mbps_ =
        media->rate_100mbps ? uint32_t(media->rate_100mbps) * 100u : uint32_t(managed_media(*media).speed / 1000000ull);
}
bool AppleProvider::sample_port(bool &active) {
    active = false;
    // Command -> state is the sole nested order. Keep command ownership until
    // publishing this sample so another sampler cannot publish out of order.
    CommandGuard command(this);
    Hca *hca = nullptr;
    {
        Guard guard(this);
        if (!ready()) return true;
        hca = hca_;
    }
    bool raw = false;
    const bool failed = !hca->port_active(raw);
    Guard guard(this);
    if (failed) {
        port_valid_ = false;
        port_active_ = false;
        return false;
    }
    if (!ready()) return true;
    port_active_ = port_up_locked(raw);
    port_valid_ = true;
    port_rate_locked(raw, nullptr);
    active = port_active_ && rdma_attached_locked();
    return true;
}
bool AppleProvider::probe_ethernet(Hca::EthernetCaps &caps, cx5_command_result &result) {
    // Same order as every other command: command lock first, provider state
    // second, and no provider lock held while the firmware command runs.
    CommandGuard command(this);
    Hca *hca = nullptr;
    {
        Guard guard(this);
        if (!ready()) return false;
        hca = hca_;
    }
    const bool ok = hca->query_ethernet_caps(caps);
    result = hca->transport.last; // still under CommandGuard
    return ok;
}

unsigned AppleProvider::ethernet_eq_drain(Hca::EthernetQueues &queues, bool &rx, bool &tx) {
    rx = tx = false;
    if (!hca_ || !eth_lock_ || !eth_admitted_) return 0;
    // Wait for the lock: a failed drain loses the interrupt's wakeup and the
    // CQ stays unarmed until the watchdog. Holders are bounded and never wait.
    IOLockLock(eth_lock_);
    // Re-check admission under the lock: a stop withdraws it before taking
    // this lock, so a drain that was already entered cannot read an EQ that
    // teardown is about to destroy.
    unsigned count = 0;
    if (eth_admitted_) {
        // Both event queues are drained under the one admission lock; a
        // completion on either queue wakes the same service pass.
        // The two shared event queues only: a channel's is taken by its own
        // thread, and two takers would each miss the other's events.
        for (unsigned index = 0; index < Hca::EthernetQueues::ethernet_eq_shared; ++index) {
            bool eq_rx = false, eq_tx = false;
            count += hca_->ethernet_eq_drain(queues, index, eq_rx, eq_tx);
            rx = rx || eq_rx;
            tx = tx || eq_tx;
        }
    }
    IOLockUnlock(eth_lock_);
    return count;
}

bool AppleProvider::ethernet_arm(Hca::EthernetQueues &queues, bool rx, bool tx) {
    if (!hca_ || !eth_lock_ || !eth_admitted_) return false;
    // Wait for the lock rather than try it. Every holder (the TX service's
    // batch, the RX poll, a stop's clear) keeps it for a bounded critical
    // section and never waits for another lock, so this wait is short; stop
    // drains its producers before taking the lock for exactly that reason. A failed arm is not harmless: the CQ
    // stays unarmed until the 50 ms watchdog, which stalls TCP (measured as
    // ~7 arm failures/s and a 3x receive throughput loss).
    IOLockLock(eth_lock_);
    // Stop withdraws admission before it takes this lock, so a caller that was
    // preempted on the way in must re-check here: arming a queue that stop or
    // teardown already released would ring a destroyed vector.
    if (!eth_admitted_) {
        IOLockUnlock(eth_lock_);
        return false;
    }
    const bool armed = hca_->ethernet_cq_arm(queues, rx, tx);
    IOLockUnlock(eth_lock_);
    return armed;
}

bool AppleProvider::ethernet_create(Hca::EthernetQueues &queues, bool rss, bool tss, bool lro,
                                    const cx5::EthernetLroFlow &lro_flow, bool lro_delivery, bool lro_general,
                                    bool lro_software, unsigned rx_count, unsigned tx_count, unsigned rx_workers) {
    CommandGuard command(this);
    Hca *hca = nullptr;
    {
        Guard guard(this);
        if (!ready()) return false;
        hca = hca_;
    }
    return hca->ethernet_create(queues, ethernet_vector_, ethernet_vector1_, rss, tss, lro, lro_flow, lro_delivery,
                                lro_general, lro_software, rx_count, tx_count, rx_workers);
}

bool AppleProvider::ethernet_destroy(Hca::EthernetQueues &queues) {
    CommandGuard command(this);
    Hca *hca = nullptr;
    {
        Guard guard(this);
        if (!ready()) return false;
        hca = hca_;
    }
    return hca->ethernet_destroy(queues);
}

bool AppleProvider::ethernet_teardown(Hca::EthernetQueues &queues) {
    CommandGuard command(this);
    Hca *hca = nullptr;
    {
        Guard guard(this);
        // Quiescing is expected here; disposal is not.
        if (!hca_ || !device_) return false;
        hca = hca_;
    }
    return hca->ethernet_destroy(queues);
}

bool AppleProvider::ethernet_steer(Hca::EthernetSteering &steering, const Hca::EthernetQueues &queues,
                                   cx5::EthernetSteeringScope scope) {
    CommandGuard command(this);
    Hca *hca = nullptr;
    {
        Guard guard(this);
        if (!ready()) return false;
        hca = hca_;
    }
    if (!hca->ethernet_steer(steering, queues, scope)) return false;
    // A rebuilt table has only the port's own rules; put the processes' back.
    bool promiscuous = false;
    {
        Guard guard(this);
        if (ready() && hca_ == hca) {
            user_flows_restore(steering);
            promiscuous = promiscuous_wanted_;
        }
    }
    // And the system's promiscuous entry, unless a process has taken it.
    if (promiscuous) (void)hca->ethernet_promiscuous(steering, true);
    return true;
}

bool AppleProvider::ethernet_unsteer(Hca::EthernetSteering &steering) {
    CommandGuard command(this);
    Hca *hca = nullptr;
    {
        Guard guard(this);
        if (!ready()) return false;
        hca = hca_;
    }
    return hca->ethernet_unsteer(steering);
}

bool AppleProvider::ethernet_unsteer_teardown(Hca::EthernetSteering &steering) {
    CommandGuard command(this);
    Hca *hca = nullptr;
    {
        Guard guard(this);
        if (!hca_ || !device_) return false;
        hca = hca_;
    }
    return hca->ethernet_unsteer(steering);
}

bool AppleProvider::ethernet_rx_start(Hca::EthernetQueues &queues, uint32_t run, uint32_t sequence, uint16_t bytes) {
    CommandGuard command(this);
    Hca *hca = nullptr;
    {
        Guard guard(this);
        if (!ready()) return false;
        hca = hca_;
    }
    return hca->ethernet_rx_start(queues, run, sequence, bytes);
}

bool AppleProvider::ethernet_rx_poll(Hca::EthernetQueues &queues, uint32_t run, uint32_t sequence, uint16_t bytes) {
    // Polling reads DMA and publishes consumers only; no firmware command.
    Guard guard(this);
    if (!ready()) return false;
    return hca_->ethernet_rx_poll(queues, run, sequence, bytes);
}

bool AppleProvider::ethernet_tx_start(Hca::EthernetQueues &queues, uint16_t bytes, uint32_t run, uint32_t sequence,
                                      uint32_t count, const uint8_t peer[6]) {
    CommandGuard command(this);
    Hca *hca = nullptr;
    {
        Guard guard(this);
        if (!ready()) return false;
        hca = hca_;
    }
    return hca->ethernet_tx_start(queues, bytes, run, sequence, count, peer);
}

bool AppleProvider::ethernet_tx_pump(Hca::EthernetQueues &queues) {
    Guard guard(this);
    if (!ready()) return false;
    return hca_->ethernet_tx_pump(queues);
}

bool AppleProvider::ethernet_tx_poll(Hca::EthernetQueues &queues) {
    Guard guard(this);
    if (!ready()) return false;
    return hca_->ethernet_tx_poll(queues);
}

bool AppleProvider::ethernet_ip_start(Hca::EthernetQueues &queues, uint16_t mtu) {
    CommandGuard command(this);
    Hca *hca = nullptr;
    {
        Guard guard(this);
        if (!ready()) return false;
        hca = hca_;
    }
    const bool started = hca->ethernet_ip_start(queues, mtu);
    hca->ethernet_tx_orphans_free();
    if (!started) return false;
    // Publish admission only after every queue, credit and MKey exists, and
    // only while the provider is not quiescing: quiesce() takes the same lock
    // before it invalidates completions, so either it sees no admission or
    // this sees its flag.
    bool admitted = false;
    {
        Guard guard(this);
        if (!quiescing_) {
            // The send service model of this engine, before anyone is let in.
            const bool lanes = ethernet_tx_lanes_requested() && hca->ethernet_uar_dedicated() && eth_fifo_lock_;
            if (eth_fifo_lock_) IOSimpleLockLock(eth_fifo_lock_);
            queues.tx_lanes = lanes;
            __atomic_store_n(&eth_tx_lanes_, lanes, __ATOMIC_RELEASE);
            __atomic_store_n(&eth_lane_deferred_flag_, false, __ATOMIC_RELEASE);
            if (eth_fifo_lock_) IOSimpleLockUnlock(eth_fifo_lock_);
            __atomic_add_fetch(&eth_epoch_, 1, __ATOMIC_RELAXED);
            eth_admitted_.set_ordered(true);
            admitted = true;
        }
    }
    if (!admitted) {
        (void)hca->ethernet_ip_stop(queues);
        return false;
    }
    return true;
}

bool AppleProvider::ethernet_lro_merge(Hca::EthernetQueues &queues, bool on) {
    CommandGuard command(this);
    Hca *hca = nullptr;
    {
        Guard guard(this);
        if (!ready()) return false;
        hca = hca_;
    }
    return hca->ethernet_lro_merge(queues, on);
}
bool AppleProvider::ethernet_out_of_buffer(Hca::EthernetQueues &queues, uint32_t &dropped) {
    CommandGuard command(this);
    Hca *hca = nullptr;
    {
        Guard guard(this);
        if (!ready()) return false;
        hca = hca_;
    }
    return hca->ethernet_out_of_buffer(queues, dropped);
}
// Stop the Ethernet transmit engine: close admission, wait for senders that
// were already inside, then stop the queues. False if a sender is still
// copying after half a second, in which case the caller keeps the queues.
bool AppleProvider::ethernet_ip_stop(Hca::EthernetQueues &queues) {
    // No firmware command: this only stops the software engine. Admission is
    // closed first so output() fails fast and the timer stops servicing, then
    // in-flight FIFO/ring access is drained. The later service acquisition is
    // bounded by one completion drain and at most eight posted frames.
    if (eth_fifo_lock_) {
        IOSimpleLockLock(eth_fifo_lock_);
        eth_admitted_.set_ordered(false);
        __atomic_add_fetch(&eth_epoch_, 1, __ATOMIC_RELAXED);
        IOSimpleLockUnlock(eth_fifo_lock_);
    } else {
        eth_admitted_.set_ordered(false);
        __atomic_add_fetch(&eth_epoch_, 1, __ATOMIC_RELAXED);
    }
    // A sender asleep for room finds the engine closed when it wakes.
    ethernet_tx_wake_all();
    if (!hca_ || !eth_lock_ || !eth_fifo_lock_) return false;
    // Wait out every producer that reserved before admission closed *before*
    // taking the data lock: it copies outside the lock and could otherwise
    // overwrite a slot a later generation reuses. No new reservation can start
    // now. Draining here keeps the lock hold short, which matters because
    // arming waits for it.
    for (unsigned attempt = 0; attempt < 500; ++attempt) {
        IOSimpleLockLock(eth_fifo_lock_);
        const bool idle = eth_tx_pins_.idle();
        IOSimpleLockUnlock(eth_fifo_lock_);
        if (idle) break;
        IOSleep(1);
    }
    // What the stack was told is sent should reach the wire: a run of
    // segments lost here costs TCP a recovery of one segment per delayed
    // acknowledgement. With no pin left and none to come, the queues are
    // this thread's: post what is staged and take completions until both are
    // empty, for at most ethernet_tx_flush_ms. A dead link or a card that is
    // gone ends the wait at that limit and the frames are discarded as before.
    if (__atomic_load_n(&eth_tx_lanes_, __ATOMIC_ACQUIRE)) {
        uint64_t flushed = 0;
        bool left = true;
        for (unsigned attempt = 0; left && attempt <= ethernet_tx_flush_ms; ++attempt) {
            IOSimpleLockLock(eth_fifo_lock_);
            const bool idle = eth_tx_pins_.idle();
            IOSimpleLockUnlock(eth_fifo_lock_);
            if (!idle || quiescing_ || !hca_->transport.ready()) break;
            left = false;
            EthernetTxPass pass;
            for (unsigned index = 0; index < queues.tx_count; ++index) {
                ethernet_tx_lane_run(queues, index, pass, false);
                Hca::TxQueue &t = queues.tx_at(index);
                IOSimpleLockLock(eth_txq_lock_[index]);
                const bool staged = t.ring.count() != 0;
                IOSimpleLockUnlock(eth_txq_lock_[index]);
                left = left || staged || t.posted_head != t.posted_tail;
            }
            flushed += pass.posted + pass.completed;
            if (left) IOSleep(1);
        }
        if (flushed) __atomic_fetch_add(&eth_stop_flushed_, flushed, __ATOMIC_RELAXED);
        if (left) __atomic_fetch_add(&eth_stop_flush_timeouts_, 1, __ATOMIC_RELAXED);
    }
    IOLockLock(eth_lock_);
    IOSimpleLockLock(eth_fifo_lock_);
    const bool idle = eth_tx_pins_.idle();
    const bool stopped = idle && hca_->ethernet_ip_stop(queues);
    if (stopped) {
        // No pin is left, so no queue has an owner: the next engine chooses
        // its own service model.
        queues.tx_lanes = false;
        __atomic_store_n(&eth_tx_lanes_, false, __ATOMIC_RELEASE);
    }
    IOSimpleLockUnlock(eth_fifo_lock_);
    // Packets the staging rings still held by reference, now that no
    // spinlock is held.
    hca_->ethernet_tx_orphans_free();
    IOLockUnlock(eth_lock_);
    // A producer that is still copying after half a second means uncertain
    // queue ownership; the caller must retain rather than guess.
    return stopped;
}

// One frame from the network stack to a send queue. Reserves a slot on the
// queue its flow hashes to, copies the frame in outside the lock, and
// publishes it only if the engine is still the one it started with.
// Returns 0, or an errno: ENETDOWN (stopped), EMSGSIZE (does not fit the
// MTU or the offload request does not fit the frame), ENOBUFS (queue full).
// `bytes` is what was queued.
int AppleProvider::ethernet_try_transmit(Hca::EthernetQueues &queues, const cx5::EthernetFrameSource &frame,
                                         uint16_t &bytes) {
    bytes = 0;
    if (!hca_ || !eth_fifo_lock_ || !frame.length) return ENETDOWN;
    // Pin the generation and the topology the frame is hashed against before
    // reading its prefix. A stop/recreate (even with identical counts) bumps
    // the epoch, and the reservation below must observe the same values.
    uint64_t epoch = 0;
    unsigned queues_live = 0;
    uint16_t mtu = 0;
    bool tss = false;
    uint32_t maximum = 0;
    bool lanes = false;
    // Under a pin, not the port's lock: a stop waits for the pin before it
    // changes any of these, and a start writes them before it admits.
    const unsigned shard = cx5::PinShards::here();
    eth_tx_pins_.raise(shard);
    if (!eth_admitted_.ordered()) {
        eth_tx_pins_.lower(shard);
        return ENETDOWN;
    }
    epoch = __atomic_load_n(&eth_epoch_, __ATOMIC_SEQ_CST);
    // Constant for this admission generation, which every later step
    // revalidates by its epoch.
    lanes = __atomic_load_n(&eth_tx_lanes_, __ATOMIC_RELAXED);
    queues_live = queues.tx_count;
    mtu = queues.ip_mtu;
    tss = queues.tss;
    const uint32_t limit = cx5::ethernet_ip_max_frame(mtu);
    // A segmented send is one superpacket, not one port-MTU frame.
    maximum = (frame.metadata.flags & cx5::ethernet_tx_lso) ? cx5::ethernet_superpacket_limit : limit;
    eth_tx_pins_.lower(shard);
    // A frame the system's VLAN interface tagged is a tag longer, and only that one.
    if (frame.length > maximum) {
        if (!cx5::ethernet_frame_vlan_fits(frame, maximum)) return EMSGSIZE;
        maximum += cx5::ethernet_vlan_tag_bytes;
    }
    // The flow hash depends only on the frame, but the queue it selects is
    // pinned to the admission generation captured above.
    uint32_t hash = 0;
    bool hashed = false;
    if (tss && frame.read) {
        uint8_t header[128]{};
        const uint32_t want = frame.length < sizeof header ? frame.length : sizeof header;
        const size_t got = frame.read(frame.context, 0, header, want);
        // A short/invalid prefix cannot describe the flow. Refuse it instead
        // of hashing a partial tuple and pinning a valid flow to SQ0.
        if (got != want) return EMSGSIZE;
        hash = cx5::ethernet_flow_hash(header, uint16_t(got), frame.length);
        hashed = true;
    }
    uint32_t index = 0;
    unsigned txq = 0;
    if (queues_live > 1 && hashed && hash) txq = unsigned(hash % queues_live);
    // Constant for the admission generation, like the count above.
    if (queues_live > 1 && hashed && hash && queues.spare0 && queues.channel_tx && queues.rx_workers > 1) {
        const unsigned spared = Hca::EthernetQueues::spared_queue(hash, queues_live, queues.rx_workers);
        if (spared && spared < queues_live) txq = spared;
    } else if (queues_live > 1 && hashed && hash && __atomic_load_n(&eth_tx_flow_spread_, __ATOMIC_ACQUIRE))
        txq = ethernet_tx_flow_queue(hash, queues_live, epoch);
    if (lanes && __atomic_load_n(&eth_tx_single_copy_, __ATOMIC_ACQUIRE) && ethernet_tx_pin(&epoch)) {
        const int taken = ethernet_tx_post_single(queues, txq, frame, limit, maximum, bytes);
        ethernet_tx_unpin();
        if (taken >= 0) return taken;
    }
    // A large send that found its queue taken is staged. Where it can say
    // where its payload lies, what is staged is that and the packet, not a
    // copy: the queue's owner posts it as the sender would have.
    cx5::EthernetTxReference ref;
    struct Held {
        Hca *hca;
        bool armed;
        uint8_t generation;
        ~Held() {
            if (armed) hca->ethernet_tx_unhold(generation, Hca::held_unpublished);
        }
    } held{hca_, false, 0};
    const bool wants_reference = lanes && (frame.metadata.flags & cx5::ethernet_tx_lso) && frame.pieces && frame.keep &&
                                 frame.cookie && frame.read && queues.tx_direct_key &&
                                 __atomic_load_n(&eth_tx_no_copy_, __ATOMIC_RELAXED);
    // Why a send that could have been staged by reference was not: 0 too
    // long, 1 no pin, 2 headers unread, 3 request not describable, 4 over
    // the MTU, 5 one segment or headers that do not fit, 6 no addresses, 7 too many pieces.
    unsigned why = 0;
    if (wants_reference && frame.length <= cx5::ethernet_superpacket_limit && frame.length <= maximum) {
        why = 1;
        if (ethernet_tx_pin(&epoch)) {
            // The addresses are looked up and the hold counted inside one
            // pinned section, as a direct post does.
            const uint16_t have = uint16_t(frame.length < sizeof ref.headers ? frame.length : sizeof ref.headers);
            cx5::EthernetTxMetadata metadata = frame.metadata;
            uint16_t blocks = 0, header = 0;
            uint32_t payload = 0;
            if (frame.read(frame.context, 0, ref.headers, have) != have) {
                why = 2;
            } else if (!cx5::ethernet_tx_metadata_prepare(ref.headers, uint16_t(frame.length), metadata)) {
                why = 3;
            } else if (!cx5::ethernet_lso_within_mtu(
                           metadata, uint16_t(frame.length),
                           limit + (metadata.l2 > cx5::ethernet_l2_header_bytes ? cx5::ethernet_vlan_tag_bytes : 0))) {
                why = 4;
            } else if (!cx5::ethernet_lso_gather_shape(metadata, ref.headers, have, uint16_t(frame.length), 1, blocks,
                                                       header, payload)) {
                why = 5;
            } else {
                const size_t count =
                    frame.pieces(frame.context, header, payload, ref.pieces, cx5::ethernet_gather_pieces_now);
                if (!count) {
                    why = 6;
                } else if (!cx5::ethernet_lso_gather_shape(metadata, ref.headers, have, uint16_t(frame.length),
                                                           unsigned(count), blocks, header, payload)) {
                    why = 7;
                } else {
                    ref.cookie = frame.cookie;
                    ref.metadata = metadata;
                    ref.bytes = uint16_t(frame.length);
                    ref.headers_bytes = have;
                    ref.count = uint8_t(count);
                    ref.generation = hca_->ethernet_tx_hold(Hca::held_staged);
                    held.armed = true;
                    held.generation = ref.generation;
                }
            }
            ethernet_tx_unpin();
        }
    }
    const bool by_reference = held.armed;
    if (wants_reference && !by_reference) {
        // 5 is, in practice, a frame marked for segmentation whose payload
        // is one segment or less: an ordinary frame, not a large send.
        if (why != 5) __atomic_fetch_add(&eth_no_copy_staged_, 1, __ATOMIC_RELAXED);
#if REALMLX5_DEBUG
        __atomic_fetch_add(&eth_no_copy_staged_why_[why & 7], 1, __ATOMIC_RELAXED);
#endif
    }
    const uint32_t stage_bytes = by_reference ? uint32_t(sizeof ref) : frame.length;
    Hca::TxQueue *queue = nullptr;
    bool live = false, reserved = false;
    cx5::EthernetTxQueue::ReserveResult reserve_result = cx5::EthernetTxQueue::ReserveResult::inconsistent;
    const uint32_t wait_us = ethernet_tx_wait();
    const uint32_t poll_us = lanes ? __atomic_load_n(&eth_tx_poll_us_, __ATOMIC_ACQUIRE) : 0;
    uint32_t polled_us = 0;
    bool pressed = false, waited = false;
    for (unsigned attempt = 0; attempt < 3; ++attempt) {
        IOSimpleLockLock(eth_fifo_lock_);
        // Revalidate the exact generation and topology on every attempt.
        if (!eth_admitted_ || __atomic_load_n(&eth_epoch_, __ATOMIC_RELAXED) != epoch || !queues_live ||
            queues.tx_count != queues_live || queues.ip_mtu != mtu || queues.tss != tss) {
            IOSimpleLockUnlock(eth_fifo_lock_);
            return ENETDOWN;
        }
        Hca::TxQueue &lane = queues.tx_at(txq);
        live = __atomic_load_n(&lane.live, __ATOMIC_RELAXED) && !__atomic_load_n(&lane.fault, __ATOMIC_RELAXED);
        if (live) {
            IOSimpleLockLock(eth_txq_lock_[txq]);
            reserve_result = lane.ring.reserve_exact(index, stage_bytes);
            IOSimpleLockUnlock(eth_txq_lock_[txq]);
            reserved = reserve_result == cx5::EthernetTxQueue::ReserveResult::ok;
        }
        if (reserved) {
            eth_tx_pins_.raise(shard);
            queue = &lane;
            // Recovered means the second reservation succeeded; a later copy
            // or publication failure does not undo that observation.
            if (attempt) __atomic_fetch_add(&eth_pressure_recovered_, 1, __ATOMIC_RELAXED);
        }
        IOSimpleLockUnlock(eth_fifo_lock_);
        if (!live) return ENETDOWN;
        if (reserved) break;
        const bool genuine_full = reserve_result == cx5::EthernetTxQueue::ReserveResult::descriptor_full ||
                                  reserve_result == cx5::EthernetTxQueue::ReserveResult::super_full;
        if (!pressed && genuine_full) {
            pressed = true;
            __atomic_fetch_add(&eth_pressure_attempts_, 1, __ATOMIC_RELAXED);
            if (lanes) {
                // Only this frame's queue: its completions, then its posts.
                if (ethernet_tx_pin(&epoch)) {
                    EthernetTxPass pass;
                    ethernet_tx_lane_run(queues, txq, pass, true);
                    ethernet_tx_unpin();
                    if (pass.posted) ethernet_tx_wake(txq);
                }
            } else {
                (void)ethernet_tx_service(queues, nullptr, &epoch);
            }
            continue;
        }
        // Still no room after taking what had completed: the queue is as
        // full as the card lets it be. Tell the sender to stop the only way
        // a pushed interface allows, by not returning yet.
        if (genuine_full && polled_us < poll_us) {
            if (!polled_us) __atomic_fetch_add(&eth_poll_stays_, 1, __ATOMIC_RELAXED);
            __atomic_fetch_add(&eth_poll_passes_, 1, __ATOMIC_RELAXED);
            IODelay(ethernet_tx_poll_step_us);
            polled_us += ethernet_tx_poll_step_us;
            if (ethernet_tx_pin(&epoch)) {
                EthernetTxPass pass;
                ethernet_tx_lane_run(queues, txq, pass, true);
                ethernet_tx_unpin();
                if (pass.posted) ethernet_tx_wake(txq);
            }
            // Not one of the three tries.
            --attempt;
            continue;
        }
        if (!waited && genuine_full && wait_us) {
            waited = true;
            if (ethernet_tx_wait_room(queues, txq, epoch, stage_bytes, wait_us)) continue;
        }
        break;
    }
    if (!reserved) {
        if (reserve_result == cx5::EthernetTxQueue::ReserveResult::descriptor_full)
            __atomic_fetch_add(&eth_full_descriptors_, 1, __ATOMIC_RELAXED);
        else if (reserve_result == cx5::EthernetTxQueue::ReserveResult::super_full)
            __atomic_fetch_add(&eth_full_super_, 1, __ATOMIC_RELAXED);
        else
            __atomic_fetch_add(&eth_full_other_, 1, __ATOMIC_RELAXED);
        return ENOBUFS;
    }
    uint16_t length = 0;
    // The pointer was captured under the FIFO lock and the in-flight count
    // pins the backing object: stop drains reservations before releasing it.
    uint8_t *slot = queue->ring.slot(index);
    const uint32_t capacity = queue->ring.slot_capacity(index);
    cx5::EthernetFrameResult flattened = cx5::EthernetFrameResult::ok;
    if (by_reference) {
        if (slot && capacity >= sizeof ref) {
            memcpy(slot, &ref, sizeof ref);
            length = uint16_t(sizeof ref);
        } else {
            flattened = cx5::EthernetFrameResult::long_frame;
        }
    } else {
        flattened = frame.length > cx5::ethernet_max_wire_frame
                        ? cx5::ethernet_flatten_superpacket(slot, capacity, frame, length)
                        : cx5::ethernet_flatten_frame(slot, capacity, frame, length);
    }
    // The stack only sets these flags because the interface advertised the
    // matching offload, so it expects the checksum to be finished before the
    // frame reaches the wire. Describe the request against the bytes we just
    // copied: a request that does not fit the frame is refused here, while the
    // slot is still ours, instead of being posted with a checksum the stack
    // believes is final. Nothing is published for a refused request.
    cx5::EthernetTxMetadata metadata = frame.metadata;
    const bool asked = metadata.invalid || metadata.flags || metadata.mss || metadata.family || metadata.protocol;
    bool describable = true;
    if (by_reference) {
        // Described already, against the frame's own headers; the slot is
        // marked as holding a reference and nothing else.
        __atomic_fetch_add(&eth_offload_requested_, 1, __ATOMIC_RELAXED);
        metadata = cx5::EthernetTxMetadata{};
        metadata.flags = cx5::ethernet_tx_by_reference;
    } else if (asked) {
        __atomic_fetch_add(&eth_offload_requested_, 1, __ATOMIC_RELAXED);
        describable =
            flattened == cx5::EthernetFrameResult::ok && cx5::ethernet_tx_metadata_prepare(slot, length, metadata);
        if (describable && (metadata.flags & cx5::ethernet_tx_lso)) {
            // Each segment of a tagged send is a tag longer on the wire.
            describable = cx5::ethernet_lso_within_mtu(
                metadata, length,
                limit + (metadata.l2 > cx5::ethernet_l2_header_bytes ? cx5::ethernet_vlan_tag_bytes : 0));
        }
    }
    IOSimpleLockLock(eth_fifo_lock_);
    // Linearize with admission close and the queue's health. The copy ran
    // before this lock; if any generation/topology/health state changed, the
    // reservation is cancelled and the frame is not published or counted.
    live = eth_admitted_ && __atomic_load_n(&eth_epoch_, __ATOMIC_RELAXED) == epoch && queues.tx_count == queues_live &&
           queues.ip_mtu == mtu && queues.tss == tss && __atomic_load_n(&queue->live, __ATOMIC_RELAXED) &&
           !__atomic_load_n(&queue->fault, __ATOMIC_RELAXED);
    // The queue's ring under the queue's own lock: its owner takes staged
    // frames from it without the port's lock.
    IOSimpleLockLock(eth_txq_lock_[txq]);
    const bool published = live && flattened == cx5::EthernetFrameResult::ok && length <= maximum && describable &&
                           queue->ring.publish(index, length, metadata);
    // A failed read, a withdrawn admission or a stop that cleared the FIFO
    // resolves the reservation as discarded, so it never leaves a hole ahead
    // of the other frames. The in-flight pin is released only after cancel.
    if (!published) queue->ring.cancel(index);
    IOSimpleLockUnlock(eth_txq_lock_[txq]);
    // With lanes the reservation's pin is kept for the service pass below.
    const bool pinned = published && lanes;
    if (!pinned) eth_tx_pins_.lower();
    if (!published && asked) __atomic_fetch_add(&eth_offload_refused_, 1, __ATOMIC_RELAXED);
    IOSimpleLockUnlock(eth_fifo_lock_);
    if (!published) return live ? EMSGSIZE : ENETDOWN;
    if (by_reference) {
        // The ring has the packet now; its owner or a stop releases it.
        held.armed = false;
        frame.keep(frame.context);
        __atomic_fetch_add(&eth_no_copy_referenced_, 1, __ATOMIC_RELAXED);
    }
    bytes = by_reference ? uint16_t(frame.length) : length;
    __atomic_fetch_add(&eth_enqueued_, 1, __ATOMIC_RELAXED);
    if (pinned) {
        // Post from the sending thread, as far as this queue has room: take
        // its completions, then move what is staged (this frame last) to the
        // card. Another owner of the queue does the same for this frame.
        // Or leave it to the queue's own thread, where there is one that
        // took it. The pin is held across the call.
        if (eth_tx_handoff_ && eth_tx_handoff_(eth_tx_handoff_context_, txq)) {
            ethernet_tx_unpin();
            return 0;
        }
        EthernetTxPass pass;
        ethernet_tx_lane_run(queues, txq, pass, true);
        ethernet_tx_unpin();
        if (pass.posted) ethernet_tx_wake(txq);
        if (pass.deferred) __atomic_store_n(&eth_lane_deferred_flag_, true, __ATOMIC_RELEASE);
        return 0;
    }
    // Opportunistic kick. If the verbs lock is busy the frame stays queued and
    // the next 1 ms tick sends it; it is never discarded for contention.
    (void)ethernet_tx_service(queues);
    return 0;
}

// The send queue of a flow, by its hash. A flow seen for the first time, or
// again after a pause, takes the next queue in turn; while it sends it keeps
// that queue. Two flows whose hashes meet in the table share by the plain
// hash, as every flow did before.
unsigned AppleProvider::ethernet_tx_flow_queue(uint32_t hash, unsigned queues_live, uint64_t epoch) {
    if (queues_live < 2 || queues_live > 255) return queues_live ? hash % queues_live : 0;
    uint64_t &slot = eth_tx_flow_[hash & (eth_tx_flows - 1)];
    // About two thirds of a second a step on this hardware's 24 MHz clock.
    const uint32_t now = uint32_t(mach_absolute_time() >> 24) & 0xffffff;
    const uint16_t tag = uint16_t(hash >> 16);
    uint64_t entry = __atomic_load_n(&slot, __ATOMIC_ACQUIRE);
    for (;;) {
        const unsigned queue = unsigned((entry >> 8) & 0xff);
        const bool valid = (entry & 0xff) == 1 && uint8_t(entry >> 16) == uint8_t(epoch) && queue < queues_live;
        const uint32_t stamp = uint32_t(entry >> 40);
        if (valid && uint16_t(entry >> 24) == tag) {
            // Written once a step, not once a frame.
            if (stamp != now) {
                const uint64_t fresh = (entry & 0xffffffffffull) | (uint64_t(now) << 40);
                (void)__atomic_compare_exchange_n(&slot, &entry, fresh, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
            }
            return queue;
        }
        if (valid && ((now - stamp) & 0xffffff) < 2) {
            __atomic_fetch_add(&eth_tx_flow_shared_, 1, __ATOMIC_RELAXED);
            return hash % queues_live;
        }
        const unsigned next = __atomic_fetch_add(&eth_tx_flow_next_, 1, __ATOMIC_RELAXED) % queues_live;
        const uint64_t fresh = (uint64_t(now) << 40) | (uint64_t(tag) << 24) | (uint64_t(uint8_t(epoch)) << 16) |
                               (uint64_t(next) << 8) | 1;
        if (__atomic_compare_exchange_n(&slot, &entry, fresh, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            __atomic_fetch_add(&eth_tx_flow_given_, 1, __ATOMIC_RELAXED);
            return next;
        }
    }
}

// One frame from the stack's buffers into the card's and onto the wire, by a
// sender holding a pin. Only when the queue is this thread's to service,
// nothing is staged or being staged on it (so no earlier frame is passed)
// and the card has room; otherwise -1 and the caller stages the frame.
int AppleProvider::ethernet_tx_post_single(Hca::EthernetQueues &queues, unsigned index,
                                           const cx5::EthernetFrameSource &frame, uint32_t limit, uint32_t maximum,
                                           uint16_t &bytes) {
    if (index >= queues.tx_count || quiescing_ || !hca_->transport.ready()) return -1;
    Hca::TxQueue &t = queues.tx_at(index);
    uint8_t expected = 0;
    if (!__atomic_compare_exchange_n(&t.busy, &expected, uint8_t(1), false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))
        return -1;
    int result = -1;
    uint32_t completed = 0, drained = 0;
    // What completed sends held is released after the queue is let go:
    // freeing a packet is long next to a post, and others want the queue.
    void *freed[Hca::TxQueue::slots];
    unsigned freed_count = 0;
    (void)hca_->ethernet_tx_poll_lane(queues, index, &completed, freed, &freed_count);
    // What is staged goes first, in order; then this frame can follow it
    // with one copy, if nobody is in the middle of staging another.
    bool blocked = false;
    drained = ethernet_tx_lane_post_staged(queues, index, blocked);
    IOSimpleLockLock(eth_txq_lock_[index]);
    const bool clear = __atomic_load_n(&t.live, __ATOMIC_RELAXED) && !__atomic_load_n(&t.fault, __ATOMIC_RELAXED) &&
                       !t.ring.reserved() && t.posted_head - t.posted_tail < Hca::EthernetQueues::tx_slots;
    IOSimpleLockUnlock(eth_txq_lock_[index]);
    uint8_t *slot = clear ? hca_->ethernet_ip_tx_buffer_lane(queues, index) : nullptr;
    const bool super = frame.length > cx5::ethernet_max_wire_frame;
    const uint32_t capacity = super ? cx5::ethernet_superpacket_limit : cx5::ethernet_frame_limit;
    if (clear && (frame.metadata.flags & cx5::ethernet_tx_lso) && frame.pieces && frame.keep && frame.cookie &&
        frame.read && frame.length <= capacity && frame.length <= maximum && queues.tx_direct_key &&
        __atomic_load_n(&eth_tx_no_copy_, __ATOMIC_RELAXED)) {
        // The card reads the payload where the stack left it. Whatever
        // stops that here leaves the frame untouched for the copy below.
        uint8_t headers[cx5::ethernet_gather_header_bytes];
        const uint16_t have = uint16_t(frame.length < sizeof headers ? frame.length : sizeof headers);
        cx5::EthernetTxMetadata metadata = frame.metadata;
        cx5::EthernetTxPiece pieces[cx5::ethernet_gather_pieces];
        uint16_t blocks = 0, header = 0;
        uint32_t payload = 0;
        if (frame.read(frame.context, 0, headers, have) == have &&
            cx5::ethernet_tx_metadata_prepare(headers, uint16_t(frame.length), metadata) &&
            cx5::ethernet_lso_within_mtu(
                metadata, uint16_t(frame.length),
                limit + (metadata.l2 > cx5::ethernet_l2_header_bytes ? cx5::ethernet_vlan_tag_bytes : 0)) &&
            cx5::ethernet_lso_gather_shape(metadata, headers, have, uint16_t(frame.length), 1, blocks, header,
                                           payload)) {
            const size_t count = frame.pieces(frame.context, header, payload, pieces, cx5::ethernet_gather_pieces_now);
            if (!count) {
                __atomic_fetch_add(&eth_no_copy_unplaced_, 1, __ATOMIC_RELAXED);
            } else if (hca_->ethernet_ip_tx_post_gather_lane(queues, index, uint16_t(frame.length), metadata, headers,
                                                             have, pieces, unsigned(count), frame.cookie)) {
                frame.keep(frame.context);
                bytes = uint16_t(frame.length);
                result = 0;
                __atomic_fetch_add(&eth_offload_requested_, 1, __ATOMIC_RELAXED);
                __atomic_fetch_add(&eth_enqueued_, 1, __ATOMIC_RELAXED);
                __atomic_fetch_add(&eth_direct_posts_, 1, __ATOMIC_RELAXED);
                __atomic_fetch_add(&eth_no_copy_posts_, 1, __ATOMIC_RELAXED);
            } else {
                __atomic_fetch_add(&eth_no_copy_refused_, 1, __ATOMIC_RELAXED);
            }
        }
    }
    const bool still =
        result < 0 && __atomic_load_n(&t.live, __ATOMIC_RELAXED) && !__atomic_load_n(&t.fault, __ATOMIC_RELAXED);
    if (still && slot && capacity <= Hca::EthernetQueues::tx_stride) {
        // A frame that reaches the queue from here on is staged behind this
        // one: its sender cannot post while this thread has the queue.
        uint16_t length = 0;
        const cx5::EthernetFrameResult flattened =
            super ? cx5::ethernet_flatten_superpacket(slot, capacity, frame, length)
                  : cx5::ethernet_flatten_frame(slot, capacity, frame, length);
        cx5::EthernetTxMetadata metadata = frame.metadata;
        const bool asked = metadata.invalid || metadata.flags || metadata.mss || metadata.family || metadata.protocol;
        bool describable = true;
        if (asked) {
            __atomic_fetch_add(&eth_offload_requested_, 1, __ATOMIC_RELAXED);
            describable =
                flattened == cx5::EthernetFrameResult::ok && cx5::ethernet_tx_metadata_prepare(slot, length, metadata);
            if (describable && (metadata.flags & cx5::ethernet_tx_lso))
                describable = cx5::ethernet_lso_within_mtu(
                    metadata, length,
                    limit + (metadata.l2 > cx5::ethernet_l2_header_bytes ? cx5::ethernet_vlan_tag_bytes : 0));
        }
        if (flattened != cx5::EthernetFrameResult::ok || length > maximum || !describable) {
            // Nothing was posted: the slot's bytes are overwritten by the
            // next frame.
            if (asked) __atomic_fetch_add(&eth_offload_refused_, 1, __ATOMIC_RELAXED);
            result = EMSGSIZE;
        } else if (!hca_->ethernet_ip_tx_post_lane(queues, index, length, metadata)) {
            result = ENETDOWN;
        } else {
            bytes = length;
            result = 0;
            __atomic_fetch_add(&eth_enqueued_, 1, __ATOMIC_RELAXED);
            __atomic_fetch_add(&eth_direct_posts_, 1, __ATOMIC_RELAXED);
            __atomic_fetch_add(&eth_single_copy_posts_, 1, __ATOMIC_RELAXED);
        }
    }
    __atomic_store_n(&t.busy, uint8_t(0), __ATOMIC_SEQ_CST);
    for (unsigned i = 0; i < freed_count; ++i)
        if (hca_->ethernet_tx_held_release) hca_->ethernet_tx_held_release(freed[i]);
    if (drained) __atomic_fetch_add(&eth_direct_posts_, drained, __ATOMIC_RELAXED);
    if (blocked) __atomic_fetch_add(&eth_dma_blocked_, 1, __ATOMIC_RELAXED);
    if (completed) __atomic_fetch_add(&eth_direct_completions_, completed, __ATOMIC_RELAXED);
    if (completed || drained) ethernet_tx_wake(index);
    // Someone staged a frame or wanted the queue meanwhile: serve it.
    if (__atomic_load_n(&t.kick, __ATOMIC_SEQ_CST)) {
        EthernetTxPass pass;
        ethernet_tx_lane_run(queues, index, pass, true);
        if (pass.posted) ethernet_tx_wake(index);
        if (pass.deferred) __atomic_store_n(&eth_lane_deferred_flag_, true, __ATOMIC_RELEASE);
    }
    return result;
}

bool AppleProvider::ethernet_tx_pin(const uint64_t *expected_epoch) {
    if (!eth_fifo_lock_) return false;
    // No lock: the count goes up first and admission is read after it. A
    // stop clears admission first and reads the count after it, so one of
    // the two sees the other, and a stop waits for every pin it sees.
    const unsigned shard = cx5::PinShards::here();
    eth_tx_pins_.raise(shard);
    const bool ok = eth_admitted_.ordered() && __atomic_load_n(&eth_tx_lanes_, __ATOMIC_SEQ_CST) &&
                    (!expected_epoch || __atomic_load_n(&eth_epoch_, __ATOMIC_SEQ_CST) == *expected_epoch);
    if (!ok) eth_tx_pins_.lower(shard);
    return ok;
}

void AppleProvider::ethernet_tx_unpin() {
    eth_tx_pins_.lower();
}

// For the owner of a send queue (its busy flag): move staged frames to the
// card, oldest first, as far as the card has room. Returns how many.
uint32_t AppleProvider::ethernet_tx_lane_post_staged(Hca::EthernetQueues &queues, unsigned index, bool &blocked) {
    uint32_t posted = 0;
    for (; posted < Hca::EthernetQueues::tx_slots; ++posted) {
        uint16_t bytes = 0;
        bool full = false;
        IOSimpleLockLock(eth_txq_lock_[index]);
        const uint8_t *frame = hca_->ethernet_ip_tx_ready_lane(queues, index, bytes, &full);
        IOSimpleLockUnlock(eth_txq_lock_[index]);
        blocked = blocked || full;
        if (!frame || !bytes) break;
        // The staged frame stays where it is until this owner pops it:
        // producers only append, and a stop waits for the pin.
        if (queues.tx_at(index).ring.head_metadata().flags & cx5::ethernet_tx_by_reference) {
            // A frame staged by reference: its payload is still the
            // stack's, and the card reads it there.
            if (hca_->ethernet_ip_tx_post_reference_lane(queues, index, frame, bytes) < 0) break;
        } else {
            uint8_t *slot = hca_->ethernet_ip_tx_buffer_lane(queues, index);
            if (!slot) break;
            memcpy(slot, frame, bytes);
            if (!hca_->ethernet_ip_tx_post_lane(queues, index, bytes)) break;
        }
        IOSimpleLockLock(eth_txq_lock_[index]);
        hca_->ethernet_ip_tx_retire_lane(queues, index);
        IOSimpleLockUnlock(eth_txq_lock_[index]);
    }
    return posted;
}

// One send queue, by whoever gets its busy flag; the caller holds a pin.
// Completions first, then up to eight staged frames to the card. Nothing
// here waits: a queue that is owned is left to its owner, who is told
// (kick) to look again.
void AppleProvider::ethernet_tx_lane_run(Hca::EthernetQueues &queues, unsigned index, EthernetTxPass &pass,
                                         bool sender) {
    if (index >= queues.tx_count) return;
    Hca::TxQueue &t = queues.tx_at(index);
    constexpr unsigned rounds = 8;
    for (unsigned round = 0;; ++round) {
        uint8_t expected = 0;
        if (!__atomic_compare_exchange_n(&t.busy, &expected, uint8_t(1), false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
            // Ask the owner for another pass, then try once more: it may
            // have read the request word just before this wrote it, in which
            // case it has let go by now and the queue is ours.
            __atomic_store_n(&t.kick, uint8_t(1), __ATOMIC_SEQ_CST);
            expected = 0;
            if (!__atomic_compare_exchange_n(&t.busy, &expected, uint8_t(1), false, __ATOMIC_SEQ_CST,
                                             __ATOMIC_SEQ_CST)) {
                __atomic_fetch_add(&eth_lane_busy_, 1, __ATOMIC_RELAXED);
                return;
            }
        }
        // Everything asked for up to here is covered by this pass.
        __atomic_store_n(&t.kick, uint8_t(0), __ATOMIC_SEQ_CST);
        bool blocked = false;
        uint32_t completed = 0, posted = 0;
        void *freed[Hca::TxQueue::slots];
        unsigned freed_count = 0;
        if (!quiescing_ && hca_->transport.ready()) {
            (void)hca_->ethernet_tx_poll_lane(queues, index, &completed, freed, &freed_count);
            posted = ethernet_tx_lane_post_staged(queues, index, blocked);
        }
        __atomic_store_n(&t.busy, uint8_t(0), __ATOMIC_SEQ_CST);
        for (unsigned i = 0; i < freed_count; ++i)
            if (hca_->ethernet_tx_held_release) hca_->ethernet_tx_held_release(freed[i]);
        pass.completed += completed;
        pass.posted += posted;
        if (sender) {
            if (posted) __atomic_fetch_add(&eth_direct_posts_, posted, __ATOMIC_RELAXED);
            if (completed) __atomic_fetch_add(&eth_direct_completions_, completed, __ATOMIC_RELAXED);
        }
        if (blocked) __atomic_fetch_add(&eth_dma_blocked_, 1, __ATOMIC_RELAXED);
        if (!__atomic_load_n(&t.kick, __ATOMIC_SEQ_CST)) return;
        if (round + 1 == rounds) {
            // Senders keep arriving on this queue; do not serve them for
            // ever on this thread. The caller arranges a later pass.
            pass.deferred = true;
            __atomic_fetch_add(&eth_lane_deferred_, 1, __ATOMIC_RELAXED);
            return;
        }
        __atomic_fetch_add(&eth_lane_again_, 1, __ATOMIC_RELAXED);
    }
}

bool AppleProvider::ethernet_tx_lane_group(Hca::EthernetQueues &queues, unsigned group, unsigned groups,
                                           EthernetTxPass &pass, const uint64_t *expected_epoch) {
    if (!hca_ || !groups || group >= groups || !ethernet_tx_pin(expected_epoch)) return false;
    const uint32_t before_completed = pass.completed, before_posted = pass.posted;
    uint32_t wake = 0;
    // The pin keeps the topology: tx_count changes only with admission closed
    // and no pin left.
    for (unsigned index = group; index < queues.tx_count; index += groups) {
        const uint32_t posted = pass.posted;
        ethernet_tx_lane_run(queues, index, pass, false);
        if (pass.posted != posted) wake |= 1u << index;
    }
    ethernet_tx_unpin();
    for (unsigned index = 0; wake; ++index, wake >>= 1)
        if (wake & 1) ethernet_tx_wake(index);
    return pass.completed != before_completed || pass.posted != before_posted;
}

// Sleep until the queue has room for `bytes`, the engine changes, or the
// time is up. True: try the reservation again (it revalidates everything).
bool AppleProvider::ethernet_tx_wait_room(Hca::EthernetQueues &queues, unsigned index, uint64_t epoch, uint32_t bytes,
                                          uint32_t microseconds) {
    if (!eth_wait_lock_ || index >= Hca::EthernetQueues::ethernet_tx_queues_max) return false;
    __atomic_fetch_add(&eth_tx_waits_, 1, __ATOMIC_RELAXED);
    IOLockLock(eth_wait_lock_);
    // Announce first, look second: whoever frees room pops first and reads
    // this count second, so one of the two sees the other.
    __atomic_fetch_add(&eth_tx_waiters_[index], 1, __ATOMIC_SEQ_CST);
    IOSimpleLockLock(eth_fifo_lock_);
    const bool same =
        eth_admitted_ && __atomic_load_n(&eth_epoch_, __ATOMIC_RELAXED) == epoch && index < queues.tx_count;
    const bool room = same && queues.tx_at(index).ring.room_for(bytes);
    IOSimpleLockUnlock(eth_fifo_lock_);
    if (same && !room) {
        AbsoluteTime deadline;
        clock_interval_to_deadline(microseconds, kMicrosecondScale, &deadline);
        if (IOLockSleepDeadline(eth_wait_lock_, &eth_tx_waiters_[index], deadline, THREAD_UNINT) == THREAD_TIMED_OUT)
            __atomic_fetch_add(&eth_tx_wait_timeouts_, 1, __ATOMIC_RELAXED);
        else
            __atomic_fetch_add(&eth_tx_wait_wakes_, 1, __ATOMIC_RELAXED);
    } else {
        __atomic_fetch_add(&eth_tx_wait_wakes_, 1, __ATOMIC_RELAXED);
    }
    __atomic_fetch_sub(&eth_tx_waiters_[index], 1, __ATOMIC_SEQ_CST);
    IOLockUnlock(eth_wait_lock_);
    return true;
}

void AppleProvider::ethernet_tx_wake(unsigned index) {
    if (!eth_wait_lock_ || index >= Hca::EthernetQueues::ethernet_tx_queues_max ||
        !__atomic_load_n(&eth_tx_waiters_[index], __ATOMIC_SEQ_CST))
        return;
    // Through the lock: a sender that has announced itself but is not yet
    // asleep holds it until it is.
    IOLockLock(eth_wait_lock_);
    IOLockWakeup(eth_wait_lock_, &eth_tx_waiters_[index], false);
    IOLockUnlock(eth_wait_lock_);
}

void AppleProvider::ethernet_tx_wake_all() {
    for (unsigned index = 0; index < Hca::EthernetQueues::ethernet_tx_queues_max; ++index)
        ethernet_tx_wake(index);
}

bool AppleProvider::ethernet_rx_service(Hca::EthernetQueues &queues) {
    // The staging ring has one producer (this poll) and one consumer (frame
    // take), both on the driver's workloop under control_, which also
    // serializes stop. No provider lock is involved, so RDMA posting, MR
    // registration or a firmware command can never stop IP receive. The
    // transport readiness test is a cached flag, not a command.
    if (!hca_ || !eth_admitted_ || !hca_->transport.ready()) return false;
    return hca_->ethernet_ip_rx_poll(queues);
}

bool AppleProvider::ethernet_tx_service(Hca::EthernetQueues &queues, bool *deferred, const uint64_t *expected_epoch) {
    if (deferred) *deferred = false;
    if (!hca_ || !eth_lock_ || !eth_fifo_lock_ || !eth_admitted_) return false;
    if (__atomic_load_n(&eth_tx_lanes_, __ATOMIC_ACQUIRE)) {
        // Every queue, each under its own flag; the pin inside decides
        // whether this engine really runs lanes.
        EthernetTxPass pass;
        const bool serviced = ethernet_tx_lane_group(queues, 0, 1, pass, expected_epoch);
        if (deferred) *deferred = pass.deferred;
        return serviced;
    }
    if (!IOLockTryLock(eth_lock_)) {
        __atomic_fetch_add(&eth_deferred_ethernet_, 1, __ATOMIC_RELAXED);
        if (deferred) *deferred = true;
        return false;
    }
    // Re-check admission under the lock: stop withdraws it before it takes
    // this lock, so a service that was preempted on the way in cannot touch a
    // queue that is already stopping or being destroyed. The same for the
    // service model: an engine with lanes started since the test above must
    // not be serviced from here.
    if (!eth_admitted_ || __atomic_load_n(&eth_tx_lanes_, __ATOMIC_ACQUIRE) ||
        (expected_epoch && __atomic_load_n(&eth_epoch_, __ATOMIC_RELAXED) != *expected_epoch)) {
        IOLockUnlock(eth_lock_);
        return false;
    }
    // The verbs lock serializes the shared UAR against RC posting and
    // BlueFlame. It is only tried, never waited for: a busy provider defers
    // this tick and the queued frame is retried on the next one. While held,
    // the FIFO spinlock is nested briefly for CQ drain and ready/retire, but
    // is released across the DMA copy and doorbell.
    if (!lock_ || !IOLockTryLock(lock_)) {
        IOLockUnlock(eth_lock_);
        __atomic_fetch_add(&eth_deferred_verbs_, 1, __ATOMIC_RELAXED);
        if (deferred) *deferred = true;
        return false;
    }
    bool serviced = false;
    bool dma_blocked = false;
    uint32_t popped = 0; // one bit per send queue that gave staging room back
    if (!quiescing_ && hca_->transport.ready()) {
        // Completions retire the outstanding frame and confirm its bytes. The
        // poll only reads the CQ, so it runs under the FIFO spinlock as well:
        // every tx_live/tx_fault transition then happens under both locks.
        uint16_t bytes = 0;
        const uint8_t *frame = nullptr;
        IOSimpleLockLock(eth_fifo_lock_);
        serviced = hca_->ethernet_ip_tx_complete(queues);
        IOSimpleLockUnlock(eth_fifo_lock_);
        // Fill at most eight posts in one pass: one interrupt or kick can
        // then refill several slots instead of a single frame. The FIFO lock
        // is taken per frame and never held across the copy or the doorbell.
        for (unsigned posted = 0; posted < Hca::EthernetQueues::tx_slots; ++posted) {
            bool blocked = false;
            IOSimpleLockLock(eth_fifo_lock_);
            frame = hca_->ethernet_ip_tx_ready(queues, bytes, &blocked);
            IOSimpleLockUnlock(eth_fifo_lock_);
            dma_blocked = dma_blocked || blocked;
            if (!frame || !bytes) break;
            if (queues.tx_at(queues.tx_active).ring.head_metadata().flags & cx5::ethernet_tx_by_reference) {
                if (hca_->ethernet_ip_tx_post_reference_lane(queues, queues.tx_active, frame, bytes) < 0) break;
            } else {
                uint8_t *slot = hca_->ethernet_ip_tx_buffer(queues);
                if (!slot) break;
                memcpy(slot, frame, bytes);
                if (!hca_->ethernet_ip_tx_post(queues, bytes)) break;
            }
            IOSimpleLockLock(eth_fifo_lock_);
            hca_->ethernet_ip_tx_retire(queues);
            IOSimpleLockUnlock(eth_fifo_lock_);
            if (queues.tx_active < 32) popped |= 1u << queues.tx_active;
            serviced = true;
        }
    }
    // ring.head() below the FIFO lock is the normal ordered cancellation
    // retirement, so a nonempty lane with all DMA slots occupied is blocked.
    if (dma_blocked) __atomic_fetch_add(&eth_dma_blocked_, 1, __ATOMIC_RELAXED);
    IOLockUnlock(lock_);
    IOLockUnlock(eth_lock_);
    for (unsigned index = 0; popped; ++index, popped >>= 1)
        if (popped & 1) ethernet_tx_wake(index);
    return serviced;
}

bool AppleProvider::ethernet_service(Hca::EthernetQueues &queues) {
    const bool received = ethernet_rx_service(queues);
    const bool sent = ethernet_tx_service(queues);
    return received || sent;
}

bool AppleProvider::ethernet_try_take_confirmed(Hca::EthernetQueues &queues, uint32_t &packets, uint32_t &bytes) {
    packets = bytes = 0;
    // The confirmed counters advance only inside the TX service, which runs
    // under this same lock, so a snapshot never needs the verbs lock.
    if (!hca_ || !eth_lock_ || !IOLockTryLock(eth_lock_)) return false;
    // Admission was rechecked under the data lock, so the topology and the
    // extra TX backing cannot be replaced while this snapshot runs.
    if (!eth_admitted_) {
        IOLockUnlock(eth_lock_);
        return false;
    }
    // Confirmed totals span every send queue; the driver reports one pair of
    // interface counters, not one per queue.
    uint64_t done_packets = 0, done_bytes = 0;
    for (unsigned index = 0; index < queues.tx_count; ++index) {
        const auto &t = queues.tx_at(index);
        done_packets += __atomic_load_n(&t.done_packets, __ATOMIC_RELAXED);
        done_bytes += __atomic_load_n(&t.done_bytes, __ATOMIC_RELAXED);
    }
    // A recreated queue restarts its confirmed counters at zero; treat that
    // as a new baseline instead of underflowing the delta.
    if (done_packets < ethernet_tx_reported_packets_ || done_bytes < ethernet_tx_reported_bytes_) {
        ethernet_tx_reported_packets_ = ethernet_tx_reported_bytes_ = 0;
    }
    const uint64_t packet_delta = done_packets - ethernet_tx_reported_packets_;
    const uint64_t byte_delta = done_bytes - ethernet_tx_reported_bytes_;
    // The interface counters are 32-bit; clamp a burst rather than wrap it.
    packets = packet_delta > 0xffffffffull ? 0xffffffffu : uint32_t(packet_delta);
    bytes = byte_delta > 0xffffffffull ? 0xffffffffu : uint32_t(byte_delta);
    ethernet_tx_reported_packets_ = done_packets;
    ethernet_tx_reported_bytes_ = done_bytes;
    IOLockUnlock(eth_lock_);
    return true;
}

void AppleProvider::ethernet_reset_confirmed() {
    if (!eth_lock_ || !IOLockTryLock(eth_lock_)) return;
    ethernet_tx_reported_packets_ = ethernet_tx_reported_bytes_ = 0;
    IOLockUnlock(eth_lock_);
}

bool AppleProvider::ethernet_peek_frame(Hca::EthernetQueues &queues, cx5::EthernetRxRing::View &view) {
    view = cx5::EthernetRxRing::View{};
    if (!hca_ || !eth_admitted_ || queues.rx_workers != 1 || queues.mode != Hca::EthernetQueues::Mode::ip ||
        !queues.rx_live)
        return false;
    return queues.rx_ring.peek(view);
}
void AppleProvider::ethernet_retire_frame(Hca::EthernetQueues &queues) {
    if (hca_ && eth_admitted_ && queues.rx_workers == 1 && queues.mode == Hca::EthernetQueues::Mode::ip &&
        queues.rx_live)
        queues.rx_ring.retire();
}

bool AppleProvider::ethernet_peek_frame_shard(Hca::EthernetQueues &queues, unsigned worker,
                                              cx5::EthernetRxRing::View &view) {
    view = cx5::EthernetRxRing::View{};
    if (!hca_ || !eth_admitted_) return false;
    return hca_->ethernet_ip_rx_peek_shard(queues, worker, view);
}
void AppleProvider::ethernet_retire_frame_shard(Hca::EthernetQueues &queues, unsigned worker) {
    if (hca_ && eth_admitted_) hca_->ethernet_ip_rx_retire_shard(queues, worker);
}

bool AppleProvider::ethernet_take_frame_shard(Hca::EthernetQueues &queues, unsigned worker, uint8_t *frame,
                                              size_t capacity, uint16_t &bytes, cx5::EthernetRxChecksum *checksum,
                                              uint8_t *segments, uint8_t *queue) {
    bytes = 0;
    if (segments) *segments = 0;
    if (!hca_ || !eth_admitted_) return false;
    return hca_->ethernet_ip_rx_take_shard(queues, worker, frame, capacity, bytes, checksum, segments, queue);
}

bool AppleProvider::ethernet_take_frame(Hca::EthernetQueues &queues, uint8_t *frame, size_t capacity, uint16_t &bytes,
                                        cx5::EthernetRxChecksum *checksum, uint8_t *segments, uint8_t *queue) {
    bytes = 0;
    if (segments) *segments = 0;
    if (!hca_ || !eth_admitted_) return false;
    // The driver calls this with control_ held, exactly as it holds it for RX
    // polling and stop, so the staging ring cannot be cleared underneath.
    return hca_->ethernet_ip_rx_take(queues, frame, capacity, bytes, checksum, segments, queue);
}

uint32_t AppleProvider::ethernet_tx_pending(Hca::EthernetQueues &queues) {
    if (!eth_fifo_lock_) return 0;
    IOSimpleLockLock(eth_fifo_lock_);
    // Admission is cleared before stop drains producers and before any queue
    // or FIFO is released. Recheck it inside the same lock as the queue scan
    // so a paused output callback cannot inspect topology after off.
    if (!eth_admitted_) {
        IOSimpleLockUnlock(eth_fifo_lock_);
        return 0;
    }
    if (!queues.tx_count) {
        IOSimpleLockUnlock(eth_fifo_lock_);
        return 0;
    }
    uint32_t pending = 0;
    for (unsigned index = 0; index < queues.tx_count; ++index) {
        IOSimpleLockLock(eth_txq_lock_[index]);
        pending += queues.tx_at(index).ring.count();
        IOSimpleLockUnlock(eth_txq_lock_[index]);
    }
    IOSimpleLockUnlock(eth_fifo_lock_);
    return pending;
}

// The transmit counters of each send queue, for the statistics the system
// reads. Takes the data lock only if it is free: false means try again
// later, never wait.
bool AppleProvider::ethernet_try_take_tx_snapshot(Hca::EthernetQueues &queues, EthernetTxLane *lanes, unsigned capacity,
                                                  unsigned &count, uint64_t &done_packets, uint32_t &errors,
                                                  bool &faulted) {
    count = 0;
    done_packets = 0;
    errors = 0;
    faulted = false;
    if (!hca_ || !eth_lock_ || !lanes || !capacity) return false;
    if (!IOLockTryLock(eth_lock_)) return false;
    if (!eth_admitted_) {
        IOLockUnlock(eth_lock_);
        return false;
    }
    const unsigned lanes_live = queues.tx_count < capacity ? queues.tx_count : capacity;
    for (unsigned i = 0; i < lanes_live; ++i) {
        const auto &t = queues.tx_at(i);
        lanes[i] = {uint32_t(t.sent),
                    uint32_t(t.completed),
                    uint32_t(t.errors),
                    t.sq.id,
                    t.done_packets,
                    t.done_bytes,
                    __atomic_load_n(&t.offload_posted, __ATOMIC_RELAXED),
                    __atomic_load_n(&t.lso_posted, __ATOMIC_RELAXED),
                    __atomic_load_n(&t.lso_fallback, __ATOMIC_RELAXED),
                    __atomic_load_n(&t.lso_refused, __ATOMIC_RELAXED),
                    __atomic_load_n(&t.lso_segments, __ATOMIC_RELAXED),
                    __atomic_load_n(&t.sq_nop_blocks, __ATOMIC_RELAXED)};
        done_packets += t.done_packets;
        errors += t.errors;
        faulted = faulted || t.fault;
    }
    count = lanes_live;
    IOLockUnlock(eth_lock_);
    return true;
}

AppleProvider::EthernetCounters AppleProvider::ethernet_counters() const {
    EthernetCounters counters;
    counters.enqueued = __atomic_load_n(&eth_enqueued_, __ATOMIC_RELAXED);
    counters.full_descriptors = __atomic_load_n(&eth_full_descriptors_, __ATOMIC_RELAXED);
    counters.full_super = __atomic_load_n(&eth_full_super_, __ATOMIC_RELAXED);
    counters.full_other = __atomic_load_n(&eth_full_other_, __ATOMIC_RELAXED);
    counters.full = counters.full_descriptors + counters.full_super + counters.full_other;
    counters.pressure_recovered = __atomic_load_n(&eth_pressure_recovered_, __ATOMIC_RELAXED);
    counters.pressure_attempts = __atomic_load_n(&eth_pressure_attempts_, __ATOMIC_RELAXED);
    counters.deferred_ethernet = __atomic_load_n(&eth_deferred_ethernet_, __ATOMIC_RELAXED);
    counters.deferred_verbs = __atomic_load_n(&eth_deferred_verbs_, __ATOMIC_RELAXED);
    counters.tx_deferred = counters.deferred_ethernet + counters.deferred_verbs;
    counters.dma_blocked = __atomic_load_n(&eth_dma_blocked_, __ATOMIC_RELAXED);
    counters.offload_requested = __atomic_load_n(&eth_offload_requested_, __ATOMIC_RELAXED);
    counters.offload_refused = __atomic_load_n(&eth_offload_refused_, __ATOMIC_RELAXED);
    counters.direct_posts = __atomic_load_n(&eth_direct_posts_, __ATOMIC_RELAXED);
    counters.direct_completions = __atomic_load_n(&eth_direct_completions_, __ATOMIC_RELAXED);
    counters.lane_busy = __atomic_load_n(&eth_lane_busy_, __ATOMIC_RELAXED);
    counters.lane_again = __atomic_load_n(&eth_lane_again_, __ATOMIC_RELAXED);
    counters.single_copy_posts = __atomic_load_n(&eth_single_copy_posts_, __ATOMIC_RELAXED);
    counters.no_copy_posts = __atomic_load_n(&eth_no_copy_posts_, __ATOMIC_RELAXED);
    counters.no_copy_unplaced = __atomic_load_n(&eth_no_copy_unplaced_, __ATOMIC_RELAXED);
    counters.no_copy_refused = __atomic_load_n(&eth_no_copy_refused_, __ATOMIC_RELAXED);
    counters.no_copy_staged = __atomic_load_n(&eth_no_copy_staged_, __ATOMIC_RELAXED);
    for (unsigned i = 0; i < 8; ++i)
        counters.no_copy_staged_why[i] = __atomic_load_n(&eth_no_copy_staged_why_[i], __ATOMIC_RELAXED);
    counters.no_copy_referenced = __atomic_load_n(&eth_no_copy_referenced_, __ATOMIC_RELAXED);
    counters.no_copy_held = hca_ ? __atomic_load_n(&hca_->ethernet_tx_held_now, __ATOMIC_RELAXED) : 0;
    counters.flows_given = __atomic_load_n(&eth_tx_flow_given_, __ATOMIC_RELAXED);
    counters.flows_shared = __atomic_load_n(&eth_tx_flow_shared_, __ATOMIC_RELAXED);
    counters.poll_stays = __atomic_load_n(&eth_poll_stays_, __ATOMIC_RELAXED);
    counters.poll_passes = __atomic_load_n(&eth_poll_passes_, __ATOMIC_RELAXED);
    counters.stop_flushed = __atomic_load_n(&eth_stop_flushed_, __ATOMIC_RELAXED);
    counters.stop_flush_timeouts = __atomic_load_n(&eth_stop_flush_timeouts_, __ATOMIC_RELAXED);
    counters.lane_deferred = __atomic_load_n(&eth_lane_deferred_, __ATOMIC_RELAXED);
    counters.waits = __atomic_load_n(&eth_tx_waits_, __ATOMIC_RELAXED);
    counters.wait_wakes = __atomic_load_n(&eth_tx_wait_wakes_, __ATOMIC_RELAXED);
    counters.wait_timeouts = __atomic_load_n(&eth_tx_wait_timeouts_, __ATOMIC_RELAXED);
    return counters;
}

bool AppleProvider::ethernet_multicast(Hca::EthernetSteering &steering, const uint8_t mac[6], bool join) {
    CommandGuard command(this);
    Hca *hca = nullptr;
    {
        Guard guard(this);
        if (!ready()) return false;
        hca = hca_;
    }
    return join ? hca->ethernet_multicast_add(steering, mac) : hca->ethernet_multicast_remove(steering, mac);
}

AppleProvider::AddressStatus AppleProvider::port_speeds(uint32_t offer) {
    if (!device_) return AddressStatus::failed;
    CommandGuard command(this);
    Hca *hca = nullptr;
    {
        Guard guard(this);
        if (!ready()) return AddressStatus::failed;
        if (address_changing_ || address_busy_locked()) return AddressStatus::busy;
        hca = hca_;
    }
    return hca->set_port_speeds(offer) ? AddressStatus::ok : AddressStatus::failed;
}
bool AppleProvider::address_busy_locked() const {
    // Queue pairs and processes' channels do not hold an address change or
    // an aggregate up: the first are closed, the second send and receive
    // by rules of their own.
    return mtu_target_ || mtu_stage_ != MtuStage::none;
}
unsigned AppleProvider::close_queue_pairs_locked(Hca *hca) {
    // Linux takes the RDMA device away, and every queue pair with it. Here
    // those that left reset go to the error state: their owners get
    // everything back flushed and connect again.
    unsigned closed = 0;
    for (QP *qp = qps_; qp; qp = qp->next)
        if (qp->core && qp->hardware.state && qp->hardware.state != 6 && hca->error_qp(qp->hardware)) ++closed;
    aggregate_closed_ += closed;
    return closed;
}
// Change the port's MAC address. The RoCE address derived from the old one
// is withdrawn and queue pairs are closed first; `refused` for a multicast
// or all-zero address, `busy` while another change is under way.
AppleProvider::AddressStatus AppleProvider::port_address(Hca::EthernetSteering &steering, const uint8_t address[6]) {
    if (!device_ || !address || !address_lock_) return AddressStatus::failed;
    struct Turn {
        IOLock *lock;
        explicit Turn(IOLock *l) : lock(l) { IOLockLock(lock); }
        ~Turn() { IOLockUnlock(lock); }
    } turn(address_lock_);
    bool withdrawn = false;
    {
        CommandGuard command(this);
        Guard guard(this);
        if (!ready()) return AddressStatus::failed;
        if (!memcmp(address, hca_->mac, 6)) return AddressStatus::ok;
        bool valid = false;
        for (unsigned i = 0; i < 6; ++i)
            valid |= address[i] != 0;
        if (!valid || (address[0] & 1)) return AddressStatus::refused;
        if (address_changing_ || address_busy_locked()) return AddressStatus::busy;
        (void)close_queue_pairs_locked(hca_);
        address_changing_ = true;
        withdrawn = network_ && gid_live_;
    }
    // The family deletes entry 0 through del_gid, which takes the locks.
    if (withdrawn) ib_cache_gid_set_default_gid(device_, 1, network_, uint64_t(1) << 2, 1);
    AddressStatus status = AddressStatus::ok;
    {
        CommandGuard command(this);
        Hca *hca = nullptr;
        uint8_t table[gid_slots][16]{};
        bool live[gid_slots]{};
        {
            Guard guard(this);
            // An MTU change begun while the locks were free, or an entry
            // the family would not give up.
            if (!ready())
                status = AddressStatus::failed;
            else if (address_busy_locked() || gid_live_)
                status = AddressStatus::busy;
            hca = hca_;
            for (unsigned i = 1; i < gid_slots; ++i)
                if (gid_table_[i].live) {
                    live[i] = true;
                    memcpy(table[i], gid_table_[i].gid, 16);
                }
        }
        if (status == AddressStatus::ok && !hca->ethernet_readdress(steering, address))
            status = hca->transport.quarantined || hca->transport.last.firmware_status ? AddressStatus::failed
                                                                                       : AddressStatus::refused;
        if (status == AddressStatus::ok) {
            (void)hca->set_address(address);
            // The family copied the address when the interface was bound and
            // derives entry 0 from its copy; nothing was seen to refresh it.
            {
                Guard guard(this);
                if (network_) memcpy(static_cast<uint8_t *>(network_) + 0x10, address, 6);
            }
            // The entries for the interface's IP addresses carry the port's
            // address too. One that will not be written keeps the old one
            // until the family next replaces it.
            for (unsigned i = 1; i < gid_slots; ++i)
                if (live[i]) (void)hca->source_gid_entry(i, table[i], true);
            const bool listed = hca->vport_address_list(address);
            Guard guard(this);
            address_listed_ = listed;
        }
        // Entry 0 again, for the new address or after a refusal the old
        // one; not where the family never gave it up.
        Guard guard(this);
        address_changing_ = false;
        withdrawn = withdrawn && network_ && !gid_live_ && ready();
    }
    if (withdrawn) ib_cache_gid_set_default_gid(device_, 1, network_, uint64_t(1) << 2, 0);
    return status;
}
bool AppleProvider::port_promiscuous(Hca::EthernetSteering &steering, bool on) {
    CommandGuard command(this);
    Hca *hca = nullptr;
    {
        Guard guard(this);
        if (!ready()) return false;
        hca = hca_;
        promiscuous_wanted_ = on;
    }
    if (hca->ethernet_promiscuous(steering, on)) return true;
    // No table yet: it is asked for when one is made.
    if (on && !steering.live) return true;
    if (on) {
        Guard guard(this);
        promiscuous_wanted_ = false;
    }
    return false;
}
// Create, change or end the card's link aggregate over its two ports. Queue
// pairs are closed when one is created or ended, since their path changes.
// On failure `refused` receives what the card answered.
bool AppleProvider::link_aggregate(LagCommand what, unsigned affinity_1, unsigned affinity_2,
                                   cx5_command_result *refused) {
    CommandGuard command(this);
    Hca *hca = nullptr;
    // Also while the port is quiesced: an aggregate is ended on the way out.
    {
        Guard guard(this);
        if (!hca_) return false;
        hca = hca_;
    }
    bool done = false;
    switch (what) {
    case LagCommand::create: {
        Guard guard(this);
        (void)close_queue_pairs_locked(hca);
    }
        done = hca->lag_create(affinity_1, affinity_2);
        break;
    case LagCommand::modify: done = hca->lag_modify(affinity_1, affinity_2); break;
    case LagCommand::destroy:
        // The pair's queue pairs end with it; their owners connect again
        // on the port by itself.
        {
            Guard guard(this);
            if (aggregate_ == Aggregate::pair) (void)close_queue_pairs_locked(hca);
        }
        done = hca->lag_destroy();
        break;
    }
    if (!done && refused) *refused = hca->transport.last;
    return done;
}
void AppleProvider::aggregate_refill(bool fill) {
    // What the family does for an address event of the bound interface:
    // every entry leaves through del_gid (one a connection still sends
    // from stays in the adapter until that is gone), then the default
    // entry and one for each address of the source come through add_gid.
    ib_cache_cleanup_one(device_);
    if (fill) rdma_roce_rescan_device(device_);
    Guard guard(this);
    ++aggregate_refills_;
}
bool AppleProvider::aggregate(Aggregate role, const char *interface) {
    if (!device_ || !address_lock_ || !supported_build()) return false;
    if (role != Aggregate::own && !aggregate_build()) return false;
    char name[source_name_bytes]{};
    if (role == Aggregate::pair && interface) {
        if (strlen(interface) >= sizeof(name)) return false;
        memcpy(name, interface, strlen(interface));
    }
    IOLockLock(address_lock_);
    bool changed = false, usable = false;
    // The second function's queue pairs go before its addresses do.
    if (role == Aggregate::withdrawn) {
        CommandGuard command(this);
        Guard guard(this);
        if (aggregate_ != role && network_ && ready() && !mtu_target_ && hca_) (void)close_queue_pairs_locked(hca_);
    }
    {
        Guard guard(this);
        usable = network_ && ready() && !mtu_target_;
        changed = usable && (role != aggregate_ || memcmp(name, aggregate_source_, sizeof(name)));
        if (changed) {
            aggregate_ = role;
            memcpy(aggregate_source_, name, sizeof(name));
            if (role != Aggregate::pair) partner_link_ = false;
            // The family reads the name without a lock, as its own setter
            // writes it; a reader that sees half of one finds no such
            // interface and uses the bound one for that call.
            memcpy(static_cast<uint8_t *>(static_cast<void *>(device_)) + source_name_at, name, sizeof(name));
        }
    }
    if (changed) aggregate_refill(role != Aggregate::withdrawn);
    IOLockUnlock(address_lock_);
    return usable;
}
bool AppleProvider::aggregate_refresh() {
    if (!device_ || !address_lock_) return false;
    IOLockLock(address_lock_);
    bool usable = false;
    {
        Guard guard(this);
        usable = network_ && ready() && !mtu_target_ && aggregate_ == Aggregate::pair;
    }
    if (usable) aggregate_refill(true);
    IOLockUnlock(address_lock_);
    return usable;
}
AppleProvider::Aggregate AppleProvider::aggregate_role() {
    Guard guard(this);
    return aggregate_;
}
void AppleProvider::aggregate_partner(bool link) {
    Guard guard(this);
    if (aggregate_ == Aggregate::pair) partner_link_ = link;
}
void AppleProvider::aggregate_counts(uint64_t &refills, uint64_t &closed) {
    Guard guard(this);
    refills = aggregate_refills_;
    closed = aggregate_closed_;
}
void AppleProvider::port_change(void (*notify)(void *, bool), void *context) {
    if (!events_lock_) return;
    IOLockLock(events_lock_);
    port_notify_ = notify;
    port_notify_context_ = context;
    IOLockUnlock(events_lock_);
}
bool AppleProvider::link_aggregate_state(cx5::LagState &state, bool &active) {
    CommandGuard command(this);
    Hca *hca = nullptr;
    {
        Guard guard(this);
        if (!ready()) return false;
        hca = hca_;
    }
    return hca->lag_query(state, active);
}
unsigned AppleProvider::queue_pairs() {
    Guard guard(this);
    unsigned count = 0;
    for (const QP *qp = qps_; qp; qp = qp->next)
        ++count;
    return count;
}

// Whether the port's link is up, for the periodic sampler. Never waits for
// a lock: `skipped` when a command or the state lock is busy.
AppleProvider::SampleStatus AppleProvider::try_sample_port(bool &active) {
    active = false;
    __atomic_fetch_add(&sampler_attempts_, 1, __ATOMIC_RELAXED);
    if (!command_lock_ || !IOLockTryLock(command_lock_)) {
        __atomic_fetch_add(&sampler_command_busy_, 1, __ATOMIC_RELAXED);
        return SampleStatus::skipped;
    }
    Hca *hca = nullptr;
    bool usable = false;
    if (lock_ && IOLockTryLock(lock_)) {
        usable = !quiescing_ && hca_ && hca_->transport.ready() && hca_->transport.initialized;
        hca = hca_;
        // The firmware command runs with the command lock held and the data
        // lock released, so post/poll is never blocked by a query.
        IOLockUnlock(lock_);
    } else {
        IOLockUnlock(command_lock_);
        __atomic_fetch_add(&sampler_provider_busy_, 1, __ATOMIC_RELAXED);
        return SampleStatus::skipped;
    }
    bool raw = false;
    const bool ok = usable && hca->port_active(raw);
    if (!ok) {
        __atomic_fetch_add(&sampler_failures_, 1, __ATOMIC_RELAXED);
        IOLockUnlock(command_lock_);
        return SampleStatus::failed;
    }
    // Publication needs the data lock. If it is busy the sample is skipped as
    // a whole: reporting a bare port state here would bypass GID/network
    // readiness and could raise a spurious link event.
    if (!lock_ || !IOLockTryLock(lock_)) {
        __atomic_fetch_add(&sampler_publish_busy_, 1, __ATOMIC_RELAXED);
        IOLockUnlock(command_lock_);
        return SampleStatus::skipped;
    }
    port_active_ = port_up_locked(raw);
    port_valid_ = true;
    port_rate_locked(raw, nullptr);
    active = port_active_ && rdma_attached_locked();
    IOLockUnlock(lock_);
    IOLockUnlock(command_lock_);
    return SampleStatus::ok;
}

AppleProvider::SampleStatus AppleProvider::sample_port(bool &active, bool &physical, bool &valid, PortBinding *binding,
                                                       Hca::PortMedia *media) {
    active = false;
    physical = false;
    valid = false;
    if (binding) *binding = {};
    if (media) *media = {};
    CommandGuard command(this);
    Hca *hca = nullptr;
    {
        Guard guard(this);
        if (!ready() || quiescing_ || mtu_target_) return SampleStatus::skipped;
        hca = hca_;
        if (!hca || !hca->transport.ready() || !hca->transport.initialized) return SampleStatus::skipped;
    }
    bool raw_active = false, raw_physical = false, raw_valid = false;
    const bool ok = hca->port_active(raw_active, raw_physical, raw_valid);
    Hca::PortMedia observed{};
    if (media && ok && raw_valid && raw_physical) (void)hca->read_port_media(observed);
    Guard guard(this);
    // Commit only after the state lock is reacquired and the same HCA is still
    // ready and not quiescing. A true result during quiescence is not valid.
    if (!ready() || quiescing_ || hca_ != hca || !hca_->transport.ready() || !hca_->transport.initialized)
        return SampleStatus::skipped;
    if (!ok || !raw_valid) {
        port_valid_ = false;
        port_active_ = false;
        return SampleStatus::failed;
    }
    port_active_ = port_up_locked(raw_active);
    port_valid_ = true;
    port_rate_locked(raw_physical, media ? &observed : nullptr);
    physical = raw_physical;
    active = port_active_ && rdma_attached_locked();
    if (binding) *binding = {mtu_control_binding_locked(), raw_active, {gid_live_, gid_adds_, gid_deletes_}};
    if (media) *media = observed;
    valid = true;
    return SampleStatus::ok;
}

// The same, with the physical link state and the medium (speed, type) for
// the Ethernet service. `valid` says whether the card answered.
AppleProvider::SampleStatus AppleProvider::try_sample_port(bool &active, bool &physical, bool &valid,
                                                           Hca::PortMedia *media) {
    active = false;
    physical = false;
    valid = false;
    if (media) *media = {};
    __atomic_fetch_add(&sampler_attempts_, 1, __ATOMIC_RELAXED);
    if (!command_lock_ || !IOLockTryLock(command_lock_)) {
        __atomic_fetch_add(&sampler_command_busy_, 1, __ATOMIC_RELAXED);
        return SampleStatus::skipped;
    }
    Hca *hca = nullptr;
    bool usable = false;
    if (lock_ && IOLockTryLock(lock_)) {
        // reserve_mtu needs the command lock held throughout this sample.
        // A poll admitted just before packet drain must not report the
        // temporary QP fence as loss of carrier or RDMA attachment.
        usable = !mtu_target_ && !quiescing_ && hca_ && hca_->transport.ready() && hca_->transport.initialized;
        hca = hca_;
        IOLockUnlock(lock_);
    } else {
        IOLockUnlock(command_lock_);
        __atomic_fetch_add(&sampler_provider_busy_, 1, __ATOMIC_RELAXED);
        return SampleStatus::skipped;
    }
    if (!usable) {
        IOLockUnlock(command_lock_);
        return SampleStatus::skipped;
    }
    bool raw_active = false, raw_physical = false, raw_valid = false;
    const bool ok = hca->port_active(raw_active, raw_physical, raw_valid);
    if (!ok || !raw_valid) {
        if (lock_ && IOLockTryLock(lock_)) {
            if (hca_ == hca && ready() && !quiescing_) {
                port_valid_ = false;
                port_active_ = false;
            }
            IOLockUnlock(lock_);
        }
        __atomic_fetch_add(&sampler_failures_, 1, __ATOMIC_RELAXED);
        IOLockUnlock(command_lock_);
        return SampleStatus::failed;
    }
    // Media are optional. A firmware refusal leaves the speed unknown; a
    // transport fault invalidates the whole sample at the readiness check.
    Hca::PortMedia observed{};
    if (media && raw_physical) (void)hca->read_port_media(observed);
    // Reacquire the data lock for the commit and revalidate the same HCA and
    // readiness after the firmware query. Busy/quiescing means no commit.
    if (!lock_ || !IOLockTryLock(lock_)) {
        __atomic_fetch_add(&sampler_publish_busy_, 1, __ATOMIC_RELAXED);
        IOLockUnlock(command_lock_);
        return SampleStatus::skipped;
    }
    if (hca_ != hca || !ready() || quiescing_ || !hca_->transport.ready() || !hca_->transport.initialized) {
        IOLockUnlock(lock_);
        IOLockUnlock(command_lock_);
        return SampleStatus::skipped;
    }
    port_active_ = port_up_locked(raw_active);
    port_valid_ = true;
    port_rate_locked(raw_physical, media ? &observed : nullptr);
    physical = raw_physical;
    active = port_active_ && rdma_attached_locked();
    if (media) *media = observed;
    valid = true;
    IOLockUnlock(lock_);
    IOLockUnlock(command_lock_);
    return SampleStatus::ok;
}

AppleProvider::SampleStatus AppleProvider::try_sample_pcie(Hca::PcieCounters &counters, bool &sampled) {
    counters = Hca::PcieCounters{};
    sampled = false;
    __atomic_fetch_add(&sampler_attempts_, 1, __ATOMIC_RELAXED);
    if (!command_lock_ || !IOLockTryLock(command_lock_)) {
        __atomic_fetch_add(&sampler_command_busy_, 1, __ATOMIC_RELAXED);
        return SampleStatus::skipped;
    }
    Hca *hca = nullptr;
    bool usable = false;
    if (lock_ && IOLockTryLock(lock_)) {
        usable = !quiescing_ && hca_ && hca_->transport.ready() && hca_->transport.initialized;
        hca = hca_;
        IOLockUnlock(lock_);
    } else {
        IOLockUnlock(command_lock_);
        __atomic_fetch_add(&sampler_provider_busy_, 1, __ATOMIC_RELAXED);
        return SampleStatus::skipped;
    }
    const bool ok = usable && hca->query_pcie_counters(counters);
    if (!ok) {
        __atomic_fetch_add(&sampler_failures_, 1, __ATOMIC_RELAXED);
        IOLockUnlock(command_lock_);
        return SampleStatus::failed;
    }
    sampled = true;
    IOLockUnlock(command_lock_);
    return SampleStatus::ok;
}

int AppleProvider::commands_enter(bool wait) {
    if (!command_lock_) return -1;
    if (wait) {
        IOLockLock(command_lock_);
        return 1;
    }
    if (IOLockTryLock(command_lock_)) return 1;
    __atomic_fetch_add(&sampler_command_busy_, 1, __ATOMIC_RELAXED);
    return 0;
}
void AppleProvider::commands_leave() {
    if (command_lock_) IOLockUnlock(command_lock_);
}
AppleProvider::SampleStatus AppleProvider::try_sample_wire(uint64_t counters[Hca::port_counter_count]) {
    for (unsigned i = 0; i < Hca::port_counter_count; ++i)
        counters[i] = 0;
    __atomic_fetch_add(&sampler_attempts_, 1, __ATOMIC_RELAXED);
    if (!command_lock_ || !IOLockTryLock(command_lock_)) {
        __atomic_fetch_add(&sampler_command_busy_, 1, __ATOMIC_RELAXED);
        return SampleStatus::skipped;
    }
    Hca *hca = nullptr;
    bool usable = false;
    if (lock_ && IOLockTryLock(lock_)) {
        usable = !quiescing_ && hca_ && hca_->transport.ready() && hca_->transport.initialized;
        hca = hca_;
        IOLockUnlock(lock_);
    } else {
        IOLockUnlock(command_lock_);
        __atomic_fetch_add(&sampler_provider_busy_, 1, __ATOMIC_RELAXED);
        return SampleStatus::skipped;
    }
    const bool ok = usable && hca->read_port_counters(counters);
    if (!ok) __atomic_fetch_add(&sampler_failures_, 1, __ATOMIC_RELAXED);
    IOLockUnlock(command_lock_);
    return ok ? SampleStatus::ok : SampleStatus::failed;
}

AppleProvider::SamplerCounters AppleProvider::sampler_counters() const {
    SamplerCounters counters;
    counters.attempts = __atomic_load_n(&sampler_attempts_, __ATOMIC_RELAXED);
    counters.command_busy = __atomic_load_n(&sampler_command_busy_, __ATOMIC_RELAXED);
    counters.provider_busy = __atomic_load_n(&sampler_provider_busy_, __ATOMIC_RELAXED);
    counters.publish_busy = __atomic_load_n(&sampler_publish_busy_, __ATOMIC_RELAXED);
    counters.failures = __atomic_load_n(&sampler_failures_, __ATOMIC_RELAXED);
    return counters;
}

bool AppleProvider::sample_pcie_counters(Hca::PcieCounters &counters, bool &sampled) {
    counters = Hca::PcieCounters{};
    sampled = false;
    CommandGuard command(this);
    Hca *hca = nullptr;
    {
        Guard guard(this);
        if (!ready()) return true;
        hca = hca_;
    }
    if (!hca->query_pcie_counters(counters)) return false;
    sampled = true;
    return true;
}
AppleProvider::GidStatus AppleProvider::gid_status() {
    Guard guard(this);
    return {gid_live_, gid_adds_, gid_deletes_};
}
bool AppleProvider::try_gid_status(GidStatus &status) {
    // Slow-sampler path only: a blocking acquisition here would put the verbs
    // lock in front of every 1 ms packet tick.
    if (!lock_ || !IOLockTryLock(lock_)) return false;
    status = {gid_live_, gid_adds_, gid_deletes_};
    IOLockUnlock(lock_);
    return true;
}
// Every queue pair held, for `realmlx5 rdma qp`: at most `room` records
// written, `total` how many there are. False when the verbs lock is busy.
bool AppleProvider::try_qp_report(realmlx5_qp_report *out, size_t room, uint32_t &total) {
    // Slow-sampler path only, as try_gid_status.
    if (!lock_ || !IOLockTryLock(lock_)) return false;
    total = 0;
    for (auto *node = qps_; node; node = node->next) {
        const HardwareQP &qp = node->hardware;
        if (total++ >= room) continue;
        realmlx5_qp_report &r = out[total - 1];
        memset(&r, 0, sizeof(r));
        // A DC target has no number until it is ready to receive.
        r.qpn = qp.object.live ? qp.object.id : 0;
        r.remote_qpn = node->connection.remote_qpn;
        r.pid = qp.owner_pid;
        memcpy(r.name, qp.owner_name, sizeof(r.name));
        r.type = uint8_t(node->dct || qp.dc == 2 ? REALMLX5_QP_DC_TARGET
                         : qp.dc                 ? REALMLX5_QP_DC_INITIATOR
                         : qp.xrc == 2           ? REALMLX5_QP_XRC_TARGET
                         : qp.xrc                ? REALMLX5_QP_XRC_INITIATOR
                         : qp.datagram           ? REALMLX5_QP_UD
                         : qp.uc                 ? REALMLX5_QP_UC
                                                 : REALMLX5_QP_RC);
        r.state = uint8_t(qp.state);
        r.direct = qp.user_posted;
        r.out_bytes = qp.moved_out;
        r.in_bytes = qp.moved_in;
        r.requests = qp.moved_requests;
        // One its owner posts to: the counts its owner keeps, read as they
        // stand. They are that process's word, and only shown.
        if (qp.user_posted && qp.object.live && qp.buffer.cpu && qp.layout.map_bytes) {
            realmlx5_qp_counts counts;
            memcpy(&counts, qp.buffer.cpu + qp.layout.dbr_offset + REALMLX5_QP_COUNTS_OFFSET, sizeof(counts));
            r.out_bytes = counts.out_bytes;
            r.in_bytes = counts.in_bytes;
            r.requests = counts.requests;
        }
    }
    IOLockUnlock(lock_);
    return true;
}
// Every holder of the device and what it has made, for `realmlx5 rdma
// procs`: at most `room` records, `total` how many there are. False when
// the verbs lock is busy.
bool AppleProvider::try_holder_report(realmlx5_holder_report *out, size_t room, uint32_t &total) {
    if (!lock_ || !IOLockTryLock(lock_)) return false;
    total = 0;
    // The kernel's own first, kept only if it turns out to hold something;
    // then the contexts, in the order of their list.
    const Context *of[REALMLX5_HOLDER_REPORT_MAX] = {};
    if (room) memset(out, 0, sizeof(*out));
    size_t rows = room ? 1 : 0;
    for (auto *context = contexts_; context; context = context->next) {
        if (rows >= room || rows >= REALMLX5_HOLDER_REPORT_MAX) {
            ++total;
            continue;
        }
        realmlx5_holder_report &r = out[rows];
        memset(&r, 0, sizeof(r));
        r.pid = context->owner_pid;
        memcpy(r.name, context->owner_name, sizeof(r.name));
        of[rows++] = context;
    }
    // The record a context's things are counted in: the kernel's for none,
    // and for a context past the room.
    const auto row = [&](const Context *context) -> realmlx5_holder_report * {
        if (!rows) return nullptr;
        for (size_t i = 1; context && i < rows; ++i)
            if (of[i] == context) return &out[i];
        return context ? nullptr : &out[0];
    };
    bool kernel = false;
    const auto count = [&](const Context *context, uint32_t realmlx5_holder_report::*field) {
        if (auto *r = row(context)) {
            ++(r->*field);
            if (!context) kernel = true;
        }
    };
    for (auto *pd = pds_; pd; pd = pd->next)
        count(pd->context, &realmlx5_holder_report::pds);
    for (auto *cq = cqs_; cq; cq = cq->next)
        count(cq->context, &realmlx5_holder_report::cqs);
    for (auto *qp = qps_; qp; qp = qp->next)
        if (qp->pd) count(qp->pd->context, &realmlx5_holder_report::qps);
    for (auto *srq = srqs_; srq; srq = srq->next)
        if (srq->pd) count(srq->pd->context, &realmlx5_holder_report::srqs);
    for (auto *mr = mrs_; mr; mr = mr->next) {
        const Context *context = mr->pd ? mr->pd->context : nullptr;
        count(context, &realmlx5_holder_report::mrs);
        if (auto *r = row(context)) {
            r->registered_bytes += mr->length;
            r->pinned_bytes += mr->counted;
        }
    }
    // The kernel's record goes when it holds nothing: the rest move up.
    if (rows && !kernel) {
        memmove(out, out + 1, (rows - 1) * sizeof(*out));
        --rows;
    }
    // Command channels, each with the registrations made on it.
    for (unsigned i = 0; i < user_channel_limit; ++i) {
        const UserChannel &channel = user_channels_[i];
        if (!channel.open) continue;
        if (rows >= room) {
            ++total;
            continue;
        }
        realmlx5_holder_report &r = out[rows++];
        memset(&r, 0, sizeof(r));
        r.pid = channel.opener_pid;
        r.channel = 1;
        memcpy(r.name, channel.opener_name, sizeof(r.name));
        for (unsigned m = 0; channel.memory && m < user_memory_limit; ++m)
            if (channel.memory[m].object.live) ++r.mrs;
    }
    total += uint32_t(rows);
    IOLockUnlock(lock_);
    return true;
}
void AppleProvider::dispatch_port_event(bool active) {
    // ib_dispatch_event copies 24 bytes and reads the event at +0x10;
    // its cache task reads the element's port at +8.
    struct Event {
        ib_device *device;
        uint64_t port;
        uint32_t event, pad;
    };
    static_assert(sizeof(Event) == 24, "Apple event ABI");
    if (device_) {
        Event event{device_, 1, active ? 9u : 10u, 0};
        ib_dispatch_event(&event);
    }
    user_port_event(active ? user_event_link_up : user_event_link_down);
}
IOReturn AppleProvider::reset_function() {
    if (!hca_) return kIOReturnNotReady;
    if (!command_lock_) return hca_->transport.reset_function();
    CommandGuard guard(this);
    return hca_->transport.reset_function();
}
unsigned AppleProvider::holders() {
    if (!lock_) return 0;
    Guard guard(this);
    unsigned count = 0;
    // Only what a living process still has: a context the family has not
    // closed, and a channel with a connection. What a process that has
    // gone left behind (a context kept by objects that could not be
    // destroyed while the port was quarantined, and the channel it had
    // joined) is nobody's to close: the stop reclaims it.
    for (auto *context = contexts_; context; context = context->next)
        if (context->core) ++count;
    for (const auto &channel : user_channels_)
        if (channel.open && channel.connections) ++count;
    return count;
}
// The data calls a process makes through the family in a loop: posts, polls
// and arms. Counted from before the provider's lock is asked for, so that the
// driver can wait for them at a removal.
static int32_t data_calls;
namespace {
struct DataCall {
    DataCall() { __atomic_add_fetch(&data_calls, 1, __ATOMIC_ACQ_REL); }
    ~DataCall() { __atomic_sub_fetch(&data_calls, 1, __ATOMIC_ACQ_REL); }
};
} // namespace
// When a device goes, the family ends each process's objects on it without
// waiting for a call that process has in flight, and it does so as soon as
// the termination reaches its user clients, which is before willTerminate.
// Seen in a virtual machine guest with a function taken from it during a
// transfer (2026-12-31): a poll came back to a completion queue the family
// had freed meanwhile and the family faulted on it; and, once polls were
// refused first, the process's own destroy calls after the error met the
// family's close and the kernel stopped on the family's lock. So when the
// driver hears of its own termination (terminate, requestTerminate), before
// the family does, it refuses the data calls and then waits for the
// processes to act on that: until none has the device open any more, then
// until no data call is in flight, and a moment for the last close to
// return. A process that stops at the first error and closes is out of the
// family by then. One that holds the device open and still makes calls
// after errors is not covered. The wait is bounded: one second for an open
// device, which is also what an idle process that never closes costs.
void AppleProvider::refuse_data_calls() {
    __atomic_store_n(&data_refused_, true, __ATOMIC_RELEASE);
    bool open = true;
    for (unsigned waited = 0; waited < 1000 && open; ++waited) {
        {
            Guard guard(this);
            open = contexts_ != nullptr;
        }
        if (open) IOSleep(1);
    }
    unsigned quiet = 0;
    for (unsigned waited = 0; waited < 250 && quiet < 5; ++waited) {
        quiet = __atomic_load_n(&data_calls, __ATOMIC_ACQUIRE) ? 0 : quiet + 1;
        IOSleep(1);
    }
    if (!open) IOSleep(10);
}
void AppleProvider::quiesce() {
    // Stop the Ethernet software path before the RDMA clients are quiesced: no
    // new output() is admitted and the timer skips both service halves. The
    // same lock orders this against a concurrent ip start publishing admission.
    // The processes that listen hear it first: nothing they hold will work
    // from here on.
    user_port_event(user_event_removal);
    Guard guard(this);
    quiescing_ = true;
    if (hca_) hca_->faults_elsewhere = false; // from here a fault is answered as failed
    if (events_lock_) {
        IOLockLock(events_lock_);
        completion_closed_ = true;
        IOLockUnlock(events_lock_);
    }
    if (eth_fifo_lock_) {
        IOSimpleLockLock(eth_fifo_lock_);
        eth_admitted_.set_ordered(false);
        __atomic_add_fetch(&eth_epoch_, 1, __ATOMIC_RELAXED);
        IOSimpleLockUnlock(eth_fifo_lock_);
    } else {
        eth_admitted_.set_ordered(false);
        __atomic_add_fetch(&eth_epoch_, 1, __ATOMIC_RELAXED);
    }
    for (auto *cq = cqs_; cq; cq = cq->next)
        if (cq->hardware.buffer.cpu && cq->hardware.observer)
            realmlx5_cq_set_live(cq->hardware.buffer.cpu, cq->hardware.log_entries, 0);
    ethernet_tx_wake_all();
    // In the original model a send service holds this lock, so it is out by
    // now. A lane owner does not: wait for the ones that were let in before
    // admission closed, so that none rings a doorbell after this returns
    // (the device may be powered down or gone next). They take no lock this
    // thread holds and each is bounded by eight frames.
    if (__atomic_load_n(&eth_tx_lanes_, __ATOMIC_ACQUIRE) && eth_fifo_lock_) {
        for (unsigned attempt = 0; attempt < 500; ++attempt) {
            IOSimpleLockLock(eth_fifo_lock_);
            const bool idle = eth_tx_pins_.idle();
            IOSimpleLockUnlock(eth_fifo_lock_);
            if (idle) break;
            IOSleep(1);
        }
    }
}
bool AppleProvider::dispose() {
    if (!device_) return true;
    // A verified restored or failed-original fence may be torn down without
    // reactivation; target applied/staging hardware must be rolled back first.
    if (mtu_target_ && mtu_stage_ != MtuStage::restored && mtu_stage_ != MtuStage::faulted) return false;
    if (contexts_ || pds_ || cqs_ || qps_ || mrs_ || xrcds_ || orphan_uars_) return false;
    for (const auto &channel : user_channels_)
        if (channel.context.objects) return false;
    if (network_) {
        if (ib_device_set_netdev(device_, nullptr, 1)) return false;
        free_netdev(network_);
        network_ = nullptr;
        gid_live_ = false;
        for (auto &slot : gid_table_)
            slot = GidSlot{};
        gid_wanted_ = false;
    }
    aggregate_ = Aggregate::own;
    memset(aggregate_source_, 0, sizeof(aggregate_source_));
    partner_link_ = false;
    port_notify_ = nullptr;
    port_notify_context_ = nullptr;
    ib_dealloc_device(device_);
    device_ = nullptr;
    hca_->faults_elsewhere = false;
    hca_ = nullptr;
    mtu_ifnet_ = nullptr;
    mtu_index_ = 0;
    mtu_generation_ = 0;
    mtu_current_ = 0;
    mtu_maximum_ = 0;
    mtu_target_ = 0;
    mtu_stage_ = MtuStage::none;
    mtu_restored_generation_ = 0;
    mtu_attempted_ = false;
    mtu_hw_touched_ = false;
    mtu_original_valid_ = false;
    mtu_original_maximum_ = 0;
    mtu_original_admin_ = 0;
    mtu_original_oper_ = 0;
    mtu_original_vport_ = 0;
    mtu_target_readback_ = {};
    mtu_claim_valid_ = false;
    mtu_claim_token_ = 0;
    mtu_claim_binding_generation_ = 0;
    mtu_claim_settle_generation_ = 0;
    mtu_claim_bytes_ = 0;
    mtu_claim_readback_ = {};
    mapping_quota_->release();
    mapping_quota_ = nullptr;
    // Every list is empty, so are the tables.
    mr_index_.release();
    qp_cores_.release();
    cq_cores_.release();
    port_active_ = false;
    port_valid_ = false;
    port_rate_mbps_ = 0;
    release_locks();
    memset(operations_, 0, sizeof(operations_));
    return true;
}
size_t AppleProvider::orphan_count() const {
    size_t n = 0;
    for (auto *p = pds_; p; p = p->next)
        n += !p->core;
    for (auto *p = cqs_; p; p = p->next)
        n += !p->core;
    for (auto *p = qps_; p; p = p->next)
        n += !p->core;
    for (auto *p = srqs_; p; p = p->next)
        n += !p->core;
    for (auto *p = mrs_; p; p = p->next)
        n += !p->core;
    for (auto *p = mws_; p; p = p->next)
        n += !p->core;
    return n;
}
AppleProvider::UserChannel *AppleProvider::user_channel(uint64_t token) {
    const unsigned index = unsigned(token & 0xff);
    if (!index || index > user_channel_limit) return nullptr;
    UserChannel &channel = user_channels_[index - 1];
    return channel.open && channel.generation == uint32_t(token >> 8) ? &channel : nullptr;
}
void AppleProvider::user_release(UserChannel &channel) {
    user_watch_clear(unsigned(&channel - user_channels_));
    if (channel.context.objects) IOFreeData(channel.context.objects, user_object_limit * sizeof(cx5::UserObject));
    if (channel.memory) IOFreeData(channel.memory, user_memory_limit * sizeof(UserMemoryEntry));
    if (channel.matches) {
        IOFreeData(channel.matches, user_match_limit * sizeof(UserMatch));
        channel.matches = nullptr;
    }
    if (channel.queues) {
        IOFreeData(channel.queues, user_object_limit * sizeof(UserQueue));
        channel.queues = nullptr;
    }
    channel.context = {};
    channel.memory = nullptr;
    channel.open = false;
}
void AppleProvider::user_watch_set(unsigned slot, uint32_t cqn, bool watch, bool qp) {
    if (!events_lock_) return;
    IOLockLock(events_lock_);
    UserWatch *free_entry = nullptr;
    for (auto &entry : user_watch_) {
        if (entry.used && entry.cqn == cqn && entry.qp == qp) {
            if (watch)
                entry.slot = uint8_t(slot);
            else
                entry = {};
            free_entry = nullptr;
            watch = false;
            break;
        }
        if (!entry.used && !free_entry) free_entry = &entry;
    }
    // A full list leaves the queue unreported: its process polls it.
    if (watch && free_entry) {
        free_entry->used = true;
        free_entry->qp = qp;
        free_entry->cqn = cqn;
        free_entry->slot = uint8_t(slot);
    }
    IOLockUnlock(events_lock_);
}
void AppleProvider::user_watch_clear(unsigned slot) {
    if (!events_lock_) return;
    IOLockLock(events_lock_);
    for (auto &entry : user_watch_)
        if (entry.used && entry.slot == slot) entry = {};
    user_event_targets_[slot] = {};
    IOLockUnlock(events_lock_);
}
// From the completion interrupt, with events_lock_ held.
void AppleProvider::user_event_deliver(void *self, uint32_t cqn) {
    auto *p = static_cast<AppleProvider *>(self);
    for (const auto &entry : p->user_watch_) {
        if (!entry.used || entry.qp || entry.cqn != cqn) continue;
        const UserEventTarget target = p->user_event_targets_[entry.slot];
        // A verbs queue that is watched is told by completion_deliver.
        bool verbs = false;
        for (auto *node = p->event_cqs_; node; node = node->event_next)
            if (node->hardware.object.live && node->hardware.object.id == cqn) verbs = true;
        if (verbs) break;
        if (target.deliver) target.deliver(target.context, cqn);
        return;
    }
    // Not one a process made with a command of its own: a joined context's
    // completion queue with a channel.
    completion_deliver(self, cqn);
}
// An event about a queue pair a process made with a command of its own: the
// process is told the device's event number with the queue pair's
// (REALMLX5_DEVX_EVENT_QP in realmlx5_devx.h). With events_lock_ held.
bool AppleProvider::user_qp_event(uint8_t type, uint32_t qpn) {
    for (const auto &entry : user_watch_) {
        if (!entry.used || !entry.qp || entry.cqn != qpn) continue;
        const UserEventTarget target = user_event_targets_[entry.slot];
        if (target.deliver) target.deliver(target.context, (uint32_t(0x80u | type) << 24) | qpn);
        return true;
    }
    return false;
}
void AppleProvider::user_port_event(uint32_t kind) {
    if (!events_lock_) return;
    IOLockLock(events_lock_);
    for (const auto &target : user_event_targets_)
        if (target.deliver) target.deliver(target.context, kind << 24);
    IOLockUnlock(events_lock_);
}
void AppleProvider::user_events_stop(void *context) {
    if (!events_lock_ || !context) return;
    IOLockLock(events_lock_);
    for (auto &target : user_event_targets_)
        if (target.context == context) target = {};
    IOLockUnlock(events_lock_);
}
AppleProvider::UserStatus AppleProvider::user_events(uint64_t token, void (*deliver)(void *, uint32_t), void *context) {
    if (!device_ || !events_lock_) return user_failed;
    Guard guard(this);
    UserChannel *channel = user_channel(token);
    if (!channel) return user_unknown;
    if (deliver && (!ready() || !hca_->user_events())) return user_failed;
    IOLockLock(events_lock_);
    user_event_targets_[channel - user_channels_] = {deliver, deliver ? context : nullptr};
    IOLockUnlock(events_lock_);
    return user_ok;
}
// What a rule was asked to do, as firmware numbers it: the receive interface
// unless the rule drops, and the counter. False when a handle is not the
// channel's or the options make no sense.
static bool user_match_action(const Hca &hca, const Hca::UserContext &context, uint32_t tir, uint32_t options,
                              uint32_t counter, uint32_t counter_offset, uint32_t &tirn, cx5::MatchAction &action) {
    tirn = 0;
    action = cx5::MatchAction();
    if (options & 0xf8) return false;
    action.drop = (options & AppleProvider::user_match_drop) != 0;
    action.to_table = (options & AppleProvider::user_match_to_table) != 0;
    action.tagged = (options & AppleProvider::user_match_tagged) != 0;
    action.tag = options >> AppleProvider::user_match_tag_shift;
    if (!action.tagged && action.tag) return false;
    if (action.to_table) {
        // A receive table (type 0) of this process's own making.
        if (action.drop || !hca.user_object_number(context, tir, cx5::flow_table_destroy_opcode, tirn) ||
            context.objects[tir - 1].aux)
            return false;
    } else if (action.drop ? (tir != 0 || action.tagged) : !hca.user_object_number(context, tir, 0x902, tirn))
        return false;
    if (counter) {
        // One counter of the object: inside the block it was made as.
        if (!hca.user_flow_counter(context, counter, counter_offset, action.counter)) return false;
        action.counted = true;
    } else if (counter_offset)
        return false;
    return true;
}
void AppleProvider::user_flows_restore(Hca::EthernetSteering &steering) {
    if (&steering != user_steering_) return;
    for (auto &channel : user_channels_) {
        if (!channel.open) continue;
        for (auto &flow : channel.flows) {
            uint32_t tirn = 0;
            // A rule that cannot go back (its pair now taken, the queue
            // gone) is dropped: the process sees its traffic stop.
            if (!flow.tir && !flow.ethertype) tirn = Hca::to_match_table;
            if (flow.used &&
                !((tirn == Hca::to_match_table || hca_->user_object_number(channel.context, flow.tir, 0x902, tirn)) &&
                  hca_->ethernet_process_rule_add(steering, flow.mac, flow.ethertype, tirn)))
                flow.used = false;
        }
        for (unsigned i = 0; channel.matches && i < user_match_limit; ++i) {
            UserMatch &match = channel.matches[i];
            uint32_t tirn = 0;
            cx5::MatchAction action;
            if (match.used &&
                !(user_match_action(*hca_, channel.context, match.tir, match.options, match.counter,
                                    match.counter_offset, tirn, action) &&
                  hca_->ethernet_match_add(steering, match.mask, match.value, tirn, match.index, match.ahead, action)))
                match = {};
        }
    }
    // The port was claimed when its table went: claimed again, or the claim
    // is lost and macOS has the port.
    if (user_claim_ && !hca_->ethernet_claim(steering)) user_claim_ = nullptr;
}
// Command channel: steer frames for a destination MAC (and optionally one
// EtherType) to a receive interface the process made, or to its match
// table. `flow` is the handle that removes the rule.
AppleProvider::UserStatus AppleProvider::user_flow_add(uint64_t token, Hca::EthernetSteering &steering, uint32_t tir,
                                                       const uint8_t mac[6], uint16_t ethertype, uint32_t &flow) {
    flow = 0;
    if (!device_) return user_failed;
    CommandGuard command(this);
    Guard guard(this);
    UserChannel *channel = user_channel(token);
    if (!channel) return user_unknown;
    if (!ready()) return user_failed;
    uint32_t tirn = 0;
    unsigned slot = 0;
    if (!mac) return user_refused;
    if (!tir && !ethertype)
        tirn = Hca::to_match_table;
    else if (!hca_->user_object_number(channel->context, tir, 0x902, tirn))
        return user_refused;
    while (slot < user_flow_limit && channel->flows[slot].used)
        ++slot;
    if (slot == user_flow_limit) return user_full;
    user_steering_ = &steering;
    if (!hca_->ethernet_process_rule_add(steering, mac, ethertype, tirn))
        return hca_->transport.last.firmware_status && steering.live ? user_firmware : user_refused;
    UserFlow &entry = channel->flows[slot];
    entry.used = true;
    memcpy(entry.mac, mac, 6);
    entry.ethertype = ethertype;
    entry.tir = tir;
    flow = slot + 1;
    return user_ok;
}
AppleProvider::UserStatus AppleProvider::user_port_counters(uint64_t token,
                                                            uint64_t counters[Hca::port_counter_count]) {
    for (unsigned i = 0; i < Hca::port_counter_count; ++i)
        counters[i] = 0;
    if (!device_) return user_failed;
    CommandGuard command(this);
    Hca *hca = nullptr;
    {
        Guard guard(this);
        if (!user_channel(token)) return user_unknown;
        if (!ready()) return user_failed;
        hca = hca_;
    }
    if (hca->read_port_counters(counters)) return user_ok;
    return hca->transport.last.completed == 1 && hca->transport.last.firmware_status ? user_firmware : user_failed;
}
AppleProvider::UserStatus AppleProvider::user_port_discards(uint64_t token,
                                                            uint64_t counters[Hca::port_discard_count]) {
    for (unsigned i = 0; i < Hca::port_discard_count; ++i)
        counters[i] = 0;
    if (!device_) return user_failed;
    CommandGuard command(this);
    Hca *hca = nullptr;
    {
        Guard guard(this);
        if (!user_channel(token)) return user_unknown;
        if (!ready()) return user_failed;
        hca = hca_;
    }
    if (hca->read_port_discards(counters)) return user_ok;
    return hca->transport.last.completed == 1 && hca->transport.last.firmware_status ? user_firmware : user_failed;
}
AppleProvider::UserStatus AppleProvider::user_port_group(uint64_t token, uint8_t group, uint8_t priority,
                                                         uint8_t out[Hca::port_group_bytes]) {
    memset(out, 0, Hca::port_group_bytes);
    if (!device_) return user_failed;
    if (!Hca::port_group_known(group, priority)) return user_refused;
    CommandGuard command(this);
    Hca *hca = nullptr;
    {
        Guard guard(this);
        if (!user_channel(token)) return user_unknown;
        if (!ready()) return user_failed;
        hca = hca_;
    }
    if (hca->read_port_group(group, priority, out)) return user_ok;
    return hca->transport.last.completed == 1 && hca->transport.last.firmware_status ? user_firmware : user_failed;
}
AppleProvider::UserStatus AppleProvider::user_port_admin(uint64_t token, const uint8_t *in, size_t in_bytes,
                                                         uint8_t *out, size_t out_bytes, bool root,
                                                         uint32_t &device_status, uint32_t &syndrome) {
    device_status = 0;
    syndrome = 0;
    if (!device_) return user_failed;
    bool changes = false;
    if (!out || !Hca::port_admin_valid(in, in_bytes, out_bytes, changes) || (changes && !root)) return user_refused;
    CommandGuard command(this);
    Hca *hca = nullptr;
    {
        Guard guard(this);
        if (!user_channel(token)) return user_unknown;
        if (!ready()) return user_failed;
        hca = hca_;
    }
    // The port is its host's, not a virtual function's, to change. Seen on
    // the card: firmware answers a virtual function's write of pause,
    // speed or the port's state with success and changes nothing, so the
    // one asking is told here, not left believing it.
    if (changes && cx5::pci_device_virtual(hca->transport.device_id())) return user_refused;
    hca->transport.last = {};
    if (hca->port_admin(in, in_bytes, out, out_bytes)) return user_ok;
    if (hca->transport.last.completed != 1 || !hca->transport.last.firmware_status) return user_failed;
    device_status = hca->transport.last.firmware_status;
    syndrome = hca->transport.last.syndrome;
    return user_firmware;
}
AppleProvider::UserStatus AppleProvider::user_module_read(uint64_t token, uint8_t i2c, uint8_t page, uint16_t offset,
                                                          uint8_t length, uint8_t *out, uint8_t &module_status) {
    module_status = 0;
    if (!device_) return user_failed;
    if (!Hca::module_read_valid(i2c, offset, length)) return user_refused;
    memset(out, 0, length);
    CommandGuard command(this);
    Hca *hca = nullptr;
    {
        Guard guard(this);
        if (!user_channel(token)) return user_unknown;
        if (!ready()) return user_failed;
        hca = hca_;
    }
    if (hca->read_module(i2c, page, offset, length, out, module_status)) return user_ok;
    return hca->transport.last.completed == 1 && hca->transport.last.firmware_status ? user_firmware : user_failed;
}
AppleProvider::UserStatus AppleProvider::user_rate_add(uint64_t token, const uint8_t context[Hca::rate_context_bytes],
                                                       uint32_t &index) {
    index = 0;
    if (!device_) return user_failed;
    CommandGuard command(this);
    Guard guard(this);
    UserChannel *channel = user_channel(token);
    if (!channel) return user_unknown;
    if (!ready()) return user_failed;
    unsigned slot = 0;
    while (slot < user_rate_limit && channel->rates[slot])
        ++slot;
    if (slot == user_rate_limit) return user_full;
    uint16_t made = 0;
    switch (hca_->rate_add(context, made)) {
    case Hca::UserResult::ok:
        channel->rates[slot] = made;
        index = made;
        return user_ok;
    case Hca::UserResult::firmware: return user_firmware;
    case Hca::UserResult::full: return user_full;
    case Hca::UserResult::failed: return user_failed;
    default: return user_refused;
    }
}
AppleProvider::UserStatus AppleProvider::user_rate_remove(uint64_t token, uint32_t index) {
    if (!device_) return user_failed;
    CommandGuard command(this);
    Guard guard(this);
    UserChannel *channel = user_channel(token);
    if (!channel) return user_unknown;
    for (auto &rate : channel->rates) {
        if (!index || rate != index) continue;
        // Firmware refuses while a send queue still names it.
        if (!hca_->rate_remove(rate)) return hca_->transport.last.firmware_status ? user_firmware : user_failed;
        rate = 0;
        return user_ok;
    }
    return user_unknown;
}
AppleProvider::UserStatus AppleProvider::user_pause(uint64_t token, bool receive, bool transmit) {
    if (!device_) return user_failed;
    CommandGuard command(this);
    Hca *hca = nullptr;
    {
        Guard guard(this);
        if (!user_channel(token)) return user_unknown;
        if (!ready()) return user_failed;
        hca = hca_;
    }
    if (hca->set_port_pause(receive, transmit)) return user_ok;
    return hca->transport.last.completed == 1 && hca->transport.last.firmware_status ? user_firmware : user_failed;
}
AppleProvider::UserStatus AppleProvider::user_match_add(uint64_t token, Hca::EthernetSteering &steering, uint32_t tir,
                                                        const uint8_t mask[cx5::ethernet_match_bytes],
                                                        const uint8_t value[cx5::ethernet_match_bytes], uint32_t &flow,
                                                        bool ahead, uint32_t options, uint32_t counter,
                                                        uint32_t counter_offset) {
    flow = 0;
    if (!device_) return user_failed;
    CommandGuard command(this);
    Guard guard(this);
    UserChannel *channel = user_channel(token);
    if (!channel) return user_unknown;
    if (!ready()) return user_failed;
    uint32_t tirn = 0;
    cx5::MatchAction action;
    if (!mask || !value ||
        !user_match_action(*hca_, channel->context, tir, options, counter, counter_offset, tirn, action))
        return user_refused;
    if (!channel->matches) {
        channel->matches = static_cast<UserMatch *>(IOMallocZeroData(user_match_limit * sizeof(UserMatch)));
        if (!channel->matches) return user_full;
    }
    unsigned slot = 0;
    while (slot < user_match_limit && channel->matches[slot].used)
        ++slot;
    if (slot == user_match_limit) return user_full;
    user_steering_ = &steering;
    hca_->transport.last = {};
    uint16_t index = 0;
    if (!hca_->ethernet_match_add(steering, mask, value, tirn, index, ahead, action))
        return hca_->transport.last.completed == 1 && hca_->transport.last.firmware_status ? user_firmware
                                                                                           : user_refused;
    UserMatch &entry = channel->matches[slot];
    entry.used = true;
    entry.ahead = ahead;
    entry.index = index;
    entry.tir = tir;
    entry.options = options;
    entry.counter = counter;
    entry.counter_offset = counter_offset;
    memcpy(entry.mask, mask, sizeof(entry.mask));
    memcpy(entry.value, value, sizeof(entry.value));
    flow = slot + 1;
    return user_ok;
}
AppleProvider::UserStatus AppleProvider::user_match_remove(uint64_t token, uint32_t flow) {
    if (!device_) return user_failed;
    CommandGuard command(this);
    Guard guard(this);
    UserChannel *channel = user_channel(token);
    if (!channel || !channel->matches || !flow || flow > user_match_limit || !channel->matches[flow - 1].used)
        return user_unknown;
    UserMatch &entry = channel->matches[flow - 1];
    if (user_steering_ && !hca_->ethernet_match_remove(*user_steering_, entry.index)) return user_failed;
    entry = {};
    return user_ok;
}
// Command channel: send what one of the process's send queues transmits
// through one of its own transmit flow tables.
AppleProvider::UserStatus AppleProvider::user_transmit_add(uint64_t token, uint32_t queue, uint32_t table,
                                                           uint32_t &flow) {
    flow = 0;
    if (!device_) return user_failed;
    CommandGuard command(this);
    Guard guard(this);
    UserChannel *channel = user_channel(token);
    if (!channel) return user_unknown;
    if (!ready()) return user_failed;
    // A send queue and a transmit table (type 1), both this channel's own.
    uint32_t sqn = 0, number = 0;
    if (!hca_->user_object_number(channel->context, queue, 0x906, sqn) ||
        !hca_->user_object_number(channel->context, table, cx5::flow_table_destroy_opcode, number) ||
        channel->context.objects[table - 1].aux != uint32_t(cx5::ethernet_flow_table_type_nic_tx) << 24)
        return user_refused;
    sqn &= 0xffffff;
    unsigned slot = user_transmit_limit;
    for (unsigned i = 0; i < user_transmit_limit; ++i) {
        if (channel->transmits[i].used && channel->transmits[i].queue == queue) return user_refused;
        if (!channel->transmits[i].used && slot == user_transmit_limit) slot = i;
    }
    if (slot == user_transmit_limit) return user_full;
    hca_->transport.last = {};
    uint16_t index = 0;
    if (!hca_->transmit_rule_add(sqn, number, index)) {
        if (hca_->transport.last.completed == 1 && hca_->transport.last.firmware_status) return user_firmware;
        return hca_->transport.quarantined ? user_failed : user_full;
    }
    channel->transmits[slot] = {true, index, queue, table};
    flow = slot + 1;
    return user_ok;
}
AppleProvider::UserStatus AppleProvider::user_transmit_remove(uint64_t token, uint32_t flow) {
    if (!device_) return user_failed;
    CommandGuard command(this);
    Guard guard(this);
    UserChannel *channel = user_channel(token);
    if (!channel || !flow || flow > user_transmit_limit || !channel->transmits[flow - 1].used) return user_unknown;
    UserTransmit &entry = channel->transmits[flow - 1];
    // The entry first; a table firmware would not yet let go of is asked
    // for again when the next entry goes or the channel closes.
    const uint16_t index = entry.index;
    const unsigned before = hca_->transmit_rules();
    const bool gone = hca_->transmit_rule_remove(index);
    if (!gone && hca_->transmit_rules() == before) return user_failed;
    entry = {};
    return user_ok;
}
AppleProvider::UserStatus AppleProvider::user_claim(uint64_t token, Hca::EthernetSteering &steering, bool lacp) {
    if (!device_) return user_failed;
    CommandGuard command(this);
    Guard guard(this);
    UserChannel *channel = user_channel(token);
    if (!channel) return user_unknown;
    if (!ready()) return user_failed;
    if (user_claim_) return user_claim_ == channel ? user_ok : user_refused;
    user_steering_ = &steering;
    hca_->transport.last = {};
    steering.claim_lacp_user = lacp;
    if (!hca_->ethernet_claim(steering))
        return hca_->transport.last.completed == 1 && hca_->transport.last.firmware_status ? user_firmware
                                                                                           : user_refused;
    user_claim_ = channel;
    return user_ok;
}
AppleProvider::UserStatus AppleProvider::user_release(uint64_t token) {
    if (!device_) return user_failed;
    CommandGuard command(this);
    Guard guard(this);
    UserChannel *channel = user_channel(token);
    if (!channel || user_claim_ != channel) return user_unknown;
    if (user_steering_ && !hca_->ethernet_release(*user_steering_)) return user_failed;
    user_claim_ = nullptr;
    return user_ok;
}
AppleProvider::UserStatus AppleProvider::user_watch_cq(uint64_t token, uint32_t cqn, bool watch) {
    if (!device_) return user_failed;
    Guard guard(this);
    auto *channel = user_channel(token);
    if (!channel) return user_unknown;
    const unsigned slot = unsigned(channel - user_channels_);
    if (!watch) {
        // Only a watch of this connection's.
        bool mine = false;
        IOLockLock(events_lock_);
        for (const auto &entry : user_watch_)
            if (entry.used && !entry.qp && entry.cqn == cqn && entry.slot == slot) mine = true;
        IOLockUnlock(events_lock_);
        if (!mine) return user_refused;
        user_watch_set(slot, cqn, false);
        return user_ok;
    }
    for (auto *node = cqs_; node; node = node->next) {
        if (!node->hardware.object.live || node->hardware.object.id != cqn) continue;
        if (!node->hardware.events || !node->context || !node->context->task || node->context->task != channel->opener)
            return user_refused;
        user_watch_set(slot, cqn, true);
        return user_ok;
    }
    return user_refused;
}
AppleProvider::UserStatus AppleProvider::user_clock(uint64_t token, uint64_t &ticks) {
    ticks = 0;
    if (!device_) return user_failed;
    Guard guard(this);
    if (!user_channel(token)) return user_unknown;
    return ready() && hca_->read_clock(ticks) ? user_ok : user_failed;
}
AppleProvider::UserStatus AppleProvider::user_attach(uint64_t token) {
    if (!device_) return user_failed;
    Guard guard(this);
    UserChannel *channel = user_channel(token);
    if (!channel) return user_unknown;
    if (channel->holders >= user_holder_limit) return user_full;
    ++channel->holders;
    ++channel->connections;
    return user_ok;
}
// Command channel: the port as the process may see it (address, MTU, link,
// rate, pause). Reads registers without holding the state lock.
AppleProvider::UserStatus AppleProvider::user_port(uint64_t token, UserPort &port) {
    port = {};
    if (!device_) return user_failed;
    CommandGuard command(this);
    Hca *hca = nullptr;
    {
        Guard guard(this);
        if (!user_channel(token)) return user_unknown;
        if (!ready()) return user_failed;
        hca = hca_;
    }
    // Register reads take a while; nothing else waits on the state lock for them.
    bool active = false, physical = false, valid = false;
    if (!hca->port_active(active, physical, valid) || !valid) return user_failed;
    memcpy(port.mac, hca->mac, 6);
    port.mtu = uint16_t(hca->ethernet_mtu);
    port.carrier = physical;
    port.active = active;
    Hca::PortMedia media;
    // This firmware leaves the data-rate field empty; the rate is then the
    // one the operational mode names, as for the system interface.
    if (physical && hca->read_port_media(media)) {
        port.rate_mbps = media.rate_100mbps ? uint32_t(media.rate_100mbps) * 100u
                                            : uint32_t(managed_media(media).speed / 1000000ull);
        port.pause = media.pause;
        port.pause_known = true;
        port.pause_receive = media.pause_receive;
        port.pause_transmit = media.pause_transmit;
    }
    return user_ok;
}
AppleProvider::UserStatus AppleProvider::user_flow_remove(uint64_t token, uint32_t flow) {
    if (!device_) return user_failed;
    CommandGuard command(this);
    Guard guard(this);
    UserChannel *channel = user_channel(token);
    if (!channel || !flow || flow > user_flow_limit || !channel->flows[flow - 1].used) return user_unknown;
    UserFlow &entry = channel->flows[flow - 1];
    if (user_steering_ && !hca_->ethernet_process_rule_remove(*user_steering_, entry.mac, entry.ethertype))
        return user_failed;
    entry = {};
    return user_ok;
}
bool AppleProvider::user_channel_close(UserChannel &channel) {
    return user_channel_empty(channel) && hca_->user_context_close(channel.context);
}
// Everything the process made through the channel goes; the identity stays
// for the contexts still joined to it.
bool AppleProvider::user_channel_empty(UserChannel &channel) {
    // Whoever was listening may be gone by the time this returns.
    user_watch_clear(unsigned(&channel - user_channels_));
    if (!hca_) return false;
    // The port goes back to macOS before the rules that fed this process go.
    if (user_claim_ == &channel) {
        if (user_steering_ && !hca_->ethernet_release(*user_steering_)) return false;
        user_claim_ = nullptr;
    }
    // The ways out before the send queues and tables they name: a send
    // queue's number may be given to another owner once it is destroyed.
    for (auto &transmit : channel.transmits) {
        if (!transmit.used) continue;
        const unsigned before = hca_->transmit_rules();
        if (!hca_->transmit_rule_remove(transmit.index) && hca_->transmit_rules() == before) return false;
        transmit = {};
    }
    // An emptied table that was left is asked for again, but it is the
    // port's and not this channel's: a channel does not stay open for it.
    (void)hca_->transmit_rule_remove(0);
    // Rules first: they point at the process's receive interface.
    for (auto &flow : channel.flows) {
        if (!flow.used) continue;
        if (user_steering_ && !hca_->ethernet_process_rule_remove(*user_steering_, flow.mac, flow.ethertype))
            return false;
        flow = {};
    }
    for (unsigned i = 0; channel.matches && i < user_match_limit; ++i) {
        UserMatch &match = channel.matches[i];
        if (!match.used) continue;
        if (user_steering_ && !hca_->ethernet_match_remove(*user_steering_, match.index)) return false;
        match = {};
    }
    if (!hca_->user_objects_close(channel.context)) return false;
    // No send queue names a rate now.
    for (auto &rate : channel.rates) {
        if (rate && !hca_->rate_remove(rate)) return false;
        rate = 0;
    }
    // Nothing refers to the memory now. An entry firmware will not confirm
    // gone keeps its pages pinned: the device may still reach them.
    for (unsigned i = 0; channel.memory && i < user_memory_limit; ++i) {
        UserMemoryEntry &entry = channel.memory[i];
        if (!entry.memory.pinned()) continue;
        if (!hca_->user_memory_destroy(channel.context, entry.object)) return false;
        entry.memory.release();
    }
    return true;
}
AppleProvider::UserStatus AppleProvider::user_memory_add(uint64_t token, task_t task, uint64_t address, uint64_t length,
                                                         bool writable, unsigned largest_log_page, uint32_t &handle,
                                                         uint32_t &id, UserMemoryShape *shape) {
    handle = id = 0;
    if (shape) *shape = {};
    if (!device_) return user_failed;
    if (!task || !length || length > max_mr_bytes || address > UINT64_MAX - length ||
        (largest_log_page && (largest_log_page < 12 || largest_log_page > 30)))
        return user_refused;
    // Pin and map before taking the locks: wiring a large range takes time
    // and nothing else should wait on it.
    UserMemory pinned;
#ifdef CX5_NATIVE_TEST
    IOMapper *mapper = nullptr;
#else
    IOMapper *mapper = hca_->transport.mapper();
#endif
    if (pinned.pin_task(task, mapper, address, length, writable)) return user_refused;
    size_t capacity = (cx5::max_command_bytes - cx5::user_memory_header_bytes) / 8;
    const uint64_t smallest = (length >> 12) + 8;
    if (smallest > capacity)
        capacity = smallest < cx5::max_long_mkey_pages ? size_t(smallest) : cx5::max_long_mkey_pages;
    auto *pages = static_cast<uint64_t *>(IOMallocData(capacity * sizeof(uint64_t)));
    size_t count = 0;
    unsigned log_page = 0;
    UserStatus status = user_ok;
    if (!pages || pinned.translate(address, pages, capacity, count, log_page, largest_log_page)) status = user_full;
    if (status == user_ok) {
        CommandGuard command(this);
        Guard guard(this);
        UserChannel *channel = user_channel(token);
        unsigned slot = 0;
        if (!channel)
            status = user_unknown;
        else if (!ready())
            status = user_failed;
        else {
            if (!channel->memory)
                channel->memory =
                    static_cast<UserMemoryEntry *>(IOMallocZeroData(user_memory_limit * sizeof(UserMemoryEntry)));
            while (channel->memory && slot < user_memory_limit && channel->memory[slot].memory.pinned())
                ++slot;
            if (!channel->memory || slot == user_memory_limit) status = user_full;
        }
        if (status == user_ok) {
            UserMemoryEntry &entry = channel->memory[slot];
            entry.object = {};
            if (hca_->user_memory_create(channel->context, entry.object, pages, count, log_page,
                                         uint32_t(address & ((uint64_t(1) << log_page) - 1)), writable)) {
                entry.memory = pinned;
                pinned = UserMemory{}; // the entry owns the pin now
                handle = slot + 1;
                id = entry.object.id;
                if (shape) *shape = {log_page, uint32_t(count), uint32_t(address & ((uint64_t(1) << log_page) - 1))};
            } else if (hca_->transport.quarantined) {
                // Firmware may have taken it: keep the pages where they are.
                entry.memory = pinned;
                pinned = UserMemory{};
                status = user_failed;
            } else
                status = hca_->transport.last.firmware_status ? user_firmware : user_failed;
        }
    }
    if (pages) IOFreeData(pages, capacity * sizeof(uint64_t));
    if (pinned.pinned()) pinned.release();
    return status;
}
AppleProvider::UserStatus AppleProvider::user_memory_remove(uint64_t token, uint32_t handle) {
    if (!device_) return user_failed;
    CommandGuard command(this);
    Guard guard(this);
    UserChannel *channel = user_channel(token);
    if (!channel || !channel->memory || !handle || handle > user_memory_limit ||
        !channel->memory[handle - 1].memory.pinned() || !channel->memory[handle - 1].object.live)
        return user_unknown;
    UserMemoryEntry &entry = channel->memory[handle - 1];
    if (!hca_->user_memory_destroy(channel->context, entry.object))
        return hca_->transport.last.firmware_status ? user_firmware : user_failed;
    entry.memory.release();
    return user_ok;
}
AppleProvider::UserStatus AppleProvider::user_event_queue(uint64_t token, uint32_t &number) {
    number = 0;
    if (!device_) return user_failed;
    Guard guard(this);
    if (!user_channel(token)) return user_unknown;
    // The one made under the shared identity; the kernel's own is not
    // visible to a process's completion queue.
    if (!ready() || !hca_->user_eqn()) return user_failed;
    number = hca_->user_eqn();
    return user_ok;
}
AppleProvider::UserStatus AppleProvider::user_open(uint64_t &token, bool privileged) {
    token = 0;
    if (!device_) return user_failed;
    CommandGuard command(this);
    Guard guard(this);
    if (!ready()) return user_failed;
    for (unsigned i = 0; i < user_channel_limit; ++i) {
        UserChannel &channel = user_channels_[i];
        if (channel.open || channel.context.uctx.live) continue;
        auto *objects = static_cast<cx5::UserObject *>(IOMallocZeroData(user_object_limit * sizeof(cx5::UserObject)));
        if (!objects) return user_full;
        channel.context = {};
        channel.context.objects = objects;
        channel.context.capacity = user_object_limit;
        if (!hca_->user_context_open(channel.context, privileged)) {
            user_release(channel);
            return user_failed;
        }
        channel.open = true;
        channel.holders = 1;
        channel.connections = 1;
        channel.opener = current_task();
        channel.opener_pid = proc_selfpid();
        proc_selfname(channel.opener_name, int(sizeof(channel.opener_name)));
        channel.opener_name[sizeof(channel.opener_name) - 1] = 0;
        channel.generation = ++user_generation_ & 0xffffff;
        if (!channel.generation) channel.generation = ++user_generation_ & 0xffffff;
        token = (uint64_t(channel.generation) << 8) | (i + 1);
        return user_ok;
    }
    return user_full;
}
AppleProvider::UserStatus AppleProvider::user_steer(uint64_t token) {
    if (!device_) return user_failed;
    CommandGuard command(this);
    Guard guard(this);
    UserChannel *channel = user_channel(token);
    if (!channel) return user_unknown;
    if (!ready()) return user_failed;
    if (channel->context.steering) return user_ok;
    if (!hca_->user_steering_allowed || channel->context.live || channel->holders != 1 || !channel->context.uctx.live)
        return user_refused;
    if (channel->memory)
        for (unsigned i = 0; i < user_memory_limit; ++i)
            if (channel->memory[i].object.live) return user_refused;
    hca_->transport.last = {};
    if (hca_->user_context_steer(channel->context)) return user_ok;
    return hca_->transport.last.completed == 1 && hca_->transport.last.firmware_status ? user_firmware : user_failed;
}
// What a created object is, where a page fault may have to read its work
// requests: a queue pair (create_qp_in: the context at byte 24, then the
// memory's offset, number and flag) or a receive pool (create_rmp_in: the
// work queue at byte 80). Anything else clears what the slot held.
void AppleProvider::user_queue_made(UserChannel &channel, uint32_t handle, const uint8_t *in, size_t in_bytes,
                                    const uint8_t *out) {
    if (!handle || handle > user_object_limit) return;
    const uint16_t opcode = uint16_t((uint32_t(in[0]) << 8) | in[1]);
    const bool pair = opcode == 0x500 && in_bytes >= 272 && (in[268] & 0x80),
               pool = opcode == 0x90c && in_bytes >= 136 && (in[116] & 0x40);
    if (!channel.queues) {
        if (!pair && !pool) return;
        channel.queues = static_cast<UserQueue *>(IOMallocZeroData(user_object_limit * sizeof(UserQueue)));
        if (!channel.queues) return;
    }
    UserQueue &queue = channel.queues[handle - 1];
    queue = {};
    if (pair) {
        const uint8_t *qpc = in + 24;
        queue.kind = 1;
        queue.st = qpc[1];
        queue.number = cx5::read_be32(out + 8) & 0xffffff;
        queue.log_receives = (qpc[9] >> 3) & 0x0f;
        queue.receive_shift = uint8_t(4 + (qpc[9] & 7));
        queue.sends = !(qpc[10] & 0x80);
        queue.log_sends = (qpc[10] >> 3) & 0x0f;
        queue.own_receives = (qpc[172] & 7) == 0;
        queue.memory = cx5::read_be32(in + 264);
        queue.offset = cx5::read_be64(in + 256) + uint64_t((cx5::read_be32(qpc + 0x90) >> 6) & 0x3f) * 64;
    } else if (pool) {
        const uint8_t *wq = in + 80;
        queue.kind = 2;
        queue.number = cx5::read_be32(out + 8) & 0xffffff;
        queue.receive_shift = wq[33] & 0x0f;
        queue.log_receives = wq[35] & 0x1f;
        queue.memory = cx5::read_be32(wq + 44);
        queue.offset = cx5::read_be64(wq + 48) + uint64_t(wq[5] & 0x1f) * 64;
    }
}
const AppleProvider::UserQueue *AppleProvider::user_queue(uint8_t kind, uint32_t number,
                                                          const UserMemory *&memory) const {
    memory = nullptr;
    const uint16_t destroy = kind == 1 ? 0x501 : 0x90e;
    for (const auto &channel : user_channels_) {
        if (!channel.queues || !channel.memory || !channel.context.objects || !channel.context.uctx.live) continue;
        for (uint32_t i = 0; i < user_object_limit && i < channel.context.capacity; ++i) {
            const UserQueue &queue = channel.queues[i];
            if (queue.kind != kind || queue.number != number) continue;
            const cx5::UserObject &object = channel.context.objects[i];
            if (object.destroy != destroy || (object.id & 0xffffff) != number) continue;
            for (unsigned m = 0; m < user_memory_limit; ++m) {
                const UserMemoryEntry &entry = channel.memory[m];
                if (entry.object.live && entry.object.id == queue.memory && entry.memory.pinned()) {
                    memory = &entry.memory;
                    return &queue;
                }
            }
            return nullptr;
        }
    }
    return nullptr;
}
AppleProvider::UserStatus AppleProvider::user_command(uint64_t token, uint8_t *in, size_t in_bytes, uint8_t *out,
                                                      size_t out_bytes, uint32_t &handle) {
    handle = 0;
    if (!device_) return user_failed;
    CommandGuard command(this);
    Guard guard(this);
    UserChannel *channel = user_channel(token);
    if (!channel) return user_unknown;
    if (!ready()) return user_failed;
    switch (hca_->user_command(channel->context, in, in_bytes, out, out_bytes, &handle)) {
    case Hca::UserResult::ok:
        // A new completion queue is its channel's to hear about.
        if (in[0] == 0x04 && in[1] == 0x00)
            user_watch_set(unsigned(channel - user_channels_), cx5::read_be32(out + 8) & 0xffffff, true);
        if (in[0] == 0x05 && in[1] == 0x00)
            user_watch_set(unsigned(channel - user_channels_), cx5::read_be32(out + 8) & 0xffffff, true, true);
        if (handle) user_queue_made(*channel, handle, in, in_bytes, out);
        return user_ok;
    case Hca::UserResult::firmware: return user_firmware;
    case Hca::UserResult::full: return user_full;
    case Hca::UserResult::failed: return user_failed;
    default: return user_refused;
    }
}
static AppleProvider::UserStatus user_status(Hca::UserResult result) {
    switch (result) {
    case Hca::UserResult::ok: return AppleProvider::user_ok;
    case Hca::UserResult::firmware: return AppleProvider::user_firmware;
    case Hca::UserResult::full: return AppleProvider::user_full;
    case Hca::UserResult::failed: return AppleProvider::user_failed;
    case Hca::UserResult::unknown: return AppleProvider::user_unknown;
    default: return AppleProvider::user_refused;
    }
}
AppleProvider::UserStatus AppleProvider::user_icm_alloc(uint64_t token, uint32_t kind, uint32_t log_bytes,
                                                        uint32_t &handle, uint64_t &address) {
    handle = 0;
    address = 0;
    if (!device_) return user_failed;
    CommandGuard command(this);
    Guard guard(this);
    UserChannel *channel = user_channel(token);
    if (!channel) return user_unknown;
    if (!ready()) return user_failed;
    if (!channel->context.steering || kind >= Hca::icm_kinds) return user_refused;
    if (!hca_->icm_ready(kind)) {
        // The first use, on this device as it now is: what it has, and an
        // empty map of it. (A device made anew holds no piece of before.)
        uint64_t start[Hca::icm_kinds];
        uint32_t blocks[Hca::icm_kinds];
        if (!hca_->icm_query(start, blocks)) return user_failed;
        // A kind the device does not have (pattern memory before steering
        // format 1) is refused, with nothing asked of firmware.
        if (!blocks[kind]) return user_refused;
        if (icm_bits_[kind] && icm_blocks_[kind] != blocks[kind]) {
            IOFreeData(icm_bits_[kind], Hca::icm_map_bytes(icm_blocks_[kind]));
            icm_bits_[kind] = nullptr;
            icm_blocks_[kind] = 0;
        }
        if (!icm_bits_[kind]) {
            icm_bits_[kind] = static_cast<uint64_t *>(IOMallocZeroData(Hca::icm_map_bytes(blocks[kind])));
            if (!icm_bits_[kind]) return user_full;
            icm_blocks_[kind] = blocks[kind];
        } else
            memset(icm_bits_[kind], 0, Hca::icm_map_bytes(blocks[kind]));
        if (!hca_->icm_attach(kind, start[kind], blocks[kind], icm_bits_[kind])) return user_failed;
    }
    hca_->transport.last = {};
    return user_status(hca_->user_icm_alloc(channel->context, kind, log_bytes, &handle, address));
}
AppleProvider::UserStatus AppleProvider::user_icm_key(uint64_t token, uint32_t memory, uint32_t domain,
                                                      uint32_t &handle, uint32_t &key) {
    handle = 0;
    key = 0;
    if (!device_) return user_failed;
    CommandGuard command(this);
    Guard guard(this);
    UserChannel *channel = user_channel(token);
    if (!channel) return user_unknown;
    if (!ready()) return user_failed;
    hca_->transport.last = {};
    return user_status(hca_->user_icm_key(channel->context, memory, domain, &handle, key));
}
AppleProvider::UserStatus AppleProvider::user_destroy(uint64_t token, uint32_t handle) {
    if (!device_) return user_failed;
    CommandGuard command(this);
    Guard guard(this);
    UserChannel *channel = user_channel(token);
    if (!channel) return user_unknown;
    uint32_t cqn = 0, qpn = 0;
    const bool queue = hca_->user_object_number(channel->context, handle, 0x401, cqn);
    const bool pair = hca_->user_object_number(channel->context, handle, 0x501, qpn);
    // A way out goes before the send queue or the table it names does: the
    // queue's number may be another owner's next.
    for (auto &transmit : channel->transmits) {
        if (!transmit.used || (transmit.queue != handle && transmit.table != handle)) continue;
        const unsigned before = hca_->transmit_rules();
        if (!hca_->transmit_rule_remove(transmit.index) && hca_->transmit_rules() == before) return user_failed;
        transmit = {};
    }
    switch (hca_->user_object_destroy(channel->context, handle)) {
    case Hca::UserResult::ok:
        if (queue) user_watch_set(unsigned(channel - user_channels_), cqn, false);
        if (pair) user_watch_set(unsigned(channel - user_channels_), qpn, false, true);
        return user_ok;
    case Hca::UserResult::firmware: return user_firmware;
    case Hca::UserResult::unknown: return user_unknown;
    case Hca::UserResult::refused: return user_refused; // mapped into the process: it goes at close
    default: return user_failed;
    }
}
AppleProvider::UserStatus AppleProvider::user_doorbell_page(uint64_t token, uint32_t handle,
                                                            IOMemoryDescriptor *&page) {
    page = nullptr;
    if (!device_) return user_failed;
    CommandGuard command(this);
    Guard guard(this);
    UserChannel *channel = user_channel(token);
    if (!channel) return user_unknown;
    if (!ready()) return user_failed;
    uint64_t offset = 0;
    if (!hca_->user_doorbell_hold(channel->context, handle, offset)) return user_refused;
    // One 16 KiB page of the device's registers and nothing around it; the
    // transport refuses the control page and the kernel's own BlueFlame page.
    page = hca_->transport.bar_page_descriptor(offset);
    return page ? user_ok : user_failed;
}
AppleProvider::UserStatus AppleProvider::user_close(uint64_t token) {
    if (!device_) return user_failed;
    CommandGuard command(this);
    Guard guard(this);
    UserChannel *channel = user_channel(token);
    if (!channel) return user_unknown;
    if (channel->holders > 1) {
        // Another connection may still hold the channel. With the last
        // one gone, contexts joined to the channel may still be being taken
        // down, but nothing can name what the connections made: that goes
        // now. A region one of its indirect keys is laid over cannot be
        // destroyed before the key, and a context cannot go before its
        // regions; left for the last holder, the channel was never let go.
        --channel->holders;
        if (channel->connections) --channel->connections;
        if (!channel->connections && user_channel_empty(*channel)) (void)reclaim_orphans_locked();
        return user_ok;
    }
    // Dead to its process from here on, whatever firmware says.
    channel->open = false;
    channel->holders = 0;
    if (!user_channel_close(*channel)) return user_failed;
    user_release(*channel);
    return user_ok;
}
bool AppleProvider::user_close_all_locked() {
    bool clear = true;
    for (auto &channel : user_channels_) {
        channel.open = false;
        if (!channel.context.objects) continue;
        if (user_channel_close(channel))
            user_release(channel);
        else
            clear = false;
    }
    return clear;
}
void AppleProvider::user_counts(unsigned &open, unsigned &held) const {
    open = held = 0;
    for (const auto &channel : user_channels_) {
        if (channel.open)
            ++open;
        else if (channel.context.objects)
            ++held;
    }
}
bool AppleProvider::reclaim_orphans() {
    CommandGuard command(this);
    Guard guard(this);
    return reclaim_orphans_locked();
}
// Destroy what earlier exits left behind: command channels whose close the
// card refused, and verbs objects whose owner is gone. False while any of
// them still cannot be destroyed, or while the card cannot be asked.
bool AppleProvider::reclaim_orphans_locked() {
    if (!hca_ || (hca_->transport.quarantined && !hca_->transport.detached())) return false;
    sweep_orphan_uars();
    // Channels whose close firmware refused; while the device is being taken
    // down, every channel, since its process can no longer reach it.
    bool channels = true;
    if (quiescing_)
        channels = user_close_all_locked();
    else
        for (auto &channel : user_channels_)
            if (!channel.open && channel.context.objects) {
                if (user_channel_close(channel))
                    user_release(channel);
                else
                    channels = false;
            }
    if (!channels) return false;
    for (auto *p = qps_, *next = p; p; p = next) {
        next = p->next;
        if (!p->core && hca_->destroy_qp(p->hardware)) forget(p);
    }
    // After the queue pairs that took their receives from them.
    for (auto *p = srqs_, *next = p; p; p = next) {
        next = p->next;
        if (!p->core && hca_->destroy_srq(p->hardware)) forget(p);
    }
    for (auto *p = mws_, *next = p; p; p = next) {
        next = p->next;
        if (!p->core && hca_->destroy_window(p->hardware)) forget(p);
    }
    for (auto *p = mrs_, *next = p; p; p = next) {
        next = p->next;
        if (!p->core && !p->hardware.destroy(*hca_)) forget(p);
    }
    for (auto *p = cqs_, *next = p; p; p = next) {
        next = p->next;
        if (!p->core && hca_->destroy_cq(p->hardware)) forget(p);
    }
    for (auto *p = pds_, *next = p; p; p = next) {
        next = p->next;
        if (!p->core && !p->references && hca_->dealloc_pd(p->hardware)) forget(p);
    }
    return orphan_count() == 0 && !orphan_uars_;
}
// Verbs: the device's limits and capabilities, as Apple's family asks for
// them. Negative errno on failure, like every verbs entry point below.
int AppleProvider::query_device(void *device, void *attr, void *) {
    auto *p = owner(device);
    Guard guard(p);
    if (!p || !attr) return -EINVAL;
    memset(attr, 0, 0x130);
    memcpy(static_cast<uint8_t *>(attr) + 8, p->hca_->gid + 8, 8);
    // max_mr_size: no limit of the device's, as Linux reports it; a pinned
    // region is bounded by what can be wired and mapped, a paged one is not.
    write<uint64_t>(attr, 0x10, ~uint64_t(0));
    write<uint64_t>(attr, 0x18, 4096);
    write<uint32_t>(attr, 0x20, p->hca_->transport.vendor_id());
    write<uint32_t>(attr, 0x24, p->hca_->transport.device_id());
    // What a queue pair may have where its process posts to it, which is
    // what a process gets unless it asks otherwise. The pieces of a send
    // (0x48), of a receive (0x4c: the core reports the smaller of the two
    // as max_sge) and of a read (0x50).
    const bool direct = p->hca_->user_queues;
    // What one context can have, which is what its caller sizes itself
    // from (UCX's endpoint tables, for one): the device bounds are larger.
    write<uint32_t>(attr, 0x2c, context_resource_limit);
    write<uint32_t>(attr, 0x30, direct ? (1u << REALMLX5_USER_QUEUE_MAX_LOG) - 1u : max_queue_requests);
    write<uint32_t>(attr, 0x48, direct ? REALMLX5_USER_MAX_SGE : cx5::max_rdma_sge);
    write<uint32_t>(attr, 0x4c, direct ? REALMLX5_USER_MAX_RECV_SGE : 1u);
    write<uint32_t>(attr, 0x54, context_resource_limit);
    write<uint32_t>(attr, 0x58, max_cq_entries);
    write<uint32_t>(attr, 0x5c, context_mr_limit);
    write<uint32_t>(attr, 0x60, context_resource_limit);
    write<uint32_t>(attr, 0x50, direct ? REALMLX5_USER_MAX_SGE : cx5::max_rdma_sge);
    // Memory windows of both kinds (device_cap_flags bits 17 and 24), where
    // userspace posts its own requests: a bind is one of them.
    if (p->hca_->user_queues) {
        write<uint64_t>(attr, 0x38,
                        read<uint64_t>(attr, 0x38) | (uint64_t(1) << 17) | (uint64_t(1) << 20) |
                            (uint64_t(1) << 24)); // windows, XRC, the second window kind
        write<uint32_t>(attr, 0x88, window_limit);
    }
    // Read depths per queue pair, from the device's capabilities: inbound
    // reads answered (max_qp_rd_atom +0x64), all of them over every queue
    // pair (max_res_rd_atom +0x6c) and reads initiated (max_qp_init_rd_atom
    // +0x70). modify_qp programs any request up to these.
    const uint32_t responder = 1u << p->hca_->log_read_responder_max, requester = 1u << p->hca_->log_read_requester_max;
    write<uint32_t>(attr, 0x64, responder);
    write<uint32_t>(attr, 0x6c, responder * context_resource_limit);
    write<uint32_t>(attr, 0x70, requester);
    write<uint16_t>(attr, 0xb8, 1);
    // Shared receive queues exist only where userspace may post.
    if (p->hca_->user_queues) {
        write<uint32_t>(attr, 0xa4, srq_limit);
        write<uint32_t>(attr, 0xa8, max_srq_requests);
        write<uint32_t>(attr, 0xac, 1);
    }
    // Atomics where the device does the standard eight-byte ones in host
    // byte order (atomic_cap +0x78: 1 is "by the device"). A process posts
    // them itself; the kernel's own posting path does none.
    if (p->hca_->atomics && p->hca_->user_queues) write<uint32_t>(attr, 0x78, 1);
    // kernel_cap_flags (+0x40) bit 2, IBK_ON_DEMAND_PAGING: without it the
    // core refuses a registration that asks for on-demand paging before the
    // driver sees it. Always set, since the core reads this once: register_mr
    // itself refuses the request on a port where paging is not on. The
    // paging capabilities a process could read (odp_caps) stay empty, so no
    // library takes this for a device that pages on its own.
    write<uint64_t>(attr, 0x40, read<uint64_t>(attr, 0x40) | 4u);
    // No completion events or GPU memory advertised.
    return 0;
}
int AppleProvider::query_port(void *device, uint32_t port, void *attr) {
    auto *p = owner(device);
    Guard guard(p);
    if (!p || !attr || port != 1) return -EINVAL;
    memset(attr, 0, 0x48);
    // Serves the sample_port-confirmed cache; client port queries never issue
    // firmware commands and never wait behind one on the data-path lock.
    const bool active = p->ready() && p->port_valid_ && p->port_active_ && p->rdma_attached_locked();
    write<uint32_t>(attr, 8, active ? 4 : 1);
    // The worker may have staged new hardware limits with BSD still old.
    // Expose only the committed snapshot, inactive during the change.
    write<uint32_t>(attr, 0xc, Hca::roce_mtu(p->mtu_maximum_));
    write<uint32_t>(attr, 0x10, Hca::roce_mtu(p->mtu_current_));
    write<uint32_t>(attr, 0x18, gid_slots);
    write<uint8_t>(attr, 0x1c, 1);
    write<uint32_t>(attr, 0x24, 1u << 30);
    write<uint16_t>(attr, 0x30, 1);
    write<uint8_t>(attr, 0x44, active ? 5 : 3);
    // Width (+0x41) and speed (+0x42) from the rate the sampler last read;
    // a port whose rate is not known reports 1X SDR, as Linux does.
    uint8_t width = 0, speed = 0;
    cx5::ethernet_rate_to_ib(p->ready() && p->port_valid_ ? p->port_rate_mbps_ : 0, width, speed);
    write<uint8_t>(attr, 0x41, width);
    write<uint8_t>(attr, 0x42, speed);
    return 0;
}
int AppleProvider::immutable(void *device, uint32_t port, void *attr) {
    if (!owner(device) || port != 1 || !attr) return -EINVAL;
    memset(attr, 0, 16);
    write<uint32_t>(attr, 0, 1);
    write<uint32_t>(attr, 4, gid_slots);
    write<uint32_t>(attr, 8, (1u << 23) | (1u << 13)); // RoCE v2, Ethernet AH
    return 0;
}
int AppleProvider::link_layer(void *device, uint32_t port) {
    return owner(device) && port == 1 ? 2 : 0;
}
int AppleProvider::query_gid(void *device, uint32_t port, int index, void *gid) {
    auto *p = owner(device);
    Guard guard(p);
    if (p && gid && port == 1 && index > 0 && unsigned(index) < gid_slots && p->network_) {
        if (p->gid_table_[index].live)
            memcpy(gid, p->gid_table_[index].gid, 16);
        else
            memset(gid, 0, 16);
        return 0;
    }
    if (!p || !gid || port != 1 || index != 0 || !p->network_) return -EINVAL;
    memcpy(gid, p->hca_->gid, 16);
    return 0;
}
int AppleProvider::query_pkey(void *device, uint32_t port, uint16_t index, uint16_t *key) {
    if (!owner(device) || port != 1 || index || !key) return -EINVAL;
    *key = 0xffff;
    return 0; // RoCE's fixed full-membership P_Key.
}
// Verbs: the family adds an address to the port's GID table. Entry 0 is the
// address derived from the MAC; other entries are interface addresses,
// accepted only as RoCE v2 on port 1 of the interface this port is bound to.
int AppleProvider::add_gid(const void *attr, void **context) {
    auto *p = owner(read<void *>(attr, 8));
    CommandGuard command(p);
    if (!p || !context) return -EINVAL;
    // An interface address the family tracks: any slot but 0, any GID but the
    // default one, RoCE v2 on port 1 of the bound interface.
    if (const unsigned index = read<uint16_t>(attr, 0x24)) {
        uint8_t gid[16];
        memcpy(gid, static_cast<const uint8_t *>(attr) + 0x10, 16);
        {
            Guard guard(p);
            // Why not, kept for the registry: 1 not ready, 2 no interface, 4 slot
            // out of range, 8 stepped back, 16 slot taken, 32 another
            // interface's, 64 not RoCE v2 on port 1, 128 the default address.
            const uint32_t why = (!p->ready() ? 1u : 0) | (!p->network_ ? 2u : 0) | (index >= gid_slots ? 4u : 0) |
                                 (p->aggregate_ == Aggregate::withdrawn ? 8u : 0) |
                                 (index < gid_slots && p->gid_table_[index].live ? 16u : 0) |
                                 (read<void *>(attr, 0) != p->network_ ? 32u : 0) |
                                 (read<uint32_t>(attr, 0x20) != 2 || read<uint32_t>(attr, 0x28) != 1 ? 64u : 0) |
                                 (!memcmp(gid, p->hca_->gid, 16) ? 128u : 0);
            if (why) {
                ++p->gid_refused_;
                p->gid_refused_why_ |= why;
                return -EINVAL;
            }
            bool zero = true;
            for (auto byte : gid)
                zero = zero && !byte;
            if (zero) return -EINVAL;
            if (p->gid_table_[index].retained && p->gid_in_use_locked(index)) {
                // Same address back while its connections still run: it never
                // left the adapter. Another address must not replace it.
                if (memcmp(gid, p->gid_table_[index].gid, 16)) return -EBUSY;
                p->gid_table_[index].live = true;
                p->gid_table_[index].retained = false;
                *context = p;
                return 0;
            }
        }
        if (!p->hca_->source_gid_entry(index, gid, true)) return -EIO;
        Guard guard(p);
        if (!p->ready()) return -EIO;
        p->gid_table_[index].live = true;
        p->gid_table_[index].retained = false;
        memcpy(p->gid_table_[index].gid, gid, 16);
        *context = p;
        return 0;
    }
    {
        Guard guard(p);
        if (!p->ready() || !p->network_ || p->gid_live_ || p->aggregate_ == Aggregate::withdrawn ||
            read<void *>(attr, 0) != p->network_ || read<uint32_t>(attr, 0x20) != 2 ||
            read<uint16_t>(attr, 0x24) != 0 || read<uint32_t>(attr, 0x28) != 1 ||
            memcmp(static_cast<const uint8_t *>(attr) + 0x10, p->hca_->gid, 16))
            return -EINVAL;
        if (p->gid_table_[0].retained && p->gid_in_use_locked(0)) {
            p->gid_table_[0].retained = false;
            p->gid_live_ = true;
            ++p->gid_adds_;
            *context = p;
            return 0;
        }
    }
    // The firmware command must not run under the provider's data-path lock:
    // a concurrent poll or post would wait behind a slow command.
    if (!p->hca_->source_gid(true)) return -EIO;
    Guard guard(p);
    if (!p->ready()) return -EIO;
    p->gid_table_[0].retained = false;
    p->gid_live_ = true;
    ++p->gid_adds_;
    *context = p;
    return 0;
}
// Verbs: the family removes a GID table entry: the card stops answering to
// that address. Ownership is checked against what add_gid recorded.
int AppleProvider::del_gid(const void *attr, void **context) {
    auto *p = owner(read<void *>(attr, 8));
    CommandGuard command(p);
    if (!p || !context) return -EINVAL;
    auto *network = read<void *>(attr, 0);
    if (const unsigned index = read<uint16_t>(attr, 0x24)) {
        {
            Guard guard(p);
            if (*context != p || index >= gid_slots || !p->gid_table_[index].live ||
                (network && network != p->network_) || read<uint32_t>(attr, 0x20) != 2 ||
                read<uint32_t>(attr, 0x28) != 1 ||
                memcmp(static_cast<const uint8_t *>(attr) + 0x10, p->gid_table_[index].gid, 16))
                return -EINVAL;
            if (!p->hca_->transport.detached() && p->gid_in_use_locked(index)) {
                p->gid_table_[index].live = false;
                p->gid_table_[index].retained = true;
                *context = nullptr;
                return 0;
            }
        }
        if (!p->hca_->transport.detached()) {
            if (!p->hca_->source_gid_entry(index, nullptr, false)) return -EIO;
        }
        Guard guard(p);
        p->gid_table_[index] = GidSlot{};
        *context = nullptr;
        return 0;
    }
    {
        Guard guard(p);
        // Apple's cache clears ndev before this callback. The retained provider
        // context, device, GID and slot still establish ownership during deletion.
        if (*context != p || read<uint16_t>(attr, 0x24) != 0 || (network && network != p->network_) ||
            read<uint32_t>(attr, 0x20) != 2 || read<uint32_t>(attr, 0x28) != 1 ||
            memcmp(static_cast<const uint8_t *>(attr) + 0x10, p->hca_->gid, 16))
            return -EINVAL;
        if (!p->hca_->transport.detached() && p->gid_in_use_locked(0)) {
            p->gid_table_[0].retained = true;
            p->gid_live_ = false;
            ++p->gid_deletes_;
            *context = nullptr;
            return 0;
        }
    }
    if (!p->hca_->transport.detached()) {
        if (!p->hca_->source_gid(false)) return -EIO;
    }
    Guard guard(p);
    p->gid_live_ = false;
    ++p->gid_deletes_;
    *context = nullptr;
    return 0;
}
// Whether the caller may join the channel of this name: 0 and the channel, or an error.
int AppleProvider::join_refused(uint64_t name, UserChannel *&channel) {
    channel = user_channel(name);
    if (!channel || channel->opener != current_task() || !hca_->user_queues || !hca_->user_eqn()) return -EACCES;
    return channel->holders >= user_holder_limit ? -EBUSY : 0;
}
// A context that has made nothing yet joins a channel: asked for with the
// join record in a create_cq request, which creates no queue and answers
// -EALREADY once the context is joined. Its doorbell page is exchanged for
// one made under the channel's identity, so the page must not be mapped yet.
int AppleProvider::join_context(Context *context, uint64_t name) {
    if (context->uid && context->joined && user_channel(name) == context->joined) return -EALREADY;
    if (context->uid || context->references || context->uar_mapped) return -EINVAL;
    UserChannel *channel = nullptr;
    const int refused = join_refused(name, channel);
    if (refused) return refused;
    release_uar(context);
    sweep_orphan_uars();
    context->joined = channel;
    ++channel->holders;
    context->uid = uint16_t(channel->context.uctx.id);
    auto *lease = new UarLease{};
    Identity identity(hca_, context->uid);
    if (lease && hca_->alloc_uar(lease->uar))
        context->uar = lease;
    else
        delete lease;
    return -EALREADY;
}
// Verbs: a process opens the device. Reclaims what an earlier dirty exit
// left, gives the context its UAR page when one is available, and joins it
// to the process's command channel when the process asked for that.
int AppleProvider::alloc_context(void *core, void *udata) {
    auto *p = owner(read<void *>(core, 0));
    CommandGuard command(p);
    Guard guard(p);
    if (!p || !udata || read<void *>(udata, 0x48) != core || !p->ready()) return -EINVAL;
    if (find(p->contexts_, core)) return -EINVAL;
    if (count(p->contexts_) >= context_limit) return -ENOMEM;
    p->sweep_orphan_uars();
    // Objects abandoned by an earlier dirty exit must not consume this
    // process's quota; a refused reclaim simply leaves them for the next try.
    (void)p->reclaim_orphans_locked();
    // Joined to a command channel this process opened (cx5_context_join.h).
    // macOS hands over the driver's part of this request on some builds
    // only; create_cq takes the same record for the others.
    realmlx5_context_join join{};
    UserChannel *joined = nullptr;
    if (driver_record(udata, REALMLX5_JOIN_MAGIC, &join, sizeof(join))) {
        const int refused = p->join_refused(join.name, joined);
        if (refused) return refused;
    }
    auto *node = new Context{};
    if (!node) return -ENOMEM;
    node->task = current_task();
    node->owner_pid = proc_selfpid();
    proc_selfname(node->owner_name, int(sizeof(node->owner_name)));
    node->owner_name[sizeof(node->owner_name) - 1] = 0;
    node->mapping_quota = new CQMappingQuota(context_mapping_limit);
    if (!node->mapping_quota) {
        delete node;
        return -ENOMEM;
    }
    if (joined) {
        node->joined = joined;
        ++joined->holders;
        node->uid = uint16_t(joined->context.uctx.id);
    }
    if (p->hca_->user_queues) {
        // Best effort: without a UAR the context simply keeps kernel posting.
        auto *lease = new UarLease{};
        Identity identity(p->hca_, node->uid);
        if (lease && p->hca_->alloc_uar(lease->uar))
            node->uar = lease;
        else
            delete lease;
    }
    node->core = core;
    node->next = p->contexts_;
    p->contexts_ = node;
    return 0;
}
void AppleProvider::dealloc_context(void *core) {
    auto *p = owner(read<void *>(core, 0));
    CommandGuard command(p);
    Guard guard(p);
    if (!p) return;
    auto *node = find(p->contexts_, core);
    if (!node) return;
    // Hold the context through reclamation: forgetting its last PD/CQ can
    // drop the final child reference and otherwise delete it before we return.
    ++node->references;
    node->core = nullptr;
    // A dying process reaches here after the core's cleanup rounds. The core
    // frees every PD/CQ/QP wrapper of the context even when a destroy
    // callback was refused (a busy MR, an out-of-order request or a failed
    // firmware command) and never calls this provider about them again. Drop
    // their core identity now, so a later process whose wrappers land at the
    // same addresses is not mistaken for them, and keep the hardware for
    // reclaim. The MR wrapper is ours to free.
    const unsigned abandoned = p->orphan_context_objects(node);
    p->release_uar(node);
    p->sweep_orphan_uars();
    if (abandoned) {
        const bool reclaimed = p->reclaim_orphans_locked();
        (void)reclaimed;
        realmlx5_log("realmlx5 native: context closed with %u undestroyed objects; %s\n", abandoned,
                     reclaimed ? "reclaimed" : "retained for a later reclaim");
    }
    p->put_context(node);
}
unsigned AppleProvider::orphan_context_objects(Context *context) {
    unsigned n = 0;
    for (auto *qp = qps_; qp; qp = qp->next)
        if (qp->core && qp->pd && qp->pd->context == context) {
            // The core frees the wrapper next: no event may reach it.
            event_list(qp, false);
            qp_cores_.erase(qp->core, qp);
            qp->core = nullptr;
            qp->hardware.client_context = nullptr;
            ++n;
        }
    for (auto *srq = srqs_; srq; srq = srq->next)
        if (srq->core && srq->pd->context == context) {
            event_list(srq, false);
            srq->core = nullptr;
            ++n;
        }
    for (auto *mw = mws_; mw; mw = mw->next)
        if (mw->core && mw->pd->context == context) {
            mw->core = nullptr;
            ++n;
        }
    for (auto *mr = mrs_; mr; mr = mr->next)
        if (mr->core && mr->pd->context == context) {
            mr_index_.erase(mr->index_key, mr);
            IOFreeData(mr->core, 0x88);
            mr->core = nullptr;
            ++n;
        }
    for (auto *cq = cqs_; cq; cq = cq->next)
        if (cq->core && cq->context == context) {
            event_list(cq, false);
            cq_cores_.erase(cq->core, cq);
            cq->core = nullptr;
            if (cq->hardware.buffer.cpu && cq->hardware.observer)
                realmlx5_cq_set_live(cq->hardware.buffer.cpu, cq->hardware.log_entries, 0);
            ++n;
        }
    for (auto *pd = pds_; pd; pd = pd->next)
        if (pd->core && pd->context == context) {
            pd->core = nullptr;
            ++n;
        }
    return n;
}
// Verbs: a process maps one of its own objects. The page number selects
// it: the context's UAR page, a user-posted queue pair's work queue, a
// shared receive queue's buffer or a completion queue. Only a fresh shared
// mapping of the object's exact size, by the context that owns it.
int AppleProvider::mmap(void *core, void *vma) {
    auto *p = owner(read<void *>(core, 0));
    Guard guard(p);
    auto *context = p ? find(p->contexts_, core) : nullptr;
    if (!context || !vma || !p->ready()) return -EINVAL;
    // Observed 26A5425a MemoryMap VMA: start/end/pgoff/prot/flags/mdesc.
    // Only a fresh, anywhere, shared mapping of exactly the object's size is
    // accepted; the page number selects the object and fixes the permitted
    // protection.
    // In this core prot=1 produces kIOMapReadOnly, and VMA::close releases
    // the descriptor after unmapping it. No physical or IOMMU address export.
    const auto bytes = read<uint64_t>(vma, 8);
    if (read<uint64_t>(vma, 0) || !bytes || (bytes & (REALMLX5_QUEUE_PAGE_BYTES - 1)) ||
        read<uint64_t>(vma, 0x20) != 0x20000 || read<void *>(vma, 0x28) || read<void *>(vma, 0x30))
        return -EPERM;
    const auto page = read<uint64_t>(vma, 0x10), prot = read<uint64_t>(vma, 0x18);
    if (page == uar_page_number || page == uar_wc_page_number) {
        // The requesting context's own UAR page, writable, once per context.
        // The write-combined variant exists for userspace BlueFlame and is
        // granted only when the kernel's own BlueFlame path already proved
        // that attribute on this HCA and the personality allows it.
        const bool write_combine = page == uar_wc_page_number;
        if (prot != 3 || bytes != REALMLX5_QUEUE_PAGE_BYTES) return -EPERM;
        if (write_combine && !p->hca_->user_blueflame) return -EOPNOTSUPP;
        if (!context->uar) return -ENOENT;
        if (context->uar_mapped) return -EBUSY;
        auto *bar = p->hca_->transport.bar_page_descriptor(p->hca_->uar_page_offset(context->uar->uar));
        if (!bar) return -EIO;
        auto *mapping = uar_mapping(bar, *context->uar, *p->mapping_quota_, context->mapping_quota, write_combine);
        bar->release(); // The subrange retains it.
        if (!mapping) return -ENOMEM;
        context->uar_mapped = true;
        context->uar_wc = write_combine;
        write(vma, 0x28, mapping);
        return 0;
    }
    if (page >= queue_page_base && page < queue_page_base + 0x1000000) {
        // One user-posted QP's work-queue page, writable, owner context only.
        if (prot != 3) return -EPERM;
        const auto qpn = uint32_t(page - queue_page_base);
        for (auto *qp = p->qps_; qp; qp = qp->next) {
            if (!qp->core || !qp->pd || qp->pd->context != context || !qp->hardware.object.live ||
                qp->hardware.object.id != qpn)
                continue;
            if (!qp->hardware.user_posted) return -EPERM; // Kernel-posted queues are never exposed.
            auto &buffer = qp->hardware.buffer;
            if (!buffer.memory || buffer.size != qp->hardware.layout.map_bytes) return -EINVAL;
            if (bytes != buffer.size) return -EPERM; // The whole buffer or nothing.
            auto *mapping = queue_write_mapping(buffer.memory, bytes, *p->mapping_quota_, context->mapping_quota);
            if (!mapping) return -ENOMEM;
            write(vma, 0x28, mapping);
            return 0;
        }
        return -ENOENT;
    }
    if (page >= srq_page_base && page < srq_page_base + (uint64_t(1) << 32)) {
        // One shared receive queue's buffer, writable, owner context only.
        // The page names the core's handle for it (uobject+0x30, as for a CQ).
        if (prot != 3) return -EPERM;
        for (auto *srq = p->srqs_; srq; srq = srq->next) {
            if (!srq->core || srq->pd->context != context || !srq->hardware.object.live) continue;
            const auto *object = read<void *>(srq->core, 0x10);
            if (!object || uint64_t(read<uint32_t>(object, 0x30)) != page - srq_page_base) continue;
            auto &buffer = srq->hardware.buffer;
            if (!buffer.memory || buffer.size != realmlx5_srq_map_bytes(srq->hardware.log_entries)) return -EINVAL;
            if (bytes != buffer.size) return -EPERM; // The whole buffer or nothing.
            auto *mapping = queue_write_mapping(buffer.memory, bytes, *p->mapping_quota_, context->mapping_quota);
            if (!mapping) return -ENOMEM;
            write(vma, 0x28, mapping);
            return 0;
        }
        return -ENOENT;
    }
    if (page >= cq_own_page_base && page < cq_own_page_base + (uint64_t(1) << 32)) {
        // One completion queue, writable, owner context only: from here on
        // the process reads it, keeps its consumer record and discards what
        // destroyed queue pairs leave; the kernel never reads it again. Only
        // a queue no kernel-posted queue pair completes on, with nothing the
        // kernel still has to report.
        if (prot != 3) return -EPERM;
        for (auto *cq = p->cqs_; cq; cq = cq->next) {
            if (cq->context != context || !cq->core || !cq->hardware.object.live) continue;
            const auto *object = read<void *>(cq->core, 8);
            if (!object || uint64_t(read<uint32_t>(object, 0x30)) != page - cq_own_page_base) continue;
            auto &buffer = cq->hardware.buffer;
            if (!buffer.memory || !cq->hardware.observer ||
                buffer.size != realmlx5_cq_map_bytes(cq->hardware.log_entries))
                return -EINVAL;
            if (bytes != buffer.size) return -EPERM;
            if (cq->hardware.outstanding) return -EBUSY;
            for (auto *qp = p->qps_; qp; qp = qp->next)
                if (qp->hardware.object.live && !qp->hardware.user_posted &&
                    (qp->hardware.send_cq == &cq->hardware || qp->hardware.recv_cq == &cq->hardware))
                    return -EBUSY;
            auto *mapping = queue_write_mapping(buffer.memory, bytes, *p->mapping_quota_, context->mapping_quota);
            if (!mapping) return -ENOMEM;
            cq->hardware.owned = true;
            cq->hardware.user_mode = true;
            write(vma, 0x28, mapping);
            return 0;
        }
        return -ENOENT;
    }
    if (prot != 1) return -EPERM;
    if (!page || page > observe_page_limit) return -EINVAL;
    for (auto *cq = p->cqs_; cq; cq = cq->next) {
        if (cq->context != context || !cq->core || !cq->hardware.object.live) continue;
        // _create_cq stores the core-owned uobject at cq+8 and returns its
        // uint32 handle from uobject+0x30. It is not a userspace pointer.
        const auto *object = read<void *>(cq->core, 8);
        if (!object || uint64_t(read<uint32_t>(object, 0x30)) + 1 != page) continue;
        auto &buffer = cq->hardware.buffer;
        if (!buffer.memory || !cq->hardware.observer || buffer.size != realmlx5_cq_map_bytes(cq->hardware.log_entries))
            return -EINVAL;
        if (bytes != buffer.size) return -EPERM; // The whole buffer or nothing.
        // A mapping retains its own reference. Destroying a CQ stops DMA and
        // invalidates the live word, but cannot recycle its mapped storage.
        auto *mapping = cq_read_mapping(buffer.memory, bytes, *p->mapping_quota_, context->mapping_quota);
        if (!mapping) return -ENOMEM;
        write(vma, 0x28, mapping);
        return 0;
    }
    return -ENOENT;
}
// Verbs: a protection domain, made on the card under the context's identity.
int AppleProvider::alloc_pd(void *core, void *udata) {
    auto *p = owner(read<void *>(core, 8));
    CommandGuard command(p);
    Guard guard(p);
    auto *context = p ? p->context(udata) : nullptr;
    if (!context || !p->ready() || find(p->pds_, core)) return -EINVAL;
    if (count(p->pds_) >= resource_limit ||
        count_if(p->pds_, [&](auto *n) { return n->context == context; }) >= context_resource_limit)
        return -ENOMEM;
    auto *node = new PD{};
    if (!node) return -ENOMEM;
    node->context = context;
    ++context->references;
    node->next = p->pds_;
    p->pds_ = node;
    bool allocated = false;
    {
        Identity identity(p->hca_, context->uid);
        allocated = p->hca_->alloc_pd(node->hardware);
    }
    if (allocated && context->uid) {
        // The number a command of the process's own names the domain by.
        const realmlx5_pd_reply reply{REALMLX5_PD_MAGIC, node->hardware.id};
        (void)driver_reply(udata, &reply, sizeof(reply));
    }
    if (!allocated) {
        if (!p->hca_->transport.quarantined) p->forget(node);
        return -EIO;
    }
    node->core = core;
    return 0;
}
int AppleProvider::dealloc_pd(void *core, void *) {
    auto *p = owner(read<void *>(core, 8));
    CommandGuard command(p);
    Guard guard(p);
    auto *node = p ? find(p->pds_, core) : nullptr;
    if (!node) return -EINVAL;
    bool deallocated = false;
    { deallocated = !node->references && p->hca_->dealloc_pd(node->hardware); }
    if (!deallocated) return -EBUSY;
    p->forget(node);
    return 0;
}
// Verbs: a completion queue of at least the asked size, with its buffer,
// its event line when a completion channel was given, and the reply that
// tells the library how to map it.
int AppleProvider::create_cq(void *core, const void *attr, void *udata) {
    auto *p = owner(read<void *>(core, 0));
    CommandGuard command(p);
    Guard guard(p);
    auto *context = p ? p->context(udata) : nullptr;
    if (!context || !p->ready() || !attr || !core || p->cq_cores_.find(core)) return -EINVAL;
    realmlx5_context_join join{};
    if (driver_record(udata, REALMLX5_JOIN_MAGIC, &join, sizeof(join))) return p->join_context(context, join.name);
    // The ring is the smallest that holds the request with one slot free;
    // one of 128-byte entries is laid out as a ring of twice as many.
    realmlx5_cq_create wanted{};
    const bool asked = driver_record(udata, REALMLX5_CQ_CREATE_MAGIC, &wanted, sizeof(wanted));
    const bool wide = asked && (wanted.flags & REALMLX5_CQ_WIDE);
    if (wide && (!(wanted.flags & REALMLX5_CQ_IGNORE_OVERRUN) || !p->hca_->user_queues)) return -EOPNOTSUPP;
    const unsigned log =
        wide ? realmlx5_cq_wide_log(read<uint32_t>(attr, 0)) : realmlx5_cq_log(read<uint32_t>(attr, 0));
    if (!log || read<uint32_t>(attr, 4) || read<uint32_t>(attr, 8)) return -EOPNOTSUPP;
    if (count(p->cqs_) >= resource_limit ||
        count_if(p->cqs_, [&](auto *n) { return n->context == context; }) >= context_resource_limit)
        return -ENOMEM;
    // The core has already stored the completion channel's queue in its
    // wrapper (+0x20) when the process named one. Such a queue is created on
    // the completion event queue so that it can be armed; without that queue
    // a channel cannot be honoured.
    const bool events = read<void *>(core, 0x20) != nullptr;
    if (events && !p->hca_->completion_events) return -EOPNOTSUPP;
    // A joined context's queue may name only the event queue made under the
    // shared identity (the device refuses the kernel's own, status 5
    // syndrome 0xc43f4). That queue's completion events reach a channel
    // through user_event_deliver; without it there is no channel.
    if (events && context->uid && !p->hca_->user_events()) return -EOPNOTSUPP;
    auto *node = new CQ{};
    if (!node) return -ENOMEM;
    node->context = context;
    ++context->references;
    node->next = p->cqs_;
    p->cqs_ = node;
    node->hardware.ignore_overrun = asked && (wanted.flags & REALMLX5_CQ_IGNORE_OVERRUN);
    node->hardware.wide = wide;
    bool created = false;
    {
        Identity identity(p->hca_, context->uid);
        // Where the process has its register page the queue is made on
        // it, as on Linux: an application that arms its queue itself
        // (rdma-core's mlx5_arm_cq, UCX) writes there, and so does the
        // library after the kernel wrote the arm word.
        const bool own_page = events && context->uar && context->uar_mapped;
        node->hardware.user_armed = own_page;
        created = events ? p->hca_->create_cq(
                               node->hardware, context->uid ? p->hca_->user_eqn() : p->hca_->completion_eqn(),
                               own_page ? p->hca_->uar_page_index(context->uar->uar) : p->hca_->completion_uar(), log)
                  : context->uid ? p->hca_->create_cq(node->hardware, p->hca_->user_eqn(), UINT32_MAX, log)
                                 : p->hca_->create_cq(node->hardware, UINT32_MAX, UINT32_MAX, log);
    }
    if (!created) {
        if (!p->hca_->transport.quarantined) p->forget(node);
        return events && context->uid ? -EOPNOTSUPP : -EIO;
    }
    // Cannot fail: the count above leaves room and the wrapper is not listed.
    if (!p->cq_cores_.insert(core, node)) {
        p->hca_->transport.quarantined = true;
        return -EIO;
    }
    node->hardware.events = events;
    // Every queue is listed, for its error event; only one created for a
    // channel can be armed.
    node->core = core;
    p->event_list(node, true);
    // One of 128-byte entries is its process's from here on: nothing in the
    // kernel reads it, as for a queue the process took over by mapping it.
    if (wide) {
        node->hardware.owned = true;
        node->hardware.user_mode = true;
    }
    write<uint32_t>(core, 0x28, node->hardware.capacity());
    return 0;
}
int AppleProvider::destroy_cq(void *core, void *) {
    auto *p = owner(read<void *>(core, 0));
    CommandGuard command(p);
    Guard guard(p);
    auto *node = p ? p->cq_cores_.find(core) : nullptr;
    if (!node) return -EINVAL;
    if (node->pins) return -EBUSY;
    bool destroyed = false;
    // Off the event list first: no event or arming may touch a queue whose
    // buffer is being released.
    const bool listed = node->listed;
    const uint32_t number = node->hardware.object.id;
    const bool watched = node->hardware.events;
    p->event_list(node, false);
    { destroyed = p->hca_->destroy_cq(node->hardware); }
    if (!destroyed) {
        if (listed && node->hardware.object.live) p->event_list(node, true);
        return -EBUSY;
    }
    if (watched) p->user_watch_set(0, number, false);
    p->forget(node);
    return 0;
}
// Who a queue pair is made for: the calling process when it comes with a
// process's bytes, the kernel otherwise.
static void qp_owned(HardwareQP &qp, bool process) {
    if (!process) return;
    qp.owner_pid = proc_selfpid();
    proc_selfname(qp.owner_name, int(sizeof(qp.owner_name)));
    qp.owner_name[sizeof(qp.owner_name) - 1] = 0;
}
int AppleProvider::create_qp(void *core, void *attr, void *udata) {
    auto *p = owner(read<void *>(core, 0));
    CommandGuard command(p);
    Guard guard(p);
    if (p && p->mtu_target_) return -EBUSY;
    // The pair's queue pairs belong on the first function's device.
    if (p && p->aggregate_ == Aggregate::withdrawn) return -ENETDOWN;
    auto *context = p ? p->context(udata) : nullptr;
    auto *pd = p ? find(p->pds_, read<void *>(core, 8)) : nullptr;
    // XRC: an initiator (type 9) has a send CQ and no receive side; a
    // target (type 10) has only its domain (attr+0x28) and belongs to it.
    const uint32_t type = p && attr ? read<uint32_t>(attr, 0x4c) : 0;
    if (type == 10) {
        // The core makes a target for the domain, not for a process: it
        // passes no user data, as Linux does.
        auto *xrcd = find(p->xrcds_, read<void *>(attr, 0x28));
        if (!xrcd || !p->ready() || p->qp_cores_.find(core)) return -EINVAL;
        if (!p->hca_->user_queues || read<uint32_t>(attr, 0x50)) return -EOPNOTSUPP;
        if (count(p->qps_) >= resource_limit) return -ENOMEM;
        auto *node = new QP{};
        if (!node) return -ENOMEM;
        // Made by the core for the domain: the process whose call this is.
        qp_owned(node->hardware, true);
        node->xrcd = xrcd;
        ++xrcd->references;
        node->next = p->qps_;
        p->qps_ = node;
        if (!p->hca_->create_xrc_target(node->hardware, xrcd->hardware)) {
            if (!p->hca_->transport.quarantined) p->forget(node);
            return -EIO;
        }
        if (!p->qp_cores_.insert(core, node)) {
            p->hca_->transport.quarantined = true;
            return -EIO;
        }
        node->core = core;
        node->hardware.client_context = core;
        p->event_list(node, true);
        node->connection.qpn = node->hardware.object.id;
        node->connection.pd = node->hardware.pd;
        node->connection.cq = node->hardware.send_cq->object.id;
        node->connection.doorbell = node->hardware.buffer.dma;
        write<uint32_t>(core, 0xc0, node->hardware.object.id);
        for (unsigned at = 0x30; at <= 0x40; at += 4)
            write<uint32_t>(attr, at, 0);
        return 0;
    }
    // The driver's own type is a DC initiator or a DC target; the record the
    // process's provider sent with the request says which, as Linux's flags do.
    realmlx5_dc_create dc{};
    if (type == REALMLX5_QPT_DRIVER && (!driver_record(udata, REALMLX5_DC_CREATE_MAGIC, &dc, sizeof(dc)) ||
                                        (dc.kind != REALMLX5_DC_INITIATOR && dc.kind != REALMLX5_DC_TARGET)))
        return -EINVAL;
    if (type == REALMLX5_QPT_DRIVER && dc.kind == REALMLX5_DC_TARGET) {
        // A target: a completion queue and a basic shared receive queue.
        // Firmware gets nothing yet (see modify_qp).
        auto *cq = p->cq_cores_.find(read<void *>(attr, 0x18));
        auto *srq = find(p->srqs_, read<void *>(attr, 0x20));
        if (!context || !pd || pd->context != context || !cq || cq->context != context || !srq ||
            srq->pd->context != context || srq->xrcd || !p->ready() || p->qp_cores_.find(core))
            return -EINVAL;
        if (!p->hca_->user_queues || read<uint32_t>(attr, 0x50)) return -EOPNOTSUPP;
        if (count(p->qps_) >= resource_limit ||
            count_if(p->qps_, [&](auto *n) { return n->pd && n->pd->context == context; }) >= context_resource_limit)
            return -ENOMEM;
        auto *node = new QP{};
        if (!node) return -ENOMEM;
        qp_owned(node->hardware, udata != nullptr);
        node->pd = pd;
        ++pd->references;
        node->next = p->qps_;
        p->qps_ = node;
        node->dct = true;
        node->target.key = dc.access_key;
        node->target_cq = cq;
        ++cq->pins;
        node->target_srq = srq;
        ++srq->pins;
        if (!p->qp_cores_.insert(core, node)) {
            p->hca_->transport.quarantined = true;
            return -EIO;
        }
        node->core = core;
        node->hardware.client_context = core;
        write<uint32_t>(core, 0xc0, 0);
        for (unsigned at = 0x30; at <= 0x40; at += 4)
            write<uint32_t>(attr, at, 0);
        return 0;
    }
    const bool dci = type == REALMLX5_QPT_DRIVER;
    const bool initiator = type == 9 || dci;
    // Unreliable datagram (IB_QPT_UD): for a process that posts for itself.
    const bool datagram = type == 4;
    // Unreliable connected (IB_QPT_UC), where the device has it.
    const bool uc = type == 3 && p && p->hca_ && p->hca_->unreliable_connected;
    if (type == 9 && context && context->uid) return -EOPNOTSUPP; // no XRC in a joined context
    auto *send = p ? p->cq_cores_.find(read<void *>(attr, 0x10)) : nullptr;
    auto *recv = p ? (type == 9 ? send : p->cq_cores_.find(read<void *>(attr, 0x18))) : nullptr;
    // A DC initiator receives nothing; without a receive CQ it names its send CQ.
    if (dci && !recv) recv = send;
    if (!context || !pd || !send || !recv || pd->context != context || send->context != context ||
        recv->context != context || !p->ready() || p->qp_cores_.find(core))
        return -EINVAL;
    // RC only, up to 1023 requests each way, up to two send scatter
    // entries, one receive entry, and inline data up to the WQEBB's room
    // (honoured by userspace posting; kernel posting refuses inline).
    // Each queue is the smallest that holds the request with one slot free.
    // With a shared receive queue (attr+0x20, the core's wrapper) the queue
    // pair has no receive queue of its own and the receive sizes are ignored.
    SRQ *shared = nullptr;
    if (auto *wanted = read<void *>(attr, 0x20)) {
        shared = find(p->srqs_, wanted);
        if (!shared || shared->pd->context != context || shared->xrcd || initiator) return -EINVAL;
    }
    // Once a context has mapped its UAR page, its new QPs are user-posted on
    // that UAR: the kernel refuses to post to them and only consumes CQEs.
    // Such a queue pair may ask for larger requests (see realmlx5_request_blocks).
    const bool user = context->uar && context->uar_mapped;
    const uint32_t sge_wanted = read<uint32_t>(attr, 0x38), inline_wanted = read<uint32_t>(attr, 0x40);
    const uint32_t inline_granted = !user                                      ? 0u
                                    : inline_wanted < REALMLX5_USER_MAX_INLINE ? inline_wanted
                                                                               : REALMLX5_USER_MAX_INLINE;
    if (!sge_wanted || sge_wanted > (user ? REALMLX5_USER_MAX_SGE : cx5::max_rdma_sge)) return -EOPNOTSUPP;
    // An initiator's requests are written by its owner, never by the kernel.
    if (initiator && !user) return -EOPNOTSUPP;
    // A queue of 128-byte entries is read by its process alone.
    if (!user && (send->hardware.wide || recv->hardware.wide)) return -EOPNOTSUPP;
    if (datagram && !user) return -EOPNOTSUPP;
    const unsigned blocks = !user       ? 1
                            : datagram  ? realmlx5_request_blocks_ud(sge_wanted, inline_granted)
                            : dci       ? realmlx5_request_blocks_dc(sge_wanted, inline_granted)
                            : initiator ? realmlx5_request_blocks_xrc(sge_wanted, inline_granted)
                                        : realmlx5_request_blocks(sge_wanted, inline_granted);
    // As many requests as before, each with its blocks.
    const unsigned log_sq =
        read<uint32_t>(attr, 0x30) > (user ? (1u << REALMLX5_USER_QUEUE_MAX_LOG) - 1u : max_queue_requests)
            ? 0
            : realmlx5_sq_log(read<uint32_t>(attr, 0x30), blocks, user);
    const bool no_receives = shared || initiator;
    const unsigned log_rq = no_receives ? 0 : realmlx5_rq_log(read<uint32_t>(attr, 0x34), user);
    // Inline data is a request, not a condition: what can be granted is
    // written back below, as for the queue sizes.
    if ((type != 2 && !initiator && !datagram && !uc) || read<uint32_t>(attr, 0x50) || read<uint32_t>(attr, 0x48) > 1 ||
        !log_sq || (!no_receives && !log_rq) ||
        (!no_receives &&
         (!read<uint32_t>(attr, 0x3c) || read<uint32_t>(attr, 0x3c) > (user ? REALMLX5_USER_MAX_RECV_SGE : 1u))))
        return -EOPNOTSUPP;
    if (count(p->qps_) >= resource_limit ||
        count_if(p->qps_, [&](auto *n) { return n->pd && n->pd->context == context; }) >= context_resource_limit)
        return -ENOMEM;
    auto *node = new QP{};
    if (!node) return -ENOMEM;
    qp_owned(node->hardware, udata != nullptr);
    node->pd = pd;
    ++pd->references;
    node->next = p->qps_;
    p->qps_ = node;
    const uint32_t uar_page = user ? p->hca_->uar_page_index(context->uar->uar) : Hca::kernel_uar;
    // Short data in completion entries, decided as Linux's create_user_qp
    // decides it, for queues the process reads itself.
    node->hardware.datagram = datagram;
    node->hardware.uc = uc;
    node->hardware.recv_sge = uint8_t(user && !no_receives ? read<uint32_t>(attr, 0x3c) : 1u);
    // (Linux gives a datagram queue pair no data in completion entries.)
    if (user && p->hca_->scatter && type != 9 && !datagram) {
        realmlx5_qp_create made{};
        const uint32_t told = driver_record(udata, REALMLX5_QP_CREATE_MAGIC, &made, sizeof(made)) ? made.flags : 0;
        const auto own = [](const CQ *cq) {
            return cq->hardware.ignore_overrun || cq->hardware.owned;
        };
        if (!(told & REALMLX5_QP_NO_SCATTER)) {
            if (!initiator && own(recv)) node->hardware.scatter_res = recv->hardware.wide ? 2 : 1;
            if (own(send) && (read<uint32_t>(attr, 0x48) == 0 || (told & REALMLX5_QP_ALLOW_SCATTER)))
                node->hardware.scatter_req = send->hardware.wide ? 0x22 : (!dci || p->hca_->scatter_dc_req) ? 0x11 : 0;
        }
    }
    bool created = false;
    {
        Identity identity(p->hca_, context->uid);
        created = p->hca_->create_qp(node->hardware, pd->hardware.id, send->hardware, recv->hardware, uar_page,
                                     dci         ? Hca::dc_initiator
                                     : initiator ? Hca::xrc_initiator
                                                 : log_rq,
                                     log_sq, shared ? &shared->hardware : nullptr);
    }
    if (!created) {
        if (!p->hca_->transport.quarantined) p->forget(node);
        return -EIO;
    }
    // Cannot fail: the count above leaves room and the wrapper is not listed.
    if (!p->qp_cores_.insert(core, node)) {
        p->hca_->transport.quarantined = true;
        return -EIO;
    }
    node->core = core;
    node->hardware.client_context = core;
    p->event_list(node, true);
    if (node->hardware.user_posted) {
        // Capability block for the owner's mapped queue page. Bank bytes are
        // published only when this context's UAR page was actually mapped
        // write-combined (the descriptor forwarded the attribute), so a
        // context holding an ordinary device-memory mapping never attempts a
        // BlueFlame push. Beyond the hardware-visible queues and the reset.
        uint32_t flags = 0;
        if (context->uar_wc && context->uar && context->uar->write_combined) flags |= REALMLX5_INFO_UAR_WRITE_COMBINED;
        if (p->hca_->blueflame_enabled) flags |= REALMLX5_INFO_KERNEL_BLUEFLAME;
        if (p->hca_->ece) flags |= REALMLX5_INFO_ECE;
        realmlx5_info_write(&node->hardware.layout, node->hardware.buffer.cpu, flags, p->hca_->blueflame_buffer_bytes);
        if (p->hca_->ece)
            realmlx5_info_ece_write(&node->hardware.layout, node->hardware.buffer.cpu, node->hardware.ece);
    } else if (p->hca_->ece) {
        // Where the kernel posts there is no page to read the device's
        // answer from: it goes back with the creation, to a library that
        // left room for it.
        const realmlx5_ece_record offered{REALMLX5_ECE_MAGIC, node->hardware.ece};
        (void)driver_reply(udata, &offered, sizeof(offered));
    }
    // IB_SIGNAL_ALL_WR is zero; IB_SIGNAL_REQ_WR is one.
    node->signal_all = read<uint32_t>(attr, 0x48) == 0;
    node->connection.qpn = node->hardware.object.id;
    node->connection.pd = pd->hardware.id;
    node->connection.cq = send->hardware.object.id;
    node->connection.doorbell = node->hardware.buffer.dma + node->hardware.layout.dbr_offset;
    write<uint32_t>(core, 0xc0, node->hardware.object.id);
    node->send_requests = realmlx5_sq_requests(log_sq, blocks, user);
    node->send_sge = user ? sge_wanted : cx5::max_rdma_sge;
    node->send_inline = inline_granted;
    write<uint32_t>(attr, 0x30, node->send_requests);
    write<uint32_t>(attr, 0x34, realmlx5_rq_requests(no_receives ? 0 : log_rq, user));
    // Inline bytes exist only where the process posts for itself, and then
    // up to what every opcode can carry; never more than was asked for.
    write<uint32_t>(attr, 0x40, inline_granted);
    return 0;
}
// The core's ib_srq: device +0, PD +8, uobject +0x10. Its init attributes:
// max_wr +0x10, max_sge +0x14, srq_limit +0x18, type +0x1c (0 is basic).
int AppleProvider::create_srq(void *core, void *attr, void *udata) {
    auto *p = owner(read<void *>(core, 0));
    CommandGuard command(p);
    Guard guard(p);
    if (p && p->mtu_target_) return -EBUSY;
    auto *context = p ? p->context(udata) : nullptr;
    auto *pd = p ? find(p->pds_, read<void *>(core, 8)) : nullptr;
    if (!context || !pd || !attr || pd->context != context || !p->ready() || find(p->srqs_, core)) return -EINVAL;
    // Basic type, one scatter entry. The limit named at creation means
    // nothing, as in Linux (ibv_create_srq(3)): modify asks for the event.
    // The queue is the smallest that holds the request with one entry free.
    const unsigned log = realmlx5_srq_log(read<uint32_t>(attr, 0x10));
    // Type 1 is an XRC queue: it names the CQ its receives complete on
    // (attr+0x20) and its domain (attr+0x28), and the core reads its number
    // back from its wrapper (+0x40).
    const uint32_t type = read<uint32_t>(attr, 0x1c);
    CQ *cq = nullptr;
    XRCD *xrcd = nullptr;
    if (type == 1) {
        cq = p->cq_cores_.find(read<void *>(attr, 0x20));
        xrcd = find(p->xrcds_, read<void *>(attr, 0x28));
        if (!cq || !xrcd || cq->context != context) return -EINVAL;
        if (context->uid) return -EOPNOTSUPP; // no XRC in a joined context
    }
    if (!p->hca_->user_queues || type > 1 || read<uint32_t>(attr, 0x14) != 1 || !log) return -EOPNOTSUPP;
    if (count(p->srqs_) >= srq_limit ||
        count_if(p->srqs_, [&](auto *n) { return n->pd->context == context; }) >= context_srq_limit)
        return -ENOMEM;
    auto *node = new SRQ{};
    if (!node) return -ENOMEM;
    node->pd = pd;
    ++pd->references;
    node->next = p->srqs_;
    p->srqs_ = node;
    if (xrcd) {
        node->xrcd = xrcd;
        ++xrcd->references;
    }
    realmlx5_srq_create wanted{};
    const bool list = driver_record(udata, REALMLX5_SRQ_CREATE_MAGIC, &wanted, sizeof(wanted)) &&
                      wanted.form == REALMLX5_SRQ_FORM_LIST;
    Identity identity(p->hca_, context->uid);
    if (!p->hca_->create_srq(node->hardware, pd->hardware.id, log, cq ? &cq->hardware : nullptr,
                             xrcd ? &xrcd->hardware : nullptr, list)) {
        if (!p->hca_->transport.quarantined) p->forget(node);
        return -EIO;
    }
    if (xrcd) write<uint32_t>(core, 0x40, node->hardware.object.id);
    node->core = core;
    p->event_list(node, true);
    write<uint32_t>(attr, 0x10, node->hardware.capacity());
    return 0;
}
int AppleProvider::query_srq(void *core, void *attr) {
    auto *p = owner(read<void *>(core, 0));
    Guard guard(p);
    auto *node = p ? find(p->srqs_, core) : nullptr;
    if (!node || !attr) return -EINVAL;
    write<uint32_t>(attr, 0, node->hardware.capacity());
    write<uint32_t>(attr, 4, 1);
    write<uint32_t>(attr, 8, node->limit);
    return 0;
}
// ib_srq_attr: max_wr +0, max_sge +4, srq_limit +8. The mask: 1 the size
// (not changed, as in Linux's mlx5), 2 the limit.
int AppleProvider::modify_srq(void *core, void *attr, int mask, void *) {
    auto *p = owner(read<void *>(core, 0));
    CommandGuard command(p);
    Guard guard(p);
    auto *node = p ? find(p->srqs_, core) : nullptr;
    if (!node || !attr || !p->ready() || (mask & 1)) return -EINVAL;
    if (!(mask & 2)) return 0;
    const uint32_t limit = read<uint32_t>(attr, 8);
    if (limit >= node->hardware.capacity()) return -EINVAL;
    if (!p->hca_->arm_srq(node->hardware, uint16_t(limit))) return -EIO;
    node->limit = limit;
    return 0;
}
int AppleProvider::modify_cq(void *core, uint16_t count, uint16_t period) {
    auto *p = core ? owner(read<void *>(core, 0)) : nullptr;
    CommandGuard command(p);
    Guard guard(p);
    auto *node = p ? p->cq_cores_.find(core) : nullptr;
    if (!node || !p->ready()) return -EINVAL;
    if (!p->hca_->cq_moderation) return -EOPNOTSUPP;
    if (period > 0xfff) return -EINVAL;
    return p->hca_->moderate_cq(node->hardware, period, count) ? 0 : -EIO;
}
int AppleProvider::attach_mcast(void *core, void *gid, uint16_t) {
    auto *p = core ? owner(read<void *>(core, 0)) : nullptr;
    CommandGuard command(p);
    Guard guard(p);
    auto *node = p ? p->qp_cores_.find(core) : nullptr;
    if (!node || !gid || !p->ready()) return -EINVAL;
    if (!node->hardware.datagram) return -EOPNOTSUPP;
    unsigned held = 0;
    for (auto *group = node->groups; group; group = group->next) {
        if (!memcmp(group->gid, gid, 16)) return -EEXIST;
        ++held;
    }
    if (held >= qp_group_limit) return -ENOMEM;
    auto *group = new QP::Group{};
    if (!group) return -ENOMEM;
    memcpy(group->gid, gid, 16);
    if (!p->hca_->multicast(node->hardware, group->gid, true)) {
        delete group;
        return -EIO;
    }
    group->next = node->groups;
    node->groups = group;
    return 0;
}
int AppleProvider::detach_mcast(void *core, void *gid, uint16_t) {
    auto *p = core ? owner(read<void *>(core, 0)) : nullptr;
    CommandGuard command(p);
    Guard guard(p);
    auto *node = p ? p->qp_cores_.find(core) : nullptr;
    if (!node || !gid || !p->ready()) return -EINVAL;
    for (auto **link = &node->groups; *link; link = &(*link)->next)
        if (!memcmp((*link)->gid, gid, 16)) {
            if (!p->hca_->multicast(node->hardware, (*link)->gid, false)) return -EIO;
            auto *gone = *link;
            *link = gone->next;
            delete gone;
            return 0;
        }
    return -ENOENT;
}
int AppleProvider::destroy_srq(void *core, void *) {
    auto *p = owner(read<void *>(core, 0));
    CommandGuard command(p);
    Guard guard(p);
    auto *node = p ? find(p->srqs_, core) : nullptr;
    if (!node) return -EINVAL;
    if (node->pins) return -EBUSY;
    p->event_list(node, false);
    if (!p->hca_->destroy_srq(node->hardware)) {
        if (node->hardware.object.live) p->event_list(node, true);
        return -EBUSY;
    }
    p->forget(node);
    return 0;
}
// Userspace writes the queue's entries itself; nothing is posted through here.
// An address handle is nothing in firmware: a process's provider writes the
// address into each request itself. What it cannot know is the destination's
// hardware address, which the core has resolved into the attributes by now
// (rdma_ah_attr: flags +0x28, type +0x2c, RoCE hardware address +0x30). The
// core's ib_ah holds the device at +0; its attributes come first in the
// creation attributes.
int AppleProvider::create_ah(void *core, void *init, void *udata) {
    auto *p = owner(read<void *>(core, 0));
    Guard guard(p);
    auto *attr = init ? read<void *>(init, 0) : nullptr;
    if (!p || !attr || !udata || !p->ready()) return -EINVAL;
    if (read<uint32_t>(attr, 0x2c) != 2 || !(read<uint8_t>(attr, 0x28) & 1)) return -EOPNOTSUPP;
    realmlx5_ah_reply reply{};
    reply.magic = REALMLX5_AH_MAGIC;
    memcpy(reply.mac, static_cast<uint8_t *>(attr) + 0x30, 6);
    // A group's address (the route's destination, +8 in the attributes)
    // has a group's hardware address; nothing else may.
    const auto *dgid = static_cast<const uint8_t *>(attr) + 8;
    static constexpr uint8_t mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
    const bool group = dgid[0] == 0xff || (!memcmp(dgid, mapped, 12) && (dgid[12] & 0xf0) == 0xe0);
    if (bool(reply.mac[0] & 1) != group || !memcmp(reply.mac, "\0\0\0\0\0\0", 6)) return -EHOSTUNREACH;
    return driver_reply(udata, &reply, sizeof(reply)) ? 0 : -EFAULT;
}
int AppleProvider::destroy_ah(void *, uint32_t) {
    return 0;
}
int AppleProvider::post_srq_recv(void *, const AppleRecvWR *wr, const AppleRecvWR **bad) {
    if (bad) *bad = wr;
    return -EOPNOTSUPP;
}
// Verbs: move a queue pair between states (reset, initialized, ready to
// receive, ready to send, error) with the attributes each move takes, for
// every transport: RC, UC, UD, XRC and DC. The moves and what each accepts
// follow Linux's mlx5_ib; the comments inside say where and why.
int AppleProvider::modify_qp(void *core, void *attr, int mask, void *udata) {
    auto *p = owner(read<void *>(core, 0));
    CommandGuard command(p);
    Guard guard(p);
    auto *node = p ? p->qp_cores_.find(core) : nullptr;
    // A target belongs to its domain: any process that opened it may move it.
    if (!node || !attr || !p->ready() || (node->pd && (!udata || p->context(udata) != node->pd->context)))
        return -EINVAL;
    const uint8_t xrc = node->hardware.xrc;
    const bool uc = node->hardware.uc;
    constexpr uint32_t state = 1, current = 2, access = 8, pkey = 16, port = 32, av = 128, mtu = 256;
    constexpr uint32_t timeout = 512, retry = 1024, rnr = 2048, rqpsn = 4096, rdatomic = 8192;
    constexpr uint32_t minrnr = 32768, sqpsn = 65536, destatomic = 131072, destqpn = 1048576;
    const auto next = read<uint32_t>(attr, 0), bits = uint32_t(mask);
    // The source address a route names (ah_attr at +0x40: the entry the
    // family resolved +0x40, its index as the caller gave it +0x5c). Only
    // the programmed source GID is accepted, including GID type.
    const auto source_of = [&](uint8_t &slot) -> int {
        auto *sgid = read<void *>(attr, 0x40);
        const uint8_t *source = p->hca_->gid;
        slot = 0;
        // A tracked interface address is accepted from its own live slot.
        if (sgid) {
            const unsigned index = read<uint16_t>(sgid, 0x24);
            // The caller's grh.sgid_index must name the entry the family
            // resolved; a disagreement is never silently sent from slot 0.
            if (read<uint8_t>(attr, 0x5c) != index) return -EINVAL;
            // A deleted default entry takes no new connection either.
            if (!index && p->network_ && !p->gid_live_) return -EINVAL;
            if (index) {
                if (index >= gid_slots || !p->gid_table_[index].live) return -EINVAL;
                source = p->gid_table_[index].gid;
                slot = uint8_t(index);
            }
        }
        if (!sgid || read<uint32_t>(sgid, 0x20) != 2 || read<uint32_t>(sgid, 0x28) != 1 ||
            memcmp(static_cast<uint8_t *>(sgid) + 0x10, source, 16))
            return -EINVAL;
        return 0;
    };
    if (node->dct) {
        // A DC target, as Linux's mlx5_ib_modify_dct: the first move keeps
        // the rights, the second makes it in firmware and answers its number.
        const auto wanted = bits & ~current;
        if (!(bits & state) || ((bits & current) && read<uint32_t>(attr, 4) != node->reached)) return -EINVAL;
        if (next == 1 && node->reached == 0) {
            if (wanted != (state | access | pkey | port) || read<uint16_t>(attr, 0xb0) ||
                read<uint32_t>(attr, 0xbc) != 1)
                return -EINVAL;
            const auto rights = read<uint32_t>(attr, 0x20);
            if (rights & ~15u) return -EOPNOTSUPP;
            node->target.access = uint8_t(rights & (p->hca_->atomic_mode_dc ? 14u : 6u));
            node->reached = 1;
            return 0;
        }
        if (next != 2 || node->reached != 1 || wanted != (state | minrnr | av | mtu)) return -EINVAL;
        if (read<uint32_t>(attr, 0x6c) != 2 || read<uint32_t>(attr, 0x64) != 1 || read<uint8_t>(attr, 0x68) != 1)
            return -EOPNOTSUPP;
        const auto path_mtu = read<uint32_t>(attr, 8);
        if (p->mtu_target_) return -EBUSY;
        if (!path_mtu || path_mtu > Hca::roce_mtu(p->mtu_current_) || read<uint8_t>(attr, 0xb8) > 31) return -EINVAL;
        uint8_t slot = 0;
        if (const int error = source_of(slot)) return error;
        auto &t = node->target;
        // Linux's create_dct: only into 128-byte entries.
        t.scatter_res = p->hca_->scatter && node->target_cq->hardware.wide ? 2 : 0;
        t.path_mtu = uint8_t(path_mtu);
        t.min_rnr_timer = read<uint8_t>(attr, 0xb8);
        t.source_index = slot;
        t.hop_limit = read<uint8_t>(attr, 0x5d) ? read<uint8_t>(attr, 0x5d) : 64;
        t.traffic_class = read<uint8_t>(attr, 0x5e);
        t.flow_label = read<uint32_t>(attr, 0x58) & 0xfffffu;
        t.port = p->aggregate_ == Aggregate::pair ? uint8_t(1 + (p->aggregate_turn_++ & 1)) : 1;
        Identity identity(p->hca_, node->pd->context->uid);
        if (!p->hca_->create_dc_target(node->hardware, node->pd->hardware.id, node->target_cq->hardware,
                                       node->target_srq->hardware, t))
            return -EIO;
        node->connection.qpn = node->hardware.object.id;
        node->connection.source_index = slot;
        write<uint32_t>(core, 0xc0, node->hardware.object.id);
        p->event_list(node, true);
        // The process learns the number from the reply, or from query_qp.
        const realmlx5_dc_ready ready{REALMLX5_DC_READY_MAGIC, node->hardware.object.id};
        (void)driver_reply(udata, &ready, sizeof(ready));
        node->reached = 2;
        return 0;
    }
    const bool dci = node->hardware.dc == 1;
    if (!(bits & state) || ((bits & current) && read<uint32_t>(attr, 4) != node->hardware.state)) return -EINVAL;
    const auto flags = bits & ~current;
    if (next == 0 && flags == state) {
        bool reset = false;
        { reset = p->hca_->reset_qp(node->hardware); }
        if (reset) {
            p->release_gid_locked(node->connection.source_index);
            node->reached = 0;
        }
        return reset ? 0 : -EIO;
    }
    // To the error state, from any state but reset: everything outstanding
    // completes as flushed. Asking again is allowed, also after an error
    // moved the queue pair there by itself.
    if (next == 6 && flags == state) {
        if (!node->hardware.state) return -EINVAL;
        return p->hca_->error_qp(node->hardware) ? 0 : -EIO;
    }
    if (node->hardware.datagram) {
        // Unreliable datagram, as Linux's table of what each move takes: the
        // key, the partition and the port into initialized; nothing into
        // ready to receive; the first packet number into ready to send.
        constexpr uint32_t qkey = 64;
        const uint32_t key = read<uint32_t>(attr, 0x10);
        if (next == 1 && node->hardware.state <= 1) {
            if (flags != (state | pkey | port | qkey) || read<uint16_t>(attr, 0xb0) || read<uint32_t>(attr, 0xbc) != 1)
                return -EINVAL;
            if (node->hardware.state == 1) return key == node->datagram_key ? 0 : -EOPNOTSUPP;
            const uint8_t tx = p->aggregate_ == Aggregate::pair ? uint8_t(1 + (p->aggregate_turn_++ & 1)) : 0;
            if (!p->hca_->datagram_transition(node->hardware, 0x502, key, tx, 0)) return -EIO;
            node->datagram_key = key;
            node->datagram_port = tx;
            node->reached = 1;
            return 0;
        }
        if (next != node->hardware.state + 1 || next > 3) return -EINVAL;
        if (next == 2 ? flags != state : flags != (state | sqpsn)) return -EINVAL;
        const uint32_t psn = next == 3 ? read<uint32_t>(attr, 0x18) & 0xffffffu : 0;
        if (!p->hca_->datagram_transition(node->hardware, uint16_t(0x501 + next), 0, node->datagram_port, psn))
            return -EIO;
        if (next == 3) node->connection.send_psn = psn;
        node->reached = next;
        return 0;
    }
    // Initialized, and asked to be initialized again with what it already
    // has (UCX does this): nothing to do. Linux would send INIT2INIT_QP,
    // which exists to change these values; a change is not offered here.
    if (next == 1 && node->hardware.state == 1) {
        if (flags != (dci ? (state | pkey | port) : (state | pkey | port | access)) || read<uint16_t>(attr, 0xb0) ||
            read<uint32_t>(attr, 0xbc) != 1)
            return -EINVAL;
        const auto rights = dci ? 0u : read<uint32_t>(attr, 0x20);
        if ((rights & ~15u) || uint8_t(rights & (uc ? 2u : p->hca_->atomics ? 14u : 6u)) != node->connection.access)
            return -EOPNOTSUPP;
        return 0;
    }
    if (next != node->hardware.state + 1 || next > 3) return -EINVAL;
    auto connection = node->connection;
    // Connection-establishment options named for this transition alone
    // (ibv_set_ece, then this call): Linux's ucmd.ece_options.
    connection.ece = 0;
    {
        realmlx5_ece_record named{};
        if (p->hca_->ece && driver_record(udata, REALMLX5_ECE_MAGIC, &named, sizeof(named)))
            connection.ece = named.options;
    }
    if (next == 1) {
        // A DC initiator is given no rights (Linux's modify_dci_qp_is_ok).
        if (flags != (dci ? (state | pkey | port) : (state | pkey | port | access)) || read<uint16_t>(attr, 0xb0) ||
            read<uint32_t>(attr, 0xbc) != 1)
            return -EINVAL;
        // Local write (1) means nothing for a queue pair. Remote atomic (8)
        // is granted where the device does atomics (the device attributes
        // say whether); elsewhere it is asked for by default, not granted,
        // and query_qp does not report it.
        const auto rights = dci ? 0u : read<uint32_t>(attr, 0x20);
        if (rights & ~15u) return -EOPNOTSUPP;
        // Unreliable connected answers no read or atomic: of the rights
        // asked for it keeps remote write (Linux's set_qpc_atomic_flags
        // with no inbound reads), and query_qp says so.
        connection.access = uint8_t(rights & (uc ? 2u : p->hca_->atomics ? 14u : 6u));
        connection.atomic_mode = p->hca_->atomic_mode;
        // On the pair's device each queue pair gets one of the two ports,
        // in turn, as Linux gives them out; the aggregate's mapping decides
        // where that port's queues really send.
        connection.tx_port = p->aggregate_ == Aggregate::pair ? uint8_t(1 + (p->aggregate_turn_++ & 1)) : 0;
    } else if (next == 2) {
        // An initiator answers no reads and takes no receives of its own.
        // A DC initiator has no peer yet: the path's size, and optionally
        // the address it will send from.
        const bool routed = !dci || (flags & av);
        if (dci ? (flags & ~(pkey | av)) != (state | mtu)
                : flags != (xrc == 1 || uc ? (state | av | mtu | destqpn | rqpsn)
                                           : (state | av | mtu | destqpn | rqpsn | destatomic | minrnr)))
            return -EOPNOTSUPP;
        if (routed &&
            (read<uint32_t>(attr, 0x6c) != 2 || read<uint32_t>(attr, 0x64) != 1 || read<uint8_t>(attr, 0x68) != 1))
            return -EOPNOTSUPP;
        // max_dest_rd_atomic (+0xb7): the inbound reads to hold resources
        // for, up to the device's limit. With none, remote read is not
        // granted, and query_qp says so.
        connection.responder_resources = dci || uc ? 0 : read<uint8_t>(attr, 0xb7);
        if (connection.responder_resources > (1u << p->hca_->log_read_responder_max)) return -EINVAL;
        if (!connection.responder_resources) connection.access &= uint8_t(~(4u | 8u));
        // The global route's flow label (+0x58, 20 bits) and traffic class
        // (+0x5e) go into the primary path as given.
        connection.flow_label = read<uint32_t>(attr, 0x58) & 0xfffffu;
        connection.traffic_class = read<uint8_t>(attr, 0x5e);
        const auto path_mtu = read<uint32_t>(attr, 8);
        // ib_qp_attr: min_rnr_timer 0xb8, port_num(u32) 0xbc, timeout 0xc0, retry_cnt 0xc1, rnr_retry 0xc2.
        if (p->mtu_target_) return -EBUSY;
        const bool answers = !dci && !uc; // names a timer for receiver-not-ready
        if (!path_mtu || path_mtu > Hca::roce_mtu(p->mtu_current_) || (answers && read<uint8_t>(attr, 0xb8) > 31))
            return -EINVAL;
        connection.path_mtu = uint8_t(path_mtu);
        if (answers) connection.min_rnr_timer = read<uint8_t>(attr, 0xb8);
        // 26A5425a's unicast resolver overwrites the caller's hop limit with
        // zero on this directly connected route. Preserve our RC default (64)
        // for that unspecified result; retain any nonzero resolved value.
        if (const auto hops = read<uint8_t>(attr, 0x5d)) connection.hop_limit = hops;
        connection.source_index = 0;
        if (!dci) {
            connection.remote_qpn = read<uint32_t>(attr, 0x1c);
            connection.receive_psn = read<uint32_t>(attr, 0x14);
            memcpy(connection.remote_gid, static_cast<uint8_t *>(attr) + 0x48, 16);
            memcpy(connection.remote_mac, static_cast<uint8_t *>(attr) + 0x70, 6);
        }
        if (routed) {
            // A reused QP must not keep an earlier connection's entry.
            uint8_t slot = 0;
            if (const int error = source_of(slot)) return error;
            connection.source_index = slot;
        }
        if (!dci && ((connection.remote_mac[0] & 1) || !memcmp(connection.remote_mac, "\0\0\0\0\0\0", 6)))
            return -EINVAL;
    } else {
        // A target sends only answers: it has no retries or reads to count.
        if ((dci ? flags & ~minrnr : flags) != (uc         ? (state | sqpsn)
                                                : xrc == 2 ? (state | timeout | sqpsn)
                                                           : (state | timeout | retry | rnr | sqpsn | rdatomic)))
            return -EOPNOTSUPP;
        // max_rd_atomic (+0xb6): reads this side may have outstanding.
        connection.initiator_depth = uc ? 0 : read<uint8_t>(attr, 0xb6);
        if (connection.initiator_depth > (1u << p->hca_->log_read_requester_max)) return -EINVAL;
        connection.send_psn = read<uint32_t>(attr, 0x18);
        connection.timeout = uc ? 0 : read<uint8_t>(attr, 0xc0);
        connection.retry_count = uc ? 0 : read<uint8_t>(attr, 0xc1);
        connection.rnr_retry = uc ? 0 : read<uint8_t>(attr, 0xc2);
    }
    bool transitioned = false;
    { transitioned = p->hca_->transition(node->hardware, uint16_t(0x501 + next), connection); }
    if (!transitioned) return -EIO;
    // What the device answered to options named for this move, where the
    // process can read it (Apple's modify call carries no reply).
    if (connection.ece && node->hardware.user_posted)
        realmlx5_info_ece_write(&node->hardware.layout, node->hardware.buffer.cpu, node->hardware.ece);
    node->connection = connection;
    node->reached = uint8_t(next);
    return 0;
}
// ib_qp_attr as the core's ib_uverbs_query_qp reads it: state +0 and +4,
// path MTU +8, qkey +0x10, receive and send PSN +0x14 and +0x18, remote
// queue pair +0x1c, access +0x20, the five capacities from +0x24,
// max_rd_atomic +0xb6, max_dest_rd_atomic +0xb7, min RNR timer +0xb8, port
// +0xbc, timeout +0xc0, retry +0xc1, RNR retry +0xc2. The creation
// attributes: the capacities from +0x30, signalling +0x48 (0: every request).
// The core hands both over zeroed; the address vectors stay that way.
int AppleProvider::query_qp(void *core, void *attr, int, void *init) {
    auto *p = owner(read<void *>(core, 0));
    CommandGuard command(p);
    Guard guard(p);
    auto *node = p ? p->qp_cores_.find(core) : nullptr;
    if (!node || !attr || !init || !p->ready()) return -EINVAL;
    // Firmware knows a state the driver did not ask for: an error moves the
    // queue pair there on its own. Without its answer, the last one asked for.
    // A DC target has no queue pair to ask: its state is the last move made.
    uint8_t state = uint8_t(node->dct ? node->reached : node->hardware.state);
    if (!node->dct) (void)p->hca_->query_qp_state(node->hardware, state);
    const auto &c = node->connection;
    const unsigned known = node->reached;
    write<uint32_t>(attr, 0, state);
    write<uint32_t>(attr, 4, state);
    write<uint32_t>(attr, 8, known >= 2 ? c.path_mtu : 0);
    if (node->hardware.datagram) write<uint32_t>(attr, 0x10, known >= 1 ? node->datagram_key : 0);
    write<uint32_t>(attr, 0x14, known >= 2 ? c.receive_psn : 0);
    write<uint32_t>(attr, 0x18, known >= 3 ? c.send_psn : 0);
    // A target has no peer; that field carries its own number, which the
    // process's provider reads when the reply to the move did not reach it.
    write<uint32_t>(attr, 0x1c, node->dct ? node->hardware.object.id : known >= 2 ? c.remote_qpn : 0);
    // The remote rights asked for (write 2, read 4).
    write<uint32_t>(attr, 0x20, known >= 1 ? c.access : 0);
    const uint32_t capacity[5] = {
        node->send_requests,
        realmlx5_rq_requests(node->hardware.srq ? 0 : node->hardware.layout.log_rq, node->hardware.user_posted),
        node->send_sge, node->hardware.srq ? 0u : uint32_t(node->hardware.recv_sge), node->send_inline};
    for (unsigned i = 0; i < 5; ++i) {
        write<uint32_t>(attr, 0x24 + i * 4, capacity[i]);
        write<uint32_t>(init, 0x30 + i * 4, capacity[i]);
    }
    write<uint32_t>(init, 0x48, node->signal_all ? 0 : 1);
    // The read depths as programmed: powers of two, the responder's rounded
    // up from the request and the requester's down; a requester that asked
    // for none still has the hardware's minimum of one.
    write<uint8_t>(attr, 0xb6, known >= 3 ? uint8_t(1u << cx5::read_initiator_log(c.initiator_depth)) : 0);
    write<uint8_t>(attr, 0xb7,
                   known >= 2 && c.responder_resources ? uint8_t(1u << cx5::read_responder_log(c.responder_resources))
                                                       : 0);
    write<uint8_t>(attr, 0xb8, known >= 2 ? c.min_rnr_timer : 0);
    write<uint32_t>(attr, 0xbc, known >= 1 ? 1 : 0);
    write<uint8_t>(attr, 0xc0, known >= 3 ? c.timeout : 0);
    write<uint8_t>(attr, 0xc1, known >= 3 ? c.retry_count : 0);
    write<uint8_t>(attr, 0xc2, known >= 3 ? c.rnr_retry : 0);
    // The address given with the move to ready-to-receive, where modify_qp
    // reads it (ah_attr at +0x40; the resolved source entry is not handed
    // back). A DC queue has no one peer.
    if (known >= 2 && !node->dct && node->hardware.dc != 1) {
        auto *bytes = static_cast<uint8_t *>(attr);
        memcpy(bytes + 0x48, c.remote_gid, 16);
        memcpy(bytes + 0x70, c.remote_mac, 6);
        write<uint32_t>(attr, 0x58, c.flow_label);
        write<uint8_t>(attr, 0x5c, c.source_index);
        write<uint8_t>(attr, 0x5d, c.hop_limit);
        write<uint8_t>(attr, 0x5e, c.traffic_class);
        write<uint32_t>(attr, 0x64, 1);
        write<uint8_t>(attr, 0x68, 1);
        write<uint32_t>(attr, 0x6c, 2);
    }
    return 0;
}
int AppleProvider::destroy_qp(void *core, void *) {
    auto *p = owner(read<void *>(core, 0));
    CommandGuard command(p);
    Guard guard(p);
    auto *node = p ? p->qp_cores_.find(core) : nullptr;
    if (!node) return -EINVAL;
    bool destroyed = false;
    // Off the event list first: no event may reach a wrapper the core frees
    // once this returns.
    p->event_list(node, false);
    // A group the core left attached (it detaches a process's own first).
    while (auto *group = node->groups) {
        if (node->hardware.object.live && !p->hca_->multicast(node->hardware, group->gid, false) &&
            p->hca_->transport.quarantined)
            break;
        node->groups = group->next;
        delete group;
    }
    { destroyed = p->hca_->destroy_qp(node->hardware); }
    if (!destroyed) {
        if (node->hardware.object.live) p->event_list(node, true);
        return -EBUSY;
    }
    const unsigned source = node->connection.source_index;
    p->forget(node);
    p->release_gid_locked(source);
    return 0;
}
// Verbs: sends posted through the kernel (a queue pair the process does not
// post to directly). Stops at the first request that is refused and
// reports it in `bad`.
int AppleProvider::post_send(void *core, const AppleSendWR *wr, const AppleSendWR **bad) {
    DataCall call;
    if (bad) *bad = wr;
    auto *p = owner(read<void *>(core, 0));
    if (p && __atomic_load_n(&p->data_refused_, __ATOMIC_ACQUIRE)) return -EIO;
    Guard guard(p);
    auto *node = p ? p->qp_cores_.find(core) : nullptr;
    if (!node || !bad || !p->ready()) return -EINVAL;
    if (node->hardware.user_posted) return -EOPNOTSUPP; // Userspace owns this queue.
    // Check ownership and exact bounds of every scatter entry before each
    // post; hardware also enforces the MKey's PD, bounds and permission bits.
    // Earlier WRs remain committed.
    for (auto *item = wr; item; item = item->next) {
        cx5::SendRequest request;
        int error = 0;
        if (!apple_send_request(item, node->signal_all, request, error)) {
            *bad = item;
            return error;
        }
        for (unsigned i = 0; i < request.sge_count; ++i) {
            const auto &sge = request.sge[i];
            auto *mr = p->mr_index_.find(sge.lkey);
            if (!mr || !mr->core || mr->pd != node->pd || !range(sge.address, sge.length, mr->address, mr->length) ||
                (request.opcode == cx5::wqe_read && !(mr->access & 1))) {
                *bad = item;
                return -EACCES;
            }
        }
        AppleRDMAWR one{};
        one.base = *item;
        one.base.next = nullptr;
        if (cx5::rdma_opcode(request.opcode)) {
            one.remote = request.remote;
            one.rkey = request.rkey;
        }
        const AppleSendWR *failed = nullptr;
        const int result = apple_post_send(*p->hca_, node->hardware, node->signal_all, &one.base, &failed);
        if (result) {
            *bad = item;
            return result;
        }
        // What its owner asked it to move, for `realmlx5 rdma qp`.
        uint64_t bytes = request.inline_bytes;
        for (unsigned i = 0; i < request.sge_count; ++i)
            bytes += request.sge[i].length;
        (request.opcode == cx5::wqe_read ? node->hardware.moved_in : node->hardware.moved_out) += bytes;
        ++node->hardware.moved_requests;
    }
    *bad = nullptr;
    return 0;
}
// Verbs: receives posted through the kernel, with the same stopping rule.
int AppleProvider::post_recv(void *core, const AppleRecvWR *wr, const AppleRecvWR **bad) {
    DataCall call;
    if (bad) *bad = wr;
    auto *p = owner(read<void *>(core, 0));
    if (p && __atomic_load_n(&p->data_refused_, __ATOMIC_ACQUIRE)) return -EIO;
    Guard guard(p);
    auto *node = p ? p->qp_cores_.find(core) : nullptr;
    if (!node || !bad || !p->ready()) return -EINVAL;
    if (node->hardware.user_posted) return -EOPNOTSUPP;
    for (auto *item = wr; item; item = item->next) {
        if (item->sge_count < 0 || item->sge_count > 1) {
            *bad = item;
            return -EOPNOTSUPP;
        }
        if (item->sge_count && !item->sge) {
            *bad = item;
            return -EINVAL;
        }
        // No entry, or one of no length, is a receive with no buffer.
        auto *mr = item->sge_count && item->sge->length ? p->mr_index_.find(item->sge->lkey) : nullptr;
        if (!item->sge_count || !item->sge->length) {
        } else if (!mr || !mr->core || mr->pd != node->pd || !(mr->access & 1) ||
                   !range(item->sge->address, item->sge->length, mr->address, mr->length)) {
            *bad = item;
            return -EACCES;
        }
        AppleRecvWR one = *item;
        one.next = nullptr;
        const AppleRecvWR *failed = nullptr;
        const int result = apple_post_recv(*p->hca_, node->hardware, &one, &failed);
        if (result) {
            *bad = item;
            return result;
        }
    }
    *bad = nullptr;
    return 0;
}
int AppleProvider::poll_cq(void *core, int maximum, AppleWC *completions) {
    DataCall call;
    auto *p = owner(read<void *>(core, 0));
    if (p && __atomic_load_n(&p->data_refused_, __ATOMIC_ACQUIRE)) return -EIO;
    Guard guard(p);
    auto *node = p ? p->cq_cores_.find(core) : nullptr;
    return node && p->ready() ? apple_poll_cq(*p->hca_, node->hardware, maximum, completions) : -EINVAL;
}
int AppleProvider::notify_cq(void *core, int flags) {
    DataCall call;
    // 1: the next solicited completion; 2: the next completion. The core
    // discards this result, so the userspace provider refuses what cannot work.
    auto *p = core ? owner(read<void *>(core, 0)) : nullptr;
    if (!p || !p->events_lock_) return -EINVAL;
    if (p && __atomic_load_n(&p->data_refused_, __ATOMIC_ACQUIRE)) return -EIO;
    int result = -EOPNOTSUPP; // not a queue created for events
    IOLockLock(p->events_lock_);
    if (!p->completion_closed_)
        for (auto *node = p->event_cqs_; node; node = node->event_next)
            if (node->core == core) {
                if (!node->hardware.events) break;
                result = p->hca_->arm_cq(node->hardware, (flags & 3) == 1) ? 0 : -EIO;
                ++p->completion_arms_;
                break;
            }
    IOLockUnlock(p->events_lock_);
    return result;
}
// A completion queue reported (interrupt path): tell a process watching it
// on its command channel, then queue the event on the completion channel
// through the family's own handler.
void AppleProvider::completion_deliver(void *self, uint32_t cqn) {
    auto *p = static_cast<AppleProvider *>(self);
    for (auto *node = p->event_cqs_; node; node = node->event_next) {
        if (!node->hardware.object.live || node->hardware.object.id != cqn || !node->core || !node->hardware.events)
            continue;
        ++node->hardware.arm_sn;
        ++p->completion_events_;
        // A connection that watches this queue is told first, so that what
        // it waits on is ready no later than the channel's event.
        for (const auto &entry : p->user_watch_) {
            if (!entry.used || entry.qp || entry.cqn != cqn) continue;
            const UserEventTarget target = p->user_event_targets_[entry.slot];
            if (target.deliver) target.deliver(target.context, cqn);
            break;
        }
        // The core's handler (ib_cq+0x10, signed with its type's
        // discriminator) queues an event on the channel (+0x20) and wakes
        // its reader. It takes only the channel's own lock.
        using Handler = void (*)(void *, void *);
        void *raw = read<void *>(node->core, 0x10);
        if (!raw) return;
#ifdef CX5_NATIVE_TEST
        const auto handler = reinterpret_cast<Handler>(raw);
#else
        const auto handler = reinterpret_cast<Handler>(
            ptrauth_auth_and_resign(raw, ptrauth_key_asia, 0x73d8, ptrauth_key_function_pointer, 0));
#endif
        handler(node->core, read<void *>(node->core, 0x20));
        return;
    }
    ++p->completion_strays_;
}
// One event about an object a process owns, as the event queue reported it.
// The core stored a handler and its argument in the object's wrapper when
// the process created it; the handler queues the event on the process's
// async event file. The public event numbers: completion queue error 0,
// queue pair fatal 1, request error 2, access error 3, communication
// established 4, send queue drained 5, path migrated 6, migration failed 7,
// shared queue error 14, limit reached 15, last receive taken 16.
void AppleProvider::object_event(void *self, uint8_t type, uint32_t number) {
    auto *p = static_cast<AppleProvider *>(self);
    // The port's own event, where it was asked for: its subtype is here.
    if (type == Hca::port_event && p->hca_ && p->hca_->port_events) {
        ++p->port_changes_;
        if (p->port_notify_ && (number == Hca::port_event_down || number == Hca::port_event_active))
            p->port_notify_(p->port_notify_context_, number == Hca::port_event_active);
        return;
    }
    void *core = nullptr;
    size_t handler_at = 0;
    uint32_t event = 0;
    switch (type) {
    case 0x04:
        event = 0;
        handler_at = 0x18; // ib_cq: handler +0x18, argument +0x20
        for (auto *node = p->event_cqs_; node && !core; node = node->event_next)
            if (node->hardware.object.live && node->hardware.object.id == number) core = node->core;
        break;
    case 0x12:
    case 0x14:
        event = type == 0x12 ? 14 : 15;
        handler_at = 0x18; // ib_srq: the same places
        for (auto *node = p->event_srqs_; node && !core; node = node->event_next)
            if (node->hardware.object.live && node->hardware.object.id == number) {
                core = node->core;
                if (type == 0x14) node->limit = 0; // one event for each asking
            }
        break;
    case 0x01:
    case 0x02:
    case 0x03:
    case 0x05:
    case 0x07:
    case 0x10:
    case 0x11:
    case 0x13:
        event = type == 0x01   ? 6
                : type == 0x02 ? 4
                : type == 0x03 ? 5
                : type == 0x05 ? 1
                : type == 0x07 ? 7
                : type == 0x10 ? 2
                : type == 0x11 ? 3
                               : 16;
        handler_at = 0xa0; // ib_qp: handler +0xa0, argument +0xa8
        for (auto *node = p->event_qps_; node && !core; node = node->event_next)
            if (node->hardware.object.live && node->hardware.object.id == number) core = node->core;
        if (!core && p->user_qp_event(type, number)) return;
        break;
    default: ++p->object_event_strays_; return;
    }
    void *raw = core ? read<void *>(core, handler_at) : nullptr;
    if (!raw) {
        ++p->object_event_strays_;
        return;
    }
    // ib_event: device, the object, the event.
    struct Event {
        ib_device *device;
        void *element;
        uint32_t event, pad;
    };
    static_assert(sizeof(Event) == 24, "Apple event ABI");
    Event report{p->device_, core, event, 0};
    using Handler = void (*)(void *, void *);
#ifdef CX5_NATIVE_TEST
    const auto handler = reinterpret_cast<Handler>(raw);
#else
    const auto handler = reinterpret_cast<Handler>(
        ptrauth_auth_and_resign(raw, ptrauth_key_asia, 0x73d8, ptrauth_key_function_pointer, 0));
#endif
    ++p->object_events_;
    p->last_object_event_ = (uint32_t(type) << 24) | number;
    handler(&report, read<void *>(core, handler_at + 8));
}
// ---- On-demand paging ----------------------------------------------------
uint64_t AppleProvider::paged_above = 0;
uint64_t AppleProvider::paged_budget = uint64_t(1) << 30;
bool AppleProvider::paged_prefault = false;
uint64_t AppleProvider::paged_ahead = uint64_t(128) << 20;
uint64_t AppleProvider::paged_table = uint64_t(256) << 20;
// How much of one request is mapped for one fault: the card reports the
// next absent page when it gets there.
static constexpr uint64_t paged_at_once = uint64_t(128) << 20;
uint64_t AppleProvider::paged_bytes() const {
    uint64_t bytes = 0;
    for (auto *mr = mrs_; mr; mr = mr->next)
        bytes += mr->hardware.mapped_bytes();
    return bytes;
}
void AppleProvider::paging_counts(PagingCounts &counts) const {
    counts = {};
    if (!lock_) return;
    IOLockLock(lock_);
    for (auto *mr = mrs_; mr; mr = mr->next)
        if (mr->hardware.paged()) {
            ++counts.regions;
            counts.chunks += mr->hardware.chunks_mapped();
            counts.bytes += mr->hardware.mapped_bytes();
        }
    counts.chunks_in = paged_in_;
    counts.chunks_out = paged_out_;
    counts.resolved = faults_resolved_;
    counts.failed = faults_failed_;
    counts.ahead = paged_ahead_;
    counts.trimmed = paged_trimmed_;
    counts.resolve = resolve_ns_;
    counts.resume = resume_ns_;
    counts.after = after_ns_;
    counts.last_failure = fault_failure_;
    IOLockUnlock(lock_);
}
// Gives up the mapped chunk used longest ago, of any paged region, that the
// fault being resolved has not used.
bool AppleProvider::page_out_one() {
    MR *best = nullptr;
    uint32_t chunk = 0;
    uint64_t used = 0;
    for (auto *mr = mrs_; mr; mr = mr->next) {
        uint32_t its = 0;
        uint64_t then = 0;
        if (!mr->hardware.paged() || !mr->hardware.oldest(fault_tick_, its, then)) continue;
        if (!best || then < used) {
            best = mr;
            chunk = its;
            used = then;
        }
    }
    if (!best || best->hardware.page_out(*hca_, chunk)) return false;
    ++paged_out_;
    return true;
}
// `whole`: all of the range or nothing, however much it is (a read's
// destination, see resolve_fault); the budget then gives way to it, and only
// the mapping window can refuse.
bool AppleProvider::page_in(MR *mr, uint64_t address, uint64_t length, bool whole, bool writes) {
    const uint64_t chunk = mr->hardware.chunk_bytes();
    uint64_t budget = paged_budget;
    if (budget < 4 * chunk) budget = 4 * chunk;
    uint64_t most = paged_at_once;
    if (most > budget / 2) most = budget / 2;
    if (length > most && !whole) length = most;
    fault_mr_ = mr;
    fault_from_ = address;
    fault_bytes_ = length;
    fault_whole_ = whole;
    // Room first, so that the budget is not passed while this one maps.
    for (uint64_t need = mr->hardware.absent(address, length) * chunk; need && paged_bytes() + need > budget;)
        if (!page_out_one()) break;
    for (unsigned attempt = 0; attempt < 4096; ++attempt) {
        unsigned mapped = 0;
        const IOReturn result = mr->hardware.page_in(*hca_, address, length, fault_tick_, mapped, writes);
        paged_in_ += mapped;
        if (result == kIOReturnSuccess) return true;
        // The window is full of something: other paged chunks can make room.
        const bool full = result == kIOReturnNoMemory || result == kIOReturnNoResources;
        if (!full || !page_out_one()) {
            fault_failure_ = (uint32_t(full ? 5 : 4) << 28) | (uint32_t(result) & 0x0fffffffu);
            return false;
        }
    }
    return false;
}
// After a fault is answered, while the transfer it held up goes on: if the
// region's faults are walking forward, map what comes next before the card
// asks for it, and leave room for the next fault so that it only has to map.
// A fault that begins inside or at the end of what the last one left mapped
// follows on; the amount read ahead starts at one chunk and doubles. Stops
// as soon as another fault waits.
void AppleProvider::after_fault() {
    MR *mr = fault_mr_;
    fault_mr_ = nullptr;
    const uint64_t ahead = paged_ahead;
    if (!mr || !ahead || !fault_bytes_ || !mr->hardware.paged()) return;
    const uint64_t chunk = mr->hardware.chunk_bytes();
    uint64_t budget = paged_budget;
    if (budget < 4 * chunk) budget = 4 * chunk;
    uint64_t limit = ahead < budget / 4 ? ahead : budget / 4;
    limit -= limit % chunk;
    const uint64_t begin = mr->hardware.chunk_begin(fault_from_);
    const bool follows = mr->ahead_to && begin > mr->ahead_from && begin <= mr->ahead_to;
    uint64_t window = !follows ? 0 : !mr->ahead_window ? chunk : 2 * mr->ahead_window;
    if (window > limit) window = limit;
    // A read is asked again from its beginning when it faults, so one that
    // finds only its first part mapped ahead costs that part twice (seen on
    // the lab card: 256 MiB reads behind a 128 MiB read-ahead ran at two
    // thirds of the speed of 128 MiB ones). After a read, what is mapped
    // ahead is one whole read of the same size, or nothing.
    if (fault_whole_) {
        const uint64_t whole = (fault_bytes_ + chunk - 1) / chunk * chunk;
        window = follows && whole <= budget / 2 ? whole : 0;
        limit = whole;
    }
    uint64_t next = mr->hardware.chunk_after(fault_from_ + fault_bytes_ - 1);
    const uint32_t failure = fault_failure_;
    for (uint64_t done = 0; next && done < window && !faults_waiting(); done += chunk) {
        const uint64_t before = paged_in_;
        if (!page_in(mr, next, 1)) break;
        paged_ahead_ += paged_in_ - before;
        next = mr->hardware.chunk_after(next);
    }
    fault_failure_ = failure;
    fault_mr_ = nullptr;
    mr->ahead_from = begin;
    mr->ahead_window = window;
    mr->ahead_to = next ? next : mr->address + mr->length;
    // Room for the next fault and what is read ahead after it.
    uint64_t room = chunk + (window < limit ? 2 * window : limit);
    if (room > budget / 2) room = budget / 2;
    while (paged_bytes() + room > budget && !faults_waiting()) {
        if (!page_out_one()) break;
        ++paged_trimmed_;
    }
}
// What the card reported (kernel_hca's ring: subtype, then the event's 32
// bytes), as Linux's mlx5_ib_pfault reads it. A remote read or write names
// the key and address; a work request names its queue and index, and its
// scatter list is read from the queue's own storage: the kernel's for a
// queue made through verbs, whoever posts to it, and the process's own
// registered memory for one made on the command channel. Pieces that name a key that is not paged
// are there already, as long as one piece does name a paged region.
bool AppleProvider::resolve_fault(const uint8_t *fault) {
    const uint8_t subtype = fault[0];
    const uint8_t *data = fault + 1;
    ++fault_tick_;
    fault_failure_ = 0;
    uint64_t committed = cx5::read_be32(data);
    const uint32_t last = cx5::read_be32(data + 24), kind = (last >> 24) & 7u;
    if (subtype == 1) {
        uint64_t whole = cx5::read_be32(data + 12);
        const uint64_t address = cx5::read_be64(data + 16) + committed;
        whole -= committed < whole ? committed : whole;
        const uint64_t length = whole ? whole : ((uint32_t(data[10]) << 8) | data[11]);
        auto *mr = mr_index_.find(cx5::read_be32(data + 4));
        if (!mr || !mr->hardware.paged()) {
            fault_failure_ = 1u << 28;
            return false;
        }
        // Bit 1 of the kind: the peer's request writes here (Linux's MLX5_PFAULT_WRITE).
        return page_in(mr, address, length ? length : 1, false, (kind & 2u) != 0);
    }
    if (subtype != 0) {
        fault_failure_ = 2u << 28;
        return false;
    }
    const uint32_t number = last & 0xffffffu, index = (uint32_t(data[6]) << 8) | data[7];
    uint8_t wqe[1024];
    size_t at = 0, end = 0;
    bool receive = true;
    fault_failure_ = 3u << 28;
    bool whole = false, writes = true; // a receive writes; a send only reads, a read or an atomic writes
    // Where the request is: the kernel's own storage for a queue made
    // through verbs, or the process's registered memory for one it made on
    // the command channel (read through the wiring, never by its address).
    const uint8_t *kernel = nullptr;
    const UserMemory *user = nullptr;
    uint64_t origin = 0;
    auto fetch = [&](uint64_t offset, uint8_t *to, size_t bytes) {
        if (kernel) {
            memcpy(to, kernel + offset, bytes);
            return true;
        }
        return user && offset <= UINT64_MAX - origin && user->read(origin + offset, to, bytes);
    };
    if (kind == 0) { // a shared receive queue's entry: a link, then its pieces
        SRQ *srq = nullptr;
        for (auto *node = srqs_; node && !srq; node = node->next)
            if (node->hardware.object.live && node->hardware.object.id == number) srq = node;
        if (srq) {
            if (!srq->hardware.buffer.cpu || index > srq->hardware.capacity()) return false;
            memcpy(wqe, srq->hardware.buffer.cpu + size_t(index) * REALMLX5_SRQ_ENTRY_BYTES, REALMLX5_SRQ_ENTRY_BYTES);
            end = REALMLX5_SRQ_ENTRY_BYTES;
        } else {
            const UserQueue *pool = user_queue(2, number, user);
            if (!pool || pool->receive_shift < 5 || pool->receive_shift > 10 || pool->log_receives > 24) return false;
            origin = pool->offset;
            end = size_t(1) << pool->receive_shift;
            if (!fetch(uint64_t(index & ((1u << pool->log_receives) - 1)) << pool->receive_shift, wqe, end))
                return false;
        }
        at = 16;
    } else {
        QP *qp = nullptr;
        for (auto *node = qps_; node && !qp; node = node->next)
            if (node->hardware.object.live && node->hardware.object.id == number) qp = node;
        // The queue pair's queues: receives first, then sends in 64-byte parts.
        uint64_t sends = 0;
        uint32_t send_mask = 0, receive_mask = 0;
        unsigned receive_shift = 0;
        bool own_receives = false, has_sends = false, xrc = false, addressed = false;
        if (qp) {
            if (!qp->hardware.buffer.cpu) return false;
            const auto &layout = qp->hardware.layout;
            kernel = qp->hardware.buffer.cpu;
            sends = layout.sq_offset;
            send_mask = layout.sq_mask;
            receive_mask = layout.rq_mask;
            receive_shift = layout.rq_shift;
            own_receives = !qp->hardware.srq;
            has_sends = true;
            xrc = qp->hardware.xrc == 1;
            addressed = qp->hardware.datagram || qp->hardware.dc == 1;
        } else {
            const UserQueue *pair = user_queue(1, number, user);
            if (!pair || pair->receive_shift > 10 || pair->log_receives > 15 || pair->log_sends > 15) return false;
            origin = pair->offset;
            own_receives = pair->own_receives;
            has_sends = pair->sends;
            receive_shift = pair->receive_shift;
            receive_mask = (1u << pair->log_receives) - 1;
            send_mask = (1u << pair->log_sends) - 1;
            sends = own_receives ? uint64_t(receive_mask + 1) << receive_shift : 0;
            xrc = pair->st == 3;
            addressed = pair->st == 2 || pair->st == 5;
        }
        if (kind == 2) { // its own receive queue: pieces only
            end = size_t(1) << receive_shift;
            if (!own_receives || end < 16 || end > sizeof(wqe)) return false;
            if (!fetch(uint64_t(index & receive_mask) << receive_shift, wqe, end)) return false;
        } else if (kind == 1 || kind == 3) { // a send: what precedes the pieces depends on the kind
            receive = false;
            if (!has_sends || !fetch(sends + uint64_t(index & send_mask) * 64, wqe, 64)) return false;
            end = size_t(wqe[7] & 0x3fu) * 16;
            if (!end) return false;
            for (size_t done = 64; done < end; done += 64)
                if (!fetch(sends + uint64_t((index + done / 64) & send_mask) * 64, wqe + done, 64)) return false;
            at = 16;
            if (xrc) at += 16;
            if (addressed) at += (wqe[at + 8] & 0x80) ? 48 : 16;
            const uint8_t opcode = wqe[3];
            writes = opcode == 0x10 || opcode == 0x11 || opcode == 0x12;
            // A read that faults is asked of the peer again from its
            // beginning (seen on the lab card: a read mapped in two parts
            // took the time of one and a half, and one whose beginning had
            // been given up for its end never finished). So all of its
            // destination is mapped at once, whatever arrived before.
            if (opcode == 0x10) {
                whole = true;
                committed = 0;
            }
            if (opcode == 0x08 || opcode == 0x09 || opcode == 0x10)
                at += 16;
            else if (opcode == 0x11 || opcode == 0x12)
                at += 32;
        } else
            return false;
    }
    fault_failure_ = 0;
    unsigned ours = 0;
    while (at + 16 <= end) {
        const uint32_t count = cx5::read_be32(wqe + at), key = cx5::read_be32(wqe + at + 4);
        const uint64_t address = cx5::read_be64(wqe + at + 8);
        const bool carried = (count & 0x80000000u) != 0; // data in the request itself
        uint64_t bytes = count & 0x7fffffffu;
        if (carried) {
            bytes &= 0x3ffu;
            at += (4 + size_t(bytes) + 15) & ~size_t(15);
        } else
            at += 16;
        if (receive && !bytes && !address) break; // the end of a receive's list
        if (!bytes) bytes = uint64_t(1) << 31;
        if (carried || bytes <= committed) {
            committed -= bytes < committed ? bytes : committed;
            continue;
        }
        auto *mr = mr_index_.find(key);
        if (mr && mr->hardware.paged()) {
            ++ours;
            if (!page_in(mr, address + committed, bytes - committed, whole, writes)) return false;
        }
        committed = 0;
    }
    // Nothing the request still had to move is in a paged region of this
    // port: the page is missing under some other key (one a process made over
    // a paged region, say), which nothing here can map. Answered as failed;
    // resumed, the card would report the same fault again without end.
    if (!ours) {
        fault_failure_ = 6u << 28;
        return false;
    }
    return true;
}
void AppleProvider::serve_faults() {
    if (!command_lock_ || !lock_) return;
    CommandGuard command(this);
    Guard guard(this);
    uint8_t fault[33];
    while (hca_ && ready() && hca_->faults_elsewhere && hca_->take_fault(fault)) {
        const uint64_t began = RegisteredMemory::now();
        fault_mr_ = nullptr;
        const bool resolved = resolve_fault(fault);
        if (resolved)
            ++faults_resolved_;
        else
            ++faults_failed_;
        const uint64_t mapped = RegisteredMemory::now();
        (void)hca_->resume_fault(fault, !resolved);
        const uint64_t answered = RegisteredMemory::now();
        if (resolved) after_fault();
        resolve_ns_ += mapped - began;
        resume_ns_ += answered - mapped;
        after_ns_ += RegisteredMemory::now() - answered;
    }
    fault_mr_ = nullptr;
}
unsigned AppleProvider::completion_interrupt() {
    // events_lock_ keeps a completion queue from being destroyed under its
    // event, and the event queue from being destroyed under this pass.
    if (!events_lock_) return 0;
    IOLockLock(events_lock_);
    unsigned entries = 0;
    if (!completion_closed_ && hca_) {
        ++completion_interrupts_;
        entries = hca_->completion_drain(completion_deliver, this, object_event);
        entries += hca_->user_event_drain(user_event_deliver, this);
    }
    IOLockUnlock(events_lock_);
    return entries;
}
int AppleProvider::dma_mr(void *, int, void **result) {
    if (result) *result = nullptr;
    return -EOPNOTSUPP;
}
// Verbs: register a range of the process's memory. Paged when the process
// asked for on-demand paging or the range is at or above the size set with
// `realmlx5 odp above`; pinned otherwise. A pinned registration that finds
// the device's mapping window full evicts paged chunks and tries again.
int AppleProvider::register_mr(void *core, uint64_t start, uint64_t length, uint64_t iova, int access, void *udata,
                               void **result) {
    if (!result) return -EINVAL;
    *result = nullptr;
    auto *p = owner(read<void *>(core, 8));
    CommandGuard command(p);
    Guard guard(p);
    auto *pd = p ? find(p->pds_, core) : nullptr;
    if (!pd || !p->ready() || p->context(udata) != pd->context) return -EINVAL;
    // Remote atomic (8) is recorded in the key: the driver's own queue
    // pairs do no atomics, but one a process makes through a command
    // channel may. Window binding (16) is a right the device does not record.
    access &= ~16;
    // On demand (64): asked for, or by size.
    const bool asked = (access & 64) != 0;
    access &= ~64;
    const bool paged =
        p->hca_->paging_umr && p->hca_->faults_elsewhere && (asked || (paged_above && length >= paged_above));
    if (asked && !paged) return -EOPNOTSUPP;
    if (paged) {
        uint64_t tables = RegisteredMemory::table_bytes(length);
        for (auto *mr = p->mrs_; mr; mr = mr->next)
            tables += mr->hardware.table_bytes();
        if (tables > paged_table) return -ENOMEM;
    }
    if (p->mr_count_ >= mr_limit || pd->context->regions >= context_mr_limit) return -ENOMEM;
    auto *node = new MR{};
    if (!node) return -ENOMEM;
    ++p->mr_count_;
    ++pd->context->regions;
    // Apple delegates allocation of ib_mr to the provider (unlike PD/CQ/QP).
    void *wrapper = IOMallocZeroData(0x88);
    if (!wrapper) {
        delete node;
        return -ENOMEM;
    }
    node->pd = pd;
    ++pd->references;
    node->next = p->mrs_;
    p->mrs_ = node;
    int error = 0;
    if (paged) {
        error = io_error(node->hardware.create_paged(*p->hca_, current_task(), p->hca_->transport.mapper(),
                                                     pd->hardware.id, start, length, iova, uint32_t(access)));
    } else {
        IOReturn made = node->hardware.create(*p->hca_, static_cast<ib_ucontext *>(pd->context->core), pd->hardware.id,
                                              start, length, iova, uint32_t(access));
        // No room in the mapping window: what paged regions have mapped is
        // only there until wanted, and pinned memory wants it now. As much
        // of it as the region needs is given up (it comes back on a fault)
        // and the registration tried again.
        // First what costs least to lose: the mappings kept for sends.
        if ((made == kIOReturnNoMemory || made == kIOReturnNoResources) && !node->hardware.needs_retention() &&
            p->window_shed_ && p->window_shed_(p->window_shed_context_))
            made = node->hardware.create(*p->hca_, static_cast<ib_ucontext *>(pd->context->core), pd->hardware.id,
                                         start, length, iova, uint32_t(access));
        for (unsigned again = 0; again < 4 && (made == kIOReturnNoMemory || made == kIOReturnNoResources) &&
                                 !node->hardware.needs_retention();
             ++again) {
            const uint64_t before = p->paged_bytes();
            uint64_t now = before;
            ++p->fault_tick_;
            while (before - now < length + (uint64_t(32) << 20) && p->page_out_one())
                now = p->paged_bytes();
            if (now == before) break;
            made = node->hardware.create(*p->hca_, static_cast<ib_ucontext *>(pd->context->core), pd->hardware.id,
                                         start, length, iova, uint32_t(access));
        }
        error = io_error(made);
    }
    if (error) {
        IOFreeData(wrapper, 0x88);
        if (!node->hardware.needs_retention()) p->forget(node);
        return error;
    }
    if (!p->mr_index_.insert(node->hardware.key(), node)) {
        p->hca_->transport.quarantined = true;
        IOFreeData(wrapper, 0x88);
        return -EIO;
    }
    node->index_key = node->hardware.key();
    {
        // What a shared mapping would save: bytes of this range the same
        // context already has registered on this port.
        uint64_t shared = 0;
        for (auto *other = p->mrs_; other; other = other->next) {
            if (other == node || !other->core || other->pd->context != pd->context) continue;
            const uint64_t low = other->start > start ? other->start : start;
            const uint64_t high =
                other->start + other->length < start + length ? other->start + other->length : start + length;
            if (high > low) shared += high - low;
        }
        if (shared) {
            ++p->mr_overlaps_;
            node->shared = shared < length ? shared : length;
            p->mr_overlap_bytes_ += node->shared;
            p->mr_shared_now_ += node->shared;
            if (p->mr_shared_now_ > p->mr_shared_peak_) p->mr_shared_peak_ = p->mr_shared_now_;
        }
    }
    node->core = wrapper;
    node->address = iova;
    node->length = length;
    node->access = uint32_t(access);
    node->start = start;
    if (paged && paged_prefault) {
        // As much as the budget allows, from the start; the rest on faults.
        ++p->fault_tick_;
        const uint64_t most = paged_budget < length ? paged_budget : length;
        const uint64_t chunk = node->hardware.chunk_bytes();
        for (uint64_t done = 0; done < most; done += chunk)
            if (!p->page_in(node, iova + done, most - done < chunk ? most - done : chunk)) break;
        p->fault_mr_ = nullptr;
    }
    p->mr_bytes_ -= node->counted;
    node->counted = ((start & 16383) + length + 16383) & ~uint64_t(16383);
    p->mr_bytes_ += node->counted;
    write(wrapper, 0, p->device_);
    write(wrapper, 8, core);
    write<uint32_t>(wrapper, 0x10, node->hardware.key());
    write<uint32_t>(wrapper, 0x14, node->hardware.key());
    *result = wrapper;
    return 0;
}
int AppleProvider::deregister_mr(void *core, void *) {
    auto *p = owner(read<void *>(core, 0));
    CommandGuard command(p);
    Guard guard(p);
    auto *node = p ? find(p->mrs_, core) : nullptr;
    if (!node) return -EINVAL;
    int error = 0;
    { error = io_error(node->hardware.destroy(*p->hca_)); }
    if (error) return error;
    p->forget(node);
    IOFreeData(core, 0x88);
    return 0;
}
// Changes a region in place as far as its owner sees: the same object, new
// keys. The replacement is registered first and the old registration ended
// only once that worked, so a refusal leaves the region as it was. `flags`:
// 1 new memory, 2 new protection domain, 4 new access. `*fresh` stays null
// (the core then keeps the object it has).
int AppleProvider::reregister_mr(void *core, int flags, uint64_t start, uint64_t length, uint64_t iova, int access,
                                 void *new_pd, void *udata, void **fresh) {
    if (fresh) *fresh = nullptr;
    auto *p = owner(read<void *>(core, 0));
    CommandGuard command(p);
    Guard guard(p);
    auto *old = p ? find(p->mrs_, core) : nullptr;
    if (!old || !p->ready() || !flags || (flags & ~7) || p->context(udata) != old->pd->context) return -EINVAL;
    if (old->hardware.paged()) return -EOPNOTSUPP; // a paged region is made again, not changed
    PD *pd = old->pd;
    if (flags & 2) {
        pd = find(p->pds_, new_pd);
        if (!pd || pd->context != old->pd->context) return -EINVAL;
    }
    if (!(flags & 1)) {
        start = old->start;
        length = old->length;
        iova = old->address;
    }
    if (!(flags & 4)) access = int(old->access);
    access &= ~16;
    // The old one still counts while both exist.
    if (p->mr_count_ >= mr_limit + 1) return -ENOMEM;
    auto *node = new MR{};
    if (!node) return -ENOMEM;
    ++p->mr_count_;
    ++pd->context->regions;
    node->pd = pd;
    ++pd->references;
    node->next = p->mrs_;
    p->mrs_ = node;
    int error = io_error(node->hardware.create(*p->hca_, static_cast<ib_ucontext *>(pd->context->core), pd->hardware.id,
                                               start, length, iova, uint32_t(access)));
    if (error) {
        if (!node->hardware.needs_retention()) p->forget(node);
        return error;
    }
    if ((error = io_error(old->hardware.destroy(*p->hca_)))) {
        // Still in use by a request in flight: the old registration stands.
        if (!node->hardware.destroy(*p->hca_)) p->forget(node);
        return error;
    }
    p->forget(old);
    if (!p->mr_index_.insert(node->hardware.key(), node)) {
        p->hca_->transport.quarantined = true;
        return -EIO;
    }
    node->index_key = node->hardware.key();
    node->core = core;
    node->address = iova;
    node->length = length;
    node->access = uint32_t(access);
    node->start = start;
    p->mr_bytes_ -= node->counted;
    node->counted = ((start & 16383) + length + 16383) & ~uint64_t(16383);
    p->mr_bytes_ += node->counted;
    write<uint32_t>(core, 0x10, node->hardware.key());
    write<uint32_t>(core, 0x14, node->hardware.key());
    return 0;
}
// A memory window. The core made its object (device +0, protection domain
// +8, kind +0x1c: 1 or 2) and reads the key from +0x18.
int AppleProvider::alloc_mw(void *core, void *udata) {
    auto *p = owner(read<void *>(core, 0));
    CommandGuard command(p);
    Guard guard(p);
    auto *context = p ? p->context(udata) : nullptr;
    auto *pd = p ? find(p->pds_, read<void *>(core, 8)) : nullptr;
    if (!context || !pd || pd->context != context || !p->ready() || find(p->mws_, core)) return -EINVAL;
    const uint32_t kind = read<uint32_t>(core, 0x1c);
    if (!p->hca_->user_queues || (kind != 1 && kind != 2)) return -EOPNOTSUPP;
    if (count(p->mws_) >= window_limit ||
        count_if(p->mws_, [&](auto *n) { return n->pd->context == context; }) >= context_window_limit)
        return -ENOMEM;
    auto *node = new MW{};
    if (!node) return -ENOMEM;
    node->pd = pd;
    ++pd->references;
    node->next = p->mws_;
    p->mws_ = node;
    uint32_t key = 0;
    if (!p->hca_->create_window(node->hardware, pd->hardware.id, kind == 2, key)) {
        if (!p->hca_->transport.quarantined) p->forget(node);
        return -EIO;
    }
    node->core = core;
    write<uint32_t>(core, 0x18, key);
    return 0;
}
// The core's ib_xrcd starts with its device. Made for the first process
// that opens the domain's file, ended when the last closes it.
int AppleProvider::alloc_xrcd(void *core, void *) {
    auto *p = owner(read<void *>(core, 0));
    CommandGuard command(p);
    Guard guard(p);
    if (!p || !p->ready() || find(p->xrcds_, core)) return -EINVAL;
    if (!p->hca_->user_queues) return -EOPNOTSUPP;
    if (count(p->xrcds_) >= REALMLX5_DEVICE_XRCDS) return -ENOMEM;
    auto *node = new XRCD{};
    if (!node) return -ENOMEM;
    node->next = p->xrcds_;
    p->xrcds_ = node;
    if (!p->hca_->alloc_xrcd(node->hardware)) {
        if (!p->hca_->transport.quarantined) p->forget(node);
        return -EIO;
    }
    node->core = core;
    return 0;
}
int AppleProvider::dealloc_xrcd(void *core, void *) {
    auto *p = owner(read<void *>(core, 0));
    CommandGuard command(p);
    Guard guard(p);
    auto *node = p ? find(p->xrcds_, core) : nullptr;
    if (!node) return -EINVAL;
    if (node->references || !p->hca_->dealloc_xrcd(node->hardware)) return -EBUSY;
    p->forget(node);
    return 0;
}
int AppleProvider::dealloc_mw(void *core) {
    auto *p = owner(read<void *>(core, 0));
    CommandGuard command(p);
    Guard guard(p);
    auto *node = p ? find(p->mws_, core) : nullptr;
    if (!node) return -EINVAL;
    if (!p->hca_->destroy_window(node->hardware)) return -EBUSY;
    p->forget(node);
    return 0;
}
} // namespace cx5_native
