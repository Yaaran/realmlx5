#include "RealMLX5CX5Native.hpp"
#include <sys/mbuf.h>
#include <string.h>
// mbuf_set_lro_info() is a network KPI (NKE) that the public SDK hides behind
// KERNEL_PRIVATE. It records the segment count in the packet header for TCP
// input; declare it weakly so a kernel without it disables the feature instead
// of failing the load. Its reference implementation returns EINVAL even when
// it writes rx_seg_cnt, so the return value is not a success test: nothing
// may be advertised until the stack's behaviour proves the count is honoured.
extern "C" errno_t mbuf_set_lro_info(mbuf_t, uint8_t, uint8_t) __attribute__((weak_import));
#include "cx5_ethernet.hpp"
#include "ethernet_controller.hpp"
#include "ethernet_capabilities.hpp"
#include "managed_scope_evidence.hpp"
#include "managed_scope_pair.hpp"
#include "apple_registration.hpp"
#include "apple_build.hpp"
#include "RealMLX5UserClient.hpp"
#include "realmlx5_devx.h"
#include "cx5_lag.hpp"
#include <libkern/c++/OSString.h>
#include <IOKit/IOMessage.h>
#include <IOKit/pwr_mgt/RootDomain.h>
#include <IOKit/IOUserClient.h>
#include <IOKit/pci/IOPCIDevice.h>
#include <kern/task.h>
#include <libkern/c++/OSBoolean.h>
#include <pexpert/pexpert.h>
#include <libkern/c++/OSNumber.h>
#include <sys/errno.h>
#include <sys/kauth.h>
#include <kern/clock.h>
#include <kern/thread.h>
#include <kern/thread_call.h>

OSDefineMetaClassAndStructors(RealMLX5CX5Native, IOService) static uint64_t uptime_nanoseconds();
namespace {
// The two ports of one card as their functions last described them, and the
// provider of the first function, which issues every aggregate command.
// Whichever function looks, or leaves, does so with the lock held and acts
// through that provider; the first function takes it out of here, under the
// same lock, before its provider goes. Order: this lock, then the provider's.
struct LagCard {
    uint64_t bridge = 0;
    uint8_t bus = 0, device = 0;
    unsigned members = 0;
    cx5::LagView view{};
    cx5_native::AppleProvider *manager = nullptr;
    // A refused CREATE_LAG is not asked again until the ports stop wanting
    // one; a refused DESTROY_LAG is asked three times.
    bool create_refused = false;
    uint8_t destroy_refusals = 0;
    uint32_t created = 0, modified = 0, destroyed = 0, refused = 0, refused_status = 0, refused_syndrome = 0;
    // MTU changes of either function now in flight. No aggregate is made,
    // changed or ended meanwhile: one made in the middle of a change took
    // the change's scope from under it, and the port was fenced
    // ("mtu-rollback-authority-lost", 2026-12-24, five seconds after the
    // members joined a bond).
    uint32_t mtu_changes = 0, mtu_deferrals = 0;
};
struct LagShared {
    IOLock *lock;
    LagCard cards[8];
}; // one line per card in the machine
LagShared lag_shared{IOLockAlloc(), {}};
} // namespace
// On-demand paging asked for with the tool since the driver loaded: -1 not
// asked, so the build's setting decides. Read when a card starts.
static int paging_asked = -1;
// Wake on LAN modes asked for through the registry since the driver was
// loaded (-1: none, the personality's RealMLX5WakeOnLan stands). Outside
// the instances, as a recovery or a wake replaces the instance.
static int wake_asked = -1;
struct RealMLX5CX5Native::State {
    cx5_native::Hca hca{};
    cx5_native::AppleProvider verbs{};
    cx5_native::RdmaNetwork network{};
    IOService *interface = nullptr;
    bool active = false;
    cx5_native::AppleProvider::GidStatus gid{};
    cx5::EthernetStage eth_stage = cx5::EthernetStage::off;
    bool eth_system_owned = false;
    cx5_native::RealMLX5EthernetController *system_controller = nullptr;
    char system_name[64]{};
    bool system_pending = false, system_ready = false, system_physical = false;
    cx5_native::Hca::PortMedia initial_media{};
    char media_sample[72]{}; // last published raw operational sample
    cx5_native::ManagedMediaSchedule media_schedule{};
    cx5_native::ManagedPollTimer poll_timer{};
    IOInterruptEventSource *poll_kick = nullptr;
    void request_poll(unsigned delay) {
        if (poll_timer.request(uptime_nanoseconds(), delay)) poll_kick->interruptOccurred(nullptr, nullptr, 0);
    }
    static void poll_wake(OSObject *owner, IOInterruptEventSource *, int) {
        auto *self = OSDynamicCast(RealMLX5CX5Native, owner);
        if (!self || self->stopping_ || !self->state_) return;
        auto &clock = self->state_->poll_timer;
        const uint64_t now = uptime_nanoseconds();
        const unsigned delay = clock.take(now);
        if (delay) clock.arm(*self->timer_, now, delay);
    }
    bool system_admin_up = false, system_enabled = false;
    bool system_building = true;
    bool system_activation_failed = false;
    bool system_link_wait = false; // publisher only; never a failed command
    bool system_activation_cancelled = false;
    uint64_t system_last_intent = 0;
    bool system_raw_stop = false;
    bool system_activation_busy = false;
    cx5_native::ManagedCapabilities capabilities{};
    cx5_native::ManagedMtuGate mtu_gate{};
    thread_t publisher_thread = nullptr;
    uint64_t mtu_binding = 1; // distinct from capability, CQ and steering generations
    bool system_unpublish_failed = false;
    bool system_publish_stop = false, system_publish_terminal = false;
    cx5_native::Hca::EthernetCaps eth_caps{};
    // Receive-side scaling is on by default and refused by capability, so the
    // one-queue direct path remains the rollback: set RealMLX5EthRss 0 and walk
    // the stages again to rebuild the pair without an RQT.
    bool eth_rss = true;
    // Requested queue counts. The legacy selectors map 0 to one and 1 to two;
    // the numbered controls carry 1..32. `custom` decides whether the create
    // passes an explicit count or the legacy zero sentinel, so old firmware
    // keeps its direct fallback for an untouched default pair.
    unsigned eth_rss_queues = 2, eth_tss_queues = 2, eth_rx_workers = 1;
    bool eth_rss_custom = false, eth_tss_custom = false;
    // Transmit scaling: two send queues chosen by a per-flow hash. Off is the
    // single-queue rollback.
    bool eth_tss = true;
    // Large-receive aggregation. Off by default: it changes what the stack
    // sees, so it is enabled by an explicit property and only after the gate.
    bool eth_lro = false;
    // Isolated experiment: merging is confined to one exact IPv4 TCP
    // five-tuple. Every selector defaults off and is cleared when queues are
    // torn down.
    bool eth_lro_experimental = false;
    bool eth_lro_general = false;
    cx5::EthernetLroFlow eth_lro_flow{};
    // One-shot lab request: the next real aggregate's metadata callback is
    // forced through the normal disagreement branch. Requested off-stage and
    // armed only after the raw request succeeds; cleared by disable, stop,
    // teardown or a completed fault.
    bool eth_lro_test_fault_once = false;
    // General-mode software LRO: no TIR merges; eligible ordinary frames are
    // coalesced in one receive poll pass. Requires general mode, the raw
    // metadata guard and RSS, and is mutually exclusive with five-tuple.
    bool eth_lro_software = false;
    // Named startup profile. The phase is an explicit state machine so no
    // selector or stage write can inherit the profile-only probe->ip path.
    enum class EtherProfile : uint8_t { none, configured, probe_attempt, probed, ip_attempt, active, failed };
    EtherProfile eth_profile = EtherProfile::none;
    unsigned profile_active_sample = 0;
    bool eth_probed = false;
    cx5_native::Hca::EthernetQueues eth_queues{};
    cx5_native::Hca::EthernetSteering eth_steering{};
    uint32_t eth_run = 1, eth_sequence = 1, eth_count = 100;
    uint16_t eth_bytes = 60;
    uint8_t eth_peer[6]{};
    bool eth_peer_set = false;
    bool lro_raw_fault_published = false;
    bool lro_withdraw_published = false;
    bool lro_stop_done = false;
    bool lro_withdraw_failed = false;
    bool eth_ipv6 = false;
    uint32_t seen_tx_done_packets = 0, seen_tx_done_bytes = 0;
    unsigned pcie_polls = 0, stat_ticks = 0;
    unsigned fast_ticks = 0;
    // Data-path service evidence: the longest gap between two timer entries
    // while ordinary Ethernet is live, and the longest continuous time the
    // frame FIFO stayed non-empty. Nanoseconds, sampled once a second.
    uint64_t service_stamp = 0, service_gap_max = 0, tx_pending_stamp = 0, tx_pending_max = 0;
    unsigned service_skips = 0;
    uint64_t stat_stamp = 0;
    // Interrupt-path evidence: where packet service actually came from, and
    // how often the arm failed (a failing arm means the watchdog is doing the
    // work, which looks like a throughput drop, not a fault).
    uint64_t irq_entries = 0, irq_service = 0, watchdog_service = 0, eq_events = 0, arm_failures = 0, irq_retries = 0,
             irq_deferred = 0;
    // Arm health for the current IP queue generation. A later arm failure
    // withdraws profile publication without clearing interrupt_mode_, so a
    // successful rearm can restore it without a lifetime veto. This counter
    // advances only when a new IP generation is started, never on a registry
    // layout publication.
    uint32_t eth_ip_gen = 0;
    // The performance layout has eight single-writer RQs. Keep adjacent hot
    // counters on separate cache lines even without an over-aligned State.
    using LroCounts = cx5_native::RxLroCounters;
    static_assert(sizeof(LroCounts) == 24 * sizeof(uint64_t), "RX poll schema v2");
    struct PollLane {
        LroCounts counts;
        uint8_t padding[128];
    };
    PollLane poll_live[8]{};
    struct PollSample {
        uint32_t version, generation, ip_generation, layout, mtu, lanes, budget_cap, drain_passes;
        LroCounts lane[8];
    } poll_sample{};
    bool poll_revoked = false;
    static_assert(sizeof(PollSample) == 8 * sizeof(uint32_t) + 8 * sizeof(LroCounts), "no padding in RX poll sample");
    static_assert(sizeof(PollSample) == 1568, "RX poll sample size");

    // Called only at an IP generation boundary, before worker admission.
    // Storage lives as long as the queues, including failed start/rollback.
    void begin_poll_counts() {
        eth_queues.rx_poll_managed = eth_system_owned && system_controller && eth_rx_prepare_mode == 2;
        const bool enabled = eth_queues.lro_software && eth_queues.rx_count == 8 && eth_queues.rx_workers == 8;
        for (unsigned i = 0; i < eth_queues.rx_count; ++i) {
            auto &rx = eth_queues.rx[i];
            rx.lro_counters = nullptr;
            if (enabled) {
                poll_live[i].counts = LroCounts{};
                rx.lro_counters = &poll_live[i].counts;
            }
        }
    }
    uint32_t arm_health_gen = 0;
    bool arm_healthy = false;
    // Callbacks attributed to each MSI-X source, so a second vector can be
    // shown to fire rather than inferred from traffic.
    uint64_t irq_vector0 = 0, irq_vector1 = 0;
    // Software-LRO TX wake evidence: requested from output, workloop runs,
    // runs that posted/retired something, and runs that still lost the lock.
    uint64_t tx_kick_requested = 0, tx_kick_runs = 0, tx_kick_progress = 0, tx_kick_deferred = 0;
    // Firmware sampler results. The thread writes them under control_; the
    // workloop applies and publishes them, so no BSD or core call runs there.
    // Sampling evidence: skipped rounds and the longest sampler round.
    uint64_t sample_skips = 0, sample_max_ns = 0, sample_over_1ms = 0;
    // A preparation failure leaves the same ring head unretired and retries
    // that borrowed view under control_ for up to eight attempts. No pointer
    // is retained across a lock release. Submitted lists are never retried.
    bool rx_pending = false;
    unsigned rx_pending_attempts = 0, rx_retry_drops = 0;
    uint8_t rx_pending_worker = 0;
    uint32_t rx_last_stop_dropped = 0;
    bool rx_generation_stopped = false;
    bool rx_fault_published = false, tx_fault_published = false;
    // Odd while a receive-counter publication is in progress, even when the
    // set is complete. Readers use it to reject a mixed snapshot.
    uint32_t rx_sample_gen = 0;
    // Bumped whenever the active layout or queue backing changes. A sample
    // captured against an older generation is dropped rather than resurrecting
    // stale Active/counters after off or a recreate.
    uint32_t eth_layout_gen = 0;
    // Snapshot storage lives with the driver, not on the kernel stack. RX and
    // TX per-lane values are captured under control_ and published as one
    // generation, including the zeroing of lanes a shrink removed.
    struct RxSample {
        uint32_t packets, completions, interrupts, drops, errors;
        uint32_t malformed, short_frames, long_frames, foreign;
        uint32_t queued, csum_ipv4, csum_ipv6, frag_seen, frag_claimed;
        uint32_t lro_aggregates, lro_segments, lro_rejected;
        uint32_t lro_last_seq, lro_last_bytes, lro_last_segments, lro_last_psh;
        uint64_t bytes, lro_bytes;
        uint32_t slots, credits, rqn, uar;
    };
    RxSample rx_sample[cx5_native::Hca::EthernetQueues::ethernet_rx_queues_max]{};
    // Compressed-completion totals from the same control_-held sample:
    // blocks, packets expanded from blocks, blocks refused.
    uint32_t cqe_sample[3]{};
    uint64_t vlan_sample = 0;
    unsigned rx_sample_count = 0, rx_published = 0;
    using TxSample = cx5_native::AppleProvider::EthernetTxLane;
    TxSample tx_sample[cx5_native::Hca::EthernetQueues::ethernet_tx_queues_max]{};
    unsigned tx_sample_count = 0, tx_published = 0;
    // One coalesced workloop continuation after a missed lifecycle try-lock,
    // a full staging ring, or a wave that reached the pass budget. The counter
    // bounds consecutive 1 ms retries so lock contention cannot spin the
    // workloop; the watchdog resumes the normal cadence afterwards.
    bool service_continue = false;
    bool service_productive = false;
    unsigned service_continuations = 0;
    bool pcie_counters_refused = false;
    // Interface counters kept level with the wire (wire_credit.hpp).
    bool wire_credit_enabled = false, wire_counters_refused = false;
    // Link aggregation (docs/link-aggregation.md). The card's entry and this
    // function's place in it are written under the shared lock only.
    cx5::LagCaps lag_caps{};
    LagCard *lag_card = nullptr;
    uint8_t lag_function = 0;
    bool lag_allowed = false, lag_link = false;
    uint32_t lag_shown = ~uint32_t(0);
    // The RDMA device's part in the aggregate (cx5::LagRole): what the last
    // review asked for and what the publisher has made of it, the bond the
    // pair's addresses come from, and what those addresses last were.
    uint8_t lag_role_wanted = 0, lag_role = 0;
    char lag_source[IFNAMSIZ]{};
    uint64_t lag_addresses = 0;
    uint32_t lag_role_shown = ~uint32_t(0);
    // The second function's RDMA device while its port is in an aggregate:
    // taken away from the system, as Linux takes it, or, where the system
    // would not let it go or it could not be made again, why not.
    bool lag_removed = false, lag_remove_failed = false, lag_return_failed = false, lag_renewed = false;
    uint8_t lag_return_tries = 0;
    // The port's link as firmware last announced it (1 down, 2 up), from the
    // completion interrupt to the next review.
    uint8_t lag_event = 0;
    // What the system last asked of promiscuous receive, and what was done
    // about it; the publisher brings the second to the first.
    bool promiscuous_request = false, promiscuous_applied = false, promiscuous_refused = false;
    uint64_t address_changes = 0;
    cx5::WireCredit wire_credit;
    cx5::WireTotals wire_credited{};
    uint64_t wire_credit_rounds = 0;
    // Worker lifecycle/ticket engine. Index 0 is the parent workloop.
    struct RxWorkerState {
        IOWorkLoop *loop = nullptr;
        IOInterruptEventSource *source = nullptr;
        IOLock *lock = nullptr;
        bool ticket = false;
        uint64_t tid = 0, cqes = 0, helper_cqes = 0, takeover_cqes = 0;
        // Written only by this worker during its ticket, folded by the parent
        // after the existing lock-join so no shared counter races.
        struct RxPrepareTiming {
            uint64_t ns = 0, units = 0, bytes = 0, failures = 0, discards = 0;
        };
        RxPrepareTiming prep_helper, prep_takeover;
        // Worker-side delivery. Written only inside this worker's ticket (or
        // by the parent for shard 0 and takeovers), folded after the join.
        struct RxWorkerDelivery {
            uint64_t lists = 0, units = 0, bytes = 0, failures = 0, submit_failures = 0;
            bool terminal = false;
        };
        RxWorkerDelivery deliver;
    };
    RxWorkerState rx_worker[cx5_native::Hca::EthernetQueues::ethernet_rx_workers_max];
    unsigned rx_worker_count = 0;
    // Serializes prepare_rx/submit_rx among the workers of one wave. The
    // parent's own delivery runs only with every ticket joined.
    IOLock *rx_deliver_lock = nullptr;
    bool rx_worker_stop = false;
    bool rx_parent_polling = false;
    uint64_t rx_poll_overlaps = 0;
    unsigned rx_delivery_shard = 0;
    struct RxWorkerSample {
        uint64_t tid, cqes, helper_cqes, takeover_cqes;
    };
    RxWorkerSample rx_worker_sample[cx5_native::Hca::EthernetQueues::ethernet_rx_workers_max]{};
    unsigned rx_worker_active_sample = 0;
    uint64_t rx_poll_overlaps_sample = 0;
    // Experimental RX preparation timing. Mode 0 is the default and takes no
    // clock reads; mode 1 times the serial path; modes 2/3 speculatively stage
    // the multiworker shard prefix (2 without clocks, 3 with). The live
    // counters and the published sample are separate so one control_ capture
    // yields one coherent generation, exactly like the worker tables.
    struct RxPrepareStats {
        unsigned mode = 0;
        uint64_t parent_dispatch_ns = 0, parent_poll_ns = 0, join_ns = 0;
        uint64_t copy_ns = 0, delivery_ns = 0, submit_ns = 0;
        uint64_t copy_units = 0, copy_bytes = 0, copy_failures = 0;
        uint64_t submit_lists = 0, submit_units = 0, submit_failures = 0;
        uint64_t worker_submit_units = 0;
        uint64_t prepared_units = 0, prepared_bytes = 0, failures = 0;
        uint64_t helper_copy_ns = 0, helper_copy_units = 0, helper_copy_bytes = 0;
        uint64_t helper_copy_failures = 0;
        uint64_t takeover_copy_ns = 0, takeover_copy_units = 0;
        uint64_t takeover_copy_bytes = 0, takeover_copy_failures = 0;
        // Captured from the lifetime total under the same first control_
        // hold as every other published field.
        uint64_t cache_discards = 0;
    };
    unsigned eth_rx_prepare_mode = 0;
    RxPrepareStats rx_prepare;
    RxPrepareStats rx_prepare_sample;
    // Bounded speculative preparation. Worker w owns the contiguous slice
    // [w*quota, (w+1)*quota); quota is 64/workers, so the whole array never
    // holds more than 64 speculative results, failures included.
    struct RxPreparedEntry {
        cx5_native::RdmaNetwork::RxCopy copy;
        uint64_t token = 0;
        uint8_t state = 0;  // 0 empty, 1 copied, 2 failed copy
        uint8_t source = 0; // 0 parent, 1 helper, 2 takeover
    };
    RxPreparedEntry rx_prepared[cx5::ethernet_rx_ready_slots];
    unsigned rx_prepare_quota = 0;
    unsigned rx_prepare_workers = 0;
    // Cumulative across layouts on purpose: a stop purge happens before the
    // zeroed generation is published, so a per-generation store would lose it.
    uint64_t rx_prepare_cache_discards = 0;
    // Parent-set for one ticket wave. Helpers never scan another shard's RQ
    // fault flags; a preexisting fault, admin-down path or pending head
    // suppresses new speculation before any helper is signalled.
    bool rx_prepare_spec_allowed = false;
    // Timing stays compiled out of shipped builds: the selector is refused
    // there, so every guarded branch folds to false and reads no clock.
    static constexpr bool rx_prepare_timing_enabled() { return true; }
    // Modes 1 and 3 are the clocked modes; 0 and 2 must not read the clock.
    bool rx_prepare_timed() const {
        return rx_prepare_timing_enabled() && (eth_rx_prepare_mode == 1 || eth_rx_prepare_mode == 3);
    }
    bool rx_prepare_parallel() const {
        return eth_rx_prepare_mode >= 2 && rx_prepare_quota != 0 && rx_prepare_workers > 1;
    }
};
static uint64_t uptime_nanoseconds() {
    uint64_t absolute = 0, nanoseconds = 0;
    clock_get_uptime(&absolute);
    absolutetime_to_nanoseconds(absolute, &nanoseconds);
    return nanoseconds;
}
void RealMLX5CX5Native::close_scope() {
    __atomic_fetch_or(&scope_state_, scope_closed, __ATOMIC_ACQ_REL);
}
bool RealMLX5CX5Native::drain_scope() {
    close_scope();
    if (state_) state_->mtu_gate.close();
    auto *controller = state_ ? state_->system_controller : nullptr;
    if (controller) controller->revoke();
    auto idle = [&]() {
        return !(__atomic_load_n(&scope_state_, __ATOMIC_ACQUIRE) & scope_busy) &&
               (!state_ || (!state_->mtu_gate.pending() && !state_->mtu_gate.publisherBusy())) &&
               (!controller || controller->drainCallbacks(0));
    };
    // Never hold command, lifecycle or workloop locks while a paired user
    // finishes. Closing is irreversible; the other owner cannot reacquire.
    for (unsigned i = 0; i < 2000; ++i) {
        if (idle()) return true;
        IOSleep(1);
    }
    return idle();
}

// The pair is local to a single synchronous change. No cross-boot or
// cross-attachment cache, and no global list of weak pointers to drivers.
// An IOService retain protects the owner, not the owner's separate State.
// Each owner therefore has a one-shot start latch and a separate busy bit
// that prevents cleanup from releasing the transport while the pair exists.
class RealMLX5CX5Native::MtuPair {
    using Identity = cx5_native::managed_scope::PciFunctionIdentity;
    using Epoch = cx5_native::managed_scope::AttachmentEpoch;
    using Sharing = cx5_native::managed_scope::PciSharingEvidence;
    using Observation = cx5_native::managed_scope::ScopeAcquisitionOutput;
    using Transcript = cx5_native::managed_scope::PciTranscript;
    using Guard = cx5_native::AppleProvider::MtuGuard;
    struct Member {
        IOPCIDevice *pci = nullptr;
        RealMLX5CX5Native *owner = nullptr;
        Identity location{};
        Epoch epoch{};
        uint64_t round = 0;
        Sharing sharing{};
        Transcript pci_history{};
        Observation previous{}, observation{};
        cx5_native::managed_scope::ScopeDiagnostic diagnostic{};
        cx5_native::managed_scope::ScopeReport report{};
        bool pinned = false;
    };
    Member members_[2]{};
    IOService *bridge_ = nullptr, *upstream_ = nullptr;
    RealMLX5CX5Native *selected_ = nullptr;
    cx5_native::RealMLX5EthernetInterface *port_ = nullptr;
    bool live_ = false;
    bool qualified_ = false;
    Transcript scratch_{};

    static bool pin(Member &m) {
        uint32_t idle = scope_ready;
        if (!__atomic_compare_exchange_n(&m.owner->scope_state_, &idle, scope_ready | scope_busy, false,
                                         __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return false;
        m.pinned = true;
        if (!m.owner->state_ || m.owner->scope_round_ == UINT64_MAX) return false;
        // Rendezvous with a registry operation that entered before the CAS.
        // Never carry control_ into the other function.
        auto *lock = m.owner->control_;
        if (!lock || !IOLockTryLock(lock)) return false;
        const bool usable = !m.owner->tearing_down_ && !m.owner->stopping_;
        IOLockUnlock(lock);
        if (!usable) return false;
        m.round = ++m.owner->scope_round_;
        return true;
    }
    void release() {
        live_ = false;
        qualified_ = false;
        for (auto &m : members_) {
            if (m.pinned) __atomic_fetch_and(&m.owner->scope_state_, ~scope_busy, __ATOMIC_RELEASE);
            if (m.owner) m.owner->release();
            if (m.pci) m.pci->release();
            m = {};
        }
        if (upstream_) upstream_->release();
        if (bridge_) bridge_->release();
        bridge_ = upstream_ = nullptr;
    }
    bool siblings(bool discover) {
        auto *it = bridge_->getChildIterator(gIOServicePlane);
        if (!it) return false;
        unsigned mask = 0;
        bool ok = true;
        while (auto *entry = it->getNextObject()) {
            auto *pci = OSDynamicCast(IOPCIDevice, entry);
            const unsigned fn = pci ? pci->getFunctionNumber() : 2;
            if (fn >= 2 || (mask & (1u << fn)) || pci->isInactive() || !pci->isParent(bridge_, gIOServicePlane, true)) {
                ok = false;
                break;
            }
            auto &m = members_[fn];
            if (discover) {
                auto *child = pci->copyChildEntry(gIOServicePlane);
                m.owner = OSDynamicCast(RealMLX5CX5Native, child);
                if (!m.owner) {
                    if (child) child->release();
                    ok = false;
                    break;
                }
                pci->retain();
                m.pci = pci;
                m.location = {bridge_->getRegistryEntryID(),
                              upstream_->getRegistryEntryID(),
                              pci->getBusNumber(),
                              pci->getDeviceNumber(),
                              uint8_t(fn),
                              0x15b3,
                              pci->configRead16(2)};
                // An in-memory session is bound to this common upstream
                // service and each driver's boot-local registry identity.
                m.epoch = {m.location.parent_upstream_id, m.owner->getRegistryEntryID()};
            }
            if (m.pci != pci || !pci->isChild(m.owner, gIOServicePlane, true) ||
                !m.owner->isParent(pci, gIOServicePlane, true) || m.owner->isInactive() || !pci->isOpen(m.owner) ||
                pci->getBusNumber() != m.location.bus || pci->getDeviceNumber() != m.location.device) {
                ok = false;
                break;
            }
            mask |= 1u << fn;
        }
        ok = ok && mask == 3 && it->isValid();
        it->release();
        return ok;
    }
    static bool endpoint(IOPCIDevice *pci) {
        // Any card of the list, whoever's board it is on, as an Ethernet
        // controller (a card set to InfiniBand has another class).
        if (!cx5::pci_identity_supported(pci->configRead32(0)) || (pci->configRead32(8) >> 8) != 0x020000u ||
            (pci->configRead8(0x0e) & 0x7f) != 0)
            return false;
        UInt8 offset = 0;
        const UInt32 pcie = pci->findPCICapability(0x10, &offset);
        // PCIe v2 endpoint, of whatever width the card has.
        return (pcie & 0x00ff00ffu) == 0x00020010u && offset >= 0x40 && offset <= 0xf0 && !(offset & 3);
    }
    bool binding(const Member &m, const uint8_t selected_mac[6]) const {
        using namespace cx5_native::managed_scope;
        auto *driver = m.owner;
        // Both functions own an Ethernet service. Either can start a
        // change; the other is a live, unchanged witness.
        if (!m.pinned || !m.round || m.round != driver->scope_round_ ||
            __atomic_load_n(&driver->scope_state_, __ATOMIC_ACQUIRE) != (scope_ready | scope_busy) ||
            !valid_epoch(m.epoch) || !valid_location(m.location) ||
            driver->getRegistryEntryID() != m.epoch.attachment_epoch || driver->stopping_ || driver->isInactive() ||
            m.pci->isInactive() || !driver->state_)
            return false;
        auto &s = *driver->state_;
        if (!s.hca.transport.ready() || !s.hca.transport.initialized || !s.verbs.device() || !s.eth_system_owned ||
            !valid_mac(s.hca.permanent_mac) ||
            bytes_equal(selected_mac, s.hca.permanent_mac, 6) != (driver == selected_))
            return false;
        return endpoint(m.pci);
    }
    bool topology() {
        if (!bridge_ || !upstream_ || bridge_->isInactive() || upstream_->isInactive() ||
            !bridge_->isParent(upstream_, gIOServicePlane, true) || !siblings(false))
            return false;
        if (selected_ != members_[0].owner && selected_ != members_[1].owner) return false;
        // The card's own addresses tell the two functions apart; the ones in
        // use are the same on both while the ports are members of one bond.
        const auto *mac = selected_->state_->hca.permanent_mac;
        for (unsigned i = 0; i < 2; ++i) {
            const auto &m = members_[i];
            if (!binding(m, mac) || m.location.parent_id != bridge_->getRegistryEntryID() ||
                m.location.parent_upstream_id != upstream_->getRegistryEntryID())
                return false;
        }
        // Both busy bits stay pinned until destruction. The close bits only
        // advance. Recheck after BOTH slow endpoint reads: a close of PF0
        // while PF1 was sampled cannot produce positive evidence.
        return ownersCurrent();
    }
    bool ownersCurrent() const {
        if (bridge_->isInactive() || upstream_->isInactive()) return false;
        for (const auto &m : members_)
            if (!m.pinned || m.owner->isInactive() || m.pci->isInactive() || m.owner->scope_round_ != m.round ||
                __atomic_load_n(&m.owner->scope_state_, __ATOMIC_ACQUIRE) != (scope_ready | scope_busy))
                return false;
        return true;
    }
    static IOService *parentOf(IORegistryEntry *entry) {
        if (!entry) return nullptr;
        auto *object = entry->copyParentEntry(gIOServicePlane);
        auto *parent = OSDynamicCast(IOService, object);
        if (object && !parent) object->release();
        return parent;
    }
    bool discover() {
        auto *parent = selected_->copyParentEntry(gIOServicePlane);
        auto *pci = OSDynamicCast(IOPCIDevice, parent);
        if (pci) bridge_ = parentOf(pci);
        if (parent) parent->release();
        if (!bridge_ || !bridge_->metaCast("IOPCIBridge")) return false;
        upstream_ = parentOf(bridge_);
        if (!OSDynamicCast(IOPCIDevice, upstream_) || !siblings(true)) return false;
        const auto &a = members_[0];
        const auto &b = members_[1];
        if (a.owner == b.owner || a.pci == b.pci || (selected_ != a.owner && selected_ != b.owner) ||
            a.location.bus != b.location.bus || a.location.device != b.location.device ||
            a.epoch.attachment_epoch == b.epoch.attachment_epoch)
            return false;
        // Acquisition never sleeps waiting for an owner and never holds a
        // command lock while entering the sibling driver.
        return pin(members_[0]) && pin(members_[1]) && topology();
    }

public:
    MtuPair() = default;
    MtuPair(const MtuPair &) = delete;
    MtuPair &operator=(const MtuPair &) = delete;
    ~MtuPair() { release(); }
    bool acquire(RealMLX5CX5Native &selected, cx5_native::RealMLX5EthernetInterface *port) {
        if (selected_) return false;
        selected_ = &selected;
        port_ = port;
        // A saved override can arrive before the sibling finishes start().
        // Drop every pin and retain before each bounded retry.
        // The sibling can hold both pins for its own complete change. The
        // pin is a compare-and-swap that never waits, so two callers cannot
        // deadlock: the loser releases everything and retries here.
        const unsigned tries = 2000;
        for (unsigned n = 0; n < tries && selected.state_->mtu_gate.active(); ++n) {
            if (port_->mtuFenced() || selected.stopping_ || selected.isInactive()) break;
            if (discover()) {
                live_ = true;
                return true;
            }
            release();
            IOSleep(10);
        }
        return false;
    }
    // All non-atomic fields read here are either immutable under the owner
    // pins or private to this single synchronous caller.
    bool pinned() const {
        if (!live_ || port_->mtuFenced() || selected_->state_->system_controller->callbacksClosed() ||
            !selected_->state_->mtu_gate.active())
            return false;
        for (const auto &m : members_)
            if (!m.pinned || m.owner->scope_round_ != m.round ||
                __atomic_load_n(&m.owner->scope_state_, __ATOMIC_ACQUIRE) != (scope_ready | scope_busy) ||
                m.owner->state_->hca.transport.quarantined || !m.owner->state_->hca.transport.initialized)
                return false;
        return true;
    }
    Guard guard() const {
        return {this, [](const void *context) {
                    auto *pair = static_cast<const MtuPair *>(context);
                    return pair->qualified_ && pair->pinned();
                }};
    }
    bool current() const { return qualified_ && ownersCurrent() && pinned(); }

private:
    // Walk the function's PCI extended capabilities once. The first walk is
    // recorded; every later one must find exactly the same, or the pair is
    // not qualified for an MTU change (the reason goes to the registry).
    bool pciStable(Member &m) {
        using namespace cx5_native::managed_scope;
        auto read = [&](uint16_t offset, uint32_t &word) {
            if (offset < 0x100 || offset > 0xffc || (offset & 3) || m.pci->isInactive()) return false;
            word = m.pci->extendedConfigRead32(offset);
            // The qualified endpoint always has AER first. An all-zero
            // header cannot distinguish unavailable space from absence.
            return word != UINT32_MAX && (offset != 0x100 || (word & 0xffffu) == 1u);
        };
        Sharing evidence{};
        const auto error = walk_pci_once(read, 4096, evidence, scratch_);
        if (error != ScopeError::none || !scratch_.count || !evidence.capability_count || !pci_sharing_safe(evidence)) {
            selected_->setProperty("RealMLX5MtuScopePF", m.location.function, 32);
            selected_->setProperty("RealMLX5MtuScopeError", uint32_t(error), 32);
            const auto last = scratch_.count ? scratch_.records[scratch_.count - 1] : PciReadRecord{};
            selected_->setProperty("RealMLX5MtuScopePciOffset", last.offset, 32);
            selected_->setProperty("RealMLX5MtuScopePciWord", last.value, 32);
            selected_->setProperty("RealMLX5MtuScope", "pci-refused");
            return false;
        }
        if (!m.pci_history.count) {
            m.pci_history = scratch_;
            m.sharing = evidence;
            return true;
        }
        if (!same_sharing(evidence, m.sharing) || scratch_.count != m.pci_history.count) return false;
        for (unsigned i = 0; i < scratch_.count; ++i)
            if (scratch_.records[i].offset != m.pci_history.records[i].offset ||
                scratch_.records[i].value != m.pci_history.records[i].value)
                return false;
        return true;
    }
    void describe(const Member &m) {
        using R = cx5_native::managed_scope::ScopeReport;
        const auto &r = m.report;
        const auto &d = m.diagnostic;
        const auto &q = r.reads;
        // Status codes follow PMLP/MMHI/MPIR/MPEIN/PPCR order. An absent
        // register is distinct from a successful read with a zero value.
        auto status = [&](unsigned i) {
            return q[i].reg ? int(q[i].error) : -1;
        };
        char text[480];
        snprintf(text, sizeof text,
                 "cmd=%x reg=%x fw=%u syndrome=%x error=%u finished=%u "
                 "port=%u vhca=%u mtu=%u reads=%d/%d/%d/%d/%d "
                 "width=%u modules=%u,%u,%u,%u split_rx=%u tx=%x%x%x%x rx=%x%x%x%x "
                 "host=%u mask=%x pcie_port=%u sd=%u buses=%u group=%u pci=%u:%u "
                 "host_id=%u:%u type=%u pfs=%u vfs=%u bdf0=%x "
                 "planar=%u plane=%u planes=%u aggregate=%u asymmetric=%u",
                 d.command, d.reg, d.firmware, d.syndrome, unsigned(d.error), r.finished, r.native_port, r.vhca,
                 r.vport_mtu, status(R::pmlp), status(R::mmhi), status(R::mpir), status(R::mpein), status(R::ppcr),
                 r.width, r.module[0], r.module[1], r.module[2], r.module[3], r.separate_rx, r.tx[0], r.tx[1], r.tx[2],
                 r.tx[3], r.rx[0], r.rx[1], r.rx[2], r.rx[3], r.host, r.hosts, r.pcie_port, r.sdm, r.buses, r.group,
                 r.bus, r.device, r.host_id_supported, r.host_index, r.endpoint, r.pfs, r.vfs, r.bdf0, r.port_type,
                 r.plane, r.planes, r.aggregate, r.asymmetric);
        selected_->setProperty(m.location.function ? "RealMLX5MtuScopePF1Detail" : "RealMLX5MtuScopePF0Detail", text);
    }
    bool sample(uint16_t selected_frame) {
        using namespace cx5_native::managed_scope;
        if (!pinned() || !topology()) return false;
        for (auto &m : members_) {
            if (m.owner->scope_round_ == UINT64_MAX) return false;
            m.round = ++m.owner->scope_round_;
            m.observation = {};
            if (!pciStable(m) || !pciStable(m)) return false;
        }
        const BoardEvidence board = dedicated_candidate();
        const Guard lifetime{this, [](const void *p) { return static_cast<const MtuPair *>(p)->pinned(); }};
        const bool initial = !members_[0].previous.complete;
        const Member *failed = nullptr;
        for (auto &m : members_) {
            if (!ownersCurrent() || !pinned()) return false;
            State &own = *m.owner->state_;
            auto &diagnostic = m.diagnostic;
            diagnostic = {};
            const ScopeAcquisitionInput in{true,
                                           m.owner,
                                           m.epoch,
                                           m.round,
                                           m.location,
                                           m.sharing,
                                           board,
                                           &diagnostic,
                                           initial ? &m.report : nullptr,
                                           lifetime.context,
                                           lifetime.admitted};
            // The selected vport may be partially programmed at rollback.
            // Its exact value is required again for final verification.
            const uint16_t expected = m.owner == selected_ ? selected_frame : own.hca.vport_frame_mtu;
            if (!own.verbs.capture_scope(own.hca, in, m.observation, lifetime)) {
                if (diagnostic.error == ScopeError::none) diagnostic.error = ScopeError::pair_incomplete;
            } else if (!corroborated(in, m.observation, own.hca.permanent_mac)) {
                diagnostic.error =
                    m.observation.ppcr.asymmetry_enable ? ScopeError::ppcr_invalid : ScopeError::pair_incomplete;
            } else if (m.previous.complete && !same_topology(m.previous, m.observation)) {
                diagnostic.error = ScopeError::topology_changed;
            } else if ((!expected && m.owner != selected_) ||
                       (expected && m.observation.observation.vport.mtu != expected)) {
                diagnostic.error = ScopeError::vport_mtu_mismatch;
            }
            if (diagnostic.error != ScopeError::none) {
                if (!failed) failed = &m;
                if (!initial || !m.report.finished || !pinned()) break;
            }
        }
        // No provider lock is held here. The report cannot qualify either
        // function. A failed first inspection can never reach reservation.
        if (initial)
            for (const auto &m : members_)
                describe(m);
        if (failed) {
            const auto &diagnostic = failed->diagnostic;
            selected_->setProperty("RealMLX5MtuScopePF", failed->location.function, 32);
            selected_->setProperty("RealMLX5MtuScopeCommand", diagnostic.command, 32);
            selected_->setProperty("RealMLX5MtuScopeRegister", diagnostic.reg, 32);
            selected_->setProperty("RealMLX5MtuScopeFirmware", diagnostic.firmware, 32);
            selected_->setProperty("RealMLX5MtuScopeSyndrome", diagnostic.syndrome, 32);
            selected_->setProperty("RealMLX5MtuScopeError", uint32_t(diagnostic.error), 32);
            selected_->setProperty("RealMLX5MtuScope", "query-refused");
            return false;
        }
        for (auto &m : members_)
            if (!pciStable(m)) return false;
        const auto &a = members_[0], &b = members_[1];
        PairedScopeEvidence pair{};
        const auto error = pair_scope_observations(a.observation.observation, a.epoch, b.observation.observation,
                                                   b.epoch, board, pair);
        if (error != ScopeError::none || !pair.complete || !common_host(a.observation, b.observation)) {
            const auto reason = error != ScopeError::none
                                    ? error
                                    : (pair.complete ? ScopeError::host_unverified : ScopeError::pair_incomplete);
            selected_->setProperty("RealMLX5MtuScopeError", uint32_t(reason), 32);
            selected_->setProperty("RealMLX5MtuScope", "pair-refused");
            return false;
        }
        if (!topology() || !pinned()) return false;
        for (auto &m : members_)
            m.previous = m.observation;
        return true;
    }

public:
    bool refresh(uint16_t selected_frame) {
        qualified_ = false;
        if (!live_ || !sample(selected_frame)) {
            // A failed refresh invalidates both results, even for rollback.
            live_ = false;
            return false;
        }
        qualified_ = true;
        return current();
    }
};

SInt32 cx5_native::RealMLX5EthernetController::changeMtu(RealMLX5EthernetInterface *port, ifnet_t original,
                                                         int requested) {
    // This method is entered before the inherited gated Ethernet handler.
    // Neither a gate owner nor a workloop can synchronously join itself.
    if (requested < 1280 || requested > int(mtu_)) return EINVAL;
    if (!pinCallback()) return ENXIO;
    auto finish = [&](SInt32 status) {
        unpinCallback();
        return status;
    };
    if (!owner_ || !workloop_ || !original || !port || port != interface_ || workloop_->inGate() ||
        workloop_->onThread())
        return finish(EBUSY);
    // DLIL can make its ifnet visible just before attachToDataLinkLayer
    // records the reference. Only wait for the caller's actual attachment.
    ifnet_t pin = nullptr;
    for (unsigned i = 0; i < 250 && port->mtuAvailable() && !isInactive(); ++i) {
        pin = port->copyAttachmentReference();
        if (pin || port->getIfnet() != original) break;
        IOSleep(1);
    }
    if (!pin) return finish(ENXIO);
    const SInt32 status = pin == original && availableForMtu(port, pin)
                              ? owner_->system_mtu(this, port, pin, uint16_t(requested))
                              : ENXIO;
    ifnet_release(pin);
    return finish(status);
}

// The two controller methods that reach into the owner, kept here with
// changeMtu because the owner is complete only in this file.
SInt32 cx5_native::RealMLX5EthernetController::changeSpeed(uint32_t offer) {
    if (owner_ && !callbacksClosed() && workloop_ && !workloop_->inGate() && !workloop_->onThread())
        return owner_->system_speed(this, offer);
    return ENXIO;
}
SInt32 cx5_native::RealMLX5EthernetController::changeAddress(const uint8_t mac[6]) {
    if (!pinCallback()) return ENXIO;
    SInt32 status = ENXIO;
    if (owner_ && !callbacksClosed() && workloop_ && !workloop_->inGate() && !workloop_->onThread())
        status = owner_->system_address(this, mac);
    if (!status) memcpy(mac_, mac, 6);
    unpinCallback();
    return status;
}
IOReturn cx5_native::RealMLX5EthernetController::setPromiscuousMode(bool active) {
    // Recorded here, like a multicast list, and put into the port's table by
    // the publisher within its next round; RealMLX5Promiscuous in the
    // registry says what became of it.
    // Turning it off needs nothing of a port that is going away.
    if (!pinCallback()) return active ? kIOReturnOffline : kIOReturnSuccess;
    const bool ok = !callbacksClosed() && owner_;
    if (ok) owner_->system_promiscuous(active);
    unpinCallback();
    return ok || !active ? kIOReturnSuccess : kIOReturnOffline;
}

// The system asked for another MTU on this port's interface (ioctl thread).
// One change at a time, never from the workloop or the publisher; returns
// an errno, EBUSY when a change cannot be started now.
SInt32 RealMLX5CX5Native::system_mtu(cx5_native::RealMLX5EthernetController *controller,
                                     cx5_native::RealMLX5EthernetInterface *port, ifnet_t pin, uint16_t requested) {
    if (!state_ || !state_->eth_system_owned || state_->system_controller != controller || stopping_ || isInactive() ||
        !control_ || !workloop_)
        return ENXIO;
    auto &s = *state_;
    if (workloop_->onThread() || workloop_->inGate() ||
        __atomic_load_n(&s.publisher_thread, __ATOMIC_ACQUIRE) == current_thread())
        return EBUSY;
    if (!s.mtu_gate.request()) return s.mtu_gate.closed() ? ENXIO : EBUSY;
    auto finish = [&](SInt32 status) {
        s.mtu_gate.finish();
        return status;
    };
    // The publisher owns only first binding or an already-entered activation.
    // On timeout no target was handed off: this caller alone can issue writes.
    bool acquired = false;
    for (unsigned i = 0; i < 3000 && !s.mtu_gate.closed(); ++i) {
        if (s.mtu_gate.tryEnter()) {
            acquired = true;
            break;
        }
        if (!controller->availableForMtu(port, pin)) break;
        IOSleep(1);
    }
    if (!acquired) return finish(s.mtu_gate.closed() ? ENXIO : EBUSY);
    const uint16_t old = s.hca.ethernet_mtu;
    // The second function of an aggregate has no RDMA device while the
    // aggregate stands; its MTU changes with the bond's all the same.
    // Refused, a bond's MTU change took the first member, was refused by
    // the second ("Device not configured") and went back (seen 2026-12-24).
    if (!s.mtu_gate.active() || !s.system_ready || (!s.interface && !s.lag_removed) ||
        !controller->availableForMtu(port, pin) || !ifnet_index(pin) || port->getMaxTransferUnit() != old ||
        !s.network.managedMtuBinding(pin, old) || !profile_mtu_matches(s, false))
        return finish(ENXIO);
    if (requested == old) {
        // Do not interrupt active QPs, restart queues, or require a sibling
        // just to confirm a configuration that is already in effect.
        using Provider = cx5_native::AppleProvider;
        Provider::MtuLease unused{};
        if (s.verbs.reserve_mtu(pin, ifnet_index(pin), s.mtu_binding, old, requested, unused) !=
            Provider::MtuAdmission::unchanged)
            return finish(EBUSY);
        auto &caps = s.capabilities;
        const bool exact = caps.verifyCommittedMtu(pin, caps.attachmentEpoch(), caps.generation(), old, caps.revision(),
                                                   caps.lroOwned());
        return finish(exact && s.mtu_gate.active() && controller->availableForMtu(port, pin) ? 0 : EBUSY);
    }
    auto aggregate_hold = [&](bool on) {
        if (!lag_shared.lock) return;
        IOLockLock(lag_shared.lock);
        if (LagCard *card = s.lag_card) {
            if (on)
                ++card->mtu_changes;
            else if (card->mtu_changes)
                --card->mtu_changes;
        }
        IOLockUnlock(lag_shared.lock);
    };
    aggregate_hold(true);
    const SInt32 result = system_mtu_change(s, port, pin, old, requested);
    aggregate_hold(false);
    return finish(result);
}

// Exclusive owner of one restart. The caller holds the publisher reservation
// and the old provider lease. No packet worker, output continuation or registry
// control may inspect a ring between drain() and resume().
class RealMLX5CX5Native::MtuEngine {
    using Caps = cx5_native::ManagedCapabilities;
    using Hca = cx5_native::Hca;
    using Mode = Hca::EthernetQueues::Mode;
    using Stage = cx5::EthernetStage;
    using Profile = State::EtherProfile;
    RealMLX5CX5Native &d;
    State &s;
    cx5_native::RealMLX5EthernetController &controller;
    uint64_t intent = 0;
    bool was_running = false;
    bool fenced = false;
    bool stopped = false;

    bool flush_tx() {
        auto &q = s.eth_queues;
        // With output pins drained, the only remaining TX work is an
        // already-accepted FIFO unit or a posted WQE waiting for its CQE.
        for (unsigned pass = 0; pass < 250; ++pass) {
            if (!s.mtu_gate.active() || !s.verbs.ethernet_admitted() || q.tx_faulted()) return false;
            (void)s.verbs.ethernet_tx_service(q);
            bool idle = !s.verbs.ethernet_tx_pending(q);
            for (unsigned i = 0; i < q.tx_count; ++i) {
                const auto &lane = q.tx_at(i);
                idle = idle && lane.posted_head == lane.posted_tail && !lane.fault;
            }
            uint32_t packets = 0, bytes = 0;
            if (s.verbs.ethernet_try_take_confirmed(q, packets, bytes)) {
                if (packets) s.network.confirm_output(packets, bytes);
                if (idle && !q.tx_faulted()) return true;
            }
            IOSleep(1);
        }
        return false;
    }
    bool exact_ip(uint16_t mtu) const {
        const auto &q = s.eth_queues;
        if (!d.profile_exact(s) || !s.eth_probed || !s.verbs.ethernet_admitted() || !q.owned || !q.live ||
            q.mode != Mode::ip || !q.rx_live || !q.ip_used || q.ip_mtu != mtu || !q.rss || !q.tss || q.rx_count != 8 ||
            q.tx_count != 8 || q.rx_workers != 8 || s.rx_worker_count != 8 || !s.rx_prepare_quota || !q.lro ||
            !q.lro_general || !q.lro_software || q.lro_experimental || !q.lro_flow.empty() || !q.eq_live[0] ||
            !q.eq_live[1] || !d.interrupt_ || !d.interrupt2_ || !d.tx_kick_ || !d.arm_ready(s) ||
            !s.hca.ethernet_uar_partitioned() || !s.eth_steering.owned || !s.eth_steering.live ||
            !s.network.multicast_reconciled() || !s.network.lro_advertised() || !s.capabilities.lroOwned())
            return false;
        for (unsigned i = 0; i < 8; ++i)
            if (!q.tx_present(i) || !q.tx_at(i).live || !q.tx_at(i).sq.live || !q.rx[i].rq.live || q.rx[i].state != 1)
                return false;
        return !q.rx_faulted() && !q.tx_faulted();
    }

public:
    MtuEngine(RealMLX5CX5Native &driver, State &state)
        : d(driver), s(state), controller(*s.system_controller), intent(controller.adminState()) {}

    bool fencePackets() {
        controller.packets.fence();
        fenced = true;
        for (unsigned i = 0; i < 1000; ++i) {
            if (s.mtu_gate.closed() || controller.callbacksClosed()) return false;
            if (controller.packets.drained() && !__atomic_load_n(&d.tx_kick_pending_, __ATOMIC_ACQUIRE)) return true;
            IOSleep(1);
        }
        return false;
    }
    bool drain(uint16_t old) {
        if (!fencePackets() || !s.mtu_gate.active() || s.eth_ip_gen > UINT32_MAX - 2 ||
            s.capabilities.generation() > UINT64_MAX - 3 || s.capabilities.revision() > UINT64_MAX - 8 ||
            s.system_activation_busy || s.lro_withdraw_failed || s.network.lro_raw_faulted() ||
            s.capabilities.faulted())
            return false;
        if (s.eth_stage == Stage::off) return d.profile_pristine(s) && retired() && d.profile_cold_path(s);
        if (s.eth_stage != Stage::ip || s.eth_profile != Profile::active || !exact_ip(old) || !d.interrupt_mode_ ||
            !s.network.managedActiveMask(0, 0, old) || !flush_tx())
            return false;
        was_running = (intent & 3) == 3 && controller.adminState() == intent && !controller.downPending() &&
                      s.system_enabled && s.system_admin_up && s.network.data_path() && s.network.attached_admin_up();
        return true;
    }
    void cancel() {
        // The publisher also uses this after a fenced activation.
        if (fenced && !s.mtu_gate.closed() && !__atomic_load_n(&s.system_raw_stop, __ATOMIC_ACQUIRE))
            controller.packets.reopen();
        fenced = false;
    }
    bool running() const { return was_running; }
    bool wants_ip() const {
        return was_running && s.mtu_gate.active() && !controller.downPending() &&
               controller.adminState() == (intent & ~uint64_t(2));
    }
    bool retired() const {
        const auto &q = s.eth_queues;
        return fenced && controller.packets.drained() && !s.network.data_path() && !s.verbs.ethernet_admitted() &&
               !q.live && !q.owned && !q.rx_live && !q.rx_count && !q.tx_count && q.mode == Mode::off &&
               !q.eq_live[0] && !q.eq_live[1] && !s.eth_steering.owned && !s.eth_steering.live && !s.rx_worker_count &&
               !s.network.managed_multicast_status().generation &&
               !__atomic_load_n(&d.tx_kick_armed_, __ATOMIC_ACQUIRE);
    }
    bool retire(const Caps::MtuTicket *prepared) {
        // Where a retirement stopped, and the last command firmware
        // refused by then: a fenced port says nothing else afterwards.
        auto step = [&](unsigned at) {
            d.setProperty("RealMLX5RetireStep", at, 32);
            d.setProperty("RealMLX5RetireRefusedCommand", s.hca.last_refused, 32);
            d.setProperty("RealMLX5RetireRefusedSyndrome", s.hca.last_refused_syndrome, 32);
            d.setProperty("RealMLX5RetireLastOpcode", s.hca.transport.last.opcode, 32);
            d.setProperty("RealMLX5RetireLastStatus", s.hca.transport.last.firmware_status, 32);
            return false;
        };
        if (!fenced || !controller.packets.drained()) return step(1);
        if (!stopped) {
            stopped = true;
            controller.closeTx();
            s.network.data_path(false);
            s.system_enabled = false;
            s.profile_active_sample = 0;
            d.publish_system_path(false, s.mtu_gate.active() ? "changing-mtu" : "retiring");
            if (s.mtu_gate.active()) d.setProperty("RealMLX5MtuState", "changing");
            if (s.mtu_gate.active()) d.setProperty("RealMLX5PortActive", false);
        }
        d.ensure_tx_kick(false);
        d.interrupt_mode_ = false;
        if (d.interrupt_) d.interrupt_->disable();
        if (d.interrupt2_) d.interrupt2_->disable();
        d.teardown_rx_worker_loops();
        d.discard_pending_frame(s);
        auto &q = s.eth_queues;
        if (q.mode == Mode::ip) {
            if (!s.verbs.ethernet_ip_stop(q)) return step(2);
            d.capture_stop_drops(s);
        }
        if (q.mode != Mode::off || s.hca.transport.quarantined) return step(3);
        const uint64_t generation = s.network.managed_multicast_status().generation;
        if (s.eth_steering.owned && !s.verbs.ethernet_unsteer(s.eth_steering)) return step(4);
        if (generation && !s.network.managed_retire(generation)) return step(5);
        if (prepared) {
            if (!s.capabilities.abortPreparedMtu(*prepared)) return step(6);
        } else if (s.capabilities.lroOwned() && !s.network.set_lro(false)) {
            s.lro_withdraw_failed = true;
            return step(7);
        }
        if (s.network.lro_advertised() || s.capabilities.lroOwned() || s.capabilities.faulted() ||
            s.hca.transport.quarantined)
            return step(8);
        if (q.owned && !s.verbs.ethernet_destroy(q)) return step(9);
        s.verbs.ethernet_reset_confirmed();
        s.seen_tx_done_packets = s.seen_tx_done_bytes = 0;
        s.eth_stage = Stage::off;
        s.arm_healthy = false;
        d.publish_queue_layout();
        d.setProperty("RealMLX5EthSteering", "removed");
        d.setProperty("RealMLX5EthLroAdvertised", false);
        d.setProperty("RealMLX5EthernetStage", "off");
        return retired();
    }
    bool renew() {
        const uint64_t generation = s.capabilities.generation();
        return retired() && generation && generation != UINT64_MAX && s.network.managedRenew(generation + 1);
    }
    bool build(uint16_t bytes, bool running, const Caps::MtuTicket *prepared) {
        if (!retired() || s.hca.transport.quarantined || !s.mtu_gate.active()) return false;
        auto &q = s.eth_queues;
        if (running) {
            if (!wants_ip() || !d.profile_exact(s) || !d.interrupt_ || !d.interrupt2_ || !d.tx_kick_ ||
                !s.hca.ethernet_uar_partitioned())
                return false;
            Hca::EthernetCaps caps{};
            cx5_command_result result{};
            if (!s.verbs.probe_ethernet(caps, result) || !caps.nic_flow_table || caps.log_max_rqt_size < 3)
                return false;
            s.eth_caps = caps;
            s.eth_probed = true;
            s.verbs.ethernet_set_vectors(0, 1);
            if (!s.verbs.ethernet_create(q, s.eth_rss, s.eth_tss, s.eth_lro, s.eth_lro_flow,
                                         s.network.lro_delivery_available(), s.eth_lro_general, s.eth_lro_software,
                                         s.eth_rss_queues, s.eth_tss_queues, s.eth_rx_workers))
                return false;
        }
        // A prepared target always uses the old actual BSD MTU until commit.
        // Only an old-engine restoration uses the ordinary grant operation.
        if (prepared) {
            if (s.capabilities.capturePreparedMtu(*prepared) != Caps::MtuCaptureResult::captured) return false;
        } else if (running && !s.network.set_lro(true))
            return false;
        if (!running) return retired() && !s.network.lro_advertised();
        if (!wants_ip() || !s.network.lro_advertised() || !s.capabilities.lroOwned()) return false;
        // drain() reserved space for a target and, if needed, one restoration.
        s.eth_ip_gen += 1;
        s.begin_poll_counts();
        if (!s.verbs.ethernet_ip_start(q, bytes) || !d.setup_rx_worker_loops(s.eth_rx_workers)) return false;
        s.rx_generation_stopped = false;
        s.rx_fault_published = s.tx_fault_published = false;
        s.verbs.ethernet_reset_confirmed();
        if (!wants_ip() || !s.verbs.ethernet_steer(s.eth_steering, q, cx5::EthernetSteeringScope::ipv6) ||
            !s.network.multicast_activate())
            return false;
        d.note_arm(s, s.verbs.ethernet_arm(q, true, true));
        return staged(bytes, true);
    }
    bool staged(uint16_t bytes, bool running) const {
        if (!s.mtu_gate.active() || !controller.packets.drained() || s.network.data_path() || controller.txOpen() ||
            s.hca.transport.quarantined)
            return false;
        if (!running) return retired() && !s.network.lro_advertised();
        return wants_ip() && s.network.attached_admin_up() && exact_ip(bytes);
    }
    void resume(bool running, bool active, const char *result) {
        // All allocation, programming, carrier and capability checks preceded
        // settlement. A later DOWN wins even if enable immediately follows.
        if (running) {
            s.eth_stage = Stage::ip;
            s.eth_profile = Profile::active;
            s.service_stamp = 0;
            s.service_continue = s.service_productive = false;
            d.interrupt_mode_ = true;
            d.interrupt_->enable();
            d.interrupt2_->enable();
            d.ensure_tx_kick(true);
            d.setProperty("RealMLX5EthSteering", "installed");
            d.setProperty("RealMLX5EthTableId", s.eth_steering.table.id, 32);
            d.setProperty("RealMLX5EthGroupId", s.eth_steering.group.id, 32);
            d.setProperty("RealMLX5EthFlowEntries", uint32_t(s.eth_steering.entry_count), 32);
            d.setProperty("RealMLX5EthSQN", s.eth_queues.tx[0].sq.id, 32);
            d.setProperty("RealMLX5EthRQN", s.eth_queues.rx[0].rq.id, 32);
            d.setProperty("RealMLX5EthTIRN", s.eth_queues.tir.id, 32);
            d.setProperty("RealMLX5EthTISN", s.eth_queues.tis.id, 32);
            d.setProperty("RealMLX5EthLroAdvertised", true);
        } else if (s.eth_profile != Profile::none) {
            s.eth_probed = false;
            d.profile_reset(s);
        }
        d.publish_queue_layout();
        d.setProperty("RealMLX5EthernetStage", cx5::ethernet_stage_name(s.eth_stage));
        d.setProperty("RealMLX5EthernetMTU", s.hca.ethernet_mtu, 32);
        d.setProperty("RealMLX5FrameAdminMTU", s.hca.frame_admin_mtu, 32);
        d.setProperty("RealMLX5FrameOperMTU", s.hca.frame_oper_mtu, 32);
        d.setProperty("RealMLX5VportFrameMTU", s.hca.vport_frame_mtu, 32);
        d.setProperty("RealMLX5FrameMaxMTU", uint32_t(s.hca.max_ethernet_mtu) + 22, 32);
        d.setProperty("RealMLX5MtuGeneration", s.mtu_binding, 64);
        d.setProperty("RealMLX5MtuState", result);
        // Do not synthesize a carrier event or rewrite the physical sample.
        // The packet timer reconciles any difference at the next poll.
        d.setProperty("RealMLX5PortActive", active && s.active);
        if (running && wants_ip()) {
            s.network.data_path(true);
            s.system_enabled = controller.openTxAt(intent & ~uint64_t(2));
        }
        if (!s.system_enabled || !controller.txOpen() || !s.mtu_gate.active()) {
            controller.closeTx();
            s.network.data_path(false);
            (void)s.network.managedAdmin(false);
            s.system_enabled = false;
        }
        s.system_admin_up = s.system_enabled;
        s.system_activation_failed = false;
        d.setProperty("RealMLX5SystemEthernetAdminUp", s.system_admin_up);
        d.publish_system_path(s.system_enabled, s.system_enabled ? "up" : "inactive");
        controller.packets.reopen();
        fenced = false;
        s.request_poll(1);
    }
    SInt32 contain(const char *reason) {
        s.mtu_gate.close();
        controller.revoke();
        s.network.data_path(false);
        s.system_enabled = false;
        d.ensure_tx_kick(false);
        d.publish_system_path(false, "mtu-fenced");
        d.setProperty("RealMLX5PortActive", false);
        d.setProperty("RealMLX5MtuState", "fenced");
        d.setProperty("RealMLX5EthernetRefusal", reason);
        d.setProperty("RealMLX5Quarantined", s.hca.transport.quarantined);
        return EIO;
    }
};

// Single synchronous continuation. The provider owns QP exclusion but
// never runs a callback into BSD. The cross-PF proof contains the two PCI
// transcripts, so allocate it off the kernel stack. No worker borrows this.
class RealMLX5CX5Native::MtuChange {
    using Provider = cx5_native::AppleProvider;
    using Caps = cx5_native::ManagedCapabilities;
    using Admission = Provider::MtuAdmission;
    using Rollback = Provider::MtuRollbackResult;
    using Commit = Caps::MtuCommitResult;
    RealMLX5CX5Native &d;
    State &s;
    cx5_native::RealMLX5EthernetInterface *const port;
    const ifnet_t pin;
    const uint32_t index;
    const uint16_t old, target;
    const uint64_t successor;
    MtuPair pair{};
    MtuEngine engine;
    Provider::MtuLease lease{};
    Caps::MtuTicket ticket{};
    Caps::MtuClaim claim{};
    bool prepared = false;
    bool active = false;
    bool publishing = false;

    bool attached(uint16_t bytes) const {
        return s.mtu_gate.active() && s.system_controller->availableForMtu(port, pin) && index &&
               ifnet_index(pin) == index && ifnet_mtu(pin) == bytes && port->getMaxTransferUnit() == bytes &&
               !d.stopping_ && !d.isInactive();
    }
    bool binding() const {
        return attached(old) && s.network.managedMtuBinding(pin, old) && s.hca.mtu_confirmed(old) &&
               s.mtu_binding + 1 == successor;
    }
    bool link(bool running) {
        bool physical = false;
        return s.verbs.mtu_link(lease, physical, active) && (!running || (physical && active));
    }
    bool baseline() {
        cx5_native::Hca::MtuReadback read{};
        const unsigned frame = unsigned(old) + 22;
        return s.verbs.read_mtu(lease, read) == Provider::MtuReadResult::ok &&
               read.maximum == unsigned(s.hca.max_ethernet_mtu) + 22 && read.admin == frame && read.vport == frame &&
               read.oper >= frame && read.oper <= read.maximum;
    }
    SInt32 contain(const char *reason) {
        s.verbs.fence_unwritten_mtu(lease);
        return engine.contain(reason);
    }
    SInt32 cancel(SInt32 error) {
        // No engine mutation, no write. Release only our own reservation.
        if (s.verbs.rollback_mtu(lease, {}, s.mtu_binding) != Rollback::released)
            return contain("mtu-cancellation-failed");
        engine.cancel();
        return error;
    }
    bool authority(uint16_t frame, Provider::MtuWriteAuthority &out) {
        out = {};
        if (!engine.retired() || !binding() || !pair.refresh(frame) || !engine.retired() || !binding() ||
            !pair.current())
            return false;
        out = {Provider::MtuPhysicalScope::dedicated_pair, Provider::MtuEngineRetirement::complete, s.mtu_binding,
               pair.guard()};
        return true;
    }
    bool verify(uint16_t bytes, bool running) {
        // verify_mtu is the last firmware observation. No intervening
        // command or engine mutation by this caller until settlement.
        return binding() && engine.staged(bytes, running) && pair.refresh(uint16_t(bytes + 22)) && link(running) &&
               engine.staged(bytes, running) && binding() && pair.current() &&
               s.verbs.verify_mtu(lease, bytes, successor) && pair.current() && binding() &&
               engine.staged(bytes, running);
    }
    SInt32 restore() {
        if (publishing || !pair.current() || !attached(old)) return contain("mtu-rollback-authority-lost");
        if (!engine.retire(prepared ? &ticket : nullptr)) return contain("mtu-target-retirement-failed");
        prepared = false;
        Provider::MtuWriteAuthority proof{};
        if (!authority(0, proof) || s.verbs.rollback_mtu(lease, proof, successor) != Rollback::restored)
            return contain("mtu-restore-failed");
        if (!pair.current() || !binding() || !engine.renew() || !link(false)) return contain("mtu-old-baseline-failed");
        bool running = engine.wants_ip() && active;
        auto &caps = s.capabilities;
        for (;;) {
            if (engine.build(old, running, nullptr) && engine.staged(old, running) &&
                caps.verifyCommittedMtu(pin, caps.attachmentEpoch(), caps.generation(), old, caps.revision(),
                                        running) &&
                verify(old, running))
                break;
            // DOWN can arrive after grantLro (even during final verification).
            // That generation is spent. Retire it and prove a fresh cold one
            // under the same lease, without adopting a racing UP watermark.
            if (!running || engine.wants_ip() || !pair.current() || !binding() || !engine.retire(nullptr) ||
                !engine.renew())
                return contain("mtu-old-rebuild-failed");
            running = false;
        }
        if (!s.verbs.settle_mtu(lease, old, successor, pair.guard())) return contain("mtu-old-verification-failed");
        s.mtu_binding = successor;
        engine.resume(running, active, "restored");
        return EIO;
    }
    static bool publish(void *context, ifnet_t ifp, uint32_t bytes, Caps::MtuCommitEvidence &out) {
        auto &change = *static_cast<MtuChange *>(context);
        // No re-entry to ManagedCapabilities here. A late DOWN is allowed
        // to leave a fully programmed engine parked; it cannot open TX.
        if (change.publishing || ifp != change.pin || bytes != change.target || !change.attached(change.old) ||
            !change.pair.current())
            return false;
        change.publishing = true;
        out.checked_setter_ok = ifnet_set_mtu(ifp, bytes) == 0;
        out.ifnet_mtu = ifnet_mtu(ifp);
        out.max_transfer_unit = change.port->getMaxTransferUnit();
        out.framework_ok = out.max_transfer_unit == bytes;
        out.interface_ok = change.attached(change.target) && change.pair.current();
        return true;
    }

public:
    MtuChange(RealMLX5CX5Native &driver, State &state, cx5_native::RealMLX5EthernetInterface *interface, ifnet_t ifp,
              uint16_t from, uint16_t to)
        : d(driver), s(state), port(interface), pin(ifp), index(ifnet_index(ifp)), old(from), target(to),
          successor(s.mtu_binding + 1), engine(d, s) {}
    SInt32 run() {
        d.setProperty("RealMLX5MtuScope", "checking");
        if (!binding() || !pair.acquire(d, port)) return EBUSY;
        if (!pair.refresh(uint16_t(old + 22)) || !binding()) return EOPNOTSUPP;
        d.setProperty("RealMLX5MtuScope", "paired");
        const auto result = s.verbs.reserve_mtu(pin, index, s.mtu_binding, old, target, lease);
        if (result != Admission::reserved) return result == Admission::invalid ? EINVAL : EBUSY;
        if (!engine.drain(old) || !pair.current() || !binding()) return cancel(EBUSY);
        if (!baseline()) return contain("mtu-original-mismatch");
        if (!link(engine.running()) || !pair.refresh(uint16_t(old + 22)) || !binding() || !pair.current())
            return cancel(EBUSY);
        if (!engine.retire(nullptr)) return contain("mtu-retirement-failed");
        if (!pair.current() || !engine.renew()) return restore();
        auto &caps = s.capabilities;
        const bool running = engine.wants_ip();
        const Caps::MtuRequest request{
            pin, caps.attachmentEpoch(), caps.generation(), caps.revision(), old, target, engine.retired(), running,
            true};
        if (caps.prepareColdMtu(request, ticket, claim) != Caps::MtuPrepareResult::prepared) return restore();
        prepared = true;
        Provider::MtuWriteAuthority proof{};
        if (!authority(uint16_t(old + 22), proof) || (running && !engine.wants_ip()) ||
            s.verbs.apply_mtu(lease, proof) != Provider::MtuApplyResult::applied || !pair.current() || !attached(old) ||
            !link(running) || !engine.build(target, running, &ticket) || !verify(target, running))
            return restore();
        const Commit committed = caps.commitPreparedMtu(claim, publish, this);
        if (committed == Commit::aborted || committed == Commit::refused) return restore();
        if (committed != Commit::committed || !publishing || !attached(target) || !pair.current())
            return contain("mtu-publication-uncertain");
        s.network.managedMtuCommitted(target);
        if (!s.network.managedMtuBinding(pin, target) || !s.verbs.settle_mtu(lease, target, successor, pair.guard()))
            return contain("mtu-settlement-failed");
        s.mtu_binding = successor;
        engine.resume(running, active, "committed");
        return 0;
    }
};

SInt32 RealMLX5CX5Native::system_mtu_change(State &s, cx5_native::RealMLX5EthernetInterface *port, ifnet_t pin,
                                            uint16_t old, uint16_t next) {
    auto *transaction = new MtuChange(*this, s, port, pin, old, next);
    if (!transaction) return ENOMEM;
    const SInt32 result = transaction->run();
    delete transaction;
    return result;
}

// The raw PTYS operational fields behind the reported medium, so a mode this
// driver cannot name is diagnosable from the registry. Written on change only.
void RealMLX5CX5Native::publish_media_sample(State &s, const cx5_native::Hca::PortMedia &media) {
    char text[sizeof s.media_sample];
    snprintf(text, sizeof text, "proto=%08x ext=%08x rate=%u connector=%u pause=%u", media.protocols, media.extended,
             unsigned(media.rate_100mbps), unsigned(media.connector), unsigned(media.pause));
    if (!strncmp(text, s.media_sample, sizeof text)) return;
    strlcpy(s.media_sample, text, sizeof s.media_sample);
    setProperty("RealMLX5SystemEthernetMediaSample", text);
}

// Make the Ethernet service macOS sees as this port's enN interface: the
// controller, its wake sources and delivery threads, and the timer that
// publishes it. Nothing is announced to the system yet; that is the
// publisher's work (system_publish_deferred).
bool RealMLX5CX5Native::start_system_ethernet(const uint8_t *mac, uint16_t length) {
    if (!state_ || !workloop_ || !mac || length != 6) return false;
    auto &s = *state_;
    if (s.system_controller) return true;
    // The source carries no packet or queue reference. It lives from before
    // interface admission until both off-loop producers have drained.
    s.poll_kick = IOInterruptEventSource::interruptEventSource(this, State::poll_wake, nullptr, 0);
    if (!s.poll_kick) return false;
    if (workloop_->addEventSource(s.poll_kick) != kIOReturnSuccess) {
        s.poll_kick->release();
        s.poll_kick = nullptr;
        return false;
    }
    s.poll_kick->enable();
    auto *controller = new cx5_native::RealMLX5EthernetController;
    if (!controller) return false;
    bool attached = false;
    bool ok = controller->initWithOwner(this, mac, s.hca.ethernet_mtu);
    if (ok) {
        attached = controller->attach(this);
        ok = attached;
    }
    if (ok) {
        // The card's own address: the solicited-node group the port's table
        // always has is made from it, whatever address the system sets later.
        if (!s.capabilities.init() || !s.network.managed_init(s.hca.permanent_mac))
            ok = false;
        else
            controller->bindManaged(&s.network);
    }
    if (ok && !publish_loop_) {
        publish_loop_ = IOWorkLoop::workLoop();
        publish_timer_ = publish_loop_ ? IOTimerEventSource::timerEventSource(this, system_publish_poll) : nullptr;
        ok = publish_loop_ && publish_timer_ && publish_loop_->addEventSource(publish_timer_) == kIOReturnSuccess;
        if (!ok) {
            if (publish_timer_) publish_timer_->release();
            publish_timer_ = nullptr;
            if (publish_loop_) publish_loop_->release();
            publish_loop_ = nullptr;
        }
    }
    if (ok) ok = controller->start(this);
    // Each receive queue hands its packets to the stack on its own thread
    // (synchronous input) instead of sharing the interface's one input
    // thread. The delivery threads exist before the mode is requested, so no
    // packet can reach the stack from a thread that holds a driver lock.
    // realmlx5_sync_input=0 in boot-args keeps the single input thread, for a
    // port that must run behind the macOS application firewall.
    const char *sync_input = "off";
    uint32_t requested = 1;
    (void)PE_parse_boot_argn("realmlx5_sync_input", &requested, sizeof requested);
    if (ok && requested != 0) {
        sync_input = "unavailable";
        if (s.network.handoff_start(cx5_native::RxHandoff::lane_limit)) {
            if (controller->requestSynchronousInput())
                sync_input = "on";
            else
                s.network.handoff_cancel();
        }
    }
    setProperty("RealMLX5EthSyncInput", sync_input);
    if (!ok) {
        s.network.handoff_stop();
        controller->shutdown();
        if (attached) controller->detach(this);
        controller->release();
        return false;
    }
    (void)controller->registerService();
    s.system_controller = controller;
    s.system_pending = true;
    s.system_ready = false;
    s.system_building = true;
    s.system_publish_stop = false;
    controller->setLink(false);
    setProperty("RealMLX5SystemEthernetState", "registered-deferred");
    setProperty("RealMLX5SystemEthernetController", "RealMLX5EthernetController");
    setProperty("RealMLX5SystemEthernetPublication", "pending");
    setProperty("RealMLX5SystemEthernetDataPath", "inactive");
    setProperty("RealMLX5SystemEthernetRX", "inactive");
    setProperty("RealMLX5SystemEthernetTX", "inactive");
    return true;
}

// The publisher's timer: run one round of system_publish_deferred, report
// the first link state to the system once the interface is bound, and set
// the next round (1 ms while binding, then 10 ms, 100 ms once enabled, 1 s
// after a failed activation).
void RealMLX5CX5Native::system_publish_poll(OSObject *owner, IOTimerEventSource *source) {
    auto *self = OSDynamicCast(RealMLX5CX5Native, owner);
    if (!self || !self->state_) return;
    auto &s = *self->state_;
    if (__atomic_load_n(&s.system_publish_stop, __ATOMIC_ACQUIRE)) return;
    auto *controller = s.system_controller;
    // Direct data-link detach may precede PCI termination. Cover the entire
    // binding and activation, including the notification after gate handoff.
    if (!controller || !controller->pinCallback()) return;
    unsigned delay = 1;
    if (s.mtu_gate.enterPublisher()) {
        __atomic_store_n(&s.publisher_thread, current_thread(), __ATOMIC_RELEASE);
        const bool initial = !s.system_ready;
        const bool terminal = controller->callbacksClosed() || self->system_publish_deferred();
        if (s.system_ready)
            delay = s.system_activation_failed ? 1000 : (s.system_enabled || s.system_link_wait) ? 100 : 10;
        const bool notify = initial && s.system_ready && !terminal;
        const bool physical = notify && s.system_physical;
        const bool active = notify && s.active;
        s.mtu_gate.leavePublisher(s.system_ready, terminal);
        // Publish binding completion before link reporting, which can call
        // the framework synchronously and is not needed by an early ioctl.
        if (notify && !s.mtu_gate.closed() && !controller->callbacksClosed()) {
            self->publish_media_sample(s, s.initial_media);
            const bool reported = controller->setLink(physical, cx5_native::managed_media(s.initial_media));
            self->setProperty("RealMLX5SystemEthernetMediaPending", !reported);
            s.verbs.dispatch_port_event(active);
            // An early MTU ioctl can also arm the poll timer. Hand off link
            // publication only after the initial synchronous report returns.
            s.media_schedule.start(uptime_nanoseconds(), reported);
            __atomic_store_n(&s.system_building, false, __ATOMIC_RELEASE);
            s.request_poll(50);
        }
        __atomic_store_n(&s.publisher_thread, nullptr, __ATOMIC_RELEASE);
    }
    // A link change announced meanwhile is looked at now, not a round later.
    if (__atomic_load_n(&s.lag_event, __ATOMIC_ACQUIRE)) delay = 1;
    if (source && !s.mtu_gate.closed() && !__atomic_load_n(&s.system_publish_stop, __ATOMIC_ACQUIRE))
        source->setTimeoutMS(delay);
    controller->unpinCallback();
}
IOReturn RealMLX5CX5Native::system_publish_cancel(OSObject *owner, void *, void *, void *, void *) {
    auto *self = OSDynamicCast(RealMLX5CX5Native, owner);
    if (!self) return kIOReturnBadArgument;
    if (self->state_) __atomic_store_n(&self->state_->system_publish_stop, true, __ATOMIC_RELEASE);
    if (self->publish_timer_) self->publish_timer_->cancelTimeout();
    return kIOReturnSuccess;
}

void RealMLX5CX5Native::publish_system_path(bool up, const char *state) {
    if (!up) removeProperty("RealMLX5EthRxPollV2");
    setProperty("RealMLX5SystemEthernetEnabled", up);
    setProperty("RealMLX5EthIP", up);
    setProperty("RealMLX5EthTxReady", up);
    setProperty("RealMLX5EthRxReady", up);
    setProperty("RealMLX5SystemEthernetDataPath", state);
    setProperty("RealMLX5SystemEthernetTX", up ? "live" : "inactive");
    setProperty("RealMLX5SystemEthernetRX", up ? "live" : "inactive");
    setProperty("RealMLX5EthernetProfileActive", "none");
}

// The publisher's round: promiscuous receive as the system last asked, and
// the card's aggregate as the two ports now stand. No control_ here.
void RealMLX5CX5Native::system_follow(State &s) {
    const bool want = __atomic_load_n(&s.promiscuous_request, __ATOMIC_ACQUIRE);
    if (want != s.promiscuous_applied || (want && s.promiscuous_refused)) {
        const bool done = s.verbs.port_promiscuous(s.eth_steering, want);
        const bool changed = s.promiscuous_applied != want || s.promiscuous_refused != !done;
        s.promiscuous_applied = want;
        s.promiscuous_refused = want && !done;
        // Refused while a process has the entry for the frames nothing else
        // takes; asked again each round until it is free or no longer wanted.
        if (changed)
            setProperty("RealMLX5Promiscuous", !want  ? "off"
                                               : done ? "on"
                                                      : "refused: a process has the remaining frames");
    }
    lag_review(false);
    lag_follow(s);
}
// The port's link changed, as firmware says on the completion interrupt:
// have the publisher look at the aggregate now and not at its next round.
// No command is issued from here.
void RealMLX5CX5Native::lag_port_event(void *context, bool up) {
    auto *self = static_cast<RealMLX5CX5Native *>(context);
    if (!self || !self->state_) return;
    __atomic_store_n(&self->state_->lag_event, uint8_t(up ? 2 : 1), __ATOMIC_RELEASE);
    if (self->publish_timer_) self->publish_timer_->setTimeoutMS(1);
}
namespace {
// The bond that has this address, which a bond takes from its first member
// and gives to every other: its name, and a sum over its addresses that
// changes when they do. Membership itself is not something a driver can ask.
bool lag_bond(const uint8_t mac[6], char name[IFNAMSIZ], uint64_t &addresses) {
    ifnet_t *list = nullptr;
    u_int32_t count = 0;
    bool found = false;
    if (ifnet_list_get(IFNET_FAMILY_BOND, &list, &count) || !list) return false;
    for (u_int32_t i = 0; i < count && !found; ++i) {
        uint8_t have[6]{};
        if (ifnet_lladdr_copy_bytes(list[i], have, 6) || memcmp(have, mac, 6)) continue;
        snprintf(name, IFNAMSIZ, "%s%u", ifnet_name(list[i]), unsigned(ifnet_unit(list[i])));
        uint64_t sum = 0xcbf29ce484222325ull;
        ifaddr_t *held = nullptr;
        if (!ifnet_get_address_list(list[i], &held) && held) {
            for (unsigned a = 0; held[a]; ++a) {
                struct sockaddr_storage address{};
                if (ifaddr_address(held[a], reinterpret_cast<struct sockaddr *>(&address), sizeof(address))) continue;
                const auto *bytes = reinterpret_cast<const uint8_t *>(&address);
                for (unsigned b = 0; b < address.ss_len && b < sizeof(address); ++b)
                    sum = (sum ^ bytes[b]) * 0x100000001b3ull;
            }
            ifnet_free_address_list(held);
        }
        addresses = sum;
        found = true;
    }
    ifnet_list_free(list);
    return found;
}
} // namespace
// The RDMA device follows the aggregate, on the publisher's thread only and
// with no lock held: the family is called, and calls back.
void RealMLX5CX5Native::lag_follow(State &s) {
    using Role = cx5_native::AppleProvider::Aggregate;
    if (!s.lag_allowed || !s.system_ready || (!s.interface && !s.lag_removed)) return;
    const auto wanted = cx5::LagRole(__atomic_load_n(&s.lag_role_wanted, __ATOMIC_ACQUIRE));
    const auto have = cx5::LagRole(s.lag_role);
    char source[IFNAMSIZ]{};
    uint64_t addresses = 0;
    if (wanted == cx5::LagRole::pair) {
        // No bond has the address yet, or none any more: the port's own
        // interface is where the addresses are, as the family then reads it.
        if (lag_bond(s.hca.mac, source, addresses))
            addresses += s.mtu_binding;
        else {
            memset(source, 0, sizeof(source));
            addresses = 0;
        }
    }
    if (wanted != have || memcmp(source, s.lag_source, sizeof(source))) {
        // Ethernet's own checks stop asking for an RDMA address before the
        // addresses go, and ask again only once they are back.
        if (wanted != cx5::LagRole::own) __atomic_store_n(&s.lag_role, uint8_t(wanted), __ATOMIC_RELEASE);
        // Back to a port by itself: its RDMA device is made again first.
        // Tried once; a restart of the driver makes it otherwise.
        if (wanted == cx5::LagRole::own && s.lag_removed) {
            if (s.lag_return_failed) return;
            // The one taken away ends on its own time; asked up to eight
            // rounds, and where it stopped is shown.
            // A device object is registered once: the one taken away is
            // freed and another made, as Linux does. On hardware
            // (2026-12-24) the same object was refused at stage 6, eight
            // rounds. Stage 7 here: the object could not be replaced.
            unsigned stage = 7;
            if (!s.lag_renewed && !s.verbs.renew_device()) {
                setProperty("RealMLX5LagRdmaReturnStage", stage, 32);
                if (++s.lag_return_tries >= 8) {
                    s.lag_return_failed = true;
                    setProperty("RealMLX5LagRdma", "removed, and could not be made again: restart the driver");
                }
                return;
            }
            s.lag_renewed = true;
            setProperty("RealMLX5LagRdmaRenewals", s.verbs.device_renewals(), 64);
            IOService *rdma = cx5_native::publish(this, s.verbs.device(), s.system_name, true, &stage);
            if (!rdma) {
                setProperty("RealMLX5LagRdmaReturnStage", stage, 32);
                if (++s.lag_return_tries >= 8) {
                    s.lag_return_failed = true;
                    setProperty("RealMLX5LagRdma", "removed, and could not be made again: restart the driver");
                }
                return;
            }
            IOLockLock(control_);
            s.interface = rdma;
            IOLockUnlock(control_);
            // As at the start: the address of the port itself is offered.
            setProperty("RealMLX5LagRdmaReturnGid", s.verbs.install_default_gid());
            setProperty("RealMLX5LagRdmaReturnTries", s.lag_return_tries + 1, 32);
            s.lag_removed = false;
            s.lag_renewed = false;
            s.lag_return_tries = 0;
        }
        const bool done = s.lag_removed ? true
                                        : s.verbs.aggregate(wanted == cx5::LagRole::pair        ? Role::pair
                                                            : wanted == cx5::LagRole::withdrawn ? Role::withdrawn
                                                                                                : Role::own,
                                                            source[0] ? source : nullptr);
        if (!done) {
            __atomic_store_n(&s.lag_role, uint8_t(have), __ATOMIC_RELEASE);
            return;
        }
        // Stepped back, with no address and no queue pair that sends: now
        // the device itself goes, as on Linux. Where the system will not
        // let it go (a process that still has it open), it stays as it is,
        // down and without addresses.
        if (wanted == cx5::LagRole::withdrawn && s.interface && !s.lag_remove_failed) {
            IOLockLock(control_);
            IOService *rdma = s.interface;
            s.interface = nullptr;
            IOLockUnlock(control_);
            if (cx5_native::unpublish(rdma))
                s.lag_removed = true;
            else {
                IOLockLock(control_);
                s.interface = rdma;
                IOLockUnlock(control_);
                s.lag_remove_failed = true;
            }
        }
        if (wanted == cx5::LagRole::own) s.lag_remove_failed = false;
        __atomic_store_n(&s.lag_role, uint8_t(wanted), __ATOMIC_RELEASE);
        memcpy(s.lag_source, source, sizeof(source));
        s.lag_addresses = addresses;
    } else if (wanted == cx5::LagRole::pair && addresses != s.lag_addresses) {
        if (!s.verbs.aggregate_refresh()) return;
        s.lag_addresses = addresses;
    }
    uint64_t refills = 0, closed = 0;
    s.verbs.aggregate_counts(refills, closed);
    uint32_t refused = 0, why = 0;
    s.verbs.gid_refusals(refused, why);
    const uint64_t mtu_closed = s.verbs.mtu_closed();
    const uint32_t shown = (refused * 0x9e3779b1u) ^ (uint32_t(mtu_closed) * 0x85ebca6bu) ^
                           (uint32_t(s.hca.lag_root_again) * 0xc2b2ae35u) ^ (s.hca.lag_root_at_destroy * 0x27d4eb2fu) ^
                           (s.hca.receive_root_id * 0x165667b1u) ^ (s.hca.receive_root_live ? 0x40000000u : 0) ^
                           (s.hca.ahead_repoints * 0x2545f491u) ^ (s.hca.claim_lacp_sets * 0x9e3779b9u) ^
                           (uint32_t(s.lag_role) | (s.lag_removed ? 4u : 0) | (s.lag_remove_failed ? 8u : 0) |
                            (s.hca.lag_vport ? 0x20000u : 0) | (uint32_t(refills) << 4) | (uint32_t(closed) << 18) |
                            (uint32_t(s.verbs.port_changes()) << 26));
    if (shown == s.lag_role_shown) return;
    s.lag_role_shown = shown;
    setProperty("RealMLX5LagRdma", s.lag_role == uint8_t(cx5::LagRole::pair) ? "pair"
                                   : s.lag_role == uint8_t(cx5::LagRole::withdrawn)
                                       ? (s.lag_removed         ? "removed"
                                          : s.lag_remove_failed ? "stepped back: the system would not let the device go"
                                                                : "stepped back")
                                       : "own");
    setProperty("RealMLX5LagRdmaInterface", s.lag_source);
    setProperty("RealMLX5LagRdmaRefills", refills, 64);
    setProperty("RealMLX5LagRdmaClosed", closed, 64);
    setProperty("RealMLX5MtuClosed", mtu_closed, 64);
    setProperty("RealMLX5GidRefused", refused, 32);
    setProperty("RealMLX5GidRefusedWhy", why, 32);
    if (!s.lag_function) {
        setProperty("RealMLX5LagVport", s.hca.lag_vport);
        setProperty("RealMLX5LagVportStatus", s.hca.lag_vport_status, 32);
        setProperty("RealMLX5LagVportSyndrome", s.hca.lag_vport_syndrome, 32);
        setProperty("RealMLX5LagDemux", s.hca.lag_demux.live);
        setProperty("RealMLX5LagDemuxStatus", s.hca.lag_demux_status, 32);
        setProperty("RealMLX5LagDemuxSyndrome", s.hca.lag_demux_syndrome, 32);
        setProperty("RealMLX5LagDemuxRemade", s.hca.lag_demux_remade, 32);
        setProperty("RealMLX5LagRootAgain", s.hca.lag_root_again, 32);
        setProperty("RealMLX5ReceiveRoot", s.hca.receive_root_id, 32);
        setProperty("RealMLX5ReceiveRootLive", s.hca.receive_root_live);
        setProperty("RealMLX5AheadRepoints", s.hca.ahead_repoints, 32);
        setProperty("RealMLX5ClaimLacpSets", s.hca.claim_lacp_sets, 32);
        setProperty("RealMLX5LagRootAtDestroy", s.hca.lag_root_at_destroy, 32);
    }
    setProperty("RealMLX5PortEventCount", s.verbs.port_changes(), 64);
}
// Start-up: enter this function in the record its card shares between the
// two functions (same bridge, bus and device), which link aggregation is
// decided from. The first function to arrive ends an aggregate an earlier
// life of the driver left.
void RealMLX5CX5Native::lag_join(IOPCIDevice *pci) {
    if (!state_ || !pci || !lag_shared.lock) return;
    auto &s = *state_;
    const unsigned function = pci->getFunctionNumber();
    auto *bridge = pci->getParentEntry(gIOServicePlane);
    if (function > 1 || !bridge) return;
    const uint64_t id = bridge->getRegistryEntryID();
    IOLockLock(lag_shared.lock);
    LagCard *card = nullptr;
    for (auto &entry : lag_shared.cards)
        if (entry.members && entry.bridge == id && entry.bus == pci->getBusNumber() &&
            entry.device == pci->getDeviceNumber())
            card = &entry;
    if (!card)
        for (auto &entry : lag_shared.cards)
            if (!entry.members) {
                entry = LagCard();
                entry.bridge = id;
                entry.bus = pci->getBusNumber();
                entry.device = pci->getDeviceNumber();
                card = &entry;
                break;
            }
    if (card && !(card->members & (1u << function))) {
        card->members |= 1u << function;
        auto &port = card->view.port[function];
        port = cx5::LagPort();
        port.present = true;
        port.capable = s.lag_caps.capable();
        memcpy(port.mac, s.hca.mac, 6);
        if (!function) {
            card->manager = &s.verbs;
            card->view.allowed = s.lag_allowed;
            // One left by an earlier life of the driver is this one's to end,
            // here and now. What firmware answers to the query does not say
            // whether one exists (seen 2026-12-24: taken for one where none
            // was, and both RDMA devices changed for nothing), so it is not
            // asked: the end is, and a refusal means there was none.
            if (s.lag_allowed) {
                cx5_command_result last{};
                if (s.verbs.link_aggregate(cx5_native::AppleProvider::LagCommand::destroy, 0, 0, &last))
                    ++card->destroyed;
            }
        }
        s.lag_card = card;
        s.lag_function = uint8_t(function);
    }
    IOLockUnlock(lag_shared.lock);
}
// Bring the card's aggregate into line with what the two ports are now:
// update this port's part of the shared view, work out the plan (create,
// change the port affinities, or end), carry it out through the manager
// function, and publish the result. `leaving`: this function is going away.
void RealMLX5CX5Native::lag_review(bool leaving) {
    if (!state_ || !lag_shared.lock) return;
    auto &s = *state_;
    IOLockLock(lag_shared.lock);
    LagCard *card = s.lag_card;
    if (!card) {
        IOLockUnlock(lag_shared.lock);
        return;
    }
    auto &view = card->view;
    auto &port = view.port[s.lag_function];
    if (const uint8_t event = __atomic_exchange_n(&s.lag_event, uint8_t(0), __ATOMIC_ACQ_REL)) s.lag_link = event == 2;
    port.present = !leaving;
    port.link = s.lag_link;
    port.stepped_back = __atomic_load_n(&s.lag_role, __ATOMIC_ACQUIRE) == uint8_t(cx5::LagRole::withdrawn);
    memcpy(port.mac, s.hca.mac, 6);
    if (!cx5::lag_wanted(view)) card->create_refused = false;
    const cx5::LagPlan plan = cx5::lag_plan(view);
    using Command = cx5_native::AppleProvider::LagCommand;
    auto *manager = card->manager;
    cx5_command_result last{};
    auto refusal = [&]() {
        ++card->refused;
        card->refused_status = last.firmware_status;
        card->refused_syndrome = last.syndrome;
    };
    if (card->mtu_changes && plan.step != cx5::LagStep::none)
        ++card->mtu_deferrals; // asked again at the next review
    else if (view.allowed && manager)
        switch (plan.step) {
        case cx5::LagStep::none: break;
        case cx5::LagStep::create:
            if (card->create_refused) break;
            __atomic_store_n(&s.hca.lag_expected, uint8_t(1), __ATOMIC_RELEASE);
            if (manager->link_aggregate(Command::create, plan.affinity_1, plan.affinity_2, &last)) {
                view.active = true;
                view.affinity_1 = plan.affinity_1;
                view.affinity_2 = plan.affinity_2;
                ++card->created;
                card->destroy_refusals = 0;
            } else {
                card->create_refused = true;
                refusal();
            }
            break;
        case cx5::LagStep::modify:
            if (manager->link_aggregate(Command::modify, plan.affinity_1, plan.affinity_2, &last)) {
                view.affinity_1 = plan.affinity_1;
                view.affinity_2 = plan.affinity_2;
                ++card->modified;
            } else {
                // Taken as written, so the same refusal is not asked for every
                // round; the next change of a link asks again.
                view.affinity_1 = plan.affinity_1;
                view.affinity_2 = plan.affinity_2;
                refusal();
            }
            break;
        case cx5::LagStep::destroy:
            if (manager->link_aggregate(Command::destroy, 0, 0, &last)) {
                view.active = false;
                view.affinity_1 = view.affinity_2 = 0;
                ++card->destroyed;
            } else {
                refusal();
                if (++card->destroy_refusals >= 3) {
                    view.active = false;
                    view.affinity_1 = view.affinity_2 = 0;
                }
            }
            break;
        }
    // Each function's MTU scope check takes the aggregate as known while
    // it stands (each at its own review, so the other a moment later).
    __atomic_store_n(&s.hca.lag_expected, uint8_t(view.active ? 1 : 0), __ATOMIC_RELEASE);
    // What this function's RDMA device is to be now; the publisher makes
    // it so. The pair's device is up while either link is.
    __atomic_store_n(&s.lag_role_wanted,
                     uint8_t(leaving ? cx5::LagRole::own : cx5::lag_role(view, s.lag_function, card->create_refused)),
                     __ATOMIC_RELEASE);
    if (view.allowed && manager) manager->aggregate_partner(view.active && view.port[1].present && view.port[1].link);
    const bool active = view.active, wanted = cx5::lag_wanted(view),
               same = cx5::lag_same_address(view.port[0], view.port[1]) && view.port[0].present && view.port[1].present;
    const bool stepping = wanted && !active && !view.port[1].stepped_back;
    // Everything the properties below say, so they are written on a change.
    const uint32_t shown =
        (active ? 1u : 0) | (wanted ? 2u : 0) | (same ? 4u : 0) | (card->create_refused ? 8u : 0) |
        (uint32_t(view.affinity_1) << 4) | (uint32_t(view.affinity_2) << 6) | (stepping ? 0x80u : 0) |
        ((card->created + card->modified + card->destroyed + card->refused + card->mtu_deferrals) << 8);
    const unsigned affinity_1 = view.affinity_1, affinity_2 = view.affinity_2;
    const uint32_t created = card->created, modified = card->modified, destroyed = card->destroyed,
                   refused = card->refused, status = card->refused_status, syndrome = card->refused_syndrome,
                   deferrals = card->mtu_deferrals;
    const bool create_refused = card->create_refused;
    if (leaving) {
        if (!s.lag_function) card->manager = nullptr;
        card->members &= ~(1u << s.lag_function);
        if (!card->members) {
            const uint32_t held = card->mtu_changes;
            *card = LagCard();
            card->mtu_changes = held;
        }
        s.lag_card = nullptr;
    }
    IOLockUnlock(lag_shared.lock);
    if (shown == s.lag_shown) return;
    s.lag_shown = shown;
    setProperty("RealMLX5LagState", active           ? "aggregated"
                                    : create_refused ? "refused"
                                    : stepping       ? "waiting: the second RDMA device is stepping back"
                                    : wanted         ? "waiting"
                                    : same           ? "off: not enabled or not offered"
                                                     : "separate");
    setProperty("RealMLX5LagAffinity1", affinity_1, 32);
    setProperty("RealMLX5LagAffinity2", affinity_2, 32);
    setProperty("RealMLX5LagCreated", created, 32);
    setProperty("RealMLX5LagModified", modified, 32);
    setProperty("RealMLX5LagDestroyed", destroyed, 32);
    setProperty("RealMLX5LagRefused", refused, 32);
    setProperty("RealMLX5LagRefusedStatus", status, 32);
    setProperty("RealMLX5LagRefusedSyndrome", syndrome, 32);
    setProperty("RealMLX5LagMtuDeferrals", deferrals, 32);
}
// The interface's address, from the ioctl thread before the framework is
// told. Returns an errno.
SInt32 RealMLX5CX5Native::system_speed(cx5_native::RealMLX5EthernetController *controller, uint32_t offer) {
    if (!state_ || !control_ || stopping_ || isInactive() || state_->system_controller != controller) return ENXIO;
    if (workloop_ && (workloop_->onThread() || workloop_->inGate())) return EBUSY;
    using Status = cx5_native::AppleProvider::AddressStatus;
    SInt32 result = ENXIO;
    IOLockLock(control_);
    if (state_ && !stopping_ && !tearing_down_ && state_->eth_system_owned && state_->system_ready) {
        switch (state_->verbs.port_speeds(offer)) {
        case Status::ok: result = 0; break;
        case Status::busy: result = EBUSY; break;
        default: result = EIO; break;
        }
        if (!result) setProperty("RealMLX5SpeedsOffered", offer, 32);
        setProperty("RealMLX5SpeedRefusal", result == 0       ? "none"
                                            : result == EBUSY ? "busy: an MTU or address change"
                                                              : "failed");
    }
    IOLockUnlock(control_);
    return result;
}
SInt32 RealMLX5CX5Native::system_address(cx5_native::RealMLX5EthernetController *controller, const uint8_t mac[6]) {
    if (!state_ || !mac || !control_ || stopping_ || isInactive() || state_->system_controller != controller)
        return ENXIO;
    if (workloop_ && (workloop_->onThread() || workloop_->inGate())) return EBUSY;
    using Status = cx5_native::AppleProvider::AddressStatus;
    SInt32 result = ENXIO;
    IOLockLock(control_);
    if (state_ && !stopping_ && !tearing_down_ && state_->eth_system_owned && state_->system_ready) {
        auto &s = *state_;
        const char *text = "none";
        switch (s.verbs.port_address(s.eth_steering, mac)) {
        case Status::ok: result = 0; break;
        case Status::busy:
            result = EBUSY;
            text = "busy: an MTU change, or an address the system holds";
            break;
        case Status::refused:
            result = EADDRNOTAVAIL;
            text = "refused: not a station address, or a process has a rule for it";
            break;
        case Status::failed:
            result = EIO;
            text = "failed";
            break;
        }
        if (!result) ++s.address_changes;
        setProperty("RealMLX5AddressRefusal", text);
        setProperty("RealMLX5AddressChanges", s.address_changes, 64);
        setProperty("RealMLX5AddressOwn", !memcmp(s.hca.mac, s.hca.permanent_mac, 6));
        setProperty("RealMLX5AddressListed", s.verbs.port_address_listed());
    }
    IOLockUnlock(control_);
    if (!result) lag_review(false);
    return result;
}
void RealMLX5CX5Native::system_promiscuous(bool on) {
    if (state_) __atomic_store_n(&state_->promiscuous_request, on, __ATOMIC_RELEASE);
}

// One round of the publisher, on its own thread: retire a faulted engine,
// follow the interface's administrative state up or down, and on the first
// rounds attach the interface, bind the RDMA device to it and publish it.
// True when there is nothing more to do until something changes.
bool RealMLX5CX5Native::system_publish_deferred() {
    if (!state_ || !state_->system_controller) return true;
    auto &s = *state_;
    auto &controller = *s.system_controller;
    // Rendezvous with an earlier registry caller. New calls see publisherBusy.
    // Neither the BSD capability setters nor a worker join runs under control_.
    if (!control_ || !IOLockTryLock(control_)) return false;
    const bool stopping = tearing_down_ || stopping_ || s.mtu_gate.closed();
    IOLockUnlock(control_);
    if (stopping) return true;
    if (s.system_ready) {
        if (__atomic_load_n(&s.system_raw_stop, __ATOMIC_ACQUIRE)) {
            // Only this publisher can retire a faulted managed engine. The
            // packet callback which observed the fault must have left first.
            MtuEngine engine(*this, s);
            if (!engine.fencePackets()) return false;
            const uint64_t faults = s.network.lro_raw_faults();
            const bool retired = engine.retire(nullptr);
            if (retired) {
                s.eth_probed = false;
                profile_reset(s);
            }
            controller.revoke();
            (void)s.network.managedAdmin(false);
            s.system_admin_up = false;
            setProperty("RealMLX5SystemEthernetAdminUp", false);
            setProperty("RealMLX5EthLroRawFaults", faults, 64);
            setProperty("RealMLX5EthLroRawFault", true);
            setProperty("RealMLX5EthRxStarted", false);
            setProperty("RealMLX5EthernetRefusal", retired ? "lro-raw-fault" : "lro-fault-stop-failed");
            publish_system_path(false, retired ? "lro-fault" : "lro-fenced");
            return true;
        }
        const uint64_t intent = controller.adminState() & ~uint64_t(2);
        const bool want = (intent & 1) != 0;
        if (intent != s.system_last_intent) {
            s.system_last_intent = intent;
            s.system_activation_failed = false;
            s.system_link_wait = false;
        }
        if (s.system_enabled && !controller.txOpen()) {
            s.network.data_path(false);
            (void)s.network.managedAdmin(false);
            s.system_admin_up = s.system_enabled = false;
            setProperty("RealMLX5SystemEthernetAdminUp", false);
            publish_system_path(false, "inactive");
        }
        if (want && !s.system_enabled && !s.system_activation_failed && !controller.downPending() &&
            !s.mtu_gate.pending()) {
            MtuEngine engine(*this, s);
            if (!engine.fencePackets() || controller.adminState() != intent || controller.downPending() ||
                s.mtu_gate.pending() || __atomic_load_n(&s.system_raw_stop, __ATOMIC_ACQUIRE)) {
                engine.cancel();
                return false;
            }
            // A port of an aggregate carries Ethernet on its own link: the
            // second has no RDMA address at all, and the first one's RDMA
            // port is also up on the other's link.
            const uint8_t role = __atomic_load_n(&s.lag_role, __ATOMIC_ACQUIRE);
            if (role == uint8_t(cx5::LagRole::own)
                    ? !s.active || !s.gid.live
                    : !s.lag_link || (role == uint8_t(cx5::LagRole::pair) && !s.gid.live)) {
                s.system_link_wait = true;
                publish_system_path(false, "waiting-link-gid");
                engine.cancel();
                return false;
            }
            s.system_link_wait = false;
            s.system_activation_cancelled = false;
            s.system_activation_busy = true;
            __atomic_store_n(&s.system_building, true, __ATOMIC_RELEASE);
            ensure_tx_kick(true);
            const bool parked = s.eth_profile == State::EtherProfile::active && s.eth_stage == cx5::EthernetStage::ip;
            IOReturn status = kIOReturnUnsupported;
            bool profile_failed = false;
            if (!s.network.managedAdmin(true)) {
                setProperty("RealMLX5SystemEthernetActivationFailure", "managed-admin-capabilities");
            } else if (parked) {
                s.network.data_path(true);
                status = profile_activation_check(s);
            } else {
                ensure_tx_kick(false);
                status = apply_profile_operation_locked(s, ProfileOperation::performance);
                if (status == kIOReturnSuccess)
                    status = apply_stage_operation_locked(s, cx5::EthernetStage::probe, profile_failed);
                if (status == kIOReturnSuccess && !profile_failed)
                    status = apply_stage_operation_locked(s, cx5::EthernetStage::ip, profile_failed);
            }
            // Cached readiness predates the framework's link notification.
            // Only a valid, currently inactive sample can defer this intent.
            s.system_link_wait = s.system_link_wait && status == kIOReturnNotReady && !profile_failed;
            const bool ready = status == kIOReturnSuccess && !profile_failed &&
                               s.eth_profile == State::EtherProfile::active && s.eth_stage == cx5::EthernetStage::ip &&
                               s.network.data_path() && s.eth_queues.live && s.eth_queues.rx_live &&
                               s.eth_queues.tx[0].live;
            s.system_enabled = ready && !s.mtu_gate.closed() && controller.openTxAt(intent) && controller.txOpen();
            if (!s.system_enabled) {
                controller.closeTx();
                s.network.data_path(false);
                if (!s.network.managedAdmin(false)) {
                    engine.contain("system-activation-admin-stop-failed");
                    return true;
                }
                const bool untouched = s.system_link_wait && profile_pristine(s) && engine.retired();
                if (!parked && !ready && !untouched && !s.mtu_gate.closed()) {
                    // An interrupted grant is single-use, even when the
                    // legacy activation path already withdrew its LRO bits.
                    if (!engine.retire(nullptr) || !engine.renew()) {
                        engine.contain("system-activation-retirement-failed");
                        return true;
                    }
                    s.eth_probed = false;
                    profile_reset(s);
                }
            }
            s.system_admin_up = s.system_enabled;
            s.system_activation_failed = !s.system_enabled && !s.system_link_wait && !controller.downPending() &&
                                         controller.adminState() == intent;
            __atomic_store_n(&s.system_building, false, __ATOMIC_RELEASE);
            s.system_activation_busy = false;
            setProperty("RealMLX5SystemEthernetAdminUp", s.system_admin_up);
            publish_system_path(s.system_enabled, s.system_enabled     ? "up"
                                                  : s.system_link_wait ? "waiting-link-gid"
                                                                       : "inactive");
            engine.cancel();
        }
        system_follow(s);
        if (s.network.multicast_dirty() && !s.network.multicast_reconcile()) return false;
        return false;
    }
    char name[IFNAMSIZ]{};
    if (!s.system_controller->takePinnedName(name, sizeof name)) return false;
    const bool attached =
        s.network.attachManaged(static_cast<ifnet_t>(const_cast<void *>(s.system_controller->pinnedIfnet())), s.hca.mac,
                                s.hca.ethernet_mtu, &s.capabilities, 1, 1, false);
    if (!attached) {
        s.system_controller->releasePinned();
        s.system_pending = false;
        setProperty("RealMLX5SystemEthernetState", "failed");
        setProperty("RealMLX5SystemEthernetRefusal", "managed-attach-failed");
        return true;
    }
    if (!s.verbs.bind_network(name, s.system_controller->pinnedIfnet(), s.system_controller->pinnedIndex())) {
        s.system_controller->releasePinned();
        s.system_pending = false;
        setProperty("RealMLX5SystemEthernetState", "failed");
        setProperty("RealMLX5SystemEthernetRefusal", "rdma-bind-failed");
        return true;
    }
    if (!s.system_controller->pinnedAttachmentLive()) {
        s.system_controller->releasePinned();
        s.system_pending = false;
        setProperty("RealMLX5SystemEthernetState", "failed");
        setProperty("RealMLX5SystemEthernetRefusal", "attachment-lost-before-publish");
        return true;
    }
    s.interface = cx5_native::publish(this, s.verbs.device(), name, false);
    if (!s.interface) {
        s.system_controller->releasePinned();
        s.system_pending = false;
        setProperty("RealMLX5SystemEthernetState", "failed");
        setProperty("RealMLX5SystemEthernetRefusal", "rdma-publish-failed");
        return true;
    }
    if (!s.verbs.install_default_gid()) {
        if (s.interface && !cx5_native::unpublish(s.interface)) {
            s.system_unpublish_failed = true;
            s.system_controller->releasePinned();
            s.system_pending = false;
            setProperty("RealMLX5SystemEthernetState", "failed");
            setProperty("RealMLX5SystemEthernetUnpublish", "failed");
            setProperty("RealMLX5SystemEthernetRefusal", "rdma-gid-failed-unpublish-failed");
            return true;
        }
        s.interface = nullptr;
        s.system_unpublish_failed = false;
        s.system_controller->releasePinned();
        s.system_pending = false;
        setProperty("RealMLX5SystemEthernetState", "failed");
        setProperty("RealMLX5SystemEthernetRefusal", "rdma-gid-failed");
        return true;
    }
    bool active = false, physical = false, valid = false;
    cx5_native::AppleProvider::PortBinding binding{};
    const auto status = s.verbs.sample_port(active, physical, valid, &binding, &s.initial_media);
    if (status != cx5_native::AppleProvider::SampleStatus::ok || !valid || !binding.bound ||
        !s.system_controller->pinnedAttachmentLive()) {
        s.verbs.remove_default_gid();
        if (s.interface && !cx5_native::unpublish(s.interface)) {
            s.system_unpublish_failed = true;
            s.system_controller->releasePinned();
            s.system_pending = false;
            setProperty("RealMLX5SystemEthernetState", "failed");
            setProperty("RealMLX5SystemEthernetUnpublish", "failed");
            setProperty("RealMLX5SystemEthernetRefusal", "rdma-sample-failed-unpublish-failed");
            return true;
        }
        s.interface = nullptr;
        s.system_unpublish_failed = false;
        s.system_controller->releasePinned();
        s.system_pending = false;
        setProperty("RealMLX5SystemEthernetState", "failed");
        setProperty("RealMLX5SystemEthernetRefusal", "rdma-sample-failed");
        return true;
    }
    s.interface->registerService();
    strlcpy(s.system_name, name, sizeof s.system_name);
    s.active = active;
    s.system_physical = physical;
    s.gid = binding.gid;
    s.system_controller->releasePinned();
    s.system_pending = false;
    s.system_ready = true;
    s.system_enabled = false;
    s.system_controller->closeTx();
    setProperty("RealMLX5SystemEthernetState", "ready");
    setProperty("RealMLX5SystemEthernetEnabled", false);
    setProperty("RealMLX5SystemEthernetPublication", "complete");
    setProperty("RealMLX5SystemEthernetInterface", s.system_name);
    setProperty("RealMLX5AddressInterface", s.system_name);
    setProperty("RealMLX5SystemEthernetLink", physical);
    setProperty("RealMLX5SystemEthernetAdminUp", false);
    setProperty("RealMLX5GidLive", s.gid.live);
    setProperty("RealMLX5GidAdds", s.gid.adds, 64);
    setProperty("RealMLX5GidDeletes", s.gid.deletes, 64);
    setProperty("RealMLX5PortActive", active);
    return false;
}

bool RealMLX5CX5Native::network_link(void *context) {
    auto *self = static_cast<RealMLX5CX5Native *>(context);
    return self && self->state_ && self->state_->active;
}

int RealMLX5CX5Native::network_transmit(void *context, const cx5::EthernetFrameSource &frame, uint16_t &bytes) {
    bytes = 0;
    auto *self = static_cast<RealMLX5CX5Native *>(context);
    if (!self || !self->state_) return ENETDOWN;
    auto &s = *self->state_;
    // Admission is the only data-path gate output needs. It is withdrawn
    // before stop drains producers, so this path never reads mutable stage or
    // topology fields outside their locks.
    return s.verbs.ethernet_try_transmit(s.eth_queues, frame, bytes);
}

void RealMLX5CX5Native::network_service(void *context) {
    auto *self = static_cast<RealMLX5CX5Native *>(context);
    if (!self || !self->state_) return;
    auto &s = *self->state_;
    // Called from output(): only the completion-driven TX pump, never a
    // blocking wait for the provider lock and never a BSD call.
    bool deferred = false;
    (void)s.verbs.ethernet_tx_service(s.eth_queues, &deferred);
    // The inline kicks may both have lost a provider try-lock. If software LRO
    // still has a queued frame, signal one coalescing workloop retry. The
    // signal is non-blocking and carries no queue/topology read from output.
    if (deferred && s.verbs.ethernet_tx_pending(s.eth_queues)) self->request_tx_kick();
}

void RealMLX5CX5Native::ensure_tx_kick(bool software) {
    // Publish the actual state, never a stale true left by an earlier arm.
    // Turning off only gates new signals: the source stays installed until
    // detach and any already-queued callback clears its own pending bit.
    if (!software) {
        __atomic_store_n(&tx_kick_armed_, false, __ATOMIC_RELEASE);
        setProperty("RealMLX5EthTxKick", false);
        return;
    }
    if (!tx_kick_) {
        IOInterruptEventSource *source = IOInterruptEventSource::interruptEventSource(this, tx_kick_action, nullptr, 0);
        if (source && (!workloop_ || workloop_->addEventSource(source))) {
            if (workloop_) workloop_->removeEventSource(source);
            source->release();
            source = nullptr;
        }
        if (source) {
            tx_kick_ = source;
            source->enable();
        }
    }
    const bool armed = tx_kick_ != nullptr;
    __atomic_store_n(&tx_kick_armed_, armed, __ATOMIC_RELEASE);
    setProperty("RealMLX5EthTxKick", armed);
}

void RealMLX5CX5Native::request_tx_kick() {
    // Output-side only: atomic reads and a compare/exchange, never control_
    // and never a queue/topology walk beyond the caller's pending test.
    if (!__atomic_load_n(&tx_kick_armed_, __ATOMIC_ACQUIRE)) return;
    IOInterruptEventSource *source = __atomic_load_n(&tx_kick_, __ATOMIC_ACQUIRE);
    if (!source || !state_) return;
    // Older IOInterruptEventSource implementations increment producerCount
    // with a plain store. Only one output caller may notify at a time; a
    // second signal while one is in flight is already coalesced.
    bool expected = false;
    if (!__atomic_compare_exchange_n(&tx_kick_pending_, &expected, true, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
        return;
    __atomic_fetch_add(&state_->tx_kick_requested, 1, __ATOMIC_RELAXED);
    // No provider: the documented SDK form for an explicitly signalled source.
    source->interruptOccurred(nullptr, nullptr, 0);
}

// A sender asked for the transmit queues to be serviced now, not at the
// next timer tick: one bounded pass, skipped if a transition holds the
// lifecycle lock (the watchdog covers that case).
void RealMLX5CX5Native::tx_kick_action(OSObject *owner, IOInterruptEventSource *, int) {
    auto *self = OSDynamicCast(RealMLX5CX5Native, owner);
    if (!self) return;
    // Acquire before clearing pending. A transition that observes both
    // zero pins and no queued wake cannot inherit this old generation.
    auto *current = self->stopping_ ? nullptr : self->state_;
    cx5_native::ManagedPacketGate::Pin service(
        current && current->system_controller ? &current->system_controller->packets : nullptr);
    // Clear before every early return so a later signal can be delivered. The
    // administrative-off path deliberately leaves this bit set.
    __atomic_store_n(&self->tx_kick_pending_, false, __ATOMIC_RELEASE);
    if (self->stopping_) return;
    auto *state = self->state_;
    if (!state) return;
    if (!service) return;
    if (!self->control_ || !IOLockTryLock(self->control_)) {
        // A transition owns the gate; the 50 ms watchdog is the backstop.
        ++state->tx_kick_deferred;
        return;
    }
    auto &s = *state;
    // recheck the mutable topology under control_ and keep it held through
    // one bounded, try-only pump. The provider never waits, so this cannot
    // park the workloop; setProperty paths do not take control_. Releasing
    // first would let an administrative transition replace or free the
    // queues between this test and ethernet_tx_service().
    const bool run = __atomic_load_n(&self->tx_kick_armed_, __ATOMIC_ACQUIRE) &&
                     s.eth_stage == cx5::EthernetStage::ip &&
                     s.eth_queues.mode == cx5_native::Hca::EthernetQueues::Mode::ip && s.eth_queues.lro_software;
    if (!run) {
        IOLockUnlock(self->control_);
        return;
    }
    // One bounded TX pump per signal. If the provider lock is still busy, the
    // existing 50 ms watchdog is the backstop; never re-signal from here.
    s.tx_kick_runs++;
    bool deferred = false;
    const bool progress = s.verbs.ethernet_tx_service(s.eth_queues, &deferred);
    if (progress) s.tx_kick_progress++;
    if (deferred) s.tx_kick_deferred++;
    IOLockUnlock(self->control_);
}

bool RealMLX5CX5Native::network_multicast(void *context, const uint8_t mac[6], bool join) {
    auto *self = static_cast<RealMLX5CX5Native *>(context);
    if (!self || !self->state_) return false;
    auto &s = *self->state_;
    if (self->tearing_down_) return false;
    // The activation handoff admits programming before the published stage
    // becomes ip, and again in the short data_path-true/stage-probe window.
    // After that the ordinary ip stage admits it.
    if (s.eth_stage != cx5::EthernetStage::ip && !s.network.data_path() && !s.network.multicast_programming())
        return false;
    return s.verbs.ethernet_multicast(s.eth_steering, mac, join);
}

bool RealMLX5CX5Native::network_live(void *context) {
    auto *self = static_cast<RealMLX5CX5Native *>(context);
    return self && self->state_ && !self->tearing_down_ && self->state_->eth_stage == cx5::EthernetStage::ip &&
           self->state_->network.data_path();
}

void RealMLX5CX5Native::capture_stop_drops(State &s) {
    s.rx_last_stop_dropped = s.eth_queues.rx_dropped();
    s.rx_generation_stopped = true;
    publish_queue_layout();
}

void RealMLX5CX5Native::discard_pending_frame(State &s) {
    // The retry head is still in the HCA ring; HCA discard accounts it once.
    // Only clear the borrowed-retry state here.
    s.rx_pending = false;
    s.rx_pending_attempts = 0;
}

bool RealMLX5CX5Native::deliver_frames(bool *pending) {
    if (pending) *pending = false;
    if (!state_ || stopping_) return false;
    auto &s = *state_;
    if (!control_ || !IOLockTryLock(control_)) {
        if (pending) *pending = true;
        return false;
    }
    const uint32_t layout_gen = s.eth_layout_gen;
    auto finish = [&]() -> bool {
        bool staged = s.rx_pending;
        if (s.eth_queues.rx_workers > 1) {
            for (unsigned w = 0; w < s.eth_queues.rx_workers; ++w)
                staged = staged || s.eth_queues.rx_shard(w).count() > 0;
        } else
            staged = staged || s.eth_queues.rx_ring.count() > 0;
        if (pending) *pending = staged;
        IOLockUnlock(control_);
        return true;
    };
    auto flush = [&](cx5_native::RdmaNetwork::RxBatch &batch) -> bool {
        if (!batch.count) return true;
        const unsigned units = batch.count;
        const bool timing = s.rx_prepare_timed();
        const bool measured = timing || s.rx_prepare_parallel();
        const uint64_t stamp = timing ? uptime_nanoseconds() : 0;
        const errno_t status = s.network.submit_rx(batch);
        if (timing) s.rx_prepare.submit_ns += uptime_nanoseconds() - stamp;
        if (measured) {
            if (status == 0) {
                ++s.rx_prepare.submit_lists;
                s.rx_prepare.submit_units += units;
            } else {
                ++s.rx_prepare.submit_failures;
            }
        }
        return status == 0;
    };
    // Parent-side allocation and copy, used for the timed serial path and for
    // any head the helpers did not already stage. Counts always; the clock is
    // read only in modes 1 and 3.
    auto parent_copy = [&](cx5_native::RdmaNetwork::RxCopy &copy, const cx5::EthernetRxRing::View &view,
                           bool clock) -> bool {
        const uint64_t stamp = clock ? uptime_nanoseconds() : 0;
        const bool copied = cx5_native::RdmaNetwork::copy_rx(copy, view);
        if (clock) s.rx_prepare.copy_ns += uptime_nanoseconds() - stamp;
        if (copied) {
            ++s.rx_prepare.copy_units;
            s.rx_prepare.copy_bytes += view.bytes;
        } else
            ++s.rx_prepare.copy_failures;
        return copied;
    };
    const unsigned workers = s.eth_queues.rx_workers;
    cx5_native::RdmaNetwork::RxBatch batch{};
    unsigned units = 0;
    while (units < cx5::ethernet_rx_ready_slots) {
        if (s.eth_layout_gen != layout_gen || s.eth_stage != cx5::EthernetStage::ip ||
            s.eth_queues.mode != cx5_native::Hca::EthernetQueues::Mode::ip || !s.network.data_path() ||
            s.network.lro_raw_faulted()) {
            (void)flush(batch);
            // A replaced generation or raw metadata fault must not retain
            // speculative packets. An ordinary CQ fault is handled by the
            // joined purge path and never stops healthy staged delivery.
            if (s.network.lro_raw_faulted()) purge_rx_prepare(s);
            return finish();
        }
        unsigned shard = workers > 1 ? (s.rx_pending ? s.rx_pending_worker : s.rx_delivery_shard) : 0;
        if (shard >= workers) shard = 0;
        cx5::EthernetRxRing::View view{};
        bool found = workers > 1 ? s.verbs.ethernet_peek_frame_shard(s.eth_queues, shard, view)
                                 : s.verbs.ethernet_peek_frame(s.eth_queues, view);
        if (!found && workers > 1 && !s.rx_pending) {
            for (unsigned off = 1; off < workers; ++off) {
                shard = (s.rx_delivery_shard + off) % workers;
                if (s.verbs.ethernet_peek_frame_shard(s.eth_queues, shard, view)) {
                    found = true;
                    break;
                }
                view = cx5::EthernetRxRing::View{};
            }
        }
        if (!found) {
            (void)flush(batch);
            // A failed peek for an already pending head keeps its retry
            // budget; only the no-pending case starts a fresh scan.
            if (!s.rx_pending) s.rx_pending_attempts = 0;
            return finish();
        }
        if (!batch.has_room(view.bytes)) {
            view = cx5::EthernetRxRing::View{};
            if (!flush(batch)) return finish();
            // One lifecycle lock per list: release after the flush and retry
            // before the next list, then revalidate the captured generation.
            IOLockUnlock(control_);
            if (!IOLockTryLock(control_)) {
                if (pending) *pending = true;
                return false;
            }
            if (s.eth_layout_gen != layout_gen) {
                IOLockUnlock(control_);
                if (pending) *pending = true;
                return false;
            }
            continue;
        }
        cx5::EthernetReceiveStage stage = cx5::EthernetReceiveStage::none;
        int error = 0;
        const bool timing = s.rx_prepare_timed();
        const bool parallel = s.rx_prepare_parallel();
        const bool measured = timing || parallel;
        // Freeze the admission decision for this attempt. If the interface is
        // down now, finalization reports ENETDOWN for this head instead of
        // letting a mid-call flip reach the unmeasured serial allocation.
        const bool admitted = (timing || parallel) ? s.network.rx_prepare_admitted() : true;
        cx5_native::RdmaNetwork::RxCopy copy{};
        cx5_native::RdmaNetwork::RxPrepState prep;
        if (!admitted) {
            stage = cx5::EthernetReceiveStage::frame;
            error = ENETDOWN;
            prep = cx5_native::RdmaNetwork::RxPrepState::retryable;
            if (measured) ++s.rx_prepare.failures;
        } else {
            bool use_copy = false;
            if (parallel) {
                // The ring head is authoritative; its token selects the one
                // speculative result copied from this exact frame.
                use_copy = true;
                uint64_t token = 0;
                cx5::EthernetRxRing::View head{};
                if (s.eth_queues.rx_shard(shard).peek_offset(head, 0, token)) {
                    auto prepared = take_rx_prepared(s, shard, token);
                    if (prepared.found)
                        copy = prepared.copy;
                    else
                        (void)parent_copy(copy, view, timing);
                }
            } else if (timing) {
                // Timed serial: allocate and copy once here, then let the
                // policy finalize from the owned packet. DeliveryNs excludes
                // this span.
                use_copy = true;
                (void)parent_copy(copy, view, true);
            }
            const uint64_t prep_stamp = timing ? uptime_nanoseconds() : 0;
            prep = s.network.prepare_rx(batch, view, stage, error, use_copy ? &copy : nullptr);
            if (timing) s.rx_prepare.delivery_ns += uptime_nanoseconds() - prep_stamp;
            if (measured) {
                if (prep == cx5_native::RdmaNetwork::RxPrepState::prepared) {
                    ++s.rx_prepare.prepared_units;
                    s.rx_prepare.prepared_bytes += view.bytes;
                } else {
                    ++s.rx_prepare.failures;
                }
            }
        }
        if (prep == cx5_native::RdmaNetwork::RxPrepState::prepared) {
            s.eth_queues.rx_shard(shard).retire();
            view = cx5::EthernetRxRing::View{};
            ++units;
            s.rx_pending = false;
            s.rx_pending_attempts = 0;
            if (workers > 1) s.rx_delivery_shard = (shard + 1) % workers;
            continue;
        }
        // A preparation failure ends this list: submit the valid prefix once.
        (void)flush(batch);
        if (prep == cx5_native::RdmaNetwork::RxPrepState::terminal) {
            if (!s.lro_raw_fault_published) {
                s.lro_raw_fault_published = true;
                setProperty("RealMLX5EthLroRawFault", true);
                profile_fault(s);
            }
            s.eth_queues.rx_shard(shard).retire();
            view = cx5::EthernetRxRing::View{};
            s.rx_pending = false;
            s.rx_pending_attempts = 0;
            if (workers > 1) s.rx_delivery_shard = (shard + 1) % workers;
            // Metadata fault: this generation stops delivering, so release
            // every speculative copy before the faulted stop tears the ring
            // down.
            purge_rx_prepare(s);
            return finish();
        }
        // Retryable failure: release every speculative follower now, so a
        // saturated allocator cannot pin mbufs, and let rx_pending suppress
        // all new speculation until this exact head is resolved.
        purge_rx_prepare(s);
        s.rx_pending = true;
        s.rx_pending_worker = uint8_t(shard);
        if (++s.rx_pending_attempts < 8) {
            view = cx5::EthernetRxRing::View{};
            return finish();
        }
        ++s.rx_retry_drops;
        if (view.queue < s.eth_queues.rx_count) ++s.eth_queues.rx[view.queue].dropped;
        s.network.note_rx_retry_drop(view.bytes, stage, error);
        s.eth_queues.rx_shard(shard).retire();
        s.rx_pending = false;
        s.rx_pending_attempts = 0;
        if (workers > 1) s.rx_delivery_shard = (shard + 1) % workers;
        view = cx5::EthernetRxRing::View{};
        return finish();
    }
    (void)flush(batch);
    return finish();
}

void RealMLX5CX5Native::completion_action(OSObject *owner, IOInterruptEventSource *, int) {
    // RDMA completion events: hand each to the core's handler for its
    // completion queue. The provider refuses once it is quiescing.
    auto *self = OSDynamicCast(RealMLX5CX5Native, owner);
    if (!self || self->stopping_ || !self->state_) return;
    (void)self->state_->verbs.completion_interrupt();
    // Page faults the card reported are resolved on a thread: that wires
    // memory and waits for the card.
    if (self->state_->verbs.faults_waiting() && !self->fault_closed_ &&
        !__atomic_exchange_n(&self->fault_busy_, true, __ATOMIC_ACQ_REL)) {
        if (auto call = thread_call_allocate(fault_call, self)) {
            self->retain();
            thread_call_enter1(call, call);
        } else
            __atomic_store_n(&self->fault_busy_, false, __ATOMIC_RELEASE);
    }
}
// No fault is resolved from here on, and none is being resolved on return:
// before the provider is quiesced, and before its state goes.
void RealMLX5CX5Native::fault_stop() {
    fault_closed_ = true;
    while (__atomic_load_n(&fault_busy_, __ATOMIC_ACQUIRE))
        IOSleep(1);
}
void RealMLX5CX5Native::fault_call(void *context, void *arg) {
    auto *self = static_cast<RealMLX5CX5Native *>(context);
    // state_ outlives this: it is deleted only once fault_busy_ is clear.
    for (;;) {
        if (!self->fault_closed_ && self->state_) self->state_->verbs.serve_faults();
        __atomic_store_n(&self->fault_busy_, false, __ATOMIC_RELEASE);
        if (self->fault_closed_ || !self->state_ || !self->state_->verbs.faults_waiting() ||
            __atomic_exchange_n(&self->fault_busy_, true, __ATOMIC_ACQ_REL))
            break;
    }
    self->release();
    (void)thread_call_free(static_cast<thread_call_t>(arg));
}
// The card's interrupt, on the workloop: count it against the vector that
// raised it, take the events, and run the data path.
void RealMLX5CX5Native::interrupt_action(OSObject *owner, IOInterruptEventSource *source, int) {
    auto *self = OSDynamicCast(RealMLX5CX5Native, owner);
    if (!self || self->stopping_ || !self->state_) return;
    auto &s = *self->state_;
    cx5_native::ManagedPacketGate::Pin service(s.system_controller ? &s.system_controller->packets : nullptr);
    if (!service) return;
    // Attribute the wakeup to the vector that raised it. Both vectors run the
    // same service pass, so without this the only evidence that the second
    // vector works would be that traffic moved, which the watchdog can also
    // explain.
    if (source == self->interrupt_)
        ++s.irq_vector0;
    else if (source == self->interrupt2_)
        ++s.irq_vector1;
    ++s.irq_entries;
    // EQ consumption and re-arming touch queue topology; serialize them with
    // the same lifecycle lock as service and stop. A miss schedules the
    // bounded 1 ms continuation rather than re-arming from an unlocked path.
    if (!self->control_ || !IOLockTryLock(self->control_)) {
        ++s.irq_deferred;
        s.service_continue = true;
        s.service_productive = false;
        self->schedule_service_continuation();
        return;
    }
    const bool faulted = s.network.lro_raw_faulted();
    bool live = self->interrupt_mode_ && s.eth_stage == cx5::EthernetStage::ip &&
                s.eth_queues.mode == cx5_native::Hca::EthernetQueues::Mode::ip && s.network.data_path() && !faulted;
    bool rx = false, tx = false;
    unsigned events = 0;
    if (live) {
        events = s.verbs.ethernet_eq_drain(s.eth_queues, rx, tx);
        if (events) s.eq_events += events;
        // No completion event, or an event for a different direction: keep
        // the CQs armed for the next arrival.
        if (!events || (!rx && !tx)) {
            self->note_arm(s, s.verbs.ethernet_arm(s.eth_queues, true, true));
            live = false;
        }
    }
    IOLockUnlock(self->control_);
    if (!live) {
        if (faulted && !self->stopping_) {
            s.service_continue = true;
            s.service_productive = false;
            self->schedule_service_continuation();
        }
        return;
    }
    const bool serviced = self->service_data_path(true);
    if (!serviced) ++s.irq_deferred;
    // Interrupts drive the steady state, so a pending wave must shorten the
    // watchdog here; waiting for poll()'s 50 ms rearm would lose the burst.
    if (s.service_continue) self->schedule_service_continuation();
}

void RealMLX5CX5Native::note_arm(State &s, bool armed) {
    // Health is scoped to the current layout generation; rearming the same
    // generation clears a previous failure without changing the mode.
    s.arm_health_gen = s.eth_ip_gen;
    s.arm_healthy = armed;
    if (!armed) {
        ++s.arm_failures;
        // Withdraw the active readback at once, but keep the profile phase so
        // a successful rearm can restore it. This is not a lifetime veto.
        if (s.eth_profile == State::EtherProfile::active) {
            s.profile_active_sample = 0;
            setProperty("RealMLX5EthernetProfileActive", "none");
        }
    }
}

bool RealMLX5CX5Native::arm_ready(const State &s) const {
    return s.arm_healthy && s.arm_health_gen == s.eth_ip_gen;
}

bool RealMLX5CX5Native::schedule_service_continuation() {
    if (!state_ || stopping_ || !timer_) return false;
    auto &s = *state_;
    const bool productive = s.service_productive;
    s.service_productive = false;
    s.service_continue = false;
    if (productive)
        s.service_continuations = 0;
    else if (s.service_continuations >= 8)
        return false;
    else
        ++s.service_continuations;
    if (s.eth_system_owned) return s.poll_timer.arm(*timer_, uptime_nanoseconds(), 1);
    timer_->setTimeoutMS(1);
    return true;
}

uint64_t RealMLX5CX5Native::rx_worker_tid(IOWorkLoop *loop) const {
    if (!loop) return 0;
    thread_t thread = loop->getThread();
    return thread ? thread_tid(thread) : 0;
}
unsigned RealMLX5CX5Native::rx_worker_index(IOInterruptEventSource *source) const {
    if (!state_ || !source) return cx5_native::Hca::EthernetQueues::ethernet_rx_workers_max;
    for (unsigned i = 1; i < state_->rx_worker_count; ++i)
        if (state_->rx_worker[i].source == source) return i;
    return cx5_native::Hca::EthernetQueues::ethernet_rx_workers_max;
}
void RealMLX5CX5Native::rx_worker_action(OSObject *owner, IOInterruptEventSource *source, int) {
    auto *self = OSDynamicCast(RealMLX5CX5Native, owner);
    if (!self || !self->state_) return;
    auto &s = *self->state_;
    if (__atomic_load_n(&s.rx_worker_stop, __ATOMIC_ACQUIRE)) return;
    const unsigned worker = self->rx_worker_index(source);
    if (!worker || worker >= s.rx_worker_count) return;
    auto &w = s.rx_worker[worker];
    if (!w.lock) return;
    IOLockLock(w.lock);
    if (__atomic_load_n(&s.rx_worker_stop, __ATOMIC_ACQUIRE) || !w.ticket) {
        IOLockUnlock(w.lock);
        return;
    }
    w.ticket = false;
    const uint64_t tid = self->rx_worker_tid(w.loop);
    if (tid) w.tid = tid;
    if (__atomic_load_n(&s.rx_parent_polling, __ATOMIC_ACQUIRE))
        __atomic_add_fetch(&s.rx_poll_overlaps, 1, __ATOMIC_RELAXED);
    (void)self->poll_rx_shard(s, worker, false);
    // Speculation runs only after the bounded poll, inside the ticket the
    // parent is already waiting on. It times itself privately.
    if (s.rx_prepare_parallel()) self->prepare_rx_prefix(s, worker, 1);
    self->deliver_rx_prefix(s, worker);
    IOLockUnlock(w.lock);
}
// Make the receive helper threads: `count` workers in all, the workloop
// itself being worker 0, each with its own loop and wake source.
bool RealMLX5CX5Native::setup_rx_worker_loops(unsigned count) {
    if (!state_ || count < 1 || count > cx5_native::Hca::EthernetQueues::ethernet_rx_workers_max) return false;
    teardown_rx_worker_loops();
    auto &s = *state_;
    // A new generation starts with no tickets, counters, overlaps or stale
    // TIDs. Worker 0 is the parent workloop.
    for (unsigned i = 0; i < cx5_native::Hca::EthernetQueues::ethernet_rx_workers_max; ++i) {
        auto &w = s.rx_worker[i];
        w.ticket = false;
        w.tid = 0;
        w.cqes = w.helper_cqes = w.takeover_cqes = 0;
    }
    s.rx_poll_overlaps = 0;
    s.rx_delivery_shard = 0;
    s.rx_worker_count = count;
    s.rx_worker_stop = false;
    s.rx_parent_polling = false;
    s.rx_worker[0].tid = rx_worker_tid(workloop_);
    if (!s.rx_worker[0].tid) {
        teardown_rx_worker_loops();
        return false;
    }
    for (unsigned i = 0; i < cx5_native::Hca::EthernetQueues::ethernet_rx_workers_max; ++i)
        s.rx_worker[i].deliver = decltype(s.rx_worker[i].deliver){};
    s.rx_deliver_lock = IOLockAlloc();
    if (!s.rx_deliver_lock) {
        teardown_rx_worker_loops();
        return false;
    }
    for (unsigned i = 1; i < count; ++i) {
        auto &w = s.rx_worker[i];
        w.lock = IOLockAlloc();
        w.loop = IOWorkLoop::workLoop();
        if (w.lock && w.loop) {
            w.source = IOInterruptEventSource::interruptEventSource(this, rx_worker_action, nullptr, 0);
            if (w.source && w.loop->addEventSource(w.source)) {
                w.source->release();
                w.source = nullptr;
            }
        }
        if (!w.lock || !w.loop || !w.source) {
            teardown_rx_worker_loops();
            return false;
        }
        w.ticket = false;
        w.tid = rx_worker_tid(w.loop);
        if (!w.tid) {
            teardown_rx_worker_loops();
            return false;
        }
        for (unsigned prior = 0; prior < i; ++prior)
            if (s.rx_worker[prior].tid == w.tid) {
                teardown_rx_worker_loops();
                return false;
            }
        w.source->enable();
    }
    // Parallel preparation is a multiworker experiment: each shard owns a
    // contiguous floor(64/workers) slice of the one bounded cache, so the
    // total number of speculative results can never exceed 64.
    s.rx_prepare_workers = count;
    s.rx_prepare_quota = s.eth_rx_prepare_mode >= 2 && count >= 2 ? unsigned(cx5::ethernet_rx_ready_slots / count) : 0u;
    if (s.rx_prepare_quota * count > cx5::ethernet_rx_ready_slots) s.rx_prepare_quota = 0;
    return true;
}

// End the receive helper threads: stop each source through its own loop,
// wait for any poll still running, then release everything.
void RealMLX5CX5Native::teardown_rx_worker_loops() {
    if (!state_) return;
    auto &s = *state_;
    __atomic_store_n(&s.rx_worker_stop, true, __ATOMIC_RELEASE);
    // Gate every attached source through its loop before touching any source
    // field, count or lock. rx_worker_index may scan this array while a
    // callback is still running.
    for (unsigned i = 1; i < cx5_native::Hca::EthernetQueues::ethernet_rx_workers_max; ++i) {
        auto &w = s.rx_worker[i];
        if (w.source) w.source->disable();
    }
    for (unsigned i = 1; i < cx5_native::Hca::EthernetQueues::ethernet_rx_workers_max; ++i) {
        auto &w = s.rx_worker[i];
        if (w.source && w.loop) w.loop->removeEventSource(w.source);
    }
    // All callbacks are gated. Join any poll that held a private lock, then
    // release everything without holding a helper lock.
    for (unsigned i = 1; i < cx5_native::Hca::EthernetQueues::ethernet_rx_workers_max; ++i) {
        auto &w = s.rx_worker[i];
        if (w.lock) {
            IOLockLock(w.lock);
            w.ticket = false;
            IOLockUnlock(w.lock);
        }
    }
    // All callbacks are gated and every helper lock has been joined, so no
    // speculative copy can be in flight while these mbufs are released.
    purge_rx_prepare(s);
    s.rx_prepare_quota = 0;
    s.rx_prepare_workers = 0;
    s.rx_prepare_spec_allowed = false;
    for (unsigned i = 1; i < cx5_native::Hca::EthernetQueues::ethernet_rx_workers_max; ++i) {
        auto &w = s.rx_worker[i];
        if (w.source) {
            w.source->release();
            w.source = nullptr;
        }
        if (w.loop) {
            w.loop->release();
            w.loop = nullptr;
        }
        if (w.lock) {
            IOLockFree(w.lock);
            w.lock = nullptr;
        }
    }
    s.rx_worker_count = 0;
    if (s.rx_deliver_lock) {
        IOLockFree(s.rx_deliver_lock);
        s.rx_deliver_lock = nullptr;
    }
    __atomic_store_n(&s.rx_parent_polling, false, __ATOMIC_RELEASE);
}

// Add one worker's receive-preparation counters to the totals and clear them.
void RealMLX5CX5Native::fold_rx_prepare(State &s, unsigned worker) {
    if (worker >= cx5_native::Hca::EthernetQueues::ethernet_rx_workers_max) return;
    auto &w = s.rx_worker[worker];
    s.rx_prepare.helper_copy_ns += w.prep_helper.ns;
    s.rx_prepare.helper_copy_units += w.prep_helper.units;
    s.rx_prepare.helper_copy_bytes += w.prep_helper.bytes;
    s.rx_prepare.helper_copy_failures += w.prep_helper.failures;
    s.rx_prepare_cache_discards += w.prep_helper.discards;
    w.prep_helper = decltype(w.prep_helper){};
    s.rx_prepare.takeover_copy_ns += w.prep_takeover.ns;
    s.rx_prepare.takeover_copy_units += w.prep_takeover.units;
    s.rx_prepare.takeover_copy_bytes += w.prep_takeover.bytes;
    s.rx_prepare.takeover_copy_failures += w.prep_takeover.failures;
    s.rx_prepare_cache_discards += w.prep_takeover.discards;
    w.prep_takeover = decltype(w.prep_takeover){};
    s.rx_prepare.submit_lists += w.deliver.lists;
    s.rx_prepare.submit_units += w.deliver.units;
    s.rx_prepare.worker_submit_units += w.deliver.units;
    s.rx_prepare.prepared_units += w.deliver.units;
    s.rx_prepare.prepared_bytes += w.deliver.bytes;
    s.rx_prepare.failures += w.deliver.failures;
    s.rx_prepare.submit_failures += w.deliver.submit_failures;
    const bool terminal = w.deliver.terminal;
    w.deliver = decltype(w.deliver){};
    if (terminal && !s.lro_raw_fault_published) {
        s.lro_raw_fault_published = true;
        setProperty("RealMLX5EthLroRawFault", true);
        profile_fault(s);
    }
}

// Deliver this shard's already-copied prefix from inside its ticket, so the
// hand-off to the system overlaps the other shards' polls and copies instead
// of following every join on the parent. Only a head with a successful
// speculative copy is taken; anything else stays staged, in order, for the
// parent's ordinary delivery after the join, which keeps its retry budget
// and fault handling. The caller holds this shard's ticket (worker lock, or
// the parent for shard 0), and the parent holds control_ for the whole wave.
void RealMLX5CX5Native::deliver_rx_prefix(State &s, unsigned worker) {
    if (!s.rx_prepare_parallel() || s.rx_prepare_timed() || !s.rx_prepare_spec_allowed || s.rx_pending ||
        !s.rx_deliver_lock || worker >= s.rx_prepare_workers ||
        worker >= cx5_native::Hca::EthernetQueues::ethernet_rx_workers_max)
        return;
    auto &ring = s.eth_queues.rx_shard(worker);
    if (!ring.count()) return;
    auto &tally = s.rx_worker[worker].deliver;
    const unsigned quota = s.rx_prepare_quota;
    const unsigned base = worker * quota;
    if (base + quota > cx5::ethernet_rx_ready_slots) return;
    IOLockLock(s.rx_deliver_lock);
    cx5_native::RdmaNetwork::RxBatch batch{};
    unsigned listed = 0;
    uint64_t listed_bytes = 0;
    auto flush = [&]() -> bool {
        if (!batch.count) return true;
        const errno_t status = s.network.submit_rx(batch);
        if (status == 0) {
            ++tally.lists;
            tally.units += listed;
            tally.bytes += listed_bytes;
        } else
            ++tally.submit_failures;
        listed = 0;
        listed_bytes = 0;
        return status == 0;
    };
    for (unsigned n = 0; n < quota; ++n) {
        if (!s.network.data_path() || s.network.lro_raw_faulted()) break;
        cx5::EthernetRxRing::View view{};
        uint64_t token = 0;
        if (!ring.peek_offset(view, 0, token) || !token) break;
        State::RxPreparedEntry *entry = nullptr;
        for (unsigned i = 0; i < quota; ++i) {
            auto &candidate = s.rx_prepared[base + i];
            if (candidate.state == 1 && candidate.token == token) {
                entry = &candidate;
                break;
            }
        }
        if (!entry) break;
        if (!batch.has_room(view.bytes) && !flush()) break;
        cx5_native::RdmaNetwork::RxCopy copy = entry->copy;
        *entry = State::RxPreparedEntry{};
        cx5::EthernetReceiveStage stage = cx5::EthernetReceiveStage::none;
        int error = 0;
        const auto prep = s.network.prepare_rx(batch, view, stage, error, &copy);
        if (prep == cx5_native::RdmaNetwork::RxPrepState::prepared) {
            ring.retire();
            ++listed;
            listed_bytes += view.bytes;
            continue;
        }
        // The copy is consumed either way. A retryable head stays staged for
        // the parent; a metadata fault drops this frame and is published by
        // the parent after the join.
        ++tally.failures;
        if (prep == cx5_native::RdmaNetwork::RxPrepState::terminal) {
            ring.retire();
            tally.terminal = true;
        }
        break;
    }
    (void)flush();
    IOLockUnlock(s.rx_deliver_lock);
}

void RealMLX5CX5Native::purge_rx_prepare(State &s) {
    // Modes 0/1 and a generation with no cache have no owned workers or
    // slots; skip the worker fold and slot sweep entirely.
    if (!s.rx_prepare_workers || !s.rx_prepare_quota) return;
    const unsigned workers = s.rx_prepare_workers < cx5_native::Hca::EthernetQueues::ethernet_rx_workers_max
                                 ? s.rx_prepare_workers
                                 : cx5_native::Hca::EthernetQueues::ethernet_rx_workers_max;
    // Every helper is already gated and joined when this runs; fold what it
    // measured before dropping the copies.
    for (unsigned i = 0; i < workers; ++i)
        fold_rx_prepare(s, i);
    unsigned slots = workers * s.rx_prepare_quota;
    if (slots > cx5::ethernet_rx_ready_slots) slots = cx5::ethernet_rx_ready_slots;
    for (unsigned i = 0; i < slots; ++i) {
        auto &entry = s.rx_prepared[i];
        if (entry.state) {
            cx5_native::RdmaNetwork::discard_rx_copy(entry.copy);
            ++s.rx_prepare_cache_discards;
        }
        entry = State::RxPreparedEntry{};
    }
}

RealMLX5CX5Native::RxPreparedTake RealMLX5CX5Native::take_rx_prepared(State &s, unsigned worker, uint64_t token) {
    RxPreparedTake result{};
    if (!token || !s.rx_prepare_quota || worker >= s.rx_prepare_workers) return result;
    const unsigned base = worker * s.rx_prepare_quota;
    if (base + s.rx_prepare_quota > cx5::ethernet_rx_ready_slots) return result;
    for (unsigned i = 0; i < s.rx_prepare_quota; ++i) {
        auto &entry = s.rx_prepared[base + i];
        if (!entry.state || entry.token != token) continue;
        // Ownership moves out exactly once, success or failure.
        result.copy = entry.copy;
        result.copied = entry.state == 1;
        result.source = entry.source;
        result.found = true;
        entry = State::RxPreparedEntry{};
        return result;
    }
    return result;
}

void RealMLX5CX5Native::prepare_rx_prefix(State &s, unsigned worker, unsigned source) {
    if (!s.rx_prepare_parallel() || !s.rx_prepare_quota || worker >= s.rx_prepare_workers ||
        worker >= cx5_native::Hca::EthernetQueues::ethernet_rx_workers_max)
        return;
    // A pending head owns the retry budget: no shard speculates until the
    // parent delivers it or exhausts its attempts. The parent holds control_
    // for the whole ticket, so this read is stable while the helper runs.
    if (s.rx_pending) return;
    // The parent samples admission and every RQ fault before dispatch and
    // publishes this one boolean for the wave. A helper must never read
    // another shard's RQ flags, which other tickets write concurrently.
    if (!s.rx_prepare_spec_allowed) return;
    const unsigned quota = s.rx_prepare_quota;
    const unsigned base = worker * quota;
    if (base + quota > cx5::ethernet_rx_ready_slots) return;
    auto note_discard = [&]() {
        if (source == 0) {
            ++s.rx_prepare_cache_discards;
            return;
        }
        auto &timing = source == 2 ? s.rx_worker[worker].prep_takeover : s.rx_worker[worker].prep_helper;
        ++timing.discards;
    };
    auto purge_slice = [&]() {
        for (unsigned i = 0; i < quota; ++i) {
            auto &entry = s.rx_prepared[base + i];
            if (!entry.state) continue;
            cx5_native::RdmaNetwork::discard_rx_copy(entry.copy);
            note_discard();
            entry = State::RxPreparedEntry{};
        }
    };
    auto &ring = s.eth_queues.rx_shard(worker);
    const unsigned queued = ring.count();
    if (!queued) {
        purge_slice();
        return;
    }
    const unsigned limit = queued < quota ? queued : quota;
    // Drop copies whose frame is no longer in this shard's bounded prefix;
    // an empty ring therefore purges every stale entry.
    for (unsigned i = 0; i < quota; ++i) {
        auto &entry = s.rx_prepared[base + i];
        if (!entry.state) continue;
        bool present = false;
        for (unsigned off = 0; off < limit; ++off) {
            cx5::EthernetRxRing::View view{};
            uint64_t token = 0;
            if (!ring.peek_offset(view, off, token)) break;
            if (token == entry.token) {
                present = true;
                break;
            }
        }
        if (present) continue;
        cx5_native::RdmaNetwork::discard_rx_copy(entry.copy);
        note_discard();
        entry = State::RxPreparedEntry{};
    }
    for (unsigned off = 0; off < limit; ++off) {
        cx5::EthernetRxRing::View view{};
        uint64_t token = 0;
        if (!ring.peek_offset(view, off, token)) break;
        bool cached = false, failed = false;
        int free_slot = -1;
        for (unsigned i = 0; i < quota; ++i) {
            auto &entry = s.rx_prepared[base + i];
            if (entry.state && entry.token == token) {
                cached = true;
                failed = entry.state == 2;
                break;
            }
            if (!entry.state && free_slot < 0) free_slot = int(i);
        }
        if (cached) {
            // A cached failure ends the contiguous prefix; no follower past
            // it can be delivered before the retry resolves.
            if (failed) break;
            continue;
        }
        if (free_slot < 0) break;
        auto &entry = s.rx_prepared[base + unsigned(free_slot)];
        const bool clock = s.rx_prepare_timed();
        const uint64_t stamp = clock ? uptime_nanoseconds() : 0;
        const bool copied = cx5_native::RdmaNetwork::copy_rx(entry.copy, view);
        const uint64_t elapsed = clock ? uptime_nanoseconds() - stamp : 0;
        entry.token = token;
        entry.state = uint8_t(copied ? 1 : 2);
        entry.source = uint8_t(source);
        if (source == 0) {
            s.rx_prepare.copy_ns += elapsed;
            if (copied) {
                ++s.rx_prepare.copy_units;
                s.rx_prepare.copy_bytes += view.bytes;
            } else
                ++s.rx_prepare.copy_failures;
        } else {
            auto &timing = source == 2 ? s.rx_worker[worker].prep_takeover : s.rx_worker[worker].prep_helper;
            timing.ns += elapsed;
            if (copied) {
                ++timing.units;
                timing.bytes += view.bytes;
            } else
                ++timing.failures;
        }
        // A failed allocation or copy ends this pass and the prefix.
        if (!copied) break;
    }
}

bool RealMLX5CX5Native::signal_rx_worker(unsigned worker) {
    if (!state_ || worker == 0 || worker >= state_->rx_worker_count ||
        __atomic_load_n(&state_->rx_worker_stop, __ATOMIC_ACQUIRE))
        return false;
    auto &w = state_->rx_worker[worker];
    if (!w.lock || !w.source) return false;
    bool notify = false;
    IOLockLock(w.lock);
    if (!w.ticket && !__atomic_load_n(&state_->rx_worker_stop, __ATOMIC_ACQUIRE)) {
        w.ticket = true;
        notify = true;
    }
    IOLockUnlock(w.lock);
    if (notify) w.source->interruptOccurred(nullptr, nullptr, 0);
    return notify;
}
unsigned RealMLX5CX5Native::poll_rx_shard(State &s, unsigned worker, bool takeover) {
    if (!s.eth_queues.live || s.eth_queues.rx_workers < 2 || worker >= s.eth_queues.rx_workers) return 0;
    unsigned consumed = 0;
    (void)s.hca.ethernet_ip_rx_poll_shard(s.eth_queues, worker, s.eth_queues.rx_workers, &consumed);
    auto &w = s.rx_worker[worker];
    w.cqes += consumed;
    if (worker) {
        if (takeover)
            w.takeover_cqes += consumed;
        else
            w.helper_cqes += consumed;
    }
    return consumed;
}
bool RealMLX5CX5Native::join_or_takeover_rx_worker(State &s, unsigned worker) {
    if (worker == 0 || worker >= s.rx_worker_count) return false;
    auto &w = s.rx_worker[worker];
    if (!w.lock) return false;
    // If the helper claimed the ticket this waits for its bounded poll. If the
    // ticket is still present, the parent runs that shard exactly once.
    IOLockLock(w.lock);
    [[maybe_unused]] bool takeover = false;
    if (w.ticket && !__atomic_load_n(&s.rx_worker_stop, __ATOMIC_ACQUIRE)) {
        w.ticket = false;
        (void)poll_rx_shard(s, worker, true);
        takeover = true;
    } else {
        w.ticket = false;
    }
    if (takeover && s.rx_prepare_parallel()) prepare_rx_prefix(s, worker, 2);
    if (takeover) deliver_rx_prefix(s, worker);
    IOLockUnlock(w.lock);
    // Fold the helper's and the takeover's private copy time only after the
    // join; no shared counter is written from a helper thread. Modes 0/1 run
    // no speculative copies, so they skip the fold entirely.
    if (s.rx_prepare_parallel()) fold_rx_prepare(s, worker);
    return true;
}
// One wave of receive polling across the helper threads: wake each, poll
// this thread's share meanwhile, and wait for all of them. Returns how many
// completions the wave took.
unsigned RealMLX5CX5Native::service_rx_worker_tickets(State &s) {
    if (__atomic_load_n(&s.rx_worker_stop, __ATOMIC_ACQUIRE) || s.rx_worker_count < 2) return 0;
    // Snapshot every baseline before any ticket is signalled: a fast helper can
    // finish and increment cqes before the parent reaches its join loop.
    uint64_t before[cx5_native::Hca::EthernetQueues::ethernet_rx_workers_max]{};
    for (unsigned i = 1; i < s.rx_worker_count; ++i)
        before[i] = s.rx_worker[i].cqes;
    const bool timing = s.rx_prepare_timed();
    // Every ticket from the previous wave is joined here, so this is the one
    // safe place to scan all RQ fault flags. The gate then covers the whole
    // wave without a helper reading another shard. It is decided before the
    // dispatch stamp so ParentDispatchNs stays a signal-only span.
    s.rx_prepare_spec_allowed = s.rx_prepare_parallel() && !s.rx_pending && s.network.rx_prepare_admitted() &&
                                !s.network.lro_raw_faulted() && !s.eth_queues.rx_faulted();
    uint64_t stamp = timing ? uptime_nanoseconds() : 0;
    for (unsigned i = 1; i < s.rx_worker_count; ++i)
        (void)signal_rx_worker(i);
    if (timing) {
        const uint64_t now = uptime_nanoseconds();
        s.rx_prepare.parent_dispatch_ns += now - stamp;
        stamp = now;
    }
    __atomic_store_n(&s.rx_parent_polling, true, __ATOMIC_RELEASE);
    const unsigned parent = poll_rx_shard(s, 0, false);
    __atomic_store_n(&s.rx_parent_polling, false, __ATOMIC_RELEASE);
    if (timing) {
        const uint64_t now = uptime_nanoseconds();
        s.rx_prepare.parent_poll_ns += now - stamp;
    }
    // Shard zero is the parent's own slice and is prepared after its poll.
    // Its copy time belongs to ParentCopyNs, not to the join span below.
    if (s.rx_prepare_parallel()) prepare_rx_prefix(s, 0, 0);
    deliver_rx_prefix(s, 0);
    unsigned total = parent;
    const uint64_t join_stamp = timing ? uptime_nanoseconds() : 0;
    for (unsigned i = 1; i < s.rx_worker_count; ++i) {
        (void)join_or_takeover_rx_worker(s, i);
        total += unsigned(s.rx_worker[i].cqes - before[i]);
    }
    if (timing) s.rx_prepare.join_ns += uptime_nanoseconds() - join_stamp;
    // Shard 0 has no join; fold the parent's own tally here.
    if (s.rx_prepare_parallel()) fold_rx_prepare(s, 0);
    s.rx_prepare_spec_allowed = false;
    // All tickets are joined, so a CQ fault can be observed without racing a
    // helper. Purge speculative followers but leave the ordinary, ordered
    // delivery of healthy staged frames to the caller.
    if (s.rx_prepare_parallel() && (s.network.lro_raw_faulted() || s.eth_queues.rx_faulted())) purge_rx_prepare(s);
    return total;
}

bool RealMLX5CX5Native::service_rx_queues(State &s, unsigned &consumed) {
    consumed = 0;
    if (!s.verbs.ethernet_admitted()) return false;
    if (s.network.lro_raw_faulted()) return false;
    if (s.eth_queues.rx_workers > 1) {
        consumed = service_rx_worker_tickets(s);
        bool staged = false;
        for (unsigned worker = 0; worker < s.eth_queues.rx_workers; ++worker)
            staged = staged || s.eth_queues.rx_shard(worker).count() > 0;
        return consumed > 0 || staged;
    }
    const unsigned count = s.eth_queues.rx_count;
    uint32_t before[cx5_native::Hca::EthernetQueues::ethernet_rx_queues_max]{};
    for (unsigned i = 0; i < count; ++i)
        before[i] = s.eth_queues.rx[i].completions;
    // The single-worker path polls every RX queue in one call; time it as the
    // parent poll so the clocked modes cover both worker geometries.
    const bool timing = s.rx_prepare_timed();
    const uint64_t stamp = timing ? uptime_nanoseconds() : 0;
    const bool any = s.verbs.ethernet_rx_service(s.eth_queues);
    if (timing) s.rx_prepare.parent_poll_ns += uptime_nanoseconds() - stamp;
    uint32_t total = 0;
    for (unsigned i = 0; i < count; ++i)
        total += uint32_t(s.eth_queues.rx[i].completions - before[i]);
    consumed = total;
    s.rx_worker[0].cqes += total;
    return any || total > 0 || s.eth_queues.rx_ring.count() > 0;
}

// The Ethernet data path's service pass, from the interrupt, the 1 ms
// continuation or the watchdog: take received frames and hand them to the
// stack, send what is queued, take send completions, and arm the interrupt
// again. Bounded: work left over asks for a continuation and never loops
// here. Also where a receive fault is noticed and the engine retired.
bool RealMLX5CX5Native::service_data_path(bool from_interrupt) {
    if (!state_ || stopping_) return false;
    auto &s = *state_;
    const uint64_t now = uptime_nanoseconds();
    // No mutable topology is read before the lifecycle lock. A missed
    // try-lock schedules one coalesced 1 ms continuation; it never blocks the
    // workloop and the watchdog remains the backstop.
    if (!control_ || !IOLockTryLock(control_)) {
        ++s.service_skips;
        s.service_continue = true;
        s.service_productive = false;
        return false;
    }
    if (s.eth_stage != cx5::EthernetStage::ip || s.eth_queues.mode != cx5_native::Hca::EthernetQueues::Mode::ip ||
        !s.network.data_path()) {
        IOLockUnlock(control_);
        return false;
    }
    if (s.service_stamp && now > s.service_stamp) {
        const uint64_t gap = now - s.service_stamp;
        if (gap > s.service_gap_max) s.service_gap_max = gap;
    }
    s.service_stamp = now;
    if (from_interrupt)
        ++s.irq_service;
    else
        ++s.watchdog_service;
    // Neither half waits for the RDMA data lock: RX takes only the Ethernet
    // data lock and never the verbs lock, TX tries the verbs lock for the
    // shared UAR and defers when it is busy, and the counter snapshot is
    // Ethernet-lock-only. A deferred frame stays queued for the next tick.
    bool tx_deferred = false;
    unsigned initial_consumed = 0;
    const bool initial_more = service_rx_queues(s, initial_consumed);
    (void)s.verbs.ethernet_tx_service(s.eth_queues, &tx_deferred);
    uint32_t confirmed_packets = 0, confirmed_bytes = 0;
    (void)s.verbs.ethernet_try_take_confirmed(s.eth_queues, confirmed_packets, confirmed_bytes);
    // FIFO depth is sampled under its own spinlock; the age is the longest
    // continuous time the queue stayed non-empty (a starvation signal).
    const bool tx_pending = s.verbs.ethernet_tx_pending(s.eth_queues) != 0;
    if (tx_pending) {
        if (!s.tx_pending_stamp) s.tx_pending_stamp = now;
        const uint64_t age = now > s.tx_pending_stamp ? now - s.tx_pending_stamp : 0;
        if (age > s.tx_pending_max) s.tx_pending_max = age;
    } else {
        s.tx_pending_stamp = 0;
    }
    const bool rx_fault = s.eth_queues.rx_faulted();
    // Snapshot only. An ordinary CQ fault does not stop healthy delivery and
    // has no deferred stop; the joined wave already purged speculative
    // followers, so there is nothing to clean here.
    const bool tx_fault = s.eth_queues.tx_faulted();
    const uint32_t fault_gen = s.eth_layout_gen;
    const bool software_lro = s.eth_queues.lro_software;
    const unsigned passes = software_lro ? s.eth_queues.rx_poll_policy.drain_passes : 32u;
    const bool interrupt_live = interrupt_mode_;
    IOLockUnlock(control_);
    if (confirmed_packets) s.network.confirm_output(confirmed_packets, confirmed_bytes);
    bool need_continue = tx_deferred;
    bool productive = initial_consumed > 0;
    // Deliver the initial poll before the extra passes. Polling again against
    // an already-full ring would look like zero CQE progress and abandon a
    // perfectly productive wave. A full ring with no CQE is not itself
    // progress; only a completed delivery is.
    {
        bool delivery_pending = false;
        deliver_frames(&delivery_pending);
        if (delivery_pending)
            need_continue = true;
        else if (initial_more)
            productive = true;
    }
    // A wave can be larger than one 64-slot staging ring. Poll at most the
    // generation policy's cap CQEs per RQ per pass, deliver between passes,
    // and rotate RX through the HCA's rx_rr. The pass count is fixed so this
    // cannot spin; if it ends with work left, one coalesced 1 ms continuation
    // finishes it without an arrival.
    for (unsigned pass = 0; pass < passes; ++pass) {
        if (!control_ || !IOLockTryLock(control_)) {
            need_continue = true;
            break;
        }
        const bool live = s.eth_stage == cx5::EthernetStage::ip &&
                          s.eth_queues.mode == cx5_native::Hca::EthernetQueues::Mode::ip && s.network.data_path() &&
                          !s.network.lro_raw_faulted();
        bool more_rx = false, deferred = false;
        bool delivery_pending = false;
        unsigned step_cq = 0;
        if (live) {
            more_rx = service_rx_queues(s, step_cq);
            (void)s.verbs.ethernet_tx_service(s.eth_queues, &deferred);
        }
        IOLockUnlock(control_);
        if (!live) break;
        if (more_rx) {
            deliver_frames(&delivery_pending);
            if (delivery_pending) need_continue = true;
        }
        {
            bool faulted = false, known = false;
            if (control_ && IOLockTryLock(control_)) {
                faulted = s.network.lro_raw_faulted();
                known = true;
                IOLockUnlock(control_);
            }
            if (faulted) break;
            if (!known) {
                need_continue = true;
                s.service_continue = true;
                break;
            }
        }
        if (deferred) need_continue = true;
        if (step_cq) productive = true;
        // A deferred TX try-lock retries on the coalesced timer, not in a tight
        // sequence of passes. Only RX work justifies another immediate pass.
        if (!more_rx) break;
        if (step_cq == 0) {
            // No CQE progress. If delivery freed the ring, this pass was
            // productive and the next pass can consume it. Only a still-full
            // ring or a refused delivery asks for a bounded retry.
            if (delivery_pending) {
                need_continue = true;
                break;
            }
            productive = true;
        }
        if (pass + 1 == passes && (more_rx || step_cq || deferred)) need_continue = true;
    }
    // Drain any event that arrived while the pass ran, then arm and recheck:
    // a completion in the poll-to-arm window can otherwise be left with no
    // later notification. Bounded to two passes; a miss or remaining work
    // asks for the same 1 ms continuation instead of waiting for the watchdog.
    if (interrupt_live) {
        for (unsigned pass = 0; pass < 2; ++pass) {
            bool live = false, eq_rx = false, eq_tx = false, deferred = false;
            if (!control_ || !IOLockTryLock(control_)) {
                need_continue = true;
                break;
            }
            live = s.eth_stage == cx5::EthernetStage::ip &&
                   s.eth_queues.mode == cx5_native::Hca::EthernetQueues::Mode::ip && s.network.data_path() &&
                   !s.network.lro_raw_faulted();
            if (live) {
                (void)s.verbs.ethernet_eq_drain(s.eth_queues, eq_rx, eq_tx);
                const bool armed = s.verbs.ethernet_arm(s.eth_queues, true, true);
                note_arm(s, armed);
                if (!armed) live = false;
            }
            IOLockUnlock(control_);
            if (!live) break;
            bool more_rx = false, more_tx = false;
            unsigned step_cq = 0;
            if (!control_ || !IOLockTryLock(control_)) {
                need_continue = true;
                break;
            }
            live = s.eth_stage == cx5::EthernetStage::ip &&
                   s.eth_queues.mode == cx5_native::Hca::EthernetQueues::Mode::ip && s.network.data_path() &&
                   !s.network.lro_raw_faulted();
            if (live) {
                more_rx = service_rx_queues(s, step_cq);
                more_tx = s.verbs.ethernet_tx_service(s.eth_queues, &deferred);
            }
            IOLockUnlock(control_);
            if (!live) break;
            if (more_rx) {
                bool delivery_pending = false;
                deliver_frames(&delivery_pending);
                if (delivery_pending) need_continue = true;
            }
            if (deferred) need_continue = true;
            if (!more_rx && !more_tx && !deferred) break;
            if (pass + 1 == 2) need_continue = true;
        }
    }
    // A preparation failure or a staged list left by a busy delivery keeps the
    // continuation alive even when every CQE was consumed; otherwise no
    // interrupt remains to retry it until the watchdog. The same bounded
    // try/budget path above prevents spinning.
    {
        bool delivery_pending = false;
        deliver_frames(&delivery_pending);
        if (delivery_pending) need_continue = true;
    }
    if (need_continue && !stopping_) {
        s.service_continue = true;
        s.service_productive = productive;
    } else {
        s.service_productive = false;
    }
    if (rx_fault || tx_fault) {
        if (!control_ || !IOLockTryLock(control_)) {
            s.service_continue = true;
            s.service_productive = false;
        } else {
            if (s.eth_layout_gen == fault_gen && s.eth_stage == cx5::EthernetStage::ip &&
                s.eth_queues.mode == cx5_native::Hca::EthernetQueues::Mode::ip) {
                if ((rx_fault && !s.rx_fault_published) || (tx_fault && !s.tx_fault_published)) {
                    profile_fault(s);
                    const uint32_t publishing = s.rx_sample_gen + 1;
                    setProperty("RealMLX5EthRxGen", publishing, 32);
                    removeProperty("RealMLX5EthRxPollV2");
                    if (rx_fault && !s.rx_fault_published) {
                        s.rx_fault_published = true;
                        setProperty("RealMLX5EthRxFault", true);
                        IOLog("realmlx5 native: Ethernet RX completion fault; affected RQ stopped\n");
                    }
                    if (tx_fault && !s.tx_fault_published) {
                        s.tx_fault_published = true;
                        setProperty("RealMLX5EthTxFault", true);
                        IOLog("realmlx5 native: Ethernet TX completion fault; posting stopped\n");
                    }
                    s.rx_sample_gen = publishing + 1;
                    setProperty("RealMLX5EthRxGen", s.rx_sample_gen, 32);
                }
            }
            IOLockUnlock(control_);
        }
    }
    bool raw_fault = false, raw_known = false;
    if (control_ && IOLockTryLock(control_)) {
        raw_fault = s.network.lro_raw_faulted();
        raw_known = true;
        IOLockUnlock(control_);
    }
    if (raw_fault) {
        if (s.system_controller) {
            // This callback holds a packet pin. Fence now, then let the
            // independent publisher join helpers and withdraw capabilities.
            s.system_controller->closeTx();
            s.network.data_path(false);
            s.system_controller->packets.fence();
            __atomic_store_n(&s.system_raw_stop, true, __ATOMIC_RELEASE);
            return false;
        }
        // Deferred teardown outside the delivery callback: stop admission,
        // quiesce receive, remove steering, withdraw LRO, then destroy the
        // queues/TIR. If a step fails, retain ownership and publish it.
        if (!control_ || !IOLockTryLock(control_)) {
            ++s.service_skips;
            s.service_continue = true;
            s.service_productive = false;
            return false;
        }
        if (!s.network.lro_raw_faulted() || s.eth_stage != cx5::EthernetStage::ip) {
            IOLockUnlock(control_);
            return false;
        }
        if (s.lro_stop_done) {
            IOLockUnlock(control_);
            return false;
        }
        s.lro_stop_done = true;
        const uint64_t fault_count = s.network.lro_raw_faults();
        // The one-shot test was consumed by this fault (or is void with it).
        // Clear the request now even if the deferred stop must be retried; the
        // fault indication and count below remain visible.
        s.eth_lro_test_fault_once = false;
        s.network.lro_test_fault_clear();
        setProperty("RealMLX5EthLroTestFaultOnce", false);
        bool ok = true;
        interrupt_mode_ = false;
        discard_pending_frame(s);
        teardown_rx_worker_loops();
        publish_queue_layout();
        s.network.data_path(false);
        ensure_tx_kick(false);
        setProperty("RealMLX5EthIP", false);
        setProperty("RealMLX5EthRxStarted", false);
        if (interrupt_) interrupt_->disable();
        if (interrupt2_) interrupt2_->disable();
        if (s.eth_queues.mode == cx5_native::Hca::EthernetQueues::Mode::ip) {
            purge_rx_prepare(s);
            ok = s.verbs.ethernet_ip_stop(s.eth_queues);
        }
        if (ok) capture_stop_drops(s);
        if (ok && s.eth_queues.rx_live) ok = s.hca.ethernet_rx_stop(s.eth_queues);
        if (ok && s.eth_steering.owned) ok = s.verbs.ethernet_unsteer_teardown(s.eth_steering);
        if (ok) setProperty("RealMLX5EthSteering", "removed");
        const bool lro_down = ok ? s.network.set_lro(false) : false;
        setProperty("RealMLX5EthLroAdvertised", s.network.lro_advertised());
        if (!lro_down || s.network.lro_advertised()) {
            s.lro_withdraw_failed = true;
            ok = false;
        }
        if (ok && s.eth_queues.owned) {
            purge_rx_prepare(s);
            ok = s.verbs.ethernet_teardown(s.eth_queues);
        }
        if (ok) publish_queue_layout();
        setProperty("RealMLX5EthLroRawFaults", fault_count, 64);
        setProperty("RealMLX5EthLroOffloadFault", s.network.lro_offload_faulted());
        // Guarded delivery is false after a fault whether or not the deferred
        // stop completed; the sampler keeps publishing the retained count.
        setProperty("RealMLX5EthLroKpi", s.network.lro_delivery_available());
        setProperty("RealMLX5EthQueuesLive", s.eth_queues.live);
        setProperty("RealMLX5EthQueuesOwned", s.eth_queues.owned);
        if (ok) {
            // Only a fully confirmed stop clears the configuration. A failed
            // step keeps the ip stage and ownership so the administrative
            // stop can retry the same teardown.
            setProperty("RealMLX5EthSteering", "removed");
            setProperty("RealMLX5EthRxStarted", false);
            s.eth_stage = cx5::EthernetStage::off;
            setProperty("RealMLX5EthernetStage", "off");
            s.eth_lro = false;
            s.eth_lro_experimental = false;
            s.eth_lro_general = false;
            s.eth_lro_flow = {};
            s.eth_lro_software = false;
            // Withdraw the raw configuration but retain the fault count so it
            // remains visible until an explicit rearm or clear.
            s.network.lro_raw_disable();
            setProperty("RealMLX5EthLro", false);
            setProperty("RealMLX5EthLroExperimental", false);
            setProperty("RealMLX5EthLroGeneral", false);
            setProperty("RealMLX5EthLroSoftware", false);
            setProperty("RealMLX5EthLroLocal", uint32_t(0), 32);
            setProperty("RealMLX5EthLroPeer", uint32_t(0), 32);
            setProperty("RealMLX5EthLroPort", uint32_t(0), 32);
            setProperty("RealMLX5EthLroPeerPort", uint32_t(0), 32);
            setProperty("RealMLX5EthLroRawKpi", false);
            setProperty("RealMLX5EthLroRawGuard", false);
            setProperty("RealMLX5EthLroKpi", s.network.lro_delivery_available());
            // A confirmed fault withdrawal resets only a named session and
            // preserves the retained fault count. Manual behavior is unchanged.
            if (s.eth_profile != State::EtherProfile::none) profile_reset(s);
            s.eth_probed = false;
        }
        if (!ok)
            setProperty("RealMLX5EthernetRefusal", "lro-fault-stop-failed");
        else if (s.lro_withdraw_failed)
            setProperty("RealMLX5EthernetRefusal", "lro-withdraw-failed");
        else
            setProperty("RealMLX5EthernetRefusal", "none");
        IOLockUnlock(control_);
        IOLog("realmlx5 native: LRO metadata fault; deferred stop%s\n", ok ? "" : " failed");
    } else if (!raw_known) {
        s.service_continue = true;
        s.service_productive = false;
    }
    // Any successful pass - interrupt or watchdog - ends the contention burst.
    s.irq_retries = 0;
    return true;
}

IOWorkLoop *RealMLX5CX5Native::getWorkLoop() const {
    return workloop_;
}
bool RealMLX5CX5Native::start(IOService *parent) {
    // The bundle also requires explicit lab enablement; merely loading it
    // must not take the currently working DriverKit device away.
    // Any build of macOS 27: an audited one is named in the registry, any
    // other is marked RealMLX5BuildAudited = No. (Until 1.0rc of 2026-12-27
    // this asked for an audited build, so on any other the card was left to
    // Apple's Ethernet driver without a word.)
    const char *verified_build = cx5_native::verified_build_name();
    if (!cx5_native::supported_build() || getProperty("RealMLX5LabEnabled") != kOSBooleanTrue) {
        // Said on the card's own entry, where `ioreg` shows it: the card
        // goes to Apple's Ethernet driver, and nothing else would say why.
        if (parent)
            parent->setProperty("RealMLX5NativeDeclined",
                                cx5_native::supported_build() ? "not enabled" : "not macOS 27");
        return false;
    }
    if (!IOService::start(parent)) return false;
    auto *pci = OSDynamicCast(IOPCIDevice, parent);
    if (!pci) {
        IOService::stop(parent);
        return false;
    }
    state_ = new State{};
    fault_closed_ = false;
    if (!state_) {
        IOService::stop(parent);
        return false;
    }
    auto &s = *state_;
    const char *stage = "workloop";
    // Every supported function is an ordinary macOS Ethernet service.
    uint16_t jumbo_mtu = 9000;
    parent->setProperty("RealMLX5NativeVersion", REALMLX5_VERSION);
    workloop_ = IOWorkLoop::workLoop();
    control_ = IOLockAlloc();
    timer_ = IOTimerEventSource::timerEventSource(kIOTimerEventSourceOptionsPriorityWorkLoop, this, poll);
    if (!workloop_ || !control_ || !timer_ || workloop_->addEventSource(timer_)) goto failure;
    // One MSI-X vector per Ethernet event queue: vector 0 reports transmit and
    // receive queue 0, vector 1 receive queue 1. A platform that grants only
    // one keeps the polled-shared arrangement; a missing vector is never a
    // data-path failure.
    // A third vector, where granted, reports RDMA completion events and
    // nothing else; without it completion channels are refused.
    three_vectors_ = pci->configureInterrupts(kIOInterruptTypePCIMessagedX, 3, 3) == kIOReturnSuccess;
    if (three_vectors_ || pci->configureInterrupts(kIOInterruptTypePCIMessagedX, 2, 2) == kIOReturnSuccess) {
        interrupt_ = IOInterruptEventSource::interruptEventSource(this, interrupt_action, pci, 0);
        if (interrupt_ && workloop_->addEventSource(interrupt_)) {
            workloop_->removeEventSource(interrupt_);
            interrupt_->release();
            interrupt_ = nullptr;
        }
        if (interrupt_) {
            interrupt2_ = IOInterruptEventSource::interruptEventSource(this, interrupt_action, pci, 1);
            if (interrupt2_ && workloop_->addEventSource(interrupt2_)) {
                workloop_->removeEventSource(interrupt2_);
                interrupt2_->release();
                interrupt2_ = nullptr;
            }
        }
    } else if (pci->configureInterrupts(kIOInterruptTypePCIMessagedX, 1, 1) == kIOReturnSuccess) {
        interrupt_ = IOInterruptEventSource::interruptEventSource(this, interrupt_action, pci, 0);
        if (interrupt_ && workloop_->addEventSource(interrupt_)) {
            workloop_->removeEventSource(interrupt_);
            interrupt_->release();
            interrupt_ = nullptr;
        }
    }
    if (three_vectors_ && interrupt_ && interrupt2_) {
        interrupt3_ = IOInterruptEventSource::interruptEventSource(this, completion_action, pci, 2);
        if (interrupt3_ && workloop_->addEventSource(interrupt3_)) {
            workloop_->removeEventSource(interrupt3_);
            interrupt3_->release();
            interrupt3_ = nullptr;
        }
    }
    s.hca.completion_vector = interrupt3_ ? 2 : 0xff;
    setProperty("RealMLX5EthMSIX", interrupt_ != nullptr);
    setProperty("RealMLX5EthMSIXVectors", interrupt2_ ? 2 : interrupt_ ? 1 : 0, 32);
    timer_attached_ = true;
    stage = "hca-start";
    // Userspace queues are an explicit lab option: the firmware must grant
    // 16 KiB UAR pages first, and the property only requests the attempt.
    s.hca.user_queues_requested = getProperty("RealMLX5UserQueues") == kOSBooleanTrue;
    // Userspace BlueFlame additionally lets a user-post context map its UAR
    // page write-combined; granted only once kernel BlueFlame is enabled.
    s.hca.user_blueflame_requested = getProperty("RealMLX5UserBlueFlame") == kOSBooleanTrue;
    // Lab knobs for the tunnel-read cost: relaxed-ordering memory keys and
    // per-packet acknowledgement requests; both default off.
    s.hca.relaxed_ordering_requested = getProperty("RealMLX5RelaxedOrdering") == kOSBooleanTrue;
    s.hca.ack_request_every_packet = getProperty("RealMLX5AckRequestEveryPacket") == kOSBooleanTrue;
    // Lab knob: the PCIe maximum payload size of the card and its whole path,
    // set before the card does any I/O; 0, the default, leaves the platform's.
    s.hca.max_payload_requested = 0;
    if (auto *number = OSDynamicCast(OSNumber, getProperty("RealMLX5MaxPayloadBytes")))
        s.hca.max_payload_requested = number->unsigned32BitValue();
    // With the lab option for aggregating the two ports, the event queue is
    // also asked for the port's link changes; without it, made as ever.
    s.hca.port_events_requested = getProperty("RealMLX5LinkAggregation") == kOSBooleanTrue;
    {
        const int asked = __atomic_load_n(&paging_asked, __ATOMIC_RELAXED);
        s.hca.paging_requested = asked < 0 ? getProperty("RealMLX5OnDemandPaging") == kOSBooleanTrue : asked != 0;
    }
    if (!s.hca.attach_and_start(pci, this)) goto failure;
    setProperty("RealMLX5MaxPayloadRequested", s.hca.max_payload_requested, 32);
    s.wire_credit_enabled = getProperty("RealMLX5WireCredit") == kOSBooleanTrue;
    s.hca.user_steering_allowed = getProperty("RealMLX5UserSteering") == kOSBooleanTrue;
    setProperty("RealMLX5WireCreditState", s.wire_credit_enabled ? "waiting for the first reading" : "off");
    setProperty("RealMLX5MaxPayloadApplied", s.hca.transport.max_payload_applied(), 32);
    setProperty("RealMLX5MaxPayloadNote", s.hca.payload_note);
    setProperty("RealMLX5CompletionEvents", s.hca.completion_events);
    setProperty("RealMLX5ObjectEvents", s.hca.async_events);
    // What firmware says it can do, as it reports it: for deciding what a
    // process may later be offered. Read once; trailing zeros are dropped.
    {
        static const struct {
            unsigned type;
            const char *name;
        } pages[] = {{0, "RealMLX5CapGeneral"},     {1, "RealMLX5CapEthernet"},       {7, "RealMLX5CapFlowTable"},
                     {0x20, "RealMLX5CapGeneral2"}, {0xf, "RealMLX5CapDeviceMemory"}, {2, "RealMLX5CapOdp"}};
        uint8_t *page = static_cast<uint8_t *>(IOMallocData(4096));
        for (const auto &entry : pages) {
            if (!page || !s.hca.capability_page(entry.type, page)) continue;
            unsigned bytes = 4096;
            while (bytes && !page[bytes - 1])
                --bytes;
            if (OSData *data = OSData::withBytes(page, bytes)) {
                setProperty(entry.name, data);
                data->release();
            }
            // Link aggregation, as this function is offered it: read and shown, not used.
            if (!entry.type) {
                // wol_s, wol_g, wol_a, wol_b, wol_m, wol_u, wol_p: the low seven
                // bits of byte 59, one place below the command's mode bits.
                s.hca.wake_supported = uint8_t((page[59] & 0x7f) << 1);
                const cx5::LagCaps lag = cx5::lag_caps(page, 4096);
                s.lag_caps = lag;
                setProperty("RealMLX5LagCapable", lag.capable());
                setProperty("RealMLX5LagPorts", lag.ports, 32);
                setProperty("RealMLX5LagQueueAffinity", lag.tx_port_affinity);
            }
        }
        if (page) IOFreeData(page, 4096);
    }
    // Aggregating the card's two ports is a lab option, off by default:
    // without it no aggregate command is ever sent and no send queue is
    // told a port. The send queues are made later, with the first stage.
    s.lag_allowed = getProperty("RealMLX5LinkAggregation") == kOSBooleanTrue;
    setProperty("RealMLX5LinkAggregation", s.lag_allowed);
    if (s.lag_allowed && s.lag_caps.capable() && s.lag_caps.tx_port_affinity && pci->getFunctionNumber() < 2)
        s.hca.lag_port = uint8_t(pci->getFunctionNumber() + 1);
    setProperty("RealMLX5LagPort", s.hca.lag_port, 32);
    setProperty("RealMLX5AddressOwn", true);
    setProperty("RealMLX5Promiscuous", "off");
    // An interrupt source is registered by addEventSource but delivers
    // nothing until it is enabled.
    if (interrupt3_ && s.hca.completion_events) interrupt3_->enable();
    setProperty("RealMLX5EthUARPartition", s.hca.ethernet_uar_partitioned());
    // Whether this kernel exposes the LRO segment-count KPI at all.
    // Guarded delivery activation, not kernel capability: false until a
    // verified raw request is made.
    setProperty("RealMLX5EthLroKpi", s.network.lro_delivery_available());
    // No raw lookup while the mode is disabled; the guard runs only when
    // RealMLX5EthLroRawKpi asks for it. The one-shot test is off-stage and
    // defaults off; the fault indication is absent until a fault occurs.
    setProperty("RealMLX5EthLroRawFaults", s.network.lro_raw_faults(), 64);
    setProperty("RealMLX5EthLroRawFault", false);
    setProperty("RealMLX5EthLroTestFaultOnce", false);
    setProperty("RealMLX5EthLroSoftware", false);
    setProperty("RealMLX5UserQueues", s.hca.user_queues);
    setProperty("RealMLX5UserBlueFlame", s.hca.user_blueflame);
    setProperty("RealMLX5RelaxedOrdering", s.hca.relaxed_ordering_requested);
    setProperty("RealMLX5AckRequestEveryPacket", s.hca.ack_request_every_packet);
    // The least time between congestion notifications to one sender, in
    // microseconds, set at every start of a port (so also after a
    // recovery); 0 leaves the card's own value.
    if (auto *number = OSDynamicCast(OSNumber, getProperty("RealMLX5CnpIntervalMicroseconds"))) {
        const uint32_t interval = number->unsigned32BitValue();
        if (interval) setProperty("RealMLX5CnpIntervalApplied", s.hca.set_congestion(2, 2, 0x14, interval));
    }
    publish_congestion(s);
    apply_wake(s);
    {
        // PCIe control state of the device and the tunnel path, and the
        // optional maximum read request size (0 leaves the platform value).
        uint32_t mrrs = 0;
        if (auto *number = OSDynamicCast(OSNumber, getProperty("RealMLX5MaxReadRequestBytes")))
            mrrs = number->unsigned32BitValue();
        char path[512];
        const bool configured = s.hca.transport.configure_pcie(mrrs, path, sizeof(path));
        setProperty("RealMLX5PCIePath", configured ? path : "unavailable");
        setProperty("RealMLX5MaxReadRequestRequested", mrrs, 32);
        setProperty("RealMLX5MaxReadRequestApplied", s.hca.transport.max_read_request_applied(), 32);
    }
    setProperty("RealMLX5UarPageBytes", uint32_t(s.hca.user_queues ? 16384 : 4096), 32);
    // Whether this macOS build is one whose RDMA family was compared with
    // the one the driver was written against (apple_build_ids.h). It runs
    // on any macOS 27 build either way.
    setProperty("RealMLX5BuildAudited", cx5_native::audited_build());
    setProperty("RealMLX5BlueFlameCapable", s.hca.blueflame_capable);
    setProperty("RealMLX5BlueFlameEnabled", s.hca.blueflame_enabled);
    setProperty("RealMLX5BlueFlameBufferBytes", s.hca.blueflame_buffer_bytes, 32);
    setProperty("RealMLX5BlueFlameMapOptions", s.hca.transport.blueflame_map_options(), 32);
    stage = "jumbo-mtu";
    if (s.hca.max_ethernet_mtu < jumbo_mtu) jumbo_mtu = s.hca.max_ethernet_mtu;
    if (!s.hca.configure_ethernet_mtu(jumbo_mtu)) goto failure;
    setProperty("RealMLX5EthernetMTU", s.hca.ethernet_mtu, 32);
    setProperty("RealMLX5FrameAdminMTU", s.hca.frame_admin_mtu, 32);
    setProperty("RealMLX5FrameOperMTU", s.hca.frame_oper_mtu, 32);
    setProperty("RealMLX5VportFrameMTU", s.hca.vport_frame_mtu, 32);
    setProperty("RealMLX5FrameMaxMTU", uint32_t(s.hca.max_ethernet_mtu) + 22, 32);
    stage = "address-interface";
    s.eth_system_owned = true;
    setProperty("RealMLX5EthernetMode", "system");
    setProperty("RealMLX5SystemEthernetState", "configured");
    s.network.bind({this, network_transmit, network_service, network_multicast, network_live});
    setProperty("RealMLX5Transport", "hardware RoCE v2; polled RC; static IPv6 neighbours");
    // The Ethernet path starts logically off and can only be admitted one
    // proven stage at a time.
    setProperty("RealMLX5EthernetStage", cx5::ethernet_stage_name(s.eth_stage));
    setProperty("RealMLX5EthernetRefusal", "none");
    setProperty("RealMLX5EthIP", false);
    // IPv6 steering is separable: the first ip gate compares ARP/IPv4 alone
    // against the RDMA baseline before the IPv6 rules exist.
    s.eth_ipv6 = getProperty("RealMLX5EthIPv6") == kOSBooleanTrue;
    setProperty("RealMLX5EthIPv6", s.eth_ipv6);
    // Queue-count request, driver ceiling and the actual generation. Active is
    // zero until a queue set exists and returns to zero after off/teardown.
    setProperty("RealMLX5EthRssQueues", s.eth_rss_queues, 32);
    setProperty("RealMLX5EthTssQueues", s.eth_tss_queues, 32);
    setProperty("RealMLX5EthRssQueuesMax", cx5_native::Hca::EthernetQueues::ethernet_rx_queues_max, 32);
    setProperty("RealMLX5EthRxWorkers", s.eth_rx_workers, 32);
    setProperty("RealMLX5EthRxWorkersMax", cx5_native::Hca::EthernetQueues::ethernet_rx_workers_max, 32);
    // Requested mode, then the readback. Active stays zero until the live IP
    // path is publishing under the same generation as the counters.
    setProperty("RealMLX5EthRxPrepareMode", s.eth_rx_prepare_mode, 32);
    setProperty("RealMLX5EthRxPrepareModeActive", uint32_t(0), 32);
    setProperty("RealMLX5EthernetProfile", "none");
    setProperty("RealMLX5EthernetProfileActive", "none");
    setProperty("RealMLX5EthRxPrepParentDispatchNs", uint64_t(0), 64);
    setProperty("RealMLX5EthRxPrepParentPollNs", uint64_t(0), 64);
    setProperty("RealMLX5EthRxPrepJoinNs", uint64_t(0), 64);
    setProperty("RealMLX5EthRxPrepParentCopyNs", uint64_t(0), 64);
    setProperty("RealMLX5EthRxPrepParentCopyUnits", uint64_t(0), 64);
    setProperty("RealMLX5EthRxPrepParentCopyBytes", uint64_t(0), 64);
    setProperty("RealMLX5EthRxPrepCopyFailures", uint64_t(0), 64);
    setProperty("RealMLX5EthRxPrepDeliveryNs", uint64_t(0), 64);
    setProperty("RealMLX5EthRxPrepSubmitNs", uint64_t(0), 64);
    setProperty("RealMLX5EthRxPrepSubmitLists", uint64_t(0), 64);
    setProperty("RealMLX5EthRxPrepSubmitUnits", uint64_t(0), 64);
    setProperty("RealMLX5EthRxPrepSubmitFailures", uint64_t(0), 64);
    setProperty("RealMLX5EthRxPrepHelperCopyNs", uint64_t(0), 64);
    setProperty("RealMLX5EthRxPrepHelperCopyUnits", uint64_t(0), 64);
    setProperty("RealMLX5EthRxPrepHelperCopyBytes", uint64_t(0), 64);
    setProperty("RealMLX5EthRxPrepHelperCopyFailures", uint64_t(0), 64);
    setProperty("RealMLX5EthRxPrepTakeoverCopyNs", uint64_t(0), 64);
    setProperty("RealMLX5EthRxPrepTakeoverCopyUnits", uint64_t(0), 64);
    setProperty("RealMLX5EthRxPrepTakeoverCopyBytes", uint64_t(0), 64);
    setProperty("RealMLX5EthRxPrepTakeoverCopyFailures", uint64_t(0), 64);
    setProperty("RealMLX5EthRxPrepCacheDiscards", uint64_t(0), 64);
    setProperty("RealMLX5EthRxPrepPreparedUnits", uint64_t(0), 64);
    setProperty("RealMLX5EthRxPrepPreparedBytes", uint64_t(0), 64);
    setProperty("RealMLX5EthRxPrepFailures", uint64_t(0), 64);
    // Cold publication: Active, overlaps, all four inactive worker tables and
    // the last-stop drop total exist before registration or the first layout.
    if (control_) IOLockLock(control_);
    s.rx_last_stop_dropped = 0;
    s.rx_generation_stopped = false;
    publish_rx_worker_tables();
    setProperty("RealMLX5EthRxLastStopDropped", uint32_t(0), 32);
    if (control_) IOLockUnlock(control_);
    setProperty("RealMLX5EthTssQueuesMax", cx5_native::Hca::EthernetQueues::ethernet_tx_queues_max, 32);
    setProperty("RealMLX5EthRssQueuesActive", uint32_t(0), 32);
    setProperty("RealMLX5EthTssQueuesActive", uint32_t(0), 32);
    setProperty("RealMLX5EthRqtEntries", uint32_t(0), 32);
    setProperty("RealMLX5NativeBuild", verified_build ? verified_build : "unaudited");
    stage = "port-state";
    if (!s.verbs.prepare(s.hca)) goto failure;
    if (s.lag_allowed) s.verbs.port_change(lag_port_event, this);
    setProperty("RealMLX5PortEvents", s.hca.port_events);
    lag_join(pci);
    if (!start_system_ethernet(s.hca.mac, 6)) {
        setProperty("RealMLX5SystemEthernetState", "failed");
        setProperty("RealMLX5EthernetRefusal", "system-controller-start-failed");
        goto failure;
    }
    s.active = false;
    if (s.system_controller) s.system_controller->setLink(false);
    setProperty("RealMLX5PortActive", s.active);
    {
        uint32_t initial = 0;
        if (!__atomic_compare_exchange_n(&scope_state_, &initial, scope_ready, false, __ATOMIC_RELEASE,
                                         __ATOMIC_RELAXED)) {
            stage = "scope-closed";
            goto failure;
        }
    }
    registerService();
    if (!sleep_notifier_) sleep_notifier_ = registerPrioritySleepWakeInterest(&sleep_wake, this, nullptr);
    parent->setProperty("RealMLX5NativeStartStage", "registered");
    parent->removeProperty("RealMLX5NativeStartError");
    if (publish_timer_) publish_timer_->setTimeoutMS(1);
    s.system_controller->publishInterface();
    IOLog("realmlx5 native: registered managed-en(deferred), physical/GID port %s\n", s.active ? "active" : "down");
    return true;
failure:
    // The provider outlives a failed driver instance, preserving the actual
    // startup result even when IOLog is not retained in the kernel log.
    parent->setProperty("RealMLX5NativeStartStage", stage);
    parent->setProperty("RealMLX5NativeStartError", uint32_t(s.hca.startup_error), 32);
    // Step 1=query, 2=page-count validation, 3=allocation/mapping,
    // 4=MANAGE_PAGES; zero means the page path completed or was not entered.
    parent->setProperty("RealMLX5NativePagePhase", s.hca.startup_page_phase, 16);
    parent->setProperty("RealMLX5NativePageStep", s.hca.startup_page_step, 16);
    parent->setProperty("RealMLX5NativePageCountRaw", uint32_t(s.hca.startup_page_count), 32);
    parent->setProperty("RealMLX5NativeLastOpcode", s.hca.transport.last.opcode, 16);
    parent->setProperty("RealMLX5NativeTransportError", s.hca.transport.last.transport_error, 32);
    parent->setProperty("RealMLX5NativeFirmwareStatus", s.hca.transport.last.firmware_status, 32);
    parent->setProperty("RealMLX5NativeFirmwareSyndrome", s.hca.transport.last.syndrome, 32);
    IOLog("realmlx5 native: start failed, command=%04x transport=%u firmware=%u syndrome=%08x\n",
          s.hca.transport.last.opcode, s.hca.transport.last.transport_error, s.hca.transport.last.firmware_status,
          s.hca.transport.last.syndrome);
    cancel_poll();
    if (!cleanup()) retain_failed_state();
    IOService::stop(parent);
    return false;
}
constexpr uint32_t profile_offload_mask = IFNET_CSUM_IP | IFNET_CSUM_TCP | IFNET_CSUM_UDP | IFNET_CSUM_TCPIPV6 |
                                          IFNET_CSUM_UDPIPV6 | IFNET_TSO_IPV4 | IFNET_TSO_IPV6 | IFNET_RX_CSUM;

inline bool RealMLX5CX5Native::profile_mtu_matches(const State &s, bool active) const {
    if (s.eth_system_owned) {
        // Validate the committed hardware readback, not the initial jumbo
        // default. Only a running IP engine has a current queue MTU.
        const auto &hca = s.hca;
        const uint32_t mtu = hca.ethernet_mtu;
        const uint32_t frame = mtu + 22;
        const uint32_t maximum = uint32_t(hca.max_ethernet_mtu) + 22;
        return mtu >= 1280 && mtu <= 9000 && maximum >= 1522 && maximum <= 65535 && hca.frame_admin_mtu == frame &&
               hca.vport_frame_mtu == frame && hca.frame_oper_mtu >= frame && hca.frame_oper_mtu <= maximum &&
               (!active || s.eth_queues.ip_mtu == mtu) && s.network.actual_mtu() == mtu;
    }
    (void)active;
    return s.hca.ethernet_mtu == 9000 && s.network.actual_mtu() == 9000;
}

bool RealMLX5CX5Native::profile_cold_path(const State &s) const {
    // Cold means the ordinary data path is down. The attach mask is the
    // ordinary path, and LRO must not already be advertised: the profile's
    // single raw request has to be the first arm.
    constexpr uint32_t lro_mask = IFNET_LRO | IFNET_LRO_NUM_SEG;
    const uint32_t actual = s.network.actual_offloads();
    return profile_mtu_matches(s, false) &&
           (s.eth_system_owned ? s.network.managedColdMask(0, 0, s.hca.ethernet_mtu)
                               : (actual & profile_offload_mask) == profile_offload_mask) &&
           (actual & lro_mask) == 0 && !s.network.lro_advertised();
}

void RealMLX5CX5Native::publish_profile_selection(const State &s) {
    // The Swift startup contract reads these exact keys at both the initial
    // selection and the probe that follows. Publish the whole set from state
    // so neither transition can leave a stale tuple, experimental flag or raw
    // state behind.
    setProperty("RealMLX5EthRssQueues", s.eth_rss_queues, 32);
    setProperty("RealMLX5EthTssQueues", s.eth_tss_queues, 32);
    setProperty("RealMLX5EthRss", s.eth_rss);
    setProperty("RealMLX5EthTss", s.eth_tss);
    setProperty("RealMLX5EthRxWorkers", s.eth_rx_workers, 32);
    setProperty("RealMLX5EthRxPrepareMode", s.eth_rx_prepare_mode, 32);
    setProperty("RealMLX5EthIPv6", s.eth_ipv6);
    setProperty("RealMLX5EthLro", s.eth_lro);
    setProperty("RealMLX5EthLroGeneral", s.eth_lro_general);
    setProperty("RealMLX5EthLroSoftware", s.eth_lro_software);
    setProperty("RealMLX5EthLroExperimental", s.eth_lro_experimental);
    setProperty("RealMLX5EthLroTestFaultOnce", s.eth_lro_test_fault_once);
    setProperty("RealMLX5EthLroLocal", uint32_t(s.eth_lro_flow.local_ipv4), 32);
    setProperty("RealMLX5EthLroPeer", uint32_t(s.eth_lro_flow.peer_ipv4), 32);
    setProperty("RealMLX5EthLroPort", uint32_t(s.eth_lro_flow.local_port), 32);
    setProperty("RealMLX5EthLroPeerPort", uint32_t(s.eth_lro_flow.peer_port), 32);
    const bool raw = s.network.lro_delivery_available();
    setProperty("RealMLX5EthLroRawKpi", raw);
    setProperty("RealMLX5EthLroRawGuard", raw);
    setProperty("RealMLX5EthLroKpi", raw);
    setProperty("RealMLX5EthLroRawFaults", s.network.lro_raw_faults(), 64);
    setProperty("RealMLX5EthLroRawFault", false);
}

bool RealMLX5CX5Native::profile_pristine(const State &s) const {
    // A selector already at its profile target is not a conflict; an
    // arbitrary/diagnostic/faulted selector set is. Raw must still be off so
    // the profile's single lro_raw_request(true) is the first arm.
    const bool rss_ok = (s.eth_rss_queues == 2 && !s.eth_rss_custom) || (s.eth_rss_queues == 8 && s.eth_rss_custom);
    const bool tss_ok = (s.eth_tss_queues == 2 && !s.eth_tss_custom) || (s.eth_tss_queues == 8 && s.eth_tss_custom);
    return s.eth_profile == State::EtherProfile::none && s.eth_stage == cx5::EthernetStage::off &&
           !s.eth_queues.owned && !s.eth_queues.live && !s.eth_steering.owned && !s.eth_steering.live &&
           !s.eth_probed && !s.lro_withdraw_failed && rss_ok && tss_ok && s.eth_rss && s.eth_tss &&
           (s.eth_rx_workers == 1 || s.eth_rx_workers == 8) &&
           (s.eth_rx_prepare_mode == 0 || s.eth_rx_prepare_mode == 2) && !s.eth_lro && !s.eth_lro_general &&
           !s.eth_lro_software && !s.eth_lro_experimental && s.eth_lro_flow.empty() && !s.eth_lro_test_fault_once &&
           !s.network.lro_raw_faulted() && !s.network.lro_delivery_available() && s.network.lro_raw_faults() == 0 &&
           !s.network.lro_offload_faulted();
}

bool RealMLX5CX5Native::profile_exact(const State &s) const {
    return s.eth_rss_queues == 8 && s.eth_tss_queues == 8 && s.eth_rss_custom && s.eth_tss_custom && s.eth_rss &&
           s.eth_tss && s.eth_rx_workers == 8 && s.eth_rx_prepare_mode == 2 && s.eth_ipv6 && s.eth_lro &&
           s.eth_lro_general && s.eth_lro_software && !s.eth_lro_experimental && s.eth_lro_flow.empty() &&
           !s.eth_lro_test_fault_once && !s.lro_withdraw_failed && !s.network.lro_raw_faulted() &&
           s.network.lro_delivery_available() && !s.network.lro_offload_faulted();
}

IOReturn RealMLX5CX5Native::profile_live_status(State &s, bool &active, bool &gid_live) {
    active = false;
    gid_live = false;
    using SampleStatus = cx5_native::AppleProvider::SampleStatus;
    if (s.eth_system_owned && s.system_activation_busy) {
        bool physical = false, valid = false;
        cx5_native::AppleProvider::PortBinding binding{};
        const SampleStatus status = s.verbs.sample_port(active, physical, valid, &binding);
        // A port of an aggregate: its own link, and no RDMA address asked
        // of the second (see the activation's wait).
        const uint8_t role = __atomic_load_n(&s.lag_role, __ATOMIC_ACQUIRE);
        const bool own = role == uint8_t(cx5::LagRole::own), stepped = role == uint8_t(cx5::LagRole::withdrawn);
        if (!own) {
            binding.gid.live = binding.gid.live || stepped;
            active = binding.raw_active && binding.gid.live;
        }
        if (status != SampleStatus::ok || !valid || !binding.bound || (binding.raw_active && !physical) ||
            active != (binding.raw_active && binding.gid.live)) {
            setProperty("RealMLX5SystemEthernetSampleFailure", status == SampleStatus::skipped  ? "unavailable"
                                                               : status == SampleStatus::failed ? "command"
                                                               : !binding.bound                 ? "unbound"
                                                                                                : "invalid");
            return kIOReturnUnsupported;
        }
        // add_gid/del_gid may run between two queries, including immediately
        // after a port event. Never combine a port result with a later GID.
        gid_live = binding.gid.live;
        if (!active) {
            s.system_link_wait = true;
            setProperty("RealMLX5SystemEthernetLastWait", !physical             ? "carrier"
                                                          : !binding.raw_active ? "vport"
                                                                                : "gid");
            setProperty("RealMLX5SystemEthernetLastWaitPhase", uint32_t(s.eth_profile), 32);
            return kIOReturnNotReady;
        }
        return kIOReturnSuccess;
    }
    if (!s.hca.transport.ready() || s.hca.transport.quarantined) return kIOReturnUnsupported;
    cx5_native::AppleProvider::GidStatus gid{};
    const uint8_t role = __atomic_load_n(&s.lag_role, __ATOMIC_ACQUIRE);
    bool physical = false, valid = false;
    const SampleStatus port_status = role == uint8_t(cx5::LagRole::own)
                                         ? s.verbs.try_sample_port(active)
                                         : s.verbs.try_sample_port(active, physical, valid);
    const bool gid_ok = s.verbs.try_gid_status(gid);
    if (port_status == SampleStatus::skipped) return kIOReturnBusy;
    if (port_status != SampleStatus::ok || !gid_ok) return kIOReturnBusy;
    gid_live = gid.live;
    if (role != uint8_t(cx5::LagRole::own)) {
        gid_live = gid_live || role == uint8_t(cx5::LagRole::withdrawn);
        active = valid && physical && gid_live;
    }
    return kIOReturnSuccess;
}

IOReturn RealMLX5CX5Native::profile_stage_check(State &s, bool ip_stage) {
    auto guard = [&](const char *name, IOReturn status = kIOReturnUnsupported) {
        if (s.eth_system_owned && s.system_activation_busy) {
            if (s.network.lro_offload_faulted()) name = "lro-fault";
            setProperty("RealMLX5EthernetProfileGuard", name);
            setProperty("RealMLX5EthernetProfileGuardStage", ip_stage ? "ip" : "probe");
        }
        return status;
    };
    if (!s.network.attached_admin_up()) return guard("admin");
    if (s.eth_queues.owned || s.eth_queues.live || s.eth_steering.owned || s.eth_steering.live)
        return guard("queues", kIOReturnBusy);
    if (!profile_exact(s)) return guard("profile");
    if (!interrupt_ || !interrupt2_ || !s.hca.ethernet_uar_partitioned()) return guard("vectors");
    if (!profile_cold_path(s)) return guard("cold");
    if (s.network.lro_offload_faulted()) return guard("lro-fault");
    bool active = false, gid_live = false;
    const IOReturn status = profile_live_status(s, active, gid_live);
    if (status != kIOReturnSuccess) return status;
    if (!active || !gid_live) return kIOReturnUnsupported;
    (void)ip_stage;
    return kIOReturnSuccess;
}

// After a profile activation: kIOReturnSuccess only if the queues, the
// steering, the capabilities and the provider are all exactly what the
// profile requires; kIOReturnAborted when the interface going down
// overtook the activation.
IOReturn RealMLX5CX5Native::profile_activation_check(State &s) {
    // disable() advances the UP watermark before closing data_path. It
    // does not clear the attachment or the publisher's managed admin bit.
    // Only that exact loss of admission can be a cancellation. Still check
    // the full engine, capabilities and provider before classifying it.
    auto superseded = [&]() {
        return s.eth_system_owned && s.system_activation_busy && s.system_controller && s.network.attached_admin_up() &&
               !s.network.data_path() && s.system_controller->adminState() != s.system_last_intent &&
               !s.system_controller->callbacksClosed() && !s.mtu_gate.closed();
    };
    if (!s.network.rx_prepare_admitted() && !superseded()) return kIOReturnUnsupported;
    if (!profile_exact(s)) return kIOReturnUnsupported;
    if (s.eth_queues.mode != cx5_native::Hca::EthernetQueues::Mode::ip || !s.eth_queues.live)
        return kIOReturnUnsupported;
    if (!s.eth_queues.eq_live[0] || !s.eth_queues.eq_live[1]) return kIOReturnUnsupported;
    if (s.hca.transport.quarantined || !s.hca.transport.ready()) return kIOReturnUnsupported;
    if (!interrupt_ || !interrupt2_ || !interrupt_mode_ || !arm_ready(s) || !s.hca.ethernet_uar_partitioned())
        return kIOReturnUnsupported;
    if (s.eth_system_owned && s.network.multicast_dirty() && !s.network.multicast_reconcile())
        return kIOReturnUnsupported;
    if (!s.network.multicast_reconciled()) return kIOReturnUnsupported;
    if (!__atomic_load_n(&tx_kick_armed_, __ATOMIC_ACQUIRE)) return kIOReturnUnsupported;
    if (!s.eth_steering.owned || !s.eth_steering.live) return kIOReturnUnsupported;
    if ((!s.network.data_path() && !superseded()) || !s.network.lro_advertised() || s.network.lro_offload_faulted())
        return kIOReturnUnsupported;
    if (!s.eth_queues.rss || !s.eth_queues.tss || s.eth_queues.rx_count != 8 || s.eth_queues.tx_count != 8 ||
        s.eth_queues.rx_workers != 8 || s.rx_worker_count != 8)
        return kIOReturnUnsupported;
    if (s.eth_rx_prepare_mode != 2 || !s.eth_ipv6) return kIOReturnUnsupported;
    if (!profile_mtu_matches(s, true) ||
        (s.eth_system_owned ? !s.network.managedActiveMask(0, 0, s.hca.ethernet_mtu)
                            : (s.network.actual_offloads() & profile_offload_mask) != profile_offload_mask))
        return kIOReturnUnsupported;
    bool active = false, gid_live = false;
    const IOReturn status = profile_live_status(s, active, gid_live);
    if (status != kIOReturnSuccess) return status;
    if (!active || !gid_live) return kIOReturnUnsupported;
    if (superseded()) {
        s.system_activation_cancelled = true;
        return kIOReturnAborted;
    }
    return kIOReturnSuccess;
}

// Whether the profile may be reported active right now. Status only: it
// changes nothing.
bool RealMLX5CX5Native::profile_live(State &s, bool tx_ok, bool tx_fault, unsigned tx_count) {
    if (s.eth_profile != State::EtherProfile::active) return false;
    if (!s.network.rx_prepare_admitted()) return false;
    // A failed or outstanding callback generation suppresses Active until a
    // later callback (or activation) reconciles it. Keep this packet-loop
    // check status-only; reconciliation runs on the publisher/activation.
    if (!s.network.multicast_reconciled()) return false;
    if (!tx_ok || tx_fault || tx_count != 8) return false;
    if (!interrupt_ || !interrupt2_ || !interrupt_mode_ || !arm_ready(s) ||
        !__atomic_load_n(&tx_kick_armed_, __ATOMIC_ACQUIRE))
        return false;
    if (s.eth_queues.mode != cx5_native::Hca::EthernetQueues::Mode::ip || !s.eth_queues.live ||
        s.hca.transport.quarantined || !s.hca.transport.ready())
        return false;
    if (!s.eth_queues.eq_live[0] || !s.eth_queues.eq_live[1]) return false;
    if (!s.eth_steering.owned || !s.eth_steering.live) return false;
    if (!s.hca.ethernet_uar_partitioned()) return false;
    if (!s.network.data_path() || !s.network.lro_advertised() || s.network.lro_offload_faulted()) return false;
    if (!s.eth_queues.rss || !s.eth_queues.tss || s.eth_queues.rx_count != 8 || s.eth_queues.tx_count != 8 ||
        s.eth_queues.rx_workers != 8 || s.rx_worker_active_sample != 8 || s.rx_prepare_sample.mode != 2 || !s.eth_ipv6)
        return false;
    if (!s.eth_queues.lro || !s.eth_queues.lro_general || !s.eth_queues.lro_software || s.eth_queues.lro_experimental ||
        !s.eth_queues.lro_flow.empty() || s.eth_lro_test_fault_once)
        return false;
    if (!s.network.lro_delivery_available() || s.network.lro_raw_faulted() || s.eth_queues.rx_faulted()) return false;
    if (!profile_mtu_matches(s, true) ||
        (s.eth_system_owned ? !s.network.managedActiveMask(0, 0, s.hca.ethernet_mtu)
                            : (s.network.actual_offloads() & profile_offload_mask) != profile_offload_mask))
        return false;
    // Fresh transport-locked status; the periodic registry sample can be
    // stale at a quiet watchdog cadence.
    bool active = false, gid_live = false;
    if (profile_live_status(s, active, gid_live) != kIOReturnSuccess) return false;
    return active && gid_live;
}

void RealMLX5CX5Native::profile_fault(State &s) {
    // An isolated completion fault makes the named profile ineligible at once;
    // the periodic sample may be a second away, so publication cannot wait.
    if (s.eth_profile == State::EtherProfile::none) return;
    s.eth_profile = State::EtherProfile::failed;
    s.profile_active_sample = 0;
    setProperty("RealMLX5EthernetProfileActive", "none");
}

// Put the settings a profile owns back to the driver's defaults. Software
// only, so it also works with the link down.
void RealMLX5CX5Native::profile_reset(State &s) {
    // Restore the profile-owned selectors to the driver defaults and stop the
    // profile's raw request without clearing the retained fault count. This is
    // software-only and is therefore safe after link loss.
    s.eth_rss_queues = 2;
    s.eth_tss_queues = 2;
    s.eth_rss_custom = false;
    s.eth_tss_custom = false;
    s.eth_rss = true;
    s.eth_tss = true;
    s.eth_rx_workers = 1;
    s.eth_rx_prepare_mode = 0;
    s.eth_ipv6 = false;
    s.eth_lro = false;
    s.eth_lro_general = false;
    s.eth_lro_software = false;
    s.eth_lro_experimental = false;
    s.eth_lro_flow = {};
    s.eth_lro_test_fault_once = false;
    s.network.lro_test_fault_clear();
    s.network.lro_raw_disable();
    s.eth_profile = State::EtherProfile::none;
    s.profile_active_sample = 0;
    setProperty("RealMLX5EthRssQueues", s.eth_rss_queues, 32);
    setProperty("RealMLX5EthTssQueues", s.eth_tss_queues, 32);
    setProperty("RealMLX5EthRss", true);
    setProperty("RealMLX5EthTss", true);
    setProperty("RealMLX5EthRssQueuesActive", uint32_t(0), 32);
    setProperty("RealMLX5EthTssQueuesActive", uint32_t(0), 32);
    setProperty("RealMLX5EthRqtEntries", uint32_t(0), 32);
    setProperty("RealMLX5EthRxWorkers", s.eth_rx_workers, 32);
    setProperty("RealMLX5EthRxPrepareMode", s.eth_rx_prepare_mode, 32);
    setProperty("RealMLX5EthRxPrepareModeActive", uint32_t(0), 32);
    setProperty("RealMLX5EthIPv6", false);
    setProperty("RealMLX5EthLro", false);
    setProperty("RealMLX5EthLroGeneral", false);
    setProperty("RealMLX5EthLroSoftware", false);
    setProperty("RealMLX5EthLroExperimental", false);
    setProperty("RealMLX5EthLroTestFaultOnce", false);
    setProperty("RealMLX5EthLroLocal", uint32_t(0), 32);
    setProperty("RealMLX5EthLroPeer", uint32_t(0), 32);
    setProperty("RealMLX5EthLroPort", uint32_t(0), 32);
    setProperty("RealMLX5EthLroPeerPort", uint32_t(0), 32);
    setProperty("RealMLX5EthLroRawKpi", false);
    setProperty("RealMLX5EthLroRawGuard", false);
    setProperty("RealMLX5EthLroKpi", false);
    setProperty("RealMLX5EthLroRawFaults", s.network.lro_raw_faults(), 64);
    setProperty("RealMLX5EthLroRawFault", false);
    setProperty("RealMLX5EthLroAdvertised", false);
    setProperty("RealMLX5EthLroOffloadFault", false);
    setProperty("RealMLX5EthLroTimeout", uint32_t(0), 32);
    setProperty("RealMLX5EthernetProfile", "none");
    setProperty("RealMLX5EthernetProfileActive", "none");
}

// Root, or an account in the admin group (the accounts macOS lets
// administer the computer). The group is read from the credential of the
// calling thread, so only where the caller is the task the channel is for.
static bool channel_allowed(task_t owningTask) {
    if (IOUserClient::clientHasPrivilege(owningTask, kIOClientPrivilegeAdministrator) == kIOReturnSuccess) return true;
    if (owningTask != current_task()) return false;
    constexpr gid_t admin_group = 80;
    int member = 0;
    kauth_cred_t credential = kauth_cred_get();
    return credential && kauth_cred_ismember_gid(credential, admin_group, &member) == 0 && member != 0;
}
IOReturn RealMLX5CX5Native::newUserClient(task_t owningTask, void *securityID, UInt32 type, OSDictionary *properties,
                                          IOUserClient **handler) {
    if (!handler || type != REALMLX5_DEVX_CLIENT_TYPE) return kIOReturnBadArgument;
    // Any account may open the channel, as any Linux process that can open
    // the RDMA device may make a DevX context. What makes queues that send
    // raw Ethernet frames on the port or take frames meant for macOS is an
    // administrator's alone: Linux's CAP_NET_RAW and CAP_SYS_RAWIO. The
    // registry settings below stay with root.
    auto *client = OSTypeAlloc(RealMLX5UserClient);
    if (!client) return kIOReturnNoMemory;
    client->privileged_ = channel_allowed(owningTask);
    if (!client->initWithTask(owningTask, securityID, type, properties)) {
        client->release();
        return kIOReturnError;
    }
    if (!client->attach(this)) {
        client->release();
        return kIOReturnError;
    }
    if (!client->start(this)) {
        client->detach(this);
        client->release();
        return kIOReturnNotReady;
    }
    *handler = client;
    return kIOReturnSuccess;
}
// control_ keeps state_ alive across the call; the provider takes its own
// locks inside (control_ before command before data, as everywhere).
#define REALMLX5_USER_CALL(call)                                                                                       \
    uint32_t status = cx5_native::AppleProvider::user_failed;                                                          \
    if (!control_) return status;                                                                                      \
    IOLockLock(control_);                                                                                              \
    if (state_ && !stopping_ && !tearing_down_) status = state_->verbs.call;                                           \
    IOLockUnlock(control_);                                                                                            \
    return status;
uint32_t RealMLX5CX5Native::userOpen(uint64_t &token, bool privileged) {
    token = 0;
    REALMLX5_USER_CALL(user_open(token, privileged))
}
uint32_t RealMLX5CX5Native::userCommand(uint64_t token, uint8_t *in, size_t in_bytes, uint8_t *out, size_t out_bytes,
                                        uint32_t &handle) {
    handle = 0;
    REALMLX5_USER_CALL(user_command(token, in, in_bytes, out, out_bytes, handle))
}
uint32_t RealMLX5CX5Native::userDestroy(uint64_t token, uint32_t handle){
    REALMLX5_USER_CALL(user_destroy(token, handle))} uint32_t RealMLX5CX5Native::userClose(uint64_t token){
    REALMLX5_USER_CALL(user_close(token))} uint32_t
    RealMLX5CX5Native::userMemoryAdd(uint64_t token, task_t task, uint64_t address, uint64_t length, bool writable,
                                     unsigned largest_log_page, uint32_t &handle, uint32_t &id, uint32_t shape[3]) {
    handle = id = 0;
    shape[0] = shape[1] = shape[2] = 0;
    cx5_native::AppleProvider::UserMemoryShape described;
    const uint32_t result = [&]() -> uint32_t {
        REALMLX5_USER_CALL(
            user_memory_add(token, task, address, length, writable, largest_log_page, handle, id, &described))
    }();
    shape[0] = described.log_page;
    shape[1] = described.pages;
    shape[2] = described.offset;
    return result;
}
uint32_t RealMLX5CX5Native::userDoorbellPage(uint64_t token, uint32_t handle, IOMemoryDescriptor *&page) {
    page = nullptr;
    REALMLX5_USER_CALL(user_doorbell_page(token, handle, page))
}
uint32_t RealMLX5CX5Native::userFlowAdd(uint64_t token, uint32_t tir, const uint8_t mac[6], uint16_t ethertype,
                                        uint32_t &flow) {
    flow = 0;
    REALMLX5_USER_CALL(user_flow_add(token, state_->eth_steering, tir, mac, ethertype, flow))
}
uint32_t RealMLX5CX5Native::userMatchAdd(uint64_t token, uint32_t tir, const uint8_t *mask, const uint8_t *value,
                                         uint32_t &flow, bool ahead, uint32_t options, uint32_t counter,
                                         uint32_t counter_offset) {
    flow = 0;
    REALMLX5_USER_CALL(
        user_match_add(token, state_->eth_steering, tir, mask, value, flow, ahead, options, counter, counter_offset))
}
uint32_t RealMLX5CX5Native::userTransmitAdd(uint64_t token, uint32_t queue, uint32_t table, uint32_t &flow) {
    flow = 0;
    REALMLX5_USER_CALL(user_transmit_add(token, queue, table, flow))
}
uint32_t RealMLX5CX5Native::userTransmitRemove(uint64_t token, uint32_t flow){
    REALMLX5_USER_CALL(user_transmit_remove(token, flow))} uint32_t RealMLX5CX5Native::userMatchRemove(uint64_t token,
                                                                                                       uint32_t flow){
    REALMLX5_USER_CALL(user_match_remove(token, flow))} uint32_t RealMLX5CX5Native::userFlowRemove(uint64_t token,
                                                                                                   uint32_t flow){
    REALMLX5_USER_CALL(user_flow_remove(token, flow))} uint32_t
    RealMLX5CX5Native::userPort(uint64_t token, cx5_native::AppleProvider::UserPort &port) {
    port = {};
    REALMLX5_USER_CALL(user_port(token, port))
}
uint32_t RealMLX5CX5Native::userPortCounters(uint64_t token, uint64_t counters[cx5_native::Hca::port_counter_count]){
    REALMLX5_USER_CALL(user_port_counters(token, counters))} uint32_t
    RealMLX5CX5Native::userPortDiscards(uint64_t token, uint64_t counters[cx5_native::Hca::port_discard_count]){
        REALMLX5_USER_CALL(user_port_discards(token, counters))} uint32_t
    RealMLX5CX5Native::userPortGroup(uint64_t token, uint8_t group, uint8_t priority,
                                     uint8_t out[cx5_native::Hca::port_group_bytes]){
        REALMLX5_USER_CALL(user_port_group(token, group, priority, out))} uint32_t
    RealMLX5CX5Native::userPortAdmin(uint64_t token, const uint8_t *in, size_t in_bytes, uint8_t *out, size_t out_bytes,
                                     bool root, uint32_t &device_status, uint32_t &syndrome) {
    device_status = 0;
    syndrome = 0;
    REALMLX5_USER_CALL(user_port_admin(token, in, in_bytes, out, out_bytes, root, device_status, syndrome))
}
uint32_t RealMLX5CX5Native::userModuleRead(uint64_t token, uint8_t i2c, uint8_t page, uint16_t offset, uint8_t length,
                                           uint8_t *out, uint8_t &module_status) {
    module_status = 0;
    REALMLX5_USER_CALL(user_module_read(token, i2c, page, offset, length, out, module_status))
}
uint32_t RealMLX5CX5Native::userRateAdd(uint64_t token, const uint8_t *context, uint32_t &index) {
    index = 0;
    REALMLX5_USER_CALL(user_rate_add(token, context, index))
}
uint32_t RealMLX5CX5Native::userRateRemove(uint64_t token, uint32_t index){
    REALMLX5_USER_CALL(user_rate_remove(token, index))} uint32_t RealMLX5CX5Native::userPause(uint64_t token,
                                                                                              bool receive,
                                                                                              bool transmit){
    REALMLX5_USER_CALL(user_pause(token, receive, transmit))} uint32_t RealMLX5CX5Native::userSteer(uint64_t token){
    REALMLX5_USER_CALL(user_steer(token))} uint32_t RealMLX5CX5Native::userIcmAlloc(uint64_t token, uint32_t kind,
                                                                                    uint32_t log_bytes,
                                                                                    uint32_t &handle,
                                                                                    uint64_t &address) {
    handle = 0;
    address = 0;
    REALMLX5_USER_CALL(user_icm_alloc(token, kind, log_bytes, handle, address))
}
uint32_t RealMLX5CX5Native::userIcmKey(uint64_t token, uint32_t memory, uint32_t domain, uint32_t &handle,
                                       uint32_t &key) {
    handle = 0;
    key = 0;
    REALMLX5_USER_CALL(user_icm_key(token, memory, domain, handle, key))
}
uint32_t RealMLX5CX5Native::userClaim(uint64_t token, bool lacp){
    REALMLX5_USER_CALL(user_claim(token, state_ -> eth_steering,
                                  lacp))} uint32_t RealMLX5CX5Native::userRelease(uint64_t token){
    REALMLX5_USER_CALL(user_release(token))} uint32_t RealMLX5CX5Native::userWatch(uint64_t token, uint32_t queue,
                                                                                   bool watch){
    REALMLX5_USER_CALL(user_watch_cq(token, queue, watch))} uint32_t RealMLX5CX5Native::userClock(uint64_t token,
                                                                                                  uint64_t &ticks) {
    ticks = 0;
    REALMLX5_USER_CALL(user_clock(token, ticks))
}
uint32_t RealMLX5CX5Native::userAttach(uint64_t token){REALMLX5_USER_CALL(user_attach(token))} uint32_t
    RealMLX5CX5Native::userEvents(uint64_t token, void (*deliver)(void *, uint32_t), void *context) {
    REALMLX5_USER_CALL(user_events(token, deliver, context))
}
void RealMLX5CX5Native::userEventsStop(void *context) {
    if (!control_) return;
    IOLockLock(control_);
    if (state_) state_->verbs.user_events_stop(context);
    IOLockUnlock(control_);
}
uint32_t RealMLX5CX5Native::userMemoryRemove(uint64_t token, uint32_t handle){REALMLX5_USER_CALL(
    user_memory_remove(token, handle))} uint32_t RealMLX5CX5Native::userEventQueue(uint64_t token, uint32_t &number) {
    number = 0;
    REALMLX5_USER_CALL(user_event_queue(token, number))
}
#undef REALMLX5_USER_CALL
// One switch for every port of every card, kept outside the instances
// because a recovery replaces the instance: when on, a quarantined port is
// recovered without being asked, at most three times between restarts.
static bool auto_recover = false;
// True from the notice that the system will sleep until it has woken: a
// port reset for the sleep is not restarted until then.
static bool system_asleep = false;
static uint32_t nub_number(IOService *nub, const char *key) {
    auto *number = nub ? OSDynamicCast(OSNumber, nub->getProperty(key)) : nullptr;
    return number ? number->unsigned32BitValue() : 0;
}
void RealMLX5CX5Native::rematch_call(void *context, void *arg) {
    auto *nub = static_cast<IOService *>(context);
    // The old driver has stopped; give its close a moment, then ask the
    // system to match the function again, as it does when one is plugged in.
    for (unsigned i = 0; i < 100 && (i < 10 || nub->isOpen()); ++i)
        IOSleep(100);
    while (__atomic_load_n(&system_asleep, __ATOMIC_ACQUIRE))
        IOSleep(100);
    nub->setProperty("RealMLX5RecoverRematch", true);
    nub->registerService();
    nub->release();
    (void)thread_call_free(static_cast<thread_call_t>(arg));
}
void RealMLX5CX5Native::auto_recover_call(void *context, void *arg) {
    auto *self = static_cast<RealMLX5CX5Native *>(context);
    (void)self->recover_port(true);
    self->auto_pending_ = false;
    self->release();
    (void)thread_call_free(static_cast<thread_call_t>(arg));
}
IOReturn RealMLX5CX5Native::recover_port(bool automatic) {
    if (!control_) return kIOReturnNotReady;
    auto *nub = getProvider();
    IOLockLock(control_);
    if (!state_ || !nub || stopping_ || tearing_down_ || recovering_ || retained_) {
        IOLockUnlock(control_);
        return kIOReturnBusy;
    }
    auto &s = *state_;
    if (automatic && (!s.hca.transport.quarantined || nub_number(nub, "RealMLX5AutoRecoveries") >= 3)) {
        IOLockUnlock(control_);
        return kIOReturnNotPermitted;
    }
    recovering_ = true;
    // What it was, for whoever looks afterwards: the new driver starts clean.
    nub->setProperty("RealMLX5RecoveredFaultCommand", s.hca.transport.fault_opcode, 32);
    nub->setProperty("RealMLX5RecoveredFaultError", s.hca.transport.fault_error, 32);
    nub->setProperty("RealMLX5RecoveredFaultTime", s.hca.transport.fault_time, 64);
    const IOReturn result = s.verbs.reset_function();
    nub->setProperty("RealMLX5ResetStage", s.hca.transport.reset_stage, 32);
    nub->setProperty("RealMLX5ResetResult", uint32_t(result), 32);
    setProperty("RealMLX5Quarantined", s.hca.transport.quarantined);
    if (result != kIOReturnSuccess) {
        // Not reset: the port stays quarantined and nothing is released.
        recovering_ = false;
        IOLockUnlock(control_);
        IOLog("realmlx5 native: recovery reset failed 0x%x at stage %u\n", result, s.hca.transport.reset_stage);
        return result;
    }
    nub->setProperty("RealMLX5Recoveries", nub_number(nub, "RealMLX5Recoveries") + 1, 32);
    if (automatic) nub->setProperty("RealMLX5AutoRecoveries", nub_number(nub, "RealMLX5AutoRecoveries") + 1, 32);
    rematch_ = true;
    IOLockUnlock(control_);
    // The processes that hold the port hear that it has gone, in the order
    // and without the lock, as willTerminate tells them at an unplug:
    // nothing they hold works from here on.
    if (state_ && state_->verbs.device()) {
        state_->network.data_path(false);
        fault_stop();
        state_->verbs.quiesce();
        if (state_->system_controller) state_->system_controller->setLink(false);
        if (state_->interface) state_->verbs.dispatch_port_event(false);
        setProperty("RealMLX5PortActive", false);
    }
    setProperty("RealMLX5Recovering", true);
    IOLog("realmlx5 native: function reset for recovery; restarting the port\n");
    // The port is ended on a thread of its own, once no process holds it.
    if (auto call = thread_call_allocate(recover_finish_call, this)) {
        retain();
        thread_call_enter1(call, call);
        return kIOReturnSuccess;
    }
    (void)terminate(kIOServiceRequired);
    return kIOReturnSuccess;
}
// Second half of a port recovery, on its own thread: wait until no process
// has the RDMA device open, then terminate this instance of the driver, the
// same path as an unplug.
void RealMLX5CX5Native::recover_finish_call(void *context, void *arg) {
    auto *self = static_cast<RealMLX5CX5Native *>(context);
    // The family will not let go of a device that processes still have
    // open, and ending the port with them on it fails for good (seen on
    // the card: the port did not come back). Their queue pairs are dead
    // already; wait for them to close or exit, however long that takes,
    // and say how many are left. An unplug or a stop of the driver ends
    // the wait.
    for (;;) {
        unsigned holders = 0;
        bool gone = true;
        if (self->control_) {
            IOLockLock(self->control_);
            gone = !self->state_ || self->stopping_ || self->tearing_down_ || self->isInactive();
            if (!gone) holders = self->state_->verbs.holders();
            IOLockUnlock(self->control_);
        }
        if (gone) break;
        // Reset for a sleep: the port stays as it is, silent, until the
        // system is awake again.
        if (__atomic_load_n(&system_asleep, __ATOMIC_ACQUIRE)) {
            IOSleep(250);
            continue;
        }
        self->setProperty("RealMLX5RecoverHolders", holders, 32);
        if (!holders) {
            // The same path as an unplug: with the function reset,
            // detached() is true and every object and page is released
            // without a command.
            (void)self->terminate(kIOServiceRequired);
            break;
        }
        IOSleep(250);
    }
    self->release();
    (void)thread_call_free(static_cast<thread_call_t>(arg));
}
// Set the card's wake modes to what was asked (the registry since load,
// else the personality), as far as the card offers them, and show them.
void RealMLX5CX5Native::apply_wake(State &s) {
    setProperty("RealMLX5WakeSupported", s.hca.wake_supported, 8);
    int asked = __atomic_load_n(&wake_asked, __ATOMIC_RELAXED);
    if (asked < 0)
        if (auto *number = OSDynamicCast(OSNumber, getProperty("RealMLX5WakeOnLan")))
            asked = int(number->unsigned8BitValue());
    uint8_t modes = 0;
    if (!s.hca.wake_supported || !s.hca.wake_modes(modes)) return;
    if (asked >= 0 && uint8_t(asked & s.hca.wake_supported) != modes) {
        setProperty("RealMLX5WakeSet", s.hca.set_wake_modes(uint8_t(asked & s.hca.wake_supported)));
        (void)s.hca.wake_modes(modes);
    }
    setProperty("RealMLX5WakeModes", modes, 8);
}
bool RealMLX5CX5Native::sleep_armed() {
    if (!control_) return false;
    auto *pci = OSDynamicCast(IOPCIDevice, getProvider());
    IOLockLock(control_);
    if (!state_ || !pci || stopping_ || tearing_down_ || recovering_ || retained_) {
        IOLockUnlock(control_);
        return false;
    }
    auto &s = *state_;
    uint8_t modes = 0;
    const bool armed = s.hca.wake_supported && s.hca.wake_modes(modes) && modes &&
                       pci->hasPCIPowerManagement(kPCIPMCPMESupportFromD3Cold) &&
                       pci->enablePCIPowerManagement(kPCIPMCSPowerStateD3) == kIOReturnSuccess;
    setProperty("RealMLX5WakeArmed", armed);
    if (armed) {
        s.hca.transport.quarantined = true;
        s.hca.transport.asleep = true;
    }
    IOLockUnlock(control_);
    if (!armed) return false;
    // As a recovery quiets the port, without the reset.
    if (state_ && state_->verbs.device()) {
        state_->network.data_path(false);
        fault_stop();
        state_->verbs.quiesce();
        if (state_->system_controller) state_->system_controller->setLink(false);
        if (state_->interface) state_->verbs.dispatch_port_event(false);
        setProperty("RealMLX5PortActive", false);
    }
    IOLog("realmlx5 native: asleep with the card left to wake the system\n");
    return true;
}
// The system is about to sleep, or has woken. Before sleep: reset the
// function, which is a recovery whose second half waits for the wake. After
// the wake: a port whose reset was refused before the sleep is reset now.
IOReturn RealMLX5CX5Native::sleep_wake(void *target, void *, UInt32 type, IOService *, void *, vm_size_t) {
    auto *self = static_cast<RealMLX5CX5Native *>(target);
    if (type == kIOMessageSystemWillSleep) {
        __atomic_store_n(&system_asleep, true, __ATOMIC_RELEASE);
        if (!self->isInactive()) {
            const IOReturn result = self->sleep_armed() ? kIOReturnNotReady : self->recover_port(false);
            self->setProperty("RealMLX5SleepReset", uint32_t(result), 32);
            if (auto *nub = self->getProvider())
                nub->setProperty("RealMLX5SleepResets", nub_number(nub, "RealMLX5SleepResets") + 1, 32);
        }
    } else if (type == kIOMessageSystemHasPoweredOn) {
        __atomic_store_n(&system_asleep, false, __ATOMIC_RELEASE);
        if (self->state_) self->state_->hca.transport.asleep = false;
        if (!self->isInactive() && !self->recovering_ && self->getProperty("RealMLX5SleepReset"))
            (void)self->recover_port(false);
    }
    // Success with no delay asked for is the acknowledgement.
    return kIOReturnSuccess;
}
// The card's RoCE congestion settings as it holds them now, for the tool.
// A card that refuses the query publishes nothing.
void RealMLX5CX5Native::publish_congestion(State &s) {
    uint8_t block[cx5_native::Hca::congestion_bytes];
    if (s.hca.read_congestion(1, block)) setProperty("RealMLX5CongestionReaction", block, sizeof(block));
    if (s.hca.read_congestion(2, block)) setProperty("RealMLX5CongestionNotification", block, sizeof(block));
}
IOReturn RealMLX5CX5Native::setProperties(OSObject *properties) {
    // Registry writes arrive on the calling process's thread. Every knob changes
    // behaviour for all users of the device (one rewrites the PCIe Device Control
    // register), so only an administrator (root) process may change them.
    const IOReturn privilege = IOUserClient::clientHasPrivilege(current_task(), kIOClientPrivilegeAdministrator);
    if (privilege != kIOReturnSuccess) return kIOReturnNotPrivileged;
    auto *dictionary = OSDynamicCast(OSDictionary, properties);
    if (!dictionary || !control_) return kIOReturnBadArgument;
    // Recovery is asked for on a port that may be quarantined, so it is
    // looked at before anything that needs a working device.
    if (dictionary->getCount() == 1) {
        if (auto *value = dictionary->getObject("RealMLX5AutoRecover")) {
            if (value != kOSBooleanTrue && value != kOSBooleanFalse) return kIOReturnBadArgument;
            __atomic_store_n(&auto_recover, value == kOSBooleanTrue, __ATOMIC_RELEASE);
            setProperty("RealMLX5AutoRecover", value == kOSBooleanTrue);
            return kIOReturnSuccess;
        }
        if (auto *value = dictionary->getObject("RealMLX5Recover")) {
            if (value != kOSBooleanTrue) return kIOReturnBadArgument;
            return recover_port(false);
        }
    }
    IOLockLock(control_);
    if (!state_ || stopping_ || tearing_down_) {
        IOLockUnlock(control_);
        return kIOReturnNotReady;
    }
    auto &s = *state_;
    bool handled = false;
    if (s.mtu_gate.pending() || s.mtu_gate.publisherBusy() || s.mtu_gate.closed() ||
        (__atomic_load_n(&scope_state_, __ATOMIC_ACQUIRE) & scope_busy)) {
        IOLockUnlock(control_);
        return kIOReturnBusy;
    }
    if (!s.eth_system_owned) {
        IOLockUnlock(control_);
        return kIOReturnNotReady;
    }
    // One congestion setting of the card: protocol (1 reaction, 2
    // notification) in the top byte, then the bit that names the field, its
    // offset in the settings, and the value. Applies to queue pairs at once;
    // the card forgets it at a reset. Zero only reads them again.
    if (dictionary->getCount() == 1) {
        if (auto *number = OSDynamicCast(OSNumber, dictionary->getObject("RealMLX5Congestion"))) {
            const uint64_t raw = number->unsigned64BitValue();
            const bool done = !raw || s.hca.set_congestion(uint8_t(raw >> 56), uint8_t(raw >> 48), uint16_t(raw >> 32),
                                                           uint32_t(raw));
            if (!done) setProperty("RealMLX5CongestionRefused", s.hca.last_refused_syndrome, 32);
            publish_congestion(s);
            IOLockUnlock(control_);
            return done ? kIOReturnSuccess : kIOReturnUnsupported;
        }
        // Who pins a verbs registration from now on: 1 Apple's ib_umem_get,
        // 0 the driver. For both ports.
        // On-demand paging, for every card from its next start or recovery.
        // Paged by size from so many bytes (0: only when asked), and how many
        // bytes of paged regions stay mapped at once. For every port, now.
        // Wake on LAN: the modes (bits as the card's command has them, 4 the
        // magic packet, 0 none), for every port from now and at each start.
        if (auto *number = OSDynamicCast(OSNumber, dictionary->getObject("RealMLX5WakeOnLan"))) {
            __atomic_store_n(&wake_asked, int(number->unsigned8BitValue()), __ATOMIC_RELAXED);
            apply_wake(s);
            const bool done = !(number->unsigned8BitValue() & ~s.hca.wake_supported);
            IOLockUnlock(control_);
            return done ? kIOReturnSuccess : kIOReturnUnsupported;
        }
        if (auto *number = OSDynamicCast(OSNumber, dictionary->getObject("RealMLX5PagedAboveBytes"))) {
            cx5_native::AppleProvider::paged_above = number->unsigned64BitValue();
            IOLockUnlock(control_);
            return kIOReturnSuccess;
        }
        if (auto *number = OSDynamicCast(OSNumber, dictionary->getObject("RealMLX5PagedPrefault"))) {
            cx5_native::AppleProvider::paged_prefault = number->unsigned64BitValue() != 0;
            IOLockUnlock(control_);
            return kIOReturnSuccess;
        }
        // The chunk size of paged regions made from now on, and how far
        // ahead of a region's faults chunks are mapped (0: not at all).
        if (auto *number = OSDynamicCast(OSNumber, dictionary->getObject("RealMLX5PagedChunkBytes"))) {
            const bool valid = cx5_native::RegisteredMemory::chunk_valid(number->unsigned64BitValue());
            if (valid) cx5_native::RegisteredMemory::chunk_setting = number->unsigned64BitValue();
            IOLockUnlock(control_);
            return valid ? kIOReturnSuccess : kIOReturnBadArgument;
        }
        if (auto *number = OSDynamicCast(OSNumber, dictionary->getObject("RealMLX5PagedTableBytes"))) {
            cx5_native::AppleProvider::paged_table = number->unsigned64BitValue();
            IOLockUnlock(control_);
            return kIOReturnSuccess;
        }
        if (auto *number = OSDynamicCast(OSNumber, dictionary->getObject("RealMLX5PagedAheadBytes"))) {
            cx5_native::AppleProvider::paged_ahead = number->unsigned64BitValue();
            IOLockUnlock(control_);
            return kIOReturnSuccess;
        }
        if (auto *number = OSDynamicCast(OSNumber, dictionary->getObject("RealMLX5PagedBudgetBytes"))) {
            cx5_native::AppleProvider::paged_budget = number->unsigned64BitValue();
            IOLockUnlock(control_);
            return kIOReturnSuccess;
        }
        if (auto *number = OSDynamicCast(OSNumber, dictionary->getObject("RealMLX5OnDemandPaging"))) {
            __atomic_store_n(&paging_asked, number->unsigned64BitValue() != 0 ? 1 : 0, __ATOMIC_RELAXED);
            setProperty("RealMLX5PagingAsked", number->unsigned64BitValue() != 0);
            IOLockUnlock(control_);
            return kIOReturnSuccess;
        }
        if (auto *number = OSDynamicCast(OSNumber, dictionary->getObject("RealMLX5ApplePin"))) {
            cx5_native::UserMemory::set_apple_pin(number->unsigned64BitValue() != 0);
            setProperty("RealMLX5ApplePin", cx5_native::UserMemory::apple_pin());
            IOLockUnlock(control_);
            return kIOReturnSuccess;
        }
    }
    {
        static const char *const allowed[] = {"RealMLX5MaxReadRequestBytes", "RealMLX5RelaxedOrdering",
                                              "RealMLX5AckRequestEveryPacket", "RealMLX5EthLroHardware"};
        if (dictionary->getCount() != 1) {
            IOLockUnlock(control_);
            return kIOReturnUnsupported;
        }
        const char *key = nullptr;
        OSObject *value = nullptr;
        for (const char *name : allowed) {
            value = dictionary->getObject(name);
            if (value) {
                key = name;
                break;
            }
        }
        if (!key) {
            IOLockUnlock(control_);
            return kIOReturnUnsupported;
        }
        if (!strcmp(key, "RealMLX5MaxReadRequestBytes")) {
            auto *number = OSDynamicCast(OSNumber, value);
            if (!number) {
                IOLockUnlock(control_);
                return kIOReturnBadArgument;
            }
            const uint64_t raw = number->unsigned64BitValue();
            if (raw != 0 && raw != 128 && raw != 256 && raw != 512 && raw != 1024 && raw != 2048 && raw != 4096) {
                IOLockUnlock(control_);
                return kIOReturnBadArgument;
            }
        } else if (value != kOSBooleanTrue && value != kOSBooleanFalse) {
            IOLockUnlock(control_);
            return kIOReturnBadArgument;
        }
    }
    if (auto *value = dictionary->getObject("RealMLX5RelaxedOrdering")) {
        if (value != kOSBooleanTrue && value != kOSBooleanFalse) {
            IOLockUnlock(control_);
            return kIOReturnBadArgument;
        }
        s.hca.relaxed_ordering_requested = value == kOSBooleanTrue;
        s.hca.relaxed_ordering_refused = false;
        s.hca.relaxed_ordering_keys = 0;
        setProperty("RealMLX5RelaxedOrdering", s.hca.relaxed_ordering_requested);
        setProperty("RealMLX5RelaxedOrderingRefused", false);
        setProperty("RealMLX5RelaxedOrderingKeys", uint64_t(0), 64);
        handled = true;
    }
    // The card merges TCP segments itself (true) or leaves it to the
    // driver's own merging alone (false, as at every start and after every
    // rebuild of the queues: an MTU change puts it back). Changed on the
    // running queues; nothing is torn down.
    if (auto *value = dictionary->getObject("RealMLX5EthLroHardware")) {
        const bool on = value == kOSBooleanTrue;
        auto &q = s.eth_queues;
        if (!q.owned || !q.live || q.mode != cx5_native::Hca::EthernetQueues::Mode::ip) {
            IOLockUnlock(control_);
            return kIOReturnNotReady;
        }
        const bool done = s.verbs.ethernet_lro_merge(q, on);
        setProperty("RealMLX5EthLroHardware", q.lro_hw_merge);
        if (!done) {
            IOLockUnlock(control_);
            return kIOReturnUnsupported;
        }
        handled = true;
    }
    if (auto *value = dictionary->getObject("RealMLX5AckRequestEveryPacket")) {
        if (value != kOSBooleanTrue && value != kOSBooleanFalse) {
            IOLockUnlock(control_);
            return kIOReturnBadArgument;
        }
        s.hca.ack_request_every_packet = value == kOSBooleanTrue;
        setProperty("RealMLX5AckRequestEveryPacket", s.hca.ack_request_every_packet);
        handled = true;
    }
    if (auto *value = OSDynamicCast(OSNumber, dictionary->getObject("RealMLX5MaxReadRequestBytes"))) {
        const uint32_t mrrs = value->unsigned32BitValue();
        char path[512];
        if (!s.hca.transport.configure_pcie(mrrs, path, sizeof(path))) {
            IOLockUnlock(control_);
            return kIOReturnUnsupported;
        }
        setProperty("RealMLX5PCIePath", path);
        setProperty("RealMLX5MaxReadRequestRequested", mrrs, 32);
        setProperty("RealMLX5MaxReadRequestApplied", s.hca.transport.max_read_request_applied(), 32);
        handled = true;
    }
    IOLockUnlock(control_);
    return handled ? kIOReturnSuccess : kIOReturnUnsupported;
}
// Carry out one profile request (the performance profile, or none to
// cancel it) with the lifecycle lock held. A refusal names its reason in
// RealMLX5EthernetRefusal.
IOReturn RealMLX5CX5Native::apply_profile_operation_locked(State &s, ProfileOperation operation) {
    if (operation == ProfileOperation::none) {
        // Cancellation is software-only and must work after link loss,
        // but it requires the published stage to be off, not probe.
        if (s.eth_stage != cx5::EthernetStage::off || s.eth_queues.owned || s.eth_queues.live || s.eth_steering.owned ||
            s.eth_steering.live) {
            setProperty("RealMLX5EthernetRefusal", "profile-cancel-requires-off");
            return kIOReturnBusy;
        }
        if (s.eth_profile != State::EtherProfile::none)
            profile_reset(s);
        else {
            setProperty("RealMLX5EthernetProfile", "none");
            setProperty("RealMLX5EthernetProfileActive", "none");
        }
        return kIOReturnSuccess;
    }
    if (s.eth_system_owned && s.system_activation_busy) setProperty("RealMLX5EthernetProfileGuard", "none");
    if (s.eth_profile != State::EtherProfile::none) {
        setProperty("RealMLX5EthernetRefusal", "profile-already-requested");
        return kIOReturnBusy;
    }
    if (!profile_pristine(s) || !s.network.attached_admin_up()) {
        setProperty("RealMLX5EthernetRefusal", "profile-not-pristine");
        return kIOReturnBusy;
    }
    if (!interrupt_ || !interrupt2_ || !s.hca.ethernet_uar_partitioned()) {
        setProperty("RealMLX5EthernetRefusal", "profile-vectors-missing");
        return kIOReturnUnsupported;
    }
    if (!profile_cold_path(s)) {
        setProperty("RealMLX5EthernetRefusal", "profile-offloads-mtu-missing");
        return kIOReturnUnsupported;
    }
    bool active = false, gid_live = false;
    const IOReturn status = profile_live_status(s, active, gid_live);
    if (status == kIOReturnNotReady) return status;
    if (status == kIOReturnBusy) {
        setProperty("RealMLX5EthernetRefusal", "profile-status-busy");
        return kIOReturnBusy;
    }
    if (status != kIOReturnSuccess || !active || !gid_live) {
        setProperty("RealMLX5EthernetRefusal", "profile-prerequisite-missing");
        return kIOReturnUnsupported;
    }
    struct Previous {
        unsigned rss, tss, workers, prep;
        bool rss_custom, tss_custom, rss_on, tss_on, ipv6;
        bool lro, general, software, experimental, test;
        cx5::EthernetLroFlow flow;
    } previous{s.eth_rss_queues,
               s.eth_tss_queues,
               s.eth_rx_workers,
               s.eth_rx_prepare_mode,
               s.eth_rss_custom,
               s.eth_tss_custom,
               s.eth_rss,
               s.eth_tss,
               s.eth_ipv6,
               s.eth_lro,
               s.eth_lro_general,
               s.eth_lro_software,
               s.eth_lro_experimental,
               s.eth_lro_test_fault_once,
               s.eth_lro_flow};
    // The guard/address setup happens exactly once here. Nothing below or
    // in the periodic readback calls lro_raw_request or lro_raw_guard.
    if (!s.network.lro_raw_request(true)) {
        setProperty("RealMLX5EthernetRefusal", "profile-raw-guard-failed");
        return kIOReturnUnsupported;
    }
    s.eth_rss_queues = 8;
    s.eth_tss_queues = 8;
    s.eth_rss_custom = true;
    s.eth_tss_custom = true;
    s.eth_rss = true;
    s.eth_tss = true;
    s.eth_rx_workers = 8;
    s.eth_rx_prepare_mode = 2;
    s.eth_ipv6 = true;
    s.eth_lro = true;
    s.eth_lro_general = true;
    s.eth_lro_software = true;
    s.eth_lro_experimental = false;
    s.eth_lro_flow = {};
    s.eth_lro_test_fault_once = false;
    if (!profile_exact(s)) {
        s.eth_rss_queues = previous.rss;
        s.eth_tss_queues = previous.tss;
        s.eth_rx_workers = previous.workers;
        s.eth_rx_prepare_mode = previous.prep;
        s.eth_rss_custom = previous.rss_custom;
        s.eth_tss_custom = previous.tss_custom;
        s.eth_rss = previous.rss_on;
        s.eth_tss = previous.tss_on;
        s.eth_ipv6 = previous.ipv6;
        s.eth_lro = previous.lro;
        s.eth_lro_general = previous.general;
        s.eth_lro_software = previous.software;
        s.eth_lro_experimental = previous.experimental;
        s.eth_lro_test_fault_once = previous.test;
        s.eth_lro_flow = previous.flow;
        s.network.lro_raw_disable();
        setProperty("RealMLX5EthRssQueues", previous.rss, 32);
        setProperty("RealMLX5EthTssQueues", previous.tss, 32);
        setProperty("RealMLX5EthRxWorkers", previous.workers, 32);
        setProperty("RealMLX5EthRxPrepareMode", previous.prep, 32);
        setProperty("RealMLX5EthIPv6", previous.ipv6);
        setProperty("RealMLX5EthLro", previous.lro);
        setProperty("RealMLX5EthLroGeneral", previous.general);
        setProperty("RealMLX5EthLroSoftware", previous.software);
        setProperty("RealMLX5EthLroExperimental", previous.experimental);
        setProperty("RealMLX5EthLroTestFaultOnce", previous.test);
        setProperty("RealMLX5EthLroRawKpi", false);
        setProperty("RealMLX5EthLroRawGuard", false);
        setProperty("RealMLX5EthLroKpi", false);
        setProperty("RealMLX5EthLroRawFaults", s.network.lro_raw_faults(), 64);
        setProperty("RealMLX5EthLroRawFault", false);
        setProperty("RealMLX5EthernetProfileActive", "none");
        setProperty("RealMLX5EthernetRefusal", "profile-apply-failed");
        return kIOReturnUnsupported;
    }
    s.eth_profile = State::EtherProfile::configured;
    s.profile_active_sample = 0;
    publish_profile_selection(s);
    // No queue generation or steering exists at selection or probe.
    setProperty("RealMLX5EthRssQueuesActive", uint32_t(0), 32);
    setProperty("RealMLX5EthTssQueuesActive", uint32_t(0), 32);
    setProperty("RealMLX5EthRqtEntries", uint32_t(0), 32);
    setProperty("RealMLX5EthRxWorkersActive", uint32_t(0), 32);
    setProperty("RealMLX5EthRxPrepareModeActive", uint32_t(0), 32);
    setProperty("RealMLX5EthernetProfile", "performance");
    setProperty("RealMLX5EthernetProfileActive", "none");
    setProperty("RealMLX5EthernetRefusal", "none");
    return kIOReturnSuccess;
}

IOReturn RealMLX5CX5Native::apply_stage_operation_locked(State &s, cx5::EthernetStage target, bool &profile_failed) {
    cx5::EthernetReadiness readiness{};
    readiness.hca_ready = s.hca.transport.ready() && s.hca.transport.initialized && !s.hca.transport.quarantined;
    readiness.probed = s.eth_probed;
    readiness.queues = s.eth_queues.live;
    readiness.rx_verified =
        s.eth_queues.rx_live && s.eth_queues.rx_accepted() >= s.eth_count && s.eth_queues.rx_malformed() == 0;
    // The diagnostic transmit run proves the queue before the ordinary
    // data path replaces it; the ip stage itself is the BSD attachment.
    readiness.frame_verified =
        s.eth_queues.tx[0].live && s.eth_queues.tx[0].count && s.eth_queues.tx[0].completed >= s.eth_queues.tx[0].count;
    readiness.attached = s.eth_stage == cx5::EthernetStage::ip && s.network.data_path();
    cx5::EthernetStage next = s.eth_stage;
    bool profile_ip_request = false;
    const State::EtherProfile profile_phase = s.eth_profile;
    if (profile_phase != State::EtherProfile::none) {
        bool allowed = false;
        if (target == cx5::EthernetStage::off)
            allowed = true;
        else if (profile_phase == State::EtherProfile::configured && target == cx5::EthernetStage::probe &&
                 s.eth_stage == cx5::EthernetStage::off)
            allowed = true;
        else if (profile_phase == State::EtherProfile::probed && target == cx5::EthernetStage::ip &&
                 s.eth_stage == cx5::EthernetStage::probe)
            allowed = true;
        if (!allowed) {
            setProperty("RealMLX5EthernetRefusal", "profile-stage-order");
            return kIOReturnBusy;
        }
        if (target == cx5::EthernetStage::off) {
            // A failed explicit off must never leave the probe->ip bypass
            // or a stale active readback; only a successful off resets.
            s.eth_profile = State::EtherProfile::failed;
            s.profile_active_sample = 0;
            setProperty("RealMLX5EthernetProfileActive", "none");
        }
        if (target == cx5::EthernetStage::probe) {
            const IOReturn check = profile_stage_check(s, false);
            if (check == kIOReturnNotReady) return check;
            if (check != kIOReturnSuccess) {
                setProperty("RealMLX5EthernetRefusal",
                            check == kIOReturnBusy ? "profile-status-busy" : "profile-prerequisite-missing");
                return check;
            }
            s.eth_profile = State::EtherProfile::probe_attempt;
        }
        if (target == cx5::EthernetStage::ip) {
            const IOReturn check = profile_stage_check(s, true);
            if (check == kIOReturnNotReady) return check;
            if (check != kIOReturnSuccess) {
                setProperty("RealMLX5EthernetRefusal",
                            check == kIOReturnBusy ? "profile-status-busy" : "profile-prerequisite-missing");
                return check;
            }
            // Consume the one-shot probe->ip eligibility before the IP
            // block. A failed transition can never reuse the bypass.
            s.eth_profile = State::EtherProfile::ip_attempt;
            profile_ip_request = true;
        }
    }
    // This build implements the ordinary data path as the highest stage.
    cx5::EthernetRefusal refusal;
    if (profile_ip_request) {
        // Only the validated one-shot profile may skip the diagnostic
        // adjacency; the normal stage ladder is unchanged.
        next = target;
        refusal = cx5::EthernetRefusal::none;
    } else {
        refusal = cx5::ethernet_request_up_to(s.eth_stage, target, cx5::EthernetStage::ip, readiness, next);
    }
    if (refusal != cx5::EthernetRefusal::none) {
        setProperty("RealMLX5EthernetRefusal", cx5::ethernet_refusal_text(refusal));
        return kIOReturnUnsupported;
    }
    if (target == cx5::EthernetStage::ip && s.eth_stage == cx5::EthernetStage::ip && !s.network.data_path()) {
        // A previously failed stop left the published stage above the
        // engine. Do not report success for a data path that is down.
        setProperty("RealMLX5EthernetRefusal", "ip-down");
        return kIOReturnIOError;
    }
    if (next == cx5::EthernetStage::probe && s.eth_stage == cx5::EthernetStage::off) {
        cx5_native::Hca::EthernetCaps caps;
        cx5_command_result result{};
        if (!s.verbs.probe_ethernet(caps, result)) {
            // The probe shares the command transport: a timeout can
            // quarantine the device, which must be visible immediately.
            setProperty("RealMLX5EthernetRefusal", "probe-failed");
            setProperty("RealMLX5Quarantined", s.hca.transport.quarantined);
            setProperty("RealMLX5EthernetLastOpcode", result.opcode, 32);
            setProperty("RealMLX5EthernetTransportError", result.transport_error, 32);
            setProperty("RealMLX5EthernetFirmwareStatus", result.firmware_status, 32);
            s.eth_probed = false;
            return kIOReturnIOError;
        }
        s.eth_caps = caps;
        s.eth_probed = true;
        setProperty("RealMLX5EthNicFlowTable", caps.nic_flow_table);
        setProperty("RealMLX5EthVportGroupManager", caps.vport_group_manager);
        setProperty("RealMLX5EthLogMaxRQ", caps.log_max_rq, 32);
        setProperty("RealMLX5EthLogMaxSQ", caps.log_max_sq, 32);
        setProperty("RealMLX5EthLogMaxTIR", caps.log_max_tir, 32);
        setProperty("RealMLX5EthLogMaxTIS", caps.log_max_tis, 32);
        setProperty("RealMLX5EthLogMaxWQ", caps.log_max_wq_sz, 32);
        setProperty("RealMLX5EthLogMaxRQTSize", caps.log_max_rqt_size, 32);
        setProperty("RealMLX5EthLroCap", caps.lro_cap);
        setProperty("RealMLX5EthLroPsh", caps.lro_psh_flag);
        setProperty("RealMLX5EthLroTimestamp", caps.lro_timestamp);
        setProperty("RealMLX5EthLroMinMss", caps.lro_min_mss, 32);
        for (unsigned period = 0; period < 4; ++period) {
            char name[64];
            snprintf(name, sizeof(name), "RealMLX5EthLroTimer%u", period);
            setProperty(name, caps.lro_timer_periods[period], 32);
        }
        // The startup job reads the selected set again at probe. Re-publish
        // it from the profile state without creating queues or steering.
        if (s.eth_profile == State::EtherProfile::probe_attempt) publish_profile_selection(s);
    }
    if (next == cx5::EthernetStage::queues && s.eth_stage == cx5::EthernetStage::probe) {
        // Vectors are chosen before the queue set is built, on every build.
        s.verbs.ethernet_set_vectors(interrupt_ ? 0 : 0xff, interrupt2_ ? 1 : 0xff);
        // No RQT: the untouched default pair becomes one real direct RX
        // queue, never an implicit two-object pair that reports two active.
        // An explicit numbered multi-RQ layout is refused by HCA instead
        // of being downgraded. Custom TX does not block the RX fallback.
        const bool no_rqt = s.eth_caps.log_max_rqt_size < 1;
        const bool direct_fallback = no_rqt && !s.eth_rss_custom && s.eth_rss_queues > 1 && !s.eth_lro;
        const bool rss = !direct_fallback && s.eth_rss && s.eth_caps.log_max_rqt_size >= 1;
        const bool tss = s.eth_tss;
        const unsigned rx_count = direct_fallback ? 1u : (s.eth_rss_custom ? s.eth_rss_queues : 0u);
        const unsigned tx_count = s.eth_tss_custom ? s.eth_tss_queues : 0u;
        if (s.eth_lro && s.eth_caps.log_max_rqt_size < 1) {
            setProperty("RealMLX5EthernetRefusal", "lro-rqt-required");
            return kIOReturnUnsupported;
        }
        s.lro_raw_fault_published = false;
        s.lro_withdraw_published = false;
        s.lro_stop_done = false;
        s.lro_withdraw_failed = false;
        // An LRO request must select exactly one supported mode: general
        // merge, software general delivery, or the dedicated five-tuple.
        // Refuse an incomplete or mixed selector before creating anything
        // rather than fall back to a broader match.
        if (s.eth_lro && (!rss || (s.eth_lro_general && s.eth_lro_experimental) ||
                          (!s.eth_lro_general && (!s.eth_lro_experimental || !s.eth_lro_flow.complete())))) {
            setProperty("RealMLX5EthernetRefusal", "lro-selector-incomplete");
            return kIOReturnBadArgument;
        }
        // Software LRO is a general-mode delivery choice with no TIR
        // merge fields: it needs Lro, at least two receive queues and an
        // RSS table covering every receive queue, the general selector,
        // the verified raw metadata path, no five-tuple experiment and no
        // tuple. Only the dedicated mode names one complete five-tuple.
        // The lro_config guard above already requires the queues to be
        // off, so this can only succeed on a fresh queues+ip generation.
        if (s.eth_lro_software &&
            (!s.eth_lro || !s.eth_rss || s.eth_caps.log_max_rqt_size < 1 || !rss || !s.eth_lro_general ||
             s.eth_lro_experimental || !s.eth_lro_flow.empty() || !s.network.lro_delivery_available())) {
            setProperty("RealMLX5EthernetRefusal", "lro-software-config");
            return kIOReturnBadArgument;
        }
        if (s.eth_lro && !s.network.lro_delivery_available()) {
            setProperty("RealMLX5EthernetRefusal", "lro-kpi-missing");
            return kIOReturnUnsupported;
        }
        const cx5::EthernetLroFlow lro_flow = s.eth_lro_flow;
        const bool lro_delivery = s.network.lro_delivery_available();
        const bool lro_general = s.eth_lro_general;
        const bool lro_software = s.eth_lro_software;
        const unsigned effective_rx = rx_count ? rx_count : 2u;
        if (s.eth_rx_workers > effective_rx) {
            setProperty("RealMLX5EthernetRefusal", "rx-workers-exceeds-rx");
            return kIOReturnBadArgument;
        }
        if (!s.verbs.ethernet_create(s.eth_queues, rss, tss, s.eth_lro, lro_flow, lro_delivery, lro_general,
                                     lro_software, rx_count, tx_count, 1u)) {
            setProperty("RealMLX5EthernetRefusal", "queue-create-failed");
            setProperty("RealMLX5Quarantined", s.hca.transport.quarantined);
            setProperty("RealMLX5EthFailedStep", s.eth_queues.step, 32);
            setProperty("RealMLX5EthLastOpcode", s.eth_queues.last_error.opcode, 32);
            setProperty("RealMLX5EthFailReason", s.eth_queues.fail_reason, 8);
            setProperty("RealMLX5EthRqtId", s.eth_queues.failed_rqt, 32);
            setProperty("RealMLX5EthRqtOut0", s.eth_queues.rqt_out[0], 32);
            setProperty("RealMLX5EthRqtOut1", s.eth_queues.rqt_out[1], 32);
            setProperty("RealMLX5EthRqtOut2", s.eth_queues.rqt_out[2], 32);
            setProperty("RealMLX5EthRqtOut3", s.eth_queues.rqt_out[3], 32);
            setProperty("RealMLX5EthTransportError", s.eth_queues.last_error.transport_error, 32);
            setProperty("RealMLX5EthFirmwareStatus", s.eth_queues.last_error.firmware_status, 32);
            setProperty("RealMLX5EthSyndrome", s.eth_queues.last_error.syndrome, 32);
            setProperty("RealMLX5EthTdId", s.eth_queues.failed_td, 32);
            setProperty("RealMLX5EthTisId", s.eth_queues.failed_tis, 32);
            setProperty("RealMLX5EthRqId", s.eth_queues.failed_rq, 32);
            setProperty("RealMLX5EthTirId", s.eth_queues.failed_tir, 32);
            setProperty("RealMLX5EthSqId", s.eth_queues.failed_sq, 32);
            publish_queue_layout();
            // Keep the probe established so the administrator can retry
            // queues once the cause is fixed; quarantine still blocks it.
            return kIOReturnIOError;
        }
        setProperty("RealMLX5EthSQN", s.eth_queues.tx[0].sq.id, 32);
        setProperty("RealMLX5EthRQN", s.eth_queues.rx[0].rq.id, 32);
        setProperty("RealMLX5EthRss", s.eth_queues.rss);
        setProperty("RealMLX5EthTss", s.eth_queues.tss);
        setProperty("RealMLX5EthLro", s.eth_queues.lro);
        setProperty("RealMLX5EthLroTimeout", s.eth_queues.lro_timeout, 32);
        setProperty("RealMLX5EthLroExperimental", s.eth_queues.lro_experimental);
        setProperty("RealMLX5EthLroGeneral", s.eth_queues.lro_general);
        setProperty("RealMLX5EthLroSoftware", s.eth_queues.lro_software);
        setProperty("RealMLX5EthCqeCompress", s.eth_queues.cqe_compress);
        setProperty("RealMLX5EthCqeCompressTimeout", s.eth_queues.cqe_compress_timeout, 32);
        setProperty("RealMLX5EthCqeCompressMax", s.eth_queues.cqe_compress_max, 32);
        setProperty("RealMLX5EthLroLocal", uint32_t(s.eth_queues.lro_flow.local_ipv4), 32);
        setProperty("RealMLX5EthLroPeer", uint32_t(s.eth_queues.lro_flow.peer_ipv4), 32);
        setProperty("RealMLX5EthLroPort", uint32_t(s.eth_queues.lro_flow.local_port), 32);
        setProperty("RealMLX5EthLroPeerPort", uint32_t(s.eth_queues.lro_flow.peer_port), 32);
        setProperty("RealMLX5EthTIRN", s.eth_queues.tir.id, 32);
        setProperty("RealMLX5EthTISN", s.eth_queues.tis.id, 32);
        s.rx_generation_stopped = false;
        publish_queue_layout();
    }
    if (next == cx5::EthernetStage::rx_test && s.eth_stage == cx5::EthernetStage::queues) {
        if (s.eth_steering.owned && !s.eth_steering.live) {
            // A previous attempt left incomplete steering ownership.
            // Retrying it would fail the owned guard; require a stop first.
            setProperty("RealMLX5EthernetRefusal", "steering-incomplete");
            return kIOReturnIOError;
        }
        if (!s.eth_steering.owned &&
            !s.verbs.ethernet_steer(s.eth_steering, s.eth_queues, cx5::EthernetSteeringScope::diagnostic)) {
            setProperty("RealMLX5EthernetRefusal", "steering-failed");
            setProperty("RealMLX5Quarantined", s.hca.transport.quarantined);
            setProperty("RealMLX5EthSteeringStep", s.eth_steering.step, 32);
            setProperty("RealMLX5EthSteeringOpcode", s.eth_steering.last_error.opcode, 32);
            setProperty("RealMLX5EthSteeringTransport", s.eth_steering.last_error.transport_error, 32);
            setProperty("RealMLX5EthSteeringFwStatus", s.eth_steering.last_error.firmware_status, 32);
            setProperty("RealMLX5EthSteeringSyndrome", s.eth_steering.last_error.syndrome, 32);
            return kIOReturnIOError;
        }
        setProperty("RealMLX5EthSteering", "installed");
        setProperty("RealMLX5EthTableId", s.eth_steering.table.id, 32);
        setProperty("RealMLX5EthGroupId", s.eth_steering.group.id, 32);
        setProperty("RealMLX5EthFlowIndex", uint32_t(0), 32);
        setProperty("RealMLX5EthFlowEntries", uint32_t(s.eth_steering.entry_count), 32);
        if (!s.eth_queues.rx_live) {
            if (!s.verbs.ethernet_rx_start(s.eth_queues, s.eth_run, s.eth_sequence, s.eth_bytes)) {
                setProperty("RealMLX5EthernetRefusal", "rx-start-failed");
                setProperty("RealMLX5Quarantined", s.hca.transport.quarantined);
                return kIOReturnIOError;
            }
            setProperty("RealMLX5EthRxStarted", true);
            if (s.eth_system_owned)
                s.request_poll(10);
            else if (timer_)
                timer_->setTimeoutMS(10);
        }
    }
    if (next == cx5::EthernetStage::frame_test && s.eth_stage == cx5::EthernetStage::rx_test) {
        if (!s.eth_peer_set) {
            setProperty("RealMLX5EthernetRefusal", "peer-mac-missing");
            return kIOReturnBadArgument;
        }
        if (!s.verbs.ethernet_tx_start(s.eth_queues, s.eth_bytes, s.eth_run, s.eth_sequence, s.eth_count, s.eth_peer)) {
            setProperty("RealMLX5EthernetRefusal", "tx-start-failed");
            setProperty("RealMLX5Quarantined", s.hca.transport.quarantined);
            return kIOReturnIOError;
        }
        if (!s.verbs.ethernet_tx_pump(s.eth_queues)) {
            s.hca.ethernet_tx_stop(s.eth_queues);
            setProperty("RealMLX5EthernetRefusal", "tx-pump-failed");
            return kIOReturnIOError;
        }
        for (unsigned tick = 0; tick < s.eth_count + 100 && s.eth_queues.tx[0].completed < s.eth_queues.tx[0].count;
             ++tick) {
            if (!s.verbs.ethernet_tx_poll(s.eth_queues)) IOSleep(1);
            if (!s.verbs.ethernet_tx_pump(s.eth_queues)) {
                s.hca.ethernet_tx_stop(s.eth_queues);
                setProperty("RealMLX5EthernetRefusal", "tx-pump-failed");
                return kIOReturnIOError;
            }
        }
        setProperty("RealMLX5EthTxSent", s.eth_queues.tx[0].sent, 32);
        setProperty("RealMLX5EthTxCompleted", s.eth_queues.tx[0].completed, 32);
        if (s.eth_queues.tx[0].completed < s.eth_queues.tx[0].count) {
            s.hca.ethernet_tx_stop(s.eth_queues);
            setProperty("RealMLX5EthernetRefusal", "tx-incomplete");
            return kIOReturnIOError;
        }
    }
    if (next == cx5::EthernetStage::ip && (s.eth_stage == cx5::EthernetStage::frame_test || profile_ip_request)) {
        // A previous bring-up failed to withdraw LRO. The administrative
        // off path is the only place that may retry the withdrawal and
        // release the retained queues.
        if (s.lro_withdraw_failed) {
            setProperty("RealMLX5EthernetRefusal", "lro-withdraw-failed");
            setProperty("RealMLX5EthQueuesOwned", s.eth_queues.owned);
            return kIOReturnBusy;
        }
        // Preflight the requested parallel geometry before this transition
        // destroys the diagnostic set or advertises LRO. A refusal here
        // leaves the current stage and queue set untouched.
        if (s.eth_rx_prepare_mode >= 2 && (s.eth_rx_workers < 2 || !s.eth_lro_software)) {
            setProperty("RealMLX5EthernetRefusal", "rx-prepare-mode-unavailable");
            return kIOReturnUnsupported;
        }
        // Hand-off from the diagnostic run: stop both engines, remove the
        // diagnostic ownership, and recreate the queue set. The ordinary
        // data path never inherits the fixed-length run's sequence or TX
        // accounting state.
        // A bring-up that armed the ordinary engine and then failed can
        // leave the queues in ip mode with the published stage still at
        // frame-test; destroy must not free storage a producer still owns.
        if (s.eth_queues.mode == cx5_native::Hca::EthernetQueues::Mode::ip) {
            purge_rx_prepare(s);
            if (!s.verbs.ethernet_ip_stop(s.eth_queues)) {
                setProperty("RealMLX5EthernetRefusal", "stop-failed");
                setProperty("RealMLX5Quarantined", s.hca.transport.quarantined);
                return kIOReturnIOError;
            }
            capture_stop_drops(s);
        }
        s.hca.ethernet_tx_stop(s.eth_queues);
        if (s.eth_queues.rx_live && s.eth_queues.mode == cx5_native::Hca::EthernetQueues::Mode::diagnostic) {
            for (unsigned drain = 0; drain < 4; ++drain)
                s.verbs.ethernet_rx_poll(s.eth_queues, s.eth_run, s.eth_sequence, s.eth_bytes);
        }
        if (s.eth_queues.rx_live) s.hca.ethernet_rx_stop(s.eth_queues);
        if (s.eth_steering.owned && !s.verbs.ethernet_unsteer_teardown(s.eth_steering)) {
            setProperty("RealMLX5EthernetRefusal", "steering-stop-failed");
            setProperty("RealMLX5Quarantined", s.hca.transport.quarantined);
            return kIOReturnIOError;
        }
        purge_rx_prepare(s);
        if (s.eth_queues.owned && !s.verbs.ethernet_teardown(s.eth_queues)) {
            setProperty("RealMLX5EthernetRefusal", "stop-failed");
            setProperty("RealMLX5Quarantined", s.hca.transport.quarantined);
            return kIOReturnIOError;
        }
        publish_queue_layout();
        setProperty("RealMLX5EthSteering", "removed");
        setProperty("RealMLX5EthRxStarted", false);
        s.verbs.ethernet_set_vectors(interrupt_ ? 0 : 0xff, interrupt2_ ? 1 : 0xff);
        // No RQT: the untouched default pair becomes one real direct RX
        // queue, never an implicit two-object pair that reports two active.
        // An explicit numbered multi-RQ layout is refused by HCA instead
        // of being downgraded. Custom TX does not block the RX fallback.
        const bool no_rqt = s.eth_caps.log_max_rqt_size < 1;
        const bool direct_fallback = no_rqt && !s.eth_rss_custom && s.eth_rss_queues > 1 && !s.eth_lro;
        const bool rss = !direct_fallback && s.eth_rss && s.eth_caps.log_max_rqt_size >= 1;
        const bool tss = s.eth_tss;
        const unsigned rx_count = direct_fallback ? 1u : (s.eth_rss_custom ? s.eth_rss_queues : 0u);
        const unsigned tx_count = s.eth_tss_custom ? s.eth_tss_queues : 0u;
        if (s.eth_lro && s.eth_caps.log_max_rqt_size < 1) {
            setProperty("RealMLX5EthernetRefusal", "lro-rqt-required");
            return kIOReturnUnsupported;
        }
        s.lro_raw_fault_published = false;
        s.lro_withdraw_published = false;
        s.lro_stop_done = false;
        s.lro_withdraw_failed = false;
        // An LRO request must select exactly one supported mode: general
        // merge, software general delivery, or the dedicated five-tuple.
        // Refuse an incomplete or mixed selector before creating anything
        // rather than fall back to a broader match.
        if (s.eth_lro && (!rss || (s.eth_lro_general && s.eth_lro_experimental) ||
                          (!s.eth_lro_general && (!s.eth_lro_experimental || !s.eth_lro_flow.complete())))) {
            setProperty("RealMLX5EthernetRefusal", "lro-selector-incomplete");
            return kIOReturnBadArgument;
        }
        // Software LRO is a general-mode delivery choice with no TIR
        // merge fields: it needs Lro, at least two receive queues and an
        // RSS table covering every receive queue, the general selector,
        // the verified raw metadata path, no five-tuple experiment and no
        // tuple. Only the dedicated mode names one complete five-tuple.
        // The lro_config guard above already requires the queues to be
        // off, so this can only succeed on a fresh queues+ip generation.
        if (s.eth_lro_software &&
            (!s.eth_lro || !s.eth_rss || s.eth_caps.log_max_rqt_size < 1 || !rss || !s.eth_lro_general ||
             s.eth_lro_experimental || !s.eth_lro_flow.empty() || !s.network.lro_delivery_available())) {
            setProperty("RealMLX5EthernetRefusal", "lro-software-config");
            return kIOReturnBadArgument;
        }
        if (s.eth_lro && !s.network.lro_delivery_available()) {
            setProperty("RealMLX5EthernetRefusal", "lro-kpi-missing");
            return kIOReturnUnsupported;
        }
        const cx5::EthernetLroFlow lro_flow = s.eth_lro_flow;
        const bool lro_delivery = s.network.lro_delivery_available();
        const bool lro_general = s.eth_lro_general;
        const bool lro_software = s.eth_lro_software;
        const unsigned effective_rx = rx_count ? rx_count : 2u;
        if (s.eth_rx_workers > effective_rx) {
            setProperty("RealMLX5EthernetRefusal", "rx-workers-exceeds-rx");
            return kIOReturnBadArgument;
        }
        if (!s.verbs.ethernet_create(s.eth_queues, rss, tss, s.eth_lro, lro_flow, lro_delivery, lro_general,
                                     lro_software, rx_count, tx_count, s.eth_rx_workers)) {
            setProperty("RealMLX5EthernetRefusal", "queue-create-failed");
            setProperty("RealMLX5Quarantined", s.hca.transport.quarantined);
            setProperty("RealMLX5EthFailedStep", s.eth_queues.step, 32);
            setProperty("RealMLX5EthLastOpcode", s.eth_queues.last_error.opcode, 32);
            setProperty("RealMLX5EthFailReason", s.eth_queues.fail_reason, 8);
            setProperty("RealMLX5EthRqtId", s.eth_queues.failed_rqt, 32);
            setProperty("RealMLX5EthRqtOut0", s.eth_queues.rqt_out[0], 32);
            setProperty("RealMLX5EthRqtOut1", s.eth_queues.rqt_out[1], 32);
            setProperty("RealMLX5EthRqtOut2", s.eth_queues.rqt_out[2], 32);
            setProperty("RealMLX5EthRqtOut3", s.eth_queues.rqt_out[3], 32);
            setProperty("RealMLX5EthFirmwareStatus", s.eth_queues.last_error.firmware_status, 32);
            publish_queue_layout();
            return kIOReturnIOError;
        }
        setProperty("RealMLX5EthSQN", s.eth_queues.tx[0].sq.id, 32);
        setProperty("RealMLX5EthRQN", s.eth_queues.rx[0].rq.id, 32);
        setProperty("RealMLX5EthRss", s.eth_queues.rss);
        setProperty("RealMLX5EthTss", s.eth_queues.tss);
        setProperty("RealMLX5EthLro", s.eth_queues.lro);
        setProperty("RealMLX5EthLroTimeout", s.eth_queues.lro_timeout, 32);
        setProperty("RealMLX5EthLroExperimental", s.eth_queues.lro_experimental);
        setProperty("RealMLX5EthLroGeneral", s.eth_queues.lro_general);
        setProperty("RealMLX5EthLroSoftware", s.eth_queues.lro_software);
        setProperty("RealMLX5EthCqeCompress", s.eth_queues.cqe_compress);
        setProperty("RealMLX5EthCqeCompressTimeout", s.eth_queues.cqe_compress_timeout, 32);
        setProperty("RealMLX5EthCqeCompressMax", s.eth_queues.cqe_compress_max, 32);
        setProperty("RealMLX5EthLroLocal", uint32_t(s.eth_queues.lro_flow.local_ipv4), 32);
        setProperty("RealMLX5EthLroPeer", uint32_t(s.eth_queues.lro_flow.peer_ipv4), 32);
        setProperty("RealMLX5EthLroPort", uint32_t(s.eth_queues.lro_flow.local_port), 32);
        setProperty("RealMLX5EthLroPeerPort", uint32_t(s.eth_queues.lro_flow.peer_port), 32);
        setProperty("RealMLX5EthTIRN", s.eth_queues.tir.id, 32);
        setProperty("RealMLX5EthTISN", s.eth_queues.tis.id, 32);
        s.rx_generation_stopped = false;
        publish_queue_layout();
        // Withdraw LRO and report the interface's actual state. On an
        // unconfirmed withdrawal the caller retains queue/DMA ownership;
        // the administrative off path is the only retry.
        auto withdraw_lro = [&]() -> bool {
            const bool down = s.network.set_lro(false);
            const bool advertised = s.network.lro_advertised();
            const bool faulted = s.network.lro_offload_faulted();
            setProperty("RealMLX5EthLroAdvertised", advertised);
            setProperty("RealMLX5EthLroOffloadFault", faulted);
            if (!down || advertised || faulted) {
                s.lro_withdraw_failed = true;
                setProperty("RealMLX5EthernetRefusal", "lro-withdraw-failed");
                setProperty("RealMLX5EthQueuesOwned", s.eth_queues.owned);
                setProperty("RealMLX5EthIP", false);
                setProperty("RealMLX5EthRxStarted", false);
                return false;
            }
            s.lro_withdraw_failed = false;
            return true;
        };
        const bool lro_ok = s.network.set_lro(s.eth_queues.lro);
        const bool lro_advertised_now = s.network.lro_advertised();
        const bool lro_faulted_now = s.network.lro_offload_faulted();
        setProperty("RealMLX5EthLroAdvertised", lro_advertised_now);
        setProperty("RealMLX5EthLroOffloadFault", lro_faulted_now);
        if (!lro_ok || lro_advertised_now != s.eth_queues.lro || lro_faulted_now) {
            setProperty("RealMLX5EthernetRefusal", "lro-advertise-failed");
            if (withdraw_lro()) {
                purge_rx_prepare(s);
                if (!s.verbs.ethernet_teardown(s.eth_queues)) {
                    setProperty("RealMLX5EthTeardownFailed", true);
                    setProperty("RealMLX5EthQueuesOwned", s.eth_queues.owned);
                    setProperty("RealMLX5Quarantined", s.hca.transport.quarantined);
                } else {
                    publish_queue_layout();
                }
            }
            return kIOReturnIOError;
        }
        // Effective geometry check before admission: the requested
        // selectors passed the preflight, and this confirms the queue set
        // actually built for them is multiworker software LRO. Mode 1 is
        // the serial reference and has no worker or LRO requirement.
        bool prepare_eligible = true;
        if (s.eth_rx_prepare_mode >= 2 && (s.eth_queues.rx_workers < 2 || !s.eth_queues.lro_software)) {
            prepare_eligible = false;
            setProperty("RealMLX5EthernetRefusal", "rx-prepare-mode-unavailable");
        }
        // Arm the receive pool before steering, so no packet can match the
        // new rules while the RQ has no WQE.
        // A new ordinary IP life is a new arm generation. The arm below
        // records health against this value; rearms in the same life keep
        // it, and a failed start cannot resurrect an older healthy arm.
        ++s.eth_ip_gen;
        if (prepare_eligible) s.begin_poll_counts();
        const bool ip_ok = prepare_eligible && s.verbs.ethernet_ip_start(s.eth_queues, s.hca.ethernet_mtu);
        bool workers_ok = ip_ok;
        if (ip_ok) workers_ok = setup_rx_worker_loops(s.eth_rx_workers);
        if (!ip_ok || !workers_ok) {
            bool stopped = true;
            purge_rx_prepare(s);
            if (ip_ok) stopped = s.verbs.ethernet_ip_stop(s.eth_queues);
            if (ip_ok && stopped) capture_stop_drops(s);
            teardown_rx_worker_loops();
            setProperty("RealMLX5EthIP", false);
            if (!stopped) {
                setProperty("RealMLX5EthernetRefusal", "rx-workers-stop-failed");
                setProperty("RealMLX5Quarantined", s.hca.transport.quarantined);
                return kIOReturnIOError;
            }
            if (!withdraw_lro()) {
                // Admission never started; retain the queues and DMA so
                // the administrative off path can retry the withdrawal.
                setProperty("RealMLX5EthQueuesOwned", s.eth_queues.owned);
                setProperty("RealMLX5Quarantined", s.hca.transport.quarantined);
                return kIOReturnIOError;
            }
            purge_rx_prepare(s);
            if (!s.verbs.ethernet_teardown(s.eth_queues)) {
                setProperty("RealMLX5EthTeardownFailed", true);
                setProperty("RealMLX5EthQueuesOwned", s.eth_queues.owned);
                setProperty("RealMLX5Quarantined", s.hca.transport.quarantined);
            }
            setProperty("RealMLX5EthernetRefusal", !prepare_eligible
                                                       ? "rx-prepare-mode-unavailable"
                                                       : (ip_ok ? "rx-workers-setup-failed" : "ip-start-failed"));
            setProperty("RealMLX5Quarantined", s.hca.transport.quarantined);
            publish_queue_layout();
            return kIOReturnIOError;
        }
        s.verbs.ethernet_reset_confirmed();
        const auto scope = s.eth_ipv6 ? cx5::EthernetSteeringScope::ipv6 : cx5::EthernetSteeringScope::ipv4;
        if (!s.verbs.ethernet_steer(s.eth_steering, s.eth_queues, scope)) {
            s.network.data_path(false);
            teardown_rx_worker_loops();
            publish_queue_layout();
            ensure_tx_kick(false);
            const bool lro_withdrawn = withdraw_lro();
            const char *const stop_refusal = lro_withdrawn ? "steering-failed" : "lro-withdraw-failed";
            purge_rx_prepare(s);
            const bool stopped = s.verbs.ethernet_ip_stop(s.eth_queues);
            if (stopped) capture_stop_drops(s);
            // ethernet_steer unwinds its own partial rules. If that unwind
            // was refused, steering keeps ownership and the TIR and RQ
            // must not be destroyed; publish the retained state instead.
            if (s.eth_steering.owned) {
                if (!s.verbs.ethernet_unsteer(s.eth_steering)) {
                    setProperty("RealMLX5EthSteering", "retained");
                    setProperty("RealMLX5EthSteeringStep", s.eth_steering.step, 32);
                    setProperty("RealMLX5EthSteeringOpcode", s.eth_steering.last_error.opcode, 32);
                    setProperty("RealMLX5Quarantined", s.hca.transport.quarantined);
                    setProperty("RealMLX5EthernetRefusal", stop_refusal);
                    return kIOReturnIOError;
                }
                setProperty("RealMLX5EthSteering", "removed");
            }
            if (!lro_withdrawn) {
                // Admission and steering cleanup are complete; retain the
                // queues and DMA for the administrative off retry.
                setProperty("RealMLX5EthQueuesOwned", s.eth_queues.owned);
                setProperty("RealMLX5Quarantined", s.hca.transport.quarantined);
                return kIOReturnIOError;
            }
            purge_rx_prepare(s);
            if (s.eth_queues.owned && (!stopped || !s.verbs.ethernet_teardown(s.eth_queues))) {
                setProperty("RealMLX5EthernetRefusal", "stop-failed");
                setProperty("RealMLX5Quarantined", s.hca.transport.quarantined);
                return kIOReturnIOError;
            }
            publish_queue_layout();
            setProperty("RealMLX5EthernetRefusal", stop_refusal);
            setProperty("RealMLX5EthSteeringStep", s.eth_steering.step, 32);
            setProperty("RealMLX5EthSteeringOpcode", s.eth_steering.last_error.opcode, 32);
            setProperty("RealMLX5Quarantined", s.hca.transport.quarantined);
            return kIOReturnIOError;
        }
        setProperty("RealMLX5EthSteering", "installed");
        setProperty("RealMLX5EthTableId", s.eth_steering.table.id, 32);
        setProperty("RealMLX5EthGroupId", s.eth_steering.group.id, 32);
        setProperty("RealMLX5EthFlowIndex", uint32_t(0), 32);
        setProperty("RealMLX5EthFlowEntries", uint32_t(s.eth_steering.entry_count), 32);
        // Program the protected desired table against a separate
        // installed table. The activation window admits programming before
        // the published stage becomes ip. Live callbacks serialize on the
        // same lock; a pending snapshot is waited for in sleepable
        // context, never applied per entry or on the packet workloop.
        const bool multicast_ok = s.network.multicast_activate();
        if (!multicast_ok) {
            s.network.data_path(false);
            teardown_rx_worker_loops();
            publish_queue_layout();
            ensure_tx_kick(false);
            purge_rx_prepare(s);
            const bool stopped = s.verbs.ethernet_ip_stop(s.eth_queues);
            if (stopped) capture_stop_drops(s);
            const bool lro_withdrawn = withdraw_lro();
            const char *const stop_refusal = lro_withdrawn ? "multicast-failed" : "lro-withdraw-failed";
            // A failed replay leaves steering partly installed. Remove it
            // if the firmware confirms; otherwise retain every referenced
            // queue object for a later teardown.
            if (s.eth_steering.owned) {
                if (!s.verbs.ethernet_unsteer(s.eth_steering)) {
                    setProperty("RealMLX5EthSteering", "retained");
                    setProperty("RealMLX5Quarantined", s.hca.transport.quarantined);
                    setProperty("RealMLX5EthernetRefusal", stop_refusal);
                    return kIOReturnIOError;
                }
                setProperty("RealMLX5EthSteering", "removed");
            }
            if (!lro_withdrawn) {
                // Admission and steering cleanup are complete; retain the
                // queues and DMA for the administrative off retry.
                setProperty("RealMLX5EthQueuesOwned", s.eth_queues.owned);
                setProperty("RealMLX5Quarantined", s.hca.transport.quarantined);
                return kIOReturnIOError;
            }
            purge_rx_prepare(s);
            if (s.eth_queues.owned && (!stopped || !s.verbs.ethernet_teardown(s.eth_queues))) {
                setProperty("RealMLX5EthernetRefusal", "stop-failed");
                setProperty("RealMLX5Quarantined", s.hca.transport.quarantined);
                return kIOReturnIOError;
            }
            publish_queue_layout();
            setProperty("RealMLX5EthernetRefusal", stop_refusal);
            return kIOReturnIOError;
        }
        s.seen_tx_done_packets = s.seen_tx_done_bytes = 0;
        s.rx_fault_published = s.tx_fault_published = false;
        // Software IP is fully up: arm the wake immediately before output
        // is admitted. Diagnostics and a failed ip start never arm it.
        ensure_tx_kick(s.eth_queues.lro_software);
        s.network.data_path(true);
        // Apply any membership notification that arrived while the data
        // path was down. Activation already reconciled the table; this
        // closes the handoff window before readiness can be reported.
        (void)s.network.multicast_reconcile();
        // The service-gap metric only covers one continuous ip life; the
        // time spent off is not a service gap.
        s.service_stamp = 0;
        if (interrupt_) {
            // Arm all CQs after the RX pool is posted. Interrupt mode is
            // entered only when the arm actually reached the device; any
            // failure keeps the 1 ms polled path rather than running with
            // unarmed CQs and a 50 ms watchdog.
            interrupt_mode_ = s.verbs.ethernet_arm(s.eth_queues, true, true);
            note_arm(s, interrupt_mode_);
            if (interrupt_mode_) {
                interrupt_->enable();
                if (interrupt2_) interrupt2_->enable();
            } else
                setProperty("RealMLX5EthMSIX", false);
        }
        if (profile_ip_request && profile_activation_check(s) != kIOReturnSuccess) {
            // The managed publisher still owns the packet fence and the
            // entire grant. Retire it there before admitting a fresh one.
            if (s.eth_system_owned && s.system_activation_busy) {
                if (s.system_activation_cancelled) return kIOReturnAborted;
                if (s.system_link_wait) return kIOReturnNotReady;
            }
            // A late profile failure falls through to the existing
            // administrative off block below: provider ip_stop closes
            // admission/epoch and drains, steering is retired, LRO is
            // withdrawn, raw is disabled, then queues are destroyed. If a
            // step is uncertain that block retains ownership and returns
            // without publishing a clean off.
            s.eth_profile = State::EtherProfile::failed;
            s.profile_active_sample = 0;
            setProperty("RealMLX5EthernetProfileActive", "none");
            setProperty("RealMLX5EthernetRefusal", "profile-activation-incomplete");
            profile_failed = true;
            next = cx5::EthernetStage::off;
        }
        if (next == cx5::EthernetStage::ip) {
            setProperty("RealMLX5EthIP", true);
            setProperty("RealMLX5EthRxStarted", false);
            if (s.eth_system_owned)
                s.request_poll(interrupt_mode_ ? 50 : 1);
            else if (timer_)
                timer_->setTimeoutMS(interrupt_mode_ ? 50 : 1);
        }
    }
    if (next == cx5::EthernetStage::off &&
        (s.eth_stage != cx5::EthernetStage::off || s.eth_queues.mode == cx5_native::Hca::EthernetQueues::Mode::ip ||
         s.eth_queues.owned || s.eth_steering.owned)) {
        // A pre-ip failure can leave queues or steering owned while the
        // published stage is still off; those must be cleanable too.
        // Administrative stop withdraws ordinary service but keeps the
        // ifnet, the RDMA GID and the verbs binding in place. The queue's
        // own mode decides whether the ordinary engine runs, not the
        // published stage: a bring-up that failed after arming the queues
        // leaves them in ip mode with an earlier stage.
        const bool was_ip = s.eth_queues.mode == cx5_native::Hca::EthernetQueues::Mode::ip;
        teardown_rx_worker_loops();
        publish_queue_layout();
        interrupt_mode_ = false;
        if (interrupt_) interrupt_->disable();
        if (interrupt2_) interrupt2_->disable();
        s.network.data_path(false);
        ensure_tx_kick(false);
        setProperty("RealMLX5EthIP", false);
        discard_pending_frame(s);
        if (was_ip) {
            purge_rx_prepare(s);
            if (!s.verbs.ethernet_ip_stop(s.eth_queues)) {
                // A producer is still copying after the drain window, so
                // queue ownership is uncertain: keep the stage and refuse.
                setProperty("RealMLX5EthernetRefusal", "stop-failed");
                setProperty("RealMLX5Quarantined", s.hca.transport.quarantined);
                return kIOReturnIOError;
            }
            capture_stop_drops(s);
            s.verbs.ethernet_reset_confirmed();
            setProperty("RealMLX5EthTxSent", s.eth_queues.tx[0].sent, 32);
            setProperty("RealMLX5EthTxCompleted", s.eth_queues.tx[0].completed, 32);
            s.seen_tx_done_packets = s.seen_tx_done_bytes = 0;
        } else {
            s.hca.ethernet_tx_stop(s.eth_queues);
        }
        if (s.eth_queues.rx_live) {
            // Drain completions delivered since the last timer tick so the
            // final frames of a run are counted before the pool is stopped.
            for (unsigned drain = 0; drain < 4; ++drain)
                s.hca.ethernet_rx_poll(s.eth_queues, s.eth_run, s.eth_sequence, s.eth_bytes);
        }
        if (s.eth_queues.rx_live && !s.hca.ethernet_rx_stop(s.eth_queues)) {
            setProperty("RealMLX5EthernetRefusal", "rx-stop-failed");
            setProperty("RealMLX5Quarantined", s.hca.transport.quarantined);
            return kIOReturnIOError;
        }
        setProperty("RealMLX5EthRxStarted", false);
        if (s.eth_steering.owned && !s.verbs.ethernet_unsteer(s.eth_steering)) {
            // The rule set was partially removed (or none was): never
            // continue to destroy the TIR/RQ it still references.
            setProperty("RealMLX5EthSteering", s.eth_steering.live ? "retained" : "partial");
            setProperty("RealMLX5EthernetRefusal", "steering-stop-failed");
            setProperty("RealMLX5Quarantined", s.hca.transport.quarantined);
            return kIOReturnIOError;
        }
        setProperty("RealMLX5EthSteering", "removed");
        // Receive is quiesced and steering is gone; now withdraw the
        // capability and verify the interface actually accepted it.
        const bool lro_withdrawn = s.network.set_lro(false);
        const bool lro_still_advertised = s.network.lro_advertised();
        setProperty("RealMLX5EthLroAdvertised", lro_still_advertised);
        if (!lro_withdrawn || lro_still_advertised) {
            s.lro_withdraw_failed = true;
            setProperty("RealMLX5EthernetRefusal", "lro-withdraw-failed");
            // Keep the raw configuration, the queues and the current
            // stage so this same administrative stop can be retried.
            // Nothing below may clear raw state or release DMA yet.
            return kIOReturnIOError;
        }
        // The interface confirmed the withdrawal; a stale failure record
        // from an earlier attempt must not outlive it.
        s.lro_withdraw_failed = false;
        // A named session retains the observed fault count; the manual
        // path keeps its previous clear-on-off behavior.
        if (s.eth_profile != State::EtherProfile::none)
            s.network.lro_raw_disable();
        else
            s.network.lro_raw_clear();
        s.eth_lro_test_fault_once = false;
        setProperty("RealMLX5EthLroRawKpi", false);
        setProperty("RealMLX5EthLroRawGuard", false);
        setProperty("RealMLX5EthLroKpi", s.network.lro_delivery_available());
        setProperty("RealMLX5EthLroRawFaults", s.network.lro_raw_faults(), 64);
        setProperty("RealMLX5EthLroRawFault", false);
        setProperty("RealMLX5EthLroTestFaultOnce", false);
        if (s.eth_queues.owned && !s.verbs.ethernet_destroy(s.eth_queues)) {
            setProperty("RealMLX5EthernetRefusal", "stop-failed");
            setProperty("RealMLX5Quarantined", s.hca.transport.quarantined);
            return kIOReturnIOError;
        }
        publish_queue_layout();
        // Activation is per queue lifetime: a later start must set the
        // whole selector again rather than inherit the experiment.
        s.eth_lro = false;
        s.eth_lro_experimental = false;
        s.eth_lro_general = false;
        s.eth_lro_software = false;
        s.eth_lro_flow = {};
        setProperty("RealMLX5EthLro", false);
        setProperty("RealMLX5EthLroExperimental", false);
        setProperty("RealMLX5EthLroGeneral", false);
        setProperty("RealMLX5EthLroSoftware", false);
        setProperty("RealMLX5EthLroLocal", uint32_t(0), 32);
        setProperty("RealMLX5EthLroPeer", uint32_t(0), 32);
        setProperty("RealMLX5EthLroPort", uint32_t(0), 32);
        setProperty("RealMLX5EthLroPeerPort", uint32_t(0), 32);
        s.eth_probed = false;
    }
    const cx5::EthernetStage previous = s.eth_stage;
    s.eth_stage = next;
    if (next == cx5::EthernetStage::probe && s.eth_profile == State::EtherProfile::probe_attempt)
        s.eth_profile = State::EtherProfile::probed;
    if (next == cx5::EthernetStage::ip && s.eth_profile == State::EtherProfile::ip_attempt) {
        // The IP block performed the live activation check before
        // publishing the ip property. Success is only phase bookkeeping;
        // any failure already selected the shared off block.
        s.eth_profile = State::EtherProfile::active;
        s.profile_active_sample = 0;
    }
    if (target == cx5::EthernetStage::off && profile_phase != State::EtherProfile::none) {
        if (!s.eth_queues.owned && !s.eth_queues.live && !s.eth_steering.owned && !s.eth_steering.live) {
            profile_reset(s);
        } else {
            setProperty("RealMLX5EthernetRefusal", "profile-off-incomplete");
            profile_failed = true;
        }
    }
    if (next == cx5::EthernetStage::ip && previous != cx5::EthernetStage::ip && s.eth_queues.live)
        publish_queue_layout();
    setProperty("RealMLX5EthernetStage", cx5::ethernet_stage_name(next));
    if (!profile_failed) {
        if (s.lro_withdraw_failed)
            setProperty("RealMLX5EthernetRefusal", "lro-withdraw-failed");
        else
            setProperty("RealMLX5EthernetRefusal", "none");
    }
    return kIOReturnSuccess;
}

void RealMLX5CX5Native::snapshot_rx_worker_samples(State &s) {
    unsigned active = 0;
    if (s.eth_stage == cx5::EthernetStage::ip && s.eth_queues.mode == cx5_native::Hca::EthernetQueues::Mode::ip &&
        s.eth_queues.live && s.rx_worker_count >= 1 && s.rx_worker_count == s.eth_queues.rx_workers) {
        bool valid = true;
        for (unsigned i = 1; i < s.rx_worker_count; ++i) {
            const auto &w = s.rx_worker[i];
            if (!w.loop || !w.source || !w.lock || !w.tid) valid = false;
        }
        if (valid) active = s.rx_worker_count;
    }
    s.rx_worker_active_sample = active;
    s.rx_poll_overlaps_sample = active ? __atomic_load_n(&s.rx_poll_overlaps, __ATOMIC_RELAXED) : 0;
    // Capture the preparation counters and their readback in the same
    // control_-held instant as the worker tables. Publication later reads only
    // this sample, never the live counters.
    s.rx_prepare_sample = s.rx_prepare;
    // The lifetime discard total is captured in this same first control_
    // hold; publication reads the saved sample, never the live counter.
    s.rx_prepare_sample.cache_discards = s.rx_prepare_cache_discards;
    // Active is the live readback, never the off-stage request: mode 1 needs
    // the serial path, modes 2/3 need the multiworker cache actually built,
    // and an admin-down, withdrawn or faulted path is not running.
    unsigned readback = 0;
    const bool instrumented = active && s.network.data_path() && s.network.rx_prepare_admitted() &&
                              !s.network.lro_raw_faulted() && !s.eth_queues.rx_faulted();
    if (instrumented) {
        if (s.eth_rx_prepare_mode == 1)
            readback = 1;
        else if (s.eth_rx_prepare_mode >= 2 && s.rx_prepare_parallel())
            readback = s.eth_rx_prepare_mode;
    }
    s.rx_prepare_sample.mode = readback;
    for (unsigned i = 0; i < cx5_native::Hca::EthernetQueues::ethernet_rx_workers_max; ++i) {
        const bool present = i < active;
        s.rx_worker_sample[i] = {present ? s.rx_worker[i].tid : 0, present ? s.rx_worker[i].cqes : 0,
                                 present && i ? s.rx_worker[i].helper_cqes : 0,
                                 present && i ? s.rx_worker[i].takeover_cqes : 0};
    }
}

void RealMLX5CX5Native::publish_rx_worker_tables() {
    if (!state_) return;
    snapshot_rx_worker_samples(*state_);
    publish_rx_worker_samples();
}

// Write the receive helpers' counters, as last sampled, to the registry.
void RealMLX5CX5Native::publish_rx_worker_samples() {
    if (!state_) return;
    auto &s = *state_;
    setProperty("RealMLX5EthRxWorkersActive", s.rx_worker_active_sample, 32);
    setProperty("RealMLX5EthRxPollOverlaps", s.rx_poll_overlaps_sample, 64);
    for (unsigned i = 0; i < cx5_native::Hca::EthernetQueues::ethernet_rx_workers_max; ++i) {
        char name[64];
        const bool present = i < s.rx_worker_active_sample;
        snprintf(name, sizeof(name), "RealMLX5EthRxWorker%uTid", i);
        setProperty(name, present ? s.rx_worker_sample[i].tid : uint64_t(0), 64);
        snprintf(name, sizeof(name), "RealMLX5EthRxWorker%uCqes", i);
        setProperty(name, present ? s.rx_worker_sample[i].cqes : uint64_t(0), 64);
        snprintf(name, sizeof(name), "RealMLX5EthRxWorker%uHelperCqes", i);
        setProperty(name, present ? s.rx_worker_sample[i].helper_cqes : uint64_t(0), 64);
        snprintf(name, sizeof(name), "RealMLX5EthRxWorker%uTakeoverCqes", i);
        setProperty(name, present ? s.rx_worker_sample[i].takeover_cqes : uint64_t(0), 64);
    }
    // One publication of the saved preparation sample; Active is the derived
    // readback, so an off-stage request can never appear active.
    const auto &p = s.rx_prepare_sample;
    setProperty("RealMLX5EthRxPrepareModeActive", p.mode, 32);
    setProperty("RealMLX5EthRxPrepParentDispatchNs", p.parent_dispatch_ns, 64);
    setProperty("RealMLX5EthRxPrepParentPollNs", p.parent_poll_ns, 64);
    setProperty("RealMLX5EthRxPrepJoinNs", p.join_ns, 64);
    setProperty("RealMLX5EthRxPrepParentCopyNs", p.copy_ns, 64);
    setProperty("RealMLX5EthRxPrepParentCopyUnits", p.copy_units, 64);
    setProperty("RealMLX5EthRxPrepParentCopyBytes", p.copy_bytes, 64);
    setProperty("RealMLX5EthRxPrepCopyFailures", p.copy_failures, 64);
    setProperty("RealMLX5EthRxPrepDeliveryNs", p.delivery_ns, 64);
    setProperty("RealMLX5EthRxPrepSubmitNs", p.submit_ns, 64);
    setProperty("RealMLX5EthRxPrepSubmitLists", p.submit_lists, 64);
    setProperty("RealMLX5EthRxPrepSubmitUnits", p.submit_units, 64);
    setProperty("RealMLX5EthRxPrepWorkerSubmitUnits", p.worker_submit_units, 64);
    setProperty("RealMLX5EthRxWorkerDeliver", true);
    setProperty("RealMLX5EthRxPrepSubmitFailures", p.submit_failures, 64);
    const auto handoff = s.network.handoff_totals();
    setProperty("RealMLX5EthSyncLists", handoff.lists, 64);
    setProperty("RealMLX5EthSyncPackets", handoff.packets, 64);
    setProperty("RealMLX5EthSyncDropped", handoff.dropped, 64);
    setProperty("RealMLX5EthSyncPeak", handoff.peak, 64);
    setProperty("RealMLX5EthSyncRefused", s.network.handoff_refused(), 64);
    setProperty("RealMLX5EthRxPrepHelperCopyNs", p.helper_copy_ns, 64);
    setProperty("RealMLX5EthRxPrepHelperCopyUnits", p.helper_copy_units, 64);
    setProperty("RealMLX5EthRxPrepHelperCopyBytes", p.helper_copy_bytes, 64);
    setProperty("RealMLX5EthRxPrepHelperCopyFailures", p.helper_copy_failures, 64);
    setProperty("RealMLX5EthRxPrepTakeoverCopyNs", p.takeover_copy_ns, 64);
    setProperty("RealMLX5EthRxPrepTakeoverCopyUnits", p.takeover_copy_units, 64);
    setProperty("RealMLX5EthRxPrepTakeoverCopyBytes", p.takeover_copy_bytes, 64);
    setProperty("RealMLX5EthRxPrepTakeoverCopyFailures", p.takeover_copy_failures, 64);
    setProperty("RealMLX5EthRxPrepCacheDiscards", p.cache_discards, 64);
    setProperty("RealMLX5EthRxPrepPreparedUnits", p.prepared_units, 64);
    setProperty("RealMLX5EthRxPrepPreparedBytes", p.prepared_bytes, 64);
    setProperty("RealMLX5EthRxPrepFailures", p.failures, 64);
    // The sample was taken under the first control_ hold. Revalidate the
    // membership generation here, under the publication hold, so a callback
    // that failed in between cannot be followed by a positive readback.
    const bool profile_active = s.profile_active_sample && s.network.multicast_reconciled();
    if (!profile_active) s.profile_active_sample = 0;
    setProperty("RealMLX5EthernetProfileActive", profile_active ? "performance" : "none");
}

void RealMLX5CX5Native::publish_queue_layout() {
    if (!state_) return;
    auto &s = *state_;
    ++s.eth_layout_gen;
    const uint32_t publishing = s.rx_sample_gen + 1;
    setProperty("RealMLX5EthRxGen", publishing, 32);
    removeProperty("RealMLX5EthRxPollV2");
    setProperty("RealMLX5EthQueuesLive", s.eth_queues.live);
    setProperty("RealMLX5EthQueuesOwned", s.eth_queues.owned);
    const unsigned rx = s.eth_queues.live ? s.eth_queues.rx_count : 0;
    const unsigned tx = s.eth_queues.live ? s.eth_queues.tx_count : 0;
    setProperty("RealMLX5EthRssQueuesActive", rx, 32);
    setProperty("RealMLX5EthTssQueuesActive", tx, 32);
    setProperty("RealMLX5EthRqtEntries", s.eth_queues.live ? s.eth_queues.rqt_entries : 0, 32);
    // All generation-specific totals are cleared here, even at off/shrink, so
    // they always match the freshly zeroed lanes. Diagnostic TxSent/Completed
    // and cumulative RxDropped stay untouched; RxDelivered is refreshed below
    // because a new generation publishes before the next periodic sample.
    setProperty("RealMLX5EthRxAccepted", uint32_t(0), 32);
    setProperty("RealMLX5EthRxQueued", uint32_t(0), 32);
    setProperty("RealMLX5EthRxRingDropped",
                (s.eth_queues.live && s.rx_generation_stopped) ? s.rx_last_stop_dropped : uint32_t(0), 32);
    setProperty("RealMLX5EthRxLastStopDropped", s.rx_last_stop_dropped, 32);
    // A new generation starts with no timing: the live counters and the saved
    // sample are both cleared, and publish_rx_worker_tables() below emits the
    // zeroed snapshot (Active included) inside this layout's generation.
    s.rx_prepare = State::RxPrepareStats{};
    s.rx_prepare_sample = State::RxPrepareStats{};
    s.profile_active_sample = 0;
    // The previous generation may have delivered more since its last periodic
    // publication; refresh the cumulative total inside this odd/even window.
    setProperty("RealMLX5EthRxDelivered", uint32_t(s.network.rx_delivered()), 32);
    setProperty("RealMLX5EthRxRetryDrops", uint64_t(s.rx_retry_drops), 64);
    setProperty("RealMLX5EthRxMalformed", uint32_t(0), 32);
    setProperty("RealMLX5EthRxLroAggregates", uint32_t(0), 32);
    setProperty("RealMLX5EthRxLroSegments", uint32_t(0), 32);
    setProperty("RealMLX5EthRxLroRejected", uint32_t(0), 32);
    setProperty("RealMLX5EthRxLroBytes", uint64_t(0), 64);
    setProperty("RealMLX5EthRxCsumIPv4", uint32_t(0), 32);
    setProperty("RealMLX5EthRxCsumIPv6", uint32_t(0), 32);
    setProperty("RealMLX5EthRxFragSeen", uint32_t(0), 32);
    setProperty("RealMLX5EthRxFragClaimed", uint32_t(0), 32);
    setProperty("RealMLX5EthTxConfirmed", uint32_t(0), 32);
    setProperty("RealMLX5EthTxErrors", uint32_t(0), 32);
    setProperty("RealMLX5EthTxOffloadPosted", uint64_t(0), 64);
    setProperty("RealMLX5EthTxLsoPosted", uint64_t(0), 64);
    setProperty("RealMLX5EthTxLsoSegments", uint64_t(0), 64);
    setProperty("RealMLX5EthTxLsoRefused", uint64_t(0), 64);
    setProperty("RealMLX5EthTxLsoFallback", uint64_t(0), 64);
    setProperty("RealMLX5EthTxSqNopBlocks", uint64_t(0), 64);
    setProperty("RealMLX5EthTxFault", false);
    setProperty("RealMLX5EthRxFault", false);
    for (unsigned i = 0; i < cx5_native::Hca::EthernetQueues::ethernet_rx_queues_max; ++i) {
        char name[64];
        const bool live = i < rx && s.eth_queues.rx[i].rq.live;
        snprintf(name, sizeof(name), "RealMLX5EthRxQ%uRQN", i);
        setProperty(name, live ? s.eth_queues.rx[i].rq.id : 0, 32);
        snprintf(name, sizeof(name), "RealMLX5EthRxQ%uSlots", i);
        setProperty(name, live ? s.eth_queues.rx[i].geometry.slots() : 0, 32);
        snprintf(name, sizeof(name), "RealMLX5EthRxQ%uCredits", i);
        setProperty(name, live ? s.eth_queues.rx[i].producer - s.eth_queues.rx[i].harvest : 0, 32);
        snprintf(name, sizeof(name), "RealMLX5EthRxQ%uUAR", i);
        setProperty(name, live ? uint32_t(s.eth_queues.rx[i].uar2 ? 1 : 0) : 0, 32);
        // Start a new generation or an off state with no stale lane counters.
        const char *const rx_counters[] = {
            "Packets",     "Bytes",          "Completions",   "Interrupts",       "Drops",         "Errors",
            "Malformed",   "MalformedShort", "MalformedLong", "MalformedForeign", "LroAggregates", "LroSegments",
            "LroRejected", "LroLastSeq",     "LroLastBytes",  "LroLastSegments",  "LroLastPsh"};
        for (const char *suffix : rx_counters) {
            snprintf(name, sizeof(name), "RealMLX5EthRxQ%u%s", i, suffix);
            setProperty(name, uint64_t(0), 64);
        }
        if (live && s.rx_generation_stopped) {
            snprintf(name, sizeof(name), "RealMLX5EthRxQ%uDrops", i);
            setProperty(name, s.eth_queues.rx[i].dropped, 32);
        }
    }
    for (unsigned i = 0; i < cx5_native::Hca::EthernetQueues::ethernet_tx_queues_max; ++i) {
        char name[64];
        const bool live = i < tx && s.eth_queues.tx_present(i);
        snprintf(name, sizeof(name), "RealMLX5EthTxQ%uSQN", i);
        setProperty(name, live ? s.eth_queues.tx_at(i).sq.id : 0, 32);
        const char *const tx_counters[] = {"Sent",       "Completed",     "Packets",    "Bytes",
                                           "Errors",     "OffloadPosted", "LsoPosted",  "LsoFallback",
                                           "LsoRefused", "LsoSegments",   "SqNopBlocks"};
        for (const char *suffix : tx_counters) {
            snprintf(name, sizeof(name), "RealMLX5EthTxQ%u%s", i, suffix);
            setProperty(name, uint64_t(0), 64);
        }
    }
    s.rx_published = rx;
    s.tx_published = tx;
    publish_rx_worker_tables();
    s.rx_sample_gen = publishing + 1;
    setProperty("RealMLX5EthRxGen", s.rx_sample_gen, 32);
}

void RealMLX5CX5Native::sample_path(bool pcie_due) {
    if (!state_ || stopping_ || tearing_down_) return;
    auto &s = *state_;
    // Every lock below is try-only and the data lock is released before each
    // firmware command, so an RDMA registration or posting burst skips this
    // round instead of stalling the packet timer. A skipped round never
    // changes the port state.
    const uint64_t began = uptime_nanoseconds();
    using SampleStatus = cx5_native::AppleProvider::SampleStatus;
    bool active = false;
    bool physical = false, valid = true;
    cx5_native::Hca::PortMedia media{};
    SampleStatus port_status;
    if (s.eth_system_owned && s.system_ready)
        port_status = s.verbs.try_sample_port(active, physical, valid, &media);
    else
        port_status = s.verbs.try_sample_port(active);
    const bool port_ok = port_status == SampleStatus::ok;
    if (port_status == SampleStatus::skipped) ++s.sample_skips;
    // Checks and returns unless entry 0 is missing and free; then this is the
    // same family call publication makes, outside every provider lock.
    if (port_ok && s.interface) s.verbs.restore_default_gid();
    cx5_native::AppleProvider::GidStatus gid;
    const bool gid_ok = s.verbs.try_gid_status(gid);
    bool pcie_sampled = false, pcie_failed = false;
    cx5_native::Hca::PcieCounters counters{};
    if (pcie_due && !s.pcie_counters_refused) {
        // Only a firmware refusal disables PCIe sampling; a busy lock is a
        // skipped round and keeps the existing cadence.
        const SampleStatus status = s.verbs.try_sample_pcie(counters, pcie_sampled);
        pcie_failed = status == SampleStatus::failed;
        if (status == SampleStatus::skipped) ++s.sample_skips;
    }
    // Once a second, level the interface's counters with the wire: what
    // the port showed a round ago beyond what the interface shows now.
    bool wire_credited = false, wire_failed = false;
    if (pcie_due && s.wire_credit_enabled && !s.wire_counters_refused && s.eth_system_owned && s.system_ready) {
        uint64_t port[cx5_native::Hca::port_counter_count];
        const SampleStatus status = s.verbs.try_sample_wire(port);
        wire_failed = status == SampleStatus::failed && s.hca.transport.last.completed == 1 &&
                      s.hca.transport.last.firmware_status;
        if (status == SampleStatus::skipped) ++s.sample_skips;
        cx5::WireTotals iface;
        if (status == SampleStatus::ok && s.network.interface_totals(iface)) {
            const cx5::WireTotals add = s.wire_credit.step(cx5::wire_totals(port), iface);
            s.network.credit_wire(add);
            s.wire_credited.rx_frames += add.rx_frames;
            s.wire_credited.rx_bytes += add.rx_bytes;
            s.wire_credited.tx_frames += add.tx_frames;
            s.wire_credited.tx_bytes += add.tx_bytes;
            ++s.wire_credit_rounds;
            wire_credited = true;
        } else if (status != SampleStatus::skipped)
            s.wire_credit.reset();
    }
    const uint64_t elapsed = uptime_nanoseconds() - began;
    if (elapsed > s.sample_max_ns) s.sample_max_ns = elapsed;
    if (elapsed > 1000000) ++s.sample_over_1ms;
    if (port_ok && s.eth_system_owned) {
        if (valid) {
            if (s.system_controller) {
                publish_media_sample(s, media);
                const bool reported = s.system_controller->setLink(physical, cx5_native::managed_media(media));
                setProperty("RealMLX5SystemEthernetMediaPending", !reported);
                s.media_schedule.published(uptime_nanoseconds(), reported);
            }
            setProperty("RealMLX5SystemEthernetLink", physical);
            s.lag_link = physical;
        }
    }
    if (port_ok && active != s.active) {
        s.active = active;
        setProperty("RealMLX5PortActive", active);
        s.verbs.dispatch_port_event(active);
    } else if (port_ok && valid && s.eth_system_owned && s.system_ready) {
        // MTU settlement can conservatively publish false while the event
        // cache is still true. Refresh readback without a duplicate event.
        setProperty("RealMLX5PortActive", active);
    }
    if (gid_ok && (gid.live != s.gid.live || gid.adds != s.gid.adds || gid.deletes != s.gid.deletes)) {
        s.gid = gid;
        setProperty("RealMLX5GidLive", gid.live);
        setProperty("RealMLX5GidAdds", gid.adds, 64);
        setProperty("RealMLX5GidDeletes", gid.deletes, 64);
    }
    if (wire_failed) {
        s.wire_counters_refused = true;
        setProperty("RealMLX5WireCreditState", "off: the device refused its port counters");
    } else if (wire_credited) {
        setProperty("RealMLX5WireCreditState", "on");
        setProperty("RealMLX5WireCreditRounds", s.wire_credit_rounds, 64);
        setProperty("RealMLX5WireCreditRxPackets", s.wire_credited.rx_frames, 64);
        setProperty("RealMLX5WireCreditRxBytes", s.wire_credited.rx_bytes, 64);
        setProperty("RealMLX5WireCreditTxPackets", s.wire_credited.tx_frames, 64);
        setProperty("RealMLX5WireCreditTxBytes", s.wire_credited.tx_bytes, 64);
    }
    if (pcie_failed) {
        s.pcie_counters_refused = true;
        char text[96];
        snprintf(text, sizeof(text), "refused: status %u syndrome %08x", s.hca.transport.last.firmware_status,
                 s.hca.transport.last.syndrome);
        setProperty("RealMLX5PcieCounters", text);
    } else if (pcie_sampled) {
        setProperty("RealMLX5PcieCounters", "sampled every second");
        setProperty("RealMLX5PcieOutboundStalledReads", counters.stalled_reads, 32);
        setProperty("RealMLX5PcieOutboundStalledWrites", counters.stalled_writes, 32);
        setProperty("RealMLX5PcieOutboundStalledReadSeconds", counters.stalled_reads_events, 32);
        setProperty("RealMLX5PcieOutboundStalledWriteSeconds", counters.stalled_writes_events, 32);
        setProperty("RealMLX5PcieRxErrors", counters.rx_errors, 32);
        setProperty("RealMLX5PcieTxErrors", counters.tx_errors, 32);
        setProperty("RealMLX5PcieCrcErrorsDllp", counters.crc_error_dllp, 32);
        setProperty("RealMLX5PcieCrcErrorsTlp", counters.crc_error_tlp, 32);
    }
}

void RealMLX5CX5Native::poll(OSObject *owner, IOTimerEventSource *timer) {
    auto *self = OSDynamicCast(RealMLX5CX5Native, owner);
    if (!self || self->stopping_ || !self->state_) return;
    auto &s = *self->state_;
    if (s.eth_system_owned) s.poll_timer.fired();
    cx5_native::ManagedPacketGate::Pin service(s.system_controller ? &s.system_controller->packets : nullptr);
    if (!service) {
        self->removeProperty("RealMLX5EthRxPollV2");
        if (!self->stopping_ && timer) s.poll_timer.arm(*timer, uptime_nanoseconds(), 10);
        return;
    }
    bool ip = false, rx_live = false;
    bool locked = false;
    if (self->control_ && IOLockTryLock(self->control_)) {
        locked = true;
        ip = s.eth_stage == cx5::EthernetStage::ip && s.eth_queues.mode == cx5_native::Hca::EthernetQueues::Mode::ip;
        rx_live = s.eth_queues.rx_live;
        IOLockUnlock(self->control_);
    }
    if (!locked && !self->stopping_) {
        s.service_continue = true;
        s.service_productive = false;
    }
    // The managed watchdog can tick at 1 or 50 ms, depending on interrupts.
    // Use elapsed time for carrier/media, including when traffic is idle.
    // Keep the legacy path's original tick counters.
    bool sample_due = false, pcie_due = false;
    if (s.eth_system_owned) {
        if (locked && !__atomic_load_n(&s.system_building, __ATOMIC_ACQUIRE))
            sample_due = s.media_schedule.due(uptime_nanoseconds(), pcie_due);
    } else if (!ip) {
        pcie_due = ((++s.pcie_polls & 1) == 0);
        sample_due = true;
    } else if ((++s.fast_ticks % 500) == 0) {
        pcie_due = (s.fast_ticks % 1000) == 0;
        sample_due = true;
    }
    if (ip) {
        // Service under a try-lock and deliver outside every provider lock.
        // Packet service never programs multicast: that can wait on
        // CommandGuard and issue firmware commands. Callbacks and activation
        // do it in sleepable context; a failed callback stays dirty and
        // suppresses Active.
        self->service_data_path();
    } else if (rx_live && self->control_ && IOLockTryLock(self->control_)) {
        // Revalidate the diagnostic mode at the second lock before publishing
        // its raw totals; an IP transition may have won since the first read.
        if (s.eth_queues.rx_live && s.eth_queues.mode == cx5_native::Hca::EthernetQueues::Mode::diagnostic) {
            s.hca.ethernet_rx_poll(s.eth_queues, s.eth_run, s.eth_sequence, s.eth_bytes);
            self->setProperty("RealMLX5EthRxAccepted", s.eth_queues.rx_accepted(), 32);
            self->setProperty("RealMLX5EthRxMalformed", s.eth_queues.rx_malformed(), 32);
        }
        IOLockUnlock(self->control_);
    }
    // Sampling runs after the packet service on the slow cadence only.
    if (sample_due) self->sample_path(pcie_due);
    if (s.hca.relaxed_ordering_requested) {
        self->setProperty("RealMLX5RelaxedOrderingRefused", s.hca.relaxed_ordering_refused);
        self->setProperty("RealMLX5RelaxedOrderingKeys", s.hca.relaxed_ordering_keys, 64);
    }
    const uint64_t stat_now = uptime_nanoseconds();
    if (!ip && stat_now >= s.stat_stamp + 1000000000ull) self->removeProperty("RealMLX5EthRxPollV2");
    if (ip && stat_now >= s.stat_stamp + 1000000000ull) {
        s.stat_stamp = stat_now;
        // RX-only totals: TX counters advance in BSD output callbacks without
        // control_, so this capture must not copy the all-direction struct.
        decltype(s.network.rx_statistics()) stats{};
        unsigned rx_count = 0, tx_count = 0, rqt_entries = 0;
        uint32_t layout_gen = 0;
        uint32_t accepted_total = 0;
        uint64_t tx_done = 0;
        uint32_t tx_errors = 0;
        bool tx_fault = false, sampled = false;
        uint64_t poll_admin = 0;
        bool publish_poll = false;
        // Capture every mutable queue field from one control_-held generation
        // into the driver's own storage, never a stack array. Service only
        // advances these counters under the same lock, so totals and per-lane
        // values describe one instant. A busy lock skips this round.
        if (self->control_ && IOLockTryLock(self->control_)) {
            stats = s.network.rx_statistics();
            layout_gen = s.eth_layout_gen;
            rx_count = s.eth_queues.rx_count;
            tx_count = s.eth_queues.tx_count;
            rqt_entries = s.eth_queues.rqt_entries;
            // Service joins all worker tickets before releasing control_.
            // Sample the same wave as the ordinary queue counters.
            auto &poll = s.poll_sample;
            poll_admin = s.system_controller ? s.system_controller->adminState() : 0;
            poll.version = 2;
            poll.ip_generation = s.eth_ip_gen;
            poll.layout = layout_gen;
            poll.mtu = s.eth_queues.ip_mtu;
            poll.budget_cap = s.eth_queues.rx_poll_policy.budget_cap;
            poll.drain_passes = s.eth_queues.rx_poll_policy.drain_passes;
            poll.lanes = rx_count == 8 && s.eth_queues.lro_software && s.eth_queues.rx_workers == 8 &&
                                 !s.eth_queues.rx_faulted() && !s.network.lro_raw_faulted()
                             ? 8
                             : 0;
            s.cqe_sample[0] = s.cqe_sample[1] = s.cqe_sample[2] = 0;
            s.vlan_sample = 0;
            for (unsigned i = 0; i < rx_count; ++i) {
                const auto &rx = s.eth_queues.rx[i];
                s.cqe_sample[0] += rx.cqe_blocks;
                s.cqe_sample[1] += rx.cqe_block_packets;
                s.cqe_sample[2] += rx.cqe_block_refused;
                s.vlan_sample += rx.vlan_frames;
                if (poll.lanes) {
                    if (rx.lro_counters == &s.poll_live[i].counts)
                        poll.lane[i] = s.poll_live[i].counts;
                    else
                        poll.lanes = 0;
                }
                s.rx_sample[i] = {rx.accepted,
                                  rx.completions,
                                  rx.interrupts,
                                  rx.dropped,
                                  rx.sequence_errors,
                                  rx.malformed,
                                  rx.malformed_short,
                                  rx.malformed_long,
                                  rx.malformed_foreign,
                                  rx.queued,
                                  rx.csum_ipv4,
                                  rx.csum_ipv6,
                                  rx.frag_seen,
                                  rx.frag_claimed,
                                  rx.lro_aggregates,
                                  rx.lro_segments,
                                  rx.lro_rejected,
                                  rx.lro_last_seq,
                                  rx.lro_last_bytes,
                                  rx.lro_last_segments,
                                  rx.lro_last_psh,
                                  rx.bytes,
                                  rx.lro_bytes,
                                  rx.geometry.slots(),
                                  rx.producer - rx.harvest,
                                  rx.rq.id,
                                  uint32_t(rx.uar2 ? 1 : 0)};
                accepted_total += s.rx_sample[i].packets;
            }
            // TX lanes advance in the service path under eth_lock_, not
            // control_. Take one coherent lane snapshot under that lock while
            // control_ prevents an off/recreate from replacing the backing.
            unsigned tx_lanes = 0;
            uint64_t done = 0;
            uint32_t errors = 0;
            bool fault = false;
            const bool tx_ok = self->state_->verbs.ethernet_try_take_tx_snapshot(
                s.eth_queues, s.tx_sample, cx5_native::Hca::EthernetQueues::ethernet_tx_queues_max, tx_lanes, done,
                errors, fault);
            self->snapshot_rx_worker_samples(s);
            s.profile_active_sample = self->profile_live(s, tx_ok, fault, tx_lanes) ? 1u : 0u;
            IOLockUnlock(self->control_);
            if (tx_ok) {
                tx_count = tx_lanes;
                tx_done = done;
                tx_errors = errors;
                tx_fault = fault;
                sampled = true;
            }
        }
        if (sampled) {
            // Serialize the whole publication with layout changes. If a
            // stop/recreate won while the capture ran, drop it entirely.
            if (!self->control_ || !IOLockTryLock(self->control_)) {
                sampled = false;
            } else if (s.eth_layout_gen != layout_gen || s.eth_stage != cx5::EthernetStage::ip ||
                       s.eth_queues.mode != cx5_native::Hca::EthernetQueues::Mode::ip) {
                IOLockUnlock(self->control_);
                sampled = false;
            }
        }
        if (sampled) {
            // The generation is odd before any pair-level, Active, RQT, fault
            // or lane value is written, and turns even only after the last
            // per-lane publication below.
            const uint32_t publishing = s.rx_sample_gen + 1;
            self->setProperty("RealMLX5EthRxGen", publishing, 32);
            self->setProperty("RealMLX5EthRssQueuesActive", rx_count, 32);
            self->setProperty("RealMLX5EthTssQueuesActive", tx_count, 32);
            self->setProperty("RealMLX5EthRqtEntries", rqt_entries, 32);
            self->publish_rx_worker_samples();
            self->setProperty("RealMLX5EthRxDelivered", uint32_t(stats.in_packets), 32);
            self->setProperty("RealMLX5EthRxDropped", uint32_t(stats.in_dropped), 32);
            self->setProperty("RealMLX5EthTxConfirmed", uint32_t(tx_done), 32);
            self->setProperty("RealMLX5EthTxErrors", tx_errors, 32);
            self->setProperty("RealMLX5EthTxFault", tx_fault);
            // Every pair-level total is the sum of the captured view, never a
            // fresh live read. The generation stays odd through the TX lanes
            // and becomes even only after the last per-lane property.
            uint32_t queued_total = 0, dropped_total = 0, malformed_total = 0;
            uint32_t csum4 = 0, csum6 = 0, frag_seen = 0, frag_claimed = 0;
            uint64_t lro_bytes = 0;
            uint32_t lro_aggregates = 0, lro_segments = 0, lro_rejected = 0;
            for (unsigned i = 0; i < rx_count; ++i) {
                const auto &v = s.rx_sample[i];
                queued_total += v.queued;
                dropped_total += v.drops;
                malformed_total += v.malformed;
                csum4 += v.csum_ipv4;
                csum6 += v.csum_ipv6;
                frag_seen += v.frag_seen;
                frag_claimed += v.frag_claimed;
                lro_bytes += v.lro_bytes;
                lro_aggregates += v.lro_aggregates;
                lro_segments += v.lro_segments;
                lro_rejected += v.lro_rejected;
            }
            self->setProperty("RealMLX5EthRxLroAggregates", lro_aggregates, 32);
            self->setProperty("RealMLX5EthRxLroSegments", lro_segments, 32);
            self->setProperty("RealMLX5EthRxLroRejected", lro_rejected, 32);
            self->setProperty("RealMLX5EthRxLroBytes", lro_bytes, 64);
            {
                // What the card merged itself, apart from the driver's own merging.
                uint64_t hw_bytes = 0;
                uint32_t hw_aggregates = 0, hw_segments = 0, hw_rejected = 0;
                for (unsigned i = 0; i < rx_count; ++i) {
                    const auto &h = s.eth_queues.rx[i].hw_lro;
                    hw_bytes += h.bytes;
                    hw_aggregates += h.aggregates;
                    hw_segments += h.segments;
                    hw_rejected += h.rejected;
                }
                self->setProperty("RealMLX5EthLroHardware", s.eth_queues.lro_hw_merge);
                self->setProperty("RealMLX5EthRxHwLroAggregates", hw_aggregates, 32);
                self->setProperty("RealMLX5EthRxHwLroSegments", hw_segments, 32);
                self->setProperty("RealMLX5EthRxHwLroRejected", hw_rejected, 32);
                self->setProperty("RealMLX5EthRxHwLroBytes", hw_bytes, 64);
            }
            self->setProperty("RealMLX5EthRxCqeBlocks", s.cqe_sample[0], 32);
            self->setProperty("RealMLX5EthRxCqeBlockPackets", s.cqe_sample[1], 32);
            self->setProperty("RealMLX5EthRxCqeBlocksRefused", s.cqe_sample[2], 32);
            self->setProperty("RealMLX5EthRxVlanFrames", s.vlan_sample, 64);
            self->setProperty("RealMLX5EthLroDeliveredAggregates", stats.in_lro_aggregates, 64);
            self->setProperty("RealMLX5EthLroDeliveredSegments", stats.in_lro_segments, 64);
            self->setProperty("RealMLX5EthLroDeliveredBytes", stats.in_lro_bytes, 64);
            self->setProperty("RealMLX5EthLroRawFaults", s.network.lro_raw_faults(), 64);
            self->setProperty("RealMLX5EthRxAccepted", accepted_total, 32);
            self->setProperty("RealMLX5EthRxQueued", queued_total, 32);
            self->setProperty("RealMLX5EthRxRingDropped", dropped_total, 32);
            self->setProperty("RealMLX5EthRxMalformed", malformed_total, 32);
            self->setProperty("RealMLX5EthRxCsumIPv4", csum4, 32);
            self->setProperty("RealMLX5EthRxCsumIPv6", csum6, 32);
            self->setProperty("RealMLX5EthRxCsumDelivered4", stats.in_claims_ipv4, 64);
            self->setProperty("RealMLX5EthRxCsumDelivered6", stats.in_claims_ipv6, 64);
            self->setProperty("RealMLX5EthRxFragSeen", frag_seen, 32);
            self->setProperty("RealMLX5EthRxFragClaimed", frag_claimed, 32);
            for (unsigned i = 0; i < rx_count; ++i) {
                const auto &v = s.rx_sample[i];
                char name[64];
                snprintf(name, sizeof(name), "RealMLX5EthRxQ%uPackets", i);
                self->setProperty(name, v.packets, 32);
                snprintf(name, sizeof(name), "RealMLX5EthRxQ%uBytes", i);
                self->setProperty(name, v.bytes, 64);
                snprintf(name, sizeof(name), "RealMLX5EthRxQ%uCompletions", i);
                self->setProperty(name, v.completions, 32);
                snprintf(name, sizeof(name), "RealMLX5EthRxQ%uInterrupts", i);
                self->setProperty(name, v.interrupts, 32);
                snprintf(name, sizeof(name), "RealMLX5EthRxQ%uDrops", i);
                self->setProperty(name, v.drops, 32);
                snprintf(name, sizeof(name), "RealMLX5EthRxQ%uErrors", i);
                self->setProperty(name, v.errors, 32);
                snprintf(name, sizeof(name), "RealMLX5EthRxQ%uMalformed", i);
                self->setProperty(name, v.malformed, 32);
                snprintf(name, sizeof(name), "RealMLX5EthRxQ%uMalformedShort", i);
                self->setProperty(name, v.short_frames, 32);
                snprintf(name, sizeof(name), "RealMLX5EthRxQ%uMalformedLong", i);
                self->setProperty(name, v.long_frames, 32);
                snprintf(name, sizeof(name), "RealMLX5EthRxQ%uMalformedForeign", i);
                self->setProperty(name, v.foreign, 32);
                snprintf(name, sizeof(name), "RealMLX5EthRxQ%uRQN", i);
                self->setProperty(name, v.rqn, 32);
                snprintf(name, sizeof(name), "RealMLX5EthRxQ%uSlots", i);
                self->setProperty(name, v.slots, 32);
                snprintf(name, sizeof(name), "RealMLX5EthRxQ%uCredits", i);
                self->setProperty(name, v.credits, 32);
                snprintf(name, sizeof(name), "RealMLX5EthRxQ%uUAR", i);
                self->setProperty(name, v.uar, 32);
                snprintf(name, sizeof(name), "RealMLX5EthRxQ%uLroAggregates", i);
                self->setProperty(name, v.lro_aggregates, 32);
                snprintf(name, sizeof(name), "RealMLX5EthRxQ%uLroSegments", i);
                self->setProperty(name, v.lro_segments, 32);
                snprintf(name, sizeof(name), "RealMLX5EthRxQ%uLroRejected", i);
                self->setProperty(name, v.lro_rejected, 32);
                snprintf(name, sizeof(name), "RealMLX5EthRxQ%uLroLastSeq", i);
                self->setProperty(name, v.lro_last_seq, 32);
                snprintf(name, sizeof(name), "RealMLX5EthRxQ%uLroLastBytes", i);
                self->setProperty(name, v.lro_last_bytes, 32);
                snprintf(name, sizeof(name), "RealMLX5EthRxQ%uLroLastSegments", i);
                self->setProperty(name, v.lro_last_segments, 32);
                snprintf(name, sizeof(name), "RealMLX5EthRxQ%uLroLastPsh", i);
                self->setProperty(name, v.lro_last_psh, 32);
            }
            for (unsigned i = 0; i < tx_count; ++i) {
                const auto &t = s.tx_sample[i];
                char name[64];
                snprintf(name, sizeof(name), "RealMLX5EthTxQ%uSQN", i);
                self->setProperty(name, t.sqn, 32);
                snprintf(name, sizeof(name), "RealMLX5EthTxQ%uSent", i);
                self->setProperty(name, t.sent, 32);
                snprintf(name, sizeof(name), "RealMLX5EthTxQ%uCompleted", i);
                self->setProperty(name, t.completed, 32);
                snprintf(name, sizeof(name), "RealMLX5EthTxQ%uPackets", i);
                self->setProperty(name, t.packets, 64);
                snprintf(name, sizeof(name), "RealMLX5EthTxQ%uBytes", i);
                self->setProperty(name, t.bytes, 64);
                snprintf(name, sizeof(name), "RealMLX5EthTxQ%uErrors", i);
                self->setProperty(name, t.errors, 32);
                snprintf(name, sizeof(name), "RealMLX5EthTxQ%uOffloadPosted", i);
                self->setProperty(name, t.offload_posted, 64);
                snprintf(name, sizeof(name), "RealMLX5EthTxQ%uLsoPosted", i);
                self->setProperty(name, t.lso_posted, 64);
                snprintf(name, sizeof(name), "RealMLX5EthTxQ%uLsoFallback", i);
                self->setProperty(name, t.lso_fallback, 64);
                snprintf(name, sizeof(name), "RealMLX5EthTxQ%uLsoRefused", i);
                self->setProperty(name, t.lso_refused, 64);
                snprintf(name, sizeof(name), "RealMLX5EthTxQ%uLsoSegments", i);
                self->setProperty(name, t.lso_segments, 64);
                snprintf(name, sizeof(name), "RealMLX5EthTxQ%uSqNopBlocks", i);
                self->setProperty(name, t.sq_nop_blocks, 64);
            }
            const auto counters = s.verbs.ethernet_counters();
            self->setProperty("RealMLX5EthTxEnqueued", counters.enqueued, 64);
            self->setProperty("RealMLX5EthTxFull", counters.full, 64);
            self->setProperty("RealMLX5EthTxDeferred", counters.tx_deferred, 64);
            self->setProperty("RealMLX5EthTxFullDescriptors", counters.full_descriptors, 64);
            self->setProperty("RealMLX5EthTxFullSuper", counters.full_super, 64);
            self->setProperty("RealMLX5EthTxFullOther", counters.full_other, 64);
            self->setProperty("RealMLX5EthTxPressureAttempts", counters.pressure_attempts, 64);
            self->setProperty("RealMLX5EthTxPressureRecovered", counters.pressure_recovered, 64);
            self->setProperty("RealMLX5EthTxDeferredEthernet", counters.deferred_ethernet, 64);
            self->setProperty("RealMLX5EthTxDeferredVerbs", counters.deferred_verbs, 64);
            self->setProperty("RealMLX5EthTxDmaBlocked", counters.dma_blocked, 64);
            self->setProperty("RealMLX5EthTxKickRequested", __atomic_load_n(&s.tx_kick_requested, __ATOMIC_RELAXED),
                              64);
            self->setProperty("RealMLX5EthTxKickRuns", s.tx_kick_runs, 64);
            self->setProperty("RealMLX5EthTxKickProgress", s.tx_kick_progress, 64);
            self->setProperty("RealMLX5EthTxKickDeferred", s.tx_kick_deferred, 64);
            self->setProperty("RealMLX5EthTxOffloadReq", counters.offload_requested, 64);
            // Validated TX evidence is per-SQ: sum every live lane, casting
            // each wrapping uint32 lane counter into the 64-bit total, so a
            // scaled run reports SQ0+SQ1+... rather than SQ0 alone.
            uint64_t offload_posted = 0, lso_posted = 0, lso_fallback = 0;
            uint64_t lso_refused = 0, lso_segments = 0, sq_nop = 0;
            for (unsigned i = 0; i < tx_count; ++i) {
                const auto &t = s.tx_sample[i];
                offload_posted += t.offload_posted;
                lso_posted += t.lso_posted;
                lso_fallback += t.lso_fallback;
                lso_refused += t.lso_refused;
                lso_segments += t.lso_segments;
                sq_nop += t.sq_nop_blocks;
            }
            self->setProperty("RealMLX5EthTxOffloadPosted", offload_posted, 64);
            self->setProperty("RealMLX5EthTxOffloadRefused", counters.offload_refused, 64);
            self->setProperty("RealMLX5EthTxLsoPosted", lso_posted, 64);
            self->setProperty("RealMLX5EthTxLsoFallback", lso_fallback, 64);
            self->setProperty("RealMLX5EthTxLsoRefused", lso_refused, 64);
            self->setProperty("RealMLX5EthTxLsoSegments", lso_segments, 64);
            self->setProperty("RealMLX5EthTxSqNopBlocks", sq_nop, 64);
            self->setProperty("RealMLX5Quarantined", s.hca.transport.quarantined);
            {
                const bool automatic = __atomic_load_n(&auto_recover, __ATOMIC_ACQUIRE);
                self->setProperty("RealMLX5AutoRecover", automatic);
                self->setProperty("RealMLX5FaultTime", s.hca.transport.fault_time, 64);
                // Quarantined on a few publications running, so that a
                // teardown already under way is not raced: then, if asked
                // to, recover on a thread of its own.
                if (!s.hca.transport.quarantined)
                    self->quarantined_polls_ = 0;
                else if (automatic && !self->recovering_ && !self->auto_pending_ && ++self->quarantined_polls_ >= 3) {
                    if (auto call = thread_call_allocate(auto_recover_call, self)) {
                        self->auto_pending_ = true;
                        self->quarantined_polls_ = 0;
                        self->retain();
                        thread_call_enter1(call, call);
                    }
                }
            }
            self->setProperty("RealMLX5EthRxSkipped", uint64_t(s.service_skips), 64);
            self->setProperty("RealMLX5EthServiceGapMaxUs", s.service_gap_max / 1000, 64);
            self->setProperty("RealMLX5EthTxQueueBusyMaxUs", s.tx_pending_max / 1000, 64);
            const auto rx_fail = s.network.rx_failures();
            self->setProperty("RealMLX5EthRxAllocFail", rx_fail.allocate, 64);
            self->setProperty("RealMLX5EthRxCopyFail", rx_fail.copy, 64);
            self->setProperty("RealMLX5EthRxFrameFail", rx_fail.frame, 64);
            self->setProperty("RealMLX5EthRxDeliverFail", rx_fail.deliver, 64);
            self->setProperty("RealMLX5EthRxFailShort", rx_fail.short_frames, 64);
            self->setProperty("RealMLX5EthRxFailJumbo", rx_fail.jumbo_frames, 64);
            self->setProperty("RealMLX5EthRxFailOther", rx_fail.other_frames, 64);
            self->setProperty("RealMLX5EthRxLastError", uint32_t(rx_fail.last_error), 32);
            self->setProperty("RealMLX5EthRxLastBytes", rx_fail.last_bytes, 32);
            self->setProperty("RealMLX5EthRxLastStage", uint32_t(rx_fail.last_stage), 32);
            self->setProperty("RealMLX5EthRxRetryDrops", uint64_t(s.rx_retry_drops), 64);
            const auto sampler = s.verbs.sampler_counters();
            self->setProperty("RealMLX5EthSampleRounds", sampler.attempts, 64);
            self->setProperty("RealMLX5EthSampleCommandBusy", sampler.command_busy, 64);
            self->setProperty("RealMLX5EthSampleProviderBusy", sampler.provider_busy, 64);
            self->setProperty("RealMLX5EthSamplePublishBusy", sampler.publish_busy, 64);
            self->setProperty("RealMLX5EthSampleFailures", sampler.failures, 64);
            self->setProperty("RealMLX5EthSampleSkips", uint64_t(s.sample_skips), 64);
            // Memory pages firmware asked for after startup (unlocked reads).
            {
                char version[24];
                snprintf(version, sizeof(version), "%u.%u.%u", unsigned(s.hca.firmware_major),
                         unsigned(s.hca.firmware_minor), unsigned(s.hca.firmware_sub));
                self->setProperty("RealMLX5FirmwareVersion", version);
            }
            self->setProperty("RealMLX5CyclicReceivePool", s.hca.cyclic_receive_pool);
            self->setProperty("RealMLX5ReadResponderMax", 1u << s.hca.log_read_responder_max, 32);
            self->setProperty("RealMLX5ReadRequesterMax", 1u << s.hca.log_read_requester_max, 32);
            self->setProperty("RealMLX5RuntimePages", s.hca.runtime_pages, 32);
            {
                uint64_t interrupts = 0, events = 0, strays = 0, arms = 0;
                s.verbs.completion_counts(interrupts, events, strays, arms);
                self->setProperty("RealMLX5CompletionInterrupts", interrupts, 64);
                self->setProperty("RealMLX5CompletionEventsDelivered", events, 64);
                self->setProperty("RealMLX5CompletionEventStrays", strays, 64);
                self->setProperty("RealMLX5CompletionArms", arms, 64);
                self->setProperty("RealMLX5CompletionEventWaiting", s.hca.completion_pending());
                uint64_t objects = 0, unknown = 0;
                uint32_t last = 0;
                s.verbs.object_event_counts(objects, unknown, last);
                self->setProperty("RealMLX5ObjectEventsDelivered", objects, 64);
                self->setProperty("RealMLX5ObjectEventStrays", unknown, 64);
                self->setProperty("RealMLX5ObjectEventLast", last, 32);
                // Command channels processes hold open, and closed ones
                // firmware has not yet let go of.
                unsigned channels = 0, held = 0;
                s.verbs.user_counts(channels, held);
                self->setProperty("RealMLX5UserChannels", channels, 32);
                self->setProperty("RealMLX5UserChannelsHeld", held, 32);
                // What counts against the device's mapping window.
                unsigned regions = 0;
                uint64_t region_bytes = 0;
                s.verbs.region_counts(regions, region_bytes);
                self->setProperty("RealMLX5Regions", regions, 32);
                self->setProperty("RealMLX5RegionBytes", region_bytes, 64);
                // The rest of the window: what the driver itself has mapped.
                self->setProperty("RealMLX5OwnMappedBytes", cx5_native::Buffer::mapped(s.hca.transport.mapper()), 64);
                {
                    uint64_t overlaps = 0, overlap_bytes = 0;
                    s.verbs.region_overlaps(overlaps, overlap_bytes);
                    self->setProperty("RealMLX5RegionOverlaps", overlaps, 64);
                    self->setProperty("RealMLX5RegionOverlapBytes", overlap_bytes, 64);
                    uint64_t shared_now = 0, shared_peak = 0;
                    s.verbs.region_shared(shared_now, shared_peak);
                    self->setProperty("RealMLX5RegionSharedBytes", shared_now, 64);
                    self->setProperty("RealMLX5RegionSharedPeakBytes", shared_peak, 64);
                }
                self->setProperty("RealMLX5ApplePin", cx5_native::UserMemory::apple_pin());
                self->setProperty("RealMLX5PinFailures", cx5_native::UserMemory::failures(), 32);
                self->setProperty("RealMLX5PinFailureLast", cx5_native::UserMemory::last_failure(), 64);
                // 0: macOS has the port; 1, 2: a process has, and which way.
                self->setProperty("RealMLX5PortClaim", s.eth_steering.claim_way, 32);
                // The level the port's table is at (2, or 0 where the
                // device refused that) and how many process rules are in
                // the table ahead of it.
                self->setProperty("RealMLX5PortTableLevel", s.eth_steering.table_level, 32);
                self->setProperty("RealMLX5RulesAhead", s.eth_steering.ahead_rules, 32);
                // Diagnostic, unlocked: the last firmware command that was
                // refused (opcode in the top half, firmware's status below)
                // and its syndrome.
                self->setProperty("RealMLX5LastRefusedCommand", s.hca.last_refused, 32);
                self->setProperty("RealMLX5LastRefusedSyndrome", s.hca.last_refused_syndrome, 32);
                // What quarantined the device, if a command did: opcode,
                // error and the number of completion polls.
                self->setProperty("RealMLX5FaultCommand", s.hca.transport.fault_opcode, 32);
                self->setProperty("RealMLX5FaultError", s.hca.transport.fault_error, 32);
                self->setProperty("RealMLX5FaultPolls", s.hca.transport.fault_polls, 32);
            }
            self->setProperty("RealMLX5PageRequests", s.hca.page_requests, 32);
            self->setProperty("RealMLX5PageRefusals", s.hca.page_refusals, 32);
            self->setProperty("RealMLX5PageReturnRequests", s.hca.page_return_requests, 32);
            self->setProperty("RealMLX5PagesReturned", s.hca.pages_returned, 32);
            self->setProperty("RealMLX5CqErrors", s.hca.cq_errors, 32);
            self->setProperty("RealMLX5CqErrorLast", s.hca.cq_error_last, 32);
            // On-demand paging: whether the card took it, and its faults.
            self->setProperty("RealMLX5Paging", s.hca.paging);
            self->setProperty("RealMLX5PagingEvents", s.hca.paging_events);
            self->setProperty("RealMLX5PagingUmr", s.hca.paging_umr);
            // This driver reads a faulting request of a queue a process made
            // on the command channel (AppleProvider::user_queue). The
            // provider library reports it (REALMLX5_ODP_DEVX_QUEUES).
            self->setProperty("RealMLX5PagingUserQueues", s.hca.paging_umr);
            {
                cx5_native::AppleProvider::PagingCounts paged{};
                s.verbs.paging_counts(paged);
                self->setProperty("RealMLX5PagedAboveBytes", cx5_native::AppleProvider::paged_above, 64);
                self->setProperty("RealMLX5PagedBudgetBytes", cx5_native::AppleProvider::paged_budget, 64);
                self->setProperty("RealMLX5PagedPrefault", cx5_native::AppleProvider::paged_prefault);
                self->setProperty("RealMLX5PagedRegions", paged.regions, 64);
                self->setProperty("RealMLX5PagedMappedBytes", paged.bytes, 64);
                self->setProperty("RealMLX5PagedChunkBytes", cx5_native::RegisteredMemory::chunk_setting, 64);
                self->setProperty("RealMLX5PagedAheadBytes", cx5_native::AppleProvider::paged_ahead, 64);
                self->setProperty("RealMLX5PagedTableBytes", cx5_native::AppleProvider::paged_table, 64);
                self->setProperty("RealMLX5PagedChunksAhead", paged.ahead, 64);
                self->setProperty("RealMLX5PagedChunksTrimmed", paged.trimmed, 64);
                {
                    // Nanoseconds: this port's faults (mapping, telling the
                    // card, afterwards), then every port's chunks (wiring,
                    // addresses, writing in, writing out, letting go).
                    const auto &t = cx5_native::RegisteredMemory::times;
                    const uint64_t times[8] = {paged.resolve, paged.resume, paged.after, t.wire,
                                               t.translate,   t.write_in,   t.write_out, t.unwire};
                    if (auto *data = OSData::withBytes(times, sizeof(times))) {
                        self->setProperty("RealMLX5PagedTimes", data);
                        data->release();
                    }
                }
                self->setProperty("RealMLX5PagedChunksIn", paged.chunks_in, 64);
                self->setProperty("RealMLX5PagedChunksOut", paged.chunks_out, 64);
                self->setProperty("RealMLX5PageFaultsResolved", paged.resolved, 64);
                self->setProperty("RealMLX5PageFaultsFailed", paged.failed, 64);
                self->setProperty("RealMLX5PageFaultFailure", paged.last_failure, 32);
                self->setProperty("RealMLX5UmrOutOfStep", s.hca.umr_out_of_step, 32);
                self->setProperty("RealMLX5PagedSameDevice", cx5_native::RegisteredMemory::same_device, 32);
                self->setProperty("RealMLX5PagedSamePhysical", cx5_native::RegisteredMemory::same_physical, 32);
                self->setProperty("RealMLX5PagedReadOnlyChunks", cx5_native::RegisteredMemory::read_only_chunks, 64);
                self->setProperty("RealMLX5PagedLogged", cx5_native::RegisteredMemory::logged, 32);
                if (auto *data = OSData::withBytes(cx5_native::RegisteredMemory::log,
                                                   sizeof(cx5_native::RegisteredMemory::log))) {
                    self->setProperty("RealMLX5PagedLog", data);
                    data->release();
                }
            }
            self->setProperty("RealMLX5UmrStage", s.hca.umr_stage, 32);
            self->setProperty("RealMLX5UmrPosts", s.hca.umr_posts, 32);
            self->setProperty("RealMLX5UmrFailures", s.hca.umr_failures, 32);
            self->setProperty("RealMLX5UmrLastError", s.hca.umr_last_error, 32);
            self->setProperty("RealMLX5PageFaults", s.hca.page_faults, 32);
            self->setProperty("RealMLX5PageFaultResumes", s.hca.page_fault_resumes, 32);
            self->setProperty("RealMLX5PageFaultRefusals", s.hca.page_fault_refusals, 32);
            self->setProperty("RealMLX5PageFaultsDropped", s.hca.page_faults_dropped, 32);
            if (s.hca.page_faults)
                if (OSData *data = OSData::withBytes(s.hca.page_fault_last, sizeof(s.hca.page_fault_last))) {
                    self->setProperty("RealMLX5PageFaultLast", data);
                    data->release();
                }
            self->setProperty("RealMLX5PageReturnRefusals", s.hca.page_return_refusals, 32);
            {
                char text[12 * cx5_native::Hca::page_event_count + 1];
                size_t used = 0;
                text[0] = 0;
                const uint32_t total = s.hca.page_event_total, shown = total < cx5_native::Hca::page_event_count
                                                                           ? total
                                                                           : cx5_native::Hca::page_event_count;
                for (uint32_t i = total - shown; i < total && used < sizeof(text); ++i)
                    used += size_t(snprintf(text + used, sizeof(text) - used, "%s%d", i == total - shown ? "" : ",",
                                            s.hca.page_events[i % cx5_native::Hca::page_event_count]));
                self->setProperty("RealMLX5PageEvents", text);
            }
            self->setProperty("RealMLX5SteeringMemoryLive", s.hca.icm_live(), 64);
            {
                uint64_t own = 0;
                for (const auto &rx : s.eth_queues.rx)
                    own += rx.own_source;
                self->setProperty("RealMLX5OwnFramesDropped", own, 64);
                self->setProperty("RealMLX5LocalLoopbackOff", s.hca.local_loopback_off);
            }
            self->setProperty("RealMLX5EthSampleMaxUs", s.sample_max_ns / 1000, 64);
            self->setProperty("RealMLX5EthSampleOver1ms", s.sample_over_1ms, 64);
            self->setProperty("RealMLX5EthIrqEntries", s.irq_entries, 64);
            self->setProperty("RealMLX5EthIrqVector0", s.irq_vector0, 64);
            self->setProperty("RealMLX5EthIrqVector1", s.irq_vector1, 64);
            self->setProperty("RealMLX5EthIrqService", s.irq_service, 64);
            self->setProperty("RealMLX5EthWatchdogService", s.watchdog_service, 64);
            self->setProperty("RealMLX5EthEqEvents", s.eq_events, 64);
            self->setProperty("RealMLX5EthArmFailures", s.arm_failures, 64);
            self->setProperty("RealMLX5EthIrqRetries", s.irq_retries, 32);
            self->setProperty("RealMLX5EthIrqDeferred", s.irq_deferred, 64);
            // Finish the timer-private snapshot under lifecycle exclusion.
            // The existing scalar generation remains serialized as before.
            auto &poll = s.poll_sample;
            poll.generation = publishing + 1;
            publish_poll = poll.generation && poll.lanes && poll.ip_generation == s.eth_ip_gen &&
                           (poll_admin & 3) == 3 && !tx_fault && s.rx_prepare_sample.mode == 2 &&
                           s.profile_active_sample && !s.eth_queues.rx_faulted() && !s.network.lro_raw_faulted() &&
                           !__atomic_load_n(&s.system_raw_stop, __ATOMIC_ACQUIRE);
            s.rx_sample_gen = publishing + 1;
            self->setProperty("RealMLX5EthRxGen", s.rx_sample_gen, 32);
            IOLockUnlock(self->control_);
        }
        // Only this workloop timer writes poll_sample. Its packet pin stays
        // held through the copy; a resize must drain that pin. Never extend
        // control_ over the OSData allocation. A reader in the gap rejects
        // the old record by generation. A park can close TX independently.
        auto &snapshot = s.poll_sample;
        if (!publish_poll || !s.system_controller || __atomic_load_n(&s.poll_revoked, __ATOMIC_ACQUIRE) ||
            s.system_controller->adminState() != poll_admin ||
            !self->setProperty("RealMLX5EthRxPollV2", &snapshot, unsigned(sizeof(snapshot))) ||
            __atomic_load_n(&s.poll_revoked, __ATOMIC_ACQUIRE) || s.system_controller->adminState() != poll_admin)
            self->removeProperty("RealMLX5EthRxPollV2");
    }
    // One coalesced 1 ms continuation finishes a wave whose passes ended at
    // the budget, a full staging ring, or a missed lifecycle try-lock. The
    // budget bounds lock-contention retries; afterwards the normal watchdog
    // cadence resumes. Interrupts still drive the steady state.
    // Revalidate the final deadline under the lifecycle lock. A stop may have
    // replaced the generation while this tick was capturing; an off-state
    // snapshot must not overwrite a concurrent IP short timer with 500 ms.
    if (self->stopping_) return;
    auto rearm = [&](unsigned delay) {
        if (s.eth_system_owned) {
            const uint64_t now = uptime_nanoseconds();
            if (!__atomic_load_n(&s.system_building, __ATOMIC_ACQUIRE))
                delay = s.media_schedule.limit(now, delay);
            else if (delay > 50)
                delay = 50; // initial handoff or reactivation
            s.poll_timer.arm(*timer, now, delay);
            return;
        }
        timer->setTimeoutMS(delay);
    };
    bool exposed = false;
    if (self->control_ && IOLockTryLock(self->control_)) {
        if (!self->stopping_) {
            const bool final_ip =
                s.eth_stage == cx5::EthernetStage::ip && s.eth_queues.mode == cx5_native::Hca::EthernetQueues::Mode::ip;
            const bool final_interrupt = self->interrupt_mode_;
            const bool final_rx = s.eth_queues.rx_live;
            if (s.service_continue) {
                if (!self->schedule_service_continuation()) {
                    s.service_continuations = 0;
                    rearm(final_ip ? (final_interrupt ? 50 : 1) : (final_rx ? 10 : 500));
                }
            } else {
                s.service_continuations = 0;
                s.service_productive = false;
                rearm(final_ip ? (final_interrupt ? 50 : 1) : (final_rx ? 10 : 500));
            }
            exposed = true;
        }
        IOLockUnlock(self->control_);
    }
    if (!exposed && !self->stopping_) {
        s.service_continue = true;
        s.service_productive = false;
        if (!self->schedule_service_continuation()) {
            s.service_continuations = 0;
            rearm(50);
        }
    }
}
IOReturn RealMLX5CX5Native::cancel(OSObject *owner, void *, void *, void *, void *) {
    auto *self = OSDynamicCast(RealMLX5CX5Native, owner);
    if (!self) return kIOReturnBadArgument;
    self->stopping_ = true;
    if (self->timer_) {
        self->timer_->cancelTimeout();
        self->timer_->disable();
    }
    return kIOReturnSuccess;
}
// First step of stopping: nothing may start new work after this. Closes
// the MTU gate, stops the publisher with its timer and loop, and takes the
// poll sources off the workloop.
void RealMLX5CX5Native::cancel_poll() {
    if (state_) __atomic_store_n(&state_->poll_revoked, true, __ATOMIC_RELEASE);
    removeProperty("RealMLX5EthRxPollV2");
    close_scope();
    if (state_) state_->mtu_gate.close();
    if (state_) __atomic_store_n(&state_->system_publish_stop, true, __ATOMIC_RELEASE);
    // No link event reaches for the publisher's timer once this returns.
    if (state_) state_->verbs.port_change(nullptr, nullptr);
    if (publish_loop_) (void)publish_loop_->runAction(system_publish_cancel, this);
    if (publish_timer_) {
        publish_timer_->cancelTimeout();
        if (publish_loop_) publish_loop_->removeEventSource(publish_timer_);
        publish_timer_->release();
        publish_timer_ = nullptr;
    }
    if (publish_loop_) {
        publish_loop_->release();
        publish_loop_ = nullptr;
    }
    if (workloop_)
        workloop_->runAction(cancel, this);
    else
        stopping_ = true;
    if (state_ && state_->poll_kick) {
        auto *source = state_->poll_kick;
        source->disable();
        workloop_->removeEventSource(source);
        source->release();
        state_->poll_kick = nullptr;
    }
    if (timer_attached_) {
        workloop_->removeEventSource(timer_);
        timer_attached_ = false;
    }
}
// IOKit: the card is going away (unplugged, or the driver is being
// stopped). Stop taking new work, quiesce the RDMA device and report the
// link down; the teardown itself is in didTerminate.
bool RealMLX5CX5Native::willTerminate(IOService *parent, IOOptionBits options) {
    setProperty("RealMLX5NativeStopStage", "will-terminate");
    if (state_) __atomic_store_n(&state_->poll_revoked, true, __ATOMIC_RELEASE);
    removeProperty("RealMLX5EthRxPollV2");
    if (!drain_scope()) {
        setProperty("RealMLX5MtuScope", "closing");
        // didTerminate performs an independent bounded drain before any
        // destruction. Do not quiesce underneath an unresolved transaction.
        return IOService::willTerminate(parent, options);
    }
    cancel_poll();
    if (state_) {
        if (control_) {
            IOLockLock(control_);
            profile_fault(*state_);
            IOLockUnlock(control_);
        } else {
            profile_fault(*state_);
        }
    }
    if (state_ && state_->verbs.device()) {
        state_->network.data_path(false);
        fault_stop();
        state_->verbs.quiesce();
        if (state_->system_controller) state_->system_controller->setLink(false);
        if (state_->interface) state_->verbs.dispatch_port_event(false);
        setProperty("RealMLX5PortActive", false);
    }
    return IOService::willTerminate(parent, options);
}
void RealMLX5CX5Native::complete_termination(void *context, void *arg) {
    auto *self = static_cast<RealMLX5CX5Native *>(context);
    auto *parent = self->deferred_parent_;
    const auto options = self->deferred_options_;
    // This is a one-shot continuation, never a retry of a failed DMA
    // operation. Only drain timeouts may reach here, before any teardown.
    while (!self->drain_scope())
        IOSleep(1);
    (void)thread_call_free(static_cast<thread_call_t>(arg));
    self->deferred_parent_ = nullptr;
    bool defer = false;
    self->didTerminate(parent, options, &defer);
    parent->release();
    self->release();
}
// IOKit: finish the teardown here, not in stop(), so that a removed
// Thunderbolt device is let go and no live card or mapped memory is handed
// to the next driver.
bool RealMLX5CX5Native::didTerminate(IOService *parent, IOOptionBits options, bool *defer) {
    // IOService schedules stop only after the client closes its provider.
    // Closing solely from stop leaves a removed PCI tunnel waiting forever.
    // Finish core/DMA teardown first: an exclusive-open release must never
    // hand a live HCA or an uncertain DMA address to the next driver.
    setProperty("RealMLX5NativeStopStage", "did-terminate");
    if (!drain_scope()) {
        *defer = true;
        auto call = thread_call_allocate(complete_termination, this);
        if (!call) {
            retain_failed_state();
            return true;
        }
        retain();
        parent->retain();
        deferred_parent_ = parent;
        deferred_options_ = options;
        setProperty("RealMLX5NativeStopStage", "waiting-for-owners");
        thread_call_enter1(call, call);
        return true;
    }
    cancel_poll();
    if (!cleanup()) {
        retain_failed_state();
        *defer = true;
    } else {
        setProperty("RealMLX5NativeStopStage", "provider-closed");
    }
    return IOService::didTerminate(parent, options, defer);
}
// Take the whole port down, in the numbered order below: stop service,
// remove steering, close the interface, release the RDMA device, destroy
// the queues, stop the card. False if a step could not be confirmed, in
// which case what it owns is kept; safe to call again.
bool RealMLX5CX5Native::cleanup() {
    if (!control_) return true;
    // An aggregate ends before either port's queues do; the publisher that
    // also looks at it was stopped by cancel_poll.
    lag_review(true);
    if (!drain_scope()) {
        setProperty("RealMLX5MtuScope", "owner-still-pinned");
        return false;
    }
    interrupt_mode_ = false;
    if (interrupt_) interrupt_->disable();
    if (interrupt2_) interrupt2_->disable();
    if (interrupt3_) interrupt3_->disable();
    IOLockLock(control_);
    tearing_down_ = true;
    if (!state_) {
        IOLockUnlock(control_);
        return true;
    }
    auto &s = *state_;
    // 1. Withdraw ordinary service and stop both engines so no new completion
    //    or doorbell can touch the queues.
    s.network.data_path(false);
    IOLockUnlock(control_);
    teardown_rx_worker_loops();
    IOLockLock(control_);
    publish_queue_layout();
    ensure_tx_kick(false);
    setProperty("RealMLX5EthIP", false);
    discard_pending_frame(s);
    if (s.eth_queues.mode == cx5_native::Hca::EthernetQueues::Mode::ip) {
        // Refuse teardown when the drain could not quiesce every producer:
        // destroying the queues would free storage a copy still owns.
        purge_rx_prepare(s);
        if (!s.verbs.ethernet_ip_stop(s.eth_queues)) {
            setProperty("RealMLX5NativeStopStage", "ethernet-stop-failed");
            IOLockUnlock(control_);
            return false;
        }
        capture_stop_drops(s);
    } else {
        s.hca.ethernet_tx_stop(s.eth_queues);
        if (s.eth_queues.rx_live) {
            for (unsigned drain = 0; drain < 4; ++drain)
                s.hca.ethernet_rx_poll(s.eth_queues, s.eth_run, s.eth_sequence, s.eth_bytes);
            (void)s.hca.ethernet_rx_stop(s.eth_queues);
        }
    }
    // 2. Remove the forwarding rules so the RQ can no longer be targeted.
    if (s.eth_steering.owned && !s.verbs.ethernet_unsteer_teardown(s.eth_steering)) {
        setProperty("RealMLX5EthSteering", s.eth_steering.live ? "retained" : "partial");
        IOLockUnlock(control_);
        return false;
    }
    // 3. Close BSD admission and drain every output/ioctl callback that
    //    already entered. Only then are the provider locks and driver state
    //    allowed to go away.
    setProperty("RealMLX5NativeStopStage", "network-detach");
    if (!s.eth_system_owned && !s.network.detach()) {
        IOLockUnlock(control_);
        return false;
    }
    // The interface gate is closed and drained; no output callback can signal
    // the TX wake any more. Stop publishing and remove the source before state
    // or locks are freed.
    ensure_tx_kick(false);
    if (tx_kick_) {
        tx_kick_->disable();
        if (workloop_) workloop_->removeEventSource(tx_kick_);
        tx_kick_->release();
        tx_kick_ = nullptr;
    }
    // 4. Release the RDMA client binding: quiesce, unpublish and dispose
    //    close every core callback while the provider still owns its netdev.
    fault_stop();
    if (s.verbs.device()) s.verbs.quiesce();
    if (s.interface) {
        setProperty("RealMLX5NativeStopStage", "unpublish");
        // Apple's quiesce stops netdev callbacks, then unregister waits for
        // core users; never deallocate while clients still hold the device.
        // Framework unregistration runs outside control_.
        auto *rdma = s.interface;
        s.interface = nullptr;
        IOLockUnlock(control_);
        const bool unpublished = cx5_native::unpublish(rdma);
        IOLockLock(control_);
        if (!unpublished) {
            s.interface = rdma;
            IOLockUnlock(control_);
            return false;
        }
    }
    setProperty("RealMLX5NativeStopStage", "verbs-dispose");
    if (s.verbs.device()) {
        // Provider teardown never runs under control_.
        IOLockUnlock(control_);
        const bool disposed = s.verbs.reclaim_orphans() && s.verbs.dispose();
        IOLockLock(control_);
        if (!disposed) {
            IOLockUnlock(control_);
            return false;
        }
    }
    if (s.eth_system_owned) {
        IOLockUnlock(control_);
        (void)s.network.detach();
        s.capabilities.finish();
        IOLockLock(control_);
    }
    if (s.system_controller) {
        setProperty("RealMLX5NativeStopStage", "system-ethernet-detach");
        auto *controller = s.system_controller;
        s.system_controller = nullptr;
        s.system_name[0] = '\0';
        // RDMA references are gone before the interface is detached.
        IOLockUnlock(control_);
        if (controller->isInactive()) {
            // At an unplug IOKit is terminating the controller with this
            // service and stops and detaches it itself, after its interface.
            // Detaching it here first leaves the interface to detach from a
            // controller whose busy count is already zero ("bad busy count").
            (void)controller->shutdown();
        } else {
            (void)controller->stop(this);
            (void)controller->detach(this);
        }
        controller->release();
        IOLockLock(control_);
    }
    // 5. Queues are firmware objects: destroy them (which resets the RQ and
    //    SQ before deregistering their MKeys) while the command transport is
    //    still open. The provider is disposed, so use the HCA directly.
    if (s.eth_queues.owned && !s.hca.ethernet_destroy(s.eth_queues)) {
        IOLockUnlock(control_);
        return false;
    }
    // The generation is confirmed destroyed; clear Active/lanes/totals before
    // the HCA stop/close can fail.
    publish_queue_layout();
    setProperty("RealMLX5NativeStopStage", "hca-stop");
    if (!s.hca.stop() || s.hca.transport.close()) {
        IOLockUnlock(control_);
        return false;
    }
    fault_stop();
    delete state_;
    state_ = nullptr;
    IOLockUnlock(control_);
    return true;
}
void RealMLX5CX5Native::retain_failed_state() {
    // Where the stop got to, kept where it can still be read afterwards.
    if (auto *nub = getProvider())
        if (auto *stage = getProperty("RealMLX5NativeStopStage")) nub->setProperty("RealMLX5FailedStopStage", stage);
    // A failed firmware command can leave a live DMA address. Keep the
    // driver, its executable and every mapping resident rather than guessing
    // that the device stopped. Recovery requires removal or reboot.
    if (!retained_) {
        retain();
        retained_ = true;
    }
    setProperty("RealMLX5Quarantined", true);
    IOLog("realmlx5 native: retained unresolved core/DMA ownership; unload is blocked\n");
}
void RealMLX5CX5Native::stop(IOService *parent) {
    if (sleep_notifier_) {
        sleep_notifier_->remove();
        sleep_notifier_ = nullptr;
    }
    while (!drain_scope())
        IOSleep(1);
    cancel_poll();
    if (!cleanup())
        retain_failed_state();
    else
        setProperty("RealMLX5NativeStopStage", "stopped");
    const bool rematch = rematch_ && !retained_ && parent;
    IOService::stop(parent);
    if (rematch) {
        rematch_ = false;
        if (auto call = thread_call_allocate(rematch_call, parent)) {
            parent->retain();
            thread_call_enter1(call, call);
        }
    }
}
// IOKit: release the interrupt and wake sources, the lifecycle lock, the
// timer and the workloop.
void RealMLX5CX5Native::free() {
    if (sleep_notifier_) {
        sleep_notifier_->remove();
        sleep_notifier_ = nullptr;
    }
    if (interrupt_) {
        if (workloop_) workloop_->removeEventSource(interrupt_);
        interrupt_->disable();
        interrupt_->release();
        interrupt_ = nullptr;
    }
    if (interrupt2_) {
        if (workloop_) workloop_->removeEventSource(interrupt2_);
        interrupt2_->disable();
        interrupt2_->release();
        interrupt2_ = nullptr;
    }
    if (interrupt3_) {
        if (workloop_) workloop_->removeEventSource(interrupt3_);
        interrupt3_->disable();
        interrupt3_->release();
        interrupt3_ = nullptr;
    }
    if (tx_kick_) {
        if (workloop_) workloop_->removeEventSource(tx_kick_);
        tx_kick_->disable();
        tx_kick_->release();
        tx_kick_ = nullptr;
    }
    if (control_) {
        IOLockFree(control_);
        control_ = nullptr;
    }
    if (timer_) {
        timer_->release();
        timer_ = nullptr;
    }
    if (workloop_) {
        workloop_->release();
        workloop_ = nullptr;
    }
    IOService::free();
}
