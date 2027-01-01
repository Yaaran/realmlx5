// SPDX-License-Identifier: Apache-2.0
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
#include "managed_scope_single.hpp"
#include "apple_registration.hpp"
#include "apple_build.hpp"
#include "RealMLX5UserClient.hpp"
#include "realmlx5_devx.h"
#include "cx5_lag.hpp"
#include "realmlx5_sriov.h"
#include "realmlx5_sriov_nub.hpp"
#include "rx_loan_pool.hpp"
#include <libkern/c++/OSString.h>
#include <IOKit/IODeviceTreeSupport.h>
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
#include "send_map.hpp"

// The kept mappings of cx5::SendMap (send_map.hpp): behind an IOMMU, pages of
// the network stack's stay mapped for the card after a send, so that the
// next send from the same page needs neither a copy nor a mapping. It was
// as fast as the copy (51 Gbit/s against 52 on the ConnectX-5 Ex), and it is
// DISABLED because it is unsafe: the driver does not own those pages, the
// kernel gives it no word when the stack frees one, and a page freed while
// still mapped panics the machine ("pmap_recycle_page: page ... is
// referenced", ConnectX-5 Ex behind Thunderbolt, macOS 26C62, 2026-12-28,
// in a single-stream receive that followed heavy sends). No idle time makes
// that safe, only rarer. The code is kept, built and tested, for the day
// the stack offers a way to hold or be told about its pages. Building with
// -DREALMLX5_SEND_MAP_CACHE=1 starts its keeper and looks its mappings up
// again; do that on a test machine only.
#ifndef REALMLX5_SEND_MAP_CACHE
#define REALMLX5_SEND_MAP_CACHE 0
#endif

OSDefineMetaClassAndStructors(RealMLX5CX5Native, IOService)

    // Holds a function and does nothing with it, so that no other driver
    // takes it. Two uses. On a host that makes virtual functions, one made
    // with the plain owner name, which nothing has been given: Apple's
    // DriverKit driver matches a Mellanox function, opens it and turns its
    // bus mastering off. In a virtual machine, a function this driver could
    // not start: macOS has a driver (AppleUIO) that matches any Ethernet
    // device by class and starts on what is left, and it sets the command
    // register with a one-byte write, which Apple's virtual machine does not
    // answer: the machine ends there. The start result stays on the device's
    // entry (RealMLX5NativeStartStage) either way.
    class RealMLX5VfHolder : public IOService {
OSDeclareDefaultStructors(RealMLX5VfHolder) public : bool start(IOService *provider) override {
        return IOService::start(provider);
    }
};
OSDefineMetaClassAndStructors(RealMLX5VfHolder, IOService)

    // One object of this kext that is never released, made at the first start:
    // macOS unloads a kext that has no objects left, and then the families
    // only it was using. Seen in a virtual machine whose function was taken
    // away for four minutes and given back (2026-12-31): this kext and then
    // IORDMAFamily were stopped, both were started again when the function
    // returned, and the machine panicked in the family's rcu_thread ("Mutex
    // is unexpectedly not owned by thread"). A host does not get there while
    // Apple's Thunderbolt RDMA driver keeps the family loaded; a virtual
    // machine has no other user of it. A new build of this kext is loaded by
    // a restart either way.
    class RealMLX5Resident : public OSObject {
    OSDeclareDefaultStructors(RealMLX5Resident)
};
OSDefineMetaClassAndStructors(RealMLX5Resident, OSObject) static RealMLX5Resident *resident;
static void stay_resident() {
    if (__atomic_load_n(&resident, __ATOMIC_ACQUIRE)) return;
    auto *made = OSTypeAlloc(RealMLX5Resident);
    if (!made) return;
    RealMLX5Resident *none = nullptr;
    if (!__atomic_compare_exchange_n(&resident, &none, made, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        made->release();
}

// A virtual function's MSI-X table, where the platform leaves it empty.
// Seen on an Apple Silicon host: the vectors are granted and MSI-X is turned
// on, but no entry is written (a virtual function's memory-space bit reads
// zero, which is the likely reason), so nothing ever fires. The entries are
// then written here from what the platform publishes: the vector numbers it
// granted this device, and the doorbell address and the vector number the
// controller's node gives ("msi-address", "msi-vector-offset"). An entry that
// already says exactly that is left, any other is written; nothing is
// written when any of that is missing, as in a guest, where the table is
// the hypervisor's.
// Returns how many entries it wrote.
static unsigned vf_interrupt_table(IOPCIDevice *pci, cx5_native::Transport &transport) {
    UInt8 msix = 0;
    if (!pci || !pci->findPCICapability(0x11, &msix) || !msix) return 0;
    const uint32_t place = pci->configRead32(msix + 4);
    const unsigned entries = 1 + (pci->configRead16(msix + 2) & 0x7ff);
    if (place & 7) return 0; // not in the memory this driver has mapped
    uint64_t doorbell = 0;
    uint32_t first = 0;
    bool have_doorbell = false, have_first = false;
    for (IORegistryEntry *above = pci->getParentEntry(gIOServicePlane); above && !(have_doorbell && have_first);
         above = above->getParentEntry(gIOServicePlane)) {
        auto *address = OSDynamicCast(OSData, above->getProperty("msi-address"));
        auto *offset = OSDynamicCast(OSData, above->getProperty("msi-vector-offset"));
        if (!have_doorbell && address && address->getLength() >= 8) {
            memcpy(&doorbell, address->getBytesNoCopy(), 8);
            have_doorbell = true;
        }
        if (!have_first && offset && offset->getLength() >= 4) {
            memcpy(&first, offset->getBytesNoCopy(), 4);
            have_first = true;
        }
    }
    OSObject *held = pci->copyProperty("IOInterruptSpecifiers");
    auto *vectors = OSDynamicCast(OSArray, held);
    unsigned written = 0;
    for (unsigned i = 0; have_doorbell && have_first && doorbell && vectors && i < vectors->getCount() && i < entries;
         ++i) {
        auto *one = OSDynamicCast(OSData, vectors->getObject(i));
        uint32_t vector = 0;
        if (!one || one->getLength() < 4) break;
        memcpy(&vector, one->getBytesNoCopy(), 4);
        const uint64_t at = (place & ~7u) + uint64_t(i) * 16;
        // An entry that already says this is left; any other is written,
        // empty or not. The card keeps the table through a restart of the
        // Mac (it stays powered), so what is found can be an earlier
        // boot's, for other vectors: seen with three, two of them slow or
        // silent with tables that held another function's numbers.
        if (vector < first) continue;
        if (OSSwapInt32(transport.read32(at)) == uint32_t(doorbell) &&
            OSSwapInt32(transport.read32(at + 4)) == uint32_t(doorbell >> 32) &&
            OSSwapInt32(transport.read32(at + 8)) == vector - first && !(OSSwapInt32(transport.read32(at + 12)) & 1))
            continue;
        (void)transport.write32(at, OSSwapInt32(uint32_t(doorbell)));
        (void)transport.write32(at + 4, OSSwapInt32(uint32_t(doorbell >> 32)));
        (void)transport.write32(at + 8, OSSwapInt32(vector - first));
        (void)transport.write32(at + 12, 0);
        ++written;
    }
    OSSafeReleaseNULL(held);
    return written;
}

// The card's interrupts are MSI-X. A virtual machine may give the function
// MSI in its place (Apple's gives a passed-through device nothing else), with
// the same numbering: message n is the card's vector n.
static IOReturn messaged_interrupts(IOPCIDevice *pci, UInt32 least, UInt32 most) {
    const IOReturn result = pci->configureInterrupts(kIOInterruptTypePCIMessagedX, least, most);
    if (result == kIOReturnSuccess) return result;
    return pci->configureInterrupts(kIOInterruptTypePCIMessaged, least, most);
}

static uint64_t uptime_nanoseconds();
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
    cx5::SendMap send_map{};
    // 64: eight streams at full rate kept 34 to 39 MB mapped on the
    // ConnectX-5 (2026-12-28), about one send buffer a stream.
    uint32_t send_map_megabytes = 64;
    // The slowest MTU change since start, for RealMLX5MtuSlowestPhases.
    uint64_t mtu_slowest_ms = 0;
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
    uint32_t payload_reasserts = 0;
    // What sample_path last published of the RDMA queue pairs, and its room.
    realmlx5_qp_report *qp_report = nullptr;
    uint32_t qp_report_count = 0;
    realmlx5_holder_report *holder_report = nullptr;
    uint32_t holder_report_count = 0;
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
    // The performance profile's size: that many receive queues, send queues
    // and receive workers. eth_profile_size is the one the running (or last)
    // profile was started with; _next is what the next start takes, as asked
    // through RealMLX5EthProfileQueues.
    unsigned eth_profile_size = 8, eth_profile_size_next = 8;
    uint32_t activation_step = 0;
    // A setting that is taken when the queues are made has changed since
    // they were: the next up takes the parked profile apart and builds it
    // again instead of only reopening it.
    bool profile_rebuild = false;
    // How many times a receive worker polls its queues, and hands on what it
    // took, each time it is woken. At 1 a worker takes one bounded poll and
    // hands on one slice of it, and the waking thread does the rest between
    // wakes. Written under control_, which the waking thread holds for as
    // long as any worker runs.
    unsigned rx_ticket_rounds = 1;
    // Receive workers after the first as channels: each with a vector and an
    // event queue of its own, polling and delivering with no wave. Asked for
    // here, in force when the queue set was made with them (eth_queues.channels).
    bool eth_channels = true;
    // Channels hand their lists to the stack themselves where the stack
    // works on the caller's thread, with no delivery thread in between.
    bool rx_own_input = false;
    uint64_t tx_refused_stopped = 0;
    // A channel gives the stack a frame of at least this many bytes in the
    // buffer it was received into, with no copy; 0: every frame is copied.
    // On: soaked on the ConnectX-7 and run on the ConnectX-5 Ex behind an
    // IOMMU (2026-12-28). A smaller frame would hold a whole 64 KiB buffer.
    uint32_t rx_loan_min = 32768;
    // The largest piece of a lent frame; must not exceed kern.ipc.njclbytes.
    uint32_t rx_loan_piece = cx5_native::RxLoanPool::piece_bytes_default;
    // Wake only the receive helpers whose queues have something waiting.
    bool rx_wake_pending = false;
    // With direct sending and channels, the sending thread only stages a
    // frame and the channel that owns the send queue copies and posts it.
    bool tx_handoff = false;
    // Guards each channel's wake pointer against the teardown; made with the
    // first channels and kept.
    IOSimpleLock *handoff_lock = nullptr;
    // Waves of receive polling, helpers woken and helpers left asleep.
    uint64_t rx_waves = 0, rx_helper_wakes = 0, rx_helper_skips = 0;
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
    uint64_t service_passes = 0;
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
    PollLane poll_live[16]{};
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
        const bool enabled = eth_queues.lro_software && cx5_native::Hca::ethernet_profile_size(eth_queues.rx_count) &&
                             eth_queues.rx_workers == eth_queues.rx_count;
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
    // Send workers. Send queue i belongs to worker i % tx_worker_count.
    //
    // Lock order: control_ -> TxWorker::lock. A worker holds its lock for
    // one pass and takes neither control_ nor any provider lock that can be
    // waited for long (see AppleProvider::prepare for what a send pass
    // takes); a thread that holds control_ may therefore take a worker's
    // lock to wait its pass out, and never the reverse. The workloop is the
    // only thread that signals a worker's source, with control_ held and
    // inside the packet gate. Teardown holds control_, or (an MTU change,
    // the retirement of a faulted engine) runs after that gate is fenced
    // and drained, so a source is never signalled while it is being freed.
    // tx_worker_wanted is what the registry asked for; the count is what
    // the running engine has.
    static constexpr unsigned tx_workers_max = 8;
    struct TxWorker {
        IOLock *lock = nullptr;
        IOWorkLoop *loop = nullptr;
        IOInterruptEventSource *source = nullptr;
        bool pending = false;
        uint64_t signals = 0, runs = 0, progress = 0, completed = 0, posted = 0, deferred = 0;
    } tx_worker[tx_workers_max];
    unsigned tx_worker_count = 0, tx_worker_wanted = 0;
    bool tx_worker_stop = true;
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
    // credit_wire's word to sample_path: it credited since the last
    // publication; the device refused its counters.
    bool wire_credit_fresh = false, wire_credit_failed = false;
    // Worker lifecycle/ticket engine. Index 0 is the parent workloop.
    struct RxWorkerState {
        IOWorkLoop *loop = nullptr;
        IOInterruptEventSource *source = nullptr;
        IOLock *lock = nullptr;
        bool ticket = false;
        uint64_t tid = 0, cqes = 0, helper_cqes = 0, takeover_cqes = 0;
        // As a channel: its vector's source, and what it has done. Written
        // only by its own thread.
        IOInterruptEventSource *irq = nullptr;
        uint64_t irqs = 0, passes = 0, frames = 0, dropped = 0, lists = 0, kicks = 0;
        // Why frames were dropped: nothing may go to the stack, no packet
        // buffer, or the frame itself; and send completions taken here.
        uint64_t dropped_closed = 0, dropped_memory = 0, tx_completed = 0;
        // Frames given to the stack in their buffer, and times no spare
        // buffer was to be had so the frame was copied.
        // loan_failed: a spare was there but the packet could not be made.
        uint64_t loaned = 0, loan_misses = 0, loan_failed = 0;
        uint64_t own_lists = 0; // lists this channel gave the stack itself
        // Backstop wakes that found completions with no event of the
        // channel's own behind them: interrupts that were lost.
        uint64_t rescued = 0;
        bool kicked = false;
        // The channel's interrupt source while a sender may wake it (under
        // handoff_lock), whether a wake is already on its way, and wakes.
        IOInterruptEventSource *wake = nullptr;
        bool tx_wake = false;
        uint64_t tx_handoffs = 0;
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
//
// Two paths. When another function of the card is this driver's, both are
// pinned and their evidence is paired, as it always was. When the selected
// function is the only one this driver holds (a one-port card, or a function
// given to a virtual machine while the rest stays elsewhere), it is pinned
// and examined alone; managed_scope_single.hpp names what is then not
// required and why. members_[0] is the selected function on that path.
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
    unsigned count_ = 2;
    bool single_ = false;
    // The selected function is a virtual function: it changes alone, and
    // what a physical function must show of its port (lane map, host
    // inventory, aggregation, its PCI capability list) is not asked of it.
    // A virtual function's firmware offers almost none of those registers
    // (seen: its register masks read empty), and none of it is the
    // function's: its frame size is its own port's in the card's switch,
    // which is all its change writes.
    bool virtual_ = false;
    unsigned attempt_ = 0;
    IOService *bridge_ = nullptr, *upstream_ = nullptr;
    RealMLX5CX5Native *selected_ = nullptr;
    cx5_native::RealMLX5EthernetInterface *port_ = nullptr;
    bool live_ = false;
    bool qualified_ = false;
    Transcript scratch_{};
    // Why the last attempt stopped, for RealMLX5MtuScope. Never a decision.
    mutable const char *why_ = nullptr;

    bool no(const char *why) const {
        why_ = why;
        return false;
    }
    // A refusal after acquisition, where nothing retries: published at once.
    bool refuse(const char *why) const {
        selected_->setProperty("RealMLX5MtuScope", why);
        return false;
    }
    struct Members {
        Member *first, *last;
        Member *begin() const { return first; }
        Member *end() const { return last; }
    };
    Members members() { return {members_, members_ + count_}; }
    struct ConstMembers {
        const Member *first, *last;
        const Member *begin() const { return first; }
        const Member *end() const { return last; }
    };
    ConstMembers members() const { return {members_, members_ + count_}; }
    cx5_native::managed_scope::BoardEvidence board() const {
        return single_ ? cx5_native::managed_scope::single_candidate()
                       : cx5_native::managed_scope::dedicated_candidate();
    }

    // Null when the function is pinned, else what stood in the way.
    static const char *pin(Member &m) {
        uint32_t idle = scope_ready;
        if (!__atomic_compare_exchange_n(&m.owner->scope_state_, &idle, scope_ready | scope_busy, false,
                                         __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            return "owner-busy";
        m.pinned = true;
        if (!m.owner->state_ || m.owner->scope_round_ == UINT64_MAX) return "owner-busy";
        // Rendezvous with a registry operation that entered before the CAS.
        // Never carry control_ into the other function.
        // The data path takes this lock for each of its passes, so under
        // load one try seldom finds it free, and a change retried every
        // 10 ms was refused for seconds (seen 2026-12-28, up to 170 tries).
        // It is still never waited for, which could not deadlock either
        // way; it is tried for up to 10 ms, in the gaps between passes.
        auto *lock = m.owner->control_;
        if (!lock) return "owner-busy";
        bool locked = false;
        for (unsigned tries = 0; tries < 200 && !(locked = IOLockTryLock(lock)); ++tries)
            IODelay(50);
        if (!locked) return "owner-control-busy";
        const bool usable = !m.owner->tearing_down_ && !m.owner->stopping_;
        IOLockUnlock(lock);
        if (!usable) return "owner-busy";
        m.round = ++m.owner->scope_round_;
        return nullptr;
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
        count_ = 2;
        single_ = false;
    }
    // Which functions of the selected function's device are under the bridge
    // and who holds each. Reads the registry only.
    bool survey(IOPCIDevice *own, cx5_native::managed_scope::Siblings &found) const {
        using namespace cx5_native::managed_scope;
        auto *it = bridge_->getChildIterator(gIOServicePlane);
        if (!it) return false;
        SiblingScan scan(own->getBusNumber(), own->getDeviceNumber(), own->getFunctionNumber());
        while (auto *entry = it->getNextObject()) {
            BusEntry e{};
            if (auto *pci = OSDynamicCast(IOPCIDevice, entry)) {
                e.pci_function = true;
                e.bus = pci->getBusNumber();
                e.device = pci->getDeviceNumber();
                e.function = pci->getFunctionNumber();
                auto *child = pci->copyChildEntry(gIOServicePlane);
                e.client = !child ? FunctionClient::none
                                  : (OSDynamicCast(RealMLX5CX5Native, child) ? FunctionClient::this_driver
                                                                             : FunctionClient::other);
                if (child) child->release();
            }
            scan.add(e);
        }
        const bool ok = it->isValid() && scan.valid();
        it->release();
        found = scan.result();
        return ok;
    }
    // The selected function's own attachment, as siblings() requires it of
    // each of two.
    bool attached(const Member &m) const {
        return m.pci && m.owner && !m.pci->isInactive() && m.pci->isParent(bridge_, gIOServicePlane, true) &&
               m.pci->isChild(m.owner, gIOServicePlane, true) && m.owner->isParent(m.pci, gIOServicePlane, true) &&
               !m.owner->isInactive() && m.pci->isOpen(m.owner) && m.pci->getBusNumber() == m.location.bus &&
               m.pci->getDeviceNumber() == m.location.device && m.pci->getFunctionNumber() == m.location.function;
    }
    bool siblings(bool discover) {
        auto *it = bridge_->getChildIterator(gIOServicePlane);
        if (!it) return false;
        unsigned mask = 0;
        bool ok = true;
        while (auto *entry = it->getNextObject()) {
            auto *pci = OSDynamicCast(IOPCIDevice, entry);
            // A virtual function this driver made stands beside the two
            // ports under the same bridge. It is not one of the pair and its
            // frame size is its own: it is passed over, where it used to
            // fail the pair and with it every change of a port's MTU while
            // virtual functions existed.
            if (pci && pci->getProperty("RealMLX5VfIndex")) continue;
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
                              uint16_t(cx5_native::Transport::identity(pci) >> 16)};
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
    bool endpoint(IOPCIDevice *pci) const {
        // Any card of the list, whoever's board it is on, as an Ethernet
        // controller (a card set to InfiniBand has another class).
        if (!cx5::pci_identity_supported(cx5_native::Transport::identity(pci)) ||
            (pci->configRead32(8) >> 8) != 0x020000u || (pci->configRead8(0x0e) & 0x7f) != 0)
            return no("pci-identity-refused");
        UInt8 offset = 0;
        const UInt32 pcie = pci->findPCICapability(0x10, &offset);
        // PCIe v2 endpoint, of whatever width the card has. A hypervisor
        // that puts a passed-through function on its root bus presents the
        // same endpoint as one integrated in the root complex (type 9),
        // which only a function held alone can be.
        const UInt32 kind = pcie & 0x00ff00ffu;
        if ((kind == 0x00020010u || (single_ && kind == 0x00920010u)) && offset >= 0x40 && offset <= 0xf0 &&
            !(offset & 3))
            return true;
        return no("pcie-capability-refused");
    }
    bool binding(const Member &m, const uint8_t selected_mac[6]) const {
        using namespace cx5_native::managed_scope;
        auto *driver = m.owner;
        // Both functions own an Ethernet service. Either can start a
        // change; the other is a live, unchanged witness.
        if (!m.pinned || !m.round || m.round != driver->scope_round_ ||
            __atomic_load_n(&driver->scope_state_, __ATOMIC_ACQUIRE) != (scope_ready | scope_busy) ||
            !valid_epoch(m.epoch) || !valid_location(m.location, board()) ||
            driver->getRegistryEntryID() != m.epoch.attachment_epoch || driver->stopping_ || driver->isInactive() ||
            m.pci->isInactive() || !driver->state_)
            return no("function-identity-stale");
        auto &s = *driver->state_;
        if (!s.hca.transport.ready() || !s.hca.transport.initialized || !s.verbs.device() || !s.eth_system_owned ||
            !valid_mac(s.hca.permanent_mac) ||
            bytes_equal(selected_mac, s.hca.permanent_mac, 6) != (driver == selected_))
            return no("function-not-ready");
        return endpoint(m.pci);
    }
    bool topology() {
        if (!bridge_ || !upstream_ || bridge_->isInactive() || upstream_->isInactive() ||
            !bridge_->isParent(upstream_, gIOServicePlane, true))
            return no("bridge-changed");
        if (single_ ? !attached(members_[0]) : !siblings(false))
            return no(single_ ? "function-attachment-changed" : "sibling-not-ready");
        if (selected_ != members_[0].owner && (single_ || selected_ != members_[1].owner))
            return no("function-identity-stale");
        // The card's own addresses tell the two functions apart; the ones in
        // use are the same on both while the ports are members of one bond.
        const auto *mac = selected_->state_->hca.permanent_mac;
        for (const auto &m : members()) {
            if (!binding(m, mac)) return false;
            if (m.location.parent_id != bridge_->getRegistryEntryID() ||
                m.location.parent_upstream_id != upstream_->getRegistryEntryID())
                return no("bridge-changed");
        }
        // Both busy bits stay pinned until destruction. The close bits only
        // advance. Recheck after BOTH slow endpoint reads: a close of PF0
        // while PF1 was sampled cannot produce positive evidence.
        return ownersCurrent() || no("owner-lost");
    }
    bool ownersCurrent() const {
        if (bridge_->isInactive() || upstream_->isInactive()) return false;
        for (const auto &m : members())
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
    // The selected function alone. Everything siblings(true) records and
    // requires of a member, for the one member there is.
    bool discoverSingle(IOPCIDevice *pci) {
        using namespace cx5_native::managed_scope;
        // Whatever is above the bridge names the session; a virtual machine
        // may have the card on its root bus, with no PCI device above.
        upstream_ = parentOf(bridge_);
        if (!upstream_) return no("no-bridge-parent");
        single_ = true;
        count_ = 1;
        auto &m = members_[0];
        selected_->retain();
        m.owner = selected_;
        pci->retain();
        m.pci = pci;
        m.location = {bridge_->getRegistryEntryID(),
                      upstream_->getRegistryEntryID(),
                      pci->getBusNumber(),
                      pci->getDeviceNumber(),
                      pci->getFunctionNumber(),
                      0x15b3,
                      uint16_t(cx5_native::Transport::identity(pci) >> 16)};
        m.epoch = {m.location.parent_upstream_id, m.owner->getRegistryEntryID()};
        if (!attached(m)) return no("function-attachment-changed");
        if (const char *busy = pin(m)) return no(busy);
        return topology();
    }
    bool discover() {
        using namespace cx5_native::managed_scope;
        auto *parent = selected_->copyParentEntry(gIOServicePlane);
        auto *pci = OSDynamicCast(IOPCIDevice, parent);
        if (pci) bridge_ = parentOf(pci);
        // By what the registry shows now: a second function of this device
        // held by this driver means the pair, with all it requires.
        auto path = ScopePath::pair;
        bool surveyed = false, alone = false;
        if (bridge_ && bridge_->metaCast("IOPCIBridge")) {
            Siblings found = Siblings::ours;
            surveyed = survey(pci, found);
            if (surveyed) path = choose_scope_path(found, attempt_);
            // A virtual function changes alone, whatever shares its device
            // number: its frame size is its own port's in the card's
            // switch, and the functions beside it are other owners'.
            if (surveyed && pci && cx5::pci_device_virtual(uint16_t(cx5_native::Transport::identity(pci) >> 16))) {
                path = ScopePath::single_function;
                virtual_ = true;
            }
            if (surveyed && path == ScopePath::single_function) alone = discoverSingle(pci);
        }
        if (parent) parent->release();
        if (!bridge_ || !bridge_->metaCast("IOPCIBridge")) return no("no-pci-bridge");
        if (!surveyed) return no("bus-survey-failed");
        if (path == ScopePath::single_function) return alone;
        if (path == ScopePath::wait) return no("sibling-not-ours-yet");
        upstream_ = parentOf(bridge_);
        if (!OSDynamicCast(IOPCIDevice, upstream_) || !siblings(true)) return no("sibling-not-ready");
        const auto &a = members_[0];
        const auto &b = members_[1];
        if (a.owner == b.owner || a.pci == b.pci || (selected_ != a.owner && selected_ != b.owner) ||
            a.location.bus != b.location.bus || a.location.device != b.location.device ||
            a.epoch.attachment_epoch == b.epoch.attachment_epoch)
            return no("sibling-not-ready");
        // Acquisition never sleeps waiting for an owner and never holds a
        // command lock while entering the sibling driver.
        if (const char *busy = pin(members_[0])) return no(busy);
        if (const char *busy = pin(members_[1])) return no(busy);
        return topology();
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
        why_ = "interface-closing";
        for (unsigned n = 0; n < tries && selected.state_->mtu_gate.active(); ++n) {
            if (port_->mtuFenced() || selected.stopping_ || selected.isInactive()) {
                why_ = "interface-closing";
                break;
            }
            attempt_ = n;
            // For the record of a slow change: the tries, the longest of
            // them and what the last failed one was refused for.
            uint64_t before = 0, after = 0;
            absolutetime_to_nanoseconds(mach_absolute_time(), &before);
            const bool found = discover();
            absolutetime_to_nanoseconds(mach_absolute_time(), &after);
            const uint32_t took = uint32_t((after - before) / 1000000);
            if (took > acquire_longest_ms) acquire_longest_ms = took;
            acquire_tries = n + 1;
            if (found) {
                live_ = true;
                return true;
            }
            acquire_refusal = why_;
            release();
            IOSleep(10);
        }
        // Say what stood in the way at the last attempt.
        selected.setProperty("RealMLX5MtuScope", why_);
        return false;
    }
    uint32_t acquire_tries = 0, acquire_longest_ms = 0;
    const char *acquire_refusal = nullptr;
    // The selected function was examined alone (no sibling of this driver's).
    bool single() const { return single_; }
    // All non-atomic fields read here are either immutable under the owner
    // pins or private to this single synchronous caller.
    bool pinned() const {
        if (!live_ || port_->mtuFenced() || selected_->state_->system_controller->callbacksClosed() ||
            !selected_->state_->mtu_gate.active())
            return false;
        for (const auto &m : members())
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
        if (virtual_) {
            // It has no virtual functions of its own to be shared with.
            m.sharing = {};
            m.sharing.complete = true;
            m.sharing.capability_count = 1;
            return true;
        }
        auto read = [&](uint16_t offset, uint32_t &word) {
            if (offset < 0x100 || offset > 0xffc || (offset & 3) || m.pci->isInactive()) return false;
            word = m.pci->extendedConfigRead32(offset);
            // The qualified endpoint always has AER first. An all-zero
            // header cannot distinguish unavailable space from absence.
            return word != UINT32_MAX && (offset != 0x100 || (word & 0xffffu) == 1u);
        };
        Sharing evidence{};
        // Virtual functions this driver made on the function are its own
        // and no reason to refuse: enabled in any other number, they are.
        const uint16_t own = m.owner && m.owner->state_ ? uint16_t(m.owner->state_->hca.transport.vf_made_) : 0;
        const auto error = walk_pci_once(read, 4096, evidence, scratch_, own);
        if (error != ScopeError::none || !scratch_.count || !evidence.capability_count || !pci_sharing_safe(evidence)) {
            selected_->setProperty("RealMLX5MtuScopePF", m.location.function, 32);
            selected_->setProperty("RealMLX5MtuScopeError", uint32_t(error), 32);
            const auto last = scratch_.count ? scratch_.records[scratch_.count - 1] : PciReadRecord{};
            selected_->setProperty("RealMLX5MtuScopePciOffset", last.offset, 32);
            selected_->setProperty("RealMLX5MtuScopePciWord", last.value, 32);
            selected_->setProperty("RealMLX5MtuScope", "pci-refused");
            return false;
        }
        // The first walk, or the first since virtual functions were made or
        // removed (which changes the capability's own words), is the record.
        if (!m.pci_history.count || m.sharing.own_vfs != evidence.own_vfs) {
            m.pci_history = scratch_;
            m.sharing = evidence;
            return true;
        }
        if (!same_sharing(evidence, m.sharing) || scratch_.count != m.pci_history.count) return refuse("pci-changed");
        for (unsigned i = 0; i < scratch_.count; ++i)
            if (scratch_.records[i].offset != m.pci_history.records[i].offset ||
                scratch_.records[i].value != m.pci_history.records[i].value)
                return refuse("pci-changed");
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
        if (!pinned()) return refuse("owner-lost");
        why_ = nullptr;
        if (!topology()) return refuse(why_ ? why_ : "owner-lost");
        for (auto &m : members()) {
            if (m.owner->scope_round_ == UINT64_MAX) return refuse("owner-lost");
            m.round = ++m.owner->scope_round_;
            m.observation = {};
            if (!pciStable(m) || !pciStable(m)) return false;
        }
        const BoardEvidence board = this->board();
        const Guard lifetime{this, [](const void *p) { return static_cast<const MtuPair *>(p)->pinned(); }};
        const bool initial = !members_[0].previous.complete;
        const Member *failed = nullptr;
        for (auto &m : members()) {
            if (!ownersCurrent() || !pinned()) return refuse("owner-lost");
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
            } else if (virtual_) {
                // Only its own port's frame size is evidence; checked below.
                if ((expected && m.observation.observation.vport.mtu != expected))
                    diagnostic.error = ScopeError::vport_mtu_mismatch;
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
            for (const auto &m : members())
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
        for (auto &m : members())
            if (!pciStable(m)) return false;
        if (single_) {
            // What the pair adds needs a second function; each item not
            // required here is named in managed_scope_single.hpp.
            const auto &m = members_[0];
            auto error =
                virtual_ ? ScopeError::none : single_scope_observation(m.observation.observation, m.epoch, board);
            if (!virtual_ && error == ScopeError::none && !single_host(m.observation))
                error = ScopeError::host_unverified;
            if (error != ScopeError::none) {
                selected_->setProperty("RealMLX5MtuScopeError", uint32_t(error), 32);
                return refuse("single-refused");
            }
            why_ = nullptr;
            if (!topology()) return refuse(why_ ? why_ : "owner-lost");
            if (!pinned()) return refuse("owner-lost");
            members_[0].previous = members_[0].observation;
            return true;
        }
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
        why_ = nullptr;
        if (!topology()) return refuse(why_ ? why_ : "owner-lost");
        if (!pinned()) return refuse("owner-lost");
        for (auto &m : members())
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
        return current() || refuse("owner-lost");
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
            q.mode != Mode::ip || !q.rx_live || !q.ip_used || q.ip_mtu != mtu || !q.rss || !q.tss ||
            q.rx_count != s.eth_profile_size || q.tx_count != s.eth_profile_size ||
            q.rx_workers != s.eth_profile_size || s.rx_worker_count != s.eth_profile_size || !s.rx_prepare_quota ||
            !q.lro || !q.lro_general || !q.lro_software || q.lro_experimental || !q.lro_flow.empty() || !q.eq_live[0] ||
            !q.eq_live[1] || !d.interrupt_ || !d.interrupt2_ || !d.tx_kick_ || !d.arm_ready(s) ||
            !s.hca.ethernet_uar_partitioned() || !s.eth_steering.owned || !s.eth_steering.live ||
            !s.network.multicast_reconciled() || !s.network.lro_advertised() || !s.capabilities.lroOwned())
            return false;
        for (unsigned i = 0; i < s.eth_profile_size; ++i)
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
    // How long the two waits of a drain took, for the record of a change.
    uint32_t fence_ms = 0, flush_ms = 0;
    static uint64_t now_ms() {
        uint64_t ns = 0;
        absolutetime_to_nanoseconds(mach_absolute_time(), &ns);
        return ns / 1000000;
    }
    bool drain(uint16_t old) {
        const uint64_t began = now_ms();
        const bool fence_ok = fencePackets();
        fence_ms = uint32_t(now_ms() - began);
        if (!fence_ok || !s.mtu_gate.active() || s.eth_ip_gen > UINT32_MAX - 2 ||
            s.capabilities.generation() > UINT64_MAX - 3 || s.capabilities.revision() > UINT64_MAX - 8 ||
            s.system_activation_busy || s.lro_withdraw_failed || s.network.lro_raw_faulted() ||
            s.capabilities.faulted())
            return false;
        if (s.eth_stage == Stage::off) return d.profile_pristine(s) && retired() && d.profile_cold_path(s);
        if (s.eth_stage != Stage::ip || s.eth_profile != Profile::active || !exact_ip(old) || !d.interrupt_mode_ ||
            !s.network.managedActiveMask(0, 0, old))
            return false;
        const uint64_t flushing = now_ms();
        const bool flushed = flush_tx();
        flush_ms = uint32_t(now_ms() - flushing);
        if (!flushed) return false;
        was_running = (intent & 3) == 3 && controller.adminState() == intent && !controller.downPending() &&
                      s.system_enabled && s.system_admin_up && s.network.data_path() && s.network.attached_admin_up();
        return true;
    }
    void cancel() {
        // The publisher also uses this after a fenced activation.
        if (fenced && !s.mtu_gate.closed() && !__atomic_load_n(&s.system_raw_stop, __ATOMIC_ACQUIRE)) {
            controller.packets.reopen();
            controller.releaseHeld(true);
        } else if (fenced) {
            controller.releaseHeld(false);
        }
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
        d.ethernet_interrupts_off();
        d.teardown_tx_worker_loops();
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
        // Where a build stopped, as retire records: 0 when it finished.
        auto step = [&](unsigned at) {
            d.setProperty("RealMLX5BuildStep", at, 32);
            d.setProperty("RealMLX5BuildRefusedCommand", s.hca.last_refused, 32);
            d.setProperty("RealMLX5BuildRefusedSyndrome", s.hca.last_refused_syndrome, 32);
            d.setProperty("RealMLX5BuildLastOpcode", s.hca.transport.last.opcode, 32);
            d.setProperty("RealMLX5BuildLastStatus", s.hca.transport.last.firmware_status, 32);
            return false;
        };
        if (!retired() || s.hca.transport.quarantined || !s.mtu_gate.active()) return step(1);
        auto &q = s.eth_queues;
        if (running) {
            if (!wants_ip() || !d.profile_exact(s) || !d.interrupt_ || !d.interrupt2_ || !d.tx_kick_ ||
                !s.hca.ethernet_uar_partitioned())
                return step(2);
            Hca::EthernetCaps caps{};
            cx5_command_result result{};
            if (!s.verbs.probe_ethernet(caps, result) || !caps.nic_flow_table || caps.log_max_rqt_size < 3)
                return step(3);
            s.eth_caps = caps;
            s.eth_probed = true;
            s.verbs.ethernet_set_vectors(0, 1);
            if (!s.verbs.ethernet_create(q, s.eth_rss, s.eth_tss, s.eth_lro, s.eth_lro_flow,
                                         s.network.lro_delivery_available(), s.eth_lro_general, s.eth_lro_software,
                                         s.eth_rss_queues, s.eth_tss_queues, s.eth_rx_workers))
                return step(4);
        }
        // A prepared target always uses the old actual BSD MTU until commit.
        // Only an old-engine restoration uses the ordinary grant operation.
        if (prepared) {
            if (s.capabilities.capturePreparedMtu(*prepared) != Caps::MtuCaptureResult::captured) return step(5);
        } else if (running && !s.network.set_lro(true))
            return step(6);
        if (!running) return retired() && !s.network.lro_advertised();
        if (!wants_ip() || !s.network.lro_advertised() || !s.capabilities.lroOwned()) return step(7);
        // drain() reserved space for a target and, if needed, one restoration.
        s.eth_ip_gen += 1;
        s.begin_poll_counts();
        if (!s.verbs.ethernet_ip_start(q, bytes)) return step(8);
        if (!d.setup_rx_worker_loops(s.eth_rx_workers)) return step(9);
        d.setup_tx_worker_loops();
        s.rx_generation_stopped = false;
        s.rx_fault_published = s.tx_fault_published = false;
        s.verbs.ethernet_reset_confirmed();
        if (!wants_ip() || !s.verbs.ethernet_steer(s.eth_steering, q, cx5::EthernetSteeringScope::ipv6) ||
            !s.network.multicast_activate())
            return step(10);
        d.note_arm(s, s.verbs.ethernet_arm(q, true, true));
        if (!staged(bytes, true)) return step(11);
        d.setProperty("RealMLX5BuildStep", uint32_t(0), 32);
        return true;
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
        // What the stack sent during the change goes out now, in order.
        controller.releaseHeld(s.system_enabled);
        fenced = false;
        s.request_poll(1);
    }
    SInt32 contain(const char *reason) {
        s.mtu_gate.close();
        controller.revoke();
        controller.releaseHeld(false);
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
        out = {pair.single() ? Provider::MtuPhysicalScope::single_function : Provider::MtuPhysicalScope::dedicated_pair,
               Provider::MtuEngineRetirement::complete, s.mtu_binding, pair.guard()};
        return true;
    }
    bool verify(uint16_t bytes, bool running) {
        // verify_mtu is the last firmware observation. No intervening
        // command or engine mutation by this caller until settlement.
        // Which observation failed is recorded: the caller's refusal names
        // only the stage, and a port fenced by it says nothing more.
        // 1 binding, 2 engine not staged, 3 the pair's functions, 4 link,
        // 5 the firmware's MTU, 6 any of them changed during the check.
        unsigned at = 0;
        if (!binding())
            at = 1;
        else if (!engine.staged(bytes, running))
            at = 2;
        else if (!pair.refresh(uint16_t(bytes + 22)))
            at = 3;
        else if (!link(running))
            at = 4;
        else if (!engine.staged(bytes, running) || !binding() || !pair.current())
            at = 6;
        else if (!s.verbs.verify_mtu(lease, bytes, successor))
            at = 5;
        else if (!pair.current() || !binding() || !engine.staged(bytes, running))
            at = 6;
        if (at) {
            d.setProperty("RealMLX5MtuVerifyStep", at, 32);
            d.setProperty("RealMLX5MtuVerifyRunning", running);
        }
        return !at;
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
            // 1 build (RealMLX5BuildStep), 2 not staged, 3 the stack's
            // committed MTU, 4 verification (RealMLX5MtuVerifyStep).
            unsigned failed = 0;
            if (!engine.build(old, running, nullptr))
                failed = 1;
            else if (!engine.staged(old, running))
                failed = 2;
            else if (!caps.verifyCommittedMtu(pin, caps.attachmentEpoch(), caps.generation(), old, caps.revision(),
                                              running))
                failed = 3;
            else if (!verify(old, running))
                failed = 4;
            if (!failed) break;
            d.setProperty("RealMLX5MtuRestoreStep", failed, 32);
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
    // Milliseconds each phase of the change took, written after every
    // change, and kept apart for the slowest since start: a change that
    // waits somewhere is found by its phase, long before one that fails.
    char phases[400]{};
    uint64_t phase_began = 0, change_began = 0;
    void mark(const char *name) {
        const uint64_t now = MtuEngine::now_ms();
        const size_t used = strlen(phases);
        if (used + 24 < sizeof phases)
            snprintf(phases + used, sizeof phases - used, "%s%s=%llu", used ? " " : "", name,
                     static_cast<unsigned long long>(now - phase_began));
        phase_began = now;
    }
    SInt32 run() {
        change_began = phase_began = MtuEngine::now_ms();
        // The pools of the queues retired here go to the queues built here
        // (Hca::ethernet_pool_put).
        const SInt32 result = change();
        d.setProperty("RealMLX5PoolsReused", uint64_t(s.hca.ethernet_pool_reused), 32);
        mark("end");
#if REALMLX5_DEBUG
        const uint64_t total = MtuEngine::now_ms() - change_began;
        char text[480];
        snprintf(text, sizeof text, "%u>%u result=%d total=%llu fence=%u flush=%u %s", unsigned(old), unsigned(target),
                 int(result), static_cast<unsigned long long>(total), engine.fence_ms, engine.flush_ms, phases);
        d.setProperty("RealMLX5MtuLastPhases", text);
        if (total >= s.mtu_slowest_ms) {
            s.mtu_slowest_ms = total;
            d.setProperty("RealMLX5MtuSlowestPhases", text);
        }
#endif
        return result;
    }
    SInt32 change() {
        // "checking" only while the check runs: every way out of it names
        // the path taken or what refused.
        d.setProperty("RealMLX5MtuScope", "checking");
        auto stale = [&](SInt32 error) {
            d.setProperty("RealMLX5MtuScope", "interface-binding-stale");
            return error;
        };
        if (!binding()) return stale(EBUSY);
        mark("binding");
        const bool acquired = pair.acquire(d, port);
        mark("acquire");
        {
            const size_t used = strlen(phases);
            if (used + 72 < sizeof phases)
                snprintf(phases + used, sizeof phases - used, " tries=%u longest=%u refused=%.32s", pair.acquire_tries,
                         pair.acquire_longest_ms, pair.acquire_refusal ? pair.acquire_refusal : "-");
        }
        if (!acquired) return EBUSY;
        if (!pair.refresh(uint16_t(old + 22))) return EOPNOTSUPP;
        mark("refresh");
        if (!binding()) return stale(EOPNOTSUPP);
        d.setProperty("RealMLX5MtuScope", pair.single() ? "single-function" : "paired");
        const auto result = s.verbs.reserve_mtu(pin, index, s.mtu_binding, old, target, lease);
        {
            // Of the reservation: the waits for the command lock and then
            // for the provider's.
            uint64_t command_ns = 0, provider_ns = 0;
            absolutetime_to_nanoseconds(s.verbs.mtu_reserve_wait(0), &command_ns);
            absolutetime_to_nanoseconds(s.verbs.mtu_reserve_wait(1), &provider_ns);
            const size_t used = strlen(phases);
            if (used + 48 < sizeof phases)
                snprintf(phases + used, sizeof phases - used, " cmdlock=%llu lock=%llu",
                         static_cast<unsigned long long>(command_ns / 1000000),
                         static_cast<unsigned long long>(provider_ns / 1000000));
        }
        if (result != Admission::reserved) return result == Admission::invalid ? EINVAL : EBUSY;
        mark("reserve");
        const bool drained = engine.drain(old);
        mark("drain");
        if (!drained || !pair.current() || !binding()) return cancel(EBUSY);
        if (!baseline()) return contain("mtu-original-mismatch");
        if (!link(engine.running()) || !pair.refresh(uint16_t(old + 22)) || !binding() || !pair.current())
            return cancel(EBUSY);
        mark("baseline");
        const bool retired = engine.retire(nullptr);
        mark("retire");
        if (!retired) return contain("mtu-retirement-failed");
        if (!pair.current() || !engine.renew()) return restore();
        auto &caps = s.capabilities;
        const bool running = engine.wants_ip();
        const Caps::MtuRequest request{
            pin, caps.attachmentEpoch(), caps.generation(), caps.revision(), old, target, engine.retired(), running,
            true};
        if (caps.prepareColdMtu(request, ticket, claim) != Caps::MtuPrepareResult::prepared) return restore();
        prepared = true;
        mark("prepare");
        Provider::MtuWriteAuthority proof{};
        if (!authority(uint16_t(old + 22), proof) || (running && !engine.wants_ip()) ||
            s.verbs.apply_mtu(lease, proof) != Provider::MtuApplyResult::applied || !pair.current() || !attached(old) ||
            !link(running))
            return restore();
        mark("apply");
        const bool built = engine.build(target, running, &ticket);
        mark("build");
        if (!built) return restore();
        const bool verified = verify(target, running);
        mark("verify");
        if (!verified) return restore();
        const Commit committed = caps.commitPreparedMtu(claim, publish, this);
        mark("commit");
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
            // A profile left programmed by the last down is only reopened.
            // One of another size than is now asked for is taken apart first,
            // as after a failed activation, and built again below.
            if (s.eth_profile == State::EtherProfile::active && s.eth_stage == cx5::EthernetStage::ip &&
                (s.eth_profile_size_next != s.eth_profile_size || s.profile_rebuild)) {
                if (!engine.retire(nullptr) || !engine.renew()) {
                    engine.contain("profile-size-retirement-failed");
                    return true;
                }
                s.eth_probed = false;
                profile_reset(s);
            }
            s.profile_rebuild = false;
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

bool RealMLX5CX5Native::network_send_address(void *context, uint64_t physical, uint32_t bytes, uint64_t &dma) {
    auto *self = static_cast<RealMLX5CX5Native *>(context);
    if (!self || !self->state_) return false;
    auto &s = *self->state_;
    // Behind an IOMMU there is none: network_send_map makes one for the
    // packet, when sending without the copy is asked for there.
    if (s.hca.transport.send_address(physical, bytes, dma)) return true;
#if REALMLX5_SEND_MAP_CACHE
    // Disabled in ordinary builds: see REALMLX5_SEND_MAP_CACHE above.
    return s.send_map.lookup(physical, bytes, dma);
#else
    return false;
#endif
}

// The maintainer of the send mappings. It maps the pages senders asked for
// and lets go of the ones not used for ten seconds; none of it waits.
void RealMLX5CX5Native::send_map_call(void *owner, void *call) {
    auto *self = static_cast<RealMLX5CX5Native *>(owner);
    if (!self) return;
    // Counted while inside, then the flag read: the stop clears the flag
    // and waits for the count (the kernel exports no cancel that waits).
    __atomic_fetch_add(&self->send_map_inside_, 1u, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(&self->send_map_run_, __ATOMIC_SEQ_CST) && self->state_) {
        uint64_t now = 0;
        absolutetime_to_nanoseconds(mach_absolute_time(), &now);
        self->state_->send_map.service(uint32_t(now / 100000000ull)); // tenths of a second
        uint64_t deadline = 0;
        clock_interval_to_deadline(100, kMillisecondScale, &deadline);
        if (__atomic_load_n(&self->send_map_run_, __ATOMIC_SEQ_CST))
            thread_call_enter1_delayed(static_cast<thread_call_t>(call), call, deadline);
    }
    __atomic_fetch_sub(&self->send_map_inside_, 1u, __ATOMIC_SEQ_CST);
}

// Registered memory found the mapping window full: the send mappings give
// way. The keeper empties the table as the sends using it finish, which
// takes a few of its passes; this waits for that, half a second at most.
bool RealMLX5CX5Native::send_map_shed(void *owner) {
    auto *self = static_cast<RealMLX5CX5Native *>(owner);
    if (!self || !self->state_ || !__atomic_load_n(&self->send_map_run_, __ATOMIC_ACQUIRE)) return false;
    auto &map = self->state_->send_map;
    const uint32_t before = map.live();
    if (!before) return false;
    map.shed();
    for (unsigned wait = 0; wait < 5 && map.live(); ++wait)
        IOSleep(100);
    return map.live() < before;
}

// Nanoseconds spent making and removing mappings, all interfaces.
static uint64_t send_map_ns[2];

void RealMLX5CX5Native::send_map_start() {
    if (!state_ || send_map_thread_) return;
    auto &s = *state_;
    cx5::SendMap::Ops ops;
    ops.context = this;
    ops.map = [](void *context, uint64_t physical, uint64_t &dma, void *&handle) {
        auto *self = static_cast<RealMLX5CX5Native *>(context);
        // What a mapping costs, for the choice between keeping mappings
        // and making one for each send.
        uint64_t before = 0, after = 0;
        absolutetime_to_nanoseconds(mach_absolute_time(), &before);
        const bool mapped = self->state_->hca.transport.send_page_map(physical, PAGE_SIZE, dma, handle);
        absolutetime_to_nanoseconds(mach_absolute_time(), &after);
        __atomic_fetch_add(&send_map_ns[0], after - before, __ATOMIC_RELAXED);
        return mapped;
    };
    ops.unmap = [](void *context, void *handle) {
        uint64_t before = 0, after = 0;
        absolutetime_to_nanoseconds(mach_absolute_time(), &before);
        static_cast<RealMLX5CX5Native *>(context)->state_->hca.transport.send_page_unmap(handle);
        absolutetime_to_nanoseconds(mach_absolute_time(), &after);
        __atomic_fetch_add(&send_map_ns[1], after - before, __ATOMIC_RELAXED);
    };
    ops.quiet = [](void *context) {
        return static_cast<RealMLX5CX5Native *>(context)->state_->verbs.ethernet_tx_quiet();
    };
    ops.advance = [](void *context) {
        return static_cast<RealMLX5CX5Native *>(context)->state_->hca.ethernet_tx_held_advance();
    };
    // A sender asks for a page: the keeper's call is entered at once (a
    // call that is pending for later is brought forward).
    ops.wanted = [](void *context) {
        auto *self = static_cast<RealMLX5CX5Native *>(context);
        if (!__atomic_load_n(&self->send_map_run_, __ATOMIC_SEQ_CST)) return;
        if (auto call = static_cast<thread_call_t>(__atomic_load_n(&self->send_map_thread_, __ATOMIC_ACQUIRE)))
            (void)thread_call_enter1(call, call);
    };
    ops.drained = [](void *context, uint32_t generation) {
        return static_cast<RealMLX5CX5Native *>(context)->state_->hca.ethernet_tx_held_drained(generation);
    };
    s.send_map.bind(ops, PAGE_SHIFT);
    s.verbs.window_shed(send_map_shed, this);
    s.send_map.limit(uint32_t((uint64_t(s.send_map_megabytes) << 20) >> PAGE_SHIFT));
    auto call = thread_call_allocate(send_map_call, this);
    if (!call) return;
    send_map_thread_ = call;
    __atomic_store_n(&send_map_run_, true, __ATOMIC_RELEASE);
    uint64_t deadline = 0;
    clock_interval_to_deadline(100, kMillisecondScale, &deadline);
    thread_call_enter1_delayed(call, call, deadline);
}

// With the senders stopped and the send queues destroyed: nothing reads
// through a mapping any more, so they all go. Should a send still be held
// (queues that could not be destroyed), the mappings stay with it.
void RealMLX5CX5Native::send_map_stop() {
    if (!send_map_thread_) return;
    auto call = static_cast<thread_call_t>(send_map_thread_);
    __atomic_store_n(&send_map_run_, false, __ATOMIC_SEQ_CST);
    // A call under way may arm itself once more before it reads the flag:
    // cancel, wait for it to leave, and cancel what it armed.
    for (unsigned wait = 0; wait < 5000; ++wait) {
        (void)thread_call_cancel(call);
        if (!__atomic_load_n(&send_map_inside_, __ATOMIC_SEQ_CST)) break;
        IOSleep(1);
    }
    (void)thread_call_cancel(call);
    (void)thread_call_free(call);
    send_map_thread_ = nullptr;
    if (!state_) return;
    auto &s = *state_;
    s.send_map.close();
    for (uint32_t pass = 0; pass < 8 && s.send_map.live(); ++pass)
        s.send_map.service(pass);
    if (s.send_map.live()) IOLog("realmlx5 native: %u send mappings left in place\n", s.send_map.live());
}

// The mapping made for each packet now held, by packet. A packet's entry
// is one of a few places its address selects; with all of them taken the
// send is copied. Only the thread that has the packet touches its entry.
namespace {
struct SendLease {
    void *packet;
    cx5_native::Transport *transport;
    void *run;
};
constexpr unsigned send_lease_entries = 2048, send_lease_window = 8;
SendLease send_leases[send_lease_entries];
uint32_t send_leases_live;
// Nanoseconds mapping and unmapping, the pages and the sends mapped, and
// the sends that found no place or no mapping.
uint64_t send_lease_pages, send_lease_sends, send_lease_refused;
#if REALMLX5_DEBUG
uint64_t send_lease_ns[2];
#endif
// Packets whose send is done, waiting for their mapping to be undone and
// themselves freed, away from the thread that took the completion.
mbuf_t send_done_list;
uint32_t send_done_waiting;
uint64_t send_done_inline;
thread_call_t send_done_call;
constexpr uint32_t send_done_most = 8192;

unsigned send_lease_home(const void *packet) {
    return unsigned((uint64_t(uintptr_t(packet) >> 6) * 0x9e3779b97f4a7c15ull) >> 40) & (send_lease_entries - 1);
}

SendLease *send_lease_find(void *packet, bool claim) {
    const unsigned home = send_lease_home(packet);
    for (unsigned i = 0; i < send_lease_window; ++i) {
        SendLease &lease = send_leases[(home + i) & (send_lease_entries - 1)];
        if (__atomic_load_n(&lease.packet, __ATOMIC_ACQUIRE) == packet) return &lease;
    }
    if (!claim) return nullptr;
    for (unsigned i = 0; i < send_lease_window; ++i) {
        SendLease &lease = send_leases[(home + i) & (send_lease_entries - 1)];
        void *empty = nullptr;
        if (__atomic_compare_exchange_n(&lease.packet, &empty, packet, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            lease.run = nullptr;
            lease.transport = nullptr;
            __atomic_fetch_add(&send_leases_live, 1u, __ATOMIC_RELAXED);
            return &lease;
        }
    }
    return nullptr;
}

void send_lease_end(SendLease *lease) {
#if REALMLX5_DEBUG
    // Timed in a debug build only: two clock reads a send.
    uint64_t before = 0, after = 0;
    absolutetime_to_nanoseconds(mach_absolute_time(), &before);
#endif
    if (lease->run && lease->transport) lease->transport->send_pages_unmap(lease->run);
#if REALMLX5_DEBUG
    absolutetime_to_nanoseconds(mach_absolute_time(), &after);
    __atomic_fetch_add(&send_lease_ns[1], after - before, __ATOMIC_RELAXED);
#endif
    lease->run = nullptr;
    __atomic_fetch_sub(&send_leases_live, 1u, __ATOMIC_RELAXED);
    __atomic_store_n(&lease->packet, static_cast<void *>(nullptr), __ATOMIC_RELEASE);
}

// Everything waiting: unmapped, then freed.
void send_done_work(thread_call_param_t, thread_call_param_t) {
    for (;;) {
        mbuf_t list = __atomic_exchange_n(&send_done_list, mbuf_t(nullptr), __ATOMIC_ACQ_REL);
        if (!list) return;
        while (list) {
            mbuf_t next = mbuf_nextpkt(list);
            mbuf_setnextpkt(list, nullptr);
            if (SendLease *lease = send_lease_find(list, false)) send_lease_end(lease);
            mbuf_freem(list);
            __atomic_fetch_sub(&send_done_waiting, 1u, __ATOMIC_RELAXED);
            list = next;
        }
    }
}
} // namespace

bool RealMLX5CX5Native::network_send_map(void *context, void *packet, const uint64_t *pages, uint32_t count,
                                         uint64_t *dma) {
    auto *self = static_cast<RealMLX5CX5Native *>(context);
    if (!self || !self->state_ || !packet || !pages || !dma || !count) return false;
    SendLease *lease = send_lease_find(packet, true);
    if (!lease || lease->run) {
        __atomic_fetch_add(&send_lease_refused, 1, __ATOMIC_RELAXED);
        return false;
    }
#if REALMLX5_DEBUG
    uint64_t before = 0, after = 0;
    absolutetime_to_nanoseconds(mach_absolute_time(), &before);
#endif
    auto &transport = self->state_->hca.transport;
    void *run = transport.send_pages_map(pages, count, dma);
#if REALMLX5_DEBUG
    absolutetime_to_nanoseconds(mach_absolute_time(), &after);
    __atomic_fetch_add(&send_lease_ns[0], after - before, __ATOMIC_RELAXED);
#endif
    if (!run) {
        lease->transport = nullptr;
        send_lease_end(lease);
        __atomic_fetch_add(&send_lease_refused, 1, __ATOMIC_RELAXED);
        return false;
    }
    lease->transport = &transport;
    lease->run = run;
    __atomic_fetch_add(&send_lease_pages, count, __ATOMIC_RELAXED);
    __atomic_fetch_add(&send_lease_sends, 1, __ATOMIC_RELAXED);
    return true;
}

void RealMLX5CX5Native::network_send_forget(void *packet) {
    if (!packet || !__atomic_load_n(&send_leases_live, __ATOMIC_RELAXED)) return;
    if (SendLease *lease = send_lease_find(packet, false)) send_lease_end(lease);
}

// A held packet whose send is done. One with a mapping is handed to the
// thread that undoes mappings, so that the completion path does not wait
// for the IOMMU; the page stays mapped only while the packet lives.
void RealMLX5CX5Native::network_send_release(void *packet) {
    if (!packet) return;
    auto m = static_cast<mbuf_t>(packet);
    if (__atomic_load_n(&send_leases_live, __ATOMIC_RELAXED) && send_lease_find(packet, false)) {
        if (send_done_call && __atomic_load_n(&send_done_waiting, __ATOMIC_RELAXED) < send_done_most) {
            __atomic_fetch_add(&send_done_waiting, 1u, __ATOMIC_RELAXED);
            mbuf_t head = __atomic_load_n(&send_done_list, __ATOMIC_ACQUIRE);
            do {
                mbuf_setnextpkt(m, head);
            } while (
                !__atomic_compare_exchange_n(&send_done_list, &head, m, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE));
            (void)thread_call_enter(send_done_call);
            return;
        }
        __atomic_fetch_add(&send_done_inline, 1, __ATOMIC_RELAXED);
        network_send_forget(packet);
    }
    mbuf_freem(m);
}

// At a port's stop, after its queues gave their packets back: nothing of
// it may still be waiting or in the other thread's hands when its
// transport goes.
void RealMLX5CX5Native::network_send_drain() {
    for (unsigned tries = 0; tries < 1000; ++tries) {
        send_done_work(nullptr, nullptr);
        if (!__atomic_load_n(&send_done_waiting, __ATOMIC_ACQUIRE)) break;
        IOSleep(1);
    }
}

int RealMLX5CX5Native::network_transmit(void *context, const cx5::EthernetFrameSource &frame, uint16_t &bytes) {
    bytes = 0;
    auto *self = static_cast<RealMLX5CX5Native *>(context);
    if (!self || !self->state_) return ENETDOWN;
    auto &s = *self->state_;
    // Admission is the only data-path gate output needs. It is withdrawn
    // before stop drains producers, so this path never reads mutable stage or
    // topology fields outside their locks.
    const int status = s.verbs.ethernet_try_transmit(s.eth_queues, frame, bytes);
    // A frame refused because the queues are stopped (a restart of the
    // port, an MTU change) is lost to the stack like one on a dead link.
    if (status == ENETDOWN) __atomic_fetch_add(&s.tx_refused_stopped, 1, __ATOMIC_RELAXED);
    return status;
}

void RealMLX5CX5Native::network_service(void *context) {
    auto *self = static_cast<RealMLX5CX5Native *>(context);
    if (!self || !self->state_) return;
    auto &s = *self->state_;
    // Called from output(): only the completion-driven TX pump, never a
    // blocking wait for the provider lock and never a BSD call.
    if (s.verbs.ethernet_tx_lanes()) {
        // The frame's own queue was serviced where it was staged. Only a
        // queue left with work and no owner needs the workloop's attention.
        if (s.verbs.ethernet_tx_take_lane_deferred()) self->request_tx_kick();
        return;
    }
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
    const bool progress = self->signal_tx_workers() || s.verbs.ethernet_tx_service(s.eth_queues, &deferred);
    if (progress) s.tx_kick_progress++;
    if (deferred) s.tx_kick_deferred++;
    IOLockUnlock(self->control_);
}

// One wake of a send worker: the send completions and staged frames of its
// group of send queues. Nothing here waits for the workloop.
void RealMLX5CX5Native::tx_worker_action(OSObject *owner, IOInterruptEventSource *source, int) {
    auto *self = OSDynamicCast(RealMLX5CX5Native, owner);
    if (!self || !self->state_ || !source) return;
    auto &s = *self->state_;
    if (__atomic_load_n(&s.tx_worker_stop, __ATOMIC_ACQUIRE)) return;
    // The array is scanned without a lock: teardown removes every source
    // through its loop, which waits for this call, before it clears one.
    unsigned index = State::tx_workers_max;
    for (unsigned i = 0; i < State::tx_workers_max; ++i)
        if (s.tx_worker[i].source == source) index = i;
    if (index == State::tx_workers_max) return;
    auto &w = s.tx_worker[index];
    if (!w.lock) return;
    IOLockLock(w.lock);
    // Cleared before the queues are looked at: a signal after this point
    // schedules another run, one before it is covered by this run.
    __atomic_store_n(&w.pending, false, __ATOMIC_RELEASE);
    const unsigned count = s.tx_worker_count;
    if (__atomic_load_n(&s.tx_worker_stop, __ATOMIC_ACQUIRE) || index >= count) {
        IOLockUnlock(w.lock);
        return;
    }
    {
        // The same admission an output call holds: a fenced or closed packet
        // gate refuses it, and the transition waits for it to be released.
        cx5_native::ManagedPacketGate::Pin service(s.system_controller ? &s.system_controller->packets : nullptr);
        if (service) {
            ++w.runs;
            cx5_native::AppleProvider::EthernetTxPass pass;
            bool progress = false;
            // A queue whose senders kept asking is looked at again here,
            // a bounded number of times, and not by signalling this source
            // from its own thread.
            for (unsigned round = 0; round < 4; ++round) {
                pass.deferred = false;
                progress = s.verbs.ethernet_tx_lane_group(s.eth_queues, index, count, pass) || progress;
                if (!pass.deferred || __atomic_load_n(&s.tx_worker_stop, __ATOMIC_ACQUIRE)) break;
            }
            if (progress) ++w.progress;
            if (pass.deferred) ++w.deferred;
            w.completed += pass.completed;
            w.posted += pass.posted;
        }
    }
    IOLockUnlock(w.lock);
}

// Make the send workers the registry asked for, if this engine services its
// send queues separately. Called with control_ held, after the engine has
// started. Not having them is not an error: the workloop then services the
// send queues as before.
void RealMLX5CX5Native::setup_tx_worker_loops() {
    if (!state_) return;
    teardown_tx_worker_loops();
    auto &s = *state_;
    unsigned count = s.tx_worker_wanted;
    if (count > State::tx_workers_max) count = State::tx_workers_max;
    if (count > s.eth_queues.tx_count) count = s.eth_queues.tx_count;
    if (!s.verbs.ethernet_tx_lanes()) count = 0;
    setProperty("RealMLX5EthTxDirectActive", s.verbs.ethernet_tx_lanes());
    for (unsigned i = 0; i < count; ++i) {
        auto &w = s.tx_worker[i];
        w = State::TxWorker{};
        w.lock = IOLockAlloc();
        w.loop = IOWorkLoop::workLoop();
        if (w.lock && w.loop) {
            w.source = IOInterruptEventSource::interruptEventSource(this, tx_worker_action, nullptr, 0);
            if (w.source && w.loop->addEventSource(w.source)) {
                w.source->release();
                w.source = nullptr;
            }
        }
        if (!w.lock || !w.loop || !w.source) {
            teardown_tx_worker_loops();
            setProperty("RealMLX5EthTxWorkersActive", uint64_t(0), 32);
            return;
        }
    }
    s.tx_worker_count = count;
    __atomic_store_n(&s.tx_worker_stop, count == 0, __ATOMIC_RELEASE);
    for (unsigned i = 0; i < count; ++i)
        s.tx_worker[i].source->enable();
    setProperty("RealMLX5EthTxWorkersActive", count, 32);
}

// End the send workers: no new pass starts, each source is taken out
// through its own loop (which waits for a pass in progress), each worker's
// lock is taken once more to be sure, and only then is anything released.
// Called with control_ held, or where nothing can signal a worker any more;
// safe to call when there are none.
void RealMLX5CX5Native::teardown_tx_worker_loops() {
    if (!state_) return;
    auto &s = *state_;
    __atomic_store_n(&s.tx_worker_stop, true, __ATOMIC_RELEASE);
    for (auto &w : s.tx_worker)
        if (w.source) w.source->disable();
    for (auto &w : s.tx_worker)
        if (w.source && w.loop) w.loop->removeEventSource(w.source);
    for (auto &w : s.tx_worker)
        if (w.lock) {
            IOLockLock(w.lock);
            IOLockUnlock(w.lock);
        }
    s.tx_worker_count = 0;
    for (auto &w : s.tx_worker) {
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
        __atomic_store_n(&w.pending, false, __ATOMIC_RELEASE);
    }
}

// Wake every send worker that is not already about to run. Workloop only,
// with control_ held. False when there are no workers: the caller then
// services the send queues itself.
bool RealMLX5CX5Native::signal_tx_workers() {
    if (!state_) return false;
    auto &s = *state_;
    const unsigned count = s.tx_worker_count;
    if (!count || __atomic_load_n(&s.tx_worker_stop, __ATOMIC_ACQUIRE)) return false;
    for (unsigned i = 0; i < count; ++i) {
        auto &w = s.tx_worker[i];
        bool expected = false;
        if (!w.source ||
            !__atomic_compare_exchange_n(&w.pending, &expected, true, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED))
            continue;
        ++w.signals;
        w.source->interruptOccurred(nullptr, nullptr, 0);
    }
    return true;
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
            for (unsigned w = 0; w < (s.eth_queues.channels ? 1u : s.eth_queues.rx_workers); ++w)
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
    // The other shards are their channels' own; this thread has shard 0.
    const bool channels = s.eth_queues.channels != 0;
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
        if (shard >= workers || channels) shard = 0;
        cx5::EthernetRxRing::View view{};
        bool found = workers > 1 ? s.verbs.ethernet_peek_frame_shard(s.eth_queues, shard, view)
                                 : s.verbs.ethernet_peek_frame(s.eth_queues, view);
        if (!found && workers > 1 && !s.rx_pending && !channels) {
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
    self->completion_pass();
}
// On the workloop, from the completion vector or, where the function has one
// interrupt for everything, from that one.
void RealMLX5CX5Native::completion_pass() {
    (void)state_->verbs.completion_interrupt();
    // Page faults the card reported are resolved on a thread: that wires
    // memory and waits for the card.
    if (state_->verbs.faults_waiting() && !fault_closed_ &&
        !__atomic_exchange_n(&fault_busy_, true, __ATOMIC_ACQ_REL)) {
        if (auto call = thread_call_allocate(fault_call, this)) {
            retain();
            thread_call_enter1(call, call);
        } else
            __atomic_store_n(&fault_busy_, false, __ATOMIC_RELEASE);
    }
}
// Ethernet stops taking interrupts. Where RDMA's completion events share the
// one interrupt, that source stays on for them: interrupt_action finds
// Ethernet not in interrupt mode and leaves its queues alone.
void RealMLX5CX5Native::ethernet_interrupts_off() {
    interrupt_mode_ = false;
    if (interrupt_ && !(completion_shared_ && state_ && state_->hca.completion_events) && !ring_live_)
        interrupt_->disable();
    if (interrupt2_) interrupt2_->disable();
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
    // In a virtual machine the first interrupt may also be another machine's
    // ring, which the machine's IOMMU driver hands to whoever waits for it.
    if (self->ring_live_ && source == self->interrupt_ &&
        self->ring_to_->callPlatformFunction(self->ring_name_, false, nullptr, nullptr, nullptr, nullptr) !=
            kIOReturnSuccess)
        self->ring_live_ = false;
    // No vector of RDMA's own: its completion events come on vector 0,
    // whatever Ethernet is doing, so that is looked at first.
    if (self->completion_shared_ && source == self->interrupt_ && s.hca.completion_events) self->completion_pass();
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
// A staged frame's queue belongs to a channel: wake it once and let it post.
// Called on any sending thread, with the send path's pin held.
bool RealMLX5CX5Native::tx_handoff(void *context, unsigned queue) {
    auto *self = static_cast<RealMLX5CX5Native *>(context);
    if (!self || !self->state_) return false;
    auto &s = *self->state_;
    if (!s.tx_handoff || !s.handoff_lock || !s.eth_queues.channel_tx || !s.eth_queues.rx_workers) return false;
    const unsigned worker = queue % s.eth_queues.rx_workers;
    if (!worker || worker >= cx5_native::Hca::EthernetQueues::ethernet_rx_workers_max) return false;
    auto &w = s.rx_worker[worker];
    // Already told and not yet looking: it will see this frame.
    if (__atomic_load_n(&w.tx_wake, __ATOMIC_SEQ_CST)) return true;
    bool woken = false;
    IOSimpleLockLock(s.handoff_lock);
    if (w.wake) {
        if (!__atomic_exchange_n(&w.tx_wake, true, __ATOMIC_SEQ_CST)) {
            ++w.tx_handoffs;
            w.wake->interruptOccurred(nullptr, nullptr, 0);
        }
        woken = true;
    }
    IOSimpleLockUnlock(s.handoff_lock);
    return woken;
}

// A channel: one receive worker's interrupt on its own thread. It takes its
// event queue's events, polls its completion queues, copies and hands the
// frames to the stack, and asks for the next interrupt, with no part for the
// workloop. It holds its own lock throughout, which is what the teardown
// waits on; a frame it cannot deliver is dropped and counted, never kept.
void RealMLX5CX5Native::rx_channel_action(OSObject *owner, IOInterruptEventSource *source, int) {
    auto *self = OSDynamicCast(RealMLX5CX5Native, owner);
    if (!self || self->stopping_ || !self->state_ || !source) return;
    auto &s = *self->state_;
    if (__atomic_load_n(&s.rx_worker_stop, __ATOMIC_ACQUIRE)) return;
    unsigned worker = 0;
    for (unsigned i = 1; i < s.rx_worker_count; ++i)
        if (s.rx_worker[i].irq == source) worker = i;
    if (!worker) return;
    auto &w = s.rx_worker[worker];
    if (!w.lock) return;
    cx5_native::ManagedPacketGate::Pin service(s.system_controller ? &s.system_controller->packets : nullptr);
    if (!service) return;
    IOLockLock(w.lock);
    if (__atomic_load_n(&s.rx_worker_stop, __ATOMIC_ACQUIRE) || worker > s.eth_queues.channels) {
        IOLockUnlock(w.lock);
        return;
    }
    ++w.irqs;
    if (!w.tid) w.tid = self->rx_worker_tid(w.loop);
    const bool kicked = __atomic_exchange_n(&w.kicked, false, __ATOMIC_ACQ_REL);
    const unsigned events = s.hca.ethernet_channel_drain(s.eth_queues, worker);
    bool rescue = kicked && !events;
    auto &ring = s.eth_queues.rx_shard(worker);
    // Bounded, so one busy channel returns to its loop; what is left raises
    // the interrupt again as soon as the queues are armed.
    for (unsigned pass = 0; pass < 16; ++pass) {
        const unsigned consumed = self->poll_rx_shard(s, worker, false);
        ++w.passes;
        if (rescue && consumed) ++w.rescued;
        rescue = false;
        cx5_native::RdmaNetwork::RxBatch batch{};
        auto flush = [&]() {
            if (!batch.count) return;
            // Where the stack takes lists on the caller's thread, this
            // channel is such a thread: it holds no lock of the driver's.
            if (s.rx_own_input && s.network.submit_rx_own_thread(batch)) {
                ++w.lists;
                ++w.own_lists;
                return;
            }
            // One at a time for the port only while the network side asks
            // for it; after that each channel hands its lists up on its own.
            const bool serial = s.network.submit_rx_serial();
            if (serial) IOLockLock(s.rx_deliver_lock);
            if (s.network.submit_rx(batch) == 0) ++w.lists;
            if (serial) IOLockUnlock(s.rx_deliver_lock);
        };
        bool stop = false;
        for (;;) {
            cx5::EthernetRxRing::View view{};
            uint64_t token = 0;
            if (!ring.peek_offset(view, 0, token)) break;
            // Nothing may go to the stack now: the frame is dropped, not
            // kept, so the completion queue still drains and the interrupt
            // does not come straight back.
            if (!s.network.data_path() || s.network.lro_raw_faulted()) {
                ring.retire();
                ++w.dropped;
                ++w.dropped_closed;
                continue;
            }
            if (!batch.has_room(view.bytes)) flush();
            cx5_native::RdmaNetwork::RxCopy copy{};
            // A large frame goes up in the buffer it is in, and the slot
            // takes a spare one; with no spare, or for a small frame, the
            // bytes are copied as before.
            bool lent = false;
            const uint32_t loan_min = s.rx_loan_min;
            if (loan_min && view.bytes >= loan_min) {
                if (uint8_t *fresh = cx5_native::RxLoanPool::take()) {
                    uint8_t *mine = ring.exchange_head_storage(fresh);
                    if (!mine)
                        cx5_native::RxLoanPool::give(fresh);
                    else if (cx5_native::RdmaNetwork::loan_rx(copy, view, mine, s.rx_loan_piece)) {
                        lent = true;
                        ++w.loaned;
                    } else {
                        ++w.loan_failed;
                        // Still this thread's, and its bytes intact: back
                        // under the head, and the copy below reads them.
                        cx5_native::RxLoanPool::give(ring.exchange_head_storage(mine));
                    }
                } else
                    ++w.loan_misses;
            }
            if (!lent) (void)cx5_native::RdmaNetwork::copy_rx(copy, view);
            cx5::EthernetReceiveStage stage = cx5::EthernetReceiveStage::none;
            int error = 0;
            const auto prep = s.network.prepare_rx(batch, view, stage, error, &copy);
            ring.retire();
            if (prep == cx5_native::RdmaNetwork::RxPrepState::prepared)
                ++w.frames;
            else {
                ++w.dropped;
                if (error == ENETDOWN)
                    ++w.dropped_closed;
                else if (stage == cx5::EthernetReceiveStage::allocate || stage == cx5::EthernetReceiveStage::copy)
                    ++w.dropped_memory;
                if (prep == cx5_native::RdmaNetwork::RxPrepState::terminal) {
                    stop = true;
                    break;
                }
            }
        }
        flush();
        if (stop || !consumed) break;
    }
    // Its send queues' completions, where the set gave them to channels. If
    // the queues turned out not to be serviced one by one, the workloop has
    // them: ask it for a pass.
    if (s.eth_queues.channel_tx) {
        cx5_native::AppleProvider::EthernetTxPass pass;
        // Before the look: a frame staged after this gets its own wake.
        __atomic_store_n(&w.tx_wake, false, __ATOMIC_SEQ_CST);
        if (s.verbs.ethernet_tx_lanes()) {
            for (unsigned round = 0; round < 4; ++round) {
                pass.deferred = false;
                (void)s.verbs.ethernet_tx_lane_group(s.eth_queues, worker, s.eth_queues.rx_workers, pass);
                if (!pass.deferred) break;
            }
            w.tx_completed += pass.completed;
        } else
            (void)self->schedule_service_continuation();
    }
    (void)s.hca.ethernet_channel_arm(s.eth_queues, worker);
    IOLockUnlock(w.lock);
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
    // Speculation runs only after the bounded poll, inside the ticket the
    // parent is already waiting on. It times itself privately.
    (void)self->run_rx_ticket(s, worker, 1);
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
    // Channels, when the queue set was made with them: each helper's vector
    // on the helper's own loop, then the first request for an interrupt.
    if (s.eth_queues.channels && s.eth_queues.channels == count - 1) {
        auto *pci = OSDynamicCast(IOPCIDevice, getProvider());
        for (unsigned i = 1; pci && i < count; ++i) {
            auto &w = s.rx_worker[i];
            w.irqs = w.passes = w.frames = w.dropped = w.lists = w.kicks = w.rescued = w.tx_handoffs = 0;
            w.kicked = false;
            w.dropped_closed = w.dropped_memory = w.tx_completed = w.loaned = w.loan_misses = w.loan_failed = 0;
            w.irq = IOInterruptEventSource::interruptEventSource(this, rx_channel_action, pci,
                                                                 int(s.hca.ethernet_channel_vector_base + i - 1));
            if (w.irq && w.loop->addEventSource(w.irq)) {
                w.irq->release();
                w.irq = nullptr;
            }
            if (!w.irq) {
                teardown_rx_worker_loops();
                return false;
            }
        }
        if (!pci) {
            teardown_rx_worker_loops();
            return false;
        }
        // Buffers that can be lent, under every slot of each channel's ring
        // and as many again spare, when lending is asked for.
        if (s.rx_loan_min) {
            // What the rings still lack, and 1024 spare for this port.
            uint32_t need = 1024;
            for (unsigned i = 1; i < count; ++i)
                for (uint32_t slot = 0; slot < cx5::ethernet_rx_ready_slots; ++slot)
                    if (!s.eth_queues.rx_shard(i).storage(slot)) ++need;
            cx5_native::Hca::rx_storage_release = cx5_native::RxLoanPool::give;
            const uint32_t have = cx5_native::RxLoanPool::available();
            if (have < need) (void)cx5_native::RxLoanPool::prepare(cx5_native::RxLoanPool::total() + need - have);
            for (unsigned i = 1; i < count; ++i) {
                auto &ring = s.eth_queues.rx_shard(i);
                for (uint32_t slot = 0; slot < cx5::ethernet_rx_ready_slots && !ring.count(); ++slot)
                    if (!ring.storage(slot)) ring.set_storage(slot, cx5_native::RxLoanPool::take());
            }
        }
        if (!s.handoff_lock) s.handoff_lock = IOSimpleLockAlloc();
        for (unsigned i = 1; i < count; ++i) {
            auto &w = s.rx_worker[i];
            w.irq->enable();
            IOLockLock(w.lock);
            (void)s.hca.ethernet_channel_arm(s.eth_queues, i);
            IOLockUnlock(w.lock);
            if (s.handoff_lock) {
                IOSimpleLockLock(s.handoff_lock);
                w.tx_wake = false;
                w.wake = w.irq;
                IOSimpleLockUnlock(s.handoff_lock);
            }
        }
    }
    setProperty("RealMLX5EthChannelsActive", s.eth_queues.channels, 32);
    setProperty("RealMLX5EthChannelSpare0Active", s.eth_queues.spare0);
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
        // No sender wakes it from here on.
        if (s.handoff_lock) {
            IOSimpleLockLock(s.handoff_lock);
            w.wake = nullptr;
            IOSimpleLockUnlock(s.handoff_lock);
        }
        if (w.irq) w.irq->disable();
        if (w.source) w.source->disable();
    }
    for (unsigned i = 1; i < cx5_native::Hca::EthernetQueues::ethernet_rx_workers_max; ++i) {
        auto &w = s.rx_worker[i];
        if (w.irq && w.loop) w.loop->removeEventSource(w.irq);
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
        if (w.irq) {
            w.irq->release();
            w.irq = nullptr;
        }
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
// One wake's work for a receive worker: poll its queues, copy what arrived
// and hand it to the stack, up to rx_ticket_rounds times. It stops early
// when a poll takes nothing or when something stays staged, which is then
// the waking thread's to deliver in order, as it always was. `source` is 0
// for the waking thread's own share, 1 for a helper and 2 for a share the
// waking thread took over.
unsigned RealMLX5CX5Native::run_rx_ticket(State &s, unsigned worker, unsigned source) {
    const unsigned rounds = s.rx_ticket_rounds;
    const bool timing = source == 0 && s.rx_prepare_timed();
    unsigned total = 0;
    for (unsigned round = 0; round < rounds; ++round) {
        if (round && __atomic_load_n(&s.rx_worker_stop, __ATOMIC_ACQUIRE)) break;
        const uint64_t stamp = timing ? uptime_nanoseconds() : 0;
        if (source == 0) __atomic_store_n(&s.rx_parent_polling, true, __ATOMIC_RELEASE);
        const unsigned consumed = poll_rx_shard(s, worker, source == 2);
        if (source == 0) __atomic_store_n(&s.rx_parent_polling, false, __ATOMIC_RELEASE);
        if (timing) s.rx_prepare.parent_poll_ns += uptime_nanoseconds() - stamp;
        total += consumed;
        auto &ring = s.eth_queues.rx_shard(worker);
        // One slice of the shared copy cache at a time, until the staging
        // ring is empty or a pass moves nothing.
        for (;;) {
            const unsigned before = ring.count();
            if (s.rx_prepare_parallel()) prepare_rx_prefix(s, worker, source);
            deliver_rx_prefix(s, worker);
            if (rounds == 1) break;
            const unsigned after = ring.count();
            if (!after || after >= before) break;
        }
        if (!consumed || ring.count()) break;
    }
    return total;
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
        (void)run_rx_ticket(s, worker, 2);
        takeover = true;
    } else {
        w.ticket = false;
    }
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
    // A helper left asleep has no ticket, so it is not joined either: its
    // queues are looked at again at the next wave, and their completion
    // queues stay armed like the others.
    uint32_t woken = 0;
    ++s.rx_waves;
    for (unsigned i = 1; i < s.rx_worker_count; ++i) {
        if (s.rx_worker[i].irq) continue; // a channel runs itself
        if (s.rx_wake_pending && !s.hca.ethernet_rx_shard_pending(s.eth_queues, i, s.eth_queues.rx_workers)) {
            ++s.rx_helper_skips;
            continue;
        }
        if (signal_rx_worker(i)) ++s.rx_helper_wakes;
        woken |= 1u << i;
    }
    if (timing) {
        const uint64_t now = uptime_nanoseconds();
        s.rx_prepare.parent_dispatch_ns += now - stamp;
        stamp = now;
    }
    // Shard zero is the parent's own slice and is prepared after its poll.
    // Its copy time belongs to ParentCopyNs, not to the join span below.
    unsigned total = run_rx_ticket(s, 0, 0);
    const uint64_t join_stamp = timing ? uptime_nanoseconds() : 0;
    for (unsigned i = 1; i < s.rx_worker_count; ++i) {
        if (!(woken & (1u << i))) continue;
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
        for (unsigned worker = 0; worker < (s.eth_queues.channels ? 1u : s.eth_queues.rx_workers); ++worker)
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
    ++s.service_passes;
    // The backstop for a channel whose interrupt was lost or refused: from
    // the timer's passes only, wake any whose queues have something waiting.
    // The look is unlocked and may be stale; a wake too many costs one pass.
    if (!from_interrupt && s.eth_queues.channels)
        for (unsigned i = 1; i < s.rx_worker_count && i <= s.eth_queues.channels; ++i) {
            auto &w = s.rx_worker[i];
            if (w.irq && s.hca.ethernet_rx_shard_pending(s.eth_queues, i, s.eth_queues.rx_workers)) {
                ++w.kicks;
                __atomic_store_n(&w.kicked, true, __ATOMIC_RELEASE);
                w.irq->interruptOccurred(nullptr, nullptr, 0);
            }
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
    // With send workers the send queues are theirs: wake them before the
    // receive work, not after it. The watchdog's pass still services the
    // send queues here as well, so a lost wake costs one watchdog period.
    const bool tx_workers = signal_tx_workers();
    const bool initial_more = service_rx_queues(s, initial_consumed);
    if (!tx_workers || !from_interrupt) (void)s.verbs.ethernet_tx_service(s.eth_queues, &tx_deferred);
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
            if (!tx_workers) (void)s.verbs.ethernet_tx_service(s.eth_queues, &deferred);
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
                // The recheck after arming: a send completion that arrived
                // while the queues were being armed raised no event.
                const bool woken = tx_workers && signal_tx_workers();
                more_rx = service_rx_queues(s, step_cq);
                if (!woken) more_tx = s.verbs.ethernet_tx_service(s.eth_queues, &deferred);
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
        teardown_tx_worker_loops();
        teardown_rx_worker_loops();
        publish_queue_layout();
        s.network.data_path(false);
        ensure_tx_kick(false);
        setProperty("RealMLX5EthIP", false);
        setProperty("RealMLX5EthRxStarted", false);
        ethernet_interrupts_off();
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
        setProperty("RealMLX5EthLroKpi", s.network.lro_count_available());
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
            setProperty("RealMLX5EthLroKpi", s.network.lro_count_available());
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
    // A virtual function made on this host for someone else (its owner name
    // is not this driver's) is not this driver's to start, whatever its ids
    // match.
    if (parent)
        if (auto *owner = OSDynamicCast(OSString, parent->getProperty("RealMLX5VfOwner")))
            if (!owner->isEqualTo("realmlx5-vf-self")) return false;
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
    // From here to the return, the teardown that a termination asks for
    // waits (didTerminate): it deletes the state this function is using.
    // Seen in a guest whose function was taken away and given back: the
    // device was terminated again while the first command of this start
    // was waiting, the state went, and the wait read freed memory.
    stay_resident();
    start_thread_ = current_thread();
    __atomic_store_n(&starting_, true, __ATOMIC_RELEASE);
    struct Started {
        bool &flag;
        ~Started() { __atomic_store_n(&flag, false, __ATOMIC_RELEASE); }
    } started{starting_};
    state_ = new State{};
    fault_closed_ = false;
    if (!state_) {
        IOService::stop(parent);
        return false;
    }
    auto &s = *state_;
    // Before any queue is made: a send that leaves its payload in the
    // stack's buffer gives the packet back through this.
    s.hca.ethernet_tx_held_release = network_send_release;
    // Packet pools outlive their queues, for the next ones: an MTU change
    // and a down and up do not have to find the memory again.
    s.hca.ethernet_pool_keep = true;
#if REALMLX5_SEND_MAP_CACHE
    // Disabled in ordinary builds: see REALMLX5_SEND_MAP_CACHE above.
    send_map_start();
#endif
    // One for the driver, never freed: it may be running when a port stops.
    if (!send_done_call) send_done_call = thread_call_allocate(send_done_work, nullptr);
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
    // More than three, where the platform grants them, are for receive
    // channels: one each.
    {
#if REALMLX5_SRIOV
        // The platform's vectors can be a pool per port of the host, shared
        // by every function behind it and not returned while a driver holds
        // them: Apple's controller reads its size from the "#msi-vectors"
        // property of the port (32 behind a Thunderbolt port of the Macs
        // seen). Where a port above this function says so, a physical
        // function takes its share of what the planned virtual functions
        // (RealMLX5SriovVfs, each RealMLX5SriovVfVectors) leave; where none
        // does, nothing is held back. RealMLX5SriovPfVectors, when not
        // zero, is used instead of the sum.
        // These three can be changed without a new build: `realmlx5 set
        // --boot` keeps a value in the machine's non-volatile variables
        // under the setting's own name, and one found there at start takes
        // the place of the personality's. They are read once, here, because
        // vectors are asked for once.
        if (IORegistryEntry *options = IORegistryEntry::fromPath("/options", gIODTPlane)) {
            unsigned kept = 0;
            static const char *const names[] = {"RealMLX5SriovVfs", "RealMLX5SriovVfVectors", "RealMLX5SriovPfVectors"};
            for (const char *name : names) {
                OSObject *found = options->copyProperty(name);
                const char *digits = nullptr;
                size_t length = 0;
                if (auto *data = OSDynamicCast(OSData, found)) {
                    digits = static_cast<const char *>(data->getBytesNoCopy());
                    length = data->getLength();
                } else if (auto *string = OSDynamicCast(OSString, found)) {
                    digits = string->getCStringNoCopy();
                    length = string->getLength();
                }
                UInt32 value = 0;
                size_t used = 0;
                while (digits && used < length && used < 4 && digits[used] >= '0' && digits[used] <= '9')
                    value = value * 10 + UInt32(digits[used++] - '0');
                // Digits only, to the end (a C string's own end allowed).
                if (used && (used == length || !digits[used])) {
                    setProperty(name, value, 32);
                    ++kept;
                }
                OSSafeReleaseNULL(found);
            }
            setProperty("RealMLX5BootSettings", kept, 32);
            // The virtual functions to make each time the driver starts on
            // the card's first port (`realmlx5 set --boot
            // RealMLX5SriovAtStart "6 kext"`): the arguments of `realmlx5
            // sriov create`. They are made once the port is up, by the
            // command's own path, and root changes them afterwards with the
            // command as before. A text that is not such arguments makes
            // none and is said so; the port starts either way.
            if (OSObject *found = options->copyProperty("RealMLX5SriovAtStart")) {
                const char *text = nullptr;
                size_t length = 0;
                if (auto *data = OSDynamicCast(OSData, found)) {
                    text = static_cast<const char *>(data->getBytesNoCopy());
                    length = data->getLength();
                } else if (auto *string = OSDynamicCast(OSString, found)) {
                    text = string->getCStringNoCopy();
                    length = string->getLength();
                }
                uint64_t command = 0;
                if (text && length && length < 64 && realmlx5_sriov_at_start(text, length, &command)) {
                    at_start_command_ = command;
                    char copy[64] = "";
                    memcpy(copy, text, length);
                    setProperty("RealMLX5SriovAtStart", copy);
                } else {
                    setProperty("RealMLX5SriovAtStart", "not understood: none made");
                }
                found->release();
            }
            options->release();
        }
        const auto setting = [this](const char *name, UInt32 otherwise) {
            auto *number = OSDynamicCast(OSNumber, getProperty(name));
            return number ? number->unsigned32BitValue() : otherwise;
        };
        const bool virtual_function = cx5::pci_device_virtual(uint16_t(cx5_native::Transport::identity(pci) >> 16));
        const UInt32 ceiling = 3 + cx5_native::Hca::EthernetQueues::ethernet_rx_workers_max - 1;
        UInt32 pool = 0;
        for (IORegistryEntry *above = pci->getParentEntry(gIOServicePlane); above && !pool;
             above = above->getParentEntry(gIOServicePlane)) {
            auto *data = OSDynamicCast(OSData, above->getProperty("#msi-vectors"));
            if (data && data->getLength() >= 4) memcpy(&pool, data->getBytesNoCopy(), 4);
        }
        const UInt32 vf_vectors = setting("RealMLX5SriovVfVectors", 3);
        UInt32 most = vf_vectors;
        if (!virtual_function) {
            most = setting("RealMLX5SriovPfVectors", 0);
            // A card of two ports is two functions drawing on the pool.
            if (!most)
                most = cx5::sriov_vector_share(pool, (pci->configRead8(0x0e) & 0x80) ? 2 : 1,
                                               setting("RealMLX5SriovVfs", 0), vf_vectors, ceiling);
        }
        // A virtual function made on this host is told how many by the
        // function that made it, which knows what the pool has left.
        // Told none (0xff), it asks for none: commands and events are
        // polled for, the system's Ethernet does not start, and what uses
        // its queues from a process polls them (DPDK). It costs the pool
        // nothing.
        bool none = false;
        if (virtual_function)
            if (auto *told = OSDynamicCast(OSNumber, pci->getProperty("RealMLX5VfVectors"))) {
                most = told->unsigned32BitValue();
                none = told->unsigned32BitValue() == 0xff;
            }
        no_vectors_ = none;
        // Two is the least that carries Ethernet (one for commands and
        // events, one for the system's traffic); the third is RDMA's
        // completions, which are polled for without it. A virtual function
        // may be given two; a physical function asks for three at least.
        const UInt32 least = virtual_function ? 2 : 3;
        most = most < least ? least : most > ceiling ? ceiling : most;
        setProperty("RealMLX5SriovLayoutRead", realmlx5_pci_private::layout_known());
        setProperty("RealMLX5SriovVectorPool", pool, 32);
        setProperty("RealMLX5SriovVectorsAsked", most, 32);
#else
        const UInt32 most = 3 + cx5_native::Hca::EthernetQueues::ethernet_rx_workers_max - 1;
#endif
        if (most < 3 || no_vectors_) {
            // Two asked for: taken below, as when three are not to be had.
        } else if (messaged_interrupts(pci, 3, most) == kIOReturnSuccess) {
            three_vectors_ = true;
            int type = 0;
            unsigned granted = 0;
            while (granted < most && pci->getInterruptType(int(granted), &type) == kIOReturnSuccess)
                ++granted;
            channel_vectors_ = granted > 3 ? granted - 3 : 0;
        } else
            three_vectors_ = messaged_interrupts(pci, 3, 3) == kIOReturnSuccess;
    }
    setProperty("RealMLX5EthChannelVectors", channel_vectors_, 32);
    if (no_vectors_) {
        setProperty("RealMLX5EthNoVectors", true);
    } else if (three_vectors_ || messaged_interrupts(pci, 2, 2) == kIOReturnSuccess) {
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
    } else if (messaged_interrupts(pci, 1, 1) == kIOReturnSuccess) {
        interrupt_ = IOInterruptEventSource::interruptEventSource(this, interrupt_action, pci, 0);
        if (interrupt_ && workloop_->addEventSource(interrupt_)) {
            workloop_->removeEventSource(interrupt_);
            interrupt_->release();
            interrupt_ = nullptr;
        }
    }
    // One interrupt is all there is, however it was asked for (Apple's
    // virtual machine gives a passed-through function one MSI message, and
    // grants a request for two with one). Both of Ethernet's event queues are
    // then put on the card's vector 0, and the one interrupt serves them: the
    // two vectors run the same service pass anyway. The second source stays,
    // with nothing behind it, for the code that enables and disables the pair.
    if (interrupt_ && !interrupt2_) {
        interrupt2_ = IOInterruptEventSource::interruptEventSource(this, interrupt_action);
        if (interrupt2_ && workloop_->addEventSource(interrupt2_)) {
            workloop_->removeEventSource(interrupt2_);
            interrupt2_->release();
            interrupt2_ = nullptr;
        }
        one_vector_ = interrupt2_ != nullptr;
    }
    if (three_vectors_ && interrupt_ && interrupt2_) {
        interrupt3_ = IOInterruptEventSource::interruptEventSource(this, completion_action, pci, 2);
        if (interrupt3_ && workloop_->addEventSource(interrupt3_)) {
            workloop_->removeEventSource(interrupt3_);
            interrupt3_->release();
            interrupt3_ = nullptr;
        }
    }
    // RDMA's completion events have a vector of their own where there are
    // three. With one interrupt or two their queue goes on vector 0 beside
    // Ethernet's first, and interrupt_action serves both; otherwise a
    // process could not wait on a completion channel and would have to poll.
    completion_shared_ = !interrupt3_ && interrupt_ != nullptr;
    s.hca.completion_vector = interrupt3_ ? 2 : completion_shared_ ? 0 : 0xff;
    setProperty("RealMLX5EthMSIX", interrupt_ != nullptr);
    setProperty("RealMLX5EthMSIXVectors", one_vector_ ? 1 : interrupt2_ ? 2 : interrupt_ ? 1 : 0, 32);
    setProperty("RealMLX5EthOneVector", one_vector_);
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
    {
        // Virtual functions of one card start one at a time. Seen with
        // three started together: the first one's first command was never
        // answered (the card did not even ask the physical function for
        // that function's pages), though alone it starts.
        static volatile UInt32 virtual_starting = 0;
        const bool one_at_a_time = cx5::pci_device_virtual(uint16_t(cx5_native::Transport::identity(pci) >> 16));
        // One made on this host by this driver's physical function is
        // marked by it once its memory is on and settled; until then its
        // first command can be lost. Ten seconds, then it is tried anyway.
        if (one_at_a_time && pci->getProperty("RealMLX5VfOwner"))
            for (unsigned waited = 0; waited < 1000 && !pci->getProperty("RealMLX5VfMemoryOn"); ++waited)
                IOSleep(10);
        while (one_at_a_time && !OSCompareAndSwap(0, 1, &virtual_starting))
            IOSleep(10);
        const bool started = s.hca.attach_and_start(pci, this);
        if (one_at_a_time) (void)OSCompareAndSwap(1, 0, &virtual_starting);
        if (!started) goto failure;
    }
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
        // The embedded switch's two pages are read only by a function that
        // is its manager, as Linux reads them (general page, eswitch_manager):
        // any other function is refused them.
        static const struct {
            unsigned type;
            const char *name;
            bool manager;
        } pages[] = {{0, "RealMLX5CapGeneral", false},
                     {1, "RealMLX5CapEthernet", false},
                     {7, "RealMLX5CapFlowTable", false},
                     {0x20, "RealMLX5CapGeneral2", false},
                     {0xf, "RealMLX5CapDeviceMemory", false},
                     {2, "RealMLX5CapOdp", false},
                     {REALMLX5_CAP_ESWITCH_FLOW_TABLE, "RealMLX5CapEswitchFlowTable", true},
                     {REALMLX5_CAP_ESWITCH, "RealMLX5CapEswitch", true},
                     {REALMLX5_CAP_QOS, "RealMLX5CapQos", true}};
        uint8_t *page = static_cast<uint8_t *>(IOMallocData(4096));
        bool manager = false;
        for (const auto &entry : pages) {
            if (entry.manager && !manager) continue;
            if (!page || !s.hca.capability_page(entry.type, page)) continue;
            if (!entry.type) manager = realmlx5_field(page, 4096, 0x1a7, 1) != 0;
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
    // Virtual functions: what PCI configuration space says of them, read
    // and shown for `realmlx5 sriov`. Nothing is written: none is enabled
    // here, and no firmware command for them is issued.
    {
        setProperty(
            "RealMLX5PciRoutingId",
            uint32_t(pci->getBusNumber()) << 8 | uint32_t(pci->getDeviceNumber()) << 3 | pci->getFunctionNumber(), 32);
        const uint16_t at = realmlx5_sriov_pci_find(
            [](void *context, uint16_t offset, uint32_t *word) -> int {
                auto *device = static_cast<IOPCIDevice *>(context);
                if (device->isInactive()) return 0;
                *word = device->extendedConfigRead32(offset);
                return 1;
            },
            pci);
        if (at) {
            // As configuration space holds it: little-endian words.
            uint8_t raw[REALMLX5_SRIOV_PCI_BYTES];
            for (unsigned i = 0; i < REALMLX5_SRIOV_PCI_BYTES; i += 4) {
                const uint32_t word = pci->extendedConfigRead32(at + i);
                raw[i] = uint8_t(word);
                raw[i + 1] = uint8_t(word >> 8);
                raw[i + 2] = uint8_t(word >> 16);
                raw[i + 3] = uint8_t(word >> 24);
            }
            if (OSData *data = OSData::withBytes(raw, sizeof(raw))) {
                setProperty("RealMLX5SriovCapability", data);
                data->release();
            }
            setProperty("RealMLX5SriovCapabilityOffset", at, 32);
        }
        // The bridge the card is below decides which routing ids reach it:
        // without ARI forwarding there, only device 0's eight functions.
        // Device Capabilities 2 and Device Control 2, bit 5 of each.
        IOService *above = pci->getProvider();
        if (auto *bridge = OSDynamicCast(IOPCIDevice, above ? above->getProvider() : nullptr)) {
            UInt8 express = 0;
            if (bridge->findPCICapability(0x10, &express) && express >= 0x40 && express <= 0xd4) {
                setProperty("RealMLX5BridgeAriSupported", (bridge->configRead32(express + 0x24) & 0x20) != 0);
                setProperty("RealMLX5BridgeAriEnabled", (bridge->configRead16(express + 0x28) & 0x20) != 0);
            }
        }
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
    if (completion_shared_ && s.hca.completion_events) interrupt_->enable();
    setProperty("RealMLX5CompletionShared", completion_shared_ && s.hca.completion_events);
    // A virtual machine that passes this function through can ring another
    // one by raising this function's interrupt (VFIO's doorbell between
    // machines). Its IOMMU driver, VFIOGuestIommu, takes the ring from here
    // by a named call; one that does not know the call says so the first
    // time and is not asked again. On a Mac there is no such driver. The
    // interrupt then stays on while Ethernet takes none, as for RDMA's.
    if (interrupt_ && !ring_to_) {
        if (OSDictionary *matching = IOService::serviceMatching("VFIOGuestIommu")) {
            ring_to_ = IOService::copyMatchingService(matching);
            matching->release();
        }
        if (ring_to_ && !ring_name_) ring_name_ = OSSymbol::withCString("VFIOGuestXvmKick");
        ring_live_ =
            ring_to_ && ring_name_ &&
            ring_to_->callPlatformFunction(ring_name_, false, nullptr, nullptr, nullptr, nullptr) == kIOReturnSuccess;
        if (ring_live_) interrupt_->enable();
    }
    setProperty("RealMLX5GuestRing", ring_live_);
    setProperty("RealMLX5EthUARPartition", s.hca.ethernet_uar_partitioned());
    // Whether this kernel exposes the LRO segment-count KPI at all.
    // Guarded delivery activation, not kernel capability: false until a
    // verified raw request is made.
    setProperty("RealMLX5EthLroKpi", s.network.lro_count_available());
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
    // A debug build carries the test settings, the raw command to the card
    // and the timing and trace readouts; a production build has none of them.
    setProperty("RealMLX5DebugBuild", REALMLX5_DEBUG ? kOSBooleanTrue : kOSBooleanFalse);
    // The version `realmlx5 version` compares its own with.
    setProperty("RealMLX5Version", REALMLX5_VERSION);
    setProperty("RealMLX5BlueFlameCapable", s.hca.blueflame_capable);
    setProperty("RealMLX5BlueFlameEnabled", s.hca.blueflame_enabled);
    setProperty("RealMLX5BlueFlameBufferBytes", s.hca.blueflame_buffer_bytes, 32);
    setProperty("RealMLX5BlueFlameMapOptions", s.hca.transport.blueflame_map_options(), 32);
    if (cx5::pci_device_virtual(s.hca.transport.device_id()))
        setProperty("RealMLX5VfInterruptEntriesWritten", vf_interrupt_table(pci, s.hca.transport), 32);
    // The card's name, where the system gave the device none: System
    // Information otherwise lists it as "ethernet".
    if (const char *name = cx5::pci_device_name(s.hca.transport.device_id()); name && !pci->getProperty("model"))
        pci->setProperty("model", const_cast<char *>(name), unsigned(strlen(name) + 1));
    // In a virtual machine nothing has a slot, and System Information lists
    // under PCI only what has: the function is given one, by its place on
    // the machine's bus, as an enclosure's card has "Thunderbolt@3,0,1".
    if (cx5_native::Transport::identity(pci) != 0 && pci->configRead16(kIOPCIConfigVendorID) == cx5::pci_guest_vendor &&
        !pci->getProperty("AAPL,slot-name")) {
        char slot[40];
        snprintf(slot, sizeof slot, "Virtual Machine@%u,%u,%u", pci->getBusNumber(), pci->getDeviceNumber(),
                 pci->getFunctionNumber());
        pci->setProperty("AAPL,slot-name", slot, unsigned(strlen(slot) + 1));
    }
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
    s.network.bind({this, network_transmit, network_service, network_multicast, network_live, network_send_address,
                    network_send_map, network_send_forget});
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
    // On unless turned off: each send queue serviced on its own, the sending
    // thread posting to it directly.
    s.verbs.ethernet_tx_lanes_request(true);
    s.verbs.ethernet_tx_handoff(tx_handoff, this);
    setProperty("RealMLX5EthTxDirect", uint64_t(1), 32);
    // On unless turned off: a sender whose queue is free copies its frame
    // once, straight into the card's buffer; one whose queue has no room
    // stays up to 5 milliseconds making some before the frame is refused.
    s.verbs.ethernet_tx_single_copy(true);
    s.verbs.ethernet_tx_poll_set(5000);
    setProperty("RealMLX5EthTxSingleCopy", uint64_t(1), 32);
    setProperty("RealMLX5EthRxOwnInput", uint64_t(0), 32);
    setProperty("RealMLX5EthTxFlowSpread", uint64_t(0), 32);
    setProperty("RealMLX5EthTxSlotReuse", uint64_t(1), 32);
    // Decided by whether the system has an IOMMU for the card. With none
    // the card reads the stack's pages at their physical address: on, 18
    // to 42 percent faster on the ConnectX-7 in a virtual machine. Behind
    // one each page must be mapped for the send and unmapped after it,
    // which costs far more than the copy it saves (ConnectX-5 Ex,
    // 2026-12-28: 4.7 Gbit/s against 52 with 8 streams): off, and it can
    // be turned on to measure.
    s.verbs.ethernet_tx_no_copy(!s.hca.transport.mapper());
    setProperty("RealMLX5EthTxNoCopy", uint64_t(s.hca.transport.mapper() ? 0 : 1), 32);
    setProperty("RealMLX5EthRxLoanMinBytes", uint64_t(s.rx_loan_min), 32);
    setProperty("RealMLX5EthTxNoCopyMapMegabytes", uint64_t(s.send_map_megabytes), 32);
    setProperty("RealMLX5EthTxNoCopyPieces", uint64_t(cx5::ethernet_gather_pieces_now), 32);
    setProperty("RealMLX5EthTxNoCopySingleMin", uint64_t(cx5::ethernet_gather_single_now), 32);
    setProperty("RealMLX5EthTxFullQuiet", uint64_t(0), 32);
    setProperty("RealMLX5EthTxPollMicroseconds", uint64_t(5000), 32);
    // On unless turned off: each receive worker beyond the first takes its
    // own interrupts on its own thread, and its send queues' completions.
    // With too few vectors granted for the workers, the queues are made
    // without channels.
    s.hca.ethernet_channel_vectors = channel_vectors_;
    s.hca.ethernet_channel_tx = true;
    setProperty("RealMLX5EthChannels", uint64_t(1), 32);
    setProperty("RealMLX5EthTxWorkers", uint64_t(0), 32);
    setProperty("RealMLX5EthTxWorkersMax", State::tx_workers_max, 32);
    setProperty("RealMLX5EthTxWaitMicroseconds", uint64_t(0), 32);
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
    // The virtual functions of the setting RealMLX5SriovAtStart, on the
    // card's first port only and not on a virtual function: after start has
    // returned, on a thread of their own.
    if (at_start_command_ && !pci->getFunctionNumber() && getProperty("RealMLX5SriovCapabilityOffset") &&
        !cx5::pci_device_virtual(uint16_t(cx5_native::Transport::identity(pci) >> 16))) {
        if (auto call = thread_call_allocate(at_start_call, this)) {
            retain();
            thread_call_enter1(call, call);
        }
    }
    return true;
failure:
    // The provider outlives a failed driver instance, preserving the actual
    // startup result even when IOLog is not retained in the kernel log.
    parent->setProperty("RealMLX5NativeStartStage", stage);
    parent->setProperty("RealMLX5NativeStartError", uint32_t(s.hca.startup_error), 32);
    // The first failure on this device is kept apart: a later attempt on the
    // same device can fail for what the first left behind.
    if (!parent->getProperty("RealMLX5NativeFirstStartStage")) {
        parent->setProperty("RealMLX5NativeFirstStartStage", stage);
        parent->setProperty("RealMLX5NativeFirstStartError", uint32_t(s.hca.startup_error), 32);
        parent->setProperty("RealMLX5NativeFirstStartOpcode", s.hca.transport.last.opcode, 16);
    }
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
    // Whatever becomes of this instance, its interrupt sources go now: one
    // that is kept (above) is never freed, and a source left on the device
    // makes the kernel panic when the device is matched again and the next
    // start registers the same interrupt.
    release_interrupts();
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
    setProperty("RealMLX5EthLroRawGuard", raw && !s.network.lro_passthrough());
    setProperty("RealMLX5EthLroKpi", s.network.lro_count_available());
    setProperty("RealMLX5EthLroRawFaults", s.network.lro_raw_faults(), 64);
    setProperty("RealMLX5EthLroRawFault", false);
}

bool RealMLX5CX5Native::profile_pristine(const State &s) const {
    // A selector already at its profile target is not a conflict; an
    // arbitrary/diagnostic/faulted selector set is. Raw must still be off so
    // the profile's single lro_raw_request(true) is the first arm.
    using cx5_native::Hca;
    const bool rss_ok = (s.eth_rss_queues == 2 && !s.eth_rss_custom) ||
                        (Hca::ethernet_profile_size(s.eth_rss_queues) && s.eth_rss_custom);
    const bool tss_ok = (s.eth_tss_queues == 2 && !s.eth_tss_custom) ||
                        (Hca::ethernet_profile_size(s.eth_tss_queues) && s.eth_tss_custom);
    return s.eth_profile == State::EtherProfile::none && s.eth_stage == cx5::EthernetStage::off &&
           !s.eth_queues.owned && !s.eth_queues.live && !s.eth_steering.owned && !s.eth_steering.live &&
           !s.eth_probed && !s.lro_withdraw_failed && rss_ok && tss_ok && s.eth_rss && s.eth_tss &&
           (s.eth_rx_workers == 1 || Hca::ethernet_profile_size(s.eth_rx_workers)) &&
           (s.eth_rx_prepare_mode == 0 || s.eth_rx_prepare_mode == 2) && !s.eth_lro && !s.eth_lro_general &&
           !s.eth_lro_software && !s.eth_lro_experimental && s.eth_lro_flow.empty() && !s.eth_lro_test_fault_once &&
           !s.network.lro_raw_faulted() && !s.network.lro_delivery_available() && s.network.lro_raw_faults() == 0 &&
           !s.network.lro_offload_faulted();
}

bool RealMLX5CX5Native::profile_exact(const State &s) const {
    const unsigned size = s.eth_profile_size;
    return cx5_native::Hca::ethernet_profile_size(size) && s.eth_rss_queues == size && s.eth_tss_queues == size &&
           s.eth_rss_custom && s.eth_tss_custom && s.eth_rss && s.eth_tss && s.eth_rx_workers == size &&
           s.eth_rx_prepare_mode == 2 && s.eth_ipv6 && s.eth_lro && s.eth_lro_general && s.eth_lro_software &&
           !s.eth_lro_experimental && s.eth_lro_flow.empty() && !s.eth_lro_test_fault_once && !s.lro_withdraw_failed &&
           !s.network.lro_raw_faulted() && s.network.lro_delivery_available() && !s.network.lro_offload_faulted();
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
    // Which check refused, counted from the top of this function (100: the
    // live status), for RealMLX5EthernetActivationStep.
    auto fail = [&](uint32_t step) {
        s.activation_step = step;
        setProperty("RealMLX5EthernetActivationStep", step, 32);
        return kIOReturnUnsupported;
    };
    s.activation_step = 0;
    // disable() advances the UP watermark before closing data_path. It
    // does not clear the attachment or the publisher's managed admin bit.
    // Only that exact loss of admission can be a cancellation. Still check
    // the full engine, capabilities and provider before classifying it.
    auto superseded = [&]() {
        return s.eth_system_owned && s.system_activation_busy && s.system_controller && s.network.attached_admin_up() &&
               !s.network.data_path() && s.system_controller->adminState() != s.system_last_intent &&
               !s.system_controller->callbacksClosed() && !s.mtu_gate.closed();
    };
    if (!s.network.rx_prepare_admitted() && !superseded()) return fail(1);
    if (!profile_exact(s)) return fail(2);
    if (s.eth_queues.mode != cx5_native::Hca::EthernetQueues::Mode::ip || !s.eth_queues.live) return fail(3);
    if (!s.eth_queues.eq_live[0] || !s.eth_queues.eq_live[1]) return fail(4);
    if (s.hca.transport.quarantined || !s.hca.transport.ready()) return fail(5);
    if (!interrupt_ || !interrupt2_ || !interrupt_mode_ || !arm_ready(s) || !s.hca.ethernet_uar_partitioned())
        return fail(6);
    if (s.eth_system_owned && s.network.multicast_dirty() && !s.network.multicast_reconcile()) return fail(7);
    if (!s.network.multicast_reconciled()) return fail(8);
    if (!__atomic_load_n(&tx_kick_armed_, __ATOMIC_ACQUIRE)) return fail(9);
    if (!s.eth_steering.owned || !s.eth_steering.live) return fail(10);
    if ((!s.network.data_path() && !superseded()) || !s.network.lro_advertised() || s.network.lro_offload_faulted())
        return fail(11);
    if (!s.eth_queues.rss || !s.eth_queues.tss || s.eth_queues.rx_count != s.eth_profile_size ||
        s.eth_queues.tx_count != s.eth_profile_size || s.eth_queues.rx_workers != s.eth_profile_size ||
        s.rx_worker_count != s.eth_profile_size)
        return fail(12);
    if (s.eth_rx_prepare_mode != 2 || !s.eth_ipv6) return fail(13);
    if (!profile_mtu_matches(s, true) ||
        (s.eth_system_owned ? !s.network.managedActiveMask(0, 0, s.hca.ethernet_mtu)
                            : (s.network.actual_offloads() & profile_offload_mask) != profile_offload_mask))
        return fail(14);
    bool active = false, gid_live = false;
    const IOReturn status = profile_live_status(s, active, gid_live);
    if (status != kIOReturnSuccess) {
        s.activation_step = 100;
        setProperty("RealMLX5EthernetActivationStep", s.activation_step, 32);
        return status;
    }
    if (!active || !gid_live) return fail(15);
    if (superseded()) {
        s.system_activation_cancelled = true;
        return kIOReturnAborted;
    }
    setProperty("RealMLX5EthernetActivationStep", uint32_t(0), 32);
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
    if (!tx_ok || tx_fault || tx_count != s.eth_profile_size) return false;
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
    if (!s.eth_queues.rss || !s.eth_queues.tss || s.eth_queues.rx_count != s.eth_profile_size ||
        s.eth_queues.tx_count != s.eth_profile_size || s.eth_queues.rx_workers != s.eth_profile_size ||
        s.rx_worker_active_sample != s.eth_profile_size || s.rx_prepare_sample.mode != 2 || !s.eth_ipv6)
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
void RealMLX5CX5Native::at_start_call(void *context, void *arg) {
    auto *self = static_cast<RealMLX5CX5Native *>(context);
    // start() has to have returned, and its registration settled.
    for (unsigned i = 0; i < 100 && (i < 5 || __atomic_load_n(&self->starting_, __ATOMIC_ACQUIRE)); ++i)
        IOSleep(100);
    const char *result = "driver gone before they were made";
    if (!self->isInactive() && !__atomic_load_n(&self->starting_, __ATOMIC_ACQUIRE)) {
        result = "refused";
        if (auto *dictionary = OSDictionary::withCapacity(1)) {
            if (auto *number = OSNumber::withNumber(self->at_start_command_, 64)) {
                dictionary->setObject("RealMLX5SriovCommand", number);
                number->release();
                // What was made, or why not, is in RealMLX5SriovStatus as
                // after the command.
                if (self->apply_settings(dictionary) == kIOReturnSuccess) result = "made";
            }
            dictionary->release();
        }
    }
    self->setProperty("RealMLX5SriovAtStartResult", result);
    IOLog("realmlx5 native: virtual functions at start: %s\n", result);
    self->release();
    (void)thread_call_free(static_cast<thread_call_t>(arg));
}
void RealMLX5CX5Native::auto_recover_call(void *context, void *arg) {
    auto *self = static_cast<RealMLX5CX5Native *>(context);
    (void)self->recover_port(true);
    self->auto_pending_ = false;
    self->release();
    (void)thread_call_free(static_cast<thread_call_t>(arg));
}
void RealMLX5CX5Native::remove_virtual_functions(const char *why) {
#if REALMLX5_SRIOV
    // Their drivers, or whoever was given them, lose the device the way an
    // unplugged one goes, and the card's switch stops forwarding to them,
    // while this function can still tell the card so. They are not made
    // again afterwards: that is `realmlx5 sriov create` once more. Not
    // tried on a card: neither a sleep nor an unplug with any made.
    if (!state_ || !state_->hca.transport.vf_made_) return;
    auto *offset = OSDynamicCast(OSNumber, getProperty("RealMLX5SriovCapabilityOffset"));
    char text[1280] = "";
    IOLog("realmlx5 native: removing %u virtual functions: %s\n", state_->hca.transport.vf_made_, why);
    const int commands = state_->verbs.commands_enter(true);
    state_->hca.transport.vf_remove(offset ? offset->unsigned32BitValue() : 0, text, sizeof(text));
    if (commands > 0) state_->verbs.commands_leave();
    setProperty("RealMLX5SriovStatus", text);
    setProperty("RealMLX5SriovVfsMade", state_->hca.transport.vf_made_, 32);
#else
    (void)why;
#endif
}
IOReturn RealMLX5CX5Native::recover_port(bool automatic) {
    if (!control_) return kIOReturnNotReady;
    auto *nub = getProvider();
    IOLockLock(control_);
    // A driver that has been told to go does not reset its function and ask
    // for it to be matched again: that starts a second driver on a device
    // someone is taking away.
    if (!state_ || !nub || stopping_ || tearing_down_ || recovering_ || retained_ || isInactive() ||
        nub->isInactive()) {
        IOLockUnlock(control_);
        return kIOReturnBusy;
    }
    auto &s = *state_;
    if (automatic && (!s.hca.transport.quarantined || nub_number(nub, "RealMLX5AutoRecoveries") >= 3)) {
        IOLockUnlock(control_);
        return kIOReturnNotPermitted;
    }
    recovering_ = true;
    // A reset of this function takes its virtual functions with it.
    remove_virtual_functions("port reset");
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
    s.hca.ethernet_pools_trim();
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
    return apply_settings(properties);
}
IOReturn RealMLX5CX5Native::apply_settings(OSObject *properties) {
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
    // The send path's settings (docs/ethernet-queue-scaling.md, "Send
    // service"). The first two are taken when the Ethernet engine next
    // starts (the interface down and up); the wait applies at once.
    if (dictionary->getCount() == 1) {
        static const char *const send_keys[] = {"RealMLX5EthTxDirect", "RealMLX5EthTxWorkers",
                                                "RealMLX5EthTxWaitMicroseconds"};
        for (unsigned i = 0; i < 3; ++i) {
            OSObject *value = dictionary->getObject(send_keys[i]);
            if (!value) continue;
            auto *number = OSDynamicCast(OSNumber, value);
            const uint64_t raw = number                     ? number->unsigned64BitValue()
                                 : value == kOSBooleanTrue  ? 1
                                 : value == kOSBooleanFalse ? 0
                                                            : ~0ull;
            const uint64_t limit = i == 0   ? 1
                                   : i == 1 ? State::tx_workers_max
                                            : cx5_native::AppleProvider::ethernet_tx_wait_max;
            if (raw > limit) {
                IOLockUnlock(control_);
                return kIOReturnBadArgument;
            }
            if (i < 2) s.profile_rebuild = true;
            if (i == 0) {
                s.verbs.ethernet_tx_lanes_request(raw != 0);
                s.hca.ethernet_channel_tx = s.eth_channels && raw != 0;
            } else if (i == 1)
                s.tx_worker_wanted = unsigned(raw);
            else
                s.verbs.ethernet_tx_wait_set(uint32_t(raw));
            setProperty(send_keys[i], raw, 32);
            IOLockUnlock(control_);
            return kIOReturnSuccess;
        }
    }
    {
        static const char *const allowed[] = {
            "RealMLX5MaxReadRequestBytes", "RealMLX5RelaxedOrdering", "RealMLX5AckRequestEveryPacket",
            "RealMLX5EthLroHardware", "RealMLX5EthRxTicketRounds", "RealMLX5EthProfileQueues",
            "RealMLX5EthRxWakePending", "RealMLX5EthTxHandoff", "RealMLX5EthTxSingleCopy", "RealMLX5EthRxOwnInput",
            "RealMLX5EthTxFullQuiet", "RealMLX5EthTxFlowSpread", "RealMLX5EthTxSlotReuse", "RealMLX5EthTxNoCopy",
            "RealMLX5EthTxNoCopyMapMegabytes",
#if REALMLX5_DEBUG
            // Test settings and the raw command: a debug build's only.
            "RealMLX5EthTxNoCopyPieces", "RealMLX5EthTxNoCopySingleMin", "RealMLX5SriovProbeTest", "RealMLX5SriovRaw",
#endif
            "RealMLX5SriovCommand", "RealMLX5EthTxPollMicroseconds", "RealMLX5EthChannelSpare0",
            "RealMLX5EthRxOutOfBufferRead", "RealMLX5EthChannels", "RealMLX5EthRxLoanMinBytes",
            "RealMLX5EthRxLoanPieceBytes", "RealMLX5EthCqeCompression", "RealMLX5KernelBlueFlameBytes",
            "RealMLX5EthRxCqPeriodMicroseconds", "RealMLX5EthRxCqCount", "RealMLX5EthTxCqPeriodMicroseconds",
            "RealMLX5EthTxCqCount"};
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
        } else if (!strcmp(key, "RealMLX5EthRxTicketRounds") || !strcmp(key, "RealMLX5EthProfileQueues") ||
                   !strcmp(key, "RealMLX5EthRxWakePending") || !strcmp(key, "RealMLX5EthTxHandoff") ||
                   !strcmp(key, "RealMLX5EthTxSingleCopy") || !strcmp(key, "RealMLX5EthRxOwnInput") ||
                   !strcmp(key, "RealMLX5EthTxFullQuiet") || !strcmp(key, "RealMLX5EthTxFlowSpread") ||
                   !strcmp(key, "RealMLX5EthTxSlotReuse") || !strcmp(key, "RealMLX5EthTxNoCopy") ||
                   !strcmp(key, "RealMLX5EthTxNoCopyMapMegabytes") || !strcmp(key, "RealMLX5EthTxPollMicroseconds") ||
                   !strcmp(key, "RealMLX5EthTxNoCopyPieces") || !strcmp(key, "RealMLX5EthTxNoCopySingleMin") ||
                   !strcmp(key, "RealMLX5SriovProbeTest") || !strcmp(key, "RealMLX5SriovCommand") ||
                   !strcmp(key, "RealMLX5EthChannelSpare0") || !strcmp(key, "RealMLX5EthRxOutOfBufferRead") ||
                   !strcmp(key, "RealMLX5EthChannels") || !strcmp(key, "RealMLX5EthRxLoanMinBytes") ||
                   !strcmp(key, "RealMLX5EthRxLoanPieceBytes") || !strcmp(key, "RealMLX5EthRxCqPeriodMicroseconds") ||
                   !strcmp(key, "RealMLX5EthRxCqCount") || !strcmp(key, "RealMLX5EthTxCqPeriodMicroseconds") ||
                   !strcmp(key, "RealMLX5EthTxCqCount") || !strcmp(key, "RealMLX5KernelBlueFlameBytes")) {
            // The range is checked where each is taken, below.
            if (!OSDynamicCast(OSNumber, value)) {
                IOLockUnlock(control_);
                return kIOReturnBadArgument;
            }
#if REALMLX5_DEBUG
        } else if (!strcmp(key, "RealMLX5SriovRaw")) {
            auto *data = OSDynamicCast(OSData, value);
            if (!data || data->getLength() < 20 || data->getLength() > 1028 || (data->getLength() & 3)) {
                IOLockUnlock(control_);
                return kIOReturnBadArgument;
            }
#endif
        } else if (!strcmp(key, "RealMLX5EthCqeCompression")) {
            auto *number = OSDynamicCast(OSNumber, value);
            if (!number || !cx5::ethernet_cqe_request_valid(number->unsigned64BitValue())) {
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
    // Completion compression on the receive CQs of the software-merge
    // queues: 0 none, 1 the layout the card prefers, 2 the basic layout.
    // Read when those queues are next created (the interface down and up);
    // the running CQs keep the layout they were made with, as Linux, which
    // rebuilds its channels for this, leaves no CQ to be changed in place.
    // Receive interrupt moderation, taken when the queues are next made.
    // The same two for the send completion queues.
    for (unsigned which = 0; which < 4; ++which) {
        static const char *const names[4] = {"RealMLX5EthRxCqPeriodMicroseconds", "RealMLX5EthRxCqCount",
                                             "RealMLX5EthTxCqPeriodMicroseconds", "RealMLX5EthTxCqCount"};
        const char *name = names[which];
        auto *value = OSDynamicCast(OSNumber, dictionary->getObject(name));
        if (!value) continue;
        const uint32_t v = value->unsigned32BitValue();
        if (v > ((which & 1) ? 0xffffu : 0xfffu)) {
            IOLockUnlock(control_);
            return kIOReturnBadArgument;
        }
        uint16_t &field = which == 0   ? s.hca.ethernet_rx_cq_period
                          : which == 1 ? s.hca.ethernet_rx_cq_count
                          : which == 2 ? s.hca.ethernet_tx_cq_period
                                       : s.hca.ethernet_tx_cq_count;
        s.profile_rebuild = s.profile_rebuild || field != v;
        field = uint16_t(v);
        setProperty(name, v, 32);
        handled = true;
    }
    if (auto *value = OSDynamicCast(OSNumber, dictionary->getObject("RealMLX5EthCqeCompression"))) {
        s.profile_rebuild = s.profile_rebuild || s.hca.ethernet_cqe_request != value->unsigned8BitValue();
        s.hca.ethernet_cqe_request = value->unsigned8BitValue();
        setProperty("RealMLX5EthCqeCompression", s.hca.ethernet_cqe_request, 32);
        handled = true;
    }
    // How many receive queues, send queues and receive workers the
    // performance profile has: 8 or 16. Taken at the profile's next start
    // (the interface down and up); the running queues are left as they are.
    // The form of the kernel's own BlueFlame write: 64 or 128 bytes, or 0 to
    // choose by the processor again at the next write.
    if (auto *value = OSDynamicCast(OSNumber, dictionary->getObject("RealMLX5KernelBlueFlameBytes"))) {
        const uint32_t bytes = value->unsigned32BitValue();
        if (bytes != 0 && bytes != 64 && bytes != 128) {
            IOLockUnlock(control_);
            return kIOReturnBadArgument;
        }
        setProperty("RealMLX5KernelBlueFlameBytes", s.hca.transport.blueflame_block(bytes), 32);
        handled = true;
    }
    // Asks the card how many packets it dropped on the receive queues for
    // want of a posted buffer and publishes the answer.
    if (dictionary->getObject("RealMLX5EthRxOutOfBufferRead")) {
        uint32_t dropped = 0;
        if (!s.verbs.ethernet_out_of_buffer(s.eth_queues, dropped)) {
            IOLockUnlock(control_);
            return kIOReturnUnsupported;
        }
        setProperty("RealMLX5EthRxOutOfBuffer", dropped, 32);
        handled = true;
    }
    if (auto *value = OSDynamicCast(OSNumber, dictionary->getObject("RealMLX5EthRxTicketRounds"))) {
        const uint32_t rounds = value->unsigned32BitValue();
        if (rounds < 1 || rounds > 64) {
            IOLockUnlock(control_);
            return kIOReturnBadArgument;
        }
        s.rx_ticket_rounds = rounds;
        setProperty("RealMLX5EthRxTicketRounds", rounds, 32);
        handled = true;
    }
    // Frames of at least this size go to the stack in their receive buffer
    // (channels only). The buffers are put under the rings at the next up;
    // 0 stops lending at once.
    if (auto *value = OSDynamicCast(OSNumber, dictionary->getObject("RealMLX5EthRxLoanMinBytes"))) {
        const uint32_t bytes = value->unsigned32BitValue();
        if (bytes > cx5::ethernet_rx_frame_limit) {
            IOLockUnlock(control_);
            return kIOReturnBadArgument;
        }
        if (bytes && !s.rx_loan_min) s.profile_rebuild = true;
        s.rx_loan_min = bytes;
        setProperty("RealMLX5EthRxLoanMinBytes", bytes, 32);
        handled = true;
    }
    if (auto *value = OSDynamicCast(OSNumber, dictionary->getObject("RealMLX5EthRxLoanPieceBytes"))) {
        const uint32_t bytes = value->unsigned32BitValue();
        if (bytes < cx5_native::RxLoanPool::piece_bytes_min || bytes > cx5_native::RxLoanPool::piece_bytes_default) {
            IOLockUnlock(control_);
            return kIOReturnBadArgument;
        }
        s.rx_loan_piece = bytes;
        setProperty("RealMLX5EthRxLoanPieceBytes", bytes, 32);
        handled = true;
    }
    // With channels: keep TCP and UDP off worker 0's queues, so the workloop
    // carries none of it. Taken when the queues are next made.
    if (auto *value = OSDynamicCast(OSNumber, dictionary->getObject("RealMLX5EthChannelSpare0"))) {
        const uint32_t on = value->unsigned32BitValue();
        if (on > 1) {
            IOLockUnlock(control_);
            return kIOReturnBadArgument;
        }
        if (s.hca.ethernet_spare0 != (on != 0)) s.profile_rebuild = true;
        s.hca.ethernet_spare0 = on != 0;
        setProperty("RealMLX5EthChannelSpare0", on, 32);
        handled = true;
    }
    // Receive channels, taken when the queues are next made (a down and up).
    if (auto *value = OSDynamicCast(OSNumber, dictionary->getObject("RealMLX5EthChannels"))) {
        const uint32_t on = value->unsigned32BitValue();
        if (on > 1) {
            IOLockUnlock(control_);
            return kIOReturnBadArgument;
        }
        if (s.eth_channels != (on != 0)) s.profile_rebuild = true;
        s.eth_channels = on != 0;
        s.hca.ethernet_channel_vectors = on ? channel_vectors_ : 0;
        s.hca.ethernet_channel_tx = on && s.verbs.ethernet_tx_lanes_requested();
        setProperty("RealMLX5EthChannels", on, 32);
        handled = true;
    }
    // Takes effect at once.
    if (auto *value = OSDynamicCast(OSNumber, dictionary->getObject("RealMLX5EthTxPollMicroseconds"))) {
        const uint32_t us = value->unsigned32BitValue();
        if (us > cx5_native::AppleProvider::ethernet_tx_wait_max) {
            IOLockUnlock(control_);
            return kIOReturnBadArgument;
        }
        s.verbs.ethernet_tx_poll_set(us);
        setProperty("RealMLX5EthTxPollMicroseconds", us, 32);
        handled = true;
    }
    // The most pieces a send carries, and the least payload of a
    // single-segment frame sent by its pieces (0: none is). Both hold for
    // every interface of the driver, at once.
    if (auto *value = OSDynamicCast(OSNumber, dictionary->getObject("RealMLX5EthTxNoCopyPieces"))) {
        const uint32_t pieces = value->unsigned32BitValue();
        if (!pieces || pieces > cx5::ethernet_gather_pieces) {
            IOLockUnlock(control_);
            return kIOReturnBadArgument;
        }
        __atomic_store_n(&cx5::ethernet_gather_pieces_now, pieces, __ATOMIC_RELAXED);
        setProperty("RealMLX5EthTxNoCopyPieces", pieces, 32);
        handled = true;
    }
    if (auto *value = OSDynamicCast(OSNumber, dictionary->getObject("RealMLX5EthTxNoCopySingleMin"))) {
        const uint32_t bytes = value->unsigned32BitValue();
        if (bytes > cx5::ethernet_frame_limit) {
            IOLockUnlock(control_);
            return kIOReturnBadArgument;
        }
        __atomic_store_n(&cx5::ethernet_gather_single_now, bytes, __ATOMIC_RELAXED);
        setProperty("RealMLX5EthTxNoCopySingleMin", bytes, 32);
        handled = true;
    }
#if REALMLX5_SRIOV
#if REALMLX5_DEBUG
    if (auto *raw = OSDynamicCast(OSData, dictionary->getObject("RealMLX5SriovRaw"))) {
        // DIAGNOSTIC (local/diagnostic-commits.md), to be removed: one
        // command to the card as this function, from root, for finding out
        // what the switch's scheduler wants. Four bytes of how long a reply
        // to ask for, then the command; the reply is left in
        // RealMLX5SriovRawReply.
        auto &transport = state_->hca.transport;
        const auto *given = static_cast<const uint8_t *>(raw->getBytesNoCopy());
        const size_t bytes = raw->getLength() - 4;
        const size_t reply = size_t(given[0]) << 8 | given[1];
        auto *in = static_cast<uint8_t *>(IOMallocData(2048));
        bool done = false;
        if (in && reply >= 16 && reply <= 1024 && !(reply & 3) && !transport.quarantined) {
            uint8_t *out = in + 1024;
            memset(in, 0, 2048);
            memcpy(in, given + 4, bytes);
            const int commands = state_->verbs.commands_enter(true);
            done = transport.execute(in, bytes, out, reply);
            if (commands > 0) state_->verbs.commands_leave();
            transport.enabled = true;
            setProperty("RealMLX5SriovRawReply", out, unsigned(reply));
            setProperty("RealMLX5SriovRawDone", done);
        }
        if (in) IOFreeData(in, 2048);
        if (!done) {
            IOLockUnlock(control_);
            return kIOReturnError;
        }
        handled = true;
    }
#endif
    if (auto *value = OSDynamicCast(OSNumber, dictionary->getObject("RealMLX5SriovCommand"))) {
        // `realmlx5 sriov`: virtual functions made and removed on this
        // physical function, and one's address or port state changed. What
        // happened is left in RealMLX5SriovStatus; refused, nothing changed.
        const uint64_t command = value->unsigned64BitValue();
        const unsigned operation = realmlx5_sriov_command_operation(command),
                       number = realmlx5_sriov_command_number(command);
        const uint64_t given = realmlx5_sriov_command_given(command);
        auto *pci = OSDynamicCast(IOPCIDevice, getProvider());
        auto *offset = OSDynamicCast(OSNumber, getProperty("RealMLX5SriovCapabilityOffset"));
        const uint32_t at = offset ? offset->unsigned32BitValue() : 0;
        auto &transport = state_->hca.transport;
        char text[1280] = "";
        bool done = false;
        // Every one of these commands the card, through the slot the verbs
        // commands use: under their lock, taken after this one as the MTU
        // change takes it.
        const int commands = state_->verbs.commands_enter(true);
        if (!pci || pci->isInactive() || !at || pci->getFunctionNumber()) {
            snprintf(text, sizeof(text), "virtual functions are made on the card's first port");
        } else if (operation == REALMLX5_SRIOV_CREATE) {
            if (number < 1 || number > REALMLX5_SRIOV_MAX_VFS) {
                snprintf(text, sizeof(text), "count %u: one to %u", number, REALMLX5_SRIOV_MAX_VFS);
            } else {
                // What each may ask of the port's pool of vectors: what
                // the setting says when that many are left after this
                // card's physical functions and the bridges, fewer (two at
                // least) when they are not.
                auto number_of = [&](const char *name, uint32_t otherwise) {
                    auto *found = OSDynamicCast(OSNumber, getProperty(name));
                    return found ? found->unsigned32BitValue() : otherwise;
                };
                // Bits 16 to 23 of what the command gives: one more than
                // the count asked for with it (1: none at all), 0 for the
                // setting's.
                const uint32_t with = uint32_t(given >> 16) & 0xff;
                transport.vf_vectors_each_ =
                    with == 1 ? 0xff
                              : cx5::sriov_vf_vectors(number_of("RealMLX5SriovVectorPool", 0),
                                                      number_of("RealMLX5SriovVectorsAsked", 3) *
                                                          ((pci->configRead8(0x0e) & 0x80) ? 2 : 1),
                                                      number, with ? with - 1 : number_of("RealMLX5SriovVfVectors", 3));
                transport.vf_make(at, number, uint32_t(given) & 0xfff, false, state_->hca.mac, text, sizeof(text));
                // Made: every device exists and the switch forwards to them.
                done =
                    transport.vf_made_ == number && transport.vf_devices_[number - 1].nub && transport.vf_table_made_;
            }
        } else if (operation == REALMLX5_SRIOV_REMOVE) {
            transport.vf_remove(at, text, sizeof(text));
            done = !transport.vf_made_;
        } else if (operation == REALMLX5_SRIOV_MAC) {
            uint8_t mac[6];
            for (unsigned i = 0; i < 6; ++i)
                mac[i] = uint8_t(given >> (40 - 8 * i));
            done = realmlx5_sriov_mac_usable(given) && transport.vf_set_mac(number, mac);
            snprintf(text, sizeof(text), "virtual function %u address %s", number, done ? "set" : "refused");
        } else if (operation == REALMLX5_SRIOV_LINK) {
            done = transport.vf_set_link(number, unsigned(given));
            snprintf(text, sizeof(text), "virtual function %u port state %s", number, done ? "set" : "refused");
        } else if (operation == REALMLX5_SRIOV_RATE) {
            // Only where the card says its switch has a scheduler, as this
            // function reads it: a process is not shown these.
            const uint32_t most = uint32_t(given), share = uint32_t(given >> 32) & 0xffff;
            realmlx5_sriov_qos qos{};
            if (auto *page = static_cast<uint8_t *>(IOMallocData(4096))) {
                if (state_->hca.capability_page(REALMLX5_CAP_QOS, page)) realmlx5_sriov_qos_decode(page, 4096, &qos);
                IOFreeData(page, 4096);
            }
            if (!qos.esw_scheduling || (most && !qos.esw_rate_limit) || (share && !qos.esw_bw_share))
                snprintf(text, sizeof(text),
                         "the card's switch offers no such limit (scheduler %u, a ceiling %u, a share %u)",
                         qos.esw_scheduling, qos.esw_rate_limit, qos.esw_bw_share);
            else if (share > qos.max_share)
                snprintf(text, sizeof(text), "share %u: at most %u", share, qos.max_share);
            else {
                done = number < transport.vf_made_ && transport.vf_set_rate(number, most, share);
                if (done)
                    snprintf(text, sizeof(text), "virtual function %u: at most %u Mbit/s sent, share %u", number, most,
                             share);
                else
                    snprintf(text, sizeof(text), "virtual function %u: rate refused (status %u syndrome %08x)", number,
                             transport.vf_policy_status_, transport.vf_policy_syndrome_);
            }
        } else if (operation == REALMLX5_SRIOV_VLAN || operation == REALMLX5_SRIOV_SPOOF) {
            // One of the two changes and the other stays as it is.
            const bool vlan_asked = operation == REALMLX5_SRIOV_VLAN;
            const unsigned index = number < 6 ? number : 0;
            const uint16_t vlan = vlan_asked ? uint16_t(given & 0xfff) : transport.vf_vlans_[index];
            const unsigned priority = vlan_asked ? unsigned(given >> 12) & 7 : transport.vf_vlan_priorities_[index];
            const bool check = vlan_asked ? transport.vf_spoof_checks_[index] : (given & 1) != 0;
            done = number < transport.vf_made_ && transport.vf_set_policy(number, vlan, priority, check);
            if (done)
                snprintf(text, sizeof(text), "virtual function %u: VLAN %u priority %u, address check %s", number, vlan,
                         vlan ? priority : 0, check ? "on" : "off");
            else
                snprintf(text, sizeof(text),
                         "virtual function %u: refused at step %u (status %u syndrome %08x); no VLAN and no check",
                         number, transport.vf_policy_stage_, transport.vf_policy_status_,
                         transport.vf_policy_syndrome_);
        } else {
            snprintf(text, sizeof(text), "unknown operation %u", operation);
        }
        if (commands > 0) state_->verbs.commands_leave();
        setProperty("RealMLX5SriovStatus", text);
        setProperty("RealMLX5SriovVfsMade", transport.vf_made_, 32);
        if (!done) {
            IOLockUnlock(control_);
            return kIOReturnError;
        }
        handled = true;
    }
#if REALMLX5_DEBUG
    if (auto *value = OSDynamicCast(OSNumber, dictionary->getObject("RealMLX5SriovProbeTest"))) {
        // A TEST, not the feature: does a virtual function answer through
        // this Mac's PCI path, and does macOS make a device for it? It
        // writes this function's own SR-IOV capability only, and no
        // firmware command: 1 turns one virtual function on (not its
        // memory space) and reads its configuration header by address,
        // 2 asks macOS to scan the bus again, 0 turns it off. 3 is 1 with
        // six of them and the card told that function numbers are eight
        // bits wide (ARI), which puts them at functions 2 to 7 of device 0,
        // the only device a bridge without ARI forwarding passes; 4 tries
        // that forwarding in the bridge above and puts it back. 6 to 8
        // need a build with REALMLX5_SRIOV: 6 checks the private PCI
        // record's layout on this machine, writing nothing; 7 makes a
        // record for one virtual function, links it, and asks for a scan
        // (seen on 26C62: macOS then makes a device for it, with a
        // mapper); 8 is 7 and then the virtual function's first firmware
        // command with its queue mapped through that device's mapper. What
        // it found is left in the RealMLX5SriovTest properties. For 7 and
        // 8 the second byte of the value is how many virtual functions (0
        // is one, at most six) and the bits above it two for each one's
        // owner name; the devices stay until 9 takes them away again or a
        // restart.
        const uint32_t whole = value->unsigned32BitValue();
        const uint32_t step = whole & 0xff;
        auto *pci = OSDynamicCast(IOPCIDevice, getProvider());
        const uint32_t at = [&]() -> uint32_t {
            auto *number = OSDynamicCast(OSNumber, getProperty("RealMLX5SriovCapabilityOffset"));
            return number ? number->unsigned32BitValue() : 0;
        }();
        if (step >= 10 && step <= 12 && pci && !pci->isInactive()) {
            // TEST: this function's own MSI-X state, on a physical or a
            // virtual function. 10 reads the command and control words and
            // the table's first four entries (address, data, mask) through
            // this driver's mapping of the memory the table is in. 11
            // writes one word of the table: entry in bits 8 to 11, word in
            // bits 12 and 13, the word in the value's upper half. 12 writes
            // the control word from bits 16 to 31.
            auto &transport = state_->hca.transport;
            UInt8 msix = 0;
            pci->findPCICapability(0x11, &msix);
            const uint32_t place = msix ? pci->configRead32(msix + 4) : 7;
            char text[512] = "no MSI-X table in the first memory range";
            if (msix && !(place & 7)) {
                if (step == 11)
                    (void)transport.write32((place & ~7u) + ((whole >> 8) & 0xf) * 16 + ((whole >> 12) & 3) * 4,
                                            OSSwapInt32(uint32_t(value->unsigned64BitValue() >> 32)));
                if (step == 12) pci->configWrite16(msix + 2, uint16_t(whole >> 16));
                int used = snprintf(text, sizeof(text), "command %#x control %#x table at %#x:", pci->configRead16(4),
                                    pci->configRead16(msix + 2), place);
                for (unsigned word = 0; word < 16 && used > 0 && size_t(used) < sizeof(text); ++word)
                    used += snprintf(text + used, sizeof(text) - size_t(used), "%s%x", word % 4 ? " " : " | ",
                                     OSSwapInt32(transport.read32((place & ~7u) + word * 4)));
            }
            setProperty("RealMLX5SriovMsixState", text);
            IOLockUnlock(control_);
            return kIOReturnSuccess;
        }
        if (step > 9 || !pci || pci->isInactive()) {
            IOLockUnlock(control_);
            return kIOReturnBadArgument;
        }
        if (!at) {
            setProperty("RealMLX5SriovTestStatus", "no SR-IOV capability on this function");
        } else if (step == 0) {
            const uint16_t control = pci->extendedConfigRead16(at + 0x08);
            pci->extendedConfigWrite16(
                at + 0x08, control & ~uint16_t(REALMLX5_SRIOV_PCI_VF_ENABLE | REALMLX5_SRIOV_PCI_VF_MEMORY));
            IOSleep(100);
            pci->extendedConfigWrite16(at + 0x10, 0);
            const uint16_t off = pci->extendedConfigRead16(at + 0x08);
            pci->extendedConfigWrite16(at + 0x08, off & ~uint16_t(REALMLX5_SRIOV_PCI_ARI_HIERARCHY));
            setProperty("RealMLX5SriovTestControl", pci->extendedConfigRead16(at + 0x08), 16);
            setProperty("RealMLX5SriovTestStatus", "off");
        } else if (step >= 6 && step <= 9) {
#if REALMLX5_SRIOV
            char why[160];
            const bool ok = realmlx5_pci_private::layout_agrees(pci, why, sizeof(why));
            char text[1280];
            if (!ok || step == 6) {
                snprintf(text, sizeof(text), "layout %s: %s", ok ? "ok" : "mismatch", why);
                setProperty("RealMLX5SriovTestStatus", text);
            } else {
                const uint32_t count = (whole >> 8) & 0xff;
                // With no count in the value, the setting's (RealMLX5SriovVfs).
                unsigned vfs = 1;
                if (auto *setting = OSDynamicCast(OSNumber, getProperty("RealMLX5SriovVfs")))
                    vfs = setting->unsigned32BitValue() >= 1 && setting->unsigned32BitValue() <= 6
                              ? setting->unsigned32BitValue()
                              : 1;
                const int commands = state_->verbs.commands_enter(true);
                if (step == 9)
                    state_->hca.transport.vf_remove(at, text, sizeof(text));
                else
                    state_->hca.transport.vf_make(at, count ? count : vfs, whole >> 16, step == 8,
                                                  (whole & 0x10000000u) ? state_->hca.mac : nullptr, text,
                                                  sizeof(text));
                if (commands > 0) state_->verbs.commands_leave();
                setProperty("RealMLX5SriovTestStatus", text);
                // As the card holds it now, not as it was at start.
                setProperty("RealMLX5SriovTestControl", pci->extendedConfigRead16(at + 0x08), 16);
                setProperty("RealMLX5SriovTestNumVfs", pci->extendedConfigRead16(at + 0x10), 16);
            }
#else
            setProperty("RealMLX5SriovTestStatus", "build without REALMLX5_SRIOV");
#endif
        } else if (step == 5) {
            // One virtual function brought up to its first command.
            auto *probe = IONew(cx5_native::Transport::VfProbe, 1);
            if (probe) {
                state_->hca.transport.vf_probe(at, *probe);
                if (OSData *data = OSData::withBytes(probe, sizeof(*probe))) {
                    setProperty("RealMLX5SriovTestProbe", data);
                    data->release();
                }
                char text[768];
                snprintf(text, sizeof(text),
                         "stage %u; firmware enable %u/%#x; window %#llx-%#llx own %#llx (cpu %#llx) other %#llx; "
                         "VF BAR %#llx bytes at %#llx; memory windows bridge %08x parent %08x set %08x; control %#x VF "
                         "command %#x; header %08x %08x %08x %08x %08x; "
                         "queue %#llx read %08x %08x starting %08x; completed %u polls %u delivery %u status %u "
                         "syndrome %#x",
                         probe->stage, probe->enable_status, probe->enable_syndrome, probe->window_base,
                         probe->window_limit, probe->own_bar, probe->own_physical, probe->other_bar,
                         probe->vf_bar_bytes, probe->vf_bar, probe->bridge_memory, probe->parent_memory,
                         probe->bridge_memory_set, probe->control, probe->vf_command, probe->segment[0],
                         probe->segment[1], probe->segment[2], probe->segment[3], probe->segment[4], probe->queue_dma,
                         probe->queue_read[0], probe->queue_read[1], probe->starting, probe->completed, probe->polls,
                         probe->delivery, probe->status, probe->syndrome);
                setProperty("RealMLX5SriovTestStatus", text);
                IODelete(probe, cx5_native::Transport::VfProbe, 1);
            }
        } else if (step == 4) {
            IOService *above = pci->getProvider();
            auto *bridge = OSDynamicCast(IOPCIDevice, above ? above->getProvider() : nullptr);
            UInt8 express = 0;
            if (!bridge || !bridge->findPCICapability(0x10, &express) || express < 0x40) {
                setProperty("RealMLX5SriovTestStatus", "no bridge device above");
            } else {
                const uint16_t before = bridge->configRead16(express + 0x28);
                bridge->configWrite16(express + 0x28, before | 0x20);
                const uint16_t during = bridge->configRead16(express + 0x28);
                bridge->configWrite16(express + 0x28, before);
                setProperty("RealMLX5SriovTestBridgeControl2", uint32_t(before) << 16 | during, 32);
                setProperty("RealMLX5SriovTestStatus",
                            (during & 0x20) ? "bridge takes ARI forwarding" : "bridge refuses ARI forwarding");
            }
        } else if (step == 1 || step == 3) {
            const uint16_t total = pci->extendedConfigRead16(at + 0x0e);
            const uint16_t control = pci->extendedConfigRead16(at + 0x08);
            if (!total) {
                setProperty("RealMLX5SriovTestStatus", "TotalVFs is 0");
            } else if (control & REALMLX5_SRIOV_PCI_VF_ENABLE) {
                setProperty("RealMLX5SriovTestStatus", "virtual functions already enabled");
            } else {
                const uint16_t wide = step == 3 ? uint16_t(REALMLX5_SRIOV_PCI_ARI_HIERARCHY) : uint16_t(0);
                // The hierarchy bit first: it moves where they are.
                pci->extendedConfigWrite16(at + 0x08, control | wide);
                pci->extendedConfigWrite16(at + 0x10, step == 3 ? 6 : 1);
                pci->extendedConfigWrite16(at + 0x08, control | wide | REALMLX5_SRIOV_PCI_VF_ENABLE);
                IOSleep(150);
                const uint16_t offset = pci->extendedConfigRead16(at + 0x14);
                const uint16_t stride = pci->extendedConfigRead16(at + 0x16);
                const uint32_t own = uint32_t(pci->getBusNumber()) << 8 | uint32_t(pci->getDeviceNumber()) << 3 |
                                     pci->getFunctionNumber();
                const uint32_t vf = (own + offset) & 0xffff;
                IOPCIAddressSpace space{};
                space.s.busNum = uint8_t(vf >> 8);
                space.s.deviceNum = (vf >> 3) & 0x1f;
                space.s.functionNum = vf & 7;
                // The header words a scan and a driver would read.
                static const uint8_t words[] = {0x00, 0x04, 0x08, 0x0c, 0x10, 0x2c, 0x34, 0x3c};
                uint32_t header[sizeof(words)];
                for (unsigned i = 0; i < sizeof(words); ++i)
                    header[i] = pci->configRead32(space, words[i]);
                if (OSData *data = OSData::withBytes(header, sizeof(header))) {
                    setProperty("RealMLX5SriovTestVfHeader", data);
                    data->release();
                }
                // Vendor and device id, then class, of functions 1 to 7 of
                // this device, whatever is there.
                uint32_t others[14];
                for (unsigned f = 1; f < 8; ++f) {
                    IOPCIAddressSpace other{};
                    other.s.busNum = pci->getBusNumber();
                    other.s.deviceNum = pci->getDeviceNumber();
                    other.s.functionNum = f;
                    others[(f - 1) * 2] = pci->configRead32(other, 0x00);
                    others[(f - 1) * 2 + 1] = pci->configRead32(other, 0x08);
                }
                if (OSData *data = OSData::withBytes(others, sizeof(others))) {
                    setProperty("RealMLX5SriovTestFunctions", data);
                    data->release();
                }
                setProperty("RealMLX5SriovTestVfRoutingId", vf, 32);
                setProperty("RealMLX5SriovTestVfOffset", offset, 16);
                setProperty("RealMLX5SriovTestVfStride", stride, 16);
                setProperty("RealMLX5SriovTestVfDeviceId", pci->extendedConfigRead16(at + 0x1a), 16);
                setProperty("RealMLX5SriovTestControl", pci->extendedConfigRead16(at + 0x08), 16);
                setProperty("RealMLX5SriovTestNumVfs", pci->extendedConfigRead16(at + 0x10), 16);
                setProperty("RealMLX5SriovTestStatus", "one virtual function enabled");
            }
        } else {
            // The bridge this card is below, asked to look at its bus again.
            IOService *above = pci->getProvider();
            auto *bridge = OSDynamicCast(IOPCIDevice, above ? above->getProvider() : nullptr);
            if (!bridge) {
                setProperty("RealMLX5SriovTestStatus", "no bridge device above");
            } else {
                IOLockUnlock(control_);
                const IOReturn scan = bridge->kernelRequestProbe(kIOPCIProbeOptionNeedsScan | kIOPCIProbeOptionDone);
                IOLockLock(control_);
                setProperty("RealMLX5SriovTestScan", uint32_t(scan), 32);
                setProperty("RealMLX5SriovTestStatus", "scan asked for");
            }
        }
        handled = true;
    }
#endif // REALMLX5_DEBUG
#endif
    if (auto *value = OSDynamicCast(OSNumber, dictionary->getObject("RealMLX5EthTxNoCopyMapMegabytes"))) {
        // The most of the stack's memory kept mapped for the card, which
        // comes out of the window registered memory also needs. Lowered,
        // the mappings over it go as the sends using them finish; 0 maps
        // nothing, and every send is copied.
        const uint32_t megabytes = value->unsigned32BitValue();
        if (megabytes > 1024) {
            IOLockUnlock(control_);
            return kIOReturnBadArgument;
        }
        s.send_map_megabytes = megabytes;
        s.send_map.limit(uint32_t((uint64_t(megabytes) << 20) >> PAGE_SHIFT));
        if (s.send_map.live() > s.send_map.limit()) s.send_map.shed();
        setProperty("RealMLX5EthTxNoCopyMapMegabytes", megabytes, 32);
        handled = true;
    }
    if (auto *value = OSDynamicCast(OSNumber, dictionary->getObject("RealMLX5EthTxNoCopy"))) {
        const uint32_t on = value->unsigned32BitValue();
        if (on > 1) {
            IOLockUnlock(control_);
            return kIOReturnBadArgument;
        }
        s.verbs.ethernet_tx_no_copy(on != 0);
        setProperty("RealMLX5EthTxNoCopy", on, 32);
        handled = true;
    }
    if (auto *value = OSDynamicCast(OSNumber, dictionary->getObject("RealMLX5EthTxSlotReuse"))) {
        const uint32_t on = value->unsigned32BitValue();
        if (on > 1) {
            IOLockUnlock(control_);
            return kIOReturnBadArgument;
        }
        __atomic_store_n(&s.hca.ethernet_tx_slot_reuse, on != 0, __ATOMIC_RELAXED);
        setProperty("RealMLX5EthTxSlotReuse", on, 32);
        handled = true;
    }
    if (auto *value = OSDynamicCast(OSNumber, dictionary->getObject("RealMLX5EthTxFlowSpread"))) {
        const uint32_t on = value->unsigned32BitValue();
        if (on > 1) {
            IOLockUnlock(control_);
            return kIOReturnBadArgument;
        }
        s.verbs.ethernet_tx_flow_spread(on != 0);
        setProperty("RealMLX5EthTxFlowSpread", on, 32);
        handled = true;
    }
    if (auto *value = OSDynamicCast(OSNumber, dictionary->getObject("RealMLX5EthTxFullQuiet"))) {
        const uint32_t on = value->unsigned32BitValue();
        if (on > 1) {
            IOLockUnlock(control_);
            return kIOReturnBadArgument;
        }
        s.network.out_full_quiet(on != 0);
        setProperty("RealMLX5EthTxFullQuiet", on, 32);
        handled = true;
    }
    if (auto *value = OSDynamicCast(OSNumber, dictionary->getObject("RealMLX5EthRxOwnInput"))) {
        const uint32_t on = value->unsigned32BitValue();
        if (on > 1) {
            IOLockUnlock(control_);
            return kIOReturnBadArgument;
        }
        s.rx_own_input = on != 0;
        setProperty("RealMLX5EthRxOwnInput", on, 32);
        handled = true;
    }
    if (auto *value = OSDynamicCast(OSNumber, dictionary->getObject("RealMLX5EthTxSingleCopy"))) {
        const uint32_t on = value->unsigned32BitValue();
        if (on > 1) {
            IOLockUnlock(control_);
            return kIOReturnBadArgument;
        }
        s.verbs.ethernet_tx_single_copy(on != 0);
        setProperty("RealMLX5EthTxSingleCopy", on, 32);
        handled = true;
    }
    // Takes effect at once; without channels that own send queues it does
    // nothing.
    if (auto *value = OSDynamicCast(OSNumber, dictionary->getObject("RealMLX5EthTxHandoff"))) {
        const uint32_t on = value->unsigned32BitValue();
        if (on > 1) {
            IOLockUnlock(control_);
            return kIOReturnBadArgument;
        }
        s.tx_handoff = on != 0;
        setProperty("RealMLX5EthTxHandoff", on, 32);
        handled = true;
    }
    if (auto *value = OSDynamicCast(OSNumber, dictionary->getObject("RealMLX5EthRxWakePending"))) {
        const uint32_t on = value->unsigned32BitValue();
        if (on > 1) {
            IOLockUnlock(control_);
            return kIOReturnBadArgument;
        }
        s.rx_wake_pending = on != 0;
        setProperty("RealMLX5EthRxWakePending", on, 32);
        handled = true;
    }
    if (auto *value = OSDynamicCast(OSNumber, dictionary->getObject("RealMLX5EthProfileQueues"))) {
        const uint32_t size = value->unsigned32BitValue();
        if (!cx5_native::Hca::ethernet_profile_size(size)) {
            IOLockUnlock(control_);
            return kIOReturnBadArgument;
        }
        s.eth_profile_size_next = size;
        setProperty("RealMLX5EthProfileQueues", size, 32);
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
    // A kernel build that keeps the two segment-count functions elsewhere:
    // the profile runs as it is, joining nothing on receive.
    s.hca.ethernet_lro_no_merge = s.network.lro_passthrough();
    setProperty("RealMLX5EthLroMerge", !s.hca.ethernet_lro_no_merge);
    // The size asked for takes effect here, at a start, and nowhere else.
    const unsigned previous_size = s.eth_profile_size;
    s.eth_profile_size = s.eth_profile_size_next;
    s.eth_rss_queues = s.eth_profile_size;
    s.eth_tss_queues = s.eth_profile_size;
    s.eth_rss_custom = true;
    s.eth_tss_custom = true;
    s.eth_rss = true;
    s.eth_tss = true;
    s.eth_rx_workers = s.eth_profile_size;
    s.eth_rx_prepare_mode = 2;
    s.eth_ipv6 = true;
    s.eth_lro = true;
    s.eth_lro_general = true;
    s.eth_lro_software = true;
    s.eth_lro_experimental = false;
    s.eth_lro_flow = {};
    s.eth_lro_test_fault_once = false;
    if (!profile_exact(s)) {
        s.eth_profile_size = previous_size;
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
    setProperty("RealMLX5EthProfileQueuesActive", s.eth_profile_size, 32);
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
        s.verbs.ethernet_set_vectors(interrupt_ ? 0 : 0xff, one_vector_ ? 0 : interrupt2_ ? 1 : 0xff);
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
        // What was asked (0 none, 1 the device's layout, 2 basic), what the
        // card reports (bit 0 compression, bit 1 the enhanced layout) and
        // the layout these queues have (0 none, 1 basic, 2 enhanced).
        setProperty("RealMLX5EthCqeCompression", s.hca.ethernet_cqe_request, 32);
        setProperty("RealMLX5EthCqeCompressionCap",
                    uint32_t(s.eth_queues.cqe_cap ? 1 : 0) | uint32_t(s.eth_queues.cqe_cap_enhanced ? 2 : 0), 32);
        setProperty("RealMLX5EthCqeCompressionActive", uint32_t(s.eth_queues.cqe_layout), 32);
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
        s.verbs.ethernet_set_vectors(interrupt_ ? 0 : 0xff, one_vector_ ? 0 : interrupt2_ ? 1 : 0xff);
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
        // What was asked (0 none, 1 the device's layout, 2 basic), what the
        // card reports (bit 0 compression, bit 1 the enhanced layout) and
        // the layout these queues have (0 none, 1 basic, 2 enhanced).
        setProperty("RealMLX5EthCqeCompression", s.hca.ethernet_cqe_request, 32);
        setProperty("RealMLX5EthCqeCompressionCap",
                    uint32_t(s.eth_queues.cqe_cap ? 1 : 0) | uint32_t(s.eth_queues.cqe_cap_enhanced ? 2 : 0), 32);
        setProperty("RealMLX5EthCqeCompressionActive", uint32_t(s.eth_queues.cqe_layout), 32);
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
        if (ip_ok && workers_ok) setup_tx_worker_loops();
        if (!ip_ok || !workers_ok) {
            // What a failed start was: not eligible at all (1), the queues'
            // start refused (2) or the worker threads (3); with the queue
            // step it stopped at and the last command the card refused.
            setProperty("RealMLX5EthIpStartFailure", uint32_t(!prepare_eligible ? 1 : !ip_ok ? 2 : 3), 32);
            setProperty("RealMLX5EthIpStartStep", s.eth_queues.step, 32);
            // Which buffer pool the start stopped at: 1 a receive pool's
            // memory, 2 its alignment, 3 its registration with the card,
            // 4 a send pool's memory, 5 its registration; the queue; and
            // the system's or the card's answer.
            setProperty("RealMLX5EthIpStartPoolStage", s.eth_queues.open_stage, 32);
            setProperty("RealMLX5EthIpStartPoolQueue", s.eth_queues.open_index, 32);
            setProperty("RealMLX5EthIpStartPoolResult", s.eth_queues.open_result, 32);
            setProperty("RealMLX5EthIpStartQueues", (uint32_t(s.eth_queues.rx_count) << 16) | s.eth_queues.tx_count,
                        32);
            setProperty("RealMLX5EthIpStartRefusedCommand", s.hca.last_refused, 32);
            setProperty("RealMLX5EthIpStartRefusedSyndrome", s.hca.last_refused_syndrome, 32);
            bool stopped = true;
            purge_rx_prepare(s);
            if (ip_ok) stopped = s.verbs.ethernet_ip_stop(s.eth_queues);
            if (ip_ok && stopped) capture_stop_drops(s);
            teardown_tx_worker_loops();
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
            teardown_tx_worker_loops();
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
            teardown_tx_worker_loops();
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
        teardown_tx_worker_loops();
        teardown_rx_worker_loops();
        publish_queue_layout();
        ethernet_interrupts_off();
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
        setProperty("RealMLX5EthLroKpi", s.network.lro_count_available());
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
    // Read without the wave's lock: counters for a person, not for a decision.
    for (unsigned i = 1; i < s.rx_worker_active_sample && i <= s.eth_queues.channels; ++i) {
        const auto &w = s.rx_worker[i];
        char name[64], text[384];
        snprintf(name, sizeof(name), "RealMLX5EthChannel%u", i);
        snprintf(text, sizeof(text),
                 "irqs=%llu passes=%llu frames=%llu lists=%llu dropped=%llu closed=%llu memory=%llu kicks=%llu "
                 "rescued=%llu tx=%llu loaned=%llu loan_misses=%llu loan_failed=%llu handoffs=%llu own_lists=%llu",
                 w.irqs, w.passes, w.frames, w.lists, w.dropped, w.dropped_closed, w.dropped_memory, w.kicks, w.rescued,
                 w.tx_completed, w.loaned, w.loan_misses, w.loan_failed, w.tx_handoffs, w.own_lists);
        setProperty(name, text);
    }
    setProperty("RealMLX5EthRxLoanBuffers", cx5_native::RxLoanPool::total(), 32);
    setProperty("RealMLX5EthRxLoanFree", cx5_native::RxLoanPool::available(), 32);
    setProperty("RealMLX5EthRxLoanOut", cx5_native::RxLoanPool::out(), 64);
    setProperty("RealMLX5EthRxWaves", s.rx_waves, 64);
    setProperty("RealMLX5EthRxHelperWakes", s.rx_helper_wakes, 64);
    setProperty("RealMLX5EthRxHelperSkips", s.rx_helper_skips, 64);
    setProperty("RealMLX5EthServicePasses", s.service_passes, 64);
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
    // Buffers that had to be built from pieces (a small guest behind an
    // IOMMU), and the piece size of the last one.
    setProperty("RealMLX5BuffersPieced", cx5_native::Buffer::pieced, 32);
    setProperty("RealMLX5BufferPieceBytes", cx5_native::Buffer::pieced_bytes, 32);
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

// Level the interface's counters with the wire: what the port showed a
// round ago beyond what the interface shows now. Traffic that bypasses the
// system (RDMA, a process on the command channel) is counted only this way.
// Ten times a second: the system reads the counters once a second on its own
// clock, and a coarser step shows there as a second of nothing and then a
// second of twice the rate. Every lock is try-only; a busy one is a skipped
// round, made up by the next.
void RealMLX5CX5Native::credit_wire() {
    using SampleStatus = cx5_native::AppleProvider::SampleStatus;
    auto &s = *state_;
    if (!s.wire_credit_enabled || s.wire_counters_refused || s.wire_credit_failed || !s.eth_system_owned ||
        !s.system_ready)
        return;
    uint64_t port[cx5_native::Hca::port_counter_count];
    const SampleStatus status = s.verbs.try_sample_wire(port);
    if (status == SampleStatus::failed && s.hca.transport.last.completed == 1 && s.hca.transport.last.firmware_status)
        s.wire_credit_failed = true;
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
        s.wire_credit_fresh = true;
    } else if (status != SampleStatus::skipped)
        s.wire_credit.reset();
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
    // Once a second: the payload size this driver raised, put back when the
    // system has written its own over the path (it does when virtual
    // functions are made or removed), with the path as it then reads.
    if (pcie_due) {
        if (const unsigned written = s.hca.transport.reassert_payload()) {
            s.payload_reasserts += written;
            setProperty("RealMLX5MaxPayloadReasserted", s.payload_reasserts, 32);
            char path[512];
            if (s.hca.transport.configure_pcie(0, path, sizeof(path))) setProperty("RealMLX5PCIePath", path);
        }
    }
    if (pcie_due && !s.pcie_counters_refused) {
        // Only a firmware refusal disables PCIe sampling; a busy lock is a
        // skipped round and keeps the existing cadence.
        const SampleStatus status = s.verbs.try_sample_pcie(counters, pcie_sampled);
        pcie_failed = status == SampleStatus::failed;
        if (status == SampleStatus::skipped) ++s.sample_skips;
    }
    // The interface's counters are levelled with the wire by credit_wire,
    // more often than this; what it did since is published here.
    bool wire_credited = false, wire_failed = false;
    if (pcie_due) {
        wire_credited = s.wire_credit_fresh;
        wire_failed = s.wire_credit_failed;
        s.wire_credit_fresh = false;
    }
#if REALMLX5_SRIOV
    // Once a second, one virtual function's counters as the card's switch
    // has them. Under the lock that making and removing them hold, and the
    // command lock: the query goes through the slot every verbs command
    // uses, and two commands in it at once is a reply that matches neither.
    // A busy lock is a skipped round.
    const int vf_commands = pcie_due && s.hca.transport.vf_made_ ? s.verbs.commands_enter(false) : 0;
    if (pcie_due && s.hca.transport.vf_made_ && !vf_commands) ++s.sample_skips;
    if (vf_commands && control_ && IOLockTryLock(control_)) {
        auto &transport = s.hca.transport;
        const bool refused = transport.vf_counters_refused_;
        (void)transport.vf_counters_step();
        if (transport.vf_counters_refused_ && !refused) {
            char text[96];
            snprintf(text, sizeof(text), "refused: status %u syndrome %08x", transport.vf_counters_status_,
                     transport.vf_counters_syndrome_);
            setProperty("RealMLX5SriovCounters", text);
        }
        IOLockUnlock(control_);
    }
    if (vf_commands > 0) s.verbs.commands_leave();
    // Once a second: every RDMA queue pair, who made it and what it was asked
    // to move, for `realmlx5 rdma qp`. A busy lock is a skipped round.
    if (pcie_due) {
        uint32_t total = 0;
        const bool had = s.qp_report_count != 0;
        if (!s.qp_report) s.qp_report = IONew(realmlx5_qp_report, REALMLX5_QP_REPORT_MAX);
        if (s.qp_report && s.verbs.try_qp_report(s.qp_report, REALMLX5_QP_REPORT_MAX, total) && (total || had)) {
            const uint32_t shown = total < REALMLX5_QP_REPORT_MAX ? total : REALMLX5_QP_REPORT_MAX;
            if (OSData *data = OSData::withBytes(s.qp_report, shown * uint32_t(sizeof(realmlx5_qp_report)))) {
                setProperty("RealMLX5RdmaQps", data);
                data->release();
            }
            setProperty("RealMLX5RdmaQpCount", total, 32);
            s.qp_report_count = total;
        }
        // And every holder of the device with what it has made and keeps
        // registered, for `realmlx5 rdma procs`.
        const bool held = s.holder_report_count != 0;
        if (!s.holder_report) s.holder_report = IONew(realmlx5_holder_report, REALMLX5_HOLDER_REPORT_MAX);
        if (s.holder_report && s.verbs.try_holder_report(s.holder_report, REALMLX5_HOLDER_REPORT_MAX, total) &&
            (total || held)) {
            const uint32_t shown = total < REALMLX5_HOLDER_REPORT_MAX ? total : REALMLX5_HOLDER_REPORT_MAX;
            if (OSData *data = OSData::withBytes(s.holder_report, shown * uint32_t(sizeof(realmlx5_holder_report)))) {
                setProperty("RealMLX5RdmaHolders", data);
                data->release();
            }
            setProperty("RealMLX5RdmaHolderCount", total, 32);
            s.holder_report_count = total;
        }
    }
#endif
    const uint64_t elapsed = uptime_nanoseconds() - began;
    if (elapsed > s.sample_max_ns) s.sample_max_ns = elapsed;
    if (elapsed > 1000000) ++s.sample_over_1ms;
    if (port_ok && s.eth_system_owned) {
        if (valid) {
            if (s.system_controller) {
                publish_media_sample(s, media);
                // An interface the system asked for and that could not be
                // started carries nothing: the system is told the link is
                // down for as long as that stands, whatever the cable says,
                // so it does not show a working port. The next change of
                // the system's intent clears it and the start is tried again.
                const bool held = physical && s.system_activation_failed;
                const bool reported = s.system_controller->setLink(physical && !held, cx5_native::managed_media(media));
                setProperty("RealMLX5SystemEthernetMediaPending", !reported);
                setProperty("RealMLX5SystemEthernetLinkHeld", held);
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
        // On a virtual function the reading is its own port's in the card's
        // switch, and RDMA's share of it is known.
        if (s.hca.vport_counters_read) {
            setProperty("RealMLX5VportRdmaRxPackets", s.hca.vport_rdma[0], 64);
            setProperty("RealMLX5VportRdmaRxBytes", s.hca.vport_rdma[1], 64);
            setProperty("RealMLX5VportRdmaTxPackets", s.hca.vport_rdma[2], 64);
            setProperty("RealMLX5VportRdmaTxBytes", s.hca.vport_rdma[3], 64);
        }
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
        if (locked && !__atomic_load_n(&s.system_building, __ATOMIC_ACQUIRE)) {
            const uint64_t now = uptime_nanoseconds();
            sample_due = s.media_schedule.due(now, pcie_due);
            if (s.media_schedule.wire_due(now)) self->credit_wire();
        }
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
            // The published sample has eight lanes. A sixteen-queue profile
            // adds queue i + 8 into lane i, so the totals stay whole.
            for (auto &lane : poll.lane)
                lane = State::LroCounts{};
            poll.lanes = cx5_native::Hca::ethernet_profile_size(rx_count) && s.eth_queues.lro_software &&
                                 s.eth_queues.rx_workers == rx_count && !s.eth_queues.rx_faulted() &&
                                 !s.network.lro_raw_faulted()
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
                    if (rx.lro_counters == &s.poll_live[i].counts) {
                        // Every field is a 64-bit count.
                        auto *to = reinterpret_cast<uint64_t *>(&poll.lane[i % 8]);
                        const auto *from = reinterpret_cast<const uint64_t *>(&s.poll_live[i].counts);
                        for (unsigned k = 0; k < sizeof(State::LroCounts) / sizeof(uint64_t); ++k)
                            to[k] += from[k];
                    } else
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
            self->setProperty("RealMLX5EthTxDirectPosts", counters.direct_posts, 64);
            self->setProperty("RealMLX5EthTxDirectCompletions", counters.direct_completions, 64);
            self->setProperty("RealMLX5EthTxLaneBusy", counters.lane_busy, 64);
            self->setProperty("RealMLX5EthTxLaneAgain", counters.lane_again, 64);
            self->setProperty("RealMLX5EthTxLaneDeferred", counters.lane_deferred, 64);
            self->setProperty("RealMLX5EthTxSingleCopyPosts", counters.single_copy_posts, 64);
            self->setProperty("RealMLX5EthTxNoCopyPosts", counters.no_copy_posts, 64);
            self->setProperty("RealMLX5EthTxNoCopyUnplaced", counters.no_copy_unplaced, 64);
            self->setProperty("RealMLX5EthTxNoCopyRefused", counters.no_copy_refused, 64);
            self->setProperty("RealMLX5EthTxNoCopyStaged", counters.no_copy_staged, 64);
            self->setProperty("RealMLX5EthTxNoCopyReferenced", counters.no_copy_referenced, 64);
#if REALMLX5_DEBUG
            {
                char why[200];
                const uint64_t *w = counters.no_copy_staged_why;
                snprintf(why, sizeof why,
                         "long=%llu pin=%llu read=%llu describe=%llu mtu=%llu single=%llu none=%llu many=%llu", w[0],
                         w[1], w[2], w[3], w[4], w[5], w[6], w[7]);
                self->setProperty("RealMLX5EthTxNoCopyStagedWhy", why);
            }
#endif
            {
                const auto map = self->state_->send_map.counters();
                self->setProperty("RealMLX5EthTxNoCopyMapPages", uint64_t(map.live), 32);
                self->setProperty("RealMLX5EthTxNoCopyMapMapped", map.mapped, 64);
#if REALMLX5_DEBUG
                self->setProperty("RealMLX5EthTxNoCopyMapNanoseconds",
                                  __atomic_load_n(&send_lease_ns[0], __ATOMIC_RELAXED), 64);
                self->setProperty("RealMLX5EthTxNoCopyUnmapNanoseconds",
                                  __atomic_load_n(&send_lease_ns[1], __ATOMIC_RELAXED), 64);
#endif
                self->setProperty("RealMLX5EthTxNoCopyMapPagesTotal",
                                  __atomic_load_n(&send_lease_pages, __ATOMIC_RELAXED), 64);
                self->setProperty("RealMLX5PoolsReused", uint64_t(self->state_->hca.ethernet_pool_reused), 32);
                self->setProperty("RealMLX5PoolsKeptBytes", self->state_->hca.ethernet_pools_kept(), 64);
                self->setProperty("RealMLX5EthTxNoCopyMapSends", __atomic_load_n(&send_lease_sends, __ATOMIC_RELAXED),
                                  64);
                self->setProperty("RealMLX5EthTxNoCopyUnmapWaiting",
                                  uint64_t(__atomic_load_n(&send_done_waiting, __ATOMIC_RELAXED)), 32);
                self->setProperty("RealMLX5EthTxNoCopyUnmapInline",
                                  __atomic_load_n(&send_done_inline, __ATOMIC_RELAXED), 64);
                self->setProperty("RealMLX5EthTxNoCopyMapRefused",
                                  __atomic_load_n(&send_lease_refused, __ATOMIC_RELAXED), 64);
                self->setProperty("RealMLX5EthTxNoCopyMapLive",
                                  uint64_t(__atomic_load_n(&send_leases_live, __ATOMIC_RELAXED)), 32);
                self->setProperty("RealMLX5EthTxNoCopyMapUnmapped", map.unmapped, 64);
                self->setProperty("RealMLX5EthTxNoCopyMapFailed", map.map_failed, 64);
                self->setProperty("RealMLX5EthTxNoCopyMapKeptOut", map.kept_out, 64);
                self->setProperty("RealMLX5EthTxNoCopyMapGaveUp", map.gave_up, 64);
            }
#if REALMLX5_DEBUG
            {
                // Begun: staged, direct. Ended: done, destroyed, ring,
                // refused, unpublished. Then packets lost for want of room.
                static const char *const names[cx5_native::Hca::held_trace_count] = {
                    "RealMLX5EthTxHeldBegunStaged",      "RealMLX5EthTxHeldBegunDirect",
                    "RealMLX5EthTxHeldEndedDone",        "RealMLX5EthTxHeldEndedDestroyed",
                    "RealMLX5EthTxHeldEndedRing",        "RealMLX5EthTxHeldEndedRefused",
                    "RealMLX5EthTxHeldEndedUnpublished", "RealMLX5EthTxHeldOrphansLost"};
                for (unsigned i = 0; i < cx5_native::Hca::held_trace_count; ++i)
                    self->setProperty(
                        names[i], __atomic_load_n(&self->state_->hca.ethernet_tx_held_trace[i], __ATOMIC_RELAXED), 64);
            }
#endif
            self->setProperty("RealMLX5EthTxNoCopyHeld",
                              uint64_t(counters.no_copy_held < 0 ? 0 : counters.no_copy_held), 64);
            self->setProperty("RealMLX5EthTxFlowsGiven", counters.flows_given, 64);
            self->setProperty("RealMLX5EthTxFlowsShared", counters.flows_shared, 64);
            self->setProperty("RealMLX5EthTxPollStays", counters.poll_stays, 64);
            self->setProperty("RealMLX5EthTxPollPasses", counters.poll_passes, 64);
            self->setProperty("RealMLX5EthTxStopFlushed", counters.stop_flushed, 64);
            self->setProperty("RealMLX5EthTxRefusedStopped", __atomic_load_n(&s.tx_refused_stopped, __ATOMIC_RELAXED),
                              64);
            self->setProperty("RealMLX5EthTxRefusedDown", s.network.out_down(), 64);
            if (auto *controller = s.system_controller) {
                self->setProperty("RealMLX5EthTxRefusedClosed", controller->outputClosed(), 64);
                self->setProperty("RealMLX5EthTxRefusedGated", controller->outputGated(), 64);
                self->setProperty("RealMLX5EthTxFullUntold", s.network.out_full_untold(), 64);
                self->setProperty("RealMLX5EthTxHeld", controller->outputHeld(), 64);
                self->setProperty("RealMLX5EthTxHeldSent", controller->outputHeldSent(), 64);
            }
            self->setProperty("RealMLX5EthTxStopFlushTimeouts", counters.stop_flush_timeouts, 64);
            self->setProperty("RealMLX5EthTxWaits", counters.waits, 64);
            self->setProperty("RealMLX5EthTxWaitWakes", counters.wait_wakes, 64);
            self->setProperty("RealMLX5EthTxWaitTimeouts", counters.wait_timeouts, 64);
            for (unsigned i = 0; i < s.tx_worker_count && i < State::tx_workers_max; ++i) {
                // Written by the worker's own thread; a sample may straddle
                // an increment.
                const auto &w = s.tx_worker[i];
                char name[48];
                snprintf(name, sizeof(name), "RealMLX5EthTxWorker%uSignals", i);
                self->setProperty(name, w.signals, 64);
                snprintf(name, sizeof(name), "RealMLX5EthTxWorker%uRuns", i);
                self->setProperty(name, w.runs, 64);
                snprintf(name, sizeof(name), "RealMLX5EthTxWorker%uCompletions", i);
                self->setProperty(name, w.completed, 64);
                snprintf(name, sizeof(name), "RealMLX5EthTxWorker%uPosted", i);
                self->setProperty(name, w.posted, 64);
                snprintf(name, sizeof(name), "RealMLX5EthTxWorker%uDeferred", i);
                self->setProperty(name, w.deferred, 64);
            }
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
                self->setProperty("RealMLX5MapPieceLeast", cx5_native::UserMemory::piece_least(), 64);
                self->setProperty("RealMLX5MapPieceHalved", cx5_native::UserMemory::piece_halved(), 32);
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
                char text[24 * cx5_native::Hca::page_event_count + 1];
                size_t used = 0;
                text[0] = 0;
                const uint32_t total = s.hca.page_event_total, shown = total < cx5_native::Hca::page_event_count
                                                                           ? total
                                                                           : cx5_native::Hca::page_event_count;
                for (uint32_t i = total - shown; i < total && used < sizeof(text); ++i) {
                    // Pages; then, for a function other than this one, its
                    // number; then "!" where pages asked for were not given.
                    const uint32_t slot = i % cx5_native::Hca::page_event_count;
                    used += size_t(snprintf(text + used, sizeof(text) - used, "%s%d", i == total - shown ? "" : ",",
                                            s.hca.page_events[slot]));
                    if (s.hca.page_event_functions[slot] && used < sizeof(text))
                        used += size_t(
                            snprintf(text + used, sizeof(text) - used, "/f%u", s.hca.page_event_functions[slot]));
                    if (s.hca.page_events[slot] > 0 && !s.hca.page_event_given[slot] && used < sizeof(text))
                        used += size_t(snprintf(text + used, sizeof(text) - used, "!"));
                }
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
// The two ways this driver hears of its termination before its clients do:
// asked for directly, or its provider going. The RDMA family ends the
// processes' objects as soon as it hears, so their data calls are refused
// and waited for here first (AppleProvider::refuse_data_calls).
bool RealMLX5CX5Native::terminate(IOOptionBits options) {
    // Not a second time: by then the teardown may be deleting the state.
    const bool live =
        !isInactive() && !__atomic_load_n(&starting_, __ATOMIC_ACQUIRE) && state_ && state_->verbs.device();
    if (live) state_->verbs.refuse_data_calls();
    const bool result = IOService::terminate(options);
    if (!result && live && !isInactive() && state_) state_->verbs.admit_data_calls();
    return result;
}
bool RealMLX5CX5Native::requestTerminate(IOService *provider, IOOptionBits options) {
    const bool result = IOService::requestTerminate(provider, options);
    if (result && !__atomic_load_n(&starting_, __ATOMIC_ACQUIRE) && state_ && state_->verbs.device())
        state_->verbs.refuse_data_calls();
    return result;
}
bool RealMLX5CX5Native::willTerminate(IOService *parent, IOOptionBits options) {
    setProperty("RealMLX5NativeStopStage", "will-terminate");
    // start() still has the state: it sees the device gone at its next
    // command and takes down what it made, or finishes, and didTerminate
    // then takes the whole port down after it.
    if (__atomic_load_n(&starting_, __ATOMIC_ACQUIRE)) return IOService::willTerminate(parent, options);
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
            // Going while the card is still there (the driver replaced, the
            // port recovered): on an unplug the family ends them itself.
            if (auto *pci = OSDynamicCast(IOPCIDevice, getProvider()))
                if (!pci->isInactive()) remove_virtual_functions("driver stopping");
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
    while (__atomic_load_n(&self->starting_, __ATOMIC_ACQUIRE) || !self->drain_scope())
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
    const bool starting = __atomic_load_n(&starting_, __ATOMIC_ACQUIRE);
    if (starting || !drain_scope()) {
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
        setProperty("RealMLX5NativeStopStage", starting ? "waiting-for-start" : "waiting-for-owners");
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
    // Whoever asks while start() is still running on another thread waits
    // for it: this deletes the state start() is using. didTerminate already
    // steps aside for a start; this is for every other way here (stop).
    // Seen twice in a virtual machine as a fault in start() on freed state,
    // the second time with the first way closed (2026-12-31).
    while (__atomic_load_n(&starting_, __ATOMIC_ACQUIRE) && start_thread_ != current_thread())
        IOSleep(1);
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
    // Under the lock, unlike the receive helpers: the transmit kick signals
    // a send worker with this lock held and must not find one half released.
    teardown_tx_worker_loops();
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
    // Before the transport closes: the mappings need its mapper to go.
    send_map_stop();
    network_send_drain();
    s.hca.transport.send_pages_drain();
    // The generation is confirmed destroyed; clear Active/lanes/totals before
    // the HCA stop/close can fail.
    publish_queue_layout();
    setProperty("RealMLX5NativeStopStage", "hca-stop");
    if (!s.hca.stop() || s.hca.transport.close()) {
        IOLockUnlock(control_);
        return false;
    }
    fault_stop();
    if (state_ && state_->handoff_lock) IOSimpleLockFree(state_->handoff_lock);
    if (state_ && state_->qp_report) IODelete(state_->qp_report, realmlx5_qp_report, REALMLX5_QP_REPORT_MAX);
    if (state_ && state_->holder_report)
        IODelete(state_->holder_report, realmlx5_holder_report, REALMLX5_HOLDER_REPORT_MAX);
    delete state_;
    state_ = nullptr;
    IOLockUnlock(control_);
    return true;
}
// The three interrupt sources, taken off the workloop and released; safe to
// call again.
void RealMLX5CX5Native::release_interrupts() {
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
    ring_live_ = false;
    OSSafeReleaseNULL(ring_to_);
    OSSafeReleaseNULL(ring_name_);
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
    if (retained_) release_interrupts();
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
    release_interrupts();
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
