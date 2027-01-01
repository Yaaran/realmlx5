// SPDX-License-Identifier: Apache-2.0
// AppleProvider: what stands between Apple's RDMA family and the card. One per
// port. It keeps every verbs object a process holds, checks each request
// before the card sees it, and releases what a process leaves behind.
#pragma once
#include "realmlx5_qp_report.h"
#include "apple_data_verbs.hpp"
#include "registered_memory.hpp"
#include "cq_mapping.hpp"
#include "cx5_limits.h"
#include "pin_shards.hpp"

struct ib_device;
namespace cx5_native {
// This is our device state, not a reconstruction of Apple's private structs.
// Apple owns each core context/PD/CQ/QP; independent nodes retain DMA even if
// the core frees a wrapper after an unsuccessful create callback.
class AppleProvider {
public:
    static constexpr uint32_t driver_id = 0x4d434435, abi_version = 3;
    static constexpr size_t device_bytes = 0x9b0, ops_bytes = 0x400;
    // Each kind is counted on its own. Queue objects (PDs, CQs, QPs): per
    // device and per context. Memory regions have their own, larger pair: an
    // application registers many more regions than it creates queues.
    // Mappings per context: a user-posted QP and an observed CQ take one
    // each, the UAR page one more. The values live in cx5_limits.h, which
    // the userspace provider shares.
    static constexpr unsigned context_limit = REALMLX5_DEVICE_CONTEXTS;
    static constexpr unsigned resource_limit = REALMLX5_DEVICE_OBJECTS,
                              context_resource_limit = REALMLX5_CONTEXT_OBJECTS;
    static constexpr unsigned mr_limit = REALMLX5_DEVICE_REGIONS, context_mr_limit = REALMLX5_CONTEXT_REGIONS;
    static constexpr unsigned srq_limit = REALMLX5_DEVICE_SRQS, context_srq_limit = REALMLX5_CONTEXT_SRQS;
    static constexpr unsigned window_limit = REALMLX5_DEVICE_WINDOWS, context_window_limit = REALMLX5_CONTEXT_WINDOWS;
    static constexpr unsigned max_srq_requests = (1u << REALMLX5_SRQ_MAX_LOG) - 1;
    static constexpr unsigned context_mapping_limit = 2 * context_resource_limit + context_srq_limit + 8;
    static_assert(resource_limit <= Hca::max_qps, "the HCA's QP number index must hold every QP");
    static_assert(CQMappingQuota::limit >= 2 * resource_limit + srq_limit + context_limit,
                  "every live QP, CQ and UAR page must be mappable at once");
    // One slot of every ring stays free.
    static constexpr unsigned max_queue_requests = (1u << REALMLX5_QUEUE_MAX_LOG) - 1,
                              max_cq_entries = (1u << REALMLX5_CQ_MAX_LOG) - 1;
    // mmap page numbers (16 KiB units): 1..2^32 observe a CQ read-only;
    // uar_page_number maps the requesting context's own UAR page writable;
    // uar_wc_page_number maps the same page write-combined (userspace
    // BlueFlame, only when the HCA granted it); a context maps one of the
    // two, once. queue_page_base+QPN maps that user-posted QP's work-queue
    // page writable.
    static constexpr uint64_t uar_page_number = uint64_t(1) << 32, uar_wc_page_number = (uint64_t(1) << 32) + 1,
                              queue_page_base = uint64_t(2) << 32,
                              // srq_page_base+handle maps that shared receive
        // queue's buffer writable for its owner.
        srq_page_base = uint64_t(3) << 32,
                              // cq_own_page_base+handle hands that completion
        // queue to its process and maps it writable.
        cq_own_page_base = uint64_t(4) << 32;
    static constexpr uint64_t observe_page_limit = uint64_t(UINT32_MAX) + 1;
    size_t orphan_uar_count() const;
    bool prepare(Hca &);
    // Requires a BSD interface with the HCA's actual MAC, never a placeholder
    // net_device or a management interface with an unrelated identity.
    bool bind_network(const char *interface_name);
    bool bind_network(const char *interface_name, const void *expected_ifnet, uint32_t expected_index);
    // Called after core registration, outside the callback lock: the core
    // invokes add_gid synchronously while installing its default GID.
    bool install_default_gid();
    // The RDMA family cannot re-add the default GID while a connection still
    // references the deleted entry, and does not retry. Called periodically
    // with no provider lock held; asks again once no connection uses entry 0.
    // Returns true only when this call brought the entry back.
    bool restore_default_gid();
    void remove_default_gid();
    // Samples port health on the command lock only, so a slow or failing
    // firmware query cannot delay post/poll on the data-path lock.
    bool sample_port(bool &active);
    // Timer-side sampling that never waits: each takes command_lock_ then
    // lock_ with TRY, releases the data lock before the firmware command and
    // republishes under a try. False means skipped or refused; the caller
    // keeps the previous sample.
    enum class SampleStatus : uint8_t {
        ok,      // a fresh sample was taken (and published for the port)
        skipped, // a lock was busy: keep the previous values and retry later
        failed   // the firmware refused the query
    };
    struct GidStatus {
        bool live = false;
        uint64_t adds = 0, deletes = 0;
    };
    SampleStatus try_sample_port(bool &active);
    // Managed sample with explicit validity. valid is false on entry rejection,
    // quiescing, lock skip or firmware failure; only an ok result commits. The
    // binding and optional physical media belong to the same commit as the
    // effective port state. Unknown media do not imply lost carrier.
    struct PortBinding {
        bool bound = false, raw_active = false;
        GidStatus gid{};
    };
    SampleStatus sample_port(bool &active, bool &physical, bool &valid, PortBinding *binding = nullptr,
                             Hca::PortMedia *media = nullptr);
    SampleStatus try_sample_port(bool &active, bool &physical, bool &valid, Hca::PortMedia *media = nullptr);

    // A lease fences new QPs on this PF and pins exact binding identity:
    // owner/token, ifnet/index/generation and committed/target MTU. The caller
    // owns the engine transition, including rollback, until settlement. No
    // provider lock is carried across an engine, BSD or framework call.
    class MtuLease {
        friend class AppleProvider;
        const AppleProvider *owner_ = nullptr;
        uint64_t token_ = 0;
        const void *ifnet_ = nullptr;
        uint32_t index_ = 0;
        uint64_t generation_ = 0;
        uint64_t adds_ = 0, deletes_ = 0;
        uint16_t current_ = 0, target_ = 0;
    };
    enum class MtuAdmission : uint8_t { reserved, unchanged, busy, invalid, stale };
    MtuAdmission reserve_mtu(const void *ifnet, uint32_t index, uint64_t generation, uint32_t current, uint32_t target,
                             MtuLease &lease);
    // Final containment, never cancellation: a matching reservation with
    // no hardware write can be disposed but must keep QPs fenced until then.
    void fence_unwritten_mtu(const MtuLease &);
    // Fresh physical and own-vport state, even while the effective RDMA
    // port is fenced by the lease. A cold configuration need not have link.
    bool mtu_link(const MtuLease &, bool &physical, bool &active);
    // Synchronous and never retained. Only atomic revocation checks may
    // run under provider locks: no other provider, IOKit, sleep or lock.
    struct MtuGuard {
        const void *context = nullptr;
        bool (*admitted)(const void *) = nullptr;
        bool current() const { return context && admitted && admitted(context); }
    };
    bool capture_scope(const Hca &expected, const managed_scope::ScopeAcquisitionInput &,
                       managed_scope::ScopeAcquisitionOutput &, const MtuGuard &);

    // Typed caller proof required before any hardware write. The provider
    // cannot itself establish paired-PF physical scope or that the driver
    // retired the complete engine, so the caller must validate both and bind
    // this authority to the reservation generation. single_function is the
    // caller's proof for a function it holds with no sibling of its own.
    enum class MtuPhysicalScope : uint8_t { none, dedicated_pair, single_function };
    enum class MtuEngineRetirement : uint8_t { not_retired, complete };
    struct MtuWriteAuthority {
        MtuPhysicalScope scope = MtuPhysicalScope::none;
        MtuEngineRetirement engine = MtuEngineRetirement::not_retired;
        uint64_t binding_generation = 0;
        MtuGuard guard{};
    };
    enum class MtuReadResult : uint8_t { ok, stale, quarantined, failed };
    enum class MtuApplyResult : uint8_t {
        applied,
        stale,
        invalid,
        unauthorized,
        read_failed,
        write_failed,
        verify_failed,
        unavailable,
        quarantined
    };
    enum class MtuRollbackResult : uint8_t {
        restored,
        released,
        fenced,
        stale,
        invalid,
        unauthorized,
        restore_failed,
        unavailable,
        quarantined
    };
    // Fresh command-serialized readback under an active lease. Never writes
    // or publishes staged/committed state. Any same-lease standalone read
    // invalidates earlier prepublication evidence; a stale foreign lease does
    // not. Failed/unavailable or contradictory baseline observations under a
    // reserved lease fence it against apply/cancel/reopen.
    MtuReadResult read_mtu(const MtuLease &lease, Hca::MtuReadback &out);
    // Read and validate the original maximum/admin/vport/oper baseline, then
    // stage admin and vport to target+22 and verify exactly. Committed
    // snapshots and BSD remain at the old MTU. One attempt per reservation;
    // failed or contradictory original hardware enters a fenced fault state,
    // never a releasable no-write cancellation.
    MtuApplyResult apply_mtu(const MtuLease &lease, const MtuWriteAuthority &authority);
    // Fresh final verification before publication. It replaces any earlier
    // claim and stores the latest verified maximum/admin/vport/oper readback
    // for the exact lease and settlement generation. Target verification
    // claims the next generation or an explicit legal successor. Restored-old
    // verification requires a fresh call after old-engine rebuild and must
    // exactly match rollback's immutable restoration generation.
    bool verify_mtu(const MtuLease &lease, uint32_t bytes);
    bool verify_mtu(const MtuLease &lease, uint32_t bytes, uint64_t generation);
    // Restore original admin/vport independently while the transport is
    // usable and verify maximum/admin/vport/oper capacity. Verified hardware
    // restoration enters restored-but-fenced with no settlement claim: provider
    // exclusion and inactive publication remain through old-engine rebuild and
    // a fresh final verify. No commands after quarantine; unproven restoration
    // retains the fence. Only a true pre-disruption no-write reservation is
    // released here; failed/unavailable/contradictory original observations
    // stay fenced.
    MtuRollbackResult rollback_mtu(const MtuLease &lease, const MtuWriteAuthority &authority, uint64_t generation);
    // Command-free final settlement under the exact final verified claim and
    // healthy active binding. Promotes the staged target after publication, or
    // performs the separate final release for restored old hardware after
    // old-engine rebuild and fresh final verify. Consumes the claim once; a
    // mismatched settlement or readiness/binding failure invalidates
    // eligibility and retains the fence; a foreign stale lease cannot clear it.
    bool settle_mtu(const MtuLease &lease, uint32_t bytes, uint64_t generation, const MtuGuard &);
    SampleStatus try_sample_pcie(Hca::PcieCounters &counters, bool &sampled);
    // The port's IEEE 802.3 counters, under the same try-only rule.
    SampleStatus try_sample_wire(uint64_t counters[Hca::port_counter_count]);
    // The command lock alone, for commands sent to the card from outside the
    // provider: virtual-function administration and their counters, which
    // use the same command slot as every verbs command. 1: held, to be given
    // back with commands_leave(); 0: busy and not waited for; -1: no lock
    // yet, so nobody else is commanding.
    int commands_enter(bool wait);
    void commands_leave();
    struct SamplerCounters {
        uint64_t attempts = 0, command_busy = 0, provider_busy = 0, publish_busy = 0, failures = 0;
    };
    SamplerCounters sampler_counters() const;
    // Serialized read-only probe for the staged Ethernet path. The command
    // result is snapshotted while the command lock is held, so a later
    // command cannot overwrite the evidence a failure should report.
    bool probe_ethernet(Hca::EthernetCaps &caps, cx5_command_result &result);
    // Vectors select whether each dedicated Ethernet event queue asserts an
    // MSI-X interrupt; 0xff keeps that queue polled. Set them before create.
    // Queue 0 reports transmit and receive queue 0, queue 1 receive queue 1.
    // Called for the completion event queue's interrupt: delivers each event
    // to the core's handler for that completion queue. Returns entries read.
    unsigned completion_interrupt();
    // On-demand paging. A registration is paged when the port has paging on
    // and its process asks for it (IBV_ACCESS_ON_DEMAND) or it is at least
    // `paged_above` bytes (0: never by size). Its memory is wired and mapped
    // in chunks as the card reports faults, and the chunk used longest ago
    // is given up when more than `paged_budget` bytes of paged regions are
    // mapped or the mapping window is full. For every port.
    static uint64_t paged_above, paged_budget;
    // Map a paged region's chunks when it is registered, up to the budget,
    // rather than at its first faults.
    static bool paged_prefault;
    // Reading ahead: when faults walk forward through a region, the chunks
    // after the one just answered are mapped before the card asks, twice as
    // many each time up to so many bytes (0: never), and chunks are given up
    // after the answer rather than before the next one.
    static uint64_t paged_ahead;
    // The card keeps a paged key's table in host memory it asks for while
    // the key is made (8 bytes for each 16 KiB: half a MiB a GiB), mapped
    // through the same window as everything else. So many bytes of tables,
    // for all of a port's paged regions together; one that would pass it is
    // refused before the card is asked. (Refused by the driver only once the
    // window was full, the card kept what it had been given: 1.7 GiB.)
    static uint64_t paged_table;
    bool faults_waiting() const { return hca_ && hca_->faults_elsewhere && hca_->faults_waiting(); }
    // Resolves and answers what the card has reported. On a thread.
    void serve_faults();
    // `resolve`, `resume` and `after` are nanoseconds: finding and mapping
    // what a fault names, telling the card, and reading ahead and making room.
    struct PagingCounts {
        uint64_t regions, chunks, bytes, chunks_in, chunks_out, resolved, failed, ahead, trimmed, resolve, resume,
            after;
        uint32_t last_failure;
    };
    void paging_counts(PagingCounts &counts) const;
    void completion_counts(uint64_t &interrupts, uint64_t &events, uint64_t &strays, uint64_t &arms) const {
        interrupts = completion_interrupts_;
        events = completion_events_;
        strays = completion_strays_;
        arms = completion_arms_;
    }
    // Object events handed to the core, those that named nothing listed, and
    // the last one handed over (hardware type in the top byte, then the number).
    void object_event_counts(uint64_t &events, uint64_t &strays, uint32_t &last) const {
        events = object_events_;
        strays = object_event_strays_;
        last = last_object_event_;
    }
    void ethernet_set_vectors(uint8_t vector0, uint8_t vector1) {
        ethernet_vector_ = vector0;
        ethernet_vector1_ = vector1;
    }
    bool ethernet_create(Hca::EthernetQueues &queues, bool rss = false, bool tss = false, bool lro = false,
                         const cx5::EthernetLroFlow &lro_flow = {}, bool lro_delivery = false, bool lro_general = false,
                         bool lro_software = false, unsigned rx_count = 0, unsigned tx_count = 0,
                         unsigned rx_workers = 1);
    bool ethernet_destroy(Hca::EthernetQueues &queues);
    bool ethernet_steer(Hca::EthernetSteering &steering, const Hca::EthernetQueues &queues,
                        cx5::EthernetSteeringScope scope);
    bool ethernet_unsteer(Hca::EthernetSteering &steering);
    bool ethernet_unsteer_teardown(Hca::EthernetSteering &steering);
    bool ethernet_rx_start(Hca::EthernetQueues &queues, uint32_t run, uint32_t sequence, uint16_t bytes);
    bool ethernet_rx_poll(Hca::EthernetQueues &queues, uint32_t run, uint32_t sequence, uint16_t bytes);
    bool ethernet_tx_start(Hca::EthernetQueues &queues, uint16_t bytes, uint32_t run, uint32_t sequence, uint32_t count,
                           const uint8_t peer[6]);
    // Per-frame pump/poll share the UAR with RC posting and take the same
    // provider lock; neither issues firmware commands.
    bool ethernet_tx_pump(Hca::EthernetQueues &queues);
    bool ethernet_tx_poll(Hca::EthernetQueues &queues);
    // G4a ordinary Ethernet. The start/stop pair allocates or stops the same
    // DMA as the diagnostics; only the service paths differ. `try_transmit`
    // never waits for the data lock: a busy lock is reported as saturation so
    // the caller returns ENOBUFS instead of sleeping in output(). Service and
    // frame delivery are separate so no BSD call runs under a provider lock.
    bool ethernet_ip_start(Hca::EthernetQueues &queues, uint16_t mtu);
    bool ethernet_ip_stop(Hca::EthernetQueues &queues);
    bool ethernet_lro_merge(Hca::EthernetQueues &queues, bool on);
    bool ethernet_out_of_buffer(Hca::EthernetQueues &queues, uint32_t &dropped);
    int ethernet_try_transmit(Hca::EthernetQueues &queues, const cx5::EthernetFrameSource &frame, uint16_t &bytes);
    // The 1 ms service pair. RX runs under the driver's control lock only (the
    // staging ring has one producer and one consumer, both there) and never
    // touches a provider lock. TX takes eth_lock_ and TRY-locks the verbs lock
    // to serialize the shared UAR, deferring the tick when it is busy; the
    // frame FIFO itself is entered only through the short spinlock. Neither
    // path issues a firmware command and neither blocks on RDMA.
    bool ethernet_rx_service(Hca::EthernetQueues &queues);
    // `deferred` (optional) is true only when a provider try-lock was busy;
    // it distinguishes a lock deferral from "nothing to do" for the optional
    // software-LRO TX wake.
    bool ethernet_tx_service(Hca::EthernetQueues &queues, bool *deferred = nullptr,
                             const uint64_t *expected_epoch = nullptr);
    // Per-queue send service ("lanes"). Asked for here, taken at the next
    // ethernet_ip_start and constant until that engine stops; it needs the
    // dedicated Ethernet doorbell page. Each send queue is then serviced by
    // whichever thread takes its TxQueue::busy flag: the sending thread for
    // the queue its frame went to, a send worker for its group of queues, or
    // the workloop. None of them takes eth_lock_ or the verbs lock, so
    // different queues are serviced at the same time. ethernet_tx_service()
    // covers every queue in that way while lanes are active.
    void ethernet_tx_lanes_request(bool on) { __atomic_store_n(&eth_tx_lanes_wanted_, on, __ATOMIC_RELEASE); }
    bool ethernet_tx_lanes_requested() const { return __atomic_load_n(&eth_tx_lanes_wanted_, __ATOMIC_ACQUIRE); }
    bool ethernet_tx_lanes() const { return eth_admitted_ && __atomic_load_n(&eth_tx_lanes_, __ATOMIC_ACQUIRE); }
    struct EthernetTxPass {
        uint32_t completed = 0, posted = 0;
        // A queue was left with work asked for and no owner: call again soon.
        bool deferred = false;
    };
    // Service the send queues whose index is `group` modulo `groups`. False
    // when lanes are not active or nothing moved.
    bool ethernet_tx_lane_group(Hca::EthernetQueues &queues, unsigned group, unsigned groups, EthernetTxPass &pass,
                                const uint64_t *expected_epoch = nullptr);
    // True once after a sending thread left its queue as `deferred` above.
    // With direct sending, a frame staged on a send queue may be left to
    // that queue's own thread: the function is asked with the queue's index
    // and returns true when it has woken the thread that will post it.
    // False, and the sending thread posts as usual. Set before any sending.
    using EthernetTxHandoff = bool (*)(void *context, unsigned queue);
    void ethernet_tx_handoff(EthernetTxHandoff function, void *context) {
        eth_tx_handoff_context_ = context;
        eth_tx_handoff_ = function;
    }
    // With direct sending: a sender that finds its send queue free, with
    // nothing staged and room on the card, copies the frame from the stack's
    // buffers straight into the card's and posts it: one copy, not two.
    // Send queues given to flows in turn, where the flow's hash alone would
    // put two busy flows on one queue and leave another empty.
    void ethernet_tx_flow_spread(bool on) { __atomic_store_n(&eth_tx_flow_spread_, on, __ATOMIC_RELEASE); }
    unsigned ethernet_tx_flow_queue(uint32_t hash, unsigned queues_live, uint64_t epoch);
    void ethernet_tx_single_copy(bool on) { __atomic_store_n(&eth_tx_single_copy_, on, __ATOMIC_RELEASE); }
    // Large TCP sends on the single-copy path leave their payload in the
    // stack's buffers and the card reads it there, when the frame can say
    // where it lies. Anything else is copied as before.
    // Which groups of sending threads have nobody inside the send path at
    // this moment (cx5::SendMap). A sender pins and unpins on one thread.
    uint32_t ethernet_tx_quiet() const { return eth_tx_pins_.quiet(); }
    // Clock ticks the last reserve_mtu waited for the command lock (0) and
    // then the provider lock (1).
    uint64_t mtu_reserve_wait(unsigned which) const { return mtu_reserve_waits_[which & 1]; }
    // Asked when a pinned registration finds the mapping window full,
    // before anything else is given up: free what the window holds that is
    // only kept for speed (the send mappings). True if room was made. May
    // sleep for a few tenths of a second.
    void window_shed(bool (*shed)(void *context), void *context) {
        window_shed_ = shed;
        window_shed_context_ = context;
    }
    void ethernet_tx_no_copy(bool on) { __atomic_store_n(&eth_tx_no_copy_, on, __ATOMIC_RELEASE); }
    bool ethernet_tx_take_lane_deferred() {
        return __atomic_load_n(&eth_lane_deferred_flag_, __ATOMIC_RELAXED) &&
               __atomic_exchange_n(&eth_lane_deferred_flag_, false, __ATOMIC_ACQ_REL);
    }
    // Back-pressure for an interface the stack pushes into: a sender whose
    // queue has no room sleeps up to this many microseconds for a completion
    // to make some, then tries once more, in place of an immediate ENOBUFS.
    // 0 (the default) never sleeps. Takes effect at once.
    static constexpr uint32_t ethernet_tx_wait_max = 5000;
    void ethernet_tx_wait_set(uint32_t microseconds) {
        __atomic_store_n(&eth_tx_wait_us_, microseconds > ethernet_tx_wait_max ? ethernet_tx_wait_max : microseconds,
                         __ATOMIC_RELEASE);
    }
    uint32_t ethernet_tx_wait() const { return __atomic_load_n(&eth_tx_wait_us_, __ATOMIC_ACQUIRE); }
    // The same without sleeping, for direct sending: the sender stays on its
    // queue, taking completions and posting what is staged every few
    // microseconds, until there is room or this long has passed. The stack
    // answers a refusal (ENOBUFS) by cutting the connection's window to one
    // segment, so a short stay costs less. It depends on no other thread, so
    // it is safe where the stack runs on the driver's own threads.
    void ethernet_tx_poll_set(uint32_t microseconds) {
        __atomic_store_n(&eth_tx_poll_us_, microseconds > ethernet_tx_wait_max ? ethernet_tx_wait_max : microseconds,
                         __ATOMIC_RELEASE);
    }
    // One pass over both halves, RX first. Used by the diagnostics tests and
    // by any caller that wants a single synchronous service.
    bool ethernet_service(Hca::EthernetQueues &queues);
    // Non-blocking snapshot of the confirmed TX counters under the Ethernet
    // data lock only. False means that lock was busy and the tick retried.
    bool ethernet_try_take_confirmed(Hca::EthernetQueues &queues, uint32_t &packets, uint32_t &bytes);
    void ethernet_reset_confirmed();
    // Copies the oldest staged frame out. The caller serializes with stop and
    // RX polling through the driver's control lock; no provider lock, no BSD
    // call. False means the interface is not admitted or no frame is ready.
    bool ethernet_admitted() const { return hca_ && eth_admitted_ && hca_->transport.ready(); }
    bool ethernet_peek_frame(Hca::EthernetQueues &queues, cx5::EthernetRxRing::View &view);
    void ethernet_retire_frame(Hca::EthernetQueues &queues);
    bool ethernet_peek_frame_shard(Hca::EthernetQueues &queues, unsigned worker, cx5::EthernetRxRing::View &view);
    void ethernet_retire_frame_shard(Hca::EthernetQueues &queues, unsigned worker);
    bool ethernet_take_frame_shard(Hca::EthernetQueues &queues, unsigned worker, uint8_t *frame, size_t capacity,
                                   uint16_t &bytes, cx5::EthernetRxChecksum *checksum = nullptr,
                                   uint8_t *segments = nullptr, uint8_t *queue = nullptr);
    bool ethernet_take_frame(Hca::EthernetQueues &queues, uint8_t *frame, size_t capacity, uint16_t &bytes,
                             cx5::EthernetRxChecksum *checksum = nullptr, uint8_t *segments = nullptr,
                             uint8_t *queue = nullptr);
    // Deferrals, saturations and the transmit offload accounting, latched for
    // registry evidence. These are read without a lock, so a sample may
    // straddle an increment. `offload_requested` counts frames the stack asked
    // us to complete and `offload_refused` the ones dropped because their
    // request did not describe the frame; successful submissions are counted
    // by the queue itself (tx_offload_posted), where the doorbell is rung.
    struct EthernetCounters {
        uint64_t enqueued = 0, full = 0, tx_deferred = 0;
        uint64_t full_descriptors = 0, full_super = 0, full_other = 0;
        uint64_t pressure_attempts = 0, pressure_recovered = 0;
        uint64_t deferred_ethernet = 0, deferred_verbs = 0, dma_blocked = 0;
        uint64_t offload_requested = 0, offload_refused = 0;
        // Lanes: frames posted and completions taken on a sending thread,
        // times a queue was found owned, extra passes an owner ran because
        // it was asked to, and times it gave up with work still asked for.
        uint64_t direct_posts = 0, direct_completions = 0, lane_busy = 0, lane_again = 0, lane_deferred = 0;
        // At a stop: posts and completions taken while flushing, and stops
        // that reached the limit with frames still unsent.
        uint64_t stop_flushed = 0, stop_flush_timeouts = 0;
        // Frames posted with one copy, by the sender.
        uint64_t single_copy_posts = 0;
        // Sends posted without a copy; ones copied because the frame could
        // not say where its bytes lie for the card (too many pieces, memory
        // with no device address); ones copied because the work element
        // could not carry them. Held: such sends not yet completed.
        uint64_t no_copy_posts = 0, no_copy_unplaced = 0, no_copy_refused = 0;
        // Large sends copied because another thread had their queue.
        uint64_t no_copy_staged = 0;
        uint64_t no_copy_staged_why[8]{};
        // Large sends that found their queue taken and were staged by
        // reference, to be posted without a copy by the queue's owner.
        uint64_t no_copy_referenced = 0;
        int64_t no_copy_held = 0;
        uint64_t flows_given = 0, flows_shared = 0;
        // Sends that stayed for room, and the looks they took.
        uint64_t poll_stays = 0, poll_passes = 0;
        // Back-pressure: senders put to sleep, woken by freed room, and
        // woken by the time limit instead.
        uint64_t waits = 0, wait_wakes = 0, wait_timeouts = 0;
    };
    EthernetCounters ethernet_counters() const;
    // Coherent per-lane TX snapshot under the Ethernet data lock. Output may
    // stage concurrently, but lane counters advance only in the service path
    // under this same lock. False means the lock was busy or admission closed.
    struct EthernetTxLane {
        uint32_t sent, completed, errors, sqn;
        uint64_t packets, bytes, offload_posted, lso_posted, lso_fallback, lso_refused;
        uint64_t lso_segments, sq_nop_blocks;
    };
    bool ethernet_try_take_tx_snapshot(Hca::EthernetQueues &queues, EthernetTxLane *lanes, unsigned capacity,
                                       unsigned &count, uint64_t &done_packets, uint32_t &errors, bool &faulted);
    // FIFO occupancy sampled under the spinlock, for registry evidence.
    uint32_t ethernet_tx_pending(Hca::EthernetQueues &queues);
    // Command-lock paths for IPv6 membership; the interface ioctl records the
    // group and programs it here while the data path is live.
    bool ethernet_multicast(Hca::EthernetSteering &steering, const uint8_t mac[6], bool join);
    // The port takes the address the system gives it (a link aggregate gives
    // its members one address) or the card's own again. In order: entry 0
    // of the RoCE address table is taken back from the family, the port's
    // own receive rules are written for the new address, the address and
    // the GID derived from it change, the family's copy of the address is
    // made to agree, every other live entry of the table is written with
    // the new address, and entry 0 is offered again (the port sampler asks
    // once more if the family does not take it at once).
    // Refused as busy, with nothing changed, while a queue pair exists, a
    // process holds a command channel on the port, an address-table entry
    // is still held by old connections or an MTU change is under way: a
    // connection's packets carry the address its entry had when it was
    // made, and a process was told the old address and wrote its rules
    // around it. Refused where a process has a rule for the new address.
    enum class AddressStatus : uint8_t { ok, busy, refused, failed };
    AddressStatus port_address(Hca::EthernetSteering &steering, const uint8_t address[6]);
    // The speeds offered to the peer (0: all), and the link negotiated again.
    AddressStatus port_speeds(uint32_t offer);
    // What the vport context said to the new address list (see the HCA).
    bool port_address_listed() const { return address_listed_; }
    // Promiscuous receive for the system's interface. Remembered, so a
    // table made later gets it too; true when it is in place or will be
    // asked for with the next table, false when a process has the entry.
    bool port_promiscuous(Hca::EthernetSteering &steering, bool on);
    bool port_promiscuous_wanted() const { return promiscuous_wanted_; }
    // The card's link aggregate, for the function that manages it; and how
    // many queue pairs this function has, which decides whether one may be
    // made. See docs/link-aggregation.md.
    enum class LagCommand : uint8_t { create, modify, destroy };
    bool link_aggregate(LagCommand command, unsigned affinity_1, unsigned affinity_2,
                        cx5_command_result *refused = nullptr);
    bool link_aggregate_state(cx5::LagState &state, bool &active);
    unsigned queue_pairs();
    // The RDMA device while the card's ports are one aggregate. `pair`, on
    // the first function: Apple's family takes the device's addresses from
    // the interface named (the bond) instead of the port's own, each queue
    // pair made is given one of the two ports to send on, in turn, and the
    // port is up while either link is. `withdrawn`, on the second: every
    // address is taken away, none is accepted and no queue pair is made, so
    // the port is down to RDMA while Ethernet goes on. `own` is a port by
    // itself. Each change empties the address table and has the family
    // fill it again, as the family does itself when an address of the
    // interface changes. False, with nothing changed, while the device is
    // not bound or not ready, where the caller asks again, and on a build
    // whose family was not seen to keep the name where it is written
    // (aggregate_build).
    // No provider lock may be held: the family calls add_gid and del_gid.
    enum class Aggregate : uint8_t { own, pair, withdrawn };
    bool aggregate(Aggregate role, const char *interface = nullptr);
    Aggregate aggregate_role();
    // The same refill for the pair's device when the bond's addresses
    // changed: the family ignores address events while the addresses come
    // from another interface than the port's.
    bool aggregate_refresh();
    // The other port's link, for the pair's device.
    void aggregate_partner(bool link);
    // Refills of the address table, and queue pairs moved to the error
    // state because their aggregate ended.
    void aggregate_counts(uint64_t &refills, uint64_t &closed);
    // The port's link went down (false) or came up, told from the completion
    // interrupt as firmware reports it, where the event queue was made with
    // that event (Hca::port_events). `notify` must not block or take a
    // lock. Set once, before the interrupt is enabled; null stops it.
    void port_change(void (*notify)(void *, bool), void *context);
    uint64_t port_changes() const { return port_changes_; }
    // Teardown entry that remains valid during quiescence: termination
    // quiesces before cleanup reaches the queues, but a live queue still
    // needs its firmware objects destroyed before the provider is disposed.
    bool ethernet_teardown(Hca::EthernetQueues &queues);
    // MSI-X service support: drain completion events and re-arm the CQs (and
    // the EQ) after a service pass. Both only touch queue DMA and the UAR; no
    // firmware command and no wait for the verbs lock.
    unsigned ethernet_eq_drain(Hca::EthernetQueues &queues, bool &rx, bool &tx);
    bool ethernet_arm(Hca::EthernetQueues &queues, bool rx, bool tx);
    // Same lock discipline for the PCIe counters. Returns false only when the
    // firmware query failed; `sampled` stays false while the device is not ready.
    bool sample_pcie_counters(Hca::PcieCounters &counters, bool &sampled);
    GidStatus gid_status();
    // Sampler-side snapshot that never waits for the data lock; false means
    // busy, and the caller keeps the previous values.
    bool try_gid_status(GidStatus &status);
    bool try_qp_report(::realmlx5_qp_report *out, size_t room, uint32_t &total);
    bool try_holder_report(::realmlx5_holder_report *out, size_t room, uint32_t &total);
    void dispatch_port_event(bool active);
    void quiesce();
    // From here every data call (post, poll, arm) fails at once, and this
    // waits, for a bounded time, until none is in flight: see the definition.
    void refuse_data_calls();
    void admit_data_calls() { __atomic_store_n(&data_refused_, false, __ATOMIC_RELEASE); }
    bool data_refused_ = false;
    // Recovery: the function-level reset, taken with the lock that
    // serializes firmware commands so none is in flight underneath it.
    IOReturn reset_function();
    // Processes that still hold the port: verbs contexts the family has
    // open, and command channels with a connection. After a reset the port
    // is ended only when there are none, since the family will not let go
    // of a device in use.
    unsigned holders();
    // Must be called only AFTER the interface has unregistered and drained all
    // core callbacks. It refuses disposal with any live context or resource.
    bool dispose();
    // The device object replaced by a new one; for one that was unregistered.
    bool renew_device();
    uint64_t device_renewals() const { return device_renewals_; }
    uint64_t mtu_closed() const { return mtu_closed_; }
    void gid_refusals(uint32_t &count, uint32_t &why) const {
        count = gid_refused_;
        why = gid_refused_why_;
    }
    ib_device *device() const { return device_; }
    const void *operations() const { return operations_; }
    // Only frees failed-create objects, never objects still owned by the core.
    // Uncertain DMA cannot be reclaimed until PCI removal is observed.
    bool reclaim_orphans();
    size_t orphan_count() const;

    // A process's own firmware command channel (cx5_user_command.hpp): the
    // way a poll-mode driver creates its queues. The caller has checked that
    // the process is root. A token names one channel and is dead once the
    // channel is closed or the device is being taken down, so a late caller
    // can never reach a freed one.
    enum UserStatus : uint32_t {
        user_ok = 0,
        user_refused = 1,  // not a command a process may issue, or malformed
        user_firmware = 2, // firmware refused; the reply holds its status and syndrome
        user_failed = 3,   // the device did not answer or is going away
        user_full = 4,     // no channel, or no room to record another object
        user_unknown = 5   // no such channel or object
    };
    static constexpr unsigned user_channel_limit = 32, user_object_limit = 4096;
    // `privileged`: opened by an administrator (see Hca::UserContext::plain).
    UserStatus user_open(uint64_t &token, bool privileged = true);
    // The device-resources capability for a channel that owns nothing yet
    // and has one connection: refused otherwise, and where the driver was
    // not told to allow it.
    UserStatus user_steer(uint64_t token);
    // Receive steering for a process: frames to `mac` with `ethertype` go to
    // the receive interface (TIR) the channel created, named by its handle.
    // Refused for a pair the port already has a rule for. The rule is
    // removed by its handle, or when the channel closes.
    static constexpr unsigned user_flow_limit = 8;
    UserStatus user_flow_add(uint64_t token, Hca::EthernetSteering &steering, uint32_t tir, const uint8_t mac[6],
                             uint16_t ethertype, uint32_t &flow);
    UserStatus user_flow_remove(uint64_t token, uint32_t flow);
    // The port for a process that drives its own queues: address, largest
    // packet, carrier, rate. Read from the device now, not from a cache.
    struct UserPort {
        uint8_t mac[6]{};
        uint16_t mtu = 0;
        uint32_t rate_mbps = 0;
        bool carrier = false, active = false, pause = false;
        // Each direction of pause, when the port could be asked (it has carrier).
        bool pause_known = false, pause_receive = false, pause_transmit = false;
    };
    // Another connection joins a channel by its token: the same context,
    // objects, memory and rules. Each holder closes once; the channel and
    // what it owns go with the last.
    // A rule with a match of the process's own (outer headers, firmware's
    // 64-byte layout): frames equal to `value` under `mask` go to the
    // receive interface. The rules see only the frames a user_flow_add
    // without a type and without a receive interface (tir 0) sent to them.
    UserStatus user_match_add(uint64_t token, Hca::EthernetSteering &steering, uint32_t tir,
                              const uint8_t mask[cx5::ethernet_match_bytes],
                              const uint8_t value[cx5::ethernet_match_bytes], uint32_t &flow, bool ahead = false,
                              uint32_t options = 0, uint32_t counter = 0, uint32_t counter_offset = 0);
    // `options` of user_match_add: drop the frame (and then no receive
    // interface: tir 0), or mark what the rule delivers with the 24 bits
    // above. `counter` is the handle of a flow counter of the channel's;
    // where that object is a block of counters, `counter_offset` says which
    // one, and an offset past the block is refused.
    static constexpr uint32_t user_match_drop = 1, user_match_tagged = 2, user_match_tag_shift = 8;
    // The handle names a receive flow table the process made, not a receive
    // interface: matching frames go on to that table.
    static constexpr uint32_t user_match_to_table = 4;
    UserStatus user_match_remove(uint64_t token, uint32_t flow);
    // The way into a transmit table of the process's own: frames it sends
    // from the send queue named by `queue` go to the transmit flow table
    // named by `table` (both handles of this channel), and from there
    // wherever that table's rules send them. Frames from any other send
    // queue, the system's included, are not touched. One per send queue.
    // It goes by its handle, when the send queue or the table is destroyed,
    // or with the channel.
    static constexpr unsigned user_transmit_limit = 64;
    UserStatus user_transmit_add(uint64_t token, uint32_t queue, uint32_t table, uint32_t &flow);
    UserStatus user_transmit_remove(uint64_t token, uint32_t flow);
    UserStatus user_clock(uint64_t token, uint64_t &ticks);
    // A verbs completion queue of the connection's own process, made with a
    // completion channel: its events are also told to the connection.
    UserStatus user_watch_cq(uint64_t token, uint32_t cqn, bool watch);
    // The whole port for one channel: every received frame goes to the
    // rules written with user_match_add and none to macOS, until the channel
    // releases it or closes. The port's own rules are not changed.
    UserStatus user_claim(uint64_t token, Hca::EthernetSteering &steering, bool lacp = false);
    UserStatus user_release(uint64_t token);
    UserStatus user_attach(uint64_t token);
    // Pause frames, each direction. The port's, so the system and RDMA on
    // it get the same; it is not put back when the channel closes.
    UserStatus user_pause(uint64_t token, bool receive, bool transmit);
    // A send rate limit: an entry of the device's table, whose index the
    // process puts in the send queues it creates. Freed by its index, or
    // with the channel after its queues.
    UserStatus user_rate_add(uint64_t token, const uint8_t context[Hca::rate_context_bytes], uint32_t &index);
    UserStatus user_rate_remove(uint64_t token, uint32_t index);
    UserStatus user_port(uint64_t token, UserPort &port);
    UserStatus user_port_counters(uint64_t token, uint64_t counters[Hca::port_counter_count]);
    UserStatus user_port_discards(uint64_t token, uint64_t counters[Hca::port_discard_count]);
    UserStatus user_port_group(uint64_t token, uint8_t group, uint8_t priority, uint8_t out[Hca::port_group_bytes]);
    UserStatus user_port_admin(uint64_t token, const uint8_t *in, size_t in_bytes, uint8_t *out, size_t out_bytes,
                               bool root, uint32_t &device_status, uint32_t &syndrome);
    UserStatus user_module_read(uint64_t token, uint8_t i2c, uint8_t page, uint16_t offset, uint8_t length,
                                uint8_t *out, uint8_t &module_status);
    // Completion events for a channel's queues: `deliver` is called from the
    // completion interrupt with the number of each of the channel's
    // completion queues that reports (a queue reports once per arming, which
    // the process does through its doorbell page). Null stops it; closing
    // the channel stops it too, and no call is in progress once either
    // returns. user_failed where the device has no vector for it.
    UserStatus user_events(uint64_t token, void (*deliver)(void *, uint32_t), void *context);
    // Whatever state the device or the channel is in: no call with this
    // context is in progress or will be made once this returns.
    void user_events_stop(void *context);
    // What `deliver` is called with: a completion queue's number in the low
    // 24 bits, or one of these in the top 8 with nothing below.
    enum : uint32_t { user_event_link_up = 1, user_event_link_down = 2, user_event_removal = 3 };
    // To every channel that listens.
    void user_port_event(uint32_t kind);
    // The doorbell page a channel allocated (ALLOC_UAR, by its handle), as a
    // descriptor the caller maps into the owning process and then releases.
    // Once asked for, the page is freed only when the channel closes.
    UserStatus user_doorbell_page(uint64_t token, uint32_t handle, IOMemoryDescriptor *&page);
    UserStatus user_command(uint64_t token, uint8_t *in, size_t in_bytes, uint8_t *out, size_t out_bytes,
                            uint32_t &handle);
    UserStatus user_destroy(uint64_t token, uint32_t handle);
    // Steering memory for a channel with the device-resources capability
    // (Hca::user_icm_alloc, user_icm_key). The map of what is taken is made
    // on first use and lives as long as this provider.
    UserStatus user_icm_alloc(uint64_t token, uint32_t kind, uint32_t log_bytes, uint32_t &handle, uint64_t &address);
    UserStatus user_icm_key(uint64_t token, uint32_t memory, uint32_t domain, uint32_t &handle, uint32_t &key);
    // Pins a range of the process's memory, maps it for the device and makes
    // it known to firmware under the process's identity. `id` is what the
    // process puts in a queue's create command; `handle` removes it again.
    // Memory still in use by an object cannot be removed (firmware refuses).
    // Four for each of a thousand queue pairs, as a connection stress test
    // of UCX makes them. The table is made on first use.
    static constexpr unsigned user_memory_limit = 4096;
    // How a process's memory was described to firmware: page size (log2),
    // entries, and where the memory begins in the first page.
    struct UserMemoryShape {
        uint32_t log_page = 0, pages = 0, offset = 0;
    };
    // `largest_log_page` (12..30, or 0 for the largest that fits) bounds that
    // page size: a queue placed on the memory declares its own page size, and
    // firmware wants the two to agree.
    UserStatus user_memory_add(uint64_t token, task_t task, uint64_t address, uint64_t length, bool writable,
                               unsigned largest_log_page, uint32_t &handle, uint32_t &id,
                               UserMemoryShape *shape = nullptr);
    UserStatus user_memory_remove(uint64_t token, uint32_t handle);
    // The number of the event queue a process names in its completion queues.
    UserStatus user_event_queue(uint64_t token, uint32_t &number);
    // Destroys what the process left. A channel firmware would not let go of
    // stays for reclaim_orphans.
    UserStatus user_close(uint64_t token);
    // Channels open, and those closed with firmware still holding objects.
    void user_counts(unsigned &open, unsigned &held) const;
    // Regions registered through verbs and the bytes they pin, for the
    // registry: a reading without the lock, good enough to watch.
    void region_counts(unsigned &regions, uint64_t &bytes) const {
        regions = mr_count_;
        bytes = mr_bytes_;
    }
    // Registrations that covered memory their own context already had
    // registered here, and how many bytes of them did.
    void region_overlaps(uint64_t &regions, uint64_t &bytes) const {
        regions = mr_overlaps_;
        bytes = mr_overlap_bytes_;
    }
    // Such bytes held now and the most held at once: each counted on the
    // later registration, until that one is released.
    void region_shared(uint64_t &now, uint64_t &peak) const {
        now = mr_shared_now_;
        peak = mr_shared_peak_;
    }

    static int query_device(void *, void *, void *);
    static int query_port(void *, uint32_t, void *);
    static int immutable(void *, uint32_t, void *);
    static int link_layer(void *, uint32_t);
    static int query_gid(void *, uint32_t, int, void *);
    static int query_pkey(void *, uint32_t, uint16_t, uint16_t *);
    static int add_gid(const void *, void **);
    static int del_gid(const void *, void **);
    static int alloc_context(void *, void *);
    static void dealloc_context(void *);
    static int mmap(void *, void *);
    static int alloc_pd(void *, void *);
    static int dealloc_pd(void *, void *);
    static int create_cq(void *, const void *, void *);
    static int destroy_cq(void *, void *);
    static int create_qp(void *, void *, void *);
    static int modify_qp(void *, void *, int, void *);
    static int query_qp(void *, void *, int, void *);
    static int destroy_qp(void *, void *);
    static int create_srq(void *, void *, void *);
    static int query_srq(void *, void *);
    static int modify_srq(void *, void *, int, void *);
    static int modify_cq(void *, uint16_t, uint16_t);
    static int attach_mcast(void *, void *, uint16_t);
    static int detach_mcast(void *, void *, uint16_t);
    static constexpr unsigned qp_group_limit = 64;
    static int destroy_srq(void *, void *);
    static int post_srq_recv(void *, const AppleRecvWR *, const AppleRecvWR **);
    static int post_send(void *, const AppleSendWR *, const AppleSendWR **);
    static int post_recv(void *, const AppleRecvWR *, const AppleRecvWR **);
    static int poll_cq(void *, int, AppleWC *);
    static int notify_cq(void *, int);
    static void completion_deliver(void *, uint32_t);
    static void object_event(void *, uint8_t, uint32_t);
    static int dma_mr(void *, int, void **);
    static int register_mr(void *, uint64_t, uint64_t, uint64_t, int, void *, void **);
    static int deregister_mr(void *, void *);
    static int reregister_mr(void *, int, uint64_t, uint64_t, uint64_t, int, void *, void *, void **);
    static int alloc_mw(void *, void *);
    static int dealloc_mw(void *);
    static int alloc_xrcd(void *, void *);
    static int dealloc_xrcd(void *, void *);
    static int create_ah(void *, void *, void *);
    static int destroy_ah(void *, uint32_t);

private:
    struct Context;
    struct PD;
    struct CQ;
    struct QP;
    struct SRQ;
    struct MR;
    struct MW;
    struct XRCD;
    struct Guard;
    struct CommandGuard;
    struct UserMemoryEntry {
        UserMemory memory;
        HardwareObject object;
    };
    // A queue pair or a receive pool a process made on the command channel,
    // over memory it registered there: where its work requests are, so that
    // a page fault on one can be read (resolve_fault). Kept beside the
    // channel's objects, one for each, and meaningful only while that
    // object is the queue it was made as.
    struct UserQueue {
        uint8_t kind = 0; // 0 none, 1 queue pair, 2 receive pool
        uint8_t st = 0;   // a queue pair's service: 0 RC, 2 UD, 3 XRC, 5 DC initiator
        uint8_t log_sends = 0, log_receives = 0, receive_shift = 0; // a pool: its entries and their size
        bool own_receives = false, sends = false;
        uint32_t number = 0, memory = 0; // its number, and the registered memory's
        uint64_t offset = 0;             // of the queues in that memory
    };
    static constexpr unsigned user_rate_limit = 8;
    static constexpr unsigned user_match_limit = 256;
    struct UserTransmit {
        bool used = false;
        uint16_t index = 0;
        uint32_t queue = 0, table = 0;
    };
    struct UserMatch {
        bool used = false, ahead = false;
        uint16_t index = 0;
        uint32_t tir = 0, options = 0, counter = 0, counter_offset = 0;
        uint8_t mask[cx5::ethernet_match_bytes]{}, value[cx5::ethernet_match_bytes]{};
    };
    struct UserFlow {
        bool used = false;
        uint8_t mac[6]{};
        uint16_t ethertype = 0;
        uint32_t tir = 0;
    };
    struct UserChannel {
        Hca::UserContext context;
        uint32_t generation = 0;
        bool open = false;
        uint32_t holders = 0;     // connections and joined contexts using it; it closes with the last
        uint32_t connections = 0; // the connections among them
        void *opener = nullptr;   // the task that opened it: only it may join a verbs context to it
        int32_t opener_pid = 0;   // that process, as `realmlx5 rdma procs` names it
        char opener_name[16] = {};
        uint16_t rates[user_rate_limit]{}; // entries of the device's rate table it asked for
        UserMatch *matches = nullptr;      // user_match_limit entries, made on first use
        UserFlow flows[user_flow_limit]{};
        UserTransmit transmits[user_transmit_limit]{};
        UserMemoryEntry *memory = nullptr; // user_memory_limit entries
        UserQueue *queues = nullptr;       // user_object_limit entries, made with the first queue
    };
    // Objects, then memory, then the context. With both locks held.
    bool user_channel_close(UserChannel &channel);
    bool user_channel_empty(UserChannel &channel);
    UserChannel user_channels_[user_channel_limit]{};
    uint32_t user_generation_ = 0;
    uint64_t *icm_bits_[Hca::icm_kinds]{};
    uint32_t icm_blocks_[Hca::icm_kinds]{};
    UserChannel *user_channel(uint64_t token);
    // The port's steering table, as the last flow call named it. It and this
    // provider belong to the same port object and go together.
    Hca::EthernetSteering *user_steering_ = nullptr;
    UserChannel *user_claim_ = nullptr; // the channel that holds the whole port
    // Under events_lock_: who hears about which completion queue.
    struct UserEventTarget {
        void (*deliver)(void *, uint32_t) = nullptr;
        void *context = nullptr;
    };
    // `qp`: the number is a queue pair's, watched for its events (the last
    // receive taken, errors), not a completion queue's.
    struct UserWatch {
        uint32_t cqn = 0;
        uint8_t slot = 0;
        bool used = false, qp = false;
    };
    static constexpr unsigned user_watch_limit = 512;
    static constexpr unsigned user_holder_limit = 64;
    UserEventTarget user_event_targets_[user_channel_limit]{};
    UserWatch user_watch_[user_watch_limit]{};
    void user_watch_set(unsigned slot, uint32_t cqn, bool watch, bool qp = false);
    void user_watch_clear(unsigned slot); // every queue of the channel, and its target
    static void user_event_deliver(void *self, uint32_t cqn);
    bool user_qp_event(uint8_t type, uint32_t qpn);
    int join_refused(uint64_t name, UserChannel *&channel);
    int join_context(Context *context, uint64_t name);
    // With both locks held: every process rule, after the table was rebuilt.
    void user_flows_restore(Hca::EthernetSteering &steering);
    // With both locks held. True when no channel holds anything in firmware.
    bool user_close_all_locked();
    void user_release(UserChannel &channel);
    Hca *hca_ = nullptr;
    CQMappingQuota *mapping_quota_ = nullptr;
    ib_device *device_ = nullptr;
    uint64_t device_renewals_ = 0, mtu_closed_ = 0;
    char network_name_[16]{};
    // Addresses the family offered and this provider would not take, and why (bits, see add_gid).
    uint32_t gid_refused_ = 0, gid_refused_why_ = 0;
    void fill_device(ib_device *, const Hca &);
    // lock_ guards provider state and the short data path (post/poll); firmware
    // commands additionally take command_lock_, serializing Hca input/output
    // buffers and the command queue. Always acquire command_lock_ before lock_; never wait for command
    // ownership while holding lock_.
    IOLock *lock_ = nullptr, *command_lock_ = nullptr;
    // Ethernet mode, admission and confirmed-counter baseline. Order is
    // command_lock_ -> eth_lock_ -> lock_; no holder of eth_lock_ waits for
    // lock_ or for a firmware command.
    IOLock *eth_lock_ = nullptr;
    // Leaf spinlock for the frame FIFO only: output() reserves a slot, copies
    // outside it and publishes, so it never sleeps and never discards a frame
    // for contention. Only O(1) bookkeeping runs under it, and nothing else is
    // acquired while it is held.
    IOSimpleLock *eth_fifo_lock_ = nullptr;
    // One per send queue, for that queue's staging ring: a leaf, taken alone
    // or inside eth_fifo_lock_. Senders on different queues share nothing
    // per frame but two counters.
    IOSimpleLock *eth_txq_lock_[Hca::EthernetQueues::ethernet_tx_queues_max]{};
    // Set only after an ip start succeeded; cleared before stop and
    // quiescence. output() and the timer read it without a lock.
    SharedFlag eth_admitted_{false};
    // Monotonic admission generation. Output pins this, MTU, TSS and live SQ
    // count under the FIFO lock before reading the frame prefix, then must see
    // the same generation again before it reserves a slot.
    uint64_t eth_epoch_ = 0;
    uint64_t eth_enqueued_ = 0;
    uint64_t eth_full_descriptors_ = 0, eth_full_super_ = 0, eth_full_other_ = 0;
    uint64_t eth_pressure_attempts_ = 0, eth_pressure_recovered_ = 0;
    uint64_t eth_deferred_ethernet_ = 0, eth_deferred_verbs_ = 0, eth_dma_blocked_ = 0;
    // Frames whose checksum completion the stack requested, and frames refused
    // because the request did not describe them.
    uint64_t eth_offload_requested_ = 0, eth_offload_refused_ = 0;
    uint64_t sampler_attempts_ = 0, sampler_command_busy_ = 0, sampler_provider_busy_ = 0, sampler_publish_busy_ = 0,
             sampler_failures_ = 0;
    // Threads between reserve and publish, and owners of a send queue. Stop
    // clears admission and then waits for none, so no producer can overwrite
    // a slot of the next generation. A thread raises its own counter and
    // then reads admission; no lock, and no memory every sender writes.
    cx5::PinShards eth_tx_pins_;
    // Lanes: what was asked for, and what the admitted engine runs with
    // (written under eth_fifo_lock_ before admission, constant while
    // admitted). A lane owner holds one eth_tx_pins_ pin for its pass.
    bool eth_tx_lanes_wanted_ = false, eth_tx_lanes_ = false, eth_lane_deferred_flag_ = false;
    bool eth_tx_single_copy_ = false;
    bool eth_tx_no_copy_ = false;
    uint64_t mtu_reserve_waits_[2]{};
    bool (*window_shed_)(void *context) = nullptr;
    void *window_shed_context_ = nullptr;
    uint64_t eth_no_copy_staged_why_[8]{};
    uint64_t eth_no_copy_posts_ = 0, eth_no_copy_unplaced_ = 0, eth_no_copy_refused_ = 0, eth_no_copy_staged_ = 0,
             eth_no_copy_referenced_ = 0;
    // Which send queue each flow was given: time of last use, 16 bits of the
    // flow's hash, the engine it was given in, the queue. A flow keeps its
    // queue while it sends, so its frames stay in order.
    static constexpr unsigned eth_tx_flows = 1024;
    bool eth_tx_flow_spread_ = false;
    uint32_t eth_tx_flow_next_ = 0;
    uint64_t eth_tx_flow_given_ = 0, eth_tx_flow_shared_ = 0;
    uint64_t eth_tx_flow_[eth_tx_flows]{};
    uint64_t eth_single_copy_posts_ = 0;
    // 0 or an errno when it took the frame; -1 when the staging path must.
    int ethernet_tx_post_single(Hca::EthernetQueues &queues, unsigned index, const cx5::EthernetFrameSource &frame,
                                uint32_t limit, uint32_t maximum, uint16_t &bytes);
    EthernetTxHandoff eth_tx_handoff_ = nullptr;
    void *eth_tx_handoff_context_ = nullptr;
    static constexpr unsigned ethernet_tx_flush_ms = 30;
    uint64_t eth_stop_flushed_ = 0, eth_stop_flush_timeouts_ = 0;
    uint64_t eth_direct_posts_ = 0, eth_direct_completions_ = 0, eth_lane_busy_ = 0, eth_lane_again_ = 0,
             eth_lane_deferred_ = 0;
    // Senders asleep for room, per send queue; the address of an entry is
    // the event they sleep on. eth_wait_lock_ is taken with no other provider
    // lock held, and only eth_fifo_lock_ is taken inside it.
    IOLock *eth_wait_lock_ = nullptr;
    uint32_t eth_tx_wait_us_ = 0, eth_tx_poll_us_ = 0;
    static constexpr uint32_t ethernet_tx_poll_step_us = 5;
    uint64_t eth_poll_stays_ = 0, eth_poll_passes_ = 0;
    uint32_t eth_tx_waiters_[Hca::EthernetQueues::ethernet_tx_queues_max]{};
    uint64_t eth_tx_waits_ = 0, eth_tx_wait_wakes_ = 0, eth_tx_wait_timeouts_ = 0;
    bool ethernet_tx_pin(const uint64_t *expected_epoch);
    void ethernet_tx_unpin();
    void ethernet_tx_lane_run(Hca::EthernetQueues &queues, unsigned index, EthernetTxPass &pass, bool sender);
    uint32_t ethernet_tx_lane_post_staged(Hca::EthernetQueues &queues, unsigned index, bool &blocked);
    bool ethernet_tx_wait_room(Hca::EthernetQueues &queues, unsigned index, uint64_t epoch, uint32_t bytes,
                               uint32_t microseconds);
    void ethernet_tx_wake(unsigned index);
    void ethernet_tx_wake_all();
    uint8_t ethernet_vector_ = 0xff, ethernet_vector1_ = 0xff;
    void *network_ = nullptr;
    bool gid_live_ = false;

public:
    // Slot 0 is the default hardware-address GID (gid_live_). Slots 1.. hold
    // the interface addresses the RDMA family adds as it tracks them.
    static constexpr unsigned gid_slots = 16;

private:
    // retained: the family deleted the entry while connections were sending
    // from it. The adapter keeps it programmed until the last one is gone; it
    // accepts no new connection meanwhile. Slot 0 uses only this flag.
    struct GidSlot {
        bool live = false, retained = false;
        uint8_t gid[16]{};
    };
    GidSlot gid_table_[gid_slots]{};
    bool gid_wanted_ = false;
    // An address change is between taking entry 0 back and offering it
    // again; the sampler leaves the entry alone meanwhile.
    bool address_changing_ = false, address_listed_ = false, promiscuous_wanted_ = false;
    bool address_busy_locked() const;
    unsigned close_queue_pairs_locked(Hca *hca);
    // One address change or one refill of the address table at a time;
    // taken before every other provider lock, and never by a callback.
    IOLock *address_lock_ = nullptr;
    // 26C91 ib_device: the name of the interface the family reads the
    // device's addresses from when it is not the bound one (its
    // _ib_uverbs_set_alt_ndev_name writes it; ib_device_get_resolver_ifp
    // reads it), 16 bytes, empty for none.
    static constexpr size_t source_name_at = 0x938, source_name_bytes = 16;
    Aggregate aggregate_ = Aggregate::own;
    char aggregate_source_[source_name_bytes]{};
    bool partner_link_ = false;
    uint8_t aggregate_turn_ = 0;
    uint64_t aggregate_refills_ = 0, aggregate_closed_ = 0;
    void aggregate_refill(bool fill);
    bool port_up_locked(bool raw) const { return raw || (aggregate_ == Aggregate::pair && partner_link_); }
    void (*port_notify_)(void *, bool) = nullptr;
    void *port_notify_context_ = nullptr;
    uint64_t port_changes_ = 0;
    bool gid_in_use_locked(unsigned index) const;
    void release_gid_locked(unsigned index);
    uint64_t gid_adds_ = 0, gid_deletes_ = 0;
    // Written under lock_ by quiesce/start, read by the packet service paths
    // under eth_lock_: atomic so neither side sees a torn or stale value.
    SharedFlag quiescing_{false};
    // Last confirmed Ethernet transmit counters published to ifnet. The
    // baseline is reset when a new ip generation starts.
    uint64_t ethernet_tx_reported_packets_ = 0, ethernet_tx_reported_bytes_ = 0;
    // Last firmware-confirmed port state, refreshed by sample_port (500 ms
    // timer) and read by query_port without issuing firmware of its own.
    bool port_active_ = false, port_valid_ = false;
    // The link's rate as a sampler that reads the port's media last saw it,
    // for query_port's width and speed; zero while the link is down or the
    // rate is not known. A sampler that only watches the state issues no
    // media command, so it can only forget the rate, never learn it.
    uint32_t port_rate_mbps_ = 0;
    void port_rate_locked(bool link, const Hca::PortMedia *media);
    enum class MtuStage : uint8_t { none, reserved, faulted, staging, applied, restored };
    const void *mtu_ifnet_ = nullptr;
    uint32_t mtu_index_ = 0;
    uint16_t mtu_current_ = 0, mtu_maximum_ = 0, mtu_target_ = 0;
    // Provider binding generations only; independent of driver capability and
    // engine generations. Changed admission needs a legal successor below
    // UINT64_MAX-1; restored generation is immutable per rollback.
    uint64_t mtu_generation_ = 0, mtu_serial_ = 0;
    uint64_t mtu_restored_generation_ = 0;
    MtuStage mtu_stage_ = MtuStage::none;
    bool mtu_attempted_ = false, mtu_hw_touched_ = false, mtu_original_valid_ = false;
    uint16_t mtu_original_maximum_ = 0, mtu_original_admin_ = 0, mtu_original_oper_ = 0, mtu_original_vport_ = 0;
    Hca::MtuReadback mtu_target_readback_{};
    // Exact final verification claim. Settlement is command-free and requires
    // all of these fields plus the active lease to match.
    bool mtu_claim_valid_ = false;
    uint64_t mtu_claim_token_ = 0, mtu_claim_binding_generation_ = 0;
    uint64_t mtu_claim_settle_generation_ = 0;
    uint16_t mtu_claim_bytes_ = 0;
    Hca::MtuReadback mtu_claim_readback_{};
    bool mtu_binding_locked() const;
    bool mtu_control_binding_locked() const;
    bool mtu_lease_locked(const MtuLease &) const;
    bool mtu_lease_control_locked(const MtuLease &) const;
    bool mtu_authority_locked(const MtuLease &, const MtuWriteAuthority &) const;
    bool mtu_readback_matches(const Hca::MtuReadback &, uint16_t maximum_mtu, uint16_t bytes) const;
    void mtu_clear_claim_locked();
    bool verify_mtu_impl(const MtuLease &, uint32_t bytes, uint64_t generation, bool explicit_generation);
    bool rdma_attached_locked() const {
        if (mtu_target_) return false;
        // Any usable entry carries RDMA, not only the default one.
        bool any = gid_live_;
        for (const auto &slot : gid_table_)
            any = any || slot.live || slot.retained;
        return network_ && any;
    }
    alignas(8) uint8_t operations_[ops_bytes]{};
    Context *contexts_ = nullptr;
    PD *pds_ = nullptr;
    CQ *cqs_ = nullptr;
    QP *qps_ = nullptr;
    SRQ *srqs_ = nullptr;
    MR *mrs_ = nullptr;
    unsigned mr_count_ = 0;
    uint64_t mr_overlaps_ = 0, mr_overlap_bytes_ = 0, mr_shared_now_ = 0, mr_shared_peak_ = 0;
    bool resolve_fault(const uint8_t *fault);
    bool fault_whole_ = false; // the fault being answered was a read's: page_in(whole)
    void user_queue_made(UserChannel &channel, uint32_t handle, const uint8_t *in, size_t in_bytes, const uint8_t *out);
    // The queue a process made with that number, and the memory it is in.
    const UserQueue *user_queue(uint8_t kind, uint32_t number, const UserMemory *&memory) const;
    bool page_in(MR *mr, uint64_t address, uint64_t length, bool whole = false, bool writes = false);
    bool page_out_one();
    void after_fault();
    uint64_t paged_bytes() const;
    uint64_t fault_tick_ = 0, paged_in_ = 0, paged_out_ = 0, faults_resolved_ = 0, faults_failed_ = 0;
    uint64_t paged_ahead_ = 0, paged_trimmed_ = 0, resolve_ns_ = 0, resume_ns_ = 0, after_ns_ = 0;
    MR *fault_mr_ = nullptr;
    uint64_t fault_from_ = 0, fault_bytes_ = 0; // what the fault being answered mapped last
    uint32_t fault_failure_ = 0; // where the last unresolved fault stopped: step<<28 | IOReturn's low bits
    uint64_t mr_bytes_ = 0;      // bytes of the regions registered through verbs, in whole pages
    MW *mws_ = nullptr;
    XRCD *xrcds_ = nullptr;
    // Memory regions by key, for the scatter entries of every kernel post.
    // QPs and CQs by the address of the core's wrapper, which is all a post
    // or a poll callback carries: those two paths must not walk a list of
    // thousands. An object is listed there exactly while its `core` is set.
    // All three tables are allocated by prepare and released by dispose.
    cx5::HeapPointerIndex<MR, mr_limit> mr_index_{};
    cx5::HeapPointerIndex<QP, resource_limit, const void *> qp_cores_{};
    cx5::HeapPointerIndex<CQ, resource_limit, const void *> cq_cores_{};
    // Context UARs whose mapping descriptors outlived the context, awaiting
    // DEALLOC_UAR once the last descriptor is gone (command lock held).
    UarLease *orphan_uars_ = nullptr;
    uint64_t uar_leaks_ = 0;
    bool ready() const;
    uint64_t completion_interrupts_ = 0, completion_events_ = 0, completion_strays_ = 0, completion_arms_ = 0;
    IOLock *events_lock_ = nullptr;
    CQ *event_cqs_ = nullptr;
    bool completion_closed_ = false;
    QP *event_qps_ = nullptr;
    SRQ *event_srqs_ = nullptr;
    uint64_t object_events_ = 0, object_event_strays_ = 0;
    uint32_t last_object_event_ = 0;
    void event_list(CQ *, bool);
    void event_list(QP *, bool);
    void event_list(SRQ *, bool);
    static AppleProvider *owner(const void *device);
    Context *context(const void *udata);
    void put_context(Context *);
    void release_uar(Context *);
    void sweep_orphan_uars();
    // Both require the command lock and the provider lock.
    unsigned orphan_context_objects(Context *);
    bool reclaim_orphans_locked();
    void forget(PD *);
    void forget(CQ *);
    void forget(QP *);
    void forget(SRQ *);
    void forget(MR *);
    void forget(MW *);
    void forget(XRCD *);
    // Single unwind for a failed prepare and for dispose.
    void release_locks();
};
} // namespace cx5_native
