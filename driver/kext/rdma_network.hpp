// SPDX-License-Identifier: Apache-2.0
// clang-format off
// Not formatted: the offline fixtures in tests/fixtures/managed_multicast and
// tests/fixtures/managed_stats lift code out of this file by its exact lines.
#pragma once
#include <IOKit/IOService.h>
#include <net/kpi_interface.h>
#include <string.h>
#include "cx5_ethernet_queue.hpp"
#include "managed_multicast.hpp"
#include "ethernet_capabilities.hpp"
#include "rx_handoff.hpp"
#include "wire_credit.hpp"

namespace cx5_native {
struct ManagedMulticastFailure {
    uint64_t generation=0, work=0, list=0, off_revision=0;
    bool valid=false;
};
struct ManagedMulticastStatus {
    uint64_t generation=0, work=0;
    uint64_t latest_list=0, accepted_list=0, applied_work=0;
    uint64_t list_generation=0;
    bool mode=false, list_pending=false, invalid=false, applying=false;
    bool reconciled=false;
    ManagedMulticastFailure firmware_failure{};
    ManagedMulticastFailure withdrawal_failure{};
};

// Callbacks from the BSD interface into the driver's ordinary Ethernet path.
// Function pointers keep this file independent of the provider and HCA; the
// kernel implementation supplies trampolines, and tests can substitute them.
struct NetworkDataPath {
    void *context = nullptr;
    // Stages one complete L2 frame. Returns 0, ENOBUFS (saturated), EMSGSIZE
    // (refused frame) or ENETDOWN. Never blocks for the data lock.
    int (*transmit)(void *context, const cx5::EthernetFrameSource &frame,
                    uint16_t &bytes) = nullptr;
    // Opportunistic pump after output(); must not sleep or issue firmware.
    void (*service)(void *context) = nullptr;
    // Programs an IPv6/IPv4 multicast group; called with the command lock.
    bool (*multicast)(void *context, const uint8_t mac[6], bool join) = nullptr;
    bool (*live)(void *context) = nullptr;
    // Optional: the address at which the card reads `bytes` of memory at
    // this physical address, all within one page. False when it has none;
    // the frame is then copied. Must not sleep.
    bool (*send_address)(void *context, uint64_t physical, uint32_t bytes,
                         uint64_t &dma) = nullptr;
    // Optional, where send_address has none (behind an IOMMU): map these
    // whole pages, by physical address, for the card to read for as long
    // as `packet` is held, in one call, and give each one's address. The
    // mapping belongs to the packet: send_forget undoes it, and is called
    // for each packet before it is freed. May sleep.
    bool (*send_map)(void *context, void *packet, const uint64_t *pages,
                     uint32_t count, uint64_t *dma) = nullptr;
    void (*send_forget)(void *packet) = nullptr;
};

// A BSD address interface for an RDMA port. It carries the physical HCA MAC
// and follows the HCA link. Ordinary Ethernet service is enabled separately
// for the ip stage; the RDMA GID, verbs binding and the ifnet itself survive
// an administrative stop and are removed only at driver shutdown. RoCE
// payloads use the real RC queues; this path is never a tunnel.
class RdmaNetwork {
public:
    // Borrow the system-owned enN ifnet. This layer owns only its own
    // ifnet_reference; it never attaches, detaches or changes flags on it.
    bool attachManaged(ifnet_t interface,const uint8_t mac[6],uint16_t mtu,
                       ManagedCapabilities *capabilities,uint64_t epoch,
                       uint64_t generation,bool admin_up);
    bool managedAdmin(bool up);
    bool managedSetLro(bool enable);
    bool managedRenew(uint64_t fresh_generation);
    bool managedMtuBinding(ifnet_t interface,uint16_t current) const;
    void managedMtuCommitted(uint16_t mtu) { managed_mtu_=mtu; }
    errno_t outputManaged(mbuf_t packets);
    bool managedColdMask(uint32_t required,uint32_t forbidden,uint32_t mtu) const;
    bool managedActiveMask(uint32_t required,uint32_t forbidden,uint32_t mtu) const;
    void bind(const NetworkDataPath &path) { path_=path; }
    bool detach();
    // Add/withdraw IFNET_LRO|IFNET_LRO_NUM_SEG with rollback. Only the
    // verified raw path calls this; a readback disagreement restores the
    // previous mask or latches a fault, and the caller never publishes a
    // state the interface did not accept.
    bool set_lro(bool enable);
    bool lro_advertised() const;
    bool lro_offload_faulted() const { return lro_offload_fault_; }
    // Raw path state is per interface. The guard verifies the anchor-relative
    // sites and their prologues; nothing is called unless the request passes.
    bool lro_raw_guard();
    bool lro_raw_request(bool enable);
    bool lro_delivery_available() const;
    // The raw request stands but the kernel's two functions were not found:
    // frames are delivered one at a time and neither address is ever called.
    bool lro_passthrough() const { return lro_passthrough_; }
    // The stack can be told a merged packet's segment count: what the
    // registry reports as the KPI being there.
    bool lro_count_available() const { return lro_delivery_available() && !lro_passthrough_; }
    uint64_t lro_raw_faults() const { return lro_raw_fault_count_; }
    bool lro_raw_faulted() const { return lro_raw_faulted_; }
    void lro_raw_clear();
    // One-shot lab fault: the next real aggregate's metadata callback still
    // calls the normal setter and getter, then treats the readback as a
    // disagreement once. Armed only while guarded delivery is available, and
    // consumed exactly once. No raw address, packet field or KPI is altered.
    bool lro_test_fault_arm();
    bool lro_test_fault_armed() const { return lro_test_fault_armed_; }
    void lro_test_fault_clear() { lro_test_fault_armed_=false; }
    // Stop delivering through the raw path while keeping the observed fault
    // count visible to the owner. A later raw request or lro_raw_clear()
    // resets it.
    void lro_raw_disable();
    void data_path(bool enable) {
        __atomic_store_n(&data_live_,enable,__ATOMIC_RELEASE);
    }
    bool data_path() const {
        return __atomic_load_n(&data_live_,__ATOMIC_ACQUIRE);
    }
    // Attached and administratively up, independent of whether the ordinary
    // data path is running. Profile selection and its cold preflight use this;
    // only activation and live publication use the data-path gate below.
    bool attached_admin_up() const {
        return interface_ && attached_ &&
            __atomic_load_n(&if_up_,__ATOMIC_ACQUIRE);
    }
    // The admission gate prepare_rx() applies, exposed so a timed or parallel
    // caller can skip an optional allocation/copy while the interface is
    // admin-down. Reads driver flags only and takes no locks.
    bool rx_prepare_admitted() const {
        return attached_admin_up() &&
            __atomic_load_n(&data_live_,__ATOMIC_ACQUIRE);
    }
    // Offload mask actually installed by attach(). The named profile checks
    // this stored value; it never calls BSD or copies statistics.
    uint32_t offloads() const { return offload_; }
    // Count one abandoned retry head exactly once, using the last stage/error.
    void note_rx_retry_drop(uint16_t bytes, cx5::EthernetReceiveStage stage,
                            int error);
    // Parent-owned list under construction. submit_rx() consumes or frees the
    // mbuf chain and resets the batch; callers never free it themselves.
    struct RxBatch {
        static constexpr unsigned max_items=8;
        static constexpr uint32_t max_l2_bytes=256u*1024u;
        struct Item {
            uint16_t l2=0;
            uint32_t l3=0;
            cx5::EthernetRxChecksum claim=cx5::EthernetRxChecksum::none;
            uint8_t segments=0;
            uint8_t lane=0; // hardware receive queue, which owns a flow's order
        };
        mbuf_t head=nullptr, tail=nullptr;
        Item items[max_items]{};
        unsigned count=0;
        uint32_t l2=0;
        bool has_room(uint16_t bytes) const {
            return count<max_items && l2+bytes<=max_l2_bytes;
        }
    };
    // One frame's allocation and byte copy, performed ahead of the parent's
    // metadata and delivery. copy_rx() is nonblocking, touches no shared
    // state and never retains the ring view. On success packet is the single
    // owned mbuf; on failure packet is null and stage/error name the allocate
    // or copy step. A record that already owns a packet is refused with EBUSY:
    // the packet is never overwritten or freed there, while stage/error record
    // the refusal so prepare_rx() consumes and clears it as a failed copy.
    // prepare_rx() consumes a supplied copy on every return, delivered or not.
    struct RxCopy {
        mbuf_t packet=nullptr;
        uint16_t bytes=0;
        cx5::EthernetReceiveStage stage=cx5::EthernetReceiveStage::none;
        int error=0;
    };
    // Allocate one mbuf and copy the whole frame into it. A failed or partial
    // copyback frees the mbuf, so a failed copy never escapes with a packet.
    // submit_rx must be one at a time for the port while this is true: while
    // it is still learning whether the stack counts the lists it is given,
    // and for the worker hand-off. Afterwards lists may be submitted from
    // several threads at once.
    bool submit_rx_serial() const {
        return handoff_.required() || __atomic_load_n(&rx_credit_mode_,__ATOMIC_ACQUIRE)==rx_credit_learning;
    }
    static bool copy_rx(RxCopy &copy, const cx5::EthernetRxRing::View &view);
    // The same result with no copy: the frame's bytes are already in
    // `buffer` (a RxLoanPool buffer, which view.data points into) and the
    // buffer becomes the packet's storage. True: the buffer is the stack's
    // and comes back through the pool. False: it is still the caller's.
    // The packet is a chain of pieces of at most `piece` bytes each.
    static bool loan_rx(RxCopy &copy, const cx5::EthernetRxRing::View &view, uint8_t *buffer, uint32_t piece);
    static void discard_rx_copy(RxCopy &copy);
    enum class RxPrepState : uint8_t { prepared, retryable, terminal };
    // With copy==nullptr this is the original serial path. With a supplied
    // copy, its allocation and byte copy replace the policy's own; metadata,
    // frame policy and delivery are unchanged. Ownership passes in exactly
    // once and the copy is empty when this returns.
    RxPrepState prepare_rx(RxBatch &batch, const cx5::EthernetRxRing::View &view,
                           cx5::EthernetReceiveStage &stage, int &error,
                           RxCopy *copy=nullptr);
    errno_t submit_rx(RxBatch &batch);
    // With the worker hand-off in force, for a thread that holds no driver
    // lock and is the only one delivering its receive queues: the list goes
    // to the stack on this thread, with no second thread in between. False
    // when the hand-off is not in force; the list is then untouched.
    bool submit_rx_own_thread(RxBatch &batch);
    bool handoff_required() const { return handoff_.required(); }
    void credit_rx(const RxBatch::Item &it);
    // Synchronous input: started before the interface can attach, and the only
    // route to the stack from then on. See rx_handoff.hpp.
    bool handoff_start(unsigned lanes);
    void handoff_cancel();
    void handoff_stop();
    RxHandoff::Totals handoff_totals() const { return handoff_.totals(); }
    // Frames the stack sent while the interface was not up; they were freed.
    uint64_t out_down() const { return __atomic_load_n(&out_down_,__ATOMIC_RELAXED); }
    // Whether a frame refused for want of room is reported to the stack.
    void out_full_quiet(bool on) { __atomic_store_n(&out_full_quiet_,on,__ATOMIC_RELAXED); }
    uint64_t out_full_untold() const { return __atomic_load_n(&out_full_untold_,__ATOMIC_RELAXED); }
    uint64_t handoff_refused() const {
        return __atomic_load_n(&handoff_refused_,__ATOMIC_RELAXED);
    }
    errno_t handoff_submit(RxBatch &batch);
    void handoff_deliver(mbuf_t head,unsigned packets,uint32_t bytes);
    const char *name() const { return name_; }
    struct Statistics {
        uint64_t in_packets=0,in_bytes=0,in_errors=0,in_dropped=0;
        // Frames delivered with a hardware checksum claim recorded on the
        // packet. Counted where the annotation succeeded, so it proves BSD
        // received the claim rather than that the driver staged one.
        uint64_t in_claims_ipv4=0,in_claims_ipv6=0;
        // Aggregates actually delivered (not merely staged), their wire
        // segment count and the L3 bytes handed to the stack.
        uint64_t in_lro_aggregates=0,in_lro_segments=0,in_lro_bytes=0;
        uint64_t out_packets=0,out_bytes=0,out_errors=0;
    };
    Statistics statistics() const { return statistics_; }
    // Receive-only counters. TX counters advance in BSD output callbacks
    // without control_, so receive sampling must not copy them by value.
    struct RxStatistics {
        uint64_t in_packets=0,in_bytes=0,in_errors=0,in_dropped=0;
        uint64_t in_claims_ipv4=0,in_claims_ipv6=0;
        uint64_t in_lro_aggregates=0,in_lro_segments=0,in_lro_bytes=0;
    };
    RxStatistics rx_statistics() const {
        RxStatistics out;
        out.in_packets=statistics_.in_packets;
        out.in_bytes=statistics_.in_bytes;
        out.in_errors=statistics_.in_errors;
        out.in_dropped=statistics_.in_dropped;
        out.in_claims_ipv4=statistics_.in_claims_ipv4;
        out.in_claims_ipv6=statistics_.in_claims_ipv6;
        out.in_lro_aggregates=statistics_.in_lro_aggregates;
        out.in_lro_segments=statistics_.in_lro_segments;
        out.in_lro_bytes=statistics_.in_lro_bytes;
        return out;
    }
    // Narrow scalar read for layout publication; never copies the struct.
    uint64_t rx_delivered() const { return statistics_.in_packets; }
    // Receive-side failures by stage. The policy distinguishes an allocation,
    // copy or framing refusal (the frame bytes still exist and could be
    // retried) from an ifnet_input failure (the mbuf is already consumed).
    struct RxFailures {
        uint64_t allocate=0, copy=0, frame=0, deliver=0;
        uint64_t short_frames=0, jumbo_frames=0, other_frames=0;
        int last_error=0; uint32_t last_bytes=0; uint8_t last_stage=0;
    };
    RxFailures rx_failures() const { return rx_failures_; }
    // Confirmed transmit: called once per valid SQ completion, never for a
    // frame that was merely staged in the software FIFO.
    void confirm_output(uint32_t packets,uint32_t bytes);
    // The interface's own running totals as the system keeps them, and an
    // addition to them for traffic that never passed through the system.
    bool interface_totals(cx5::WireTotals &totals) const;
    void credit_wire(const cx5::WireTotals &add);
    // True while the stack holds this multicast membership. Kept across a
    // data-path stop so a later start programs the same groups.
    uint32_t multicast_count() const { return multicast_count_; }
    bool multicast_address(uint32_t index,uint8_t mac[6]) const {
        if (!mac || index>=multicast_count_) return false;
        memcpy(mac,multicast_[index],6); return true;
    }
    // Activation programs the protected desired table against a separate
    // installed table. Live callbacks serialize on the same lock, so a
    // contended notification is applied by its own owner rather than lost.
    // Returns false on a bounded contention/dirty failure or a program step
    // failure; a genuine firmware refusal is not retried without bound.
    bool multicast_activate();
    // Administrative/handoff reconcile for a desired table that was updated
    // while the data path was down. Runs in sleepable context, never on the
    // packet-service workloop.
    bool multicast_reconcile();
    bool multicast_dirty() const {
        if (managed_) {
            const auto status=managed_multicast_status();
            return !status.reconciled || status.list_pending || status.invalid;
        }
        return __atomic_load_n(&multicast_dirty_,__ATOMIC_ACQUIRE);
    }
    // True only inside multicast_activate, so the ordinary admission callback
    // can program the new steering table before the stage becomes ip.
    bool multicast_programming() const {
        return __atomic_load_n(&multicast_programming_,__ATOMIC_ACQUIRE);
    }
    // Desired and installed agree and no callback snapshot/apply is in
    // flight. A failed or contended callback advances the generation and/or
    // keeps a pending reference, so a positive readback cannot race it.
    bool multicast_reconciled() const {
        if (managed_) return managed_multicast_status().reconciled;
        return __atomic_load_n(&multicast_pending_,__ATOMIC_ACQUIRE)==0 &&
            !multicast_dirty() &&
            __atomic_load_n(&multicast_applied_generation_,__ATOMIC_ACQUIRE)==
            __atomic_load_n(&multicast_generation_,__ATOMIC_ACQUIRE);
    }
    // Managed enN multicast policy. Callbacks copy synchronously and never
    // program hardware; only the designated transition worker calls apply().
    bool managed_init(const uint8_t mac[6]);
    void managed_finish();
    uint64_t managed_new_steering();
    bool managed_retire(uint64_t generation);
    bool managed_multicast_set_mode(bool on);
    bool managed_multicast_replace(const uint8_t (*groups)[6],uint32_t count);
    bool managed_multicast_capture(ifnet_t interface,bool initial_seed);
    bool managed_multicast_apply(uint64_t generation);
    bool managed_multicast_withdraw(uint64_t generation);
    ManagedMulticastStatus managed_multicast_status() const;

    // Actual interface state for profile readiness and publication. These are
    // BSD getters, never a copy of the cached offload_ mask.
    uint32_t actual_offloads() const;
    uint32_t actual_mtu() const;
private:
    uint64_t managed_begin_list();
    bool managed_finish_list(uint64_t token,
                             const ManagedMulticastNormalizer &normalized,
                             bool capture);
    bool managed_program_delta(const uint8_t (*desired)[6],uint32_t desired_count,
                               uint8_t (*installed)[6],uint32_t &installed_count);
    static void *packet_next(void *,void *packet);
    static uint32_t packet_length(void *,void *packet);
    static size_t packet_read(void *,void *packet,uint64_t offset,uint8_t *destination,
                              size_t length);
    static void packet_release(void *,void *packet);
    // The checksum requests the stack attached to this packet, translated into
    // the driver's own flags. The stack reports only which checksums are
    // unfinished; the header offsets are derived from the frame later, so a
    // flag that does not fit the frame is refused there, never trusted here.
    static bool packet_offload(void *,void *packet,cx5::EthernetTxMetadata &metadata);
    static size_t packet_pieces(void *context,void *packet,uint64_t offset,uint32_t length,
                                cx5::EthernetTxPiece *out,size_t capacity);
    errno_t raw_set_lro(mbuf_t mbuf,uint8_t segments);
    errno_t raw_get_lro(mbuf_t mbuf,uint8_t *segments,uint8_t *duplicates);
    void count_rx_failure(cx5::EthernetReceiveStage stage,int error,uint16_t bytes);
    ifnet_t interface_=nullptr;
    ManagedCapabilities *capabilities_=nullptr;
    uint64_t capabilities_epoch_=0, capabilities_generation_=0;
    uint16_t managed_mtu_=0;
    bool managed_=false;
    RxHandoff handoff_{};
    IOLock *handoff_probe_lock_=nullptr;
    uint8_t handoff_credit_=0; // 0 unknown, 1 the stack counts, 2 the driver does
    uint64_t handoff_refused_=0;
    uint64_t out_down_=0;
    uint64_t out_full_untold_=0;
    bool out_full_quiet_=false;
    uint32_t offload_=0;
    bool lro_raw_requested_=false;
    bool lro_passthrough_=false;
    bool lro_raw_faulted_=false;
    bool lro_offload_fault_=false;
    uintptr_t lro_raw_set_=0,lro_raw_get_=0;
    uint64_t lro_raw_fault_count_=0;
    bool lro_test_fault_armed_=false;
    bool attached_=false;
    bool data_live_=false;
    bool if_up_=false;
    char name_[16]{};
    NetworkDataPath path_{};
    // The driver-preinstalled groups (all-nodes and solicited-node) are added
    // by steering, not here; this table is the stack's join/leave requests.
    uint8_t multicast_[cx5::ethernet_multicast_limit][6]{};
    uint32_t multicast_count_=0;
    bool multicast_dirty_=false;
    bool multicast_programming_=false;
    // Notification generations are assigned at callback entry; desired is
    // the newest snapshot copied into the table, applied the newest snapshot
    // hardware confirmed. Pending counts callbacks between entry and their
    // final apply/return.
    uint32_t multicast_generation_=0;
    uint32_t multicast_applied_generation_=0;
    uint32_t multicast_pending_=0;
    IOSimpleLock *managed_lock_=nullptr;
    uint8_t managed_hca_[6]{};
    uint64_t managed_generation_=0;
    uint64_t managed_next_generation_=1;
    uint64_t managed_work_revision_=0;
    uint64_t managed_applied_work_=0;
    uint64_t managed_list_token_=0;
    uint64_t managed_accepted_list_token_=0;
    uint64_t managed_list_begin_work_=0;
    uint64_t managed_list_generation_=0;
    uint64_t managed_cold_seed_token_=0;
    uint64_t managed_failed_generation_=0;
    uint64_t managed_failed_work_=0;
    uint64_t managed_failed_list_token_=0;
    uint64_t managed_invalid_work_=0;
    uint64_t managed_off_revision_=0;
    uint64_t managed_off_consumed_=0;
    uint64_t managed_withdraw_failed_generation_=0;
    uint64_t managed_withdraw_failed_off_=0;
    uint64_t managed_withdraw_failed_work_=0;
    bool managed_mode_=false;
    bool managed_mode_explicit_=false;
    bool managed_list_pending_=false;
    bool managed_list_invalid_=false;
    bool managed_firmware_failed_=false;
    bool managed_applying_=false;
    bool managed_installed_valid_=false;
    bool managed_published_reconciled_=false;
    uint8_t managed_desired_[managed_multicast_extra_limit][6]{};
    uint32_t managed_desired_count_=0;
    uint8_t managed_installed_[managed_multicast_extra_limit][6]{};
    uint32_t managed_installed_count_=0;
    Statistics statistics_{};
    // Who adds a submitted list to the interface's input counters.
    static constexpr uint8_t rx_credit_learning=0, rx_credit_stack=1, rx_credit_ours=2;
    static constexpr uint32_t rx_credit_lists=32;
    uint8_t rx_credit_mode_=rx_credit_learning;
    uint32_t rx_credit_votes_=0;
    bool rx_credit_last_=false;
    RxFailures rx_failures_{};
};
}
