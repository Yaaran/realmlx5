// SPDX-License-Identifier: Apache-2.0
// RealMLX5CX5Native: the IOKit service that owns one PCI function of the card,
// and what it holds: the transport, the card model, the RDMA provider and
// the Ethernet service.
#pragma once
#include "apple_provider.hpp"
#include "rdma_network.hpp"
#include "cx5_ethernet.hpp"
#include <IOKit/IOWorkLoop.h>
#include <IOKit/IOTimerEventSource.h>
#include <IOKit/IOInterruptEventSource.h>
namespace cx5_native {
class RealMLX5EthernetController;
class RealMLX5EthernetInterface;
} // namespace cx5_native

class RealMLX5CX5Native : public IOService {
OSDeclareDefaultStructors(RealMLX5CX5Native) public : bool start(IOService *) override;
    void stop(IOService *) override;
    void free() override;
    bool terminate(IOOptionBits options = 0) override;
    bool requestTerminate(IOService *, IOOptionBits) override;
    bool willTerminate(IOService *, IOOptionBits) override;
    bool didTerminate(IOService *, IOOptionBits, bool *) override;
    IOWorkLoop *getWorkLoop() const override;
    // Root may change the lab knobs at run time through the registry
    // (IORegistryEntrySetCFProperties): RealMLX5MaxReadRequestBytes applies to
    // the device at once, RealMLX5RelaxedOrdering to later registrations and
    // RealMLX5AckRequestEveryPacket to later connections. No reinstall needed.
    IOReturn setProperties(OSObject *properties) override;
    // What setProperties does once the caller is known to be root; the
    // driver's own start uses it for the virtual functions made at start.
    IOReturn apply_settings(OSObject *properties);
    // A root process may open a command channel of its own on the port
    // (RealMLX5UserClient). These four are that client's calls; each returns
    // an AppleProvider::UserStatus. They are refused once the port is being
    // taken down, when the provider closes every channel itself.
    IOReturn newUserClient(task_t owningTask, void *securityID, UInt32 type, OSDictionary *properties,
                           IOUserClient **handler) override;
    uint32_t userOpen(uint64_t &token, bool privileged);
    uint32_t userCommand(uint64_t token, uint8_t *in, size_t in_bytes, uint8_t *out, size_t out_bytes,
                         uint32_t &handle);
    uint32_t userDestroy(uint64_t token, uint32_t handle);
    uint32_t userClose(uint64_t token);
    uint32_t userMemoryAdd(uint64_t token, task_t task, uint64_t address, uint64_t length, bool writable,
                           unsigned largest_log_page, uint32_t &handle, uint32_t &id, uint32_t shape[3]);
    uint32_t userMemoryRemove(uint64_t token, uint32_t handle);
    uint32_t userEventQueue(uint64_t token, uint32_t &number);
    uint32_t userFlowAdd(uint64_t token, uint32_t tir, const uint8_t mac[6], uint16_t ethertype, uint32_t &flow);
    uint32_t userFlowRemove(uint64_t token, uint32_t flow);
    uint32_t userMatchAdd(uint64_t token, uint32_t tir, const uint8_t *mask, const uint8_t *value, uint32_t &flow,
                          bool ahead = false, uint32_t options = 0, uint32_t counter = 0, uint32_t counter_offset = 0);
    uint32_t userMatchRemove(uint64_t token, uint32_t flow);
    uint32_t userTransmitAdd(uint64_t token, uint32_t queue, uint32_t table, uint32_t &flow);
    uint32_t userTransmitRemove(uint64_t token, uint32_t flow);
    uint32_t userEvents(uint64_t token, void (*deliver)(void *, uint32_t), void *context);
    void userEventsStop(void *context); // unconditional: also while the port is going away
    uint32_t userPort(uint64_t token, cx5_native::AppleProvider::UserPort &port);
    uint32_t userAttach(uint64_t token);
    uint32_t userClock(uint64_t token, uint64_t &ticks);
    uint32_t userWatch(uint64_t token, uint32_t queue, bool watch);
    uint32_t userClaim(uint64_t token, bool lacp = false);
    uint32_t userPortAdmin(uint64_t token, const uint8_t *in, size_t in_bytes, uint8_t *out, size_t out_bytes,
                           bool root, uint32_t &device_status, uint32_t &syndrome);
    uint32_t userSteer(uint64_t token);
    uint32_t userIcmAlloc(uint64_t token, uint32_t kind, uint32_t log_bytes, uint32_t &handle, uint64_t &address);
    uint32_t userIcmKey(uint64_t token, uint32_t memory, uint32_t domain, uint32_t &handle, uint32_t &key);
    uint32_t userRelease(uint64_t token);
    uint32_t userPause(uint64_t token, bool receive, bool transmit);
    uint32_t userRateAdd(uint64_t token, const uint8_t *context, uint32_t &index);
    uint32_t userRateRemove(uint64_t token, uint32_t index);
    uint32_t userPortCounters(uint64_t token, uint64_t counters[cx5_native::Hca::port_counter_count]);
    uint32_t userPortDiscards(uint64_t token, uint64_t counters[cx5_native::Hca::port_discard_count]);
    uint32_t userPortGroup(uint64_t token, uint8_t group, uint8_t priority,
                           uint8_t out[cx5_native::Hca::port_group_bytes]);
    uint32_t userModuleRead(uint64_t token, uint8_t i2c, uint8_t page, uint16_t offset, uint8_t length, uint8_t *out,
                            uint8_t &module_status);
    uint32_t userDoorbellPage(uint64_t token, uint32_t handle, IOMemoryDescriptor *&page);

private:
    struct State;
    State *state_ = nullptr;
    enum class ProfileOperation : uint8_t { performance, none };
    IOReturn apply_profile_operation_locked(State &state, ProfileOperation operation);
    // Caller owns control_ or the managed publication slot with packets drained.
    IOReturn apply_stage_operation_locked(State &state, cx5::EthernetStage target, bool &profile_failed);
    friend class cx5_native::RealMLX5EthernetController;
    SInt32 system_mtu(cx5_native::RealMLX5EthernetController *, cx5_native::RealMLX5EthernetInterface *, ifnet_t,
                      uint16_t);
    SInt32 system_mtu_change(State &, cx5_native::RealMLX5EthernetInterface *, ifnet_t, uint16_t, uint16_t);
    void publish_media_sample(State &, const cx5_native::Hca::PortMedia &);
    // The address and promiscuous receive the system asks of the interface,
    // and the card's link aggregate (docs/link-aggregation.md).
    SInt32 system_address(cx5_native::RealMLX5EthernetController *, const uint8_t mac[6]);
    SInt32 system_speed(cx5_native::RealMLX5EthernetController *, uint32_t offer);
    void system_promiscuous(bool on);
    void system_follow(State &);
    void lag_join(IOPCIDevice *);
    void lag_review(bool leaving);
    void lag_follow(State &);
    static void lag_port_event(void *, bool up);
    class MtuPair;
    class MtuEngine;
    class MtuChange;
    // The owner object can outlive State. A paired read pins both separately.
    enum : uint32_t { scope_ready = 1, scope_busy = 2, scope_closed = 4 };
    uint32_t scope_state_ = 0;
    uint64_t scope_round_ = 0;
    void close_scope();
    bool drain_scope();
    static void complete_termination(void *, void *);
    IOService *deferred_parent_ = nullptr;
    IOOptionBits deferred_options_ = 0;
    bool start_system_ethernet(const uint8_t *mac, uint16_t length);
    static void system_publish_poll(OSObject *, IOTimerEventSource *);
    static IOReturn system_publish_cancel(OSObject *, void *, void *, void *, void *);
    bool system_publish_deferred();
    void publish_system_path(bool, const char *);
    IOWorkLoop *publish_loop_ = nullptr;
    IOTimerEventSource *publish_timer_ = nullptr;
    IOWorkLoop *workloop_ = nullptr;
    // Serializes registry controls against cleanup deleting state_ and the
    // provider locks it contains. Order: control_ before command/provider.
    IOLock *control_ = nullptr;
    bool tearing_down_ = false;
    // True for as long as start() runs. A provider can be terminated while
    // its client is still starting, and IOKit then calls willTerminate and
    // didTerminate on another thread while start() waits for the card.
    bool starting_ = false;
    // The thread start() is running on, so that its own failure path may
    // take down what it made while every other thread waits for it.
    thread_t start_thread_ = nullptr;
    IOTimerEventSource *timer_ = nullptr;
    bool timer_attached_ = false, retained_ = false;
    // MSI-X: one vector drives the Ethernet event queue. Without a vector the
    // 1 ms polled path stays in force unchanged.
    IOInterruptEventSource *interrupt_ = nullptr;
    // Second vector for receive queue 1's event queue when the platform grants
    // two; null means the pair shares vector 0's event queue.
    IOInterruptEventSource *interrupt2_ = nullptr;
    // Third MSI-X source: RDMA completion events only.
    IOInterruptEventSource *interrupt3_ = nullptr;
    bool three_vectors_ = false;
    bool one_vector_ = false; // both Ethernet event queues on vector 0
    // RDMA completion events arrive on the one interrupt Ethernet has.
    bool completion_shared_ = false;
    // In a virtual machine: the IOMMU driver that is told of each interrupt,
    // for its doorbell between machines, while it answers the call.
    IOService *ring_to_ = nullptr;
    const OSSymbol *ring_name_ = nullptr;
    bool ring_live_ = false;
    // Vectors granted beyond those three, for receive channels.
    unsigned channel_vectors_ = 0;
    // Software-LRO only: a coalescing software interrupt source that retries
    // a pending TX pump after the last output-side try-lock deferral. It has
    // no provider/vector, never runs RX/delivery, and is released only after
    // network admission is closed.
    IOInterruptEventSource *tx_kick_ = nullptr;
    // `armed` gates new signals; `pending` coalesces concurrent output
    // callers to one source notification because the SDK source increments
    // its producer count without atomics.
    bool tx_kick_armed_ = false;
    bool tx_kick_pending_ = false;
    static void tx_kick_action(OSObject *, IOInterruptEventSource *, int);
    void request_tx_kick();
    void ensure_tx_kick(bool software);
    // Send workers: threads that take send completions and post staged
    // frames for a group of send queues, so that neither waits behind the
    // receive work of the workloop. Made after the Ethernet engine starts
    // and ended, joined, before it stops, at the same places as the receive
    // helpers.
    static void tx_worker_action(OSObject *, IOInterruptEventSource *, int);
    void setup_tx_worker_loops();
    void teardown_tx_worker_loops();
    bool signal_tx_workers();
    bool interrupt_mode_ = false;
    // Written by the workloop during cancellation and read by registry
    // controls under control_; the atomic flag makes both accesses defined.
    cx5_native::SharedFlag stopping_{};
    static void poll(OSObject *, IOTimerEventSource *);
    static void interrupt_action(OSObject *, IOInterruptEventSource *, int);
    static void completion_action(OSObject *, IOInterruptEventSource *, int);
    void completion_pass();
    void ethernet_interrupts_off();
    // Port/GID/PCIe sampling on the packet timer's slow cadence. Every lock is
    // try-only and the data lock is released around the firmware command, so a
    // busy RDMA client skips a sample instead of stalling the tick.
    void sample_path(bool pcie_due);
    void credit_wire();
    static IOReturn cancel(OSObject *, void *, void *, void *, void *);
    void cancel_poll();
    bool cleanup();
    void retain_failed_state();
    void release_interrupts();
    bool no_vectors_ = false; // a virtual function told to ask for no interrupt vectors
    // Virtual functions this function made are taken away before it is
    // reset or goes (SR-IOV build; nothing otherwise). Caller holds control_.
    void remove_virtual_functions(const char *why);
    // Recovery from quarantine without a restart: reset this function,
    // let the unplug path release everything, and have the system start a
    // driver on the function again. Asked for through the registry
    // (RealMLX5Recover), or by the poll when RealMLX5AutoRecover is on.
    IOReturn recover_port(bool automatic);
    void publish_congestion(State &);
    static void rematch_call(void *, void *);
    static void auto_recover_call(void *, void *);
    static void at_start_call(void *, void *);
    // The CREATE command of the setting RealMLX5SriovAtStart, 0 for none.
    uint64_t at_start_command_ = 0;
    static void fault_call(void *, void *);
    void fault_stop();
    bool fault_busy_ = false, fault_closed_ = false;
    static void recover_finish_call(void *, void *);
    // Sleep and wake. The card loses power while the system sleeps, and a
    // register write to it then stops the machine. Before sleep the function
    // is reset as for a recovery, which ends every register access and all
    // DMA; the port is restarted by the same recovery once the system is
    // awake. Linux unloads and reloads the device across a suspend likewise.
    static IOReturn sleep_wake(void *, void *, UInt32, IOService *, void *, vm_size_t);
    IONotifier *sleep_notifier_ = nullptr;
    // With a wake mode set on the card, the sleep leaves the card as it is
    // (no reset: the card must keep its link and its wake setting), stops
    // every access to it, and has the PCI family arm its wake signal. True
    // if the port sleeps that way.
    bool sleep_armed();
    void apply_wake(State &);
    bool recovering_ = false, rematch_ = false, auto_pending_ = false;
    uint32_t quarantined_polls_ = 0;
    // BSD data-path trampolines. The functions themselves take no control_
    // lock; the transmit and service paths use the provider's data lock only.
    static int network_transmit(void *, const cx5::EthernetFrameSource &, uint16_t &);
    static bool network_send_address(void *, uint64_t physical, uint32_t bytes, uint64_t &dma);
    static bool network_send_map(void *, void *packet, const uint64_t *pages, uint32_t count, uint64_t *dma);
    static void network_send_drain();
    static void network_send_forget(void *packet);
    static void network_send_release(void *packet);
    // The mappings a send without a copy reads the stack's pages through
    // (cx5::SendMap), kept by a call of its own ten times a second.
    static void send_map_call(void *owner, void *call);
    void send_map_start();
    void send_map_stop();
    static bool send_map_shed(void *owner);
    bool send_map_run_ = false;
    uint32_t send_map_inside_ = 0;
    void *send_map_thread_ = nullptr;
    static bool network_link(void *);
    static void network_service(void *);
    static bool network_multicast(void *, const uint8_t mac[6], bool join);
    static bool network_live(void *);
    bool service_data_path(bool from_interrupt = false);
    // Worker ticket engine. Helpers are providerless and touch only their
    // private lock and the HCA shard poll; the parent owns signalling, its own
    // shard, and join-or-takeover.
    static void rx_worker_action(OSObject *, IOInterruptEventSource *, int);
    // A receive channel's interrupt, on that channel's own thread.
    static void rx_channel_action(OSObject *, IOInterruptEventSource *, int);
    static bool tx_handoff(void *, unsigned);
    unsigned rx_worker_index(IOInterruptEventSource *) const;
    uint64_t rx_worker_tid(IOWorkLoop *loop) const;
    bool setup_rx_worker_loops(unsigned count);
    void teardown_rx_worker_loops();
    bool signal_rx_worker(unsigned worker);
    unsigned poll_rx_shard(State &state, unsigned worker, bool takeover);
    unsigned run_rx_ticket(State &state, unsigned worker, unsigned source);
    bool join_or_takeover_rx_worker(State &state, unsigned worker);
    unsigned service_rx_worker_tickets(State &state);
    bool service_rx_queues(State &state, unsigned &consumed);
    // Speculative RX preparation (modes 2/3). Worker w owns one bounded
    // contiguous quota slice; helpers write only their slice and private
    // timing under their own lock, and the parent folds after the existing
    // join. The ring head and its token remain authoritative.
    struct RxPreparedTake {
        cx5_native::RdmaNetwork::RxCopy copy;
        uint8_t source = 0;
        bool found = false;
        bool copied = false;
    };
    // source: 0 parent, 1 helper, 2 takeover.
    void prepare_rx_prefix(State &state, unsigned worker, unsigned source);
    void fold_rx_prepare(State &state, unsigned worker);
    void deliver_rx_prefix(State &state, unsigned worker);
    void purge_rx_prepare(State &state);
    RxPreparedTake take_rx_prepared(State &state, unsigned worker, uint64_t token);
    // Record an arm result against the current queue layout generation.
    // A failure withdraws profile publication; a later success restores it.
    void note_arm(State &state, bool armed);
    bool arm_ready(const State &state) const;
    // Consume service_continue into one bounded 1 ms timer retry. Productive
    // drain resets the contention budget; persistent no-progress stops after a
    // few fast retries and lets the normal watchdog cadence resume.
    bool schedule_service_continuation();
    // False means control_ was busy; *pending then asks for a retry. On
    // success *pending reports rx_pending or a partly staged ring, so a missed
    // final delivery cannot wait for the watchdog.
    bool deliver_frames(bool *pending = nullptr);
    // Named startup profile helpers. All run under control_ except the
    // periodic live check, which is called under the statistics snapshot's
    // first control_ hold.
    IOReturn profile_live_status(State &state, bool &active, bool &gid_live);
    IOReturn profile_stage_check(State &state, bool ip_stage);
    IOReturn profile_activation_check(State &state);
    void profile_fault(State &state);
    void profile_reset(State &state);
    void publish_profile_selection(const State &state);
    bool profile_pristine(const State &state) const;
    inline bool profile_mtu_matches(const State &state, bool active) const;
    bool profile_cold_path(const State &state) const;
    bool profile_exact(const State &state) const;
    bool profile_live(State &state, bool tx_ok, bool tx_fault, unsigned tx_count);
    // Publish requested/active counts and every per-lane identity/counter slot
    // from one control_-held generation; inactive lanes are zeroed so a shrink
    // or off cannot leave a stale Qn behind.
    void publish_queue_layout();
    // Worker telemetry tables, called only with control_ held. Active is zero
    // unless this is a live IP generation with every required loop present.
    void snapshot_rx_worker_samples(State &state);
    void publish_rx_worker_tables();
    void publish_rx_worker_samples();
    void capture_stop_drops(State &state);
    void discard_pending_frame(State &state);
};
