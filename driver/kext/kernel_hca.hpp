// SPDX-License-Identifier: Apache-2.0
// KernelHca: the driver's model of one PCI function of the card. It issues
// firmware commands through a Transport and makes the hardware objects the
// RDMA provider and the Ethernet service are built from: memory keys, queues,
// completion queues, flow tables and the port.
#pragma once
#include "kernel_transport.hpp"
#include "cx5_verbs.hpp"
#include "cx5_user_command.hpp"
#include "cx5_work_queue.hpp"
#include "cx5_user_post.h"
#include "cx5_cq_observer.h"
#include "cx5_pointer_index.hpp"
#include "cx5_ethernet_queue.hpp"
#include "managed_scope_acquisition.hpp"
#include "rx_lro_counters.hpp"
#include "cx5_rx_poll_policy.hpp"

namespace cx5_native {
// `uid`: the firmware identity the object was made under. 0 is the kernel's
// own. A verbs context joined to a process's command channel makes its
// objects under that channel's identity (as Linux does for a context with
// DevX), so that commands the process builds itself may name them; every
// later command on such an object carries the identity too.
struct HardwareObject {
    uint32_t id = 0;
    bool live = false;
    uint16_t uid = 0;
};
struct HardwareCQ {
    HardwareObject object{};
    Buffer buffer{};
    uint32_t consumer = 0, references = 0, outstanding = 0;
    // Entries held back for shared receive queues: a queue's whole capacity,
    // once for each queue this CQ takes receive completions for. Userspace
    // posts those receives, so the kernel cannot count them one by one.
    uint32_t reserved = 0;
    // Arm generation: incremented for each completion event that names this
    // CQ, so a stale arm word can never suppress a later notification.
    uint32_t arm_sn = 0;
    // Created on the completion event queue: it can be armed to report.
    bool events = false;
    // Made on its process's own register page: the process rings the arm
    // itself (a queue is armed only through the page it was made on), and
    // the kernel writes only the arm word in the queue's record.
    bool user_armed = false;
    // Doorbell/consumer record after the descriptor pages. Log5/log6 use 4096;
    // the deep software-RX log9 CQ uses 32768 after eight 4 KiB pages.
    uint32_t dbr_offset = cx5::ethernet_queue_page_bytes;
    uint8_t log_entries = 5;
    // The live word, 4 KiB after the record, is part of the userspace CQ
    // observation ABI. Deep Ethernet RX CQs do not carry it.
    bool observer = true;
    // 128-byte entries (REALMLX5_CQ_WIDE): half as many as log_entries,
    // which stays the buffer's layout, says.
    bool wide = false;
    // One slot always stays free, as in the work queues.
    uint32_t capacity() const { return (uint32_t(1) << (log_entries - (wide ? 1 : 0))) - 1; }
    // A user-posted QP delivers completions here whose requests the kernel
    // never recorded; credit accounting then covers kernel-posted QPs only.
    bool user_mode = false;
    // Handed to its process, which maps it writable, reads it and keeps its
    // consumer record (rdma-core's mlx5dv_init_obj on a CQ). The kernel never
    // reads an entry of it again: what the process can write is not trusted.
    bool owned = false;
    // Asked for at creation: the device does not stop this queue when its
    // consumer record falls a whole ring behind. For a process that reads
    // the queue itself and never writes the record.
    bool ignore_overrun = false;
};
// A shared receive queue. Userspace writes its entries and doorbell record
// and keeps its free list; the kernel owns the firmware object and storage.
struct HardwareSRQ {
    HardwareObject object{};
    Buffer buffer{};
    uint32_t pd = 0, references = 0;
    uint8_t log_entries = 5;
    bool counted = false; // Scratch for the CQ accounting walk.
    // An XRC receive queue: it belongs to a domain and names the CQ its
    // receives complete on, whichever target queue pair they arrived by.
    HardwareCQ *cq = nullptr;
    uint32_t xrcd = 0;
    bool xrc = false;
    uint32_t capacity() const { return (uint32_t(1) << log_entries) - 1; }
    HardwareSRQ *next = nullptr;
};
struct HardwareQP {
    HardwareObject object{};
    Buffer buffer{};
    // Receives come from this queue instead of the QP's own when set.
    HardwareSRQ *srq = nullptr;
    HardwareCQ *send_cq = nullptr, *recv_cq = nullptr;
    uint32_t pd = 0, state = 0, producer = 0, recv_producer = 0;
    // Short data carried in the completion entry itself: what the queue
    // pair is made with for what it receives and for what its reads and
    // atomics bring back (qpc cs_res, cs_req; 0 none).
    uint8_t scatter_res = 0, scatter_req = 0;
    // Unreliable datagram: set before creation. Its owner posts for itself.
    bool datagram = false;
    // Unreliable connected: set before creation. Connected like a reliable
    // one, with no acknowledgements, retries or reads.
    bool uc = false;
    // The connection-establishment options the device last answered.
    uint32_t ece = 0;
    cx5::WorkQueue sends{}, receives{};
    // Where the queues, doorbell record and capability block sit in `buffer`.
    realmlx5_queue_layout layout{};
    // Records for queues deeper than the work queues' built-in 32 slots.
    cx5::WorkRecord *records = nullptr;
    size_t record_bytes = 0;
    void *client_context = nullptr;
    HardwareQP *next = nullptr;
    // Who made it (0 and no name: the kernel) and what its owner has asked
    // it to move through the kernel, for `realmlx5 rdma qp`. A queue pair
    // its owner posts to keeps the counts in its own pages instead.
    int32_t owner_pid = 0;
    char owner_name[16] = {};
    uint64_t moved_out = 0, moved_in = 0, moved_requests = 0;
    // Created on a context-owned UAR: userspace writes its own WQEs and
    // doorbells, the kernel refuses to post, and completions carry only the
    // hardware WQE counter as their identity.
    bool user_posted = false;
    // Pieces a receive may name, for a queue pair its owner posts to.
    uint8_t recv_sge = 1;
    // XRC: 1 an initiator (sends only, each naming the remote receive queue),
    // 2 a target (no queues of its own; its receives use the domain's queues).
    uint8_t xrc = 0;
    // DC: 1 an initiator (sends only, each naming its own destination),
    // 2 a target (no queues of its own; receives use its shared queue).
    uint8_t dc = 0;
};
// What a DC target is made from, gathered over its two moves as Linux
// gathers it: firmware has no object until the second.
struct DcTarget {
    uint64_t key = 0;
    uint32_t flow_label = 0;
    uint16_t pkey_index = 0;
    uint8_t access = 0, path_mtu = 0, min_rnr_timer = 0, source_index = 0, hop_limit = 0, traffic_class = 0, port = 1;
    uint8_t scatter_res = 0; // dctc cs_res
};
// The caller serializes commands and resource changes; no fixed diagnostic MR
// or queue is allocated here. Each object belongs to its requesting verbs call.
class Hca {
public:
    Transport transport{};
    // Firmware asks for more memory pages as objects are created and may hold
    // the creating command until it has them. Its requests arrive as events
    // on the control event queue; this reads them and gives the pages, on
    // the command queue's second slot. Called from every command's wait.
    void service_events();
    // Pages given after startup, requests answered, requests that could not
    // be met, and firmware's requests to take pages back (not acted on).
    // Firmware version from the initialisation segment (major.minor.sub),
    // and whether it reports ring-shaped receive pools (general capability
    // basic_cyclic_rcv_wqe). Diagnostics only: nothing depends on them.
    uint16_t firmware_major = 0, firmware_minor = 0, firmware_sub = 0;
    bool cyclic_receive_pool = false;
    // Whether a completion queue's event moderation may be changed (the
    // device's cq_moderation).
    bool cq_moderation = false;
    // Unreliable connected queue pairs (the device's uc).
    bool unreliable_connected = false;
    // RDMA reads one queue pair may have outstanding, as log2: inbound ones
    // it answers (general capability log_max_ra_res_qp) and its own
    // (log_max_ra_req_qp), no more than the queue pair context can express.
    // transition() refuses a connection that asks for more.
    uint8_t log_read_responder_max = 0, log_read_requester_max = 0;
    // Atomic operations: whether the device does the standard eight-byte
    // compare-and-swap and fetch-and-add with the answer in host byte order
    // (what the device attributes report), and the mode a queue pair or a DC
    // target that may answer them is given; 0 is none.
    // Enhanced connection establishment (general capability ece_support):
    // a queue pair is made asking for it, and takes the options a process
    // names with a transition.
    bool ece = false;
    // Short data in completion entries (sctr_data_cqe), and for a DC
    // initiator's 64-byte entries too (dc_req_scat_data_cqe).
    bool scatter = false, scatter_dc_req = false;
    bool atomics = false;
    // On-demand paging: asked for by the owner, then what the card took.
    // `paging` once its capabilities are switched on (as Linux's
    // handle_hca_cap_odp does, before the card is initialised), and
    // `paging_events` once its faults are delivered on the completion event
    // queue. No registration is paged yet: a fault is counted, kept and
    // answered as failed.
    bool paging_requested = false, paging = false, paging_events = false;
    uint8_t paging_transports[5] = {}; // rc uc ud xrc dc, as the card answered after the change
    uint32_t page_faults = 0, page_fault_resumes = 0, page_fault_refusals = 0, page_faults_dropped = 0;
    uint8_t page_fault_last[33] = {}; // subtype, then the event's 32 bytes
    void service_faults();
    // Set by whoever resolves faults itself (the verbs provider, on a
    // thread, under its command lock): it takes each off the ring and
    // answers it; service_faults then leaves the ring alone.
    bool faults_elsewhere = false;
    uint32_t page_faults_resolved = 0;
    bool faults_waiting() const { return fault_taken_ != __atomic_load_n(&fault_made_, __ATOMIC_ACQUIRE); }
    bool take_fault(uint8_t *fault);                      // 33 bytes: subtype, then the event's 32
    bool resume_fault(const uint8_t *fault, bool failed); // an ordinary command
    // The queue pair that rewrites a memory key's translation entries while
    // traffic runs (Linux's "UMR" queue pair: type 0xc, a send queue only,
    // on a domain and completion queue of its own), and the buffer the
    // entries travel in. Made at start when paging is on and tried once on
    // a key of its own; `paging_umr` says it works.
    bool paging_umr = false;
    uint8_t umr_stage = 0; // how far its start got, for the registry
    uint32_t umr_posts = 0, umr_failures = 0, umr_last_error = 0,
             umr_out_of_step =
                 0; // last but one: an answer that was not this request's   // last: syndrome, vendor above it
    struct PagedKey {
        uint32_t key, pd, access;
        uint64_t address, length;
        unsigned log_page;
    };
    // A key made free, with room for `entries` translation entries whose low
    // bits say whether the page is there (1 to read, 2 to write).
    bool create_paged_key(HardwareObject &mr, uint64_t entries, unsigned log_page, uint32_t &key);
    // Writes `count` entries of the key from entry `first` (both multiples
    // of eight), and with `enable` takes the key out of the free state with
    // its domain, rights, address and length. Waits for the card's answer.
    bool umr_write(const PagedKey &paged, uint64_t first, const uint64_t *entries, unsigned count, bool enable);
    static constexpr unsigned umr_table_entries = 8192;
    uint8_t atomic_mode = 0, atomic_mode_dc = 0;
    // Set before start to keep shared receive queues linked lists (tests).
    bool list_receive_pools = false;
    // Completion events for RDMA completion queues. The owner names the
    // MSI-X source before start (0xff: none); start then creates an event
    // queue on it and completion_events says whether that worked.
    uint8_t completion_vector = 0xff;
    bool completion_events = false;
    uint32_t completion_eqn() const { return comp_eq_.id; }
    // The event queue a process's completion queues name; 0 if there is none.
    uint32_t user_eqn() const { return user_eq_.live ? user_eq_.id : 0; }
    // Completion events of processes' queues: one call of `deliver` per
    // event with the completion queue's number, then the event queue is
    // armed again. From the completion interrupt only. Returns the count.
    unsigned user_event_drain(void (*deliver)(void *, uint32_t), void *context);
    uint8_t *user_event_entries() { return user_eq_buffer_.cpu; } // tests
    bool user_events() const { return __atomic_load_n(&user_events_, __ATOMIC_ACQUIRE); }
    uint32_t completion_uar() const { return uar_page_index(eth_uar_); }
    // Ask the hardware for one event at the queue's next completion (or next
    // solicited one). The queue must have been created for events.
    bool arm_cq(HardwareCQ &cq, bool solicited);
    // Read the completion event queue, call deliver for each queue named,
    // and arm the event queue again. Returns the entries read.
    // An entry that is not a completion is one of the events the queue asked
    // for (async_events): a queue pair, completion queue or shared receive
    // queue changed state or failed. `other` gets the hardware's event type
    // and the object's number.
    unsigned completion_drain(void (*deliver)(void *, uint32_t), void *context,
                              void (*other)(void *, uint8_t, uint32_t) = nullptr);
    // Diagnostic: the last command firmware refused (opcode in the top half,
    // its status below) and the syndrome it gave.
    uint32_t last_refused = 0, last_refused_syndrome = 0;
    // Whether the completion event queue also reports object events.
    bool async_events = false;
    // Asked for before start, by the link aggregation option only: the
    // completion event queue also reports the port's link going down or
    // coming up (event 0x09), so an aggregate is remapped at once and not
    // at the sampler's next round. `port_events` says firmware took it.
    // completion_drain hands the event to `other` with its subtype as the
    // number: 1 the link went down, 4 it is active.
    bool port_events_requested = false, port_events = false;
    static constexpr uint8_t port_event = 0x09, port_event_down = 1, port_event_active = 4;
    // The state firmware holds for a queue pair, in the public numbering
    // (0 reset, 1 init, 2 RTR, 3 RTS, 4 SQD, 5 SQE, 6 error).
    bool query_qp_state(HardwareQP &qp, uint8_t &state);
    // Move a queue pair that has left reset to the error state (state 6):
    // its outstanding requests complete as flushed. Only a reset follows.
    bool error_qp(HardwareQP &qp);
    uint32_t runtime_pages = 0, page_requests = 0, page_refusals = 0, page_return_requests = 0;
    // Completion queue errors firmware reported; the last one's reason in
    // the top byte over the queue's number.
    uint32_t cq_errors = 0, cq_error_last = 0;
    // Pages firmware asked to give back and got, and requests it then refused.
    uint32_t pages_returned = 0, page_return_refusals = 0;
    // And all the pieces a port has out at once, of both kinds: firmware
    // 16.28.2006 answered for 16 MiB (one piece, or two of 8) and never for
    // a piece that took the total past it, which costs the port until the
    // card is reset. Refused here instead.
    static constexpr uint64_t icm_live_max = uint64_t(1) << 24;
    uint64_t icm_live() const;
    bool local_loopback_off = false;
    // The last page requests firmware made, newest last: pages asked for,
    // negative for pages asked back.
    static constexpr unsigned page_event_count = 8;
    int32_t page_events[page_event_count]{};
    // With each: the function it was for, and whether pages asked for were
    // given (a physical function also gives its virtual functions theirs).
    uint16_t page_event_functions[page_event_count]{};
    bool page_event_given[page_event_count]{};
    uint32_t page_event_total = 0;
    uint8_t *control_events() { return eq_buffer_.cpu; }
    uint8_t *completion_event_entries() { return comp_eq_buffer_.cpu; }
    // Diagnostic, unlocked: the hardware has written an event nobody has read.
    bool completion_pending() const {
        const uint8_t *entries = comp_eq_buffer_.cpu;
        return completion_events && entries &&
               (entries[uint64_t(comp_eq_consumer_ & 1023u) * 64 + 63] & 1) == ((comp_eq_consumer_ >> 10) & 1);
    }
    bool start();
    bool attach_and_start(IOPCIDevice *device, IOService *owner);
    IOReturn startup_error = kIOReturnSuccess;
    uint16_t startup_page_phase = 0;
    uint16_t startup_page_step = 0;
    int32_t startup_page_count = 0;
    bool stop();
    bool port_active(bool &active);
    // Managed sample: physical is PAOS output_[19]==1 captured before the vport
    // query overwrites output_. valid is false on entry rejection or either
    // command failure; active remains physical && both vport nibbles.
    bool port_active(bool &active, bool &physical, bool &valid);
    // Caller holds command serialization and has checked physical carrier.
    // Raw PTYS operational fields and bilateral global pause, not admin bits.
    struct PortMedia {
        uint32_t protocols = 0, extended = 0;
        uint16_t rate_100mbps = 0;
        uint8_t connector = 0;
        bool pause = false;
        // Global pause in each direction as it operates; `pause` is both.
        bool pause_receive = false, pause_transmit = false;
        uint32_t capable = 0; // what the port can run, the same bits
    };
    bool read_port_media(PortMedia &media);
    // The speeds the port offers its peer (PTYS bits; 0 for all it can run),
    // then the link taken down and up so that they are negotiated again.
    bool set_port_speeds(uint32_t offer);
    // The port's IEEE 802.3 counters as firmware keeps them (PPCNT group 0),
    // in the register's order. They count everything on the wire for this
    // port, whoever sent or received it.
    // Global pause in each direction (PFCC), as `ethtool -A` sets it on
    // Linux. Priority flow control is left off, as it is.
    bool set_port_pause(bool receive, bool transmit);
    // The card's RoCE congestion settings: protocol 1 is the reaction point
    // (how this card slows down and recovers when told of congestion), 2 the
    // notification point (how it tells a sender). 256 bytes each.
    static constexpr size_t congestion_bytes = 256;
    bool read_congestion(uint8_t protocol, uint8_t settings[congestion_bytes]);
    // Wake on LAN, with the commands Linux uses (QUERY_WOL_ROL, SET_WOL_ROL).
    // The modes are bits: 0x02 secured magic packet, 0x04 magic packet, 0x08
    // ARP, 0x10 broadcast, 0x20 multicast, 0x40 unicast, 0x80 link activity.
    // wake_supported is what the card's capabilities offer, in those bits.
    uint8_t wake_supported = 0;
    bool wake_modes(uint8_t &modes);
    bool set_wake_modes(uint8_t modes);
    bool set_congestion(uint8_t protocol, uint8_t select_bit, uint16_t offset, uint32_t value);
    // The device's free-running clock, in its own ticks (the capability
    // device_frequency_khz says how many a second). Packet timestamps count
    // the same ticks. A register read: no command, no lock.
    bool read_clock(uint64_t &ticks);
    static constexpr unsigned port_counter_count = 19;
    bool read_port_counters(uint64_t counters[port_counter_count]);
    // A virtual function's own port in the card's switch, what
    // read_port_counters gives on one: packets and bytes each way, Ethernet's
    // and RDMA's together, and RDMA's alone (received packets and bytes,
    // then sent). `vport_counters_read` says they were read.
    uint64_t vport_rdma[4] = {};
    bool vport_counters_read = false;
    // The interface counters (PPCNT group 1, RFC 2863), in the register's
    // order: among them the frames the port received and discarded for
    // want of room, which no other counter shows.
    static constexpr unsigned port_discard_count = 13;
    bool read_port_discards(uint64_t counters[port_discard_count]);
    // Any counter group of the same register, as the device lays it out
    // (big-endian): RFC 2819 and 3635, per priority, per traffic class, the
    // physical layer and its statistics, among them what forward error
    // correction corrected. `priority` is for the two groups that have one.
    static constexpr unsigned port_group_bytes = 248;
    static bool port_group_known(uint8_t group, uint8_t priority);
    bool read_port_group(uint8_t group, uint8_t priority, uint8_t out[port_group_bytes]);
    // The plugged module's or cable's memory, by the management interface's
    // register: `i2c` 0x50 or 0x51, up to module_read_limit bytes that do
    // not cross a 256-byte page. `module_status` is the device's word for a
    // module that did not answer (no module, no such page).
    static constexpr unsigned module_read_limit = 48;
    // A port command from an administrator's tool, as the device lays it
    // out: ACCESS_REG of a listed port register, or a RoCE congestion
    // command. `changes` says whether it sets anything (root's to send).
    static constexpr unsigned port_admin_bytes = 512;
    static bool port_admin_valid(const uint8_t *in, size_t in_bytes, size_t out_bytes, bool &changes);
    bool port_admin(const uint8_t *in, size_t in_bytes, uint8_t *out, size_t out_bytes);
    static bool module_read_valid(uint8_t i2c, uint16_t offset, uint8_t length);
    bool read_module(uint8_t i2c, uint8_t page, uint16_t offset, uint8_t length, uint8_t *out, uint8_t &module_status);
    // PCIe performance counters: an ACCESS_REG query of MPCNT group 0. The
    // stall fields are the share (0-100) of the last second in which the device
    // held outbound reads or writes it could not send for lack of PCIe credits,
    // and how many seconds that share exceeded 30, when the firmware supports
    // those fields. An accepted MPCNT query alone does not prove stall support.
    struct PcieCounters {
        uint32_t rx_errors = 0, tx_errors = 0, crc_error_dllp = 0, crc_error_tlp = 0;
        uint32_t stalled_reads = 0, stalled_writes = 0, stalled_reads_events = 0, stalled_writes_events = 0;
    };
    bool query_pcie_counters(PcieCounters &counters);
    // Startup-only MTU configuration; refuses changes while QPs exist.
    bool configure_ethernet_mtu(uint16_t bytes);
    // Caller holds the provider command and resource locks. RESET and
    // partially created QPs still count, regardless of client visibility.
    // No queue pair that could send or receive: none, or only ones in reset
    // or closed (error). An MTU change closes those that are open first, by
    // the owner's decision (2026-12-24): whoever changes an MTU or makes a
    // bond is an administrator who knows it interrupts. Before, a bond
    // would not take a port with a queue pair on it ("Resource busy").
    bool mtu_qps_idle() const {
        for (const HardwareQP *qp = qps_; qp; qp = qp->next)
            if (qp->state && qp->state != 6) return false;
        return true;
    }
    bool mtu_confirmed(uint32_t bytes) const {
        const uint32_t frame = bytes + 22, maximum = uint32_t(max_ethernet_mtu) + 22;
        return bytes >= 1280 && bytes <= 9000 && ethernet_mtu == bytes && maximum >= 1522 && maximum <= 65535 &&
               frame_admin_mtu == frame && vport_frame_mtu == frame && frame_oper_mtu >= frame &&
               frame_oper_mtu <= maximum;
    }
    // Frame-byte readback (network MTU + 22) from PMTU 0x5003 and the NIC
    // vport query 0x754. Caller owns provider command serialization and must
    // not hold a provider state lock across these firmware calls.
    struct MtuReadback {
        uint16_t maximum = 0, admin = 0, oper = 0, vport = 0;
    };
    bool read_mtu(MtuReadback &state);
    bool write_mtu_admin(uint16_t frame_bytes);
    bool write_mtu_vport(uint16_t frame_bytes);
    // Promote an already verified readback into the committed cache. Pure
    // memory update; caller holds command and provider serialization. Keeps
    // staged hardware changes out of profile and query use until settlement.
    bool commit_mtu(uint16_t bytes, const MtuReadback &state);
    // Read-only per-PF scope acquisition under the existing command
    // serialization. Caller supplies current owner/epoch/round, exact PCI
    // location, stable double-walk sharing evidence and board prerequisites.
    // No authority, pairing, ownership or refresh policy is inferred here.
    bool acquire_scope_observation(const managed_scope::ScopeAcquisitionInput &input,
                                   managed_scope::ScopeAcquisitionOutput &output);
    // Read-only probe of the current general capabilities for the staged
    // Ethernet path. It allocates nothing and changes no device state; the
    // caller decides which stages the reported caps can support.
    struct EthernetCaps {
        bool valid = false, nic_flow_table = false, vport_group_manager = false;
        unsigned log_max_rq = 0, log_max_sq = 0, log_max_tir = 0, log_max_tis = 0, log_max_wq_sz = 0;
        // Indirect receive table size limit (log2 entries). RSS needs at least
        // one bit, two queues, so zero means the firmware cannot spread this
        // pair.
        unsigned log_max_rqt_size = 0;
        // Per-protocol offload caps share the same block; these live in bits
        // the general capabilities leave reserved. The timer periods are the
        // only timeouts the firmware accepts for LRO aggregation.
        bool lro_cap = false, lro_psh_flag = false, lro_timestamp = false;
        unsigned lro_min_mss = 0;
        uint32_t lro_timer_periods[4]{};
        // General block: the device can compress receive completions, and
        // the session timer and block size it reports for that.
        bool cqe_compression = false;
        unsigned cqe_compression_timeout = 0, cqe_compression_max_num = 0;
        // The layout with no title slot, the stride index in a mini-entry,
        // and compression of 128-byte completions. Only the first is used.
        bool cqe_compression_enhanced = false, cqe_mini_stride_index = false, cqe_compression_128 = false;
    };
    bool query_ethernet_caps(EthernetCaps &caps);
    // Read-only: one 4096-byte capability block as firmware reports it now.
    // `type` is the capability type (0 general, 1 Ethernet offloads, 7 NIC
    // flow table, 0x20 general 2). A type the firmware does not know is
    // refused and changes nothing.
    bool capability_page(unsigned type, uint8_t *page);
    // Firmware commands on behalf of one process (see cx5_user_command.hpp).
    // The caller supplies the object table and serializes the calls, as for
    // every other command here.
    struct UserContext {
        bool closing = false;               // set while everything goes: held objects too
        HardwareObject uctx;                // id is the owner firmware knows
        cx5::UserObject *objects = nullptr; // caller's storage, zeroed
        uint32_t capacity = 0, live = 0, next_order = 0;
        bool steering = false; // made with the device-resources capability
        // Opened by an account that does not administer the computer: made
        // without the raw-transmit capability, as Linux makes the identity
        // of a process without CAP_NET_RAW, and given no Ethernet object.
        bool plain = false;
    };
    enum class UserResult : uint8_t {
        ok,
        refused,  // not a command a process may issue, or malformed
        firmware, // firmware refused it; the reply holds status and syndrome
        failed,   // the device did not answer or is not running
        full,     // no room to record another object (nothing was created)
        unknown   // no such object
    };
    bool user_context_open(UserContext &context, bool raw = true);
    // Whether a process may be given the device-resources capability at all.
    bool user_steering_allowed = false;
    // Remakes a context that owns nothing yet with that capability added.
    // Firmware names the new one differently, so nothing may refer to the
    // old. If firmware refuses, the context is made again as it was and
    // false is returned with the refusal in transport.last; if even that
    // fails the context is gone and every later command on it is refused.
    bool user_context_steer(UserContext &context);
    // Steering memory: the device's own memory in which a process with the
    // capability above writes the entries of the tables it owns. There are
    // three kinds, for entries (0), for header rewriting (1) and for the
    // patterns of header rewriting (2: a card with steering format 1 or
    // later, ConnectX-6 Dx on; one without reports no such memory and has
    // none here), each a range of device addresses handed out in blocks.
    // Where a piece lies is the kernel's to choose, as on Linux, so that no
    // two owners get the same; the map of what is taken is the caller's
    // storage, one bit a block, in whole 64-bit words.
    static constexpr unsigned icm_kinds = 3;
    static constexpr size_t icm_map_bytes(uint32_t blocks) { return size_t((uint64_t(blocks) + 63) / 64 * 8); }
    bool icm_query(uint64_t start[icm_kinds], uint32_t blocks[icm_kinds]);
    bool icm_attach(unsigned kind, uint64_t start, uint32_t blocks, uint64_t *bits);
    bool icm_ready(unsigned kind) const { return kind < icm_kinds && icm_[kind].bits; }
    unsigned icm_log_block() const { return icm_log_block_; }
    // A piece of 1 << log_bytes bytes, a whole number of blocks and a power
    // of two of them: recorded as the process's object, undone by its handle.
    UserResult user_icm_alloc(UserContext &context, unsigned kind, unsigned log_bytes, uint32_t *handle,
                              uint64_t &address);
    // A memory key over one piece, in a protection domain of the process.
    UserResult user_icm_key(UserContext &context, uint32_t memory, uint32_t domain, uint32_t *handle, uint32_t &key);
    // A doorbell page the process allocated, about to be mapped into it:
    // from here on only closing the context frees it. Gives its offset in
    // the device's register space.
    bool user_doorbell_hold(UserContext &context, uint32_t handle, uint64_t &offset);
    // `in` is modified (the owner is written into it). A create returns the
    // handle to destroy the object with.
    // Send rate limits (packet pacing). The device has one table of rates;
    // the kernel hands out its entries, one per request, and a send queue
    // names an entry by its index when it is created. `context` is the 48
    // bytes firmware defines: rate in kbit/s (or in requests per second,
    // by its mode), burst bound, typical packet size. Command lock held.
    static constexpr unsigned rate_context_bytes = 48, rate_limit_entries = 64;
    UserResult rate_add(const uint8_t context[rate_context_bytes], uint16_t &index);
    bool rate_remove(uint16_t index); // true when it is gone or never was
    UserResult user_command(UserContext &context, uint8_t *in, size_t in_bytes, uint8_t *out, size_t out_bytes,
                            uint32_t *handle);
    UserResult user_object_destroy(UserContext &context, uint32_t handle);
    // The process's memory, already pinned and mapped for the device, made
    // known to firmware under the process's identity; and its removal.
    bool user_memory_create(UserContext &context, HardwareObject &memory, const uint64_t *pages, size_t count,
                            unsigned log_page, uint32_t page_offset, bool writable);
    bool user_memory_destroy(UserContext &context, HardwareObject &memory);
    // Destroys the objects the process left, newest first. False if
    // firmware kept one.
    bool user_objects_close(UserContext &context);
    // The objects, then the context. Memory objects are the caller's and
    // must go in between: call user_objects_close, destroy them, then this.
    bool user_context_close(UserContext &context);
    // True only when the second Ethernet UAR page was both allocated and
    // mapped. Ownership alone is not enough: a page whose mapping failed must
    // never be selected for a doorbell.
    bool ethernet_uar_partitioned() const { return eth_uar2_mapped_; }
    // Object-only Ethernet lifecycle for G2: PD, two CQs, transport domain,
    // TIS, RQ, direct TIR, SQ, and the reset->ready transitions. No steering,
    // no MKeys, no frames; destroy is the exact reverse and is also the
    // unwind path for a failed create.
    // One receive queue and everything the firmware reaches through it: the
    // RQ, its own completion queue, the DMA pool its posted WQEs point at,
    // the MKey that pool is registered under, and the counters that belong to
    // this queue alone. Receive-side scaling spreads traffic over more than
    // one of these, so the state is a type rather than a set of fields on the
    // pair; only queue 0 exists in the data path until RSS is switched on.
    // Receive geometry is selected once when the pair is built. Ordinary and
    // hardware-LRO pairs keep the original 32-entry/2 MiB layout; only an
    // explicitly selected software-LRO pair uses the deeper 512-entry/32 MiB
    // layout. Every RX consumer reads the queue's own copy, so there is no
    // second runtime selector or a stale global constant.
    struct EthernetRxGeometry {
        // RQ and CQ share this ring log; both slot counts are powers of two.
        uint8_t log = 5;
        uint32_t credits = 16;
        unsigned page_log = 12;
        static constexpr uint32_t buffer_bytes = 65536;
        constexpr uint32_t slots() const { return 1u << log; }
        constexpr uint32_t mask() const { return slots() - 1; }
        constexpr uint32_t pool_bytes() const { return slots() * buffer_bytes; }
        constexpr uint32_t mkey_pages() const { return pool_bytes() >> page_log; }
        // CQ descriptors are 64 bytes; the doorbell follows the descriptor
        // pages. log5/log6 fit one 4 KiB page; log9 uses eight.
        constexpr uint32_t cq_bytes() const { return slots() * 64; }
        constexpr uint32_t cq_pages() const {
            return (cq_bytes() + cx5::ethernet_queue_page_bytes - 1) / cx5::ethernet_queue_page_bytes;
        }
        constexpr uint32_t cq_dbr_offset() const { return cq_pages() * cx5::ethernet_queue_page_bytes; }
        constexpr uint32_t cq_span() const { return cq_dbr_offset() + cx5::ethernet_queue_page_bytes; }
        // RQ descriptors are 16 bytes; log9 uses two 4 KiB pages.
        constexpr uint32_t rq_bytes() const { return slots() * 16; }
        constexpr uint32_t rq_pages() const {
            return (rq_bytes() + cx5::ethernet_queue_page_bytes - 1) / cx5::ethernet_queue_page_bytes;
        }
        constexpr uint32_t rq_dbr_offset() const { return rq_pages() * cx5::ethernet_queue_page_bytes; }
        constexpr uint32_t rq_span() const { return rq_dbr_offset() + cx5::ethernet_queue_page_bytes; }
        // Default bound for draining an already-ready software-RX wave without
        // a new arrival at the 32-CQE cap. Managed log9 generations may use a
        // smaller bound from the immutable RX poll policy.
        constexpr unsigned drain_passes() const { return slots() / 32u + 2u; }
    };
    // Receives kept posted on a deep software-LRO queue. The slots left over
    // (512 minus this) are how long a harvested buffer stays untouched, and
    // so how many segments one software aggregate may hold: 48, enough for a
    // full 64 KiB aggregate of 1448-byte segments.
    static constexpr uint32_t ethernet_rx_deep_credits = 464;
    static constexpr EthernetRxGeometry ethernet_rx_geometry(bool software_lro) {
        return software_lro ? EthernetRxGeometry{9, ethernet_rx_deep_credits, 16} : EthernetRxGeometry{};
    }
    struct RxQueue {
        HardwareObject rq{}, mr{};
        HardwareCQ cq{};
        Buffer rq_page{}, pool{};
        // DMA-aligned view of `pool`: for the deep 32 MiB layout this is the
        // 64 KiB-aligned base inside the allocation (with matching CPU
        // offset); ordinary geometry uses the Buffer's own base.
        uint8_t *pool_cpu = nullptr;
        uint64_t pool_dma = 0;
        EthernetRxGeometry geometry{};
        uint64_t pages[512]{};
        uint32_t key = 0, producer = 0, consumer = 0, next = 0, harvest = 0;
        // Achieved firmware state: 0 reset, 1 ready.
        uint8_t state = 0;
        bool fault = false;
        uint32_t accepted = 0, malformed = 0, sequence_errors = 0;
        // Why a frame was not admitted: shorter than a minimum Ethernet frame,
        // longer than this MTU allows, or addressed to this port but for a
        // destination it does not claim. Counted separately so an idle
        // background frame can be identified without guessing.
        uint32_t malformed_short = 0, malformed_long = 0, malformed_foreign = 0;
        uint64_t vlan_frames = 0; // arrived with a VLAN tag, which the device took off
        // LACP frames that came in with the port's own address as their
        // source: its own, come back. Dropped; none is expected once the
        // card is told not to return them.
        uint32_t own_source = 0;
        // Event queue this CQ reports to, so a drain only matches completions
        // from the EQ that actually delivered them.
        uint32_t eqn = 0;
        // This queue arms through the second Ethernet UAR page.
        bool uar2 = false;
        uint32_t csum_ipv4 = 0, csum_ipv6 = 0, frag_seen = 0, frag_claimed = 0;
        uint32_t queued = 0, dropped = 0, completions = 0, interrupts = 0;
        // Large-receive aggregates delivered, the wire segments they stand
        // for, the bytes they carried, and the aggregates the reconstructor
        // refused rather than delivering with guessed semantics.
        uint32_t lro_aggregates = 0, lro_segments = 0, lro_rejected = 0;
        // Outputs lost at seal (reconstruction or ring admission). Counted
        // separately so a failed software aggregate is never silently lost.
        uint32_t lro_seal_failures = 0;
        uint64_t lro_bytes = 0;
        // Last aggregate delivered: first TCP sequence, wire length and merged
        // segment count. The wire capture correlates this range with the
        // segments that were on the link, so membership is proven rather than
        // inferred from a ratio.
        uint32_t lro_last_seq = 0;
        uint16_t lro_last_bytes = 0;
        uint8_t lro_last_segments = 0;
        // PSH reported by the completion for the aggregate's last segment.
        uint8_t lro_last_psh = 0;
        // Device-merged aggregates accepted on a software-LRO queue set.
        // Kept apart from the lro_* fields above so the software identity
        // queued = accepted - (lro_segments - lro_aggregates) still holds:
        // one hardware aggregate is one completion and one output.
        struct HwLro {
            uint32_t aggregates = 0, segments = 0, rejected = 0, psh = 0;
            uint32_t timestamp_valid = 0;
            uint32_t abort[4]{};
            uint64_t bytes = 0;
        } hw_lro{};
        // Wire bytes of the frames this queue delivered to the staging ring.
        // A five-minute run is far beyond 32 bits, so this one is 64-bit.
        uint64_t bytes = 0;
        // Compressed block being expanded; it can span poll passes. Counters:
        // blocks started, packets delivered from blocks, blocks refused.
        cx5::EthernetCqeBlock cqe_block{};
        uint32_t cqe_blocks = 0, cqe_block_packets = 0, cqe_block_refused = 0;
        // Optional owner-managed per-RQ counters; null means no accounting.
        RxLroCounters *lro_counters = nullptr;
    };
    // One transmit queue and everything the firmware reaches through it: the
    // SQ, its completion queue, the work-element page, the DMA pool its WQEs
    // point at, the MKey that pool is registered under, the posted window and
    // the counters that belong to this queue alone. Transmit scaling needs a
    // second one of these, so the state is a type.
    struct TxQueue {
        HardwareObject sq{}, mr{};
        HardwareCQ cq{};
        Buffer sq_page{}, pool{};
        // 64 KiB slots share one MKey so that many frames can be outstanding
        // at once; a segmented send may carry a 64 KiB frame. With sends of
        // a few segments each, eight slots were some 60 kB in flight for a
        // queue, and the queue refused frames at speed.
        static constexpr uint32_t slots = 32, stride = 65536;
        uint64_t pages[slots * stride / 4096]{};
        uint16_t slot_bytes[slots]{};
        uint32_t key = 0, producer = 0, consumer = 0;
        // The ring of 64-byte blocks: room for every slot's largest send
        // (a segmented one takes a few blocks) and the padding at the wrap.
        static constexpr unsigned sq_log = 9, sq_blocks = 1u << sq_log;
        static constexpr unsigned sq_bytes = sq_blocks * 64, sq_pages = sq_bytes / 4096;
        // One completion per send; twice the slots.
        static constexpr unsigned cq_log = 6;
        static constexpr uint32_t posted_mask = 63;
        uint16_t posted_start[posted_mask + 1]{};
        uint32_t posted_head = 0, posted_tail = 0;
        // What a posted send holds for the card to read, when its payload
        // was not copied: released when the send completes, or when the
        // send queue is gone and the card can no longer read it.
        void *held[posted_mask + 1]{};
        uint8_t held_generation[posted_mask + 1]{};
        uint32_t gather_posted = 0;
        // Which 64 KiB slot a posted frame uses. The slots follow the posted
        // ring from slot_base, and slot_base moves up to the ring's head
        // whenever nothing is outstanding: a queue with a frame or two in
        // flight then writes the same slot or two again and again, which the
        // processor still has in its cache, where going round all the slots
        // writes 2 MiB of cold memory for every 2 MiB sent.
        uint32_t slot_base = 0;
        uint32_t slot_of(uint32_t posted) const { return (posted - slot_base) % slots; }
        // Achieved firmware state: 0 reset, 1 ready.
        uint8_t state = 0;
        // Read by the provider under its staging spinlock while the service
        // path writes them under the data lock, so these are atomic bytes.
        uint8_t live = 0, fault = 0;
        // Per-queue send service (EthernetQueues::tx_lanes). `busy` is the
        // one thread servicing this queue: taken with a compare-and-swap
        // and never waited for. A thread that finds it taken sets `kick`,
        // and the owner looks at the queue again after it lets go, so work
        // that arrived during its pass is not left behind.
        uint8_t busy = 0, kick = 0;
        uint32_t errors = 0;
        uint32_t sent = 0, completed = 0, count = 0, run = 0, sequence = 0;
        // Confirmed totals. 32 bits wrap in seconds at line rate, and a wrap
        // must not look like a queue reset to the provider's delta.
        uint64_t done_packets = 0, done_bytes = 0;
        uint32_t ip_bytes = 0;
        uint32_t offload_posted = 0;
        uint32_t lso_posted = 0, lso_fallback = 0, lso_refused = 0, lso_segments = 0;
        uint32_t sq_nop_blocks = 0;
        // Event queue and UAR page this send queue reports and rings through.
        uint32_t eqn = 0;
        bool uar2 = false;
        uint16_t bytes = 0;
        uint8_t peer[6]{};
        cx5::EthernetTxQueue ring{};
    };
    struct EthernetQueues {
        // Receive queues created per pair. Two is what RSS needs to spread
        // over; until the TIR is indirect every frame still arrives on queue 0.
        // Legacy defaults remain for source compatibility; the live layout is
        // rx_count/tx_count and every driver loop uses those.
        static constexpr unsigned ethernet_rx_queues = 2;
        static constexpr unsigned ethernet_rx_queues_max = 32;
        static constexpr unsigned ethernet_tx_queues = 2;
        static constexpr unsigned ethernet_tx_queues_max = 32;
        static constexpr unsigned ethernet_rx_workers_max = 16;
        // Largest indirect receive table this driver will build. The
        // firmware log is capped at 8, so a non-power-of-two count uses the
        // largest supported table (256 on this NIC); a per-HCA scratch array
        // keeps it off the kernel stack.
        static constexpr unsigned ethernet_rqt_entries_max = 256;
        // Two TX queues stay inline for old callers/tests. Extra transmit
        // queues are individually allocated at setup and released only after
        // a confirmed teardown.
        TxQueue tx[ethernet_tx_queues];
        TxQueue *tx_extra[ethernet_tx_queues_max - ethernet_tx_queues]{};
        unsigned rx_count = 0, tx_count = 0;
        // Where the last buffer-pool start stopped (see ethernet_rx_open and
        // ethernet_tx_open): the stage, the queue and the answer. Written as
        // each pool begins, so a failure leaves its own stage here.
        uint32_t open_stage = 0, open_index = 0, open_result = 0;
        bool open_failed(uint32_t stage, unsigned index, uint32_t result) {
            open_stage = stage;
            open_index = index;
            open_result = result;
            return false;
        }
        bool tss = false;
        // Transmit queue of the frame the provider is between ready() and
        // post() for. The provider holds the staging lock across the pair.
        unsigned tx_active = 0;
        // Each send queue is serviced on its own (TxQueue::busy) and several
        // threads service different queues at once: nothing in the send path
        // may then use tx_active or tx_rr, and arming a send completion queue
        // leaves its consumer record to the queue's owner. Set by the
        // provider before the engine is admitted, constant while it is.
        bool tx_lanes = false;
        // Round-robin starts for ready() and RX polling. Scanning from zero
        // would starve the later queues whenever an earlier one always has a
        // frame staged.
        unsigned tx_rr = 0, rx_rr = 0;
        TxQueue &tx_at(unsigned index) {
            return index < ethernet_tx_queues ? tx[index] : *tx_extra[index - ethernet_tx_queues];
        }
        const TxQueue &tx_at(unsigned index) const {
            return index < ethernet_tx_queues ? tx[index] : *tx_extra[index - ethernet_tx_queues];
        }
        bool tx_present(unsigned index) const {
            return index < ethernet_tx_queues ||
                   (index < ethernet_tx_queues_max && tx_extra[index - ethernet_tx_queues]);
        }
        HardwareObject pd{}, td{}, tis{};
        // The key a send reads the stack's own buffers through: device
        // addresses as they are. 0 when the card refused it.
        HardwareObject tx_direct{};
        uint32_t tx_direct_key = 0;
        // `tir` is the forwarding destination for unfragmented IPv4 TCP and
        // is indirect when RSS is active; `tir_fallback` is the direct
        // one-queue destination for everything the L4 rules do not match. With
        // RSS off, `tir` is itself direct and `tir_fallback` is never created.
        HardwareObject tir{}, tir_fallback{}, rqt{};
        // A TIR hashes one L3/L4 header pair, so unfragmented IPv6 TCP, IPv4
        // UDP and IPv6 UDP each need their own over the same table. Created
        // with RSS, except in the five-tuple experiment, whose table names
        // only queue 0.
        struct SpreadKind {
            uint16_t ethertype;
            uint8_t protocol;
        };
        static constexpr unsigned spread_count = 3;
        static constexpr SpreadKind spread_kinds[spread_count] = {
            {cx5::ethernet_ipv6_ethertype, 6}, {cx5::ethernet_ipv4_ethertype, 17}, {cx5::ethernet_ipv6_ethertype, 17}};
        HardwareObject tir_spread[spread_count]{};
        // Effective indirect table size; zero means a direct TIR (rx_count 1).
        unsigned rqt_entries = 0;
        bool rss = false;
        // Aggregation is enabled only with a device that reports LRO, a
        // minimum MSS, and a supported timer period. Delivery of aggregates
        // is required for this to be safe, so the driver keeps it off until
        // that path exists.
        bool lro = false;
        bool lro_general = false;
        uint16_t lro_timeout = 0;
        uint8_t lro_max_payload = 255;
        // Isolated experiment: one exact IPv4 TCP five-tuple is steered to a
        // second, merging TIR while every other flow keeps the ordinary one.
        // Compiled only into an experimental build and never on by default.
        bool lro_experimental = false;
        cx5::EthernetLroFlow lro_flow{};
        HardwareObject tir_merge{};
        HardwareObject q_counter{};
        // Poll-local software LRO: general mode with no hardware merge fields
        // on any TIR. Eligible ordinary frames from one RQ are coalesced in
        // one poll pass, so PSH boundaries can be preserved by construction.
        // Mutually exclusive with the five-tuple experiment.
        bool lro_software = false;
        // The software-LRO set's receive CQs were created
        // with completion compression. Set only when the device reports the
        // capability; the session timer and block size are what it reported.
        bool cqe_compress = false;
        uint16_t cqe_compress_timeout = 0, cqe_compress_max = 0;
        // The layout those CQs were created with, and what the device
        // reported when they were: compression at all, and the enhanced
        // layout.
        cx5::EthernetCqeLayout cqe_layout = cx5::EthernetCqeLayout::none;
        bool cqe_cap = false, cqe_cap_enhanced = false;
        // The software-LRO set's TIRs also carry the merge fields: the
        // device coalesces eligible IPv4 TCP first and the poll path accepts
        // its aggregates beside its own. Changed while the set runs
        // (ethernet_lro_merge); never set without lro_software.
        bool lro_hw_merge = false;
        // Set with the first request for merging and kept until the set is
        // rebuilt: an aggregate may still arrive after merging is turned off.
        bool lro_hw_merge_seen = false;
        // The merge timer for that, chosen as Linux's
        // mlx5e_choose_lro_timeout chooses: the shortest the card offers of
        // at least 32 microseconds, else its longest.
        uint16_t lro_hw_timeout = 0;
        RxQueue rx[ethernet_rx_queues_max];
        // Completion event queues for this Ethernet pair, so RDMA's EQ is
        // never touched. Queue 0 reports the transmit completion queue and
        // receive queue 0; queue 1 reports receive queue 1 when a second
        // MSI-X vector is available. Without a vector an EQ is created
        // unarmed and that part of the path stays polled.
        // Beyond those two, one event queue for each receive worker after
        // the first when the workers are channels: each on a vector of its
        // own, reporting only that worker's receive completion queues.
        static constexpr unsigned ethernet_eq_shared = 2;
        static constexpr unsigned ethernet_eq_count = ethernet_eq_shared + ethernet_rx_workers_max - 1;
        static constexpr unsigned channel_eq(unsigned worker) { return ethernet_eq_shared + worker - 1; }
        // Receive workers 1..channels each have their event queue; 0: none.
        unsigned channels = 0;
        // The send queues' completion queues report to the channels too
        // (send queue i to worker i modulo the workers), for a set whose
        // send queues are serviced one by one.
        bool channel_tx = false;
        // With channels: no flow is steered to worker 0's receive queues or
        // hashed to its send queues. The workloop then carries only what the
        // card does not spread (ARP, ICMP, fragments), and the stack's work
        // for TCP and UDP never runs on it.
        bool spare0 = false;
        // The send queue for a flow's hash under spare0: the queues whose
        // index is not a multiple of rx_workers, in order.
        static constexpr unsigned spared_queue(uint32_t hash, unsigned queues, unsigned workers) {
            const unsigned usable = queues - (queues + workers - 1) / workers;
            const unsigned k = usable ? hash % usable : 0;
            return usable ? k + k / (workers - 1) + 1 : 0;
        }
        HardwareObject eq[ethernet_eq_count];
        Buffer eq_buffer[ethernet_eq_count];
        uint32_t eq_consumer[ethernet_eq_count]{};
        bool eq_live[ethernet_eq_count]{};
        uint8_t eq_vector[ethernet_eq_count] = {0xff, 0xff}; // read only where eq_live
        // 5 for small layouts, 6 when more than 32 CQs share two EQs.
        uint8_t eq_log = 5;
        // Distinguishes the fixed-length diagnostic verifier from ordinary
        // Ethernet service. The sequences are never shared between them.
        enum class Mode : uint8_t { off, diagnostic, ip };
        Mode mode = Mode::off;
        uint16_t ip_mtu = 0;
        // One ip generation per created queue pair. ip_start refuses to run
        // twice over the same SQ/CQ (stale CQEs and reset counters); recreate
        // the queues for a new generation.
        bool ip_used = false;
        // Set by begin_poll_counts() for the next managed IP generation and
        // consumed by ethernet_ip_start(), which selects one immutable policy
        // for the poll path, parent drain bound and PollV2 telemetry.
        bool rx_poll_managed = false;
        cx5::RxPollPolicy rx_poll_policy{};
        cx5::EthernetRxRing rx_ring{};
        // Shard 0 is the single path's rx_ring. Additional worker rings are
        // allocated only while a multi-worker generation is selected, so an
        // ordinary/RDMA-only driver never carries four inline rings.
        cx5::EthernetRxRing *rx_shard_extra[ethernet_rx_workers_max - 1]{};
        unsigned rx_workers = 1;
        unsigned rx_shard_rr[ethernet_rx_workers_max]{};
        cx5::EthernetRxRing &rx_shard(unsigned worker) { return worker ? *rx_shard_extra[worker - 1] : rx_ring; }
        const cx5::EthernetRxRing &rx_shard(unsigned worker) const {
            return worker ? *rx_shard_extra[worker - 1] : rx_ring;
        }
        bool rx_live = false;
        // Aggregates the pair exposes to the registry and the readiness check;
        // the per-queue values stay in RxQueue so RSS can report the spread.
        uint32_t rx_accepted() const {
            uint32_t v = 0;
            for (unsigned i = 0; i < rx_count; ++i)
                v += rx[i].accepted;
            return v;
        }
        uint32_t rx_malformed() const {
            uint32_t v = 0;
            for (unsigned i = 0; i < rx_count; ++i)
                v += rx[i].malformed;
            return v;
        }
        uint32_t rx_dropped() const {
            uint32_t v = 0;
            for (unsigned i = 0; i < rx_count; ++i)
                v += rx[i].dropped;
            return v;
        }
        uint32_t rx_queued() const {
            uint32_t v = 0;
            for (unsigned i = 0; i < rx_count; ++i)
                v += rx[i].queued;
            return v;
        }
        uint32_t rx_sequence_errors() const {
            uint32_t v = 0;
            for (unsigned i = 0; i < rx_count; ++i)
                v += rx[i].sequence_errors;
            return v;
        }
        uint32_t rx_csum_ipv4() const {
            uint32_t v = 0;
            for (unsigned i = 0; i < rx_count; ++i)
                v += rx[i].csum_ipv4;
            return v;
        }
        uint32_t rx_csum_ipv6() const {
            uint32_t v = 0;
            for (unsigned i = 0; i < rx_count; ++i)
                v += rx[i].csum_ipv6;
            return v;
        }
        uint32_t rx_frag_seen() const {
            uint32_t v = 0;
            for (unsigned i = 0; i < rx_count; ++i)
                v += rx[i].frag_seen;
            return v;
        }
        uint32_t rx_frag_claimed() const {
            uint32_t v = 0;
            for (unsigned i = 0; i < rx_count; ++i)
                v += rx[i].frag_claimed;
            return v;
        }
        uint32_t rx_lro_aggregates() const {
            uint32_t v = 0;
            for (unsigned i = 0; i < rx_count; ++i)
                v += rx[i].lro_aggregates;
            return v;
        }
        uint32_t rx_lro_segments() const {
            uint32_t v = 0;
            for (unsigned i = 0; i < rx_count; ++i)
                v += rx[i].lro_segments;
            return v;
        }
        uint32_t rx_lro_rejected() const {
            uint32_t v = 0;
            for (unsigned i = 0; i < rx_count; ++i)
                v += rx[i].lro_rejected;
            return v;
        }
        bool rx_faulted() const {
            for (unsigned i = 0; i < rx_count; ++i)
                if (rx[i].fault) return true;
            return false;
        }
        uint64_t tx_done_packets() const {
            uint64_t v = 0;
            for (unsigned i = 0; i < tx_count; ++i)
                v += tx_at(i).done_packets;
            return v;
        }
        bool tx_faulted() const {
            for (unsigned i = 0; i < tx_count; ++i)
                if (tx_at(i).fault) return true;
            return false;
        }
        uint32_t tx_error_count() const {
            uint32_t v = 0;
            for (unsigned i = 0; i < tx_count; ++i)
                v += tx_at(i).errors;
            return v;
        }
        // Slot geometry stays reachable by the encoder callers.
        static constexpr uint32_t tx_slots = TxQueue::slots, tx_stride = TxQueue::stride;
        // Ownership is independent of readiness: once anything may have been
        // exposed to firmware, the caller must resolve it even if creation
        // never completed (for example a timed-out first CQ).
        bool owned = false, live = false;
        // Diagnostic progress for the first hardware bring-up: the step that
        // was executing when creation failed, and its command result.
        uint8_t step = 0;
        // Why creation failed inside the RSS block: 1 RQT encode refused,
        // 2 RQT create failed, 3 indirect TIR encode refused, 4 direct TIR
        // encode refused, 5 TIR create failed, 6 fallback encode refused,
        // 7 fallback create failed, 10 software LRO requested without the
        // two-queue RSS layout, 11 software LRO requested but capability/timer
        // negotiation failed. Published with the ids on failure.
        uint8_t fail_reason = 0;
        uint32_t failed_rqt = 0;
        // The first 16 bytes of the CREATE_RQT completion, captured so a
        // firmware that reports the table id somewhere other than the
        // documented offset can be identified from the field rather than by
        // guessing.
        uint32_t rqt_out[4]{};
        cx5_command_result last_error{};
        // IDs captured before unwind clears the objects.
        uint32_t failed_td = 0, failed_tis = 0, failed_rq = 0, failed_tir = 0, failed_sq = 0;
    };
    // `vector` is the MSI-X source index when interrupts are available; 0xff
    // creates the event queue without an interrupt and keeps polling.
    // `rss` asks for an indirect TIR over both receive queues; it is refused
    // (and the pair is created direct) when capabilities cannot support it.
    bool ethernet_create(EthernetQueues &queues, uint8_t vector0 = 0xff, uint8_t vector1 = 0xff, bool rss = false,
                         bool tss = false, bool lro = false, const cx5::EthernetLroFlow &lro_flow = {},
                         bool lro_delivery = false, bool lro_general = false, bool lro_software = false,
                         unsigned rx_count = 0, unsigned tx_count = 0, unsigned rx_workers = 1);
    bool ethernet_destroy(EthernetQueues &queues);
    bool ethernet_lro_merge(EthernetQueues &queues, bool on);
    bool ethernet_out_of_buffer(EthernetQueues &queues, uint32_t &dropped);
    bool ethernet_eq_create(EthernetQueues &queues, unsigned index, uint8_t vector);
    // Called for each buffer a receive ring was given for a slot
    // (EthernetRxRing::set_storage) when the ring is freed. The buffers are
    // their owner's; nothing is called when this is null.
    static void (*rx_storage_release)(uint8_t *buffer);
    // Vectors the next queue set may give to channels, the first of them
    // being ethernet_channel_vector_base. A set takes all it needs (one per
    // receive worker after the first) or none.
    unsigned ethernet_channel_vectors = 0;
    // With channels, give them the send completion queues as well.
    bool ethernet_channel_tx = false;
    // Asked for the next queue set: see EthernetQueues::spare0.
    bool ethernet_spare0 = false;
    uint8_t ethernet_channel_vector_base = 3;
    // A channel's own work, on its own thread: take its event queue's
    // events, and ask for the next interrupt on its completion queues.
    unsigned ethernet_channel_drain(EthernetQueues &queues, unsigned worker);
    bool ethernet_channel_arm(EthernetQueues &queues, unsigned worker);
    bool ethernet_eq_destroy(EthernetQueues &queues, unsigned index);
    // Ethernet MSI-X plumbing: one event queue for both CQs, in-order EQE
    // drain, and CQ re-arm (consumer record, arm record, arm doorbell, then
    // the EQ consumer update with the arm bit).
    unsigned ethernet_eq_drain(EthernetQueues &queues, unsigned index, bool &rx_ready, bool &tx_ready);
    bool ethernet_cq_arm(EthernetQueues &queues, bool rx, bool tx);
    // G3a/G4a: one NIC_RX table with a set of scoped destination MAC plus
    // EtherType rules, one group covering the whole index range, and one
    // forwarding entry per admitted address to the queues' direct TIR. The
    // unicast protocol rules, broadcast, the default IPv6 groups and the
    // diagnostic test type are installed together; the stack may join more
    // multicast groups later. No catch-all is ever installed. With RSS, a
    // higher-priority group sends unfragmented unicast TCP and UDP to the
    // hashing TIRs.
    struct EthernetFlowEntry {
        uint16_t index = 0;
        uint8_t mac[6]{};
        uint16_t ethertype = 0;
        bool mandatory = false; // teardown removes it; a stack leave cannot
        bool l4 = false;        // installed in the L4 or five-tuple group
        bool foreign = false;   // forwards to a process's queue, not the port's own
        // What the rule was written with, so it can be written again for
        // another address: the IP protocol of an L4 rule, and where it sends.
        uint8_t protocol = 0;
        uint32_t tir = 0;
    };
    struct EthernetSteering {
        HardwareObject table{}, group{};
        // Higher-priority group for unfragmented TCP and UDP, whose entries
        // are forwarded to the RSS TIRs. The MAC group keeps every other rule.
        HardwareObject group_l4{};
        // Experimental LRO: the highest-priority group matching one test
        // flow, and the merging TIR it forwards to.
        HardwareObject group_port{};
        uint32_t tir_merge = 0;
        // For processes, after everything of the port's: a group matched on
        // the destination address alone, and one that matches anything.
        // Made when a process first asks; the port never depends on them.
        HardwareObject group_wide{}, group_rest{};
        struct ProcessEntry {
            uint16_t index = 0;
            uint8_t mac[6]{};
            bool used = false;
        };
        static constexpr unsigned process_entries =
            cx5::ethernet_process_entry_last - cx5::ethernet_process_entry_first + 2;
        ProcessEntry wide[process_entries]{}; // the last one is the catch-all
        // The catch-all is the system's own: promiscuous receive on the
        // interface. A process cannot have it meanwhile, nor the reverse.
        bool rest_own = false;
        // The match table: rules with a mask of the process's choosing.
        HardwareObject match_table{};
        struct MatchGroup {
            HardwareObject group{};
            uint8_t mask[cx5::ethernet_match_bytes]{};
            uint64_t used = 0;
        };
        MatchGroup match_groups[cx5::ethernet_match_slots]{};
        // A process holding the whole port: a one-entry table that sends
        // every frame to the match table, made the first table frames meet.
        HardwareObject claim_table{}, claim_group{};
        bool claim_entry = false, claimed = false;
        // The claim's table named first itself (both ports' frames under an
        // aggregate), and its entry ahead of the rest that leaves the
        // aggregate's own frames (LACP) to the system while one stands.
        HardwareObject claim_lacp_group{};
        bool claim_over = false, claim_lacp_entry = false;
        // The claimant takes the aggregate's frames as well (DPDK's lacp_by_user): no such entry.
        bool claim_lacp_user = false;
        // How the claim was made: 1 through the one-entry table, 2 with
        // the match table itself as the first table (where the device
        // refuses a second table beside the port's).
        uint8_t claim_way = 0;
        // The level the port's table was made at (0 where the device
        // refused the lower one), and the table ahead of it: process rules
        // that frames meet before the port's own, in the same slots as the
        // match table, with a last entry that sends the rest on to the
        // port's table. It is the first table while it holds a rule.
        uint8_t table_level = 0;
        bool ahead_under = false; // rules ahead named as the demux table's next, not first themselves
        HardwareObject ahead_table{}, ahead_miss_group{};
        MatchGroup ahead_groups[cx5::ethernet_ahead_slots]{};
        bool ahead_miss = false, ahead = false;
        uint16_t ahead_rules = 0;
        // The forwarding destination for every rule; retained so a multicast
        // join after steering can add its own entry without the queues.
        uint32_t tir = 0;
        cx5::EthernetSteeringScope scope = cx5::EthernetSteeringScope::diagnostic;
        EthernetFlowEntry entries[cx5::ethernet_flow_entry_limit]{};
        uint16_t entry_count = 0;
        bool entry_set = false, owned = false, live = false;
        uint8_t step = 0;
        cx5_command_result last_error{};
    };
    bool ethernet_steer(EthernetSteering &steering, const EthernetQueues &queues, cx5::EthernetSteeringScope scope);
    bool ethernet_unsteer(EthernetSteering &steering);
    // IPv6 membership: 33:33:xx joins as IPv6, other multicast as IPv4. The
    // command lock must be held by the caller (they issue firmware commands).
    bool ethernet_multicast_add(EthernetSteering &steering, const uint8_t destination[6]);
    bool ethernet_multicast_remove(EthernetSteering &steering, const uint8_t destination[6]);
    // The port's own rules written again for another address of the port:
    // each is deleted and put back in its place, so for a moment nothing
    // is received for either address. The neighbour-solicitation group of
    // the old address goes and that of the new one comes. Refused, with
    // nothing changed, while a process has a rule for that address or the
    // experimental merge rule exists. If a command fails the rules are
    // moved back; `mac` is not changed here (set_address does that, when
    // everything else has followed). True also where there are no rules:
    // the next table is made for whatever `mac` is then. Command lock held.
    bool ethernet_readdress(EthernetSteering &steering, const uint8_t next[6]);
    // Promiscuous receive for the system: every frame that no rule took
    // goes to the port's own queue, through the same last entry a process
    // may ask for, so only one of the two can have it. Frames with a
    // foreign unicast address arrive on one queue, without spreading. The
    // entry goes with the table; the caller asks again after a rebuild.
    bool ethernet_promiscuous(EthernetSteering &steering, bool on);
    bool ethernet_promiscuous() const { return ethernet_promiscuous_; }
    // A rule for a process: frames to this destination with this type go to
    // the receive interface (TIR) the process made, not to the port's own
    // queues. Only a (destination, type) pair no rule has yet. It lives in
    // the port's table, so it goes when the table does; the provider puts
    // it back when the table returns. Command lock held, as above.
    // With type 0 the rule takes every frame to that destination that no
    // rule with a type took; with type 0 and an all-zero destination it
    // takes every frame nothing else took (one such rule per port).
    bool ethernet_process_rule_add(EthernetSteering &steering, const uint8_t destination[6], uint16_t ethertype,
                                   uint32_t tirn);
    // `tirn` may be this instead of a receive interface, for the two kinds
    // of rule without a type: the frames then go to the match table, where
    // rules written with ethernet_match_add decide.
    static constexpr uint32_t to_match_table = 0xfffffffe;
    // A rule in the match table: a frame whose outer headers equal `value`
    // under `mask` (firmware's 64-byte layout) goes to the TIR. Rules with
    // a mask that matches on more are tried first. `index` names the rule.
    // The table sees only what an entry of the port's table sent to it.
    bool ethernet_match_add(EthernetSteering &steering, const uint8_t mask[cx5::ethernet_match_bytes],
                            const uint8_t value[cx5::ethernet_match_bytes], uint32_t tirn, uint16_t &index,
                            bool ahead = false, const cx5::MatchAction &action = cx5::MatchAction());
    bool ethernet_match_remove(EthernetSteering &steering, uint16_t index); // true when it is gone
    // The whole port for the processes: every received frame goes to the
    // match table and none to the port's own rules, which stay as they are
    // and take over again at ethernet_release. Unsteering releases first.
    bool ethernet_claim(EthernetSteering &steering);
    bool ethernet_release(EthernetSteering &steering);
    // The table ahead of the port's: made and named the first table at the
    // first rule that asks for it, and the port's table first again when
    // the last such rule goes. Not while a process holds the whole port.
    bool ethernet_ahead(EthernetSteering &steering);
    bool ethernet_ahead_end(EthernetSteering &steering);
    // Once the first table has been named to the device, a rebuilt port
    // table is named too instead of relying on being the only one.
    bool root_named = false;
    // True when the rule is gone, including when it was never there.
    bool ethernet_process_rule_remove(EthernetSteering &steering, const uint8_t destination[6], uint16_t ethertype);
    // The firmware number of an object a process created, if it is of the
    // kind that `destroy` undoes.
    bool user_object_number(const UserContext &context, uint32_t handle, uint16_t destroy, uint32_t &number) const;
    // One counter of a flow counter object a process made: the object's own
    // when it is a single counter, or the one `offset` into its block.
    // Never a counter outside the object.
    bool user_flow_counter(const UserContext &context, uint32_t handle, uint32_t offset, uint32_t &number) const;
    // The way out for a process that steers what it sends: frames from the
    // send queue `sqn`, and no others, go to the transmit flow table
    // `table` instead of straight to the wire. Both are the process's own;
    // the caller has checked that. The entries live in a first transmit
    // table that is made and named with the first of them and destroyed
    // with the last, so a port no process steers on has no transmit table
    // at all, as before. While it exists, every frame the port sends (the
    // system's too; RDMA has tables of another type and is expected not
    // to meet this one) is looked up in it once, matches no entry and
    // leaves as before. Command lock held.
    bool transmit_rule_add(uint32_t sqn, uint32_t table, uint16_t &index);
    bool transmit_rule_remove(uint16_t index); // true when it is gone, and the table with the last
    unsigned transmit_rules() const { return tx_root_.rules; }
    // G3b: the selected receive pool as a kernel MKey (32 x 64 KiB normally,
    // 512 x 64 KiB for explicit software LRO), the selected number of posted
    // WQEs, polled completion and replenishment. Frame source is taken from
    // the frame itself; destination, run, sequence, length and pattern are
    // verified.
    bool ethernet_rx_start(EthernetQueues &queues, uint32_t run, uint32_t sequence, uint16_t bytes);
    bool ethernet_rx_poll(EthernetQueues &queues, uint32_t run, uint32_t sequence, uint16_t bytes);
    bool ethernet_rx_stop(EthernetQueues &queues);
    bool ethernet_rx_release(EthernetQueues &queues);
    // Packet pools kept when their queues go, for the queues made next: at
    // an MTU change, and while the interface is down. Their size does not
    // depend on the MTU, so the next queues take them back and neither a
    // new set nor a restoration of the old has to find the memory again:
    // with no IOMMU a 32 MiB pool must be contiguous, and a failed
    // allocation there left a port with no queues (ConnectX-7 in a virtual
    // machine, 2026-12-28). The memory stays in use while the interface is
    // down (ethernet_pools_kept). Once queues are running, at sleep and at
    // stop, what is still kept is released; a quarantined or removed card
    // keeps none. Off unless the owner of the queues turns it on, which the
    // driver does once at start.
    bool ethernet_pool_keep = false;
    void ethernet_pools_trim();
    uint64_t ethernet_pools_kept() const;
    bool ethernet_pool_take(uint64_t bytes, Buffer &pool);
    IOReturn ethernet_pool_put(Buffer &pool);
    static constexpr unsigned ethernet_pool_spares = 80;
    Buffer ethernet_pool_spare_[ethernet_pool_spares]{};
    uint32_t ethernet_pool_reused = 0;
    // G4a: ordinary Ethernet service. `ethernet_ip_start` allocates the same
    // RX pool and TX buffer as the diagnostics but keeps its own mode and
    // counters; `ethernet_ip_stop` stops polling without freeing DMA.
    bool ethernet_ip_start(EthernetQueues &queues, uint16_t mtu);
    bool ethernet_ip_stop(EthernetQueues &queues);
    // Ordinary transmit: stage one complete frame, then let the
    // completion-driven service move it to the 16 KiB buffer. `unavailable`
    // means the data path is off, `full` is saturation, `invalid` a refused
    // frame length.
    enum class EthernetTxResult : uint8_t { ok, unavailable, full, invalid };
    EthernetTxResult ethernet_ip_tx_enqueue(EthernetQueues &queues, const cx5::EthernetFrameSource &frame,
                                            uint16_t &bytes);
    bool ethernet_ip_tx_service(EthernetQueues &queues);
    // Ordinary TX primitives, in the order the provider lock model needs:
    // complete() polls one completion batch; ready() exposes the oldest staged
    // frame while the caller holds the FIFO lock and reports when a nonempty
    // lane has exhausted its DMA slots. The caller copies to tx_buffer()
    // outside the FIFO lock. post() rings the doorbell, then retire()
    // releases the FIFO slot under the lock. ready() skips cancellations.
    bool ethernet_ip_tx_complete(EthernetQueues &queues);
    const uint8_t *ethernet_ip_tx_ready(EthernetQueues &queues, uint16_t &bytes, bool *dma_blocked = nullptr);
    bool ethernet_ip_tx_post(EthernetQueues &queues, uint16_t bytes);
    // Producer slot the caller must stage the next frame into.
    uint8_t *ethernet_ip_tx_buffer(EthernetQueues &queues);
    // Free transmit slots; zero means the DMA pipeline is full.
    uint32_t ethernet_ip_tx_credit(const EthernetQueues &queues) const;
    void ethernet_ip_tx_retire(EthernetQueues &queues);
    // The same primitives for one named send queue, touching nothing that
    // another queue's caller uses. The caller owns the queue: the provider's
    // data lock in the original model, TxQueue::busy with tx_lanes.
    // With `freed`, what the completed sends held is handed back for the
    // caller to release once it has let go of the queue (room for
    // TxQueue::slots); without, it is released here.
    bool ethernet_tx_poll_lane(EthernetQueues &queues, unsigned index, uint32_t *completed = nullptr,
                               void **freed = nullptr, unsigned *freed_count = nullptr);
    const uint8_t *ethernet_ip_tx_ready_lane(EthernetQueues &queues, unsigned index, uint16_t &bytes,
                                             bool *dma_blocked = nullptr);
    uint8_t *ethernet_ip_tx_buffer_lane(EthernetQueues &queues, unsigned index);
    bool ethernet_ip_tx_post_lane(EthernetQueues &queues, unsigned index, uint16_t bytes);
    bool ethernet_ip_tx_post_lane(EthernetQueues &queues, unsigned index, uint16_t bytes,
                                  const cx5::EthernetTxMetadata &metadata);
    void ethernet_ip_tx_retire_lane(EthernetQueues &queues, unsigned index);
    // Send doorbells go through a page no RDMA post shares, so ringing one
    // needs no lock: the condition for servicing send queues separately.
    bool ethernet_uar_dedicated() const { return eth_uar_.live; }
    bool ethernet_ip_rx_poll(EthernetQueues &queues);
    // Worker shard poll: queues assigned by i % workers, one private ring and
    // cursor per worker. Returns any work; *consumed is the CQE delta.
    // Whether one worker's queues have anything for a poll: a completion
    // written, a compressed block open, a fault, or frames still staged. Reads
    // one byte per queue; for the thread that owns the wave, between waves.
    bool ethernet_rx_shard_pending(const EthernetQueues &queues, unsigned worker, unsigned workers) const;
    bool ethernet_ip_rx_poll_shard(EthernetQueues &queues, unsigned worker, unsigned workers,
                                   unsigned *consumed = nullptr);
    bool ethernet_ip_rx_take(EthernetQueues &queues, uint8_t *frame, size_t capacity, uint16_t &bytes,
                             cx5::EthernetRxChecksum *checksum = nullptr, uint8_t *segments = nullptr,
                             uint8_t *queue = nullptr);
    bool ethernet_ip_rx_peek_shard(EthernetQueues &queues, unsigned worker, cx5::EthernetRxRing::View &view);
    void ethernet_ip_rx_retire_shard(EthernetQueues &queues, unsigned worker);
    bool ethernet_ip_rx_take_shard(EthernetQueues &queues, unsigned worker, uint8_t *frame, size_t capacity,
                                   uint16_t &bytes, cx5::EthernetRxChecksum *checksum = nullptr,
                                   uint8_t *segments = nullptr, uint8_t *queue = nullptr);
    // G3b transmit: one 16 KiB frame buffer as a kernel MKey, SQ posting in
    // batches of 16, TX completion polling.
    bool ethernet_tx_start(EthernetQueues &queues, uint16_t bytes, uint32_t run, uint32_t sequence, uint32_t count,
                           const uint8_t peer[6]);
    bool ethernet_tx_pump(EthernetQueues &queues);
    bool ethernet_tx_poll(EthernetQueues &queues);
    bool ethernet_tx_stop(EthernetQueues &queues);
    bool ethernet_tx_release(EthernetQueues &queues);
    uint16_t ethernet_mtu = 0, max_ethernet_mtu = 0;
    uint16_t frame_admin_mtu = 0, frame_oper_mtu = 0, vport_frame_mtu = 0;
    static uint8_t roce_mtu(uint16_t ethernet_bytes) {
        // Reserve 96 bytes for RoCE v2 headers, including IPv6 and extensions.
        uint8_t result = 0;
        for (uint8_t n = 1; n <= 5; ++n)
            if (uint32_t(128u << n) + 96 <= ethernet_bytes) result = n;
        return result;
    }
    // The port takes another address. Receive rules, the RoCE address table
    // and whoever copied the old one are the caller's to move first.
    bool set_address(const uint8_t next[6]);
    // The address as the function's vport context lists it, which is what
    // Linux's driver writes after a change (its `current_uc_mac_address`
    // list). Nothing in this driver depends on the result.
    bool vport_address_list(const uint8_t address[6]);
    bool source_gid(bool enable);
    // Program or clear one further RoCE v2 address table entry. An
    // IPv4-mapped GID is written as an IPv4 source address.
    bool source_gid_entry(unsigned index, const uint8_t address[16], bool enable);
    bool alloc_pd(HardwareObject &pd);
    bool dealloc_pd(HardwareObject &pd);
    bool register_mr(HardwareObject &mr, uint32_t pd, uint64_t address, uint64_t length, const uint64_t *pages,
                     size_t count, uint32_t access, uint32_t &key, unsigned log_page = 12);
    bool deregister_mr(HardwareObject &mr, uint32_t key);
    // A memory window's key (see cx5::create_window_mkey), and its end.
    bool create_window(HardwareObject &window, uint32_t pd, bool invalidate, uint32_t &key);
    bool destroy_window(HardwareObject &window);
    // `log_entries` is the CQ ring size (5..12). TX CQs keep 5, the Ethernet
    // RX pair selects its geometry's log and an RDMA CQ the size its creator
    // asked for. `observer` adds the userspace live word after the record.
    // The identity the next objects are made under; set and cleared by the
    // caller around the creation (see HardwareObject::uid). Only what a
    // process's own commands may need to name takes it: protection domain,
    // completion queue, queue pair, receive pool, DC target, doorbell page.
    uint16_t create_uid = 0;
    static bool takes_identity(uint16_t opcode) {
        return opcode == 0x800 || opcode == 0x400 || opcode == 0x500 || opcode == 0x90c || opcode == 0x710 ||
               opcode == 0x802;
    }
    void stamp(uint16_t uid) {
        if (uid) {
            input_[2] = uint8_t(uid >> 8);
            input_[3] = uint8_t(uid);
        }
    }
    bool create_cq(HardwareCQ &cq, uint32_t eqn = UINT32_MAX, uint32_t uar_page = UINT32_MAX, unsigned log_entries = 5,
                   bool observer = true
                   // Ask the device to compress this CQ's entries, in this layout.
                   ,
                   cx5::EthernetCqeLayout compress = cx5::EthernetCqeLayout::none);
    bool destroy_cq(HardwareCQ &cq);
    // A user-posted QP passes the allocated firmware UAR ID its doorbells use;
    // the kernel's own UAR is used when the index is left unspecified.
    static constexpr uint32_t kernel_uar = UINT32_MAX;
    // RC queue pairs this HCA object tracks at once: the size of the fixed
    // QP-number index every completion is resolved through.
    static constexpr unsigned max_qps = 4096;
    // `log_rq` and `log_sq` are the queue sizes (5..10); each takes one
    // request fewer than its slots.
    // 2^log_entries entries (5..12) of one scatter entry each, in `pd`.
    // With a CQ the queue is an XRC one in `xrcd` (the driver's own domain
    // when null): CREATE_XRC_SRQ instead of a receive memory pool.
    bool create_srq(HardwareSRQ &srq, uint32_t pd, unsigned log_entries, HardwareCQ *cq = nullptr,
                    const HardwareObject *xrcd = nullptr, bool list = false);
    bool alloc_xrcd(HardwareObject &xrcd);
    bool dealloc_xrcd(HardwareObject &xrcd);
    // A target queue pair in `xrcd`: no send or receive queue, the driver's
    // own protection domain and placeholder CQ, as Linux makes them.
    bool create_xrc_target(HardwareQP &qp, const HardwareObject &xrcd);
    static constexpr uint32_t xrc_initiator = 0xfffffffeu; // create_qp's log_rq for an initiator
    // create_qp's log_rq for a DC initiator: a send queue, and receives it
    // never has from `srq` or, without one, from the driver's placeholder.
    static constexpr uint32_t dc_initiator = 0xfffffffdu;
    // A DC target (CREATE_DCT): receives from `srq`, completing on `cq`. It
    // is drained before it is destroyed, by destroy_qp.
    bool create_dc_target(HardwareQP &qp, uint32_t pd, HardwareCQ &cq, HardwareSRQ &srq, const DcTarget &target);
    // Refused while a queue pair still takes its receives from it.
    bool destroy_srq(HardwareSRQ &srq);
    // Ask for the limit event once fewer than `limit` receives are left
    // (0 asks for none). One event for each asking.
    bool arm_srq(HardwareSRQ &srq, uint16_t limit);
    // After how many completions (count) or microseconds (period, 12 bits)
    // an armed completion queue reports its event.
    bool moderate_cq(HardwareCQ &cq, uint16_t period, uint16_t count);
    // Add a datagram queue pair to a multicast group's receivers, or take
    // it out.
    bool multicast(HardwareQP &qp, const uint8_t *group, bool attach);
    // With `srq` the QP has no receive queue of its own, and its receive CQ
    // must have room to hold back the shared queue's whole capacity.
    bool create_qp(HardwareQP &qp, uint32_t pd, HardwareCQ &send, HardwareCQ &recv, uint32_t uar_page = kernel_uar,
                   unsigned log_rq = 5, unsigned log_sq = 5, HardwareSRQ *srq = nullptr);
    bool destroy_qp(HardwareQP &qp);
    bool reset_qp(HardwareQP &qp);
    bool transition(HardwareQP &qp, uint16_t opcode, const cx5::RCConnection &connection);
    // The next state of an unreliable-datagram queue pair, which has no
    // peer: its key with the move out of reset (0x502), nothing with the
    // next (0x503), the first packet number with the last (0x504).
    bool datagram_transition(HardwareQP &qp, uint16_t opcode, uint32_t qkey, uint8_t tx_port, uint32_t send_psn);
    // Kernel posting never inlines: the request's bytes live in the posting
    // process, which this path cannot read. Inline requests are refused.
    bool post(HardwareQP &qp, uint64_t work_id, const cx5::SendRequest &request);
    // Whether the queue pair and its completion queue have room for one more
    // send. An unsignalled request never takes the last slot or the last
    // credit: only a signalled one can release what is outstanding.
    static bool send_room(const HardwareQP &qp, bool signaled) {
        const uint32_t reserve = signaled ? 0 : 1;
        return qp.sends.can_post(qp.producer) && qp.send_cq && qp.sends.pending() + reserve < qp.sends.capacity() &&
               qp.send_cq->outstanding + qp.send_cq->reserved + reserve < qp.send_cq->capacity();
    }
    bool post(HardwareQP &qp, uint64_t work_id, uint8_t opcode, uint64_t local, uint32_t lkey, uint32_t length,
              uint64_t remote, uint32_t rkey);
    bool receive(HardwareQP &qp, uint64_t work_id, uint64_t address, uint32_t length, uint32_t lkey);
    cx5::CQResult poll(HardwareCQ &cq, cx5::Completion &completion, cx5::WorkRecord &work,
                       void **client_context = nullptr, bool *user_posted = nullptr);
    bool mr_in_flight(uint32_t key) const;
    void *qp_context(uint32_t qpn) const;
    // Context-owned UARs for userspace doorbells; only with 16 KiB UAR pages,
    // so one firmware UAR is exactly one mappable host page.
    bool alloc_uar(HardwareObject &uar, bool kernel_use = false);
    // True when the dedicated uncached Ethernet UAR page exists (16 KiB UAR
    // pages negotiated), which is what allows Ethernet MSI-X.
    bool has_ethernet_uar() const { return eth_uar_.live; }
    bool dealloc_uar(HardwareObject &uar);
    // EQ/CQ/QP contexts take the ALLOC_UAR resource ID without scaling.
    // Only the BAR byte offset below depends on the negotiated page size.
    // The firmware's ALLOC_UAR id is the 24-bit `uar_page` value the CQ and EQ
    // contexts name (mlx5_ifc cqc_bits.uar_page / eqc_bits.uar_page), so it is
    // used unscaled. The BAR offset of that page is `id << uar_shift_`: with
    // 16 KiB pages one id spans four 4 KiB page numbers, and the mapping must
    // start at the id, not at four times it.
    uint32_t uar_page_index(const HardwareObject &uar) const { return uar.id; }
    uint64_t uar_page_offset(const HardwareObject &uar) const { return uint64_t(uar.id) << uar_shift_; }
    // `mac` is the address the port uses now, `permanent_mac` the card's
    // own, which identifies the function whatever the system has set.
    uint8_t mac[6]{}, permanent_mac[6]{}, gid[16]{};
    // This function's port in a link aggregate (1 or 2), given to the send
    // queues' TIS; 0 leaves it out. Set before the queues are made.
    uint8_t lag_port = 0;
    // The aggregate itself (CREATE_LAG and its relatives). Only the card's
    // first function issues these. An affinity is the port, 1 or 2, that
    // the queues given to port 1, and to port 2, really send on.
    bool lag_create(unsigned affinity_1, unsigned affinity_2);
    bool lag_modify(unsigned affinity_1, unsigned affinity_2);
    bool lag_destroy();
    bool lag_demux_end();
    // Whether firmware took CREATE_VPORT_LAG with the last aggregate, and what it said if not.
    bool lag_vport = false;
    uint8_t lag_vport_status = 0;
    uint32_t lag_vport_syndrome = 0;
    // The table that goes with it: first for what this function receives,
    // naming the table that was first before it as the next. Without it the
    // second port's frames all came to this function (seen 2026-12-24: the
    // second interface heard no LACP partner). Where it cannot be made or
    // put first, CREATE_VPORT_LAG is taken back and the aggregate stands
    // without either.
    HardwareObject lag_demux;
    uint8_t lag_demux_status = 0;
    uint32_t lag_demux_syndrome = 0;
    // The first receive table as the port's own steering means it: named to
    // firmware directly, or as the demux table's next while that exists.
    // `name` false records one that firmware takes as first unnamed.
    bool receive_root(uint32_t table_id, bool name = true);
    void receive_root_gone(uint32_t table_id);
    // Firmware numbers tables from 0 and the port's own is usually table 0
    // (seen 2026-12-24), so whether there is one is kept beside the id.
    // While 0 was read as none, the port's table was never named first
    // again when an aggregate ended.
    uint32_t receive_root_id = 0;
    bool receive_root_live = false;
    // The table of rules ahead, while it has its entry onward. In use
    // (`ahead`), it is named first itself, aggregate or not: with
    // CREATE_VPORT_LAG both ports' frames meet this function's first table,
    // and the demux table after it sends on what no rule took. Named as the
    // demux table's next instead, it was met by the first port's frames
    // only (112500 of 200000 datagrams, 2026-12-24).
    EthernetSteering *ahead_st = nullptr;
    uint32_t ahead_miss_dest = 0, ahead_repoints = 0;
    uint8_t port_table_level = 0;
    bool ahead_miss_point(uint32_t table_id);
    bool ahead_first() const { return ahead_st && ahead_st->ahead; }
    // A whole-port claim under an aggregate is the same: first for both
    // ports, as Linux has it, with LACP left to the system by default.
    EthernetSteering *claim_st = nullptr;
    uint32_t claim_lacp_sets = 0;
    bool claim_lacp(bool on);
    bool claim_first() const { return claim_st && claim_st->claimed && claim_st->claim_over; }
    bool over_first() const { return ahead_first() || claim_first(); }
    uint32_t over_table() const { return ahead_first() ? ahead_st->ahead_table.id : claim_st->claim_table.id; }
    unsigned demux_level() const {
        return port_table_level > cx5::ethernet_demux_table_level ? cx5::ethernet_demux_table_level : 0;
    }
    // Set by the driver for both functions while the aggregate is its own; read by the MTU scope check.
    uint8_t lag_expected = 0;
    // The demux table was taken away with the first table it named, and is made again with the next one.
    bool lag_demux_again = false;
    uint32_t lag_demux_remade = 0;
    // After the last DESTROY_LAG: 0 no first table to name, 1 another table first and back, 2 naming it refused, 3 named but no other table could be first.
    uint8_t lag_root_again = 0;
    uint32_t lag_root_at_destroy = 0;
    // False when the device did not answer; `active` false when it says
    // there is no aggregate.
    bool lag_query(cx5::LagState &state, bool &active);
    bool blueflame_capable = false, blueflame_enabled = false;
    uint32_t blueflame_buffer_bytes = 0;
    uint64_t blueflame_posts = 0;
    // Requested by the personality before start(); granted only after the
    // firmware confirms 16 KiB UAR pages via SET_HCA_CAP and a re-query.
    bool user_queues_requested = false, user_queues = false;
    // Userspace BlueFlame: a context may map its UAR page write-combined and
    // push WQEs itself. Granted only with user queues and once the kernel's
    // own BlueFlame path is enabled on this HCA (capability, bank size and
    // a working write-combined mapping of the same kind of page).
    bool user_blueflame_requested = false, user_blueflame = false;
    // PCIe relaxed ordering on memory keys (tried per registration; a firmware
    // refusal falls back to strict ordering and is reported) and acknowledgement
    // requests on every packet instead of the vendor default of every 256.
    bool relaxed_ordering_requested = false, relaxed_ordering_refused = false;
    struct IcmSpace {
        uint64_t start = 0;
        uint32_t blocks = 0;
        uint64_t *bits = nullptr;
    };
    IcmSpace icm_[icm_kinds];
    uint8_t icm_log_block_ = 0;
    uint64_t icm_live_bytes_ = 0;
    void icm_release(uint32_t where);
    // PCIe maximum payload size to raise the card's path to at start; 0 leaves it.
    // A size the performance profile can have: that many receive queues,
    // send queues and receive workers alike.
    static constexpr bool ethernet_profile_size(unsigned count) { return count == 8 || count == 16; }
    // Software receive merging joins nothing: set, before any queue exists,
    // where the kernel cannot be told how many segments a packet holds.
    bool ethernet_lro_no_merge = false;
    // Completion compression on the deep software-merge receive CQs, read
    // when the queues are created: cx5::ethernet_cqe_request_off, _device
    // (the layout the device prefers) or _basic. The basic layout is what
    // those CQs had before there was a choice.
    uint8_t ethernet_cqe_request = cx5::ethernet_cqe_request_basic;
    // Interrupt moderation of the Ethernet receive completion queues, set
    // when they are made: the card holds an event until this many
    // microseconds have passed or this many completions wait, whichever is
    // first. 0 and 0: an event at the first completion, as before.
    uint16_t ethernet_rx_cq_period = 0, ethernet_rx_cq_count = 0;
    // The same for the send completion queues: an event after this many
    // microseconds or completions, whichever is first. Senders take their
    // queue's completions themselves; the event is for a queue nobody is
    // sending on.
    uint16_t ethernet_tx_cq_period = 0, ethernet_tx_cq_count = 0;
    // Whether an empty send queue starts again at its first slot.
    bool ethernet_tx_slot_reuse = true;
    // Releases what a send held (TxQueue::held). Set once, before any send.
    void (*ethernet_tx_held_release)(void *cookie) = nullptr;
    int64_t ethernet_tx_held_now = 0; // sends holding a buffer of the stack's
    // Each such send belongs to the generation current when it was posted,
    // and the count of a generation's sends not yet finished is kept: the
    // keeper of the send mappings starts a new generation and waits for the
    // old one's count to reach zero before it unmaps anything (sends finish
    // in order on one queue, not across queues, so no single count of
    // finished sends would say that).
    uint32_t ethernet_tx_held_generation = 0;
    int64_t ethernet_tx_held_of[4]{};
    uint32_t ethernet_tx_held_advance() {
        return __atomic_fetch_add(&ethernet_tx_held_generation, 1, __ATOMIC_SEQ_CST);
    }
    // Count a packet as held from now (a send being staged or posted) and
    // name its generation; and the reverse, for one that was never posted.
    // Where holds began and ended, since start: a held count that does not
    // return to zero is told apart by these.
    enum HeldTrace : unsigned {
        held_staged,       // begun: a send staged by reference
        held_direct,       // begun: a send posted by its sender
        held_done,         // ended: the card completed the send
        held_destroyed,    // ended: its queue was destroyed
        held_ring,         // ended: its staging ring was emptied
        held_refused,      // ended: staged, then not accepted by the queue
        held_unpublished,  // ended: counted, then never staged
        held_orphans_lost, // a packet set aside with no room to remember it
        held_trace_count
    };
    uint64_t ethernet_tx_held_trace[held_trace_count]{};
    void ethernet_tx_held_note(HeldTrace what) {
#if REALMLX5_DEBUG
        __atomic_fetch_add(&ethernet_tx_held_trace[what], uint64_t(1), __ATOMIC_RELAXED);
#else
        (void)what;
#endif
    }
    uint8_t ethernet_tx_hold(HeldTrace why = held_direct) {
        ethernet_tx_held_note(why);
        const uint32_t generation = __atomic_load_n(&ethernet_tx_held_generation, __ATOMIC_SEQ_CST);
        __atomic_fetch_add(&ethernet_tx_held_of[generation & 3], int64_t(1), __ATOMIC_SEQ_CST);
        __atomic_fetch_add(&ethernet_tx_held_now, int64_t(1), __ATOMIC_RELAXED);
        return uint8_t(generation & 3);
    }
    void ethernet_tx_unhold(uint8_t generation, HeldTrace why) {
        ethernet_tx_held_note(why);
        __atomic_fetch_sub(&ethernet_tx_held_now, int64_t(1), __ATOMIC_RELAXED);
        __atomic_fetch_sub(&ethernet_tx_held_of[generation & 3], int64_t(1), __ATOMIC_SEQ_CST);
    }
    // Post the staged reference at the head of a queue's ring. 1: posted;
    // 0: it could not be sent and was given up (packet released), the
    // caller retires it; -1: the queue cannot post now, it stays staged.
    int ethernet_ip_tx_post_reference_lane(EthernetQueues &queues, unsigned index, const uint8_t *staged,
                                           uint16_t bytes);
    // Empty a send queue's staging ring. Packets staged by reference are
    // set aside, not freed here (a caller may hold a spinlock), and freed
    // by ethernet_tx_orphans_free from a path that may sleep.
    void ethernet_tx_ring_drop(TxQueue &queue);
    void ethernet_tx_orphans_free();
    void *ethernet_tx_orphans[EthernetQueues::ethernet_tx_queues_max * 32]{};
    unsigned ethernet_tx_orphan_count = 0;
    bool ethernet_tx_held_drained(uint32_t generation) const {
        return __atomic_load_n(&ethernet_tx_held_of[generation & 3], __ATOMIC_SEQ_CST) == 0;
    }
    // A segmented send whose payload the card reads where it lies: `headers`
    // is the start of the frame, `pieces` the payload after the headers.
    // On success the queue holds `cookie` until the send completes.
    bool ethernet_ip_tx_post_gather_lane(EthernetQueues &queues, unsigned index, uint16_t bytes,
                                         const cx5::EthernetTxMetadata &metadata, const uint8_t *headers,
                                         uint16_t headers_bytes, const cx5::EthernetTxPiece *pieces, unsigned count,
                                         void *cookie, int held_generation = -1);
    void ethernet_tx_drop_held(TxQueue &queue);
    // What the completion queue being made is given (create_cq reads it).
    uint16_t cq_period_ = 0, cq_count_ = 0;
    uint32_t max_payload_requested = 0;
    char payload_note[64] = {};
    uint64_t relaxed_ordering_keys = 0;
    bool ack_request_every_packet = false;

private:
    // The timestamp format new queues are made with: 0 free running, 1 the
    // card's default (start() says which, from the capabilities).
    uint8_t sq_ts_format_ = 0, rq_ts_format_ = 0, qp_ts_format_ = 0;
    static constexpr uint32_t max_pages = uint32_t(Buffer::max_allocation_bytes / 4096);
    // The most a start-up phase may ask for, over as many pools as it takes:
    // 4 GiB, a bound on a damaged answer and nothing a card is known to want.
    static constexpr uint32_t max_startup_pages = 1u << 20;
    // One piece of steering memory is 16 MiB at most. On firmware 16.28.2006
    // a 32 MiB piece takes two batches of host pages and then never answers:
    // the command times out and the port is quarantined. 16 MiB takes 36 ms.
    static constexpr unsigned icm_log_piece_max = 24;
    struct Pool {
        Buffer buffer{};
        uint32_t count = 0, owned = 0;
        uint16_t function = 0;
        uint64_t given[(max_pages + 63) / 64]{};
        void mark_given(uint32_t page) { given[page / 64] |= uint64_t(1) << (page % 64); }
        bool take_given(uint32_t page) {
            if (page >= count) return false;
            const uint64_t mask = uint64_t(1) << (page % 64);
            auto &word = given[page / 64];
            if (!(word & mask)) return false;
            word &= ~mask;
            return true;
        }
    } boot_, initial_;
    HardwareObject uar_{}, eq_{}, skipped_uars_[4]{};
    // Dedicated uncached UAR page for the ordinary Ethernet path (SQ, CQs,
    // EQ), so MSI-X doorbells never share the write-combining BlueFlame page.
    HardwareObject eth_uar_{};
    // Second Ethernet UAR page for a partitioned doorbell set. Absent when
    // allocation fails or the firmware grants only 4 KiB UAR pages, in which
    // case both queues keep the first page.
    HardwareObject eth_uar2_{};
    // Set only after the second page's mapping succeeded; cleared when it is
    // released. Queue creation consults this, never ownership.
    bool eth_uar2_mapped_ = false;
    Buffer eq_buffer_{};
    HardwareObject comp_eq_{};
    HardwareObject user_eq_{};
    Buffer user_eq_buffer_{};
    // The first transmit table (transmit_rule_add): which send queue each
    // entry is for, 0 for none.
    struct TransmitRoot {
        HardwareObject table{}, group{};
        uint32_t sqn[cx5::ethernet_transmit_entries]{};
        unsigned rules = 0;
    } tx_root_;
    bool transmit_root_end();
    // What the device offers, read once: 0 entries where it paces nothing.
    bool rate_known_ = false;
    uint16_t rate_table_ = 0;
    bool rate_used_[rate_limit_entries]{}; // entry i is index i+1; index 0 means no limit
    uint32_t user_eq_consumer_ = 0;
    bool user_events_ = false; // the queue is on the completion vector and armed
    bool create_user_eq();
    Buffer comp_eq_buffer_{};
    uint32_t comp_eq_consumer_ = 0;
    bool create_completion_eq();
    uint8_t input_[8192]{}, output_[8192]{};
    // Create-time RQT entry list. Keeping this in the HCA object avoids a
    // 1 KiB array on the already shallow kernel stack; commands themselves
    // are serialized by the provider.
    uint32_t ethernet_rqt_[EthernetQueues::ethernet_rqt_entries_max]{};
    uint8_t next_key_ = 1;
    uint32_t uar_shift_ = 12;
    HardwareQP *qps_ = nullptr;
    HardwareSRQ *srqs_ = nullptr;
    // The XRC domain Linux names in every queue pair that uses a shared
    // receive queue; held while any shared queue exists.
    HardwareObject xrcd_{};
    // What XRC queue pairs name where they have nothing of their own, as
    // Linux keeps them: a second domain, a protection domain, a CQ nobody
    // reads and an XRC receive queue nobody fills. Held while any XRC queue
    // pair exists.
    HardwareObject xrcd1_{}, xrc_pd_{};
    HardwareCQ xrc_cq_{};
    HardwareSRQ xrc_srq_{};
    // The basic queue a DC initiator names when it has none (Linux's s1).
    HardwareSRQ dc_srq_{};
    uint32_t xrc_users_ = 0;
    bool xrc_begin(bool basic = false);
    void xrc_end();
    // Allocated with the first QP and kept for the life of this object.
    cx5::HeapPointerIndex<HardwareQP, max_qps> qp_index_{};
    void header(uint16_t opcode, uint16_t modifier = 0);
    bool call(size_t in_bytes = 16, size_t out_bytes = 16);
    bool simple(uint16_t opcode, uint16_t modifier = 0, size_t out_bytes = 16);
    bool create(HardwareObject &object, size_t in_bytes);
    bool create_long(HardwareObject &object, const uint8_t *input, size_t in_bytes);
    bool destroy(HardwareObject &object, uint16_t opcode);
    bool provide(Pool &pool, uint16_t phase);
    bool reclaim(Pool &pool);
    // Pages firmware asked for after startup, one pool per request.
    struct RuntimePool {
        Pool pool{};
        RuntimePool *next = nullptr;
    };
    RuntimePool *runtime_pools_ = nullptr;
    Pool *page_owner(uint16_t function, uint64_t dma);
    bool give_pages(uint16_t function, uint32_t pages);
    void return_pages();
    uint32_t return_pending_ = 0; // pages firmware has asked to give back
    uint16_t return_function_ = 0;
    static void service(void *self) { static_cast<Hca *>(self)->service_events(); }
    uint32_t eq_consumer_ = 0;
    uint8_t page_input_[16 + 256 * 8]{};
    bool page_events_ = false;
    bool configure_roce();
    struct MtuState {
        uint16_t maximum = 0, admin = 0, oper = 0, vport = 0;
    };
    bool read_mtu_raw(MtuState &state);
    bool query_mtu(MtuState &state);
    bool write_port_mtu(uint16_t frame_bytes);
    bool write_vport_mtu(uint16_t frame_bytes);
    // With `by_queue` the number is an XRC receive queue's and its receives go.
    bool purge_qp_completions(HardwareCQ &cq, uint32_t qpn, bool by_queue = false);
    void rebuild_cq_accounting(HardwareCQ &cq);
    bool configure_uar_pages();
    void configure_atomics(bool offered);
    void configure_paging(bool offered);
    bool umr_start();
    bool umr_stop();
    bool umr_move(uint16_t opcode);
    HardwareObject umr_pd_{}, umr_qp_{}, umr_table_key_{};
    HardwareCQ umr_cq_{};
    Buffer umr_queue_{}, umr_table_{};
    uint32_t umr_producer_ = 0, umr_table_lkey_ = 0;
    static constexpr unsigned fault_ring = 64;
    uint8_t faults_[fault_ring][33] = {};
    uint32_t fault_made_ = 0, fault_taken_ = 0;
    bool ethernet_tx_open(EthernetQueues &queues, unsigned index);
    bool ethernet_rx_open(EthernetQueues &queues, unsigned index);
    void ethernet_rx_replenish(EthernetQueues &queues, unsigned index);
    // Poll one receive queue. The ordinary path walks every queue so RSS can
    // spread completions; the diagnostic verifier uses queue 0 only.
    bool ethernet_rx_poll_queue(EthernetQueues &queues, cx5::EthernetRxRing &ring, unsigned index,
                                unsigned budget = 32);
    bool ethernet_ip_rx_poll_impl(EthernetQueues &queues, cx5::EthernetRxRing &ring, unsigned &cursor,
                                  const unsigned *indexes, unsigned count);
    // What one post actually did, so the caller can account for it only after
    // the doorbell succeeded.
    struct PostOutcome {
        bool segmented = false, fallback = false;
        bool refused = false; // the segmentation encoder refused this frame
        uint16_t segments = 0, nop_blocks = 0;
    };
    bool ethernet_post_frame(EthernetQueues &queues, unsigned index, const uint8_t *frame, uint16_t bytes,
                             const cx5::EthernetTxMetadata &metadata = {}, PostOutcome *outcome = nullptr);
    // Ring one send doorbell through the uncached Ethernet UAR, or the legacy
    // BlueFlame/kernel page when there is no dedicated page.
    bool ethernet_ring_doorbell(EthernetQueues &queues, unsigned index, const uint8_t *wqe);
    // Fill `blocks` at `start` with one NOP WQE so the producer can wrap.
    bool ethernet_sq_nop(EthernetQueues &queues, unsigned index, uint16_t blocks);
    bool ethernet_install_l4_entry(EthernetSteering &steering, const uint8_t destination[6], uint16_t ethertype,
                                   uint8_t protocol, uint32_t tirn);
    bool ethernet_install_spread(EthernetSteering &steering, const EthernetQueues &queues, uint16_t ethertype);
    bool ethernet_install_port_entry(EthernetSteering &steering, const uint8_t destination[6],
                                     const cx5::EthernetLroFlow &flow);
    bool ethernet_match_table(EthernetSteering &steering); // made on first use
    bool ethernet_install_entry(EthernetSteering &steering, const uint8_t destination[6], uint16_t ethertype,
                                bool mandatory, uint32_t tirn = UINT32_MAX, bool foreign = false);
    int ethernet_entry_index(const EthernetSteering &steering, const uint8_t destination[6], uint16_t ethertype) const;
    bool ethernet_entry_write(EthernetSteering &steering, const EthernetFlowEntry &entry, const uint8_t destination[6]);
    bool ethernet_promiscuous_ = false;
    bool ethernet_ip_pump(EthernetQueues &queues);
};
} // namespace cx5_native
