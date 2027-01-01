#pragma once
#include "kernel_hca.hpp"
#include <future>
#include <map>
#include <set>
#include <tuple>
#include <array>
#include <vector>
namespace cx5_test {
struct Simulation {
    IOPCIDevice pci;
    uint16_t vendor_id = 0x15b3, device_id = 0x1019;
    IOMemoryMap bar, uar;
    unsigned buffers = 0, calls = 0;
    // Atomic so the rearm-loop rig's worker thread can ring doorbells while
    // the test thread observes the count (see kernel_test_types.hpp).
    DoorbellCount doorbells;
    // Dedicated log for the second Ethernet UAR page so a test can tell which
    // window a doorbell was rung through (sim.uar2.writes points here).
    DoorbellCount eth2_writes;
    uint32_t next_id = 1;
    uint64_t next_dma = 0x40000000;
    uint16_t fail_opcode = 0;
    // An opcode failure can target one call instead of every match: the
    // nth call of sim.fail_opcode fails, later calls succeed.
    unsigned fail_nth = 0, fail_opcode_attempts = 0;
    int32_t query_pages_count = 2;
    // Runtime page supply: before the next command with this opcode, firmware
    // posts a page request to the control event queue and holds the command
    // until that many pages arrive on the second command slot.
    uint16_t page_request_opcode = 0;
    int32_t page_request_pages = 0;
    uint8_t *control_eq = nullptr;
    uint32_t control_eq_producer = 0;
    unsigned side_commands = 0, page_refusals = 0;
    bool single_slot = false, fail_side = false, cyclic_receive_pool = false;
    // Read depths per queue pair (log2), 16 each as ConnectX-5 reports.
    unsigned log_max_ra_req_qp = 4, log_max_ra_res_qp = 4;
    int32_t query_initial_pages_count = 2;
    uint64_t fail_buffer_allocate_bytes = 0;
    // Allocations of that size let through first: a receive pool may be the
    // same size as the buffer a test means to refuse.
    unsigned fail_buffer_allocate_after = 0;
    uint32_t command_queue_high = 0, command_queue_low = 0;
    bool removed = false, timeout = false, bad_reclaim = false;
    bool reset_refused = false;
    unsigned resets = 0;
    // Lock-coupling regression gate: when set, the next port-status ACCESS_REG
    // reports arrival and blocks inside the fake firmware until the test
    // releases it, exactly like a stalled health query under the command lock.
    bool port_gate = false;
    IOLock *blocked_command_lock = nullptr;
    std::promise<void> port_arrived, port_continue;
    uint8_t vport = 0x11, bf_log = 9;
    // PAOS oper_state answered for ACCESS_REG 0x5006 (see port_active). The
    // legacy fixture always answered 1; tests may script a physical down.
    uint8_t paos_state = 1;
    // Capture complete media requests, including reserved fields. Replies
    // contain raw register bytes; the fake doesn't echo request selectors.
    struct MediaReg {
        std::array<uint8_t, 64> reply{};
        std::vector<uint8_t> request;
        std::vector<IOLock *> locks;
        unsigned calls = 0;
        size_t out_bytes = 0;
        bool refuse = false, fault = false;
    } ptys, pfcc;
    bool bf_capable = true, bf_map_fail = false, uc_map_fail = false;
    uint32_t fail_uar_allocation = 0, uar_allocations = 0;
    uint32_t long_commands = 0; // commands sent through execute_long's own chain
    // 16 KiB UAR page negotiation (SET_HCA_CAP) and user-mappable BAR pages.
    bool uar_pages_16k_supported = true;
    unsigned uar_page_log = 0, set_caps = 0;
    // Atomics: the operations and sizes offered (0: the general capability
    // says none), whether host byte order can be asked for, and what was set.
    unsigned atomic_operations = 0, atomic_sizes = 0, atomic_order_set = 0;
    bool atomic_host_order = true;
    // On-demand paging: offered at all, what each transport (rc uc ud xrc dc) can do at most and does now.
    bool paging = false;
    uint8_t paging_most[5] = {}, paging_now[5] = {};
    unsigned paging_sets = 0;
    uint64_t eq_events = 0;
    uint32_t fault_resumes = 0, fault_resume_words[2] = {};
    // The key-update queue pair and the keys made free for it: each key's
    // entries as last written, whether it is still free, and what bringing
    // it to life set.
    uint32_t umr_qp = 0, umr_cq = 0, umr_done = 0, umr_fail_at = 0;
    unsigned umr_cq_log = 0;
    struct PagedKey {
        bool free = true;
        std::vector<uint64_t> entries;
        uint32_t pd = 0, rights = 0;
        uint64_t address = 0, length = 0;
    };
    std::map<uint32_t, PagedKey> paged_keys;
    uint64_t paged_leftover = 0; // what a new key's entries hold before anything writes them
    std::map<uint32_t, unsigned> cq_log_of;
    // Connection-establishment options: whether the device takes them, what
    // a queue pair was made with and what each transition carried.
    bool ece = false;
    uint32_t ece_created = 0;
    std::vector<uint32_t> ece_moves;
    // Short data in completion entries: offered or not.
    bool scatter = false;
    // Ethernet capability bits returned by QUERY_HCA_CAP.
    uint8_t last_queue_current = 0xff, last_queue_next = 0xff;
    bool eth_tis_id_zero = false;
    // One forwarding entry per admitted destination; the map is keyed by flow
    // index, exactly as firmware stores it.
    struct Fte {
        uint32_t tirn = 0;
        uint8_t mac[6]{};
        uint16_t ethertype = 0;
        uint32_t src_ipv4 = 0, dst_ipv4 = 0;
        uint16_t sport = 0, dport = 0;
        uint8_t ip_protocol = 0;
    };
    std::map<uint16_t, Fte> ftes;
    bool fte_set = false;
    uint32_t fte_tirn = 0;
    uint8_t fte_mac[6] = {};
    unsigned flow_table_log = 0, flow_group_first = 0, flow_group_last = 0;
    unsigned process_groups = 0;
    bool refuse_process_groups = false;
    // The match table: its id, its groups by id, its entries by index.
    struct MatchGroup {
        uint32_t first = 0, last = 0;
        uint8_t mask[64]{};
    };
    struct MatchFte {
        uint32_t group = 0, tirn = 0, action = 0, tag = 0, counter = 0;
        bool counted = false, to_table = false;
        uint8_t value[64]{};
    };
    // The table ahead of the port's, and the level the port's table is at.
    uint32_t ahead_table = 0, ahead_miss_group = 0;
    unsigned port_level = 0;
    bool ahead_table_pending = false, ahead_miss_group_pending = false, ahead_group_pending = false, ahead_miss = false,
         refuse_low_table = false, refuse_ahead_table = false;
    uint32_t match_table = 0;
    bool match_table_pending = false, match_group_pending = false, refuse_match_table = false;
    // The one-entry table of a claimed port, and which table frames meet first (0: the only one there is).
    uint32_t claim_table = 0, claim_group = 0, root_table = 0, port_table = 0;
    unsigned root_calls = 0;
    bool port_table_pending = false, claim_table_pending = false, claim_group_pending = false, claim_entry = false,
         refuse_root = false, refuse_claim_table = false;
    MatchGroup match_group_made{};
    std::map<uint32_t, MatchGroup> match_groups;
    std::map<uint32_t, MatchFte> match_ftes;
    std::map<uint32_t, MatchGroup> ahead_groups;
    std::map<uint32_t, MatchFte> ahead_ftes;
    std::map<uint16_t, uint32_t> fte_tables; // entries of the port's table that forward to a table
    bool refuse_port_counters = false;
    // The first transmit table: its entries by index, each a send queue's number and the table its frames go to.
    uint32_t tx_table = 0, tx_group = 0, tx_root = 0;
    unsigned tx_root_calls = 0;
    uint16_t tx_refuse_opcode = 0;
    std::map<uint32_t, std::pair<uint32_t, uint32_t>> tx_ftes;
    bool lag_active = false, lag_vport = false;
    unsigned lag_queries = 0;
    uint8_t congestion[3][256]{}; // by protocol: 1 reaction point, 2 notification point
    uint32_t lag_demux = 0, lag_demux_next = 0, root_shadow = 0;
    unsigned lag_demux_modifies = 0;
    uint32_t lag_other = 0;
    unsigned lag_other_roots = 0;
    bool lag_other_pending = false, lag_other_first = false;
    bool claim_no_lacp = false; // the test says the claimant takes the aggregate's frames
    uint32_t claim_lacp_group = 0;
    bool claim_lacp = false, claim_lacp_group_pending = false;
    unsigned claim_lacp_sets = 0;
    uint32_t ahead_miss_to = 0;
    unsigned ahead_miss_moved = 0, ahead_over_roots = 0;
    bool lag_demux_pending = false, lag_demux_first = false, refuse_lag_demux = false, refuse_lag_demux_root = false;
    // CREATE_LAG, MODIFY_LAG and DESTROY_LAG as they came, the mapping in
    // force, and an opcode of the three to refuse.
    struct LagCommand {
        uint16_t opcode;
        uint8_t affinity_1, affinity_2;
    };
    std::vector<LagCommand> lag_commands;
    uint8_t lag_affinity_1 = 1, lag_affinity_2 = 2;
    uint16_t refuse_lag = 0;
    std::vector<uint8_t> tis_lag_ports; // lag_tx_port_affinity of every CREATE_TIS
    std::vector<std::array<uint8_t, 6>> address_lists;
    bool refuse_address_list = false;
    bool refuse_local_loopback = false;
    unsigned local_loopback_writes = 0;
    unsigned icm_rewrite_log = 20, icm_pattern_log = 0;
    unsigned port_group_reads = 0, module_reads = 0;
    uint8_t module_number = 1;
    bool module_absent = false, module_reads_enabled = false;
    std::set<uint32_t> queue_counters;
    uint32_t next_queue_counter = 0;
    unsigned queue_counter_reads = 0;
    uint64_t clock = 0, clock_step = 0; // the device clock moves by clock_step at each read of its low word
    unsigned pause_sets = 0;
    bool pause_rx = false, pause_tx = false, refuse_pause_set = false;
    unsigned rate_table = 0, qos_queries = 0;
    bool refuse_rate = false;
    std::map<unsigned, uint32_t> rates;
    // Every CREATE_FLOW_GROUP since reset, in creation order, with whether it
    // masks ip_protocol+frag. flow_group_first/last keep their old meaning:
    // the fields of the most recent group.
    struct FlowGroupRecord {
        unsigned first, last;
        bool ip_proto;
    };
    std::vector<FlowGroupRecord> flow_groups;
    // Creation-ordered CREATE_TIR records (disposition plus merge fields) and
    // (opcode, object id) for every confirmed destroy, so tests can pin
    // object order without re-parsing commands. Counted CREATE_TIRs let the
    // Nth fail outright or come back with object id 0, which the driver must
    // treat as live by ownership, not by a nonzero number.
    // target decodes the destination straight from the command: an inline
    // RQN for a direct TIR, the indirect-table (RQT) number for an indirect
    // one. The merge attributes are state of the RQs the pointing TIR names
    // (upstream mlx5 ab0394fe2c25, 26ab7b384525, 4cce2ccf08fb: the last TIR
    // pointing at an RQ wins), so per-RQ replay needs the destination of
    // every CREATE_TIR, not only its disposition.
    struct TirRecord {
        unsigned disp = 0, lro_timeout = 0, lro_merge = 0, lro_payload = 0;
        uint32_t target = 0, id = 0;
        unsigned l3 = 0, l4 = 0, selected = 0;
    };
    std::vector<TirRecord> tir_creates;
    // Every MODIFY_TIR since reset: which TIR, and the merge fields it set
    // (only the packet-merge bit of the field mask is ever written).
    std::vector<TirRecord> tir_modifies;
    unsigned fail_tir_modify = 0; // refuse this one (1-based), once
    // Every CREATE_RQT since reset, in order: entry count and the actual
    // target list decoded from the command bytes (one or two entries).
    struct RqtRecord {
        unsigned count = 0;
        uint32_t id = 0;
        std::array<uint32_t, 2> target{};
        std::vector<uint32_t> all;
    }; // the whole list, up to 256
    std::vector<RqtRecord> rqt_creates;
    // log_wq_size of every CREATE_RQ, so tests can pin the 32-entry ring.
    std::vector<unsigned> rq_logs;
    // log_cq_size of every CREATE_CQ, so tests can pin the ordinary 32-entry
    // rings and the 64-entry software receive rings at command level.
    std::vector<unsigned> cq_logs;
    // Compression fields of every CREATE_CQ: enable bit, mini format, layout.
    struct CqCompress {
        unsigned enable = 0, format = 0, layout = 0;
    };
    std::vector<CqCompress> cq_compress;
    std::vector<unsigned> cq_ignore_overrun;
    // General capability block: completion compression, its timer and size.
    // Every SET_ROCE_ADDRESS: table index, whether it programs or clears,
    // the l3 type byte, the 16 address bytes and the port's address as written.
    struct RoceAddressWrite {
        uint16_t index;
        bool enable;
        uint8_t l3;
        uint8_t address[16];
        uint8_t mac[6];
    };
    std::vector<RoceAddressWrite> roce_address_writes;
    bool eth_cqe_compression = false;
    bool eth_cqe_compression_enhanced = false;
    unsigned eth_cqe_compression_timeout = 0, eth_cqe_compression_max = 0;
    // log_eq_size of every CREATE_EQ, plus a knob that refuses the nth
    // CREATE_EQ attempt (1-based, 0 disables) so a test can force the
    // one-EQ fan-in fallback without losing the first queue.
    std::vector<unsigned> eq_logs;
    unsigned fail_eq_create_at = 0, fail_eq_create_also = 0, eq_attempts = 0;
    // QUERY_QP answers this firmware state (0xff: the command is refused).
    uint8_t query_qp_state = 3;
    // Event moderation, multicast groups and limit events, as asked for.
    bool cq_moderation = true, refuse_group = false, uc = true;
    std::vector<std::tuple<uint32_t, uint16_t, uint16_t, uint16_t>> moderations; // queue, period, count, uid
    std::set<std::pair<uint32_t, std::array<uint8_t, 16>>> groups;               // queue pair, group
    std::vector<std::tuple<uint16_t, uint32_t, uint16_t, uint16_t>> limits;      // opcode, queue, limit, uid
    std::map<uint32_t, unsigned> drained; // DC targets asked to drain: how often their state was read
    // 2ERR_QP: the queue pairs moved to error, or the command refused.
    std::vector<uint32_t> qp_errors;
    bool refuse_qp_error = false;
    // CREATE_EQ is refused when it asks for object events.
    bool refuse_object_events = false;
    bool refuse_port_events = false; // a CREATE_EQ that asks for the port's link changes is refused
    std::vector<uint64_t> eq_masks;
    // The actual WQ page list of every CREATE_RQ/CREATE_CQ since reset (the
    // PAS entries at command offset 0x110, in order) plus the doorbell-record
    // address from each RQ context: a deep ring spans several 4 KiB pages,
    // and its doorbell record sits behind the ring, never inside it.
    struct WqPages {
        std::vector<uint64_t> pas;
        uint64_t dbr = 0;
    };
    std::vector<WqPages> rq_wq;
    // CQ commands recorded the same way: the full PAS list plus the
    // doorbell-record address the command itself carries (+0x48).
    std::vector<WqPages> cq_pas;
    struct DestroyRecord {
        uint16_t op = 0;
        uint32_t id = 0;
    };
    std::vector<DestroyRecord> destroy_log;
    unsigned tir_create_count = 0, force_tir_id_zero_at = 0, create_tir_fails_at = 0;
    // Quirk switch: the CREATE_RQT reply numbers the table 0, so an indirect
    // TIR's destination field reads 0 and destination decoding must treat
    // zero as a table number, not as "no destination".
    bool force_rqt_id_zero = false;
    // CREATE_TIR observation: the most recent TIR's disposition, and for an
    // indirect TIR the full Toeplitz configuration (hash fn, symmetric bit,
    // indirect table, selector fields and all forty key bytes).
    unsigned tir_disp = 0xff, tir_indirect_disp = 0xff, tir_hash_fn = 0, tir_symmetric = 0, tir_indirect_table = 0;
    unsigned tir_l3 = 0, tir_l4 = 0, tir_selected = 0, tir_direct_inline = 0;
    std::array<uint8_t, 40> tir_key{};
    // LRO merge fields as carried by the most recent CREATE_TIR (the driver
    // must never set them on a direct TIR).
    unsigned tir_lro_timeout = 0, tir_lro_merge = 0, tir_lro_payload = 0;
    uint16_t flow_group_ethertype_mask = 0;
    // Partial teardown: fail the (N+1)th forwarding-entry deletion.
    unsigned fte_delete_calls = 0, fail_fte_delete_after = 0;
    std::map<uint32_t, uint8_t> queue_states;
    bool eth_nic_flow_table = true, eth_vport_group_manager = true;
    unsigned eth_log_max_rq = 4, eth_log_max_sq = 5, eth_log_max_tir = 6, eth_log_max_tis = 7, eth_log_max_wq_sz = 9,
             eth_log_max_rqt_size = 1;
    // Ethernet offload capabilities (QUERY_HCA_CAP op_mod 3, capability type
    // 1, GET_CUR), a block of their own. The four timer periods are the only
    // timeouts the firmware accepts for LRO aggregation; failing that query
    // leaves every LRO cap off without disturbing the general block.
    bool eth_lro_cap = false, eth_lro_psh = false, eth_lro_timestamp = false;
    unsigned eth_lro_min_mss = 0;
    uint32_t eth_lro_timers[4] = {0, 0, 0, 0};
    bool fail_eth_caps = false;
    // PCIe configuration probe and firmware refusal of relaxed-ordering keys.
    uint32_t mrrs_requested = 0;
    unsigned pcie_configs = 0;
    uint32_t payload_path_limit = 256;
    unsigned payload_requests = 0;
    bool refuse_relaxed_ordering = false;
    unsigned relaxed_keys = 0, strict_keys = 0;
    std::map<uint64_t, std::vector<uint8_t>> user_pages;
    uint16_t max_frame = 10000, admin_frame = 1522, oper_frame = 1522, vport_frame = 1522;
    bool reject_jumbo_vport_once = false, ignore_jumbo_port_once = false;
    // MPCNT group 0: the 16 counters in register order, and firmware support.
    uint32_t mpcnt[16]{};
    bool mpcnt_supported = true;
    unsigned mpcnt_queries = 0;
    // CREATE_MKEY observation: the last key's start address, length and page
    // list, in the order the driver listed them, so tests can verify a key
    // covers an entire pool page by page.
    uint64_t mkey_start = 0, mkey_length = 0;
    std::vector<uint64_t> mkey_pages;
    unsigned mkey_creates = 0;
    // History of every recorded CREATE_MKEY in creation order; the three
    // fields above keep describing only the most recent key.
    struct MkeyRecord {
        uint64_t start = 0, length = 0;
        std::vector<uint64_t> pages;
        unsigned log_page = 0;
    };
    std::vector<MkeyRecord> mkey_log;
    std::map<uint64_t, uint8_t *> maps;
    std::map<uint32_t, uint64_t> cq_dma, qp_dma;
    // The second Ethernet UAR page gets its own window so doorbell stores can
    // be attributed to a page. Offsets record what each configure call mapped;
    // fail_eth_uar2 refuses only the second mapping.
    IOMemoryMap uar2;
    uint64_t eth_uar0_offset = 0, eth_uar2_offset = 0;
    unsigned eth_uar2_configs = 0;
    bool fail_eth_uar2 = false;
    bool fail_next_dealloc_uar = false;  // refuse one DEALLOC_UAR (0x803)
    std::map<uint32_t, uint32_t> cq_uar; // CQ id -> UAR page index
    // EQ and CQ wiring observation: every CREATE_EQ's 12-bit vector field in
    // creation order, and the EQ number each CREATE_CQ named, keyed by CQ id.
    std::vector<unsigned> eq_vectors;
    std::map<uint32_t, uint32_t> cq_eqn;
    std::vector<uint8_t> command;
    std::vector<uint64_t> pages;
    std::set<uint32_t> objects;
    // Commands a process issues for itself: the user contexts firmware knows,
    // what each owns as {owner, destroy opcode, id}, and every such command
    // seen as {opcode, owner}. A destroy that names nothing of that owner is
    // refused, as is a protection domain's while its owner has a memory key.
    std::set<uint16_t> user_contexts;
    uint16_t next_user_context = 0;
    uint32_t next_user_object = 0x40;
    std::set<std::tuple<uint16_t, uint16_t, uint32_t>> user_objects;
    std::vector<std::pair<uint16_t, uint16_t>> user_commands;
    // Set by a test whose identity-carrying commands are the kernel's own
    // (a joined verbs context): they are then modelled like any of its.
    bool identity_in_kernel = false;
    std::map<uint16_t, uint16_t> create_uids; // by opcode: the identity of the last such create
    std::vector<uint16_t> eq_uids;
    std::vector<uint8_t> user_last;
    uint16_t user_refuse_opcode = 0;
    uint32_t user_context_cap = 0;
    // The last CREATE_UMEM: page size, offset into the first page, entries.
    unsigned user_memory_log_page = 0;
    uint32_t user_memory_offset = 0;
    std::vector<uint64_t> user_memory_pages;
    bool user_memory_busy = false;
};
extern Simulation sim;
} // namespace cx5_test
