// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <stdint.h>
#include <stddef.h>
#include "../common/cx5_protocol.hpp"

namespace cx5_native {
namespace managed_scope {

// Read-only CX5 physical-scope evidence. No firmware execution, PCI config
// writes, optional register support assumptions, authority issuance, global
// registries or driver integration live here; callers supply raw completed
// command results and an explicit dword reader. Board qualification remains
// a separate caller prerequisite. All decoding is bounded, copies needed
// values into explicit value outputs and clears outputs on failed refresh.

enum class CommandState : uint8_t { success, transport_failed, firmware_failed, unavailable };

enum class ScopeError : uint8_t {
    none = 0,
    command_unavailable,
    command_failed,
    command_malformed,
    command_identity,
    command_length,
    caps_unsupported,
    caps_affiliated,
    caps_invalid,
    caps_malformed,
    vport_affiliated,
    vport_mac_mismatch,
    vport_malformed,
    lag_active,
    lag_malformed,
    board_evidence_missing,
    pmlp_malformed,
    pmlp_lane_detail_disabled,
    pmlp_local_port,
    pmlp_planarized,
    pmlp_unmapped,
    pmlp_width,
    pmlp_mode_b,
    pmlp_lane_range,
    pmlp_duplicate_lane,
    pci_unavailable,
    pci_all_ones,
    pci_malformed,
    pci_unaligned,
    pci_out_of_range,
    pci_cycle,
    pci_overlap,
    pci_limit,
    pci_truncated,
    pci_mriov,
    pci_duplicate_sriov,
    pci_vf_enabled,
    pci_vfs_active,
    pci_unknown_sharing,
    observation_board_evidence_missing,
    observation_epoch_invalid,
    observation_identity,
    observation_expected_mac_invalid,
    pair_incomplete,
    stale_epoch,
    stale_session,
    parent_mismatch,
    bdf_mismatch,
    device_mismatch,
    function_pair,
    vhca_invalid,
    vhca_duplicate,
    mac_invalid,
    mac_duplicate,
    module_empty,
    module_overlap,
    board_mismatch,
    vport_grouped,
    host_unverified,
    mask_invalid,
    mmhi_invalid,
    mpir_invalid,
    mpein_invalid,
    ppcr_invalid,
    topology_changed,
    vport_mtu_mismatch
};

// Raw result metadata must come from an actually issued own-function command.
// The complete reply and (for ACCESS_REG) issued request are borrowed only
// until the next command. Decode both before reusing either mailbox.
struct RawCommandResult {
    CommandState state = CommandState::unavailable;
    uint16_t opcode = 0;
    uint16_t op_mod = 0;
    uint16_t request_bytes = 0;
    uint16_t reply_bytes = 0;
    uint16_t access_register = 0;
    uint16_t function_id = 0;
    uint16_t vport_number = 0;
    uint32_t firmware_status = 0;
    bool other_function = false;
    bool ec_vf_function = false;
    bool other_vport = false;
    const uint8_t *reply = nullptr;
    const uint8_t *request = nullptr;
};

template <class T> struct ScopeResult {
    bool ok = false;
    T value{};
    ScopeError error = ScopeError::none;
};

// Caller-supplied typed board profile; never inferred from zero bytes, absent
// links, optional-register zeros or capability IDs. Board qualification is a
// separate prerequisite and this type grants no authority.
struct BoardEvidence {
    enum class LaneProfile : uint8_t { unspecified, cx5_ordinary_four_lane_mode_a_nonplanar };
    // dedicated_single_host: both functions of a two-port card are this
    // driver's, and the evidence of each is paired with the other's.
    // single_function: this driver holds one function and sees no sibling of
    // its own (a one-port card, or a function handed to a virtual machine).
    // Only what the function says about itself is required then; what is not
    // required, and why, is listed in managed_scope_single.hpp.
    enum class Ownership : uint8_t { unspecified, dedicated_single_host, single_function };
    LaneProfile lane_profile = LaneProfile::unspecified;
    Ownership ownership = Ownership::unspecified;
};

inline bool single_function(const BoardEvidence &board) {
    return board.ownership == BoardEvidence::Ownership::single_function;
}

inline bool board_known(const BoardEvidence &board) {
    return board.lane_profile == BoardEvidence::LaneProfile::cx5_ordinary_four_lane_mode_a_nonplanar &&
           (board.ownership == BoardEvidence::Ownership::dedicated_single_host || single_function(board));
}

inline bool board_equal(const BoardEvidence &a, const BoardEvidence &b) {
    return a.lane_profile == b.lane_profile && a.ownership == b.ownership;
}

struct CapsEvidence {
    uint16_t vhca_id = 0;
    uint8_t port_type = 0;
    uint8_t num_ports = 0;
    uint8_t num_lag_ports = 0;
    bool lag_master = false;
    uint8_t affiliate_nic_vport_criteria = 0;
    uint8_t native_port_num = 0;
    uint8_t num_vhca_ports = 0;
};

struct VportEvidence {
    uint8_t affiliation_criteria = 0;
    uint16_t affiliated_vhca_id = 0;
    uint16_t mtu = 0;
    uint8_t permanent_mac[6]{};
    uint8_t sd_group = 0;
};

struct LagEvidence {
    uint8_t lag_state = 0;
};

struct LaneBinding {
    uint8_t module = 0;
    uint8_t lane = 0;
};

struct LaneMap {
    uint8_t count = 0;
    LaneBinding lanes[4]{};
    uint8_t module_count = 0;
    uint8_t modules[4]{};
};

struct PmlpEvidence {
    uint8_t local_port = 0;
    uint8_t width = 0;
    bool rxtx = false;
    LaneMap tx{};
    LaneMap rx{};
};

struct PciFunctionIdentity {
    uint64_t parent_id = 0;
    uint64_t parent_upstream_id = 0;
    uint8_t bus = 0;
    uint8_t device = 0;
    uint8_t function = 0;
    uint16_t vendor_id = 0;
    uint16_t device_id = 0;
};

struct AttachmentEpoch {
    uint64_t boot_id = 0;
    uint64_t attachment_epoch = 0;
};

struct PciSharingEvidence {
    bool complete = false;
    bool sriov_present = false;
    bool vf_enable = false;
    uint16_t num_vfs = 0;
    uint16_t sriov_offset = 0;
    uint16_t capability_count = 0;
    // How many virtual functions the driver reading this made on the
    // function itself: enabled ones in exactly that number are its own and
    // no one else's share of the port. 0 when it made none.
    uint16_t own_vfs = 0;
};

// Explicit three-way sharing evidence state: a failed/incomplete walk is
// unknown; a complete terminating chain with no SR-IOV block is proven_absent;
// a single inactive SR-IOV block is present_disabled. Contradictory or active
// forged values are invalid and never treated as safe.
enum class PciSharingState : uint8_t { unknown, proven_absent, present_disabled, invalid, present_own };

struct ScopeRawInput {
    RawCommandResult caps{};
    RawCommandResult vport{};
    RawCommandResult lag{};
    RawCommandResult pmlp{};
    PciFunctionIdentity location{};
    PciSharingEvidence pci{};
    AttachmentEpoch epoch{};
    BoardEvidence board{};
    const uint8_t *expected_mac = nullptr;
};

struct ScopeObservation {
    bool complete = false;
    AttachmentEpoch epoch{};
    BoardEvidence board{};
    CapsEvidence caps{};
    VportEvidence vport{};
    LagEvidence lag{};
    PmlpEvidence pmlp{};
    PciFunctionIdentity location{};
    PciSharingEvidence pci{};
};

struct PairedScopeEvidence {
    bool complete = false;
    ScopeObservation pf0{};
    ScopeObservation pf1{};
};

inline bool bytes_equal(const uint8_t *a, const uint8_t *b, size_t count) {
    if (!a || !b) return false;
    for (size_t i = 0; i < count; ++i)
        if (a[i] != b[i]) return false;
    return true;
}

inline bool valid_mac(const uint8_t *mac) {
    if (!mac) return false;
    uint8_t any = 0;
    for (unsigned i = 0; i < 6; ++i)
        any |= mac[i];
    return any != 0 && (mac[0] & 1u) == 0;
}

// PRM documents no zero-invalid encoding for vhca_id; all-ones is refused as
// an uninitialized/sentinel value. Distinctness is enforced during pairing.
inline bool valid_vhca_id(uint16_t id) {
    return id != 0xffffu;
}

inline bool valid_epoch(const AttachmentEpoch &epoch) {
    return epoch.boot_id != 0 && epoch.attachment_epoch != 0;
}

inline bool valid_location(const PciFunctionIdentity &location) {
    return location.parent_id != 0 && location.parent_upstream_id != 0 && location.vendor_id == 0x15b3u &&
           cx5::pci_device_supported(location.device_id) && location.device < 32u && location.function < 2u;
}
// A function held alone is not one of a pair numbered 0 and 1: it may be any
// of a device's eight, as a card with more functions or a hypervisor numbers it.
inline bool valid_location(const PciFunctionIdentity &location, const BoardEvidence &board) {
    if (!single_function(board)) return valid_location(location);
    PciFunctionIdentity as_first = location;
    as_first.function = 0;
    return location.function < 8u && valid_location(as_first);
}

inline PciSharingState pci_sharing_state(const PciSharingEvidence &pci) {
    if (!pci.complete) {
        if (pci.sriov_present || pci.vf_enable || pci.num_vfs != 0 || pci.sriov_offset != 0 ||
            pci.capability_count != 0 || pci.own_vfs != 0)
            return PciSharingState::invalid;
        return PciSharingState::unknown;
    }
    if (pci.capability_count > 32u) return PciSharingState::invalid;
    if (!pci.sriov_present) {
        if (pci.vf_enable || pci.num_vfs != 0 || pci.sriov_offset != 0 || pci.own_vfs != 0)
            return PciSharingState::invalid;
        return PciSharingState::proven_absent;
    }
    // Enabled virtual functions are someone else's share of the port unless
    // they are, in number, the ones this driver made.
    const bool own = pci.own_vfs != 0 && pci.vf_enable && pci.num_vfs == pci.own_vfs;
    if ((pci.vf_enable || pci.num_vfs != 0 || pci.own_vfs != 0) && !own) return PciSharingState::invalid;
    if (pci.sriov_offset < 0x0100u || pci.sriov_offset > 0x0fc0u || (pci.sriov_offset & 3u) != 0u ||
        pci.capability_count == 0)
        return PciSharingState::invalid;
    // Impossible summary geometry: the chain starts at 0x100; SR-IOV at
    // any later offset needs at least one preceding block, and no admitted
    // zero-length block exists, so 0x104 can never follow an admitted first
    // capability (the smallest admitted extent is 8 bytes).
    if (pci.sriov_offset != 0x0100u) {
        if (pci.capability_count < 2u) return PciSharingState::invalid;
        if (pci.sriov_offset < 0x0108u) return PciSharingState::invalid;
    }
    return own ? PciSharingState::present_own : PciSharingState::present_disabled;
}

inline bool pci_sharing_safe(const PciSharingEvidence &pci) {
    const PciSharingState state = pci_sharing_state(pci);
    return state == PciSharingState::proven_absent || state == PciSharingState::present_disabled ||
           state == PciSharingState::present_own;
}

inline bool read_bits(const uint8_t *bytes, size_t byte_count, size_t bit_offset, unsigned width, uint32_t &value) {
    value = 0;
    if (!bytes || width == 0 || width > 32) return false;
    const size_t total = byte_count * 8u;
    if (bit_offset > total || width > total - bit_offset) return false;
    for (unsigned i = 0; i < width; ++i) {
        const size_t bit = bit_offset + i;
        const uint8_t mask = uint8_t(1u << (7u - (bit & 7u)));
        value = (value << 1) | ((bytes[bit >> 3] & mask) ? 1u : 0u);
    }
    return true;
}

inline bool read_payload_bits(const RawCommandResult &r, size_t payload_byte, size_t payload_bit, unsigned width,
                              uint32_t &value) {
    return read_bits(r.reply, r.reply_bytes, payload_byte * 8u + payload_bit, width, value);
}

inline ScopeError check_command(const RawCommandResult &r, uint16_t opcode, uint16_t op_mod, uint16_t request_bytes,
                                uint16_t reply_bytes, uint16_t access_register) {
    if (r.state == CommandState::unavailable) return ScopeError::command_unavailable;
    if (r.state == CommandState::transport_failed || r.state == CommandState::firmware_failed)
        return ScopeError::command_failed;
    if (r.state != CommandState::success || r.firmware_status != 0 || !r.reply) return ScopeError::command_malformed;
    if (r.opcode != opcode || r.op_mod != op_mod || r.access_register != access_register || r.other_function ||
        r.ec_vf_function || r.function_id != 0 || r.other_vport || r.vport_number != 0)
        return ScopeError::command_identity;
    // Never let a zero expected/actual length match and then read reply[0].
    if (request_bytes == 0u || reply_bytes == 0u || r.request_bytes == 0u || r.reply_bytes == 0u)
        return ScopeError::command_length;
    if (r.request_bytes != request_bytes || r.reply_bytes != reply_bytes) return ScopeError::command_length;
    if (opcode == 0x0805u) {
        // INDEX and OP select the read; their reply slots are not echoes.
        // Check the issued ACCESS_REG header and the entire selector payload.
        // Both PFs use logical port 1. All groups, DPN, plane and mapping
        // options are zero (ordinary full lane detail, no other port).
        if (!r.request || request_bytes < 32u || op_mod != 1u) return ScopeError::command_identity;
        const auto *q = r.request;
        if (q[0] != 8u || q[1] != 5u || q[2] || q[3] || q[4] || q[5] || q[6] || q[7] != 1u || q[8] || q[9] ||
            q[10] != uint8_t(access_register >> 8) || q[11] != uint8_t(access_register))
            return ScopeError::command_identity;
        const unsigned port =
            (access_register == 0x5002u || access_register == 0x504cu) ? 17u : (access_register == 0x9059u ? 24u : 0u);
        for (unsigned i = 12; i < request_bytes; ++i)
            if (q[i] != (i == port ? 1u : 0u)) return ScopeError::command_identity;
    }
    // The wrapper status and the actual reply status byte must both be zero.
    if (r.reply[0] != 0u) return ScopeError::command_malformed;
    return ScopeError::none;
}

// Query HCA capabilities, GET_CUR (op_mod 1), full 16/4112-byte command.
// `alone` is the single-function case: the physical port number is evidence
// for telling two functions' ports apart and is not required of one.
inline ScopeResult<CapsEvidence> decode_caps(const RawCommandResult &r, bool alone = false) {
    CapsEvidence caps{};
    const ScopeError command = check_command(r, 0x0100u, 1u, 16u, 4112u, 0u);
    if (command != ScopeError::none) return {false, {}, command};
    uint32_t vhca = 0, port_type = 0, ports = 0, lag_ports = 0, lag_master = 0;
    uint32_t affiliate = 0, native_port = 0, vhca_ports = 0;
    if (!read_payload_bits(r, 16u, 0x30u, 16u, vhca) || !read_payload_bits(r, 16u, 0x1b6u, 2u, port_type) ||
        !read_payload_bits(r, 16u, 0x1b8u, 8u, ports) || !read_payload_bits(r, 16u, 0x27cu, 4u, lag_ports) ||
        !read_payload_bits(r, 16u, 0x27bu, 1u, lag_master) || !read_payload_bits(r, 16u, 0x600u, 8u, affiliate) ||
        !read_payload_bits(r, 16u, 0x608u, 8u, native_port) || !read_payload_bits(r, 16u, 0x610u, 8u, vhca_ports))
        return {false, {}, ScopeError::caps_malformed};
    caps.vhca_id = uint16_t(vhca);
    caps.port_type = uint8_t(port_type);
    caps.num_ports = uint8_t(ports);
    caps.num_lag_ports = uint8_t(lag_ports);
    caps.lag_master = lag_master != 0;
    caps.affiliate_nic_vport_criteria = uint8_t(affiliate);
    caps.native_port_num = uint8_t(native_port);
    caps.num_vhca_ports = uint8_t(vhca_ports);
    if (caps.port_type != 1u || caps.num_ports != 1u || caps.num_vhca_ports > 1u)
        return {false, {}, ScopeError::caps_unsupported};
    if (caps.affiliate_nic_vport_criteria != 0u) return {false, {}, ScopeError::caps_affiliated};
    // num_ports==1 is a logical HCA constraint; native_port_num is a physical
    // port number (1 or 2 for this board), not an index bounded by num_ports.
    if (!valid_vhca_id(caps.vhca_id) || (!alone && caps.native_port_num != 1u && caps.native_port_num != 2u))
        return {false, {}, ScopeError::caps_invalid};
    return {true, caps, ScopeError::none};
}

// Query own NIC vport context (0x754). Permanent MAC is the six bytes at
// reply offset 262 (after the 16-bit reserved prefix of permanent_address).
inline ScopeResult<VportEvidence> decode_vport(const RawCommandResult &r, const uint8_t *expected_mac) {
    if (!valid_mac(expected_mac)) return {false, {}, ScopeError::observation_expected_mac_invalid};
    const ScopeError command = check_command(r, 0x0754u, 0u, 16u, 272u, 0u);
    if (command != ScopeError::none) return {false, {}, command};
    uint32_t affiliation = 0, affiliated = 0, mtu = 0, group = 0;
    if (!read_payload_bits(r, 16u, 0x4cu, 4u, affiliation) || !read_payload_bits(r, 16u, 0x50u, 16u, affiliated) ||
        !read_payload_bits(r, 16u, 0x101u, 3u, group) || !read_payload_bits(r, 16u, 0x130u, 16u, mtu))
        return {false, {}, ScopeError::vport_malformed};
    if (group != 0u) return {false, {}, ScopeError::vport_grouped};
    VportEvidence vport{};
    vport.affiliation_criteria = uint8_t(affiliation);
    vport.affiliated_vhca_id = uint16_t(affiliated);
    vport.sd_group = uint8_t(group);
    vport.mtu = uint16_t(mtu);
    for (unsigned i = 0; i < 6u; ++i)
        vport.permanent_mac[i] = r.reply[262u + i];
    if (vport.affiliation_criteria != 0u || vport.affiliated_vhca_id != 0u)
        return {false, {}, ScopeError::vport_affiliated};
    if (!bytes_equal(vport.permanent_mac, expected_mac, 6u)) return {false, {}, ScopeError::vport_mac_mismatch};
    return {true, vport, ScopeError::none};
}

// QUERY_LAG 0x842, exact 16-byte reply; lag_state low three bits must be zero.
inline ScopeResult<LagEvidence> decode_lag(const RawCommandResult &r) {
    const ScopeError command = check_command(r, 0x0842u, 0u, 16u, 16u, 0u);
    if (command != ScopeError::none) return {false, {}, command};
    uint32_t state = 0;
    if (!read_payload_bits(r, 8u, 0x1du, 3u, state)) return {false, {}, ScopeError::lag_malformed};
    if (state != 0u) return {false, {}, ScopeError::lag_active};
    return {true, LagEvidence{0u}, ScopeError::none};
}

inline void populate_modules(LaneMap &map) {
    map.module_count = 0;
    if (map.count > 4u) {
        map.count = 0;
        return;
    }
    for (unsigned i = 0; i < map.count; ++i) {
        bool seen = false;
        for (unsigned j = 0; j < map.module_count; ++j)
            if (map.modules[j] == map.lanes[i].module) seen = true;
        if (!seen) {
            if (map.module_count >= 4u) {
                map.module_count = 0;
                map.count = 0;
                return;
            }
            map.modules[map.module_count++] = map.lanes[i].module;
        }
    }
}

inline bool lane_pair_duplicate(const LaneMap &map, uint8_t module, uint8_t lane) {
    if (map.count > 4u) return true;
    for (unsigned i = 0; i < map.count; ++i)
        if (map.lanes[i].module == module && map.lanes[i].lane == lane) return true;
    return false;
}

// Access register PMLP 0x5002, op_mod 1, exact 80/80-byte command. Only the
// ordinary nonplanar, Mode A, four-lane CX5 profile is supported. Width x8 and
// reserved widths are refused rather than truncated. With rxtx=0 the RX lane
// field is ignored and RX is copied from TX.
inline ScopeResult<PmlpEvidence> decode_pmlp(const RawCommandResult &r, const BoardEvidence &board) {
    if (!board_known(board)) return {false, {}, ScopeError::board_evidence_missing};
    const ScopeError command = check_command(r, 0x0805u, 1u, 80u, 80u, 0x5002u);
    if (command != ScopeError::none) return {false, {}, command};
    uint32_t rxtx = 0, width = 0;
    if (!read_payload_bits(r, 16u, 0u, 1u, rxtx) || !read_payload_bits(r, 16u, 24u, 8u, width))
        return {false, {}, ScopeError::pmlp_malformed};
    if (width == 0u) return {false, {}, ScopeError::pmlp_unmapped};
    if (width != 1u && width != 2u && width != 4u) return {false, {}, ScopeError::pmlp_width};
    PmlpEvidence pmlp{};
    pmlp.local_port = r.request[17];
    pmlp.width = uint8_t(width);
    pmlp.rxtx = rxtx != 0u;
    // Only leading populated mappings are decoded. Unused lane words and the
    // Mode B bit are uninterpreted in independently proven Mode A.
    for (unsigned i = 0; i < width; ++i) {
        const size_t lane_start = 32u + i * 32u;
        // The slot_index nibble is reserved on HCAs, not a module ID.
        uint32_t module = 0, tx_lane = 0;
        if (!read_payload_bits(r, 16u, lane_start + 24u, 8u, module) ||
            !read_payload_bits(r, 16u, lane_start + 12u, 4u, tx_lane))
            return {false, {}, ScopeError::pmlp_malformed};
        if (tx_lane >= 4u) return {false, {}, ScopeError::pmlp_lane_range};
        // Duplicate comparison only covers the already populated prefix.
        if (lane_pair_duplicate(pmlp.tx, uint8_t(module), uint8_t(tx_lane)))
            return {false, {}, ScopeError::pmlp_duplicate_lane};
        pmlp.tx.lanes[i].module = uint8_t(module);
        pmlp.tx.lanes[i].lane = uint8_t(tx_lane);
        pmlp.tx.count = uint8_t(i + 1u);
        uint32_t rx_lane = tx_lane;
        if (pmlp.rxtx) {
            if (!read_payload_bits(r, 16u, lane_start + 4u, 4u, rx_lane))
                return {false, {}, ScopeError::pmlp_malformed};
            if (rx_lane >= 4u) return {false, {}, ScopeError::pmlp_lane_range};
            if (lane_pair_duplicate(pmlp.rx, uint8_t(module), uint8_t(rx_lane)))
                return {false, {}, ScopeError::pmlp_duplicate_lane};
        }
        pmlp.rx.lanes[i].module = uint8_t(module);
        pmlp.rx.lanes[i].lane = uint8_t(rx_lane);
        pmlp.rx.count = uint8_t(i + 1u);
    }
    populate_modules(pmlp.tx);
    populate_modules(pmlp.rx);
    // One onboard module per PF and no sharing across TX/RX directions.
    if (pmlp.tx.module_count != 1u || pmlp.rx.module_count != 1u || pmlp.tx.modules[0] != pmlp.rx.modules[0])
        return {false, {}, ScopeError::pmlp_malformed};
    return {true, pmlp, ScopeError::none};
}

// Bounded, versioned, stable read-only extended PCI capability walk. Only
// IDs with proven extent geometry are admitted; unknown bodies are refused.
// Every offset and every body/geometry dword read must match on both passes.
inline bool pci_capability_known_safe(uint16_t id) {
    switch (id) {
    case 0x0001u: // AER v1/v2
    case 0x0003u: // DSN v1
    case 0x000du: // ACS v1
    case 0x000eu: // ARI v1
    case 0x000fu: // Address Translation Services v1
    case 0x0010u: // SR-IOV v1, disabled only
    case 0x0019u: // Secondary PCIe v1
    case 0x0025u: // Data Link Feature v1
    case 0x0026u: // Physical Layer 16GT v1
    case 0x0027u: // Lane Margining at Receiver v1
        return true;
    default: return false;
    }
}

struct PciReadRecord {
    uint16_t offset = 0;
    uint32_t value = 0;
};

struct PciTranscript {
    uint8_t count = 0;
    PciReadRecord records[68]{};
};

template <class ReadDword>
inline ScopeError pci_read_recorded(ReadDword &read, uint16_t offset, uint32_t &value, PciTranscript &transcript) {
    value = 0;
    if (!read(offset, value)) return ScopeError::pci_unavailable;
    if (transcript.count >= 68u) return ScopeError::pci_limit;
    transcript.records[transcript.count].offset = offset;
    transcript.records[transcript.count].value = value;
    ++transcript.count;
    return ScopeError::none;
}

// Proven occupied extent for one admitted capability. Geometry reads (ACS
// egress capability dword) are recorded by the caller's transcript so the
// two-pass comparison covers them as well.
template <class ReadDword>
inline ScopeError pci_capability_extent(ReadDword &read, uint16_t id, uint8_t version, uint16_t offset,
                                        uint16_t config_bytes, PciTranscript &transcript, uint16_t &extent) {
    extent = 0;
    switch (id) {
    case 0x0001u: // AER endpoint v1/v2: conservative through prefix log.
        if (version != 1u && version != 2u) return ScopeError::pci_malformed;
        extent = 0x48u;
        break;
    case 0x0003u: // DSN
        if (version != 1u) return ScopeError::pci_malformed;
        extent = 12u;
        break;
    case 0x000du: { // ACS v1 with Linux vfio egress-vector geometry.
        if (version != 1u) return ScopeError::pci_malformed;
        if (uint32_t(offset) + 8u > config_bytes) return ScopeError::pci_truncated;
        uint32_t dword = 0;
        const ScopeError read_error = pci_read_recorded(read, uint16_t(offset + 4u), dword, transcript);
        if (read_error != ScopeError::none) return read_error;
        if (dword == 0xffffffffu) return ScopeError::pci_all_ones;
        if ((dword & 0x20u) == 0u) { // PCI_ACS_EC in capability low byte
            extent = 8u;
        } else {
            const uint32_t size_byte = (dword >> 8) & 0xffu;
            const uint32_t bits = size_byte ? ((size_byte + 31u) / 32u) * 32u : 256u;
            if (bits > 256u) return ScopeError::pci_malformed;
            extent = uint16_t(8u + bits / 8u);
        }
        break;
    }
    case 0x000eu: // ARI
    case 0x000fu: // ATS: header + 16-bit capability and control, no VF state.
        if (version != 1u) return ScopeError::pci_malformed;
        extent = 8u;
        break;
    case 0x0010u: // SR-IOV
        if (version != 1u) return ScopeError::pci_malformed;
        extent = 0x40u;
        break;
    case 0x0019u: // Secondary PCIe, conservative x16 board maximum.
        if (version != 1u) return ScopeError::pci_malformed;
        extent = uint16_t(0x0cu + 2u * 16u);
        break;
    case 0x0025u: // Data Link Feature.
        if (version != 1u) return ScopeError::pci_malformed;
        extent = 12u;
        break;
    case 0x0026u: // Physical Layer 16GT, conservative x16 board maximum.
        if (version != 1u) return ScopeError::pci_malformed;
        extent = uint16_t(0x20u + 16u);
        break;
    case 0x0027u: // Lane Margining, conservative x16 board maximum.
        if (version != 1u) return ScopeError::pci_malformed;
        extent = uint16_t(8u + 4u * 16u);
        break;
    default: return ScopeError::pci_unknown_sharing;
    }
    if (extent == 0u || uint32_t(offset) + extent > config_bytes) return ScopeError::pci_truncated;
    return ScopeError::none;
}

template <class ReadDword>
inline ScopeError walk_pci_once(ReadDword &read, uint16_t config_bytes, PciSharingEvidence &evidence,
                                PciTranscript &transcript, uint16_t own_vfs = 0) {
    constexpr uint16_t cap_base = 0x0100u;
    constexpr uint16_t config_limit = 0x1000u;
    constexpr uint16_t id_sriov = 0x0010u;
    constexpr uint16_t id_mriov = 0x0011u;
    constexpr unsigned max_caps = 32u;
    evidence = PciSharingEvidence{};
    transcript = PciTranscript{};
    uint16_t visited[max_caps]{};
    unsigned visited_count = 0;
    uint16_t offset = cap_base;
    for (unsigned step = 0; step < max_caps; ++step) {
        if ((offset & 3u) != 0u || offset < cap_base) return ScopeError::pci_unaligned;
        if (uint32_t(offset) + 4u > config_bytes) return ScopeError::pci_out_of_range;
        for (unsigned i = 0; i < visited_count; ++i)
            if (visited[i] == offset) return ScopeError::pci_cycle;
        if (visited_count >= max_caps) return ScopeError::pci_limit;
        visited[visited_count++] = offset;
        uint32_t header = 0;
        const ScopeError header_read = pci_read_recorded(read, offset, header, transcript);
        if (header_read != ScopeError::none) return header_read;
        if (header == 0xffffffffu) return ScopeError::pci_all_ones;
        // Only an exact all-zero header at the chain base is an empty-chain
        // terminator. Any nonzero zero-ID pseudo-terminator is malformed.
        if (header == 0u) {
            if (offset != cap_base) return ScopeError::pci_malformed;
            evidence.complete = true;
            return ScopeError::none;
        }
        const uint16_t id = uint16_t(header & 0xffffu);
        const uint16_t raw_next = uint16_t((header >> 20) & 0x0fffu);
        const uint8_t version = uint8_t((header >> 16) & 0x0fu);
        if (id == 0u || id == 0xffffu) return ScopeError::pci_malformed;
        if (id == id_mriov) return ScopeError::pci_mriov;
        if (!pci_capability_known_safe(id)) return ScopeError::pci_unknown_sharing;
        if (evidence.capability_count >= max_caps) return ScopeError::pci_limit;
        ++evidence.capability_count;
        uint16_t extent = 0;
        const ScopeError geometry = pci_capability_extent(read, id, version, offset, config_bytes, transcript, extent);
        if (geometry != ScopeError::none) return geometry;
        if (id == id_sriov) {
            if (evidence.sriov_present) return ScopeError::pci_duplicate_sriov;
            uint32_t control = 0, num_vfs = 0;
            const ScopeError control_read = pci_read_recorded(read, uint16_t(offset + 0x08u), control, transcript);
            if (control_read != ScopeError::none) return control_read;
            if (control == 0xffffffffu) return ScopeError::pci_all_ones;
            const ScopeError num_read = pci_read_recorded(read, uint16_t(offset + 0x10u), num_vfs, transcript);
            if (num_read != ScopeError::none) return num_read;
            if (num_vfs == 0xffffffffu) return ScopeError::pci_all_ones;
            evidence.sriov_present = true;
            evidence.sriov_offset = offset;
            evidence.vf_enable = (control & 1u) != 0u;
            evidence.num_vfs = uint16_t(num_vfs & 0xffffu);
            // The caller's own, by their number, are not a refusal.
            if (own_vfs != 0u && evidence.vf_enable && evidence.num_vfs == own_vfs) {
                evidence.own_vfs = own_vfs;
            } else {
                if (evidence.vf_enable) return ScopeError::pci_vf_enabled;
                if (evidence.num_vfs != 0u) return ScopeError::pci_vfs_active;
            }
        }
        if (raw_next == 0u) {
            evidence.complete = true;
            return ScopeError::none;
        }
        if ((raw_next & 3u) != 0u) return ScopeError::pci_unaligned;
        if (raw_next < cap_base || uint32_t(raw_next) + 4u > config_limit) return ScopeError::pci_out_of_range;
        if (uint32_t(raw_next) + 4u > config_bytes) return ScopeError::pci_truncated;
        if (raw_next <= offset) return ScopeError::pci_cycle;
        if (raw_next < uint32_t(offset) + extent) return ScopeError::pci_overlap;
        for (unsigned i = 0; i < visited_count; ++i)
            if (visited[i] == raw_next) return ScopeError::pci_cycle;
        offset = raw_next;
    }
    return ScopeError::pci_limit;
}

template <class ReadDword>
ScopeResult<PciSharingEvidence> walk_pci_extended_capabilities(ReadDword read, uint16_t config_bytes = 4096u) {
    constexpr uint16_t cap_base = 0x0100u;
    constexpr uint16_t config_limit = 0x1000u;
    if (config_bytes < cap_base + 4u || config_bytes > config_limit || (config_bytes & 3u) != 0u)
        return {false, {}, ScopeError::pci_out_of_range};
    PciTranscript first{};
    PciSharingEvidence evidence_first{};
    const ScopeError first_error = walk_pci_once(read, config_bytes, evidence_first, first);
    if (first_error != ScopeError::none) return {false, {}, first_error};
    bool stable = true;
    unsigned index = 0;
    auto compare = [&](uint16_t offset, uint32_t &value) -> bool {
        if (!stable || index >= first.count || first.records[index].offset != offset) {
            stable = false;
            return false;
        }
        uint32_t actual = 0;
        if (!read(offset, actual)) {
            stable = false;
            return false;
        }
        if (actual != first.records[index].value) {
            stable = false;
            return false;
        }
        value = actual;
        ++index;
        return true;
    };
    PciTranscript second{};
    PciSharingEvidence evidence_second{};
    const ScopeError second_error = walk_pci_once(compare, config_bytes, evidence_second, second);
    if (!stable || second_error != ScopeError::none || second.count != first.count || index != first.count)
        return {false, {}, ScopeError::pci_malformed};
    for (unsigned i = 0; i < first.count; ++i)
        if (first.records[i].offset != second.records[i].offset || first.records[i].value != second.records[i].value)
            return {false, {}, ScopeError::pci_malformed};
    if (evidence_first.complete != evidence_second.complete ||
        evidence_first.sriov_present != evidence_second.sriov_present ||
        evidence_first.vf_enable != evidence_second.vf_enable || evidence_first.num_vfs != evidence_second.num_vfs ||
        evidence_first.sriov_offset != evidence_second.sriov_offset ||
        evidence_first.own_vfs != evidence_second.own_vfs ||
        evidence_first.capability_count != evidence_second.capability_count)
        return {false, {}, ScopeError::pci_malformed};
    return {true, evidence_second, ScopeError::none};
}

template <class ReadDword>
inline ScopeError refresh_pci_sharing(ReadDword read, PciSharingEvidence &out, uint16_t config_bytes = 4096u) {
    out = PciSharingEvidence{};
    const ScopeResult<PciSharingEvidence> result = walk_pci_extended_capabilities(read, config_bytes);
    if (!result.ok) return result.error;
    out = result.value;
    return ScopeError::none;
}

inline bool lane_map_modules_overlap(const LaneMap &a, const LaneMap &b) {
    if (a.count > 4u || b.count > 4u) return true;
    for (unsigned i = 0; i < a.count; ++i)
        for (unsigned j = 0; j < b.count; ++j)
            if (a.lanes[i].module == b.lanes[j].module) return true;
    return false;
}

// Bounds-safe validation of a public LaneMap aggregate; never indexes past
// the fixed four-lane/four-module arrays even for forged counts/lists.
inline bool lane_map_valid(const LaneMap &map) {
    if (map.count != 1u && map.count != 2u && map.count != 4u) return false;
    if (map.count > 4u || map.module_count == 0u || map.module_count > 4u || map.module_count > map.count) return false;
    for (unsigned i = 0; i < map.count; ++i) {
        if (map.lanes[i].lane >= 4u) return false;
        bool module_listed = false;
        for (unsigned j = 0; j < map.module_count; ++j)
            if (map.modules[j] == map.lanes[i].module) module_listed = true;
        if (!module_listed) return false;
        for (unsigned j = 0; j < i; ++j)
            if (map.lanes[j].module == map.lanes[i].module && map.lanes[j].lane == map.lanes[i].lane) return false;
    }
    for (unsigned i = 0; i < map.module_count; ++i) {
        bool lane_uses = false;
        for (unsigned j = 0; j < map.count; ++j)
            if (map.lanes[j].module == map.modules[i]) lane_uses = true;
        if (!lane_uses) return false;
        for (unsigned j = 0; j < i; ++j)
            if (map.modules[j] == map.modules[i]) return false;
    }
    for (unsigned i = map.count; i < 4u; ++i)
        if (map.lanes[i].module != 0u || map.lanes[i].lane != 0u) return false;
    for (unsigned i = map.module_count; i < 4u; ++i)
        if (map.modules[i] != 0u) return false;
    return true;
}

inline ScopeError validate_pmlp_evidence(const PmlpEvidence &pmlp) {
    if (pmlp.local_port != 1u) return ScopeError::pmlp_local_port;
    if (pmlp.width == 0u) return ScopeError::pmlp_unmapped;
    if (pmlp.width != 1u && pmlp.width != 2u && pmlp.width != 4u) return ScopeError::pmlp_width;
    if (pmlp.tx.count == 0u || pmlp.rx.count == 0u) return ScopeError::module_empty;
    if (pmlp.tx.count != pmlp.width || pmlp.rx.count != pmlp.width) return ScopeError::pmlp_malformed;
    if (!lane_map_valid(pmlp.tx) || !lane_map_valid(pmlp.rx)) return ScopeError::pmlp_malformed;
    // One onboard module per PF, identical across both directions.
    if (pmlp.tx.module_count != 1u || pmlp.rx.module_count != 1u || pmlp.tx.modules[0] != pmlp.rx.modules[0])
        return ScopeError::pmlp_malformed;
    const uint8_t module = pmlp.tx.modules[0];
    for (unsigned i = 0; i < pmlp.tx.count; ++i) {
        if (pmlp.tx.lanes[i].module != module || pmlp.rx.lanes[i].module != module) return ScopeError::pmlp_malformed;
        if (!pmlp.rxtx && (pmlp.tx.lanes[i].lane != pmlp.rx.lanes[i].lane)) return ScopeError::pmlp_malformed;
    }
    return ScopeError::none;
}

inline bool pmlp_has_modules(const PmlpEvidence &pmlp) {
    return validate_pmlp_evidence(pmlp) == ScopeError::none;
}

inline bool pmlp_modules_overlap(const PmlpEvidence &a, const PmlpEvidence &b) {
    return lane_map_modules_overlap(a.tx, b.tx) || lane_map_modules_overlap(a.tx, b.rx) ||
           lane_map_modules_overlap(a.rx, b.tx) || lane_map_modules_overlap(a.rx, b.rx);
}

inline ScopeError validate_caps_evidence(const CapsEvidence &caps, bool alone = false) {
    if (caps.port_type != 1u || caps.num_ports != 1u || caps.num_vhca_ports > 1u) return ScopeError::caps_unsupported;
    if (caps.affiliate_nic_vport_criteria != 0u) return ScopeError::caps_affiliated;
    if (!valid_vhca_id(caps.vhca_id) || (!alone && caps.native_port_num != 1u && caps.native_port_num != 2u) ||
        caps.num_lag_ports > 15u)
        return ScopeError::caps_invalid;
    return ScopeError::none;
}

inline ScopeError validate_pci_evidence(const PciSharingEvidence &pci) {
    if (pci_sharing_safe(pci)) return ScopeError::none;
    if (pci.complete) {
        if (pci.vf_enable) return ScopeError::pci_vf_enabled;
        if (pci.num_vfs != 0u) return ScopeError::pci_vfs_active;
    }
    return ScopeError::pci_unknown_sharing;
}

inline ScopeError validate_observation(const ScopeObservation &obs) {
    if (!obs.complete) return ScopeError::pair_incomplete;
    if (!board_known(obs.board)) return ScopeError::observation_board_evidence_missing;
    if (!valid_epoch(obs.epoch)) return ScopeError::observation_epoch_invalid;
    if (!valid_location(obs.location, obs.board)) return ScopeError::observation_identity;
    const ScopeError caps = validate_caps_evidence(obs.caps, single_function(obs.board));
    if (caps != ScopeError::none) return caps;
    if (obs.vport.affiliation_criteria != 0u || obs.vport.affiliated_vhca_id != 0u) return ScopeError::vport_affiliated;
    if (obs.vport.sd_group != 0u) return ScopeError::vport_grouped;
    if (!valid_mac(obs.vport.permanent_mac)) return ScopeError::mac_invalid;
    if (obs.lag.lag_state != 0u) return ScopeError::lag_active;
    const ScopeError pmlp = validate_pmlp_evidence(obs.pmlp);
    if (pmlp != ScopeError::none) return pmlp;
    return validate_pci_evidence(obs.pci);
}

// Refresh is all-or-nothing: any failure leaves `out` default/incomplete, so
// a failed refresh cannot leave an old complete observation reusable.
inline ScopeError refresh_scope_observation(const ScopeRawInput &input, ScopeObservation &out) {
    out = ScopeObservation{};
    if (!board_known(input.board)) return ScopeError::observation_board_evidence_missing;
    if (!valid_epoch(input.epoch)) return ScopeError::observation_epoch_invalid;
    if (!valid_location(input.location, input.board)) return ScopeError::observation_identity;
    const ScopeError pci = validate_pci_evidence(input.pci);
    if (pci != ScopeError::none) return pci;
    const ScopeResult<CapsEvidence> caps = decode_caps(input.caps, single_function(input.board));
    if (!caps.ok) return caps.error;
    const ScopeResult<VportEvidence> vport = decode_vport(input.vport, input.expected_mac);
    if (!vport.ok) return vport.error;
    const ScopeResult<LagEvidence> lag = decode_lag(input.lag);
    if (!lag.ok) return lag.error;
    const ScopeResult<PmlpEvidence> pmlp = decode_pmlp(input.pmlp, input.board);
    if (!pmlp.ok) return pmlp.error;
    out.epoch = input.epoch;
    out.board = input.board;
    out.caps = caps.value;
    out.vport = vport.value;
    out.lag = lag.value;
    out.pmlp = pmlp.value;
    out.location = input.location;
    out.pci = input.pci;
    out.complete = true;
    return ScopeError::none;
}

inline void invalidate_scope_observation(ScopeObservation &out) {
    out = ScopeObservation{};
}

inline bool epoch_equal(const AttachmentEpoch &a, const AttachmentEpoch &b) {
    return a.boot_id == b.boot_id && a.attachment_epoch == b.attachment_epoch;
}

// Pair complete, currently fresh observations of PF0 and PF1 on the same
// upstream parent, bus and device, with distinct valid identity, independent
// physical native ports {1,2}, and single onboard modules {0,1}. Output is
// cleared on failure; the result is scoped evidence, not authority.
inline ScopeError pair_scope_observations(const ScopeObservation &a, const AttachmentEpoch &current_a,
                                          const ScopeObservation &b, const AttachmentEpoch &current_b,
                                          const BoardEvidence &current_board, PairedScopeEvidence &out) {
    out = PairedScopeEvidence{};
    if (!a.complete || !b.complete) return ScopeError::pair_incomplete;
    const ScopeError va = validate_observation(a);
    if (va != ScopeError::none) return va;
    const ScopeError vb = validate_observation(b);
    if (vb != ScopeError::none) return vb;
    if (!board_known(current_board)) return ScopeError::observation_board_evidence_missing;
    // Evidence taken for a function held alone was not held to the pair's
    // requirements and never forms a pair.
    if (single_function(current_board) || !board_equal(a.board, current_board) || !board_equal(b.board, current_board))
        return ScopeError::board_mismatch;
    if (!valid_epoch(current_a) || !valid_epoch(current_b) || !epoch_equal(a.epoch, current_a) ||
        !epoch_equal(b.epoch, current_b))
        return ScopeError::stale_epoch;
    if (a.epoch.boot_id != b.epoch.boot_id) return ScopeError::stale_session;
    if (!valid_location(a.location) || !valid_location(b.location)) return ScopeError::observation_identity;
    if (!pci_sharing_safe(a.pci) || !pci_sharing_safe(b.pci)) return ScopeError::pci_unknown_sharing;
    if (a.location.vendor_id != b.location.vendor_id || a.location.device_id != b.location.device_id)
        return ScopeError::device_mismatch;
    if (a.location.parent_id != b.location.parent_id || a.location.parent_upstream_id != b.location.parent_upstream_id)
        return ScopeError::parent_mismatch;
    if (a.location.bus != b.location.bus || a.location.device != b.location.device) return ScopeError::bdf_mismatch;
    const ScopeObservation *pf0 = nullptr;
    const ScopeObservation *pf1 = nullptr;
    if (a.location.function == 0u && b.location.function == 1u) {
        pf0 = &a;
        pf1 = &b;
    } else if (a.location.function == 1u && b.location.function == 0u) {
        pf0 = &b;
        pf1 = &a;
    } else
        return ScopeError::function_pair;
    if (!valid_mac(a.vport.permanent_mac) || !valid_mac(b.vport.permanent_mac)) return ScopeError::mac_invalid;
    if (bytes_equal(a.vport.permanent_mac, b.vport.permanent_mac, 6u)) return ScopeError::mac_duplicate;
    if (!valid_vhca_id(a.caps.vhca_id) || !valid_vhca_id(b.caps.vhca_id)) return ScopeError::vhca_invalid;
    if (a.caps.vhca_id == b.caps.vhca_id) return ScopeError::vhca_duplicate;
    // Physical native ports are an unordered pair {1,2}, independent of PCI
    // function order.
    if (!((a.caps.native_port_num == 1u && b.caps.native_port_num == 2u) ||
          (a.caps.native_port_num == 2u && b.caps.native_port_num == 1u)))
        return ScopeError::caps_invalid;
    // Each PF has one onboard module; the pair must be {0,1} and disjoint.
    const uint8_t module_a = a.pmlp.tx.modules[0];
    const uint8_t module_b = b.pmlp.tx.modules[0];
    if (module_a == module_b) return ScopeError::module_overlap;
    if (!((module_a == 0u && module_b == 1u) || (module_a == 1u && module_b == 0u))) return ScopeError::module_overlap;
    if (pmlp_modules_overlap(a.pmlp, b.pmlp)) return ScopeError::module_overlap;
    out.pf0 = *pf0;
    out.pf1 = *pf1;
    out.complete = true;
    return ScopeError::none;
}

} // namespace managed_scope
} // namespace cx5_native
