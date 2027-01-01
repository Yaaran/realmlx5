// SPDX-License-Identifier: Apache-2.0
// Reading, in a bounded number of steps, the evidence that says which
// physical port and module each PCI function of a card owns; the decoding is
// in managed_scope_evidence.hpp.
#pragma once
#include "managed_scope_evidence.hpp"
#include <stdint.h>

namespace cx5_native {
namespace managed_scope {

// Failure location only. This is never part of the authority snapshot.
struct ScopeDiagnostic {
    uint16_t command = 0, reg = 0;
    uint8_t firmware = 0;
    ScopeError error = ScopeError::none;
    uint32_t syndrome = 0;
};

// Bounded, non-authoritative observations for the first, pre-reservation
// round only. Do not retain pointers into either command buffer.
struct ScopeReport {
    enum Index { pmlp, mmhi, mpir, mpein, ppcr, count };
    ScopeDiagnostic reads[count]{};
    uint16_t vhca = 0, vport_mtu = 0, hosts = 0, pfs = 0, vfs = 0, bdf0 = 0;
    uint8_t native_port = 0, width = 0, module[4]{}, tx[4]{}, rx[4]{};
    uint8_t host = 0, sdm = 0, buses = 0, group = 0, bus = 0, device = 0, host_index = 0;
    uint8_t endpoint = 0, port_type = 0, plane = 0, planes = 0, aggregate = 0, asymmetric = 0;
    uint16_t pcie_port = 0;
    bool host_id_supported = false, separate_rx = false, finished = false;
};

// Caller-owned read-only acquisition prerequisites. The method using these
// values runs under the PF's existing command serialization and issues only
// read-only HCA queries. No board authority or paired isolation is inferred;
// the caller retains ownership, sibling-set, refresh and freshness checks.
struct ScopeAcquisitionInput {
    bool current = false;
    const void *owner = nullptr;
    AttachmentEpoch epoch{};
    uint64_t round = 0;
    PciFunctionIdentity location{};
    PciSharingEvidence sharing{};
    BoardEvidence board{};
    ScopeDiagnostic *diagnostic = nullptr;
    ScopeReport *report = nullptr;
    const void *guard = nullptr;
    bool (*admitted)(const void *) = nullptr;
};

struct McamEvidence {
    bool observed = false;
    uint8_t mask[16]{};
    bool mmhi = false;
    bool mpir = false;
    bool mpein = false;
    // Group-0 enhanced-feature capability bytes. Only the MCAM feature bits
    // with a documented MPIR field dependency are interpreted:
    //   bit 37: lp_msb is supported for MLCR and MPIR
    //   bit 77: host_id (MPIR host_index) is supported
    // mcam_reg_ext bit i is at MSB-first offset 127-i of the 128-bit mask.
    uint8_t feature_mask[16]{};
    bool lp_msb_supported = false;
    bool host_id_supported = false;
};

struct PcamEvidence {
    bool observed = false;
    uint8_t mask[16]{};
    uint8_t feature_mask[16]{};
    bool pmlp = false;
    bool pmtu = false;
    bool ppcr = false;
};

struct MmhiEvidence {
    bool advertised = false;
    bool observed = false;
    uint8_t host_number = 0;
    uint16_t host_en = 0;
};

struct MpirEvidence {
    bool advertised = false;
    bool observed = false;
    uint8_t host_buses = 0;
    uint8_t sd_group = 0;
    uint8_t local_port = 0;
    uint8_t lp_msb = 0;
    uint8_t bus = 0;
    uint8_t device = 0;
    uint8_t host_index = 0;
    // Observed Socket-Direct indication. The dedicated single-host non-SD
    // profile rejects sdm=1, so this is false in published evidence.
    bool socket_direct = false;
    bool lp_msb_supported = false;
    bool host_id_supported = false;
};

struct MpeinEvidence {
    bool advertised = false;
    bool observed = false;
    uint8_t endpoint_type = 0;
    uint16_t num_of_pfs = 0;
    uint16_t num_of_vfs = 0;
    uint16_t bdf0 = 0;
};

struct PpcrEvidence {
    bool advertised = false;
    bool observed = false;
    uint8_t local_port = 0;
    uint8_t lp_msb = 0;
    uint8_t asymmetry_enable_supported = 0;
    uint8_t asymmetry_enable = 0;
    uint8_t p_type = 0;
    uint8_t plane = 0;
    uint8_t num_of_planes = 0;
    uint8_t aggregated_port = 0;
};

struct ScopeAcquisitionOutput {
    bool complete = false;
    bool current = false;
    const void *owner = nullptr;
    AttachmentEpoch epoch{};
    uint64_t round = 0;
    PciFunctionIdentity location{};
    PciSharingEvidence sharing{};
    BoardEvidence board{};
    ScopeObservation observation{};
    bool caps_mcam_advertised = false;
    bool caps_pcam_advertised = false;
    McamEvidence mcam{};
    PcamEvidence pcam{};
    MmhiEvidence mmhi{};
    MpirEvidence mpir{};
    MpeinEvidence mpein{};
    PpcrEvidence ppcr{};
};

inline bool acquisition_context_valid(const ScopeAcquisitionInput &input) {
    return input.current && input.owner != nullptr && valid_epoch(input.epoch) && input.round != 0 &&
           valid_location(input.location, input.board) && validate_pci_evidence(input.sharing) == ScopeError::none &&
           board_known(input.board);
}

// Group-0 MCAM mask (0x907f). mcam_reg_ext selects access_reg_group=0
// (register IDs 0x9001-0x907f) and feature_group=0 (enhanced_features).
// Bit 127 is MCAM's own support bit (MCAP 0x907f). General capabilities
// advertise MCAM, and without that self bit an all-zero or forged mask is
// not authoritative negative support evidence for optional registers.
inline bool decode_mcam_group0(const RawCommandResult &r, McamEvidence &out) {
    out = McamEvidence{};
    if (check_command(r, 0x0805u, 1u, 88u, 88u, 0x907fu) != ScopeError::none) return false;
    uint32_t bit = 0;
    McamEvidence value{};
    // The 128-bit access mask starts at payload byte 8 (payload bit 64);
    // bit i is at payload bit 191-i. Bit 127 (MCAP 0x907f) is mandatory.
    if (!read_payload_bits(r, 16u, 191u - 127u, 1u, bit) || bit == 0u) return false;
    for (unsigned i = 0; i < 16u; ++i)
        value.mask[i] = r.reply[24u + i];
    // Group-0 register bits: MMHI 0x904a -> bit 74, MPIR 0x9059 -> bit 89,
    // MPEIN 0x9050 -> bit 80.
    if (!read_payload_bits(r, 16u, 191u - 74u, 1u, bit)) return false;
    value.mmhi = bit != 0u;
    if (!read_payload_bits(r, 16u, 191u - 89u, 1u, bit)) return false;
    value.mpir = bit != 0u;
    if (!read_payload_bits(r, 16u, 191u - 80u, 1u, bit)) return false;
    value.mpein = bit != 0u;
    // Enhanced feature mask starts at payload offset 0x28 (reply byte 56).
    for (unsigned i = 0; i < 16u; ++i)
        value.feature_mask[i] = r.reply[56u + i];
    if (!read_bits(value.feature_mask, 16u, 127u - 37u, 1u, bit)) return false;
    value.lp_msb_supported = bit != 0u;
    if (!read_bits(value.feature_mask, 16u, 127u - 77u, 1u, bit)) return false;
    value.host_id_supported = bit != 0u;
    value.observed = true;
    out = value;
    return true;
}

// Group-0 PCAM feature bit 116 advertises an alternate PMLP encoding in
// which only one direction of a lane may be valid. We have no independent
// mode selector for such ports. Do not interpret them as ordinary lanes.
inline bool ordinary_lane_encoding(const PcamEvidence &pcam) {
    uint32_t alternate = 0;
    return read_bits(pcam.feature_mask, 16u, 127u - 116u, 1u, alternate) && !alternate;
}

// Group-0 PCAM mask (0x507f): exact 96-byte layout, zero access/feature
// selectors and aggregated_port_access (pl_op=0). Self support bit 127
// (PCAM 0x507f) and PMLP/PMTU support are mandatory; PPCR is optional and
// only queried when its own advertised bit is set.
inline bool decode_pcam_group0(const RawCommandResult &r, PcamEvidence &out) {
    out = PcamEvidence{};
    if (check_command(r, 0x0805u, 1u, 96u, 96u, 0x507fu) != ScopeError::none) return false;
    uint32_t bit = 0;
    if (!read_payload_bits(r, 16u, 191u - 127u, 1u, bit) || bit == 0u) return false;
    PcamEvidence value{};
    for (unsigned i = 0; i < 16u; ++i)
        value.mask[i] = r.reply[24u + i];
    // PMLP 0x5002 -> bit 2, PMTU 0x5003 -> bit 3, PPCR 0x504c -> bit 76.
    if (!read_payload_bits(r, 16u, 191u - 2u, 1u, bit)) return false;
    value.pmlp = bit != 0u;
    if (!read_payload_bits(r, 16u, 191u - 3u, 1u, bit)) return false;
    value.pmtu = bit != 0u;
    if (!read_payload_bits(r, 16u, 191u - 76u, 1u, bit)) return false;
    value.ppcr = bit != 0u;
    for (unsigned i = 0; i < 16u; ++i)
        value.feature_mask[i] = r.reply[56u + i];
    if (!value.pmlp || !value.pmtu || !ordinary_lane_encoding(value)) return false;
    value.observed = true;
    out = value;
    return true;
}

// Optional reads: only a fully valid reply advertises and observes evidence.
// Every failure path leaves the output default/cleared.
inline bool decode_mmhi(const RawCommandResult &r, MmhiEvidence &out, ScopeReport *report = nullptr) {
    out = MmhiEvidence{};
    if (check_command(r, 0x0805u, 1u, 144u, 144u, 0x904au) != ScopeError::none) return false;
    uint32_t host_number = 0, host_en = 0;
    if (!read_payload_bits(r, 16u, 0x38u, 8u, host_number) || !read_payload_bits(r, 16u, 0x50u, 16u, host_en))
        return false;
    if (report) {
        report->host = uint8_t(host_number);
        report->hosts = uint16_t(host_en);
    }
    // A successful read with host_en=0 means the bitmap is not valid.
    // Preserve the host identity; the pair then needs independent evidence.
    if (host_number >= 16u || (host_en && host_en != (1u << host_number))) return false;
    MmhiEvidence value{};
    value.advertised = true;
    value.observed = true;
    value.host_number = uint8_t(host_number);
    value.host_en = uint16_t(host_en);
    out = value;
    return true;
}

// MPIR decoding with explicit MCAM feature dependencies:
//   - feature bit 37 extends the RO PCIe topology port number. This is
//     not an echo of the logical Ethernet port used for PMLP and PPCR.
//   - feature bit 77 says host_id (host_index) is supported. When absent the
//     field is ignored/normalised rather than used for host corroboration.
// MPIR.sdm=1 is Socket-Direct; host_buses is nonzero only in Socket-Direct
// mode, and sd_group nonzero means Socket-Direct grouping. This dedicated
// single-host profile refuses Socket-Direct and grouping.
// MPIR segment fields depend on MPCAM pcie_segment (not MCAM), which is not
// queried here; they are deliberately not decoded into evidence.
inline bool decode_mpir(const RawCommandResult &r, bool lp_msb_supported, bool host_id_supported, MpirEvidence &out,
                        ScopeReport *report = nullptr) {
    out = MpirEvidence{};
    if (check_command(r, 0x0805u, 1u, 32u, 32u, 0x9059u) != ScopeError::none) return false;
    uint32_t local_port = 0, lp_msb = 0, sdm = 0, host_buses = 0, sd_group = 0;
    uint32_t bus = 0, device = 0, host_index = 0;
    if (!read_payload_bits(r, 16u, 0x40u, 8u, local_port) || !read_payload_bits(r, 16u, 0x52u, 2u, lp_msb) ||
        !read_payload_bits(r, 16u, 0x0u, 1u, sdm) || !read_payload_bits(r, 16u, 0x1cu, 4u, host_buses) ||
        !read_payload_bits(r, 16u, 0x5du, 3u, sd_group) || !read_payload_bits(r, 16u, 0x48u, 8u, bus) ||
        !read_payload_bits(r, 16u, 0x58u, 5u, device) || !read_payload_bits(r, 16u, 0x61u, 7u, host_index))
        return false;
    if (report) {
        report->pcie_port = uint16_t(local_port | (lp_msb_supported ? lp_msb << 8 : 0u));
        report->sdm = uint8_t(sdm);
        report->buses = uint8_t(host_buses);
        report->group = uint8_t(sd_group);
        report->bus = uint8_t(bus);
        report->device = uint8_t(device);
        report->host_index = host_id_supported ? uint8_t(host_index) : 0u;
    }
    if (sdm != 0u || host_buses != 0u || sd_group != 0u) return false;
    if (host_id_supported && host_index >= 16u) return false;
    MpirEvidence value{};
    value.advertised = true;
    value.observed = true;
    value.socket_direct = sdm != 0u;
    value.host_buses = uint8_t(host_buses);
    value.sd_group = uint8_t(sd_group);
    value.local_port = uint8_t(local_port);
    value.lp_msb = lp_msb_supported ? uint8_t(lp_msb) : 0u;
    value.bus = uint8_t(bus);
    value.device = uint8_t(device);
    value.host_index = host_id_supported ? uint8_t(host_index) : 0u;
    value.lp_msb_supported = lp_msb_supported;
    value.host_id_supported = host_id_supported;
    out = value;
    return true;
}

// Standalone entry point without the MCAM feature mask.
inline bool decode_mpir(const RawCommandResult &r, MpirEvidence &out) {
    return decode_mpir(r, true, true, out);
}

// The HCA MPIR layout reserves the bus/device slots that the general
// topology register defines. An empty tuple supplies no BDF evidence. Reject
// a populated contradiction; PCI ownership and advertised MPEIN are checked
// independently even when the tuple is empty.
inline bool mpir_matches(const MpirEvidence &m, const PciFunctionIdentity &pci) {
    return (!m.bus && !m.device) || (m.bus == pci.bus && m.device == pci.device);
}

// `alone` is the single-function case, where the card may have any number of
// physical functions: one port, or more than this driver holds.
inline bool decode_mpein(const RawCommandResult &r, MpeinEvidence &out, ScopeReport *report = nullptr,
                         bool alone = false) {
    out = MpeinEvidence{};
    if (check_command(r, 0x0805u, 1u, 64u, 64u, 0x9050u) != ScopeError::none) return false;
    uint32_t endpoint = 0, pfs = 0, vfs = 0, bdf0 = 0;
    if (!read_payload_bits(r, 16u, 0xd0u, 4u, endpoint) || !read_payload_bits(r, 16u, 0x80u, 16u, pfs) ||
        !read_payload_bits(r, 16u, 0x90u, 16u, vfs) || !read_payload_bits(r, 16u, 0xa0u, 16u, bdf0))
        return false;
    if (report) {
        report->endpoint = uint8_t(endpoint);
        report->pfs = uint16_t(pfs);
        report->vfs = uint16_t(vfs);
        report->bdf0 = uint16_t(bdf0);
    }
    if (endpoint != 0u || (!alone && pfs != 2u)) return false;
    MpeinEvidence value{};
    value.advertised = true;
    value.observed = true;
    value.endpoint_type = uint8_t(endpoint);
    value.num_of_pfs = uint16_t(pfs);
    value.num_of_vfs = uint16_t(vfs);
    value.bdf0 = uint16_t(bdf0);
    out = value;
    return true;
}

inline bool decode_ppcr(const RawCommandResult &r, PpcrEvidence &out, ScopeReport *report = nullptr,
                        bool alone = false) {
    out = PpcrEvidence{};
    if (check_command(r, 0x0805u, 1u, 32u, 32u, 0x504cu) != ScopeError::none) return false;
    uint32_t asym_supported = 0, asym_enable = 0;
    uint32_t p_type = 0, plane = 0, num_planes = 0, aggregated = 0;
    if (!read_payload_bits(r, 16u, 0x20u, 1u, asym_supported) || !read_payload_bits(r, 16u, 0x21u, 1u, asym_enable) ||
        !read_payload_bits(r, 16u, 0x6du, 3u, p_type) || !read_payload_bits(r, 16u, 0x4du, 3u, plane) ||
        !read_payload_bits(r, 16u, 0x78u, 8u, num_planes) || !read_payload_bits(r, 16u, 0x58u, 8u, aggregated))
        return false;
    // PRM PPCR_ext: lp_msb is reserved for HCA, local_port selects the own
    // port, p_type=0/plane=0/num_of_planes=0/aggregated_port=0 exclude a
    // planarized or aggregated port, and asymmetry_enable is reserved when
    // asymmetry_enable_supported=0.
    if (report) {
        report->port_type = uint8_t(p_type);
        report->plane = uint8_t(plane);
        report->planes = uint8_t(num_planes);
        report->aggregate = uint8_t(aggregated);
        report->asymmetric = asym_supported ? uint8_t(asym_enable) : 0u;
    }
    // A function examined alone may be one plane of an aggregated port (a
    // ConnectX-7 whose port is carried by two PCI functions reports plane 1
    // of aggregate 1): the other plane is not this driver's to prove
    // anything about, and Linux changes the MTU through one function
    // without reading this register. The pair path still wants a plain
    // port.
    if (p_type != 0u || (!alone && (plane != 0u || num_planes != 0u || aggregated != 0u))) return false;
    PpcrEvidence value{};
    value.advertised = true;
    value.observed = true;
    value.local_port = r.request[17];
    value.asymmetry_enable_supported = uint8_t(asym_supported);
    value.asymmetry_enable = asym_supported ? uint8_t(asym_enable) : 0u;
    value.p_type = uint8_t(p_type);
    value.plane = uint8_t(plane);
    value.num_of_planes = uint8_t(num_planes);
    value.aggregated_port = uint8_t(aggregated);
    out = value;
    return true;
}

inline bool acquisition_location_equal(const PciFunctionIdentity &a, const PciFunctionIdentity &b) {
    return a.parent_id == b.parent_id && a.parent_upstream_id == b.parent_upstream_id && a.bus == b.bus &&
           a.device == b.device && a.function == b.function && a.vendor_id == b.vendor_id && a.device_id == b.device_id;
}

inline bool acquisition_sharing_equal(const PciSharingEvidence &a, const PciSharingEvidence &b) {
    return a.complete == b.complete && a.sriov_present == b.sriov_present && a.vf_enable == b.vf_enable &&
           a.num_vfs == b.num_vfs && a.sriov_offset == b.sriov_offset && a.capability_count == b.capability_count &&
           a.own_vfs == b.own_vfs;
}

// Validate the complete aggregate before promotion so forged or internally
// contradictory state cannot be published as a successful acquisition.
inline bool acquisition_output_consistent(const ScopeAcquisitionOutput &o) {
    if (!o.complete || !o.current || !o.owner || !valid_epoch(o.epoch) || o.round == 0 ||
        !valid_location(o.location, o.board) || validate_pci_evidence(o.sharing) != ScopeError::none ||
        !board_known(o.board))
        return false;
    // A function held alone: the card's count of functions and the bus and
    // device numbers firmware saw are not compared with the registry's (see
    // managed_scope_single.hpp).
    const bool alone = single_function(o.board);
    if (!o.caps_mcam_advertised || !o.caps_pcam_advertised) return false;
    if (!o.mcam.observed || !o.pcam.observed) return false;
    uint32_t bit = 0;
    // Authoritative masks must include their own support bit 127
    // (MCAM 0x907f and PCAM 0x507f). All-zero masks cannot prove absence.
    if (!read_bits(o.mcam.mask, 16u, 0u, 1u, bit) || bit == 0u) return false;
    if (!read_bits(o.pcam.mask, 16u, 0u, 1u, bit) || bit == 0u) return false;
    // Mask advertisements must agree with the decoded boolean view.
    if (!read_bits(o.mcam.mask, 16u, 127u - 74u, 1u, bit) || (bit != 0u) != o.mcam.mmhi) return false;
    if (!read_bits(o.mcam.mask, 16u, 127u - 89u, 1u, bit) || (bit != 0u) != o.mcam.mpir) return false;
    if (!read_bits(o.mcam.mask, 16u, 127u - 80u, 1u, bit) || (bit != 0u) != o.mcam.mpein) return false;
    if (!read_bits(o.pcam.mask, 16u, 127u - 2u, 1u, bit) || (bit != 0u) != o.pcam.pmlp) return false;
    if (!read_bits(o.pcam.mask, 16u, 127u - 3u, 1u, bit) || (bit != 0u) != o.pcam.pmtu) return false;
    if (!read_bits(o.pcam.mask, 16u, 127u - 76u, 1u, bit) || (bit != 0u) != o.pcam.ppcr) return false;
    if (!o.pcam.pmlp || !o.pcam.pmtu || !ordinary_lane_encoding(o.pcam)) return false;
    // Feature dependencies must agree with the authoritative MCAM feature
    // mask bits 37 and 77.
    if (!read_bits(o.mcam.feature_mask, 16u, 127u - 37u, 1u, bit) || (bit != 0u) != o.mcam.lp_msb_supported)
        return false;
    if (!read_bits(o.mcam.feature_mask, 16u, 127u - 77u, 1u, bit) || (bit != 0u) != o.mcam.host_id_supported)
        return false;

    if (o.mcam.mmhi) {
        if (!o.mmhi.advertised || !o.mmhi.observed || o.mmhi.host_number >= 16u ||
            (o.mmhi.host_en && o.mmhi.host_en != (1u << o.mmhi.host_number)))
            return false;
    } else if (o.mmhi.advertised || o.mmhi.observed || o.mmhi.host_number != 0u || o.mmhi.host_en != 0u) {
        return false;
    }

    if (o.mcam.mpir) {
        if (!o.mpir.advertised || !o.mpir.observed || o.mpir.socket_direct || o.mpir.host_buses != 0u ||
            o.mpir.sd_group != 0u || o.mpir.lp_msb > 3u || (!o.mpir.lp_msb_supported && o.mpir.lp_msb) ||
            (!alone && !mpir_matches(o.mpir, o.location)) || o.mpir.lp_msb_supported != o.mcam.lp_msb_supported ||
            o.mpir.host_id_supported != o.mcam.host_id_supported)
            return false;
        if (!o.mpir.host_id_supported && o.mpir.host_index != 0u) return false;
        if (o.mpir.host_id_supported) {
            if (o.mpir.host_index >= 16u) return false;
            // MMHI/MPIR host corroboration is driven by the authoritative
            // mask bits and only uses host_index when feature bit 77 says
            // the host_id field is supported.
            if (o.mcam.mmhi && o.mpir.host_index != o.mmhi.host_number) return false;
        }
    } else if (o.mpir.advertised || o.mpir.observed || o.mpir.socket_direct || o.mpir.host_buses != 0u ||
               o.mpir.sd_group != 0u || o.mpir.local_port != 0u || o.mpir.lp_msb != 0u || o.mpir.bus != 0u ||
               o.mpir.device != 0u || o.mpir.host_index != 0u || o.mpir.lp_msb_supported || o.mpir.host_id_supported) {
        return false;
    }

    if (o.mcam.mpein) {
        if (!o.mpein.advertised || !o.mpein.observed || o.mpein.endpoint_type != 0u ||
            (!alone && o.mpein.num_of_pfs != 2u))
            return false;
        const uint16_t expected_bdf0 = uint16_t((uint16_t(o.location.bus) << 8) | (uint16_t(o.location.device) << 3));
        if (!alone && o.mpein.bdf0 != expected_bdf0) return false;
    } else if (o.mpein.advertised || o.mpein.observed || o.mpein.endpoint_type != 0u || o.mpein.num_of_pfs != 0u ||
               o.mpein.num_of_vfs != 0u || o.mpein.bdf0 != 0u) {
        return false;
    }

    if (o.pcam.ppcr) {
        if (!o.ppcr.advertised || !o.ppcr.observed || o.ppcr.local_port != 1u || o.ppcr.lp_msb != 0u ||
            o.ppcr.p_type != 0u ||
            // One plane of an aggregated port is taken alone (see decode_ppcr).
            (!alone && (o.ppcr.plane != 0u || o.ppcr.num_of_planes != 0u || o.ppcr.aggregated_port != 0u)) ||
            o.ppcr.asymmetry_enable_supported > 1u || o.ppcr.asymmetry_enable > 1u)
            return false;
        if (o.ppcr.asymmetry_enable_supported == 0u && o.ppcr.asymmetry_enable != 0u) return false;
    } else if (o.ppcr.advertised || o.ppcr.observed || o.ppcr.local_port != 0u || o.ppcr.lp_msb != 0u ||
               o.ppcr.asymmetry_enable_supported != 0u || o.ppcr.asymmetry_enable != 0u || o.ppcr.p_type != 0u ||
               o.ppcr.plane != 0u || o.ppcr.num_of_planes != 0u || o.ppcr.aggregated_port != 0u) {
        return false;
    }

    const ScopeObservation &obs = o.observation;
    return validate_observation(obs) == ScopeError::none && epoch_equal(obs.epoch, o.epoch) &&
           board_equal(obs.board, o.board) && acquisition_location_equal(obs.location, o.location) &&
           acquisition_sharing_equal(obs.pci, o.sharing);
}

} // namespace managed_scope
} // namespace cx5_native
