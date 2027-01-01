// SPDX-License-Identifier: Apache-2.0
#pragma once
#include "managed_scope_acquisition.hpp"

namespace cx5_native {
namespace managed_scope {

// The signed selection and exclusive ownership of both endpoint functions
// allow this candidate layout to be decoded. A firmware product string
// cannot establish port ownership. Require the current physical port and
// module mappings of both functions before retiring an engine.
constexpr BoardEvidence dedicated_candidate() {
    return {BoardEvidence::LaneProfile::cx5_ordinary_four_lane_mode_a_nonplanar,
            BoardEvidence::Ownership::dedicated_single_host};
}

inline bool same_endpoint(const PciFunctionIdentity &a, const PciFunctionIdentity &b) {
    return a.parent_id == b.parent_id && a.parent_upstream_id == b.parent_upstream_id && a.bus == b.bus &&
           a.device == b.device && a.function == b.function && a.vendor_id == b.vendor_id && a.device_id == b.device_id;
}
inline bool same_sharing(const PciSharingEvidence &a, const PciSharingEvidence &b) {
    return a.complete && b.complete && a.capability_count && a.capability_count == b.capability_count &&
           a.sriov_present == b.sriov_present && a.sriov_offset == b.sriov_offset && pci_sharing_safe(a) &&
           pci_sharing_safe(b);
}
inline bool corroborated(const ScopeAcquisitionInput &in, const ScopeAcquisitionOutput &out, const uint8_t mac[6]) {
    // Acquisition checks the mask dependencies, including reserved fields.
    // The pair additionally excludes an advertised, enabled asymmetric port.
    return acquisition_context_valid(in) && acquisition_output_consistent(out) && in.owner == out.owner &&
           in.round == out.round && epoch_equal(in.epoch, out.epoch) && same_endpoint(in.location, out.location) &&
           same_sharing(in.sharing, out.sharing) && board_equal(in.board, out.board) && valid_mac(mac) &&
           bytes_equal(mac, out.observation.vport.permanent_mac, 6) && !out.ppcr.asymmetry_enable;
}

// Host inventory (MMHI) is the register a multi-host card uses to say which
// hosts share it. A function whose authoritative capability mask does not
// offer that register has no multi-host inventory to consult, and is taken
// as a single-host card: Socket-Direct and grouping were already refused
// when the function's evidence was acquired, and common_host() still makes
// every host identity that was observed agree. A function that offers the
// register must have been read and must name its host; an empty bitmap is
// indeterminate and refuses the pair.
inline bool host_inventory_clear(const ScopeAcquisitionOutput &o) {
    if (!o.mcam.observed) return false;
    if (!o.mcam.mmhi) return !o.mmhi.advertised && !o.mmhi.observed;
    return o.mmhi.advertised && o.mmhi.observed && o.mmhi.host_en;
}
inline bool dedicated_pair(const ScopeAcquisitionOutput &a, const ScopeAcquisitionOutput &b) {
    return host_inventory_clear(a) && host_inventory_clear(b);
}

inline bool common_host(const ScopeAcquisitionOutput &a, const ScopeAcquisitionOutput &b) {
    if (a.owner == b.owner || a.epoch.attachment_epoch == b.epoch.attachment_epoch) return false;
    if (!dedicated_pair(a, b)) return false;
    // A register may be available on just one PF. Reconcile every observed
    // host, including MMHI on one function and MPIR on the other.
    unsigned host = 16;
    auto check = [&](unsigned index) {
        if (host == 16) host = index;
        return index < 16 && host == index;
    };
    return (!a.mmhi.observed || check(a.mmhi.host_number)) &&
           (!a.mpir.observed || !a.mpir.host_id_supported || check(a.mpir.host_index)) &&
           (!b.mmhi.observed || check(b.mmhi.host_number)) &&
           (!b.mpir.observed || !b.mpir.host_id_supported || check(b.mpir.host_index)) &&
           (!a.mpein.observed || !b.mpein.observed || a.mpein.num_of_vfs == b.mpein.num_of_vfs);
}

// Compare decoded topology, never padding, unused lanes or the deliberately
// changing selected vport MTU. The caller checks that MTU separately.
inline bool same_topology(const ScopeAcquisitionOutput &a, const ScopeAcquisitionOutput &b) {
    const auto &x = a.observation;
    const auto &y = b.observation;
    if (a.owner != b.owner || b.round <= a.round || !epoch_equal(a.epoch, b.epoch) ||
        !same_endpoint(a.location, b.location) || !same_sharing(a.sharing, b.sharing) ||
        !bytes_equal(a.mcam.mask, b.mcam.mask, 16) || !bytes_equal(a.pcam.mask, b.pcam.mask, 16) ||
        !bytes_equal(a.mcam.feature_mask, b.mcam.feature_mask, 16) ||
        !bytes_equal(a.pcam.feature_mask, b.pcam.feature_mask, 16) ||
        a.mpir.host_id_supported != b.mpir.host_id_supported || a.mpir.lp_msb_supported != b.mpir.lp_msb_supported ||
        a.mpir.local_port != b.mpir.local_port || a.mpir.lp_msb != b.mpir.lp_msb || a.mpir.bus != b.mpir.bus ||
        a.mpir.device != b.mpir.device || a.mmhi.host_number != b.mmhi.host_number ||
        a.mmhi.host_en != b.mmhi.host_en || a.mpir.host_index != b.mpir.host_index ||
        a.mpein.num_of_vfs != b.mpein.num_of_vfs ||
        a.ppcr.asymmetry_enable_supported != b.ppcr.asymmetry_enable_supported || x.caps.vhca_id != y.caps.vhca_id ||
        x.caps.native_port_num != y.caps.native_port_num || x.caps.num_vhca_ports != y.caps.num_vhca_ports ||
        x.caps.num_lag_ports != y.caps.num_lag_ports || x.caps.lag_master != y.caps.lag_master ||
        !bytes_equal(x.vport.permanent_mac, y.vport.permanent_mac, 6) || x.pmlp.width != y.pmlp.width ||
        x.pmlp.width > 4 || x.pmlp.rxtx != y.pmlp.rxtx)
        return false;
    for (unsigned i = 0; i < x.pmlp.width; ++i)
        if (x.pmlp.tx.lanes[i].module != y.pmlp.tx.lanes[i].module ||
            x.pmlp.tx.lanes[i].lane != y.pmlp.tx.lanes[i].lane ||
            x.pmlp.rx.lanes[i].module != y.pmlp.rx.lanes[i].module ||
            x.pmlp.rx.lanes[i].lane != y.pmlp.rx.lanes[i].lane)
            return false;
    return true;
}
} // namespace managed_scope
} // namespace cx5_native
