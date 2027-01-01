// SPDX-License-Identifier: Apache-2.0
// An MTU change on a function this driver holds alone: how the driver tells
// that case from the two-function one, and what evidence it then requires.
//
// What the card needs for an MTU change, as the Linux driver does it
// (mlx5e_set_mtu in en_main.c, mlx5_set_port_mtu in port.c,
// mlx5_modify_nic_vport_mtu in vport.c): one PMTU register write with
// local_port 1 and one change of the function's own NIC vport context, both
// sent on the function whose interface is being changed. No other function
// is asked or told. In Ethernet mode every function of a card is an HCA with
// one port (num_ports 1, which the evidence requires), so local_port 1 on a
// function's command interface can only name that function's port; Linux
// writes the constant 1 for every per-port register of an Ethernet function.
//
// With both functions of a two-port card the driver proves more than that
// before it writes: the pair's evidence in managed_scope_pair.hpp and
// pair_scope_observations. That path is unchanged and is taken whenever a
// second function of the same device is this driver's. Otherwise the
// function is alone here, and these items, which need the sibling or compare
// the card with the registry's view of it, are not required:
//
//   - A sibling function 1 or 0 under the same bridge, attached to this
//     driver and pinned for the change. There is none to pin; the function's
//     own pin still keeps its driver from being torn down mid-change.
//   - Function number 0 or 1, and exactly two physical functions in MPEIN.
//     A one-port card has one, a larger card or a hypervisor numbers them
//     otherwise; neither enters the PMTU write.
//   - The bus and device numbers in MPEIN and MPIR equal to the registry's.
//     They tied two registry entries to one card. A hypervisor gives a
//     passed-through function numbers of its own, so they differ there
//     without anything being wrong.
//   - Physical port numbers {1,2}, modules {0,1} and disjoint module sets,
//     distinct addresses and distinct vhca identifiers across the two
//     functions. These showed that the two functions drive different ports.
//     The write names the function's own port whatever the other function
//     drives, and the other function's owner (another system, or nobody)
//     changes its port by its own commands.
//   - The same host named by both functions and the same count of virtual
//     functions on both. The function's own host inventory is still read
//     and must name this host only.
//   - An upstream PCI device above the bridge. The registry identity of
//     whatever is above the bridge serves as the attachment's session; a
//     virtual machine can put the card on its root bus.
//
// Everything a function says about itself stays required: identity and
// attachment epoch, the pin, an Ethernet endpoint with a stable extended
// capability list and no virtual functions enabled, one port, no affiliation,
// grouping, Socket-Direct or foreign aggregate, its own address, a lane map
// onto exactly one module, a host inventory that names one host, and the
// vport MTU expected at each step.
#pragma once
#include "managed_scope_pair.hpp"

namespace cx5_native {
namespace managed_scope {

// The same lane decoding as the pair's; only the ownership claim differs.
constexpr BoardEvidence single_candidate() {
    return {BoardEvidence::LaneProfile::cx5_ordinary_four_lane_mode_a_nonplanar,
            BoardEvidence::Ownership::single_function};
}

// Who holds a PCI function, as the registry shows it.
enum class FunctionClient : uint8_t {
    none,        // no driver attached (not matched yet, or its start failed)
    other,       // some other driver
    this_driver, // an instance of this driver
};

// One entry found under the bridge that holds the selected function.
struct BusEntry {
    bool pci_function = false; // false: not a PCI device at all
    uint8_t bus = 0, device = 0, function = 0;
    FunctionClient client = FunctionClient::none;
};

enum class Siblings : uint8_t {
    absent,    // no other function of this device: a one-port card, or a
               // function handed to a virtual machine without the rest
    foreign,   // other functions exist, each with another driver
    unclaimed, // another function exists with no driver at this moment
    ours,      // another function of the device is this driver's
};

// Looks at every entry under the bridge once. Only other functions of the
// selected function's own device count; other devices on the bus (a virtual
// machine's root bus has many) say nothing about the card.
class SiblingScan {
    uint8_t bus_, device_, function_;
    bool self_ = false, twice_ = false, ours_ = false, unclaimed_ = false, foreign_ = false;

public:
    constexpr SiblingScan(uint8_t bus, uint8_t device, uint8_t function)
        : bus_(bus), device_(device), function_(function) {}
    void add(const BusEntry &e) {
        if (!e.pci_function || e.bus != bus_ || e.device != device_) return;
        if (e.function == function_) {
            twice_ = twice_ || self_;
            self_ = true;
            return;
        }
        if (e.client == FunctionClient::this_driver)
            ours_ = true;
        else if (e.client == FunctionClient::none)
            unclaimed_ = true;
        else
            foreign_ = true;
    }
    // The selected function must have been seen exactly once.
    bool valid() const { return self_ && !twice_; }
    Siblings result() const {
        if (ours_) return Siblings::ours;
        if (unclaimed_) return Siblings::unclaimed;
        return foreign_ ? Siblings::foreign : Siblings::absent;
    }
};

enum class ScopePath : uint8_t { pair, single_function, wait };

// Attempts another function of the device is waited for, while it is not
// this driver's, before the selected one is treated as alone. The driver
// tries every 10 ms, so this is one second.
constexpr unsigned sibling_patience = 100;

// A sibling of this driver's always means the pair path, with every one of
// its requirements, however long that sibling takes to become ready. A
// sibling with no driver, or with another one attached, may be about to get
// this one (the system offers a new device to each candidate in turn, and
// both functions are matched at the same time), so it is waited for first.
// One that stays with someone else cannot be disturbed by a write that names
// another port. No sibling at all needs no wait.
constexpr ScopePath choose_scope_path(Siblings siblings, unsigned attempt) {
    return siblings == Siblings::ours
               ? ScopePath::pair
               : (siblings != Siblings::absent && attempt < sibling_patience ? ScopePath::wait
                                                                             : ScopePath::single_function);
}

// The function's own host evidence, as each member of a pair must also give
// it: an inventory that names exactly this host where the card has one, and
// every host identity that was read in agreement.
inline bool single_host(const ScopeAcquisitionOutput &o) {
    if (!host_inventory_clear(o)) return false;
    if (o.mmhi.observed && o.mmhi.host_number >= 16u) return false;
    if (o.mpir.observed && o.mpir.host_id_supported) {
        if (o.mpir.host_index >= 16u) return false;
        if (o.mmhi.observed && o.mpir.host_index != o.mmhi.host_number) return false;
    }
    return true;
}

// The counterpart of pair_scope_observations for one function: a complete,
// currently fresh observation taken as single-function evidence. Scoped
// evidence, not authority.
inline ScopeError single_scope_observation(const ScopeObservation &o, const AttachmentEpoch &current,
                                           const BoardEvidence &current_board) {
    if (!o.complete) return ScopeError::pair_incomplete;
    if (!single_function(current_board) || !board_known(current_board))
        return ScopeError::observation_board_evidence_missing;
    if (!board_equal(o.board, current_board)) return ScopeError::board_mismatch;
    const ScopeError own = validate_observation(o);
    if (own != ScopeError::none) return own;
    if (!valid_epoch(current) || !epoch_equal(o.epoch, current)) return ScopeError::stale_epoch;
    return ScopeError::none;
}

} // namespace managed_scope
} // namespace cx5_native
