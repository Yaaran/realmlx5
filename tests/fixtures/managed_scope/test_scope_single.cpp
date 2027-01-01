/* An MTU change on a function this driver holds alone: which path the
 * driver takes for what the registry shows, and what evidence each path
 * accepts. Pure decision code, no hardware and no registry. */
#include "managed_scope_single.hpp"
#include <stdio.h>
#include <vector>

using namespace cx5_native::managed_scope;
static unsigned failures = 0;
static void check(bool ok, const char *what) {
    printf("%s %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok) ++failures;
}

/* ---- the registry, as the driver's survey of its bridge reports it ---- */
static BusEntry fn(uint8_t device, uint8_t function, FunctionClient client, uint8_t bus = 5) {
    BusEntry e{};
    e.pci_function = true;
    e.bus = bus;
    e.device = device;
    e.function = function;
    e.client = client;
    return e;
}
struct Survey {
    bool valid;
    Siblings siblings;
};
/* The selected function is bus 5, device 0, of the given number. */
static Survey survey(uint8_t selected, const std::vector<BusEntry> &bus) {
    SiblingScan scan(5, 0, selected);
    for (const auto &e : bus)
        scan.add(e);
    return {scan.valid(), scan.result()};
}
static ScopePath path(uint8_t selected, const std::vector<BusEntry> &bus, unsigned attempt = 0) {
    const Survey s = survey(selected, bus);
    return s.valid ? choose_scope_path(s.siblings, attempt) : ScopePath::wait;
}
static const FunctionClient ours = FunctionClient::this_driver, other = FunctionClient::other,
                            nobody = FunctionClient::none;

static void paths() {
    check(survey(0, {fn(0, 0, ours)}).siblings == Siblings::absent &&
              path(0, {fn(0, 0, ours)}) == ScopePath::single_function,
          "one function only: single-function path at the first attempt");

    /* A virtual machine's root bus: the card's one function among other
     * devices and things that are not PCI devices at all. */
    std::vector<BusEntry> vm = {fn(1, 0, other), fn(2, 0, nobody), BusEntry{},        fn(0, 0, ours),
                                fn(3, 0, other), fn(3, 1, nobody), fn(0, 1, other, 6)};
    check(survey(0, vm).valid && survey(0, vm).siblings == Siblings::absent &&
              path(0, vm) == ScopePath::single_function,
          "one function among other devices of a root bus: single-function path");

    std::vector<BusEntry> foreign = {fn(0, 0, ours), fn(0, 1, other)};
    check(survey(0, foreign).siblings == Siblings::foreign, "sibling with another driver: seen as not ours");
    check(path(0, foreign, 0) == ScopePath::wait && path(0, foreign, sibling_patience - 1) == ScopePath::wait,
          "sibling with another driver: waited for first");
    check(path(0, foreign, sibling_patience) == ScopePath::single_function,
          "sibling still with another driver: single-function path");

    std::vector<BusEntry> unclaimed = {fn(0, 1, nobody), fn(0, 0, ours)};
    check(survey(0, unclaimed).siblings == Siblings::unclaimed && path(0, unclaimed, 0) == ScopePath::wait,
          "sibling with no driver yet: waited for first");
    check(path(0, unclaimed, sibling_patience) == ScopePath::single_function,
          "sibling still with no driver: single-function path");

    std::vector<BusEntry> pair = {fn(0, 0, ours), fn(0, 1, ours)};
    check(survey(0, pair).siblings == Siblings::ours && survey(1, pair).siblings == Siblings::ours,
          "both functions ours: seen from either");
    check(path(0, pair, 0) == ScopePath::pair && path(1, pair, 0) == ScopePath::pair &&
              path(0, pair, sibling_patience) == ScopePath::pair && path(1, pair, 1999) == ScopePath::pair,
          "both functions ours: the pair path, at every attempt");

    std::vector<BusEntry> four = {fn(0, 0, other), fn(0, 1, nobody), fn(0, 2, ours), fn(0, 3, ours)};
    check(path(2, four, 0) == ScopePath::pair && path(2, four, 5000) == ScopePath::pair,
          "any sibling of ours among others: the pair path, never single");
    std::vector<BusEntry> lone_of_four = {fn(0, 0, other), fn(0, 1, other), fn(0, 2, ours), fn(0, 3, other)};
    check(path(2, lone_of_four, sibling_patience) == ScopePath::single_function,
          "one of four functions ours: single-function path after the wait");

    check(!survey(0, {fn(0, 1, ours)}).valid, "selected function missing from the survey: no decision");
    check(!survey(0, {fn(0, 0, ours), fn(0, 0, ours)}).valid, "selected function listed twice: no decision");
    check(!survey(0, {}).valid, "empty survey: no decision");
}

/* ---- evidence ---- */
static void set_bits(uint8_t *bytes, size_t bit, unsigned width, uint32_t value) {
    for (unsigned i = 0; i < width; ++i) {
        const size_t at = bit + i;
        const uint8_t mask = uint8_t(1u << (7u - (at & 7u)));
        if (value & (1u << (width - 1 - i)))
            bytes[at >> 3] |= mask;
        else
            bytes[at >> 3] &= uint8_t(~mask);
    }
}
/* Register bit i of a 128-bit capability mask. */
static void mask_bit(uint8_t mask[16], unsigned i) {
    set_bits(mask, 127u - i, 1, 1);
}
static int owners[2];
struct Shape {
    BoardEvidence board = dedicated_candidate();
    uint8_t bus = 5, device = 0, function = 0;
    uint8_t native_port = 1, module = 0;
    uint16_t pfs = 2;
    uint16_t firmware_bdf0 = 0x0500; /* bus 5, device 0, as firmware saw it */
};
/* A complete acquisition for one function of an ordinary card whose firmware
 * offers the PCIe endpoint record (MPEIN) and the topology record (MPIR). */
static ScopeAcquisitionOutput function(const Shape &shape) {
    ScopeAcquisitionOutput o{};
    const unsigned index = shape.function & 1u;
    o.complete = o.current = true;
    o.owner = &owners[index];
    o.epoch = {77, 100u + shape.function};
    o.round = 1;
    o.location = {11, 77, shape.bus, shape.device, shape.function, 0x15b3, 0x1019};
    o.sharing.complete = true;
    o.sharing.capability_count = 4;
    o.board = shape.board;
    o.caps_mcam_advertised = o.caps_pcam_advertised = true;
    o.mcam.observed = o.pcam.observed = true;
    mask_bit(o.mcam.mask, 127);
    mask_bit(o.mcam.mask, 89);
    mask_bit(o.mcam.mask, 80);
    o.mcam.mpir = o.mcam.mpein = true;
    mask_bit(o.pcam.mask, 127);
    mask_bit(o.pcam.mask, 2);
    mask_bit(o.pcam.mask, 3);
    o.pcam.pmlp = o.pcam.pmtu = true;
    o.mpir.advertised = o.mpir.observed = true;
    o.mpir.local_port = 1;
    o.mpir.bus = uint8_t(shape.firmware_bdf0 >> 8);
    o.mpir.device = uint8_t((shape.firmware_bdf0 >> 3) & 31u);
    o.mpein.advertised = o.mpein.observed = true;
    o.mpein.num_of_pfs = shape.pfs;
    o.mpein.bdf0 = shape.firmware_bdf0;
    auto &obs = o.observation;
    obs.complete = true;
    obs.epoch = o.epoch;
    obs.board = o.board;
    obs.location = o.location;
    obs.pci = o.sharing;
    obs.caps.vhca_id = uint16_t(shape.function);
    obs.caps.port_type = 1;
    obs.caps.num_ports = 1;
    obs.caps.native_port_num = shape.native_port;
    const uint8_t mac[6] = {0x02, 0, 0, 0, 0, uint8_t(1 + shape.function)};
    for (unsigned i = 0; i < 6; ++i)
        obs.vport.permanent_mac[i] = mac[i];
    obs.vport.mtu = 9022;
    obs.pmlp.local_port = 1;
    obs.pmlp.width = 4;
    for (auto *map : {&obs.pmlp.tx, &obs.pmlp.rx}) {
        map->count = 4;
        for (uint8_t i = 0; i < 4; ++i)
            map->lanes[i] = {shape.module, i};
        map->module_count = 1;
        map->modules[0] = shape.module;
    }
    return o;
}
static ScopeError alone(const ScopeAcquisitionOutput &o) {
    if (!acquisition_output_consistent(o)) return ScopeError::pair_incomplete;
    const ScopeError error = single_scope_observation(o.observation, o.epoch, single_candidate());
    if (error != ScopeError::none) return error;
    return single_host(o) ? ScopeError::none : ScopeError::host_unverified;
}
static ScopeError paired(const ScopeAcquisitionOutput &a, const ScopeAcquisitionOutput &b,
                         const BoardEvidence &board = dedicated_candidate()) {
    if (!acquisition_output_consistent(a) || !acquisition_output_consistent(b)) return ScopeError::pair_incomplete;
    PairedScopeEvidence out{};
    const ScopeError error = pair_scope_observations(a.observation, a.epoch, b.observation, b.epoch, board, out);
    if (error != ScopeError::none) return error;
    return common_host(a, b) ? ScopeError::none : ScopeError::host_unverified;
}

static void evidence() {
    Shape pf0{}, pf1{};
    pf1.function = 1;
    pf1.native_port = 2;
    pf1.module = 1;

    /* Today's case stays as it was. */
    check(paired(function(pf0), function(pf1)) == ScopeError::none, "two functions of one card: paired");
    check(paired(function(pf1), function(pf0)) == ScopeError::none, "two functions in either order: paired");
    {
        Shape same = pf1;
        same.module = 0;
        check(paired(function(pf0), function(same)) == ScopeError::module_overlap,
              "pair whose functions share a module: still refused");
        same = pf1;
        same.native_port = 1;
        check(paired(function(pf0), function(same)) == ScopeError::caps_invalid,
              "pair whose functions name one physical port: still refused");
        same = pf1;
        same.pfs = 4;
        check(paired(function(pf0), function(same)) != ScopeError::none, "pair on a four-function card: still refused");
        same = pf1;
        same.function = 2;
        check(paired(function(pf0), function(same)) != ScopeError::none, "pair with a function 2: still refused");
        same = pf1;
        same.firmware_bdf0 = 0x0100;
        check(paired(function(pf0), function(same)) != ScopeError::none,
              "pair whose firmware names another bus: still refused");
        same = pf1;
        same.native_port = 0;
        check(paired(function(pf0), function(same)) != ScopeError::none,
              "pair with no physical port number: still refused");
    }

    /* One function, held alone. */
    Shape one{};
    one.board = single_candidate();
    check(alone(function(one)) == ScopeError::none, "one function of a two-port card: accepted alone");
    {
        Shape s = one;
        s.pfs = 1;
        check(alone(function(s)) == ScopeError::none, "the function of a one-port card: accepted alone");
        s.board = dedicated_candidate();
        check(!acquisition_output_consistent(function(s)), "a one-port card as pair evidence: refused");
    }
    {
        /* Passed to a virtual machine: the guest sees 00:05.0, firmware
         * still sees the host's 01:00.x. */
        Shape s = one;
        s.bus = 0;
        s.device = 5;
        s.firmware_bdf0 = 0x0100;
        check(alone(function(s)) == ScopeError::none, "renumbered by a hypervisor: accepted alone");
        s.board = dedicated_candidate();
        check(!acquisition_output_consistent(function(s)), "renumbered, as pair evidence: refused");
    }
    {
        Shape s = one;
        s.function = 3;
        s.native_port = 4;
        s.pfs = 4;
        check(alone(function(s)) == ScopeError::none, "function 3 of a four-port card: accepted alone");
        s.native_port = 0;
        check(alone(function(s)) == ScopeError::none, "no physical port number reported: accepted alone");
        s.function = 8;
        check(alone(function(s)) != ScopeError::none, "function number 8: refused");
    }

    /* What a function says about itself is still required of it alone. */
    {
        auto o = function(one);
        o.observation.lag.lag_state = 1;
        check(alone(o) != ScopeError::none, "alone, in somebody's aggregate: refused");
        o = function(one);
        o.observation.caps.num_ports = 2;
        check(alone(o) != ScopeError::none, "alone, more than one port on the function: refused");
        o = function(one);
        o.observation.caps.affiliate_nic_vport_criteria = 1;
        check(alone(o) != ScopeError::none, "alone, affiliated vport: refused");
        o = function(one);
        o.observation.vport.sd_group = 1;
        check(alone(o) != ScopeError::none, "alone, Socket-Direct group: refused");
        o = function(one);
        o.observation.pmlp.tx.lanes[3].module = 1;
        o.observation.pmlp.tx.module_count = 2;
        o.observation.pmlp.tx.modules[1] = 1;
        check(alone(o) != ScopeError::none, "alone, lanes on two modules: refused");
        o = function(one);
        o.observation.pmlp.local_port = 2;
        check(alone(o) != ScopeError::none, "alone, lane map of another port: refused");
        o = function(one);
        o.sharing.sriov_present = o.observation.pci.sriov_present = true;
        o.sharing.sriov_offset = o.observation.pci.sriov_offset = 0x180;
        check(alone(o) == ScopeError::none, "alone, virtual functions offered but off: accepted");
        o.sharing.vf_enable = o.observation.pci.vf_enable = true;
        check(alone(o) != ScopeError::none, "alone, virtual functions enabled: refused");
        o.sharing.num_vfs = o.observation.pci.num_vfs = 3;
        check(alone(o) != ScopeError::none, "alone, three virtual functions enabled by another: refused");
        o.sharing.own_vfs = o.observation.pci.own_vfs = 3;
        check(alone(o) == ScopeError::none, "alone, the three virtual functions it made itself: accepted");
        o.sharing.own_vfs = o.observation.pci.own_vfs = 2;
        check(alone(o) != ScopeError::none, "alone, more enabled than it made: refused");
        o.sharing.vf_enable = o.observation.pci.vf_enable = false;
        o.sharing.num_vfs = o.observation.pci.num_vfs = 0;
        check(alone(o) != ScopeError::none, "alone, made some and none enabled: refused");
        o = function(one);
        o.observation.vport.permanent_mac[0] = 1;
        check(alone(o) != ScopeError::none, "alone, no valid address: refused");
        o = function(one);
        o.mpir.socket_direct = true;
        check(alone(o) != ScopeError::none, "alone, Socket-Direct: refused");
        o = function(one);
        o.mpein.endpoint_type = 1;
        check(alone(o) != ScopeError::none, "alone, not an endpoint in firmware's record: refused");
        o = function(one);
        o.ppcr.observed = true;
        check(alone(o) != ScopeError::none, "alone, a register read that was never offered: refused");
    }
    {
        /* Host inventory: the card says which hosts share it. */
        auto inventory = [](ScopeAcquisitionOutput &o, uint8_t host, uint16_t hosts) {
            mask_bit(o.mcam.mask, 74);
            o.mcam.mmhi = true;
            o.mmhi.advertised = o.mmhi.observed = true;
            o.mmhi.host_number = host;
            o.mmhi.host_en = hosts;
        };
        auto o = function(one);
        inventory(o, 0, 1);
        check(alone(o) == ScopeError::none, "alone, inventory names this host only: accepted");
        o = function(one);
        inventory(o, 0, 0);
        check(alone(o) == ScopeError::host_unverified, "alone, inventory with an empty host bitmap: refused");
        o = function(one);
        inventory(o, 0, 3);
        check(alone(o) != ScopeError::none, "alone, inventory names two hosts: refused");
        o = function(one);
        mask_bit(o.mcam.mask, 74);
        o.mcam.mmhi = true;
        check(alone(o) != ScopeError::none, "alone, inventory offered but not read: refused");
        o = function(one);
        inventory(o, 1, 2);
        mask_bit(o.mcam.feature_mask, 77);
        o.mcam.host_id_supported = o.mpir.host_id_supported = true;
        o.mpir.host_index = 1;
        check(alone(o) == ScopeError::none, "alone, both records name the same host: accepted");
        o.mpir.host_index = 2;
        check(alone(o) != ScopeError::none, "alone, the records name different hosts: refused");
        o = function(one);
        o.mcam.observed = false;
        check(!single_host(o), "alone, capability mask not read: refused");
    }
    {
        auto o = function(one);
        check(single_scope_observation(o.observation, {77, 999}, single_candidate()) == ScopeError::stale_epoch,
              "alone, evidence of an earlier attachment: refused");
        check(single_scope_observation(o.observation, o.epoch, dedicated_candidate()) != ScopeError::none,
              "alone, asked for as pair evidence: refused");
        o.observation.complete = false;
        check(single_scope_observation(o.observation, o.epoch, single_candidate()) == ScopeError::pair_incomplete,
              "alone, incomplete observation: refused");
        const auto pair_kind = function(pf0);
        check(single_scope_observation(pair_kind.observation, pair_kind.epoch, single_candidate()) ==
                  ScopeError::board_mismatch,
              "evidence taken for a pair presented as single: refused");
    }
    {
        /* Evidence taken alone never forms a pair. */
        Shape a = one, b = one;
        b.function = 1;
        b.native_port = 2;
        b.module = 1;
        check(paired(function(a), function(b)) == ScopeError::board_mismatch,
              "two single-function observations presented as a pair: refused");
        check(paired(function(a), function(b), single_candidate()) == ScopeError::board_mismatch,
              "a pair asked for with the single-function claim: refused");
        check(paired(function(pf0), function(b)) == ScopeError::board_mismatch,
              "a pair with one single-function observation: refused");
    }
}

/* ---- the two decoders whose requirement differs ---- */
static void decoders() {
    static uint8_t request[4112], reply[4112];
    RawCommandResult r{};
    r.state = CommandState::success;
    r.request = request;
    r.reply = reply;

    /* MPEIN 0x9050: two functions required of a pair, any number alone. */
    r.opcode = 0x0805;
    r.op_mod = 1;
    r.request_bytes = r.reply_bytes = 64;
    r.access_register = 0x9050;
    request[0] = 8;
    request[1] = 5;
    request[7] = 1;
    request[10] = 0x90;
    request[11] = 0x50;
    MpeinEvidence mpein{};
    for (uint16_t pfs : {uint16_t(1), uint16_t(2), uint16_t(4)}) {
        set_bits(reply + 16, 0x80, 16, pfs);
        const bool pair_ok = decode_mpein(r, mpein);
        const bool alone_ok = decode_mpein(r, mpein, nullptr, true);
        check(pair_ok == (pfs == 2) && alone_ok && mpein.num_of_pfs == pfs,
              pfs == 1   ? "endpoint record with one function: alone only"
              : pfs == 2 ? "endpoint record with two functions: both paths"
                         : "endpoint record with four functions: alone only");
    }
    set_bits(reply + 16, 0xd0, 4, 1);
    check(!decode_mpein(r, mpein, nullptr, true), "endpoint record of another port type: refused alone too");

    /* General capabilities: the physical port number. */
    for (auto &byte : request)
        byte = 0;
    for (auto &byte : reply)
        byte = 0;
    r.opcode = 0x0100;
    r.request_bytes = 16;
    r.reply_bytes = 4112;
    r.access_register = 0;
    set_bits(reply + 16, 0x30, 16, 7);
    set_bits(reply + 16, 0x1b6, 2, 1);
    set_bits(reply + 16, 0x1b8, 8, 1);
    for (uint8_t port : {uint8_t(0), uint8_t(1), uint8_t(2), uint8_t(4)}) {
        set_bits(reply + 16, 0x608, 8, port);
        const bool expected = port == 1 || port == 2;
        check(decode_caps(r).ok == expected && decode_caps(r, true).ok, "physical port number: 1 or 2 for a pair");
    }
    set_bits(reply + 16, 0x1b8, 8, 2);
    check(!decode_caps(r, true).ok, "two ports on one function: refused alone too");
}

int main() {
    paths();
    evidence();
    decoders();
    printf("%u failures\n", failures);
    return failures != 0;
}
