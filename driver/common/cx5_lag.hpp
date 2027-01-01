// SPDX-License-Identifier: Apache-2.0
// When the two ports of one card are aggregated in firmware, and how their
// queues are mapped. No IOKit and no firmware here: the driver's two
// functions each describe their port, and the first function acts on the
// plan. See docs/link-aggregation.md.
#pragma once
#include <stdint.h>
#include <string.h>

namespace cx5 {
// One port as its function last described it.
struct LagPort {
    bool present = false; // the function is started and has not begun to stop
    bool capable = false; // firmware offers it aggregation
    bool link = false;
    bool stepped_back = false; // its RDMA device has given up its addresses
    uint8_t mac[6]{};          // the address the system has it use now
};
struct LagView {
    bool allowed = false; // the driver may issue the commands at all
    LagPort port[2]{};
    bool active = false;                    // an aggregate exists
    uint8_t affinity_1 = 0, affinity_2 = 0; // as last written
};
enum class LagStep : uint8_t { none, create, modify, destroy };
struct LagPlan {
    LagStep step = LagStep::none;
    uint8_t affinity_1 = 0, affinity_2 = 0;
};

// macOS gives every member of a bond the bond's address, and gives a port
// its own back when it leaves. The driver cannot see the bond itself, so
// two ports of one card with one address is how it knows they are members
// of the same bond.
inline bool lag_same_address(const LagPort &a, const LagPort &b) {
    bool any = false;
    for (unsigned i = 0; i < 6; ++i)
        any |= a.mac[i] != 0;
    return any && !(a.mac[0] & 1) && !memcmp(a.mac, b.mac, 6);
}
inline bool lag_wanted(const LagView &view) {
    return view.allowed && view.port[0].present && view.port[1].present && view.port[0].capable &&
           view.port[1].capable && lag_same_address(view.port[0], view.port[1]);
}
// Where the queues given to port 1, and to port 2, send: on their own port
// while its link is up, on the other while it is down, and on their own
// again when it returns. With both links down the mapping is as Linux
// leaves it (everything on port 2); nothing is sent either way.
inline void lag_affinities(bool link_1, bool link_2, uint8_t &affinity_1, uint8_t &affinity_2) {
    affinity_1 = 1;
    affinity_2 = 2;
    if (!link_1)
        affinity_1 = 2;
    else if (!link_2)
        affinity_2 = 1;
}
// What a function's RDMA device is. Linux has one device for the pair, on
// the first function, and none on the second. Here the first function's
// device is the pair's while an aggregate exists: its addresses are the
// bond's and its queue pairs are given a port each. The second function's
// steps back: it is taken away, as on Linux, or where that fails keeps no
// address and takes no queue pair. It steps back before the aggregate is
// made, as Linux removes its devices first, and returns when the aggregate
// is refused or gone. Queue pairs that exist do not hold any of this up:
// whoever makes a bond knows it interrupts, and they are closed.
enum class LagRole : uint8_t { own, pair, withdrawn };
inline LagRole lag_role(const LagView &view, unsigned function, bool refused) {
    if (view.active) return function ? LagRole::withdrawn : LagRole::pair;
    if (function && !refused && lag_wanted(view)) return LagRole::withdrawn;
    return LagRole::own;
}
// The one step to take now. An aggregate is made once the second
// function's RDMA device has stepped back: Linux removes both RDMA devices
// before it makes one. The first function's queue pairs are closed by the
// command that makes it. One that exists is kept
// while it is wanted, whatever is created on it later, and destroyed as
// soon as it is not: an address differs again, or a function is stopping.
inline LagPlan lag_plan(const LagView &view) {
    LagPlan plan;
    const bool wanted = lag_wanted(view);
    if (!view.active) {
        if (!wanted || !view.port[1].stepped_back) return plan;
        plan.step = LagStep::create;
        lag_affinities(view.port[0].link, view.port[1].link, plan.affinity_1, plan.affinity_2);
        return plan;
    }
    if (!wanted) {
        plan.step = LagStep::destroy;
        return plan;
    }
    lag_affinities(view.port[0].link, view.port[1].link, plan.affinity_1, plan.affinity_2);
    if (plan.affinity_1 != view.affinity_1 || plan.affinity_2 != view.affinity_2) plan.step = LagStep::modify;
    return plan;
}
} // namespace cx5
