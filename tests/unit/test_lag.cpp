#include "cx5_lag.hpp"
#include <cassert>
#include <cstdio>
using namespace cx5;
static LagView both(const uint8_t a[6], const uint8_t b[6]) {
    LagView view;
    view.allowed = true;
    for (auto &port : view.port) {
        port.present = port.capable = port.link = true;
    }
    view.port[1].stepped_back = true;
    memcpy(view.port[0].mac, a, 6);
    memcpy(view.port[1].mac, b, 6);
    return view;
}
int main() {
    const uint8_t first[6] = {0x02, 0, 0, 0, 0, 0x10}, second[6] = {0x02, 0, 0, 0, 0, 0x11}, none[6] = {},
                  group[6] = {0x01, 0, 0x5e, 0, 0, 1};
    // Where each port's queues send: their own port, the other while theirs
    // is down, their own again when it is back.
    {
        uint8_t a = 0, b = 0;
        lag_affinities(true, true, a, b);
        assert(a == 1 && b == 2);
        lag_affinities(false, true, a, b);
        assert(a == 2 && b == 2);
        lag_affinities(true, false, a, b);
        assert(a == 1 && b == 1);
        lag_affinities(false, false, a, b);
        assert(a == 2 && b == 2);
        lag_affinities(true, true, a, b);
        assert(a == 1 && b == 2);
    }
    // Two ports of one card with one address are members of one bond.
    {
        LagView view = both(first, first);
        assert(lag_same_address(view.port[0], view.port[1]) && lag_wanted(view));
        view = both(first, second);
        assert(!lag_same_address(view.port[0], view.port[1]) && !lag_wanted(view));
        view = both(none, none);
        assert(!lag_wanted(view));
        view = both(group, group);
        assert(!lag_wanted(view));
    }
    // Separate addresses: nothing to do, ever.
    {
        LagView view = both(first, second);
        assert(lag_plan(view).step == LagStep::none);
    }
    // One address: made, with the links as they are.
    {
        LagView view = both(first, first);
        LagPlan plan = lag_plan(view);
        assert(plan.step == LagStep::create && plan.affinity_1 == 1 && plan.affinity_2 == 2);
        view.port[0].link = false;
        plan = lag_plan(view);
        assert(plan.step == LagStep::create && plan.affinity_1 == 2 && plan.affinity_2 == 2);
        // Not without the switch, a port, the offer on both functions, or
        // while either has a queue pair.
        view = both(first, first);
        view.allowed = false;
        assert(lag_plan(view).step == LagStep::none);
        view = both(first, first);
        view.port[1].present = false;
        assert(lag_plan(view).step == LagStep::none);
        view = both(first, first);
        view.port[0].capable = false;
        assert(lag_plan(view).step == LagStep::none);
        view = both(first, first);
        view.port[1].capable = false;
        assert(lag_plan(view).step == LagStep::none);
        // Nor before the second function's RDMA device has stepped back.
        view = both(first, first);
        view.port[1].stepped_back = false;
        assert(lag_plan(view).step == LagStep::none);
    }
    // The RDMA devices. Separate ports: each its own. Wanted and quiet: the
    // second steps back first, the first stays as it is until the aggregate
    // exists. Then the first is the pair's and the second stays back,
    // whatever is created since, until the aggregate is gone.
    {
        LagView view = both(first, second);
        assert(lag_role(view, 0, false) == LagRole::own && lag_role(view, 1, false) == LagRole::own);
        view = both(first, first);
        view.port[1].stepped_back = false;
        assert(lag_role(view, 0, false) == LagRole::own && lag_role(view, 1, false) == LagRole::withdrawn);
        // Firmware refused the aggregate: the second function's device returns.
        assert(lag_role(view, 1, true) == LagRole::own && lag_role(view, 0, true) == LagRole::own);
        view.allowed = false;
        assert(lag_role(view, 1, false) == LagRole::own);
        view = both(first, first);
        view.active = true;
        assert(lag_role(view, 0, false) == LagRole::pair && lag_role(view, 1, false) == LagRole::withdrawn);
        // About to be ended: still the pair's until it is.
        memcpy(view.port[1].mac, second, 6);
        assert(lag_plan(view).step == LagStep::destroy);
        assert(lag_role(view, 0, false) == LagRole::pair && lag_role(view, 1, false) == LagRole::withdrawn);
        view.active = false;
        assert(lag_role(view, 0, false) == LagRole::own && lag_role(view, 1, false) == LagRole::own);
    }
    // It exists: kept while wanted (queue pairs made on it since do not end
    // it), remapped when a link changes and back when it returns.
    {
        LagView view = both(first, first);
        view.active = true;
        view.affinity_1 = 1;
        view.affinity_2 = 2;
        assert(lag_plan(view).step == LagStep::none);
        view.port[1].link = false;
        LagPlan plan = lag_plan(view);
        assert(plan.step == LagStep::modify && plan.affinity_1 == 1 && plan.affinity_2 == 1);
        view.affinity_1 = plan.affinity_1;
        view.affinity_2 = plan.affinity_2;
        assert(lag_plan(view).step == LagStep::none);
        view.port[1].link = true; // back: its queues return to it
        plan = lag_plan(view);
        assert(plan.step == LagStep::modify && plan.affinity_1 == 1 && plan.affinity_2 == 2);
        view.affinity_1 = plan.affinity_1;
        view.affinity_2 = plan.affinity_2;
        view.port[0].link = false;
        plan = lag_plan(view);
        assert(plan.step == LagStep::modify && plan.affinity_1 == 2 && plan.affinity_2 == 2);
        view.affinity_1 = plan.affinity_1;
        view.affinity_2 = plan.affinity_2;
        view.port[0].link = true;
        plan = lag_plan(view);
        assert(plan.step == LagStep::modify && plan.affinity_1 == 1 && plan.affinity_2 == 2);
    }
    // Ended before anything else once it is not wanted: an address differs
    // again, a function is stopping, or the switch is off.
    {
        LagView view = both(first, first);
        view.active = true;
        view.affinity_1 = 1;
        view.affinity_2 = 2;
        memcpy(view.port[1].mac, second, 6);
        assert(lag_plan(view).step == LagStep::destroy);
        view = both(first, first);
        view.active = true;
        view.port[0].present = false;
        assert(lag_plan(view).step == LagStep::destroy);
        view = both(first, first);
        view.active = true;
        view.port[1].present = false;
        view.port[1].link = false;
        assert(lag_plan(view).step == LagStep::destroy);
        view = both(first, first);
        view.active = true;
        view.allowed = false;
        assert(lag_plan(view).step == LagStep::destroy);
    }
    puts("PASS link aggregate plan: one address on both ports makes it while no queue pair exists and the second RDMA "
         "device has "
         "stepped back, a link down moves that port's queues to the other and back, a differing address or a stopping "
         "port ends "
         "it; the first function's RDMA device is the pair's while it exists");
    return 0;
}
