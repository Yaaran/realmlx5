#include "wire_credit.hpp"
#include <cassert>
#include <cstdio>
using cx5::WireCredit;
using cx5::WireTotals;
static WireTotals t(uint64_t a, uint64_t b, uint64_t c, uint64_t d) {
    WireTotals v;
    v.rx_frames = a;
    v.rx_bytes = b;
    v.tx_frames = c;
    v.tx_bytes = d;
    return v;
}
static bool zero(const WireTotals &v) {
    return !v.rx_frames && !v.rx_bytes && !v.tx_frames && !v.tx_bytes;
}
int main() {
    // The register's order, and the frame check taken off each frame.
    {
        uint64_t c[19] = {};
        c[0] = 10;
        c[1] = 20;
        c[4] = 1040;
        c[5] = 2080;
        const WireTotals w = cx5::wire_totals(c);
        assert(w.tx_frames == 10 && w.rx_frames == 20 && w.tx_bytes == 1000 && w.rx_bytes == 2000);
        c[4] = 30;
        assert(cx5::wire_totals(c).tx_bytes == 0);
    }
    WireCredit credit;
    WireTotals iface = t(500, 50000, 400, 40000);
    auto round = [&](const WireTotals &wire) {
        const WireTotals add = credit.step(wire, iface);
        iface.rx_frames += add.rx_frames;
        iface.rx_bytes += add.rx_bytes;
        iface.tx_frames += add.tx_frames;
        iface.tx_bytes += add.tx_bytes;
        return add;
    };
    // The first round is only a starting point: history is not credited.
    assert(zero(round(t(9000, 900000, 8000, 800000))));
    // Traffic the stack counted itself is not counted again.
    iface = t(600, 60000, 450, 45000);
    assert(zero(round(t(9100, 910000, 8050, 805000))));
    // Traffic the stack never saw is credited once, a round after the port showed it.
    assert(zero(round(t(9400, 940000, 8250, 825000))));
    WireTotals add = round(t(9400, 940000, 8250, 825000));
    assert(add.rx_frames == 300 && add.rx_bytes == 30000 && add.tx_frames == 200 && add.tx_bytes == 20000);
    assert(zero(round(t(9400, 940000, 8250, 825000))));
    // Frames the port has counted and the stack has yet to: the stack
    // counts them before the next round and they are not credited.
    assert(zero(round(t(9450, 945000, 8250, 825000))));
    iface.rx_frames += 50;
    iface.rx_bytes += 5000;
    assert(zero(round(t(9450, 945000, 8250, 825000))));
    // Both at once: only the part beyond the stack's own count.
    iface.rx_frames += 70;
    iface.rx_bytes += 7000;
    assert(zero(round(t(9550, 955000, 8250, 825000))));
    add = round(t(9550, 955000, 8250, 825000));
    assert(add.rx_frames == 30 && add.rx_bytes == 3000 && !add.tx_frames && !add.tx_bytes);
    // The total never passes the wire's: interface growth equals wire growth here.
    assert(iface.rx_frames - 500 == 9550 - 9000 && iface.rx_bytes - 50000 == 955000 - 900000);
    // Frames and bytes are owed separately (one large send is many frames on the wire).
    iface.tx_frames += 1;
    iface.tx_bytes += 9000;
    assert(zero(round(t(9550, 955000, 8256, 834300))));
    add = round(t(9550, 955000, 8256, 834300));
    assert(add.tx_frames == 5 && add.tx_bytes == 300 && !add.rx_frames);
    // A port counter that went back (the device was reset) or an interface
    // counter that did: a new starting point and no credit.
    assert(zero(round(t(10, 1000, 10, 1000))));
    assert(zero(round(t(15, 1500, 10, 1000))));
    add = round(t(15, 1500, 10, 1000));
    assert(add.rx_frames == 5 && add.rx_bytes == 500);
    iface = t(0, 0, 0, 0);
    assert(zero(round(t(900, 90000, 10, 1000))));
    // A jump no port could carry in one round is a misreading.
    assert(zero(round(t(900 + (1ull << 35), 90000, 10, 1000))));
    assert(zero(round(t(900 + (1ull << 35), 90000, 10, 1000))));
    assert(zero(round(t(901 + (1ull << 35), 90100, 10, 1000))));
    add = round(t(901 + (1ull << 35), 90100, 10, 1000));
    assert(add.rx_frames == 1 && add.rx_bytes == 100);
    credit.reset();
    assert(zero(round(t(5000 + (1ull << 35), 990000, 10, 1000))));
    puts("PASS wire credit: history, the stack's own traffic, bypass traffic once, frames in flight, both together, "
         "resets and misreadings");
    return 0;
}
