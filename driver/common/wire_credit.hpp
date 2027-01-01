// SPDX-License-Identifier: Apache-2.0
// Keeping the system's interface counters level with the wire. The system
// counts only what passes through its own stack; RDMA and frames a process
// sends and receives on its own queues go by uncounted. The port counts
// every frame. Each round the driver reads both and adds to the interface
// only what the port had seen a round earlier beyond what the interface
// shows now. A frame the stack counts is counted by the port first and by
// the stack a moment later, on receive when it is delivered and on send
// when its completion is read; comparing the interface with the port's
// previous reading gives the stack a whole round to count its own, so a
// frame it counted is not counted again. The interface's total can reach
// the wire's and no further, a round or two late.
#pragma once
#include <stdint.h>

namespace cx5 {
struct WireTotals {
    uint64_t rx_frames = 0, rx_bytes = 0, tx_frames = 0, tx_bytes = 0;
};

// The port's IEEE 802.3 group in the register's order: frames sent and
// received at 0 and 1, bytes at 4 and 5. The device counts the four-byte
// frame check with each frame; the system's counters leave it out.
inline WireTotals wire_totals(const uint64_t counters[19]) {
    WireTotals t;
    t.tx_frames = counters[0];
    t.rx_frames = counters[1];
    t.tx_bytes = counters[4] >= 4 * counters[0] ? counters[4] - 4 * counters[0] : 0;
    t.rx_bytes = counters[5] >= 4 * counters[1] ? counters[5] - 4 * counters[1] : 0;
    return t;
}

class WireCredit {
public:
    // More than this in one round is a counter that was reset or misread,
    // not traffic: about 88 s of a full 100 Gbit/s port.
    static constexpr uint64_t round_limit_bytes = 1ull << 40, round_limit_frames = 1ull << 34;
    void reset() { based_ = false; }
    // `wire` and `iface` are running totals read in this round. Returns
    // what to add to the interface: what the port's previous reading shows
    // beyond the interface's present one. The first round, and any round
    // after either side went backwards or jumped, only takes a new
    // starting point.
    WireTotals step(const WireTotals &wire, const WireTotals &iface) {
        WireTotals add;
        if (!based_ || behind(wire, wire_last_) || behind(iface, iface_base_)) {
            rebase(wire, iface);
            return add;
        }
        const WireTotals settled = wire_last_;
        wire_last_ = wire;
        add.rx_frames = owed(settled.rx_frames - wire_base_.rx_frames, iface.rx_frames - iface_base_.rx_frames);
        add.rx_bytes = owed(settled.rx_bytes - wire_base_.rx_bytes, iface.rx_bytes - iface_base_.rx_bytes);
        add.tx_frames = owed(settled.tx_frames - wire_base_.tx_frames, iface.tx_frames - iface_base_.tx_frames);
        add.tx_bytes = owed(settled.tx_bytes - wire_base_.tx_bytes, iface.tx_bytes - iface_base_.tx_bytes);
        if (add.rx_frames > round_limit_frames || add.tx_frames > round_limit_frames ||
            add.rx_bytes > round_limit_bytes || add.tx_bytes > round_limit_bytes) {
            rebase(wire, iface);
            return WireTotals{};
        }
        return add;
    }

private:
    static bool behind(const WireTotals &now, const WireTotals &base) {
        return now.rx_frames < base.rx_frames || now.rx_bytes < base.rx_bytes || now.tx_frames < base.tx_frames ||
               now.tx_bytes < base.tx_bytes;
    }
    static uint64_t owed(uint64_t wire, uint64_t iface) { return wire > iface ? wire - iface : 0; }
    void rebase(const WireTotals &wire, const WireTotals &iface) {
        wire_base_ = wire_last_ = wire;
        iface_base_ = iface;
        based_ = true;
    }
    bool based_ = false;
    WireTotals wire_base_{}, wire_last_{}, iface_base_{};
};
} // namespace cx5
