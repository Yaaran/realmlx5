// SPDX-License-Identifier: Apache-2.0
// The port's medium as macOS shows it: link speed and type, the speeds the
// port can run, and the medium a user asked for.
#pragma once
#include "kernel_hca.hpp"
#include <net/if_media.h>

namespace cx5_native {
struct ManagedMedia {
    uint32_t type = 0; // zero: no specific medium to offer alongside autoselect
    uint64_t speed = 0;
    // What the port can run (PTYS capability, the legacy protocol bits), its
    // connector and the medium flags: the speeds a user may ask for.
    uint32_t capable = 0;
    uint8_t connector = 0;
    uint32_t flags = 0;
};
// The speeds that can be asked for on a direct-attach cable: the PTYS bit,
// the medium and the rate.
struct ManagedSpeed {
    uint8_t bit;
    uint32_t subtype;
    uint8_t gbps;
};
inline constexpr ManagedSpeed managed_speeds[] = {
    {20, IFM_100G_CR4, 100}, {30, IFM_50G_CR2, 50}, {6, IFM_40G_CR4, 40}, {27, IFM_25G_CR, 25}, {12, IFM_10G_CR1, 10}};
inline constexpr uint8_t managed_connector_direct = 7;

// Only the packet workloop programs its one-shot timer. A productive IRQ
// may shorten a watchdog interval, but must not move a pending wake (even
// one already signalled to the workloop) into the future.
class ManagedPollTimer {
    static constexpr uint64_t ms = 1000000;
    uint64_t armed_at_ = 0;
    uint64_t requested_at_ = 0;

public:
    void fired() { armed_at_ = 0; }
    template <class Timer> bool arm(Timer &timer, uint64_t now, unsigned delay) {
        const uint64_t next = now + delay * ms;
        if (armed_at_ && armed_at_ <= next) return true;
        if (timer.setTimeoutMS(delay) != 0) return false;
        armed_at_ = next;
        return true;
    }

    // Publisher and MTU callbacks send a deadline, never wait for the packet
    // workloop. Only the empty -> nonempty transition signals the source.
    bool request(uint64_t now, unsigned delay) {
        const uint64_t next = now + delay * ms;
        uint64_t old = __atomic_load_n(&requested_at_, __ATOMIC_RELAXED);
        while (!old || next < old) {
            if (__atomic_compare_exchange_n(&requested_at_, &old, next, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED))
                return !old;
        }
        return false;
    }
    unsigned take(uint64_t now) {
        const uint64_t next = __atomic_exchange_n(&requested_at_, 0, __ATOMIC_ACQUIRE);
        if (!next) return 0;
        return next <= now ? 1 : unsigned((next - now + ms - 1) / ms);
    }
};

// The initial publisher hands this clock to the packet workloop. A skipped
// port sample must not clear a failed publication or postpone its retry.
class ManagedMediaSchedule {
    static constexpr uint64_t ms = 1000000;
    uint64_t sample_at_ = 0, pcie_at_ = 0, wire_at_ = 0;
    bool pending_ = false;

public:
    void published(uint64_t now, bool success) {
        pending_ = !success;
        sample_at_ = now + (pending_ ? 100 : 500) * ms;
    }
    void start(uint64_t now, bool success) {
        published(now, success);
        pcie_at_ = now + 1000 * ms;
    }
    bool due(uint64_t now, bool &pcie) {
        pcie = false;
        if (now < sample_at_) return false;
        sample_at_ = now + (pending_ ? 100 : 500) * ms;
        pcie = now >= pcie_at_;
        if (pcie) pcie_at_ = now + 1000 * ms;
        return true;
    }
    // Ten times a second, whatever the samples above do: when the interface's
    // counters are levelled with the wire. The system reads those counters
    // once a second on a clock of its own, so a levelling once a second
    // would fall twice in one of its seconds and not at all in another.
    bool wire_due(uint64_t now) {
        if (now < wire_at_) return false;
        // Kept in step rather than restarted from now, unless far behind.
        wire_at_ = now - wire_at_ < 100 * ms ? wire_at_ + 100 * ms : now + 100 * ms;
        return true;
    }
    unsigned limit(uint64_t now, unsigned watchdog_ms) const {
        if (now >= sample_at_) return 1;
        const uint64_t delay = (sample_at_ - now + ms - 1) / ms;
        return delay < watchdog_ms ? unsigned(delay) : watchdog_ms;
    }
};

// PTYS operational bits, not the supported or advertised protocol sets.
// Extended modes identify a lane rate, not necessarily a cable type. Legacy
// bits 14, 16 and 23 each cover both LR and ER: report only their rate.
//
// When the masks name no single known mode, the firmware's operational data
// rate still identifies the speed. A direct-attach cable at that rate has
// one Darwin medium; any other connector reports the speed alone. Masks
// that contradict each other or the data rate report nothing.
inline ManagedMedia managed_media_running(const Hca::PortMedia &port) {
    const uint32_t legacy = port.protocols, ext = port.extended;
    enum : uint8_t { backplane = 1, twisted_pair = 2, fibre = 6, direct = 7 };
    // These PHYs are full duplex. Global pause is a separate observation.
    const uint32_t flags = IFM_ETHER | IFM_FDX | (port.pause ? IFM_FLOW : 0);
    auto by_rate = [&]() -> ManagedMedia {
        if (!port.rate_100mbps || port.rate_100mbps % 10) return {};
        const uint32_t rate = port.rate_100mbps / 10;
        uint32_t copper = 0;
        if (port.connector == direct) {
            switch (rate) {
            case 10: copper = IFM_10G_CR1; break;
            case 25: copper = IFM_25G_CR; break;
            case 40: copper = IFM_40G_CR4; break;
            case 50: copper = IFM_50G_CR2; break;
            case 100: copper = IFM_100G_CR4; break;
            default: break;
            }
        }
        return {copper ? copper | flags : 0, uint64_t(rate) * 1000000000ull};
    };
    struct Mode {
        uint8_t bit, gbps, connector;
        uint32_t subtype;
    };
    static constexpr Mode modes[] = {{1, 1, backplane, IFM_1000_KX},
                                     {2, 10, direct, IFM_10G_CX4},
                                     {3, 10, backplane, IFM_10G_KX4},
                                     {4, 10, backplane, IFM_10G_KR},
                                     {5, 20, backplane, IFM_20G_KR2},
                                     {6, 40, direct, IFM_40G_CR4},
                                     {7, 40, backplane, IFM_40G_KR4},
                                     {8, 56, 0, IFM_56G_R4},
                                     {12, 10, direct, IFM_10G_CR1},
                                     {13, 10, fibre, IFM_10G_SR},
                                     {14, 10, fibre, 0},
                                     {15, 40, fibre, IFM_40G_SR4},
                                     {16, 40, fibre, 0},
                                     {18, 50, fibre, IFM_50G_SR2},
                                     {20, 100, direct, IFM_100G_CR4},
                                     {21, 100, fibre, IFM_100G_SR4},
                                     {22, 100, backplane, IFM_100G_KR4},
                                     {23, 100, fibre, 0},
                                     {26, 10, twisted_pair, IFM_10G_T},
                                     {27, 25, direct, IFM_25G_CR},
                                     {28, 25, backplane, IFM_25G_KR},
                                     {29, 25, fibre, IFM_25G_SR},
                                     {30, 50, direct, IFM_50G_CR2},
                                     {31, 50, backplane, IFM_50G_KR2}};
    uint32_t subtype = 0, gbps = 0;
    if (ext & (ext - 1)) return by_rate();
    if (legacy & (legacy - 1)) {
        // Firmware can report several operational modes of one rate at once
        // (observed: 100G CR4, SR4 and LR4 together on a direct-attach
        // cable, with no data rate). Every bit must be a known mode of the
        // same rate. The cable then selects the one mode it can carry.
        uint32_t seen = 0, matches = 0, choice = 0;
        for (const auto &mode : modes) {
            if (!(legacy & (1u << mode.bit))) continue;
            seen |= 1u << mode.bit;
            if (gbps && gbps != mode.gbps) return by_rate();
            gbps = mode.gbps;
            if (mode.subtype && port.connector && port.connector == mode.connector) {
                ++matches;
                choice = mode.subtype;
            }
        }
        if (seen != legacy) return by_rate();
        if (matches == 1) subtype = choice;
    } else if (legacy) {
        for (const auto &mode : modes) {
            if (legacy != (1u << mode.bit)) continue;
            // Keep only the rate on contradictory connector evidence.
            if (!port.connector || port.connector == 8 || port.connector == mode.connector) subtype = mode.subtype;
            gbps = mode.gbps;
            break;
        }
        if (!gbps) return by_rate();
    }
    if (ext) {
        // The extended operational bit (PTYS ext_eth_proto_oper): its rate
        // and, on a direct-attach cable, the Darwin medium of that lane
        // count. Rates with no copper medium in Darwin report the rate alone.
        struct ExtendedMode {
            uint8_t bit;
            uint16_t gbps;
            uint32_t copper;
        };
        static constexpr ExtendedMode extended[] = {
            {1, 1, 0},
            {4, 10, IFM_10G_CR1},
            {5, 40, IFM_40G_CR4},
            {6, 25, IFM_25G_CR},
            {7, 50, IFM_50G_CR2},
            {8, 50, IFM_50G_CP},
            {9, 100, IFM_100G_CR4},
            {10, 100, IFM_100G_CP2},
            {11, 100, IFM_100G_CR_PAM4},
            {12, 200, IFM_200G_CR4_PAM4},
            {13, 200, 0},
            {14, 200, 0},
            {15, 400, 0},
            {16, 400, 0},
            {17, 400, 0},
        };
        uint32_t rate = 0, copper = 0;
        for (const auto &mode : extended)
            if (ext == (1u << mode.bit)) {
                rate = mode.gbps;
                copper = mode.copper;
            }
        if (!rate) return by_rate();
        if (gbps && gbps != rate) return {};
        gbps = rate;
        if (!legacy && port.connector == direct) subtype = copper;
    }
    if (!gbps) return by_rate();
    if (port.rate_100mbps && port.rate_100mbps != gbps * 10) return {};
    return {subtype ? subtype | flags : 0, gbps * 1000000000ull};
}
inline ManagedMedia managed_media(const Hca::PortMedia &port) {
    ManagedMedia media = managed_media_running(port);
    media.capable = port.capable;
    media.connector = port.connector;
    media.flags = IFM_ETHER | IFM_FDX | (port.pause ? IFM_FLOW : 0);
    return media;
}
} // namespace cx5_native
