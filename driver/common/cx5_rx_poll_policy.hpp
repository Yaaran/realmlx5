// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <stdint.h>

namespace cx5 {
// Immutable per-IP-generation RX poll policy shared by the poll path, the
// parent drain bound and PollV2 telemetry. The managed system-Ethernet
// general software-LRO generation at IP MTU 1500 uses the 64 completion cap
// with 7 drain passes; the same eligible generation at IP MTU 2034 keeps the
// 48 completion cap with 11 drain passes; every other generation keeps 32.
struct RxPollPolicy {
    uint32_t budget_cap = 32;
    uint32_t drain_passes = 18;
};

constexpr RxPollPolicy rx_poll_default_policy(unsigned slots) {
    return RxPollPolicy{32u, slots / 32u + 2u};
}

constexpr RxPollPolicy rx_poll_1500_policy() {
    return RxPollPolicy{64u, 7u};
}

constexpr RxPollPolicy rx_poll_large_policy() {
    return RxPollPolicy{48u, 11u};
}

constexpr bool rx_poll_small_mtu(uint16_t mtu) {
    return mtu == 1500 || mtu == 2034;
}

constexpr uint32_t rx_poll_service_budget = 672u;
static_assert(rx_poll_default_policy(512).budget_cap * (1u + rx_poll_default_policy(512).drain_passes + 2u) ==
                  rx_poll_service_budget,
              "default log9 RX drain bound");
static_assert(rx_poll_large_policy().budget_cap * (1u + rx_poll_large_policy().drain_passes + 2u) ==
                  rx_poll_service_budget,
              "large RX drain bound");
static_assert(rx_poll_1500_policy().budget_cap * (1u + rx_poll_1500_policy().drain_passes + 2u) == 640u &&
                  640u <= rx_poll_service_budget,
              "1500 RX drain bound within service budget");
static_assert(rx_poll_1500_policy().budget_cap * (1u + rx_poll_1500_policy().drain_passes + 1u + 2u) == 704u &&
                  704u > rx_poll_service_budget,
              "1500 RX next whole drain pass exceeds service budget");
static_assert(rx_poll_service_budget / rx_poll_1500_policy().budget_cap == 1u + rx_poll_1500_policy().drain_passes + 2u,
              "1500 RX service ceiling permits no partial extra pass");
} // namespace cx5
