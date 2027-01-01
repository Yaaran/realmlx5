// SPDX-License-Identifier: Apache-2.0
// clang-format off
// Not formatted: the offline fixtures in tests/fixtures/managed_multicast and
// tests/fixtures/managed_stats lift code out of this file by its exact lines.
// Managed enN multicast normalization policy. No IOKit, BSD or firmware here.
#pragma once
#include <stdint.h>
#include <string.h>
#include "cx5_ethernet_frame.hpp"
#include "cx5_ethernet_queue.hpp"

namespace cx5_native {
constexpr uint32_t managed_multicast_extra_limit = 15;
static_assert(managed_multicast_extra_limit <= cx5::ethernet_multicast_limit,
              "managed extra groups must fit the software policy");

inline bool managed_multicast_ipv4(const uint8_t mac[6]) {
    return cx5::ethernet_ipv4_multicast_address(mac);
}
inline bool managed_multicast_mandatory(const uint8_t mac[6],
                                        const uint8_t hca[6]) {
    static const uint8_t all_nodes[6] = {0x33,0x33,0,0,0,1};
    uint8_t solicited[6] = {0x33,0x33,0xff,
                            uint8_t(hca[3]),uint8_t(hca[4]),uint8_t(hca[5])};
    return !memcmp(mac,all_nodes,6) || !memcmp(mac,solicited,6);
}

// Streams an arbitrary-length raw list into the bounded extra-group set.
// Non-IP link multicast (EAPOL and peers) is skipped, except the address of
// the slow protocols, which a member of a link aggregate must receive (its
// LACP frames arrive there) and which takes one of the extra places. A
// unicast row, null row or a sixteenth distinct extra group fails the whole
// replacement.
class ManagedMulticastNormalizer {
public:
    void reset() { count_ = 0; invalid_ = false; overflow_ = false; }
    bool add(const uint8_t mac[6]) {
        if (!mac) { invalid_ = true; return false; }
        if (!(mac[0] & 1)) { invalid_ = true; return false; }
        const bool ipv6 = cx5::ethernet_ipv6_multicast_address(mac);
        const bool ipv4 = managed_multicast_ipv4(mac);
        if (!ipv6 && !ipv4 && !cx5::ethernet_slow_protocols_address(mac))
            return true; // unsupported link-control: skip
        if (ipv6 && managed_multicast_mandatory(mac,hca_)) return true;
        for (uint32_t i = 0; i < count_; ++i)
            if (!memcmp(groups_[i],mac,6)) return true;
        if (count_ >= managed_multicast_extra_limit) {
            overflow_ = true;
            return false;
        }
        memcpy(groups_[count_++],mac,6);
        return true;
    }
    void hca(const uint8_t mac[6]) { memcpy(hca_,mac,6); }
    bool valid() const { return !invalid_ && !overflow_; }
    bool overflow() const { return overflow_; }
    uint32_t count() const { return count_; }
    const uint8_t (*groups() const)[6] { return groups_; }

private:
    uint8_t hca_[6]{};
    uint8_t groups_[managed_multicast_extra_limit][6]{};
    uint32_t count_ = 0;
    bool invalid_ = false;
    bool overflow_ = false;
};
}
