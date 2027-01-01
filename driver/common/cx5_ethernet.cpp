// SPDX-License-Identifier: Apache-2.0
// The stages the Ethernet service goes through from nothing to carrying
// traffic, their names, and why a step was refused. Declared in
// cx5_ethernet.hpp.
#include "cx5_ethernet.hpp"
#include <string.h>

namespace cx5 {
namespace {
constexpr const char *names[] = {"off", "probe", "queues", "rx-test", "frame-test", "ip"};
constexpr unsigned count = sizeof(names) / sizeof(names[0]);
static_assert(count == ethernet_stage_count, "stage names must cover every stage");

// An out-of-range value yields `count`, which no stage comparison accepts.
unsigned index(EthernetStage stage) {
    const auto value = unsigned(stage);
    return value < count ? value : count;
}
} // namespace

const char *ethernet_stage_name(EthernetStage stage) {
    const unsigned value = index(stage);
    return value < count ? names[value] : nullptr;
}

bool parse_ethernet_stage(const char *text, EthernetStage &stage) {
    if (!text) return false;
    for (unsigned value = 0; value < count; ++value) {
        if (!strcmp(text, names[value])) {
            stage = EthernetStage(value);
            return true;
        }
    }
    return false;
}

bool ethernet_stage_ready(EthernetStage stage, const EthernetReadiness &r) {
    // A stage reports its own established result, and every result below it:
    // readiness is monotone, so a ready stage implies every lower one is ready.
    switch (stage) {
    case EthernetStage::off: return true;
    case EthernetStage::probe: return r.hca_ready && r.probed;
    case EthernetStage::queues: return r.hca_ready && r.probed && r.queues;
    case EthernetStage::rx_test: return r.hca_ready && r.probed && r.queues && r.rx_verified;
    case EthernetStage::frame_test: return r.hca_ready && r.probed && r.queues && r.rx_verified && r.frame_verified;
    case EthernetStage::ip:
        return r.hca_ready && r.probed && r.queues && r.rx_verified && r.frame_verified && r.attached;
    }
    return false;
}

const char *ethernet_refusal_text(EthernetRefusal refusal) {
    switch (refusal) {
    case EthernetRefusal::none: return "none";
    case EthernetRefusal::unknown_stage: return "unknown-stage";
    case EthernetRefusal::not_adjacent: return "not-adjacent";
    case EthernetRefusal::unmet_requirement: return "unmet-requirement";
    case EthernetRefusal::not_implemented: return "not-implemented";
    }
    return "unknown";
}

EthernetRefusal ethernet_request(EthernetStage current, EthernetStage target, const EthernetReadiness &readiness,
                                 EthernetStage &next) {
    const unsigned from = index(current), to = index(target);
    if (from == count || to == count) return EthernetRefusal::unknown_stage;
    if (target == current) {
        next = target;
        return EthernetRefusal::none;
    }
    if (target == EthernetStage::off) {
        next = target;
        return EthernetRefusal::none;
    }
    if (to != from + 1) return EthernetRefusal::not_adjacent;
    // The bottom rung is the HCA itself; every other step requires the stage it
    // is leaving to have produced its result.
    const bool established = from == 0 ? readiness.hca_ready : ethernet_stage_ready(current, readiness);
    if (!established) return EthernetRefusal::unmet_requirement;
    next = target;
    return EthernetRefusal::none;
}

EthernetRefusal ethernet_request_up_to(EthernetStage current, EthernetStage target, EthernetStage ceiling,
                                       const EthernetReadiness &readiness, EthernetStage &next) {
    const unsigned wanted = index(target), limit = index(ceiling);
    if (wanted == count || limit == count) return EthernetRefusal::unknown_stage;
    if (wanted > limit) return EthernetRefusal::not_implemented;
    return ethernet_request(current, target, readiness, next);
}

EthernetStage ethernet_retreat(EthernetStage current, const EthernetReadiness &readiness) {
    const unsigned highest = index(current);
    if (highest == count) return EthernetStage::off;
    for (unsigned value = highest;; --value) {
        if (ethernet_stage_ready(EthernetStage(value), readiness)) return EthernetStage(value);
        if (!value) break;
    }
    return EthernetStage::off;
}
} // namespace cx5
