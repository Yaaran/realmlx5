// SPDX-License-Identifier: Apache-2.0
// Original project implementation; hardware references are in PROVENANCE.md.
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace cx5 {
// The Ethernet data path is introduced one proven capability at a time. A stage
// is an administrator-selected ceiling for the current boot; the driver reports
// only what it has actually established, and a missing input refuses the entry
// instead of being assumed.
enum class EthernetStage : uint8_t {
    off,        // address-only interface, as before the packet path existed
    probe,      // device capabilities and queue limits accepted for this function
    queues,     // packet queues, CQs and DMA storage created and mapped
    rx_test,    // numbered test frames received and checked
    frame_test, // test frames transmitted and checked by the peer
    ip          // BSD data path attached and reporting carrier
};

constexpr unsigned ethernet_stage_count = 6;

const char *ethernet_stage_name(EthernetStage stage);
// Exact lower-case names only; padded, capitalized or unknown strings are
// refused, and `stage` is left unchanged on refusal.
bool parse_ethernet_stage(const char *text, EthernetStage &stage);

// Each flag says that the driver has established the named result. Readiness
// is cumulative: a stage means its own result holds and every result below it
// holds too, so a stage is never reported over an unproven claim. `off` is the
// logical floor and is always ready, but it authorizes a stop; the driver
// publishes a clean `off` only after teardown, never from this predicate alone.
struct EthernetReadiness {
    bool hca_ready = false;      // transport open, port sampled, not quarantined
    bool probed = false;         // capability/limit probe accepted for this function
    bool queues = false;         // packet queues, CQs and DMA storage live and mapped
    bool rx_verified = false;    // numbered test frames received and checked
    bool frame_verified = false; // test frames transmitted and checked by the peer
    bool attached = false;       // BSD data path attached and delivering carrier
};

// True when the stage's own result is established.
bool ethernet_stage_ready(EthernetStage stage, const EthernetReadiness &readiness);

enum class EthernetRefusal : uint8_t {
    none,
    unknown_stage,
    not_adjacent,      // only the next stage up, or off, may be requested
    unmet_requirement, // the current stage is not established, so it cannot be left
    not_implemented    // this build does not implement the requested stage
};

const char *ethernet_refusal_text(EthernetRefusal refusal);

// Administrator request. An out-of-range value is refused before any other
// rule, including a stop. `off` always authorizes a stop from a valid stage;
// otherwise only the next stage may be requested, and only once the current
// stage's result is established, or, when leaving `off`, once the HCA is ready.
// `next` is written only when the request succeeds, so a refusal leaves the
// caller's stage unchanged; repeating the current stage is idempotent and says
// nothing about readiness or cleanup.
EthernetRefusal ethernet_request(EthernetStage current, EthernetStage target, const EthernetReadiness &readiness,
                                 EthernetStage &next);

// Fail-safe after a hardware or verification failure: the highest stage whose
// result still holds, never above `current`.
EthernetStage ethernet_retreat(EthernetStage current, const EthernetReadiness &readiness);

// A build advertises the highest stage it actually implements. A request above
// that ceiling is refused as not-implemented before the generic rules, so an
// established stage cannot authorize an action this build does not perform.
EthernetRefusal ethernet_request_up_to(EthernetStage current, EthernetStage target, EthernetStage ceiling,
                                       const EthernetReadiness &readiness, EthernetStage &next);
} // namespace cx5
