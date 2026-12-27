#include "cx5_ethernet.hpp"
#include <stdio.h>
#include <string.h>

using namespace cx5;

// This test reports every failed check and exits non-zero instead of aborting:
// a failing run on a development Mac must not raise a crash dialog.
namespace {
int failures;
#define CHECK(condition)                                                                                               \
    do {                                                                                                               \
        if (!(condition)) {                                                                                            \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition);                                       \
            ++failures;                                                                                                \
        }                                                                                                              \
    } while (0)

const EthernetStage stages[] = {EthernetStage::off,     EthernetStage::probe,      EthernetStage::queues,
                                EthernetStage::rx_test, EthernetStage::frame_test, EthernetStage::ip};
const EthernetReadiness everything{true, true, true, true, true, true};

void names() {
    const char *expected[] = {"off", "probe", "queues", "rx-test", "frame-test", "ip"};
    for (unsigned value = 0; value < ethernet_stage_count; ++value) {
        CHECK(!strcmp(ethernet_stage_name(stages[value]), expected[value]));
        EthernetStage parsed = EthernetStage::ip;
        CHECK(parse_ethernet_stage(expected[value], parsed));
        CHECK(parsed == stages[value]);
    }
    CHECK(!ethernet_stage_name(EthernetStage(ethernet_stage_count)));
    CHECK(!ethernet_stage_name(EthernetStage(255)));
}

void parsing() {
    const char *refused[] = {"", " ", "off ", " off", "OFF", "Probe", "ip\n", "rx_test", "frame_test", "queues2", "q"};
    for (const char *text : refused) {
        EthernetStage unchanged = EthernetStage::queues;
        CHECK(!parse_ethernet_stage(text, unchanged));
        CHECK(unchanged == EthernetStage::queues);
    }
    EthernetStage unchanged = EthernetStage::queues;
    CHECK(!parse_ethernet_stage(nullptr, unchanged));
    CHECK(unchanged == EthernetStage::queues);
}

void ladder() {
    for (unsigned mask = 0; mask < 64; ++mask) {
        const EthernetReadiness readiness{bool(mask & 1), bool(mask & 2),  bool(mask & 4),
                                          bool(mask & 8), bool(mask & 16), bool(mask & 32)};
        CHECK(ethernet_stage_ready(EthernetStage::off, readiness));
        bool unready_seen = false;
        for (const EthernetStage stage : stages) {
            const bool ready = ethernet_stage_ready(stage, readiness);
            // Readiness is monotone: an unready stage can never sit below a
            // ready one, so no stage can be reported over an unproven claim.
            if (!ready)
                unready_seen = true;
            else
                CHECK(!unready_seen);
        }
        // A stage is ready only when its own result and every result below it
        // hold, in this order: HCA, probe, queues, RX, TX frames, BSD attach.
        for (unsigned value = 1; value < ethernet_stage_count; ++value) {
            const unsigned needed = (1u << (value + 1)) - 1;
            CHECK(ethernet_stage_ready(stages[value], readiness) == ((mask & needed) == needed));
        }
        CHECK(ethernet_stage_ready(EthernetStage::ip, readiness) == (mask == 63));
    }
    // Capabilities alone do not make deeper stages ready; every prerequisite
    // is required, not just the top one.
    const EthernetReadiness holes{false, true, true, true, true, true};
    for (unsigned value = 1; value < ethernet_stage_count; ++value)
        CHECK(!ethernet_stage_ready(stages[value], holes));
}

// Independent oracle: stage `value` needs the HCA plus every proof up to it.
bool oracle_ready(unsigned mask, unsigned value) {
    if (!value) return true;
    const unsigned needed = (1u << (value + 1)) - 1;
    return (mask & needed) == needed;
}

void requests() {
    // All 64 readiness masks, every source and every target. A wrong
    // implementation that required the target instead of the source, or that
    // let `off` bypass invalid input, fails here.
    for (unsigned mask = 0; mask < 64; ++mask) {
        const EthernetReadiness readiness{bool(mask & 1), bool(mask & 2),  bool(mask & 4),
                                          bool(mask & 8), bool(mask & 16), bool(mask & 32)};
        for (unsigned from = 0; from < ethernet_stage_count; ++from) {
            for (unsigned to = 0; to < ethernet_stage_count; ++to) {
                const EthernetStage untouched = EthernetStage(200);
                EthernetStage next = untouched;
                const auto refusal = ethernet_request(stages[from], stages[to], readiness, next);
                if (from == to) {
                    CHECK(refusal == EthernetRefusal::none && next == stages[to]);
                } else if (to == 0) {
                    CHECK(refusal == EthernetRefusal::none && next == EthernetStage::off);
                } else if (to != from + 1) {
                    CHECK(refusal == EthernetRefusal::not_adjacent && next == untouched);
                } else if (from == 0 ? !(mask & 1) : !oracle_ready(mask, from)) {
                    CHECK(refusal == EthernetRefusal::unmet_requirement && next == untouched);
                } else {
                    CHECK(refusal == EthernetRefusal::none && next == stages[to]);
                }
            }
        }
    }
    // Invalid values are refused before any other rule applies, including an
    // `off` target, and leave the output untouched.
    const EthernetStage untouched = EthernetStage(200);
    EthernetStage next = untouched;
    CHECK(ethernet_request(EthernetStage(9), EthernetStage::off, everything, next) == EthernetRefusal::unknown_stage &&
          next == untouched);
    CHECK(ethernet_request(EthernetStage::off, EthernetStage(9), everything, next) == EthernetRefusal::unknown_stage &&
          next == untouched);
    CHECK(ethernet_request(EthernetStage(255), EthernetStage(255), everything, next) ==
              EthernetRefusal::unknown_stage &&
          next == untouched);
}

void ceilings() {
    // An established stage must not authorize an action this build lacks.
    EthernetStage next = EthernetStage(200);
    CHECK(ethernet_request_up_to(EthernetStage::probe, EthernetStage::queues, EthernetStage::probe, everything, next) ==
              EthernetRefusal::not_implemented &&
          next == EthernetStage(200));
    CHECK(ethernet_request_up_to(EthernetStage::probe, EthernetStage::ip, EthernetStage::probe, everything, next) ==
          EthernetRefusal::not_implemented);
    CHECK(ethernet_request_up_to(EthernetStage::off, EthernetStage::probe, EthernetStage::probe,
                                 EthernetReadiness{true, false, false, false, false, false},
                                 next) == EthernetRefusal::none &&
          next == EthernetStage::probe);
    CHECK(ethernet_request_up_to(EthernetStage::probe, EthernetStage::off, EthernetStage::probe, everything, next) ==
              EthernetRefusal::none &&
          next == EthernetStage::off);
    CHECK(ethernet_request_up_to(EthernetStage(9), EthernetStage::off, EthernetStage::probe, everything, next) ==
          EthernetRefusal::unknown_stage);
    CHECK(!strcmp(ethernet_refusal_text(EthernetRefusal::not_implemented), "not-implemented"));
}

void retreat() {
    // The highest mask-supported stage at or below the current one, for every
    // combination; retreat must never promote or depend on a target.
    for (unsigned mask = 0; mask < 64; ++mask) {
        const EthernetReadiness readiness{bool(mask & 1), bool(mask & 2),  bool(mask & 4),
                                          bool(mask & 8), bool(mask & 16), bool(mask & 32)};
        for (unsigned current = 0; current < ethernet_stage_count; ++current) {
            unsigned expected = 0;
            for (unsigned value = 0; value <= current; ++value)
                if (oracle_ready(mask, value)) expected = value;
            CHECK(unsigned(ethernet_retreat(stages[current], readiness)) == expected);
        }
    }
    // A cleared result drops exactly one stage at a time as each proof is
    // withdrawn, and an invalid current value falls back to the logical floor.
    EthernetReadiness readiness = everything;
    CHECK(ethernet_retreat(EthernetStage::ip, readiness) == EthernetStage::ip);
    readiness.attached = false;
    CHECK(ethernet_retreat(EthernetStage::ip, readiness) == EthernetStage::frame_test);
    readiness.frame_verified = false;
    CHECK(ethernet_retreat(EthernetStage::ip, readiness) == EthernetStage::rx_test);
    readiness.rx_verified = false;
    CHECK(ethernet_retreat(EthernetStage::ip, readiness) == EthernetStage::queues);
    readiness.queues = false;
    CHECK(ethernet_retreat(EthernetStage::ip, readiness) == EthernetStage::probe);
    readiness.probed = false;
    CHECK(ethernet_retreat(EthernetStage::ip, readiness) == EthernetStage::off);
    CHECK(ethernet_retreat(EthernetStage(200), everything) == EthernetStage::off);
}

void refusals() {
    const char *expected[] = {"none", "unknown-stage", "not-adjacent", "unmet-requirement"};
    for (unsigned value = 0; value < 4; ++value)
        CHECK(!strcmp(ethernet_refusal_text(EthernetRefusal(value)), expected[value]));
    CHECK(!strcmp(ethernet_refusal_text(EthernetRefusal(9)), "unknown"));
}
} // namespace

int main() {
    names();
    parsing();
    ladder();
    requests();
    ceilings();
    retreat();
    refusals();
    if (failures) {
        fprintf(stderr, "%d Ethernet stage check(s) failed\n", failures);
        return 1;
    }
    puts("PASS Ethernet stages: exact names, monotone readiness, adjacency, stop, rollback and invalid input");
    return 0;
}
