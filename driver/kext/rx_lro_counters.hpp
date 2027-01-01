// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <stdint.h>

namespace cx5_native {

// Plain per-RQ software-LRO counters. Selected by an optional pointer owned
// and published outside the poll path; no methods, clocks, locks or allocation.
struct RxLroCounters {
    // Nonempty accumulator seals, partitioned by the immediate seal decision.
    uint64_t seal_psh = 0;
    uint64_t seal_short_tail = 0;
    uint64_t seal_segment_limit = 0;
    uint64_t seal_mismatch = 0; // includes a DF change
    uint64_t seal_payload_frame_limit = 0;
    uint64_t seal_non_candidate = 0; // noncandidate passthrough
    uint64_t seal_bad_input_cq = 0;
    uint64_t seal_poll_end_empty = 0;
    uint64_t seal_poll_end_budget = 0;
    // Every nonempty seal has one shape; failed outputs are a subset.
    uint64_t seal_singleton = 0; // accumulator held one segment
    uint64_t seal_merged = 0;    // accumulator held at least two
    uint64_t seal_failed = 0;    // reconstruct or ring push failed
    // Immediate singleton pushes outside accumulator sealing: successful
    // admissions and failed push attempts are disjoint.
    uint64_t direct_singletons = 0;
    uint64_t direct_failed = 0;
    // Per-poll accounting. A budget hit means exactly the effective budget
    // was consumed; it does not prove another CQE was waiting.
    uint64_t polls = 0;
    uint64_t poll_not_ready = 0; // early exit: fault or no CQ buffer
    uint64_t poll_zero_space = 0;
    uint64_t poll_zero_budget = 0;
    uint64_t poll_nonempty = 0; // polls consuming at least one CQE
    uint64_t poll_cqes = 0;
    uint64_t poll_effective_budget_sum = 0; // positive effective budgets only
    uint64_t poll_budget_hits = 0;
    uint64_t poll_budget_hits_below_cap = 0; // positive effective budget < cap
    uint64_t poll_budget_hits_at_cap = 0;    // effective budget equals cap
};

} // namespace cx5_native
