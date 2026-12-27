/* ManagedCapabilities MTU coordinator fixture (managed-only build, v7 pair).
 *
 * Under test, compiled verbatim from the applied production pair:
 * driver/kext/ethernet_capabilities.{hpp,cpp} with the capabilities-mtu-v7
 * coordinator on top of the reviewed capabilities-v6 chain. This fixture is
 * SEPARATE from (and does not replace) test_managed_capabilities.cpp: the
 * historical executable keeps its 15 stage identities and its v6/v7
 * contract branches; this file owns the MTU coordinator surface only.
 *
 * The KPI surface is the same scripted store (fake_kpi_ifnet.cpp + the
 * portable fakes headers). The only seams added for this fixture are
 * explicit and test-model only:
 *   - fakes/IOKit/IOLib.h current_thread(): per-thread identity (TEST SEAM);
 *   - FakeIf max_tu / n_mtu_set / mtu_set_fail_calls and
 *     fake_publish_mtu()/fake_framework_max_tu(): the single definitive
 *     BSD publication plus the framework readback that ONLY the commit
 *     callback performs - the production coordinator never writes MTU;
 *   - on_offload_read / on_mtu_read / on_caps_s_entry: TEST scheduling
 *     rendezvous hooks inside the scripted store. production readSample()
 *     consults offload FIRST, then supported, then enabled, then MTU - the
 *     sample is NOT atomic, and m12/m14 pin both sides of that fact. A hook
 *     callable NEVER reassigns its own slot while live (UB); every hook is
 *     one-shot guarded INSIDE the lambda and cleared by the fixture only
 *     after the observed call returned.
 *   - FakeIf::calls ordered mutating trace (requested word + mask per call):
 *     used to pin the EXACT ordered mutating requests, including rollback.
 *   - on_caps_supported (historical): a SYNTHETIC hook standing in for a
 *     possible kernel BSD notification. It is a model of the reentry
 *     window, NEVER evidence about the real kernel.
 * Nothing here claims kernel behaviour beyond the pinned 26B131 receipts
 * already cited by the historical fixture. Controls never abort and never
 * SLEEP UNBOUNDEDLY: every condition_variable rendezvous uses a bounded
 * wait_for whose timeout prints a diagnostic and exits with code 2 via
 * std::_Exit. That bounds the RENEZVOUS GATES only; worker.join() itself is
 * not bounded by that CV timeout (the gate has already been released by
 * then), so the real backstop against a wedged thread is the runner's
 * 15-second whole-executable watchdog, not an in-process timer. This header
 * claims nothing stronger.
 */
#include <stdio.h>
#include <stdlib.h>
#include <initializer_list>
#include <string>
#include <type_traits>
#include <vector>
#include <new>
#include <chrono>
#include <condition_variable>
#include <mutex>
#include <thread>
#include "ethernet_capabilities.hpp"
#include "fake_kpi_ifnet.hpp"

namespace {
using cx5_native::ManagedCapabilities;
using Cap = ManagedCapabilities;
using PR = Cap::MtuPrepareResult;
using PC = Cap::MtuCaptureResult;
using PM = Cap::MtuCommitResult;
using Req = Cap::MtuRequest;
using Ticket = Cap::MtuTicket;
using Claim = Cap::MtuClaim;
using Ev = Cap::MtuCommitEvidence;

/* This fixture is MTU-coordinator-specific: refuse to compile against a
 * candidate that silently lacks the surface under test. */
template <class T, class = void> struct has_mtu_api : std::false_type {};
template <class T> struct has_mtu_api<T, std::void_t<decltype(&T::prepareColdMtu)>> : std::true_type {};
static_assert(has_mtu_api<Cap>::value, "test_managed_capabilities_mtu.cpp requires the MTU "
                                       "coordinator surface (capabilities-mtu-v7 or newer)");

const uint32_t FAM = 0x00600067;                  /* seven checksum/TSO assists */
const uint32_t LRO = 0x10000000 | 0x40000000;     /* 0x50000000 */
const uint32_t CAPBASE = 0x1 | 0x2 | 0x20 | 0x40; /* 0x63 */
const uint32_t CAPLRO = 0x80 | 0x8000;            /* 0x8080 */
const uint64_t EPOCH = 0x1234;

int failures = 0;
const char *scenario = "";
uint64_t last_rev = 0;
#define CHECK(cond, msg)                                                                                               \
    do {                                                                                                               \
        if (!(cond)) {                                                                                                 \
            ++failures;                                                                                                \
            printf("FAIL [%s] %s (line %d)\n", scenario, msg, __LINE__);                                               \
        }                                                                                                              \
    } while (0)
#define CHECK_U64(actual, expect, msg)                                                                                 \
    do {                                                                                                               \
        unsigned long long a__ = (unsigned long long)(actual);                                                         \
        unsigned long long e__ = (unsigned long long)(expect);                                                         \
        if (a__ != e__) {                                                                                              \
            ++failures;                                                                                                \
            printf("FAIL [%s] %s: got %llu want %llu (line %d)\n", scenario, msg, a__, e__, __LINE__);                 \
        }                                                                                                              \
    } while (0)
#define REQUIRE(cond, msg)                                                                                             \
    do {                                                                                                               \
        if (!(cond)) {                                                                                                 \
            ++failures;                                                                                                \
            printf("FAIL [%s] setup: %s (line %d)\n", scenario, msg, __LINE__);                                        \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)

[[noreturn]] void infra_stop(const char *where) {
    printf("FAIL [mtu-infra] %s: bounded rendezvous timed out\n", where);
    fflush(stdout);
    std::_Exit(2); /* infrastructure breakage is a diagnostic, never a hang */
}

void note_rev(Cap &c, const char *where) {
    const uint64_t r = c.revision();
    if (r < last_rev) {
        ++failures;
        printf("FAIL [%s] revision went backwards at %s: %llu after %llu (line %d)\n", scenario, where,
               (unsigned long long)r, (unsigned long long)last_rev, __LINE__);
    }
    last_rev = r;
}

void cold_normal() { /* the observed PF cold */
    fake_reset();
    g_if_a.assists = FAM;
    g_if_a.supported = CAPBASE;
    g_if_a.enabled = CAPBASE;
    g_if_a.tso4 = g_if_a.tso6 = 65521;
}

struct Lab {
    Cap caps;
    Lab() {
        fake_reset();
        last_rev = 0;
        if (!caps.init()) {
            ++failures;
            printf("FAIL [mtu] init\n");
        }
    }
    ~Lab() { caps.finish(); }
};

/* bind = reviewed v6 base lifecycle: initial G0 then optional advance; the
 * bound committed MTU is exactly `mtu` (the saved startup MTU contract). */
bool bind_cold(Cap &caps, uint32_t mtu, uint64_t advance_to, uint64_t &rev) {
    if (!caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 0, mtu)) return false;
    if (advance_to && !caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, advance_to, mtu)) return false;
    rev = caps.revision();
    return true;
}

Req make_req(uint32_t from, uint32_t target, uint64_t gen, bool retired = true, bool want_owned = false,
             bool fresh = false) {
    Req q{};
    q.ifnet = fake_ifnet_a();
    q.epoch = EPOCH;
    q.generation = gen;
    q.expected_mtu = from;
    q.mtu = target;
    q.engine_retired = retired;
    q.want_owned = want_owned;
    q.fresh_generation = fresh;
    return q;
}

/* Prepare, then (optionally) capture to the ready (pre-publish) state. */
bool to_ready(Cap &caps, Ticket &tk, Claim &cl, uint64_t gen, uint32_t from, uint32_t target, bool want_owned = false,
              bool fresh = false) {
    Req q = make_req(from, target, gen, true, want_owned, fresh);
    q.expected_revision = caps.revision();
    if (caps.prepareColdMtu(q, tk, cl) != PR::prepared) return false;
    return caps.capturePreparedMtu(tk) == PC::captured;
}

/* ---- ordered mutating-trace helpers (test-model, from the scripted store) ----
 * FakeIf::calls records EVERY mutating KPI with its exact requested word and
 * mask, in call order; getters (get_tso:*) are filtered out so the pin speaks
 * about mutating requests only, exactly as they left the coordinator. */
std::string mut_w(const char *op, uint32_t v) {
    return std::string(op) + std::to_string(v);
}
std::string mut_wm(const char *op, uint32_t v, uint32_t m) {
    return std::string(op) + std::to_string(v) + "/" + std::to_string(m);
}
bool mut_trace_is(unsigned from, std::initializer_list<std::string> want) {
    std::vector<std::string> got;
    for (unsigned i = from; i < g_if_a.calls.size(); ++i)
        if (g_if_a.calls[i].compare(0, 7, "get_tso") != 0) got.push_back(g_if_a.calls[i]);
    const std::vector<std::string> w(want);
    if (got == w) return true;
    printf("      trace[%u..]:", from);
    for (size_t i = 0; i < got.size(); ++i)
        printf(" %s", got[i].c_str());
    printf("\n      expected:");
    for (size_t i = 0; i < w.size(); ++i)
        printf(" %s", w[i].c_str());
    printf("\n");
    return false;
}

/* ---- the commit callback: models the INTEGRATION CALLER's checked publish ----
 * The production contract: exactly ONE checked definitive MTU setter plus the
 * two framework readbacks run inside the CALLER's typed callback, outside all
 * coordinator locks, and the callback must never re-enter this object (no
 * nested call from inside the publication itself is ever exercised here).
 * The evidence packet describes the ORIGINAL CALLER's checked setter and the
 * caller's own readbacks; the coordinator never trusts it: it re-proves with
 * its own fresh sample. fake_publish_mtu models the BSD publication (the
 * interface MTU and the framework max-transfer-unit land together; a scripted
 * ordinal refuses and leaves BOTH unchanged; the model seeds the readback
 * with the actual old MTU). Every LIE mode below deviates from the truth the
 * caller observed in EXACTLY ONE element (a boolean flipped, a value shifted,
 * or the callback return itself), so each gate failure attributes to one
 * field; the two REFUSED-store entries (honest and optimistic) instead vary
 * the STORE OUTCOME plus packet truthfulness as a PAIR - they are outcome
 * controls, not single-bit mutants of each other (Main).
 * Samples are NOT atomic: production readSample() consults offload, then
 * supported, then enabled, then MTU - a change landing mid-sequence can be
 * half-visible; m14 pins both sides of that fact explicitly. */
enum PubMode {
    PUB_HONEST = 0,         /* truthful: evidence mirrors what actually landed */
    PUB_OPTIMISTIC_LIE,     /* publication REFUSED; caller's checked setter
                             * still reports all-green with target readbacks */
    PUB_CB_FALSE_VALID,     /* publication landed; evidence fully valid; the
                             * callback RETURN is false and nothing else */
    PUB_LIE_SETTER,         /* landed; caller disowns its own checked setter */
    PUB_LIE_INTERFACE_BOOL, /* landed; caller falsely reports the interface
                             * readback as FAILED (boolean only) */
    PUB_LIE_FRAMEWORK_BOOL, /* landed; caller falsely reports the framework
                             * readback as FAILED (boolean only) */
    PUB_LIE_IFNET_VALUE,    /* landed; caller reports an interface MTU value
                             * different from the actual readback */
    PUB_LIE_MAXTU_VALUE     /* landed; caller reports a max-transfer-unit value
                             * different from the actual readback */
};
struct PubCtl {
    PubMode mode = PUB_HONEST;
    unsigned calls = 0;
    /* Independently-recorded OBSERVATIONS of the one callback run, kept
     * separate from the commit RESULT so every mode pins what the caller
     * actually did and reported, not merely what the coordinator decided: */
    bool setter_landed = false;                              /* the store's checked verdict      */
    unsigned sets_at_cb = 0;                                 /* setter ATTEMPTS seen in callback */
    bool ev_setter = false, ev_iface = false, ev_fw = false; /* packet   */
    uint32_t ev_mtu = 0, ev_maxtu = 0;                       /* packet values handed over        */
    bool ret = false;                                        /* the callback RETURN itself       */
};
bool publish_cb(void *ctx, ifnet_t ifnet, uint32_t target, Ev &ev) {
    PubCtl *p = static_cast<PubCtl *>(ctx);
    ++p->calls;
    const bool set_ok = fake_publish_mtu(ifnet, target);
    const uint32_t m = ifnet_mtu(ifnet);
    const uint32_t x = fake_framework_max_tu(ifnet);
    const bool opt = (p->mode == PUB_OPTIMISTIC_LIE);
    ev.checked_setter_ok = opt ? true : ((p->mode == PUB_LIE_SETTER) ? false : set_ok);
    ev.interface_ok = opt ? true : ((p->mode == PUB_LIE_INTERFACE_BOOL) ? false : (m == target));
    ev.framework_ok = opt ? true : ((p->mode == PUB_LIE_FRAMEWORK_BOOL) ? false : (x == target));
    ev.ifnet_mtu = opt ? target : ((p->mode == PUB_LIE_IFNET_VALUE) ? m + 1u : m);
    ev.max_transfer_unit = opt ? target : ((p->mode == PUB_LIE_MAXTU_VALUE) ? x + 1u : x);
    const bool ret = (p->mode == PUB_CB_FALSE_VALID) ? false : (opt ? true : set_ok);
    p->setter_landed = set_ok;
    p->sets_at_cb = g_if_a.n_mtu_set;
    p->ev_setter = ev.checked_setter_ok;
    p->ev_iface = ev.interface_ok;
    p->ev_fw = ev.framework_ok;
    p->ev_mtu = ev.ifnet_mtu;
    p->ev_maxtu = ev.max_transfer_unit;
    p->ret = ret;
    return ret;
}

/* =========================================================================
 * S1 - prepare request gates: invalid shapes, busy discipline, used-claim
 *      discipline, and the fault lockout. Gates pre-touch nothing.
 * ========================================================================= */
void m1_prepare_request_gates() {
    scenario = "mtu prepare request gates";
    Lab L;
    cold_normal();
    uint64_t rev = 0;
    const unsigned st0 = fake_total_sets();
    { /* unbound unit: nothing to pin - stale, never invalid-by-accident */
        Claim cl;
        Ticket tk;
        Req q = make_req(9000, 1500, 0);
        q.expected_revision = 1;
        CHECK(L.caps.prepareColdMtu(q, tk, cl) == PR::stale, "an unbound unit cannot be prepared");
    }
    REQUIRE(bind_cold(L.caps, 9000, 1, rev), "bound G1");
    CHECK_U64(fake_total_sets(), st0 + 1u, "the base bind itself wrote exactly the canonical assist word");
    {
        Claim cl;
        Ticket tk;
        Req q = make_req(9000, 1500, 1);
        q.expected_revision = rev;
        q.ifnet = nullptr;
        CHECK(L.caps.prepareColdMtu(q, tk, cl) == PR::invalid, "null ifnet");
        q = make_req(9000, 1500, 1);
        q.expected_revision = rev;
        q.epoch = 0;
        CHECK(L.caps.prepareColdMtu(q, tk, cl) == PR::invalid, "zero epoch");
        q = make_req(9000, 1500, 1);
        q.mtu = 0;
        q.expected_revision = rev;
        CHECK(L.caps.prepareColdMtu(q, tk, cl) == PR::invalid, "zero target");
        q = make_req(9000, 1500, 1);
        q.expected_revision = 0;
        CHECK(L.caps.prepareColdMtu(q, tk, cl) == PR::invalid, "zero expected revision");
        q = make_req(9000, 1500, 1);
        q.expected_mtu = 0;
        q.expected_revision = rev;
        CHECK(L.caps.prepareColdMtu(q, tk, cl) == PR::invalid, "zero expected MTU");
        q = make_req(9000, 1500, 1, /*retired=*/false);
        q.expected_revision = rev;
        CHECK(L.caps.prepareColdMtu(q, tk, cl) == PR::invalid, "a live engine may never race the MTU transition");
        q = make_req(9000, 1279, 1);
        q.expected_revision = rev;
        CHECK(L.caps.prepareColdMtu(q, tk, cl) == PR::invalid, "1279 is below floor");
        q = make_req(9000, 9001, 1);
        q.expected_revision = rev;
        CHECK(L.caps.prepareColdMtu(q, tk, cl) == PR::invalid, "9001 is above ceiling");
        q = make_req(9000, 1500, 0, true, /*want_owned=*/true);
        q.expected_revision = rev;
        CHECK(L.caps.prepareColdMtu(q, tk, cl) == PR::invalid, "an active target requires a nonzero G");
        CHECK_U64(fake_total_sets(), st0 + 1u, "request gates wrote nothing");
    }
    { /* busy discipline: one exclusive coordinator at a time */
        Claim keep, other;
        Ticket tk;
        Req q = make_req(9000, 1500, 1);
        q.expected_revision = rev;
        REQUIRE(L.caps.prepareColdMtu(q, tk, keep) == PR::prepared, "prepared");
        Req q2 = make_req(9000, 1600, 1);
        q2.expected_revision = L.caps.revision();
        CHECK(L.caps.prepareColdMtu(q2, tk, other) == PR::busy, "a second prepare is refused while one is open");
        CHECK(L.caps.abortPreparedMtu(tk), "abort the open transition");
        Req q3 = make_req(9000, 1700, 1);
        q3.expected_revision = L.caps.revision();
        CHECK(L.caps.prepareColdMtu(q3, tk, keep) == PR::busy, "a used claim may never be refilled");
        CHECK_U64(fake_total_sets(), st0 + 1u, "the open/abort cycle itself wrote nothing");
        note_rev(L.caps, "busy discipline");
    }
    {                                     /* fault lockout: once faulted, the coordinator refuses everything.
         * Reviewed v6 c7-s2 recipe: hidden zero (assist missing), the ceiling
         * repair starts, and the scripted TSO6 failure makes the rollback
         * RESTORE an unreadable below-MTU zero: the fault latches. */
        fake_reset();                     /* assists 0, ceilings hidden 0 */
        g_if_a.tso_set6_fail_calls = {1}; /* the second repair write fails */
        Cap f;
        REQUIRE(f.init(), "fault-unit init");
        CHECK(!f.ensureBaseOnce(fake_ifnet_a(), EPOCH, 0), "the scripted ceiling failure fails the base");
        CHECK(f.faulted(), "a changed zero whose restore is impossible faults");
        Claim cl;
        Ticket tk;
        Req q = make_req(9000, 1500, 0);
        q.expected_revision = 1;
        CHECK(f.prepareColdMtu(q, tk, cl) == PR::faulted, "a faulted unit refuses preparation");
        f.finish();
    }
}

/* =========================================================================
 * S2 - MTU boundaries and the saved-MTU binding: default 9000 at G0, a
 *      non-default saved MTU, refusal to rebind, 1280/9000 edges, and the
 *      read-only renewal that NEVER repeats a repair.
 * ========================================================================= */
void m2_boundaries_and_saved_binding() {
    scenario = "mtu boundary and saved binding";
    { /* default MTU at G0 (the G0 default case) */
        Lab L;
        cold_normal();
        uint64_t rev = 0;
        REQUIRE(bind_cold(L.caps, 9000, 0, rev), "default G0 bind");
        CHECK_U64(L.caps.committedMtu(), 9000u, "default MTU 9000 binds");
        CHECK(L.caps.verifyCommittedMtu(fake_ifnet_a(), EPOCH, 0, 9000, rev, false),
              "the default binding verifies at its own revision");
    }
    { /* the real cold G0 publication, OVERRIDE direction: the DEFAULT 9000
         * binding transitions to a non-default 1400 through a checked commit -
         * one definitive publish, BOTH exact readbacks, same-G0 verification,
         * read-only renewal. */
        Lab L;
        cold_normal();
        uint64_t rev = 0;
        REQUIRE(bind_cold(L.caps, 9000, 0, rev), "default 9000 bound at G0");
        CHECK_U64(g_if_a.max_tu, 9000u, "the model seeded the readback with the actual old MTU");
        Claim cl;
        Ticket tk;
        Req q = make_req(9000, 1400, 0);
        q.expected_revision = rev;
        REQUIRE(L.caps.prepareColdMtu(q, tk, cl) == PR::prepared, "9000->1400 prepared at G0");
        REQUIRE(L.caps.capturePreparedMtu(tk) == PC::captured, "cold ready at G0 (old 9000 still in BSD)");
        CHECK_U64(g_if_a.n_mtu_set, 0u, "readiness published nothing");
        const unsigned st = fake_total_sets();
        PubCtl pub{PUB_HONEST, 0};
        CHECK(L.caps.commitPreparedMtu(cl, publish_cb, &pub) == PM::committed,
              "the honest checked commit publishes the 1400 override at G0");
        CHECK_U64(pub.calls, 1u, "exactly one callback");
        CHECK_U64(g_if_a.n_mtu_set, 1u, "exactly ONE definitive publication");
        CHECK_U64(g_if_a.mtu, 1400u, "the interface MTU published");
        CHECK_U64(g_if_a.max_tu, 1400u, "BOTH exact readbacks land together");
        CHECK_U64(L.caps.committedMtu(), 1400u, "the override is the binding");
        CHECK(L.caps.verifyCommittedMtu(fake_ifnet_a(), EPOCH, 0, 1400, L.caps.revision(), false),
              "the committed MTU verifies at the same G0 binding");
        CHECK_U64(fake_total_sets(), st, "the G0 override commit wrote ZERO capability KPIs");
        CHECK(L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 0, 1400), "renewal at G0 succeeds on the published 1400");
        CHECK_U64(fake_total_sets(), st, "no repeated repair: the renewal is read-only");
        CHECK(!L.caps.lroOwned(), "a cold G0 commit owns nothing");
        note_rev(L.caps, "cold G0 override");
    }
    { /* saved non-default MTU at G0 */
        Lab L;
        cold_normal();
        g_if_a.mtu = 1400;
        g_if_a.max_tu = 1400; /* the framework readback model stays
                                    * consistent with the actual old MTU */
        uint64_t rev = 0;
        REQUIRE(bind_cold(L.caps, 1400, 0, rev), "saved MTU 1400 binds");
        CHECK_U64(L.caps.committedMtu(), 1400u, "the saved MTU is the binding");
        CHECK(L.caps.verifyCommittedMtu(fake_ifnet_a(), EPOCH, 0, 1400, rev, false), "saved MTU verifies");
        const unsigned rd0 = fake_all_gets(g_if_a) + fake_all_gets(g_if_b);
        const unsigned st0 = fake_total_sets();
        CHECK(!L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 0, 9000),
              "a wrong expected MTU is refused before any observation");
        CHECK_U64(fake_all_gets(g_if_a) + fake_all_gets(g_if_b), rd0,
                  "the wrong-expectation refusal performed no BSD reads");
        CHECK_U64(fake_total_sets(), st0, "and no writes");
        CHECK_U64(L.caps.committedMtu(), 1400u, "the binding survives the refusal");
        /* exact recovery WITHOUT any repair: invalidate by external drift,
         * restore the words, and the renewal must be pure read-only */
        g_if_a.enabled |= CAPLRO;
        CHECK(!L.caps.verifyCold(fake_ifnet_a(), EPOCH, 0), "drift caught");
        g_if_a.enabled &= ~CAPLRO;
        const unsigned st1 = fake_total_sets();
        CHECK(L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 0, 1400), "exact renewal restores the saved binding");
        CHECK_U64(fake_total_sets(), st1, "recovery NEVER repeats the ceiling/base repair: zero setters");
        CHECK_U64(g_if_a.n_caps_s + g_if_a.n_caps_e, 0u, "no capability setters ran after the initial bind");
        /* boundaries from the saved binding */
        Claim cl;
        Ticket tk;
        Req q = make_req(1400, 1279, 0);
        q.expected_revision = L.caps.revision();
        CHECK(L.caps.prepareColdMtu(q, tk, cl) == PR::invalid, "1279 refused");
        q = make_req(1400, 1280, 0);
        q.expected_revision = L.caps.revision();
        CHECK(L.caps.prepareColdMtu(q, tk, cl) == PR::prepared, "1280 is the legal floor edge");
        CHECK(L.caps.abortPreparedMtu(tk), "abort the edge");
        q = make_req(1400, 9000, 0);
        q.expected_revision = L.caps.revision();
        CHECK(L.caps.prepareColdMtu(q, tk, cl) == PR::busy, "the claim spent by the floor edge may never be refilled, "
                                                            "not even after its transition aborted cleanly");
        Claim cl2;
        Ticket tk2;
        q = make_req(1400, 9000, 0);
        q.expected_revision = L.caps.revision();
        CHECK(L.caps.prepareColdMtu(q, tk2, cl2) == PR::prepared,
              "a FRESH claim prepares the 9000 ceiling edge from a saved MTU");
        CHECK(L.caps.abortPreparedMtu(tk2), "abort the ceiling edge");
        CHECK_U64(g_if_a.n_mtu_set, 0u, "the boundaries cycle published nothing");
        note_rev(L.caps, "saved binding edges");
    }
    { /* the real cold G0 publication: a saved non-default starting MTU
         * transitioned by an honest checked commit AT G0 - one definitive
         * BSD publish, BOTH exact readbacks, verification at the same G0,
         * and a renewal that must never repeat the initial repair. */
        Lab L;
        cold_normal();
        g_if_a.mtu = 1400;
        g_if_a.max_tu = 1400; /* the model seeds the framework
                                        * readback WITH the actual old MTU */
        uint64_t rev = 0;
        REQUIRE(bind_cold(L.caps, 1400, 0, rev), "saved 1400 bound at G0");
        Claim cl;
        Ticket tk;
        Req q = make_req(1400, 9000, 0);
        q.expected_revision = rev;
        REQUIRE(L.caps.prepareColdMtu(q, tk, cl) == PR::prepared, "ceiling edge at G0 prepared");
        REQUIRE(L.caps.capturePreparedMtu(tk) == PC::captured, "cold ready at G0 (old 1400 still in BSD)");
        CHECK_U64(g_if_a.n_mtu_set, 0u, "readiness published nothing");
        CHECK_U64(g_if_a.max_tu, 1400u, "the old readback pair still shows 1400");
        const unsigned st = fake_total_sets();
        PubCtl pub{PUB_HONEST, 0};
        CHECK(L.caps.commitPreparedMtu(cl, publish_cb, &pub) == PM::committed,
              "the honest checked commit publishes at G0");
        CHECK_U64(pub.calls, 1u, "exactly one callback");
        CHECK_U64(g_if_a.n_mtu_set, 1u, "exactly ONE definitive publication");
        CHECK_U64(g_if_a.mtu, 9000u, "the interface MTU published");
        CHECK_U64(g_if_a.max_tu, 9000u, "BOTH exact readbacks land together at G0");
        CHECK_U64(L.caps.committedMtu(), 9000u, "adoption replaced the saved MTU");
        CHECK(L.caps.verifyCommittedMtu(fake_ifnet_a(), EPOCH, 0, 9000, L.caps.revision(), false),
              "the committed MTU verifies at the same G0 binding");
        CHECK(L.caps.verifyCommittedMtu(fake_ifnet_a(), EPOCH, 0, 9000, rev + 1u, false),
              "prepare advanced the revision by exactly one; adoption adds none");
        CHECK(!L.caps.verifyCommittedMtu(fake_ifnet_a(), EPOCH, 0, 9000, rev, false),
              "never at the pre-prepare revision");
        CHECK_U64(fake_total_sets(), st, "the G0 commit wrote ZERO capability KPIs");
        CHECK(L.caps.verifyCold(fake_ifnet_a(), EPOCH, 0), "cold certifies at the published 9000");
        CHECK(L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 0, 9000), "renewal at G0 succeeds on the published state");
        CHECK_U64(fake_total_sets(), st, "no repeated repair: the renewal is read-only");
        CHECK(!L.caps.lroOwned(), "a cold G0 commit owns nothing");
        note_rev(L.caps, "cold G0 publish");
    }
}

/* =========================================================================
 * S3 - stale gates: wrong binding identity, wrong revision, wrong expected
 *      MTU, active freshness rules. All refused BEFORE any observation.
 * ========================================================================= */
void m3_stale_gates() {
    scenario = "mtu stale gates";
    Lab L;
    uint64_t rev = 0;
    REQUIRE(bind_cold(L.caps, 9000, 1, rev), "bound G1");
    const unsigned rd0 = fake_all_gets(g_if_a) + fake_all_gets(g_if_b);
    const unsigned st0 = fake_total_sets();
    Claim cl;
    Ticket tk;
    {
        Req q = make_req(9000, 1500, 1);
        q.expected_revision = rev + 7;
        CHECK(L.caps.prepareColdMtu(q, tk, cl) == PR::stale, "a future expected revision is stale");
        q = make_req(9000, 1500, 1);
        q.expected_revision = rev;
        q.epoch = EPOCH + 1;
        CHECK(L.caps.prepareColdMtu(q, tk, cl) == PR::stale, "epoch must match");
        q = make_req(9000, 1500, 1);
        q.expected_revision = rev;
        q.generation = 2;
        CHECK(L.caps.prepareColdMtu(q, tk, cl) == PR::stale, "generation must match");
        q = make_req(9000, 1500, 1);
        q.expected_revision = rev;
        q.ifnet = fake_ifnet_b();
        CHECK(L.caps.prepareColdMtu(q, tk, cl) == PR::stale, "the secondary interface is a different binding");
        q = make_req(8999, 1500, 1);
        q.expected_revision = rev;
        CHECK(L.caps.prepareColdMtu(q, tk, cl) == PR::stale, "expected MTU must equal the committed MTU exactly");
        /* active-freshness gates (S8 owns the burning itself) */
        q = make_req(9000, 1500, 1, true, true, /*fresh=*/false);
        q.expected_revision = rev;
        CHECK(L.caps.prepareColdMtu(q, tk, cl) == PR::stale, "an active target requires fresh_generation");
        CHECK(!L.caps.lroOwned(), "stale gates own nothing");
        CHECK_U64(fake_all_gets(g_if_a) + fake_all_gets(g_if_b), rd0, "the stale gates performed ZERO BSD reads");
        CHECK_U64(fake_total_sets(), st0, "and ZERO KPI writes");
    }
    /* revision movement makes an old expected_revision stale */
    CHECK(L.caps.grantLro(fake_ifnet_a(), EPOCH, 1), "advance revision (grant)");
    CHECK(L.caps.withdrawLro(fake_ifnet_a(), EPOCH, 1), "and retire it");
    {
        Req q = make_req(9000, 1500, 1);
        q.expected_revision = rev;
        CHECK(L.caps.prepareColdMtu(q, tk, cl) == PR::stale, "the pre-grant revision is stale after real changes");
        q = make_req(9000, 1500, 1);
        q.expected_revision = L.caps.revision();
        CHECK(L.caps.prepareColdMtu(q, tk, cl) == PR::prepared, "the fresh revision prepares again");
        CHECK(L.caps.abortPreparedMtu(tk), "cleanup");
    }
    CHECK_U64(g_if_a.n_mtu_set, 0u, "the MTU world saw nothing");
    note_rev(L.caps, "stale gates");
}

/* =========================================================================
 * S4 - identical MTU is verified, never rewritten: verify_required, and the
 *      verification is bound to the EXACT expected revision.
 * ========================================================================= */
void m4_same_mtu_verify_required() {
    scenario = "same mtu verify required";
    Lab L;
    uint64_t rev = 0;
    REQUIRE(bind_cold(L.caps, 9000, 1, rev), "bound G1");
    const unsigned st0 = fake_total_sets();
    /* retain a PRIOR valid sample BEFORE any refusal (Astra): the
     * pre-observation refusals below must not disturb it. */
    const Cap::Sample prior = L.caps.sample(fake_ifnet_a(), EPOCH, 1);
    REQUIRE(prior.valid, "prior cold evidence sampled before refusals");
    Claim cl;
    Ticket tk;
    {
        Req q = make_req(9000, 9000, 1);
        q.expected_revision = rev;
        CHECK(L.caps.prepareColdMtu(q, tk, cl) == PR::verify_required,
              "an identical MTU never rewrites: verification is required");
        CHECK_U64(fake_total_sets(), st0, "verify_required wrote nothing");
    }
    CHECK(L.caps.verifyCommittedMtu(fake_ifnet_a(), EPOCH, 1, 9000, L.caps.revision(), false),
          "the identical committed MTU verifies at its exact revision");
    CHECK(!L.caps.verifyCommittedMtu(fake_ifnet_a(), EPOCH, 1, 9000, L.caps.revision() + 1, false),
          "verification is bound to the expected revision");
    CHECK(!L.caps.verifyCommittedMtu(fake_ifnet_a(), EPOCH, 1, 9000, L.caps.revision(), true),
          "want_active must match the real ownership");
    CHECK(!L.caps.verifyCommittedMtu(fake_ifnet_b(), EPOCH, 1, 9000, L.caps.revision(), false),
          "the wrong ifnet verifies nothing");
    CHECK(L.caps.verifyCold(fake_ifnet_a(), EPOCH, 1),
          "pre-observation refusals invalidate nothing (base still certifies)");
    CHECK(L.caps.sample(fake_ifnet_a(), EPOCH, 1).valid, "and saved samples keep passing");
    CHECK(L.caps.current(fake_ifnet_a(), prior, false),
          "the PRIOR sample still certifies through current() after every "
          "pre-observation refusal (they never reached the interface)");
    CHECK_U64(fake_total_sets(), st0, "verification performs no writes");
}

/* =========================================================================
 * S5 - the cold cycle with strict old-BSD readiness: prepare and capture
 *      prove the OLD actual MTU while BSD still shows it; abort keeps it.
 * ========================================================================= */
void m5_cold_cycle_old_bsd_readiness() {
    scenario = "cold cycle old bsd readiness";
    Lab L;
    uint64_t rev = 0;
    REQUIRE(bind_cold(L.caps, 9000, 1, rev), "bound G1");
    const unsigned st0 = fake_total_sets();
    Claim cl;
    Ticket tk;
    Req q = make_req(9000, 1500, 1);
    q.expected_revision = rev;
    REQUIRE(L.caps.prepareColdMtu(q, tk, cl) == PR::prepared, "prepared");
    CHECK_U64(tk.token, 1u, "the first token is issued");
    CHECK_U64(tk.revision, L.caps.revision(), "ticket pins the fresh revision");
    CHECK_U64(tk.epoch, EPOCH, "ticket pins the epoch");
    CHECK_U64(tk.generation, 1u, "ticket pins the generation");
    CHECK_U64(tk.from_mtu, 9000u, "ticket pins the FROM MTU");
    CHECK_U64(tk.target_mtu, 1500u, "ticket pins the TARGET MTU");
    CHECK_U64(g_if_a.mtu, 9000u, "preparation left BSD at the OLD MTU");
    CHECK_U64(g_if_a.n_mtu_set, 0u, "preparation published nothing");
    REQUIRE(L.caps.capturePreparedMtu(tk) == PC::captured, "cold capture ready");
    CHECK_U64(g_if_a.mtu, 9000u, "fallible readiness keeps the OLD actual MTU");
    CHECK_U64(g_if_a.n_mtu_set, 0u, "readiness still published nothing");
    CHECK(L.caps.abortPreparedMtu(tk), "abort the ready transition");
    CHECK_U64(L.caps.committedMtu(), 9000u, "the committed MTU is unchanged");
    CHECK(L.caps.verifyCommittedMtu(fake_ifnet_a(), EPOCH, 1, 9000, L.caps.revision(), false),
          "and the old MTU verifies after the abort");
    CHECK_U64(fake_total_sets(), st0, "the cold MTU cycle touched ZERO capability KPIs");
    /* the coordinator can be re-armed for a fresh attempt */
    q = make_req(9000, 1500, 1);
    q.expected_revision = L.caps.revision();
    Claim cl2;
    Ticket tk2;
    CHECK(L.caps.prepareColdMtu(q, tk2, cl2) == PR::prepared, "a new prepare may follow a clean abort");
    CHECK(L.caps.abortPreparedMtu(tk2), "cleanup");
    note_rev(L.caps, "cold cycle");
}

/* =========================================================================
 * S6 - prepared-ticket tampering (probed in the PREPARED phase): every
 *      pinned field is load-bearing for capture AND abort.
 * ========================================================================= */
void m6_ticket_tampering() {
    scenario = "prepared ticket tampering";
    Lab L;
    uint64_t rev = 0;
    REQUIRE(bind_cold(L.caps, 9000, 1, rev), "bound G1");
    Claim cl;
    Ticket tk;
    Req q = make_req(9000, 1500, 1);
    q.expected_revision = rev;
    REQUIRE(L.caps.prepareColdMtu(q, tk, cl) == PR::prepared, "prepared");
    {
        Ticket bad;
#define TAMPER(field_expr, why)                                                                                        \
    do {                                                                                                               \
        bad = tk;                                                                                                      \
        field_expr;                                                                                                    \
        CHECK(L.caps.capturePreparedMtu(bad) == PC::not_prepared, "tampered ticket refused capture: " why);            \
        CHECK(!L.caps.abortPreparedMtu(bad), "tampered ticket refused abort: " why);                                   \
    } while (0)
        TAMPER(bad.token += 1, "token");
        TAMPER(bad.token = 0, "zero token");
        TAMPER(bad.revision += 1, "revision");
        TAMPER(bad.epoch += 1, "epoch");
        TAMPER(bad.generation += 1, "generation");
        TAMPER(bad.ifnet = fake_ifnet_b(), "ifnet");
        TAMPER(bad.from_mtu += 1, "from MTU");
        TAMPER(bad.from_mtu = 0, "zero from MTU");
        TAMPER(bad.target_mtu += 1, "target MTU");
#undef TAMPER
        CHECK_U64(g_if_a.n_mtu_set, 0u, "no tampered path published anything");
    }
    CHECK(L.caps.capturePreparedMtu(tk) == PC::captured, "the TRUE ticket captures");
    CHECK(L.caps.abortPreparedMtu(tk), "the TRUE ticket aborts from ready");
    CHECK(L.caps.capturePreparedMtu(tk) == PC::not_prepared, "a spent ticket is dead");
    note_rev(L.caps, "tampering");
}

/* =========================================================================
 * S7 - refutation via contradiction, NARROWED per Main/Astra: while any
 *      transition is open, busy_ ALONE precludes sample()/current()/
 *      verify* - so evidence-invalidation is only ever PINNED where no
 *      transition is open (prepare-time refutation, busy already released),
 *      and capture-time refutation is pinned by its result code plus the
 *      abort's own fresh re-proof, never by a busy-confounded sample probe.
 *      S7c keeps the fail-closed abort.
 * ========================================================================= */
void m7_contradiction_invalidation_reproof() {
    scenario = "prepare-time contradiction invalidates observably";
    {
        Lab L;
        uint64_t rev = 0;
        REQUIRE(bind_cold(L.caps, 9000, 1, rev), "bound G1");
        const Cap::Sample pre = L.caps.sample(fake_ifnet_a(), EPOCH, 1);
        REQUIRE(pre.valid, "pre-drift evidence sampled with the slot closed");
        g_if_a.enabled |= CAPLRO; /* external drift */
        Claim cl;
        Ticket tk;
        Req q = make_req(9000, 1500, 1);
        q.expected_revision = rev;
        CHECK(L.caps.prepareColdMtu(q, tk, cl) == PR::not_cold,
              "the fresh cold read refutes the contradiction at prepare");
        CHECK(!L.caps.faulted(), "a refuted prepare is not a fault");
        /* No transition is open now (busy released), so these probes are
         * UNCONFOUNDED evidence-invalidation proofs. current() is a pure
         * check - it invalidates nothing - so consult it FIRST, directly at
         * the not_cold return, BEFORE the reading probes below could have
         * produced the same observation on their own: */
        CHECK(!L.caps.current(fake_ifnet_a(), pre, false),
              "directly at PR::not_cold the pre-drift evidence is already "
              "rejected by the PREPARE's refutation, before any later probe "
              "had a chance to invalidate it");
        CHECK(!L.caps.sample(fake_ifnet_a(), EPOCH, 1).valid,
              "the refuted read INVALIDATED the cached base (slot closed, "
              "busy cannot explain this refusal)");
        CHECK(!L.caps.verifyCold(fake_ifnet_a(), EPOCH, 1), "verifyCold refuses while the base is invalid");
        CHECK(!L.caps.verifyCommittedMtu(fake_ifnet_a(), EPOCH, 1, 9000, L.caps.revision(), false),
              "committed-MTU verification refuses before observation");
        CHECK(!L.caps.current(fake_ifnet_a(), pre, false),
              "an invalid base cannot certify even bookkeeping-valid evidence");
        CHECK(!L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 1), "renewal refuses while the contradiction persists");
        g_if_a.enabled &= ~CAPLRO; /* drift reversed */
        const uint64_t rev_before = L.caps.revision();
        CHECK(L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 1), "the fresh exact observation re-proves the base");
        CHECK(L.caps.revision() > rev_before, "renewal strictly increases the revision");
        const Cap::Sample fresh = L.caps.sample(fake_ifnet_a(), EPOCH, 1);
        CHECK(fresh.valid && L.caps.current(fake_ifnet_a(), fresh, false),
              "fresh evidence certifies after the re-proof");
        CHECK(!L.caps.current(fake_ifnet_a(), pre, false),
              "the pre-drift evidence stays stale (base and revision moved)");
        Req q2 = make_req(9000, 1500, 1);
        q2.expected_revision = L.caps.revision();
        Claim cl2;
        Ticket tk2;
        CHECK(L.caps.prepareColdMtu(q2, tk2, cl2) == PR::prepared, "re-proof lets a fresh prepare succeed");
        CHECK(L.caps.abortPreparedMtu(tk2), "cleanup");
        note_rev(L.caps, "prepare-time invalidation");
    }
    scenario = "capture-time refutation; busy precludes fresh samples";
    {
        Lab L;
        uint64_t rev = 0;
        REQUIRE(bind_cold(L.caps, 9000, 1, rev), "bound G1");
        Claim cl;
        Ticket tk;
        Req q = make_req(9000, 1500, 1);
        q.expected_revision = rev;
        REQUIRE(L.caps.prepareColdMtu(q, tk, cl) == PR::prepared, "prepared");
        CHECK(!L.caps.sample(fake_ifnet_a(), EPOCH, 1).valid,
              "control: with an OPEN transition sample() is precluded anyway "
              "(busy, and prepare pins the evidence through the transition) - "
              "so NO sample()/current() claim is admissible inside the window; "
              "only result codes and post-close state below are");
        g_if_a.enabled |= CAPLRO; /* pre-capture drift */
        CHECK(L.caps.capturePreparedMtu(tk) == PC::not_cold,
              "the contradictory fresh read is refused at capture (the result "
              "code IS the refutation; no busy-confounded probe needed)");
        PubCtl pub{PUB_HONEST, 0};
        CHECK(L.caps.commitPreparedMtu(cl, publish_cb, &pub) == PM::refused,
              "a capture-refuted transition never reaches the callback");
        CHECK_U64(pub.calls, 0u, "the refused path never published");
        g_if_a.enabled &= ~CAPLRO; /* drift reversed */
        CHECK(L.caps.abortPreparedMtu(tk), "after the drift is gone the exact cold abort verifies");
        CHECK(L.caps.verifyCommittedMtu(fake_ifnet_a(), EPOCH, 1, 9000, L.caps.revision(), false),
              "the abort's fresh observation re-proved the base");
        Req q2 = make_req(9000, 1500, 1);
        q2.expected_revision = L.caps.revision();
        Claim cl2;
        Ticket tk2;
        CHECK(L.caps.prepareColdMtu(q2, tk2, cl2) == PR::prepared, "re-proof lets a fresh prepare succeed");
        CHECK(L.caps.abortPreparedMtu(tk2), "cleanup");
        note_rev(L.caps, "capture-time refutation");
    }
    scenario = "persisting contradiction faults at abort";
    {
        Lab L;
        uint64_t rev = 0;
        REQUIRE(bind_cold(L.caps, 9000, 1, rev), "bound G1");
        Claim cl;
        Ticket tk;
        Req q = make_req(9000, 1500, 1);
        q.expected_revision = rev;
        REQUIRE(L.caps.prepareColdMtu(q, tk, cl) == PR::prepared, "prepared");
        g_if_a.enabled |= CAPLRO; /* drift PERSISTS */
        CHECK(L.caps.capturePreparedMtu(tk) == PC::not_cold, "capture refuses");
        CHECK(!L.caps.abortPreparedMtu(tk), "the abort that still reads a contradiction must not succeed");
        CHECK(L.caps.faulted(), "fail closed: an unresolvable contradiction latches the fault");
        CHECK_U64(L.caps.committedMtu(), 9000u, "the committed MTU never moved");
        CHECK_U64(g_if_a.n_mtu_set, 0u, "and nothing was published");
        CHECK_U64(g_if_a.max_tu, 9000u, "the readback pair never moved either");
        CHECK(!L.caps.lroOwned(), "no obligation was taken");
    }
}

/* =========================================================================
 * S8 - active generation discipline: cold prepares never burn G; an active
 *      prepare burns its G BEFORE any side effect; a burned G is NEVER
 *      re-grantable, even after the transition was cleanly aborted.
 * ========================================================================= */
void m8_generation_burning() {
    scenario = "active generation burning";
    { /* cold prepare must NOT burn the generation */
        Lab L;
        uint64_t rev = 0;
        REQUIRE(bind_cold(L.caps, 9000, 1, rev), "bound G1");
        Claim cl;
        Ticket tk;
        REQUIRE(to_ready(L.caps, tk, cl, 1, 9000, 1500), "cold ready");
        CHECK(L.caps.abortPreparedMtu(tk), "abort cold");
        CHECK(L.caps.grantLro(fake_ifnet_a(), EPOCH, 1), "a cold prepare never burned G1: grant still allowed");
        CHECK(L.caps.withdrawLro(fake_ifnet_a(), EPOCH, 1), "retire it");
        note_rev(L.caps, "cold no-burn");
    }
    { /* an active prepare burns G; even a clean abort cannot un-burn it */
        Lab L;
        uint64_t rev = 0;
        REQUIRE(bind_cold(L.caps, 9000, 1, rev), "bound G1");
        Claim cl;
        Ticket tk;
        Req q = make_req(9000, 1500, 1, true, /*want_owned=*/true, true);
        q.expected_revision = rev;
        REQUIRE(L.caps.prepareColdMtu(q, tk, cl) == PR::prepared, "active prepared");
        CHECK(L.caps.abortPreparedMtu(tk), "abort before capture");
        CHECK(!L.caps.grantLro(fake_ifnet_a(), EPOCH, 1),
              "the burned G is never re-grantable, even after a clean abort");
        CHECK_U64(g_if_a.n_set_offload, 1u, "the burn happened with ZERO side effects (bind write only)");
        /* fresh-generation rules on the SAME burned G1. The fresh=false
         * probe is kept but proves NOTHING about the burn in isolation -
         * m3 already covers the not-fresh rule on an UNBURNED G, and this
         * request trips both rules at once. The fresh=true probe directly
         * after it isolates the burn itself. */
        Claim c2;
        Ticket t2;
        q = make_req(9000, 1600, 1, true, true, /*fresh=*/false);
        q.expected_revision = L.caps.revision();
        CHECK(L.caps.prepareColdMtu(q, t2, c2) == PR::stale,
              "active targets need fresh_generation (kept as-is; NOT an "
              "isolated burn claim - the not-fresh rule alone also refuses)");
        q = make_req(9000, 1600, 1, true, true, /*fresh=*/true);
        q.expected_revision = L.caps.revision();
        CHECK(L.caps.prepareColdMtu(q, t2, c2) == PR::stale,
              "ISOLATED burn proof: a fully fresh-generation active request "
              "on the burned G1 is still stale - the burn alone excludes it");
        q = make_req(9000, 1600, 2, true, true, true);
        q.expected_revision = L.caps.revision();
        CHECK(L.caps.prepareColdMtu(q, t2, c2) == PR::stale, "the generation must equal the bound generation");
        note_rev(L.caps, "burn");
    }
    { /* a COMMITTED active transition burns G and owns LRO through it */
        Lab L;
        uint64_t rev = 0;
        REQUIRE(bind_cold(L.caps, 9000, 1, rev), "bound G1");
        Claim cl;
        Ticket tk;
        REQUIRE(to_ready(L.caps, tk, cl, 1, 9000, 1500, /*want_owned=*/true, true), "active ready (LRO granted)");
        CHECK(L.caps.lroOwned(), "the grant took the LRO obligation");
        PubCtl pub{PUB_HONEST, 0};
        REQUIRE(L.caps.commitPreparedMtu(cl, publish_cb, &pub) == PM::committed, "committed active");
        CHECK(L.caps.lroOwned(), "the obligation survives the commit");
        CHECK(L.caps.verifyCommittedMtu(fake_ifnet_a(), EPOCH, 1, 1500, L.caps.revision(), true),
              "verification uses want_active for the owned state");
        Claim c2;
        Ticket t2;
        Req q = make_req(1500, 9000, 1, true, true, true);
        q.expected_revision = L.caps.revision();
        CHECK(L.caps.prepareColdMtu(q, t2, c2) == PR::lro_owned, "an LRO-owned unit refuses any new MTU preparation");
        CHECK(L.caps.withdrawLro(fake_ifnet_a(), EPOCH, 1), "the obligation withdraws at the committed MTU");
        CHECK(L.caps.verifyCold(fake_ifnet_a(), EPOCH, 1), "cold again at MTU 1500");
        Claim c3;
        Ticket t3;
        Req q3 = make_req(1500, 9000, 1, true, true, true);
        q3.expected_revision = L.caps.revision();
        CHECK(L.caps.prepareColdMtu(q3, t3, c3) == PR::stale, "after withdrawal G1 stays burned: no second active use");
        note_rev(L.caps, "active commit");
    }
}

/* =========================================================================
 * S9 - claim abandoned BEFORE capture: no stale success, no late commit;
 *      the abort_only path still verifies the untouched old state.
 * ========================================================================= */
void m9_abandon_before_capture() {
    scenario = "abandon before capture";
    Lab L;
    uint64_t rev = 0;
    REQUIRE(bind_cold(L.caps, 9000, 1, rev), "bound G1");
    alignas(Claim) unsigned char mem[sizeof(Claim)];
    Claim *claim = new (mem) Claim();
    Ticket tk;
    Req q = make_req(9000, 1500, 1, true, /*want_owned=*/true, true);
    q.expected_revision = rev;
    REQUIRE(L.caps.prepareColdMtu(q, tk, *claim) == PR::prepared, "active prepared");
    claim->~Claim(); /* final authority abandoned */
    CHECK(L.caps.capturePreparedMtu(tk) == PC::not_prepared, "capture after abandonment returns no success");
    CHECK(!L.caps.lroOwned(), "no mutation ran, so nothing is owned");
    CHECK(!L.caps.faulted(), "clean abandonment never faults");
    {
        Claim stranger;
        PubCtl pub{PUB_HONEST, 0};
        CHECK(L.caps.commitPreparedMtu(stranger, publish_cb, &pub) == PM::refused,
              "a stranger claim cannot publish an abandoned transition");
        CHECK_U64(pub.calls, 0u, "the refused path never reached the callback");
    }
    CHECK_U64(g_if_a.n_mtu_set, 0u, "nothing was published");
    CHECK(L.caps.abortPreparedMtu(tk), "the abort obligation survives abandonment and verifies old state");
    CHECK(L.caps.verifyCommittedMtu(fake_ifnet_a(), EPOCH, 1, 9000, L.caps.revision(), false),
          "old committed MTU still verifies");
    CHECK_U64(g_if_a.mtu, 9000u, "BSD was never touched");
    note_rev(L.caps, "abandon before capture");
}

/* =========================================================================
 * S10 - claim abandoned DURING the active grant (inside the explicit
 *       supported correction): the grant completed but no success may be
 *       claimed; the exact worker cleanup must remove LRO and restore the
 *       cold words precisely. The hook is a TEST rendezvous seam.
 * ========================================================================= */
void m10_abandon_during_grant() {
    scenario = "abandon during grant cleanup";
    Lab L;
    uint64_t rev = 0;
    REQUIRE(bind_cold(L.caps, 9000, 1, rev), "bound G1");
    g_if_a.supported = CAPBASE | 0x200; /* valid retained extras force */
    g_if_a.enabled = CAPBASE | 0x200;   /* an explicit caps_s mid-grant */
    alignas(Claim) unsigned char mem[sizeof(Claim)];
    Claim *claim = new (mem) Claim();
    Ticket tk;
    Req q = make_req(9000, 1500, 1, true, /*want_owned=*/true, true);
    q.expected_revision = L.caps.revision();
    REQUIRE(L.caps.prepareColdMtu(q, tk, *claim) == PR::prepared, "active prepared");
    bool abandoned_now = false; /* one-shot rendezvous guard */
    g_if_a.on_caps_s_entry = [claim, &abandoned_now] {
        if (abandoned_now) return; /* NEVER reassign this slot  */
        abandoned_now = true;      /* while the callable is     */
        claim->~Claim();           /* LIVE: destroying it from  */
    }; /* inside its own call is UB */
    CHECK(L.caps.capturePreparedMtu(tk) == PC::not_active,
          "authority died during the grant: no success, no stale success");
    g_if_a.on_caps_s_entry = nullptr; /* the FIXTURE clears the slot only   */
                                      /* after the observed call returned   */
    CHECK(abandoned_now, "the rendezvous did fire inside the supported correction write");
    CHECK((g_if_a.assists & LRO) == LRO && (g_if_a.enabled & CAPLRO) == CAPLRO,
          "the grant itself DID happen in BSD (the abandon raced it)");
    CHECK(L.caps.lroOwned(), "the granted obligation is retained for exact cleanup");
    CHECK(!L.caps.faulted(), "a clean mid-grant abandon must not fault");
    /* No sample()/current() probe here: with the transition open through
     * cleanup, every fresh-read refusal is precluded anyway (busy), so the
     * claim below is carried by the RESULT CODES and the post-abort state. */
    {
        Claim stranger;
        PubCtl pub{PUB_HONEST, 0};
        CHECK(L.caps.commitPreparedMtu(stranger, publish_cb, &pub) == PM::refused,
              "a late commit cannot publish after abandonment");
        CHECK_U64(pub.calls, 0u, "the callback was never reached");
    }
    CHECK_U64(g_if_a.n_mtu_set, 0u, "no MTU was ever published");
    CHECK(L.caps.abortPreparedMtu(tk), "the worker's exact cleanup completes: withdraw + precise restore");
    CHECK(!L.caps.lroOwned(), "the LRO obligation is retired");
    CHECK((g_if_a.assists & LRO) == 0 && (g_if_a.enabled & CAPLRO) == 0, "LRO removed from both words");
    CHECK_U64(g_if_a.assists, FAM, "the assist word is exactly FAM again");
    CHECK_U64(g_if_a.supported, CAPBASE | 0x200, "the retained extras are exactly the pre-attempt supported word");
    CHECK_U64(g_if_a.enabled, CAPBASE | 0x200, "and exactly the pre-attempt enabled word");
    CHECK(L.caps.verifyCold(fake_ifnet_a(), EPOCH, 1), "cleanup's fresh read certifies full cold again");
    note_rev(L.caps, "abandon during grant");
}

/* =========================================================================
 * S11 - capture grant FAILURE paths, with the EXACT ordered mutating trace
 *       pinned (Main): the grant writes set_offload(FAM|RX|LRO) first - the
 *       scripted kernel rebuilds BOTH capability words from that request and
 *       strips the retained 0x200 extra - so the coordinator's supported
 *       correction caps_s(…,0x200) is the scripted failure; the FORWARD
 *       enabled write is then SKIPPED, and the rollback's own set_offload
 *       rebuilds the words again, forcing exactly ONE enabled restore that
 *       puts 0x200 back. Proven failure returns not_active + abort_only
 *       (never a fault, never owned); the uncertain flavour faults and
 *       RETAINS the LRO obligation (never unread, never silently dropped).
 * ========================================================================= */
void m11_capture_grant_failure() {
    scenario = "capture grant proven failure";
    {
        Lab L;
        uint64_t rev = 0;
        REQUIRE(bind_cold(L.caps, 9000, 1, rev), "bound G1");
        g_if_a.supported = CAPBASE | 0x200; /* force explicit corrections */
        g_if_a.enabled = CAPBASE | 0x200;
        g_if_a.caps_s_fail_calls = {int(g_if_a.n_caps_s) + 1};
        const unsigned tr = (unsigned)g_if_a.calls.size();
        Claim cl;
        Ticket tk;
        Req q = make_req(9000, 1500, 1, true, /*want_owned=*/true, true);
        q.expected_revision = L.caps.revision();
        REQUIRE(L.caps.prepareColdMtu(q, tk, cl) == PR::prepared, "active prepared");
        CHECK(L.caps.capturePreparedMtu(tk) == PC::not_active, "the failed grant returns not_active");
        CHECK(mut_trace_is(tr,
                           {
                               mut_w("set_offload:", FAM | IFNET_RX_CSUM | LRO),
                               mut_wm("caps_s:", CAPBASE | 0x200u | CAPLRO, 0x200u),
                               mut_w("set_offload:", FAM | IFNET_RX_CSUM),
                               mut_wm("caps_s:", CAPBASE | 0x200u, 0x200u),
                               mut_wm("caps_e:", CAPBASE | 0x200u, 0x200u),
                           }),
              "exact ordered mutating trace: grant offload; failed supported "
              "correction; NO forward enabled write (skipped); rollback "
              "offload REBUILDS both words to CAPBASE (LRO already gone), so "
              "the restore corrections carry XOR mask 0x200 only - and the "
              "enabled one is the ONE write restoring 0x200");
        CHECK_U64(g_if_a.n_caps_s, 2u, "the correction plus one rollback restore");
        CHECK_U64(g_if_a.n_caps_e, 1u, "exactly the ONE rollback enabled restore");
        CHECK(!L.caps.lroOwned(), "a proven-clean failed grant owns nothing");
        CHECK(!L.caps.faulted(), "a proven rollback must not fault");
        CHECK_U64(g_if_a.assists, FAM, "the assist word rolled back exactly");
        CHECK_U64(g_if_a.supported, CAPBASE | 0x200u, "the supported word came back EXACTLY, retained 0x200 and all");
        CHECK_U64(g_if_a.enabled, CAPBASE | 0x200u, "the enabled word came back EXACTLY (all restored state)");
        CHECK_U64(g_if_a.mtu, 9000u, "the MTU world was untouched");
        CHECK_U64(g_if_a.n_mtu_set, 0u, "nothing published");
        {
            PubCtl pub{PUB_HONEST, 0};
            CHECK(L.caps.commitPreparedMtu(cl, publish_cb, &pub) == PM::refused,
                  "the ORIGINAL live claim has no publish authority in the "
                  "abort_only phase (its grant failed and rolled back)");
            Claim c2;
            CHECK(L.caps.commitPreparedMtu(c2, publish_cb, &pub) == PM::refused,
                  "a default claim cannot publish either");
            CHECK_U64(pub.calls, 0u, "no callback on either refused path");
        }
        CHECK(L.caps.abortPreparedMtu(tk), "the cold abort verifies the restored state");
        CHECK(mut_trace_is(tr,
                           {
                               mut_w("set_offload:", FAM | IFNET_RX_CSUM | LRO),
                               mut_wm("caps_s:", CAPBASE | 0x200u | CAPLRO, 0x200u),
                               mut_w("set_offload:", FAM | IFNET_RX_CSUM),
                               mut_wm("caps_s:", CAPBASE | 0x200u, 0x200u),
                               mut_wm("caps_e:", CAPBASE | 0x200u, 0x200u),
                           }),
              "the cold abort of a rolled-back grant mutated NOTHING further");
        CHECK(L.caps.verifyCold(fake_ifnet_a(), EPOCH, 1), "cold again");
        note_rev(L.caps, "grant failure");
    }
    scenario = "capture grant uncertain fault retains LRO";
    {
        Lab L;
        uint64_t rev = 0;
        REQUIRE(bind_cold(L.caps, 9000, 1, rev), "bound G1");
        g_if_a.supported = CAPBASE | 0x200;
        g_if_a.enabled = CAPBASE | 0x200;
        g_if_a.caps_s_fail_calls = {int(g_if_a.n_caps_s) + 1};
        /* the grant's own assist write must SUCCEED; the rollback's assist
         * restore fails -> the restore is UNCERTAIN */
        g_if_a.offload_fail_calls = {int(g_if_a.n_set_offload) + 2};
        const unsigned tr = (unsigned)g_if_a.calls.size();
        Claim cl;
        Ticket tk;
        Req q = make_req(9000, 1500, 1, true, /*want_owned=*/true, true);
        q.expected_revision = L.caps.revision();
        REQUIRE(L.caps.prepareColdMtu(q, tk, cl) == PR::prepared, "active prepared");
        CHECK(L.caps.capturePreparedMtu(tk) == PC::faulted, "an uncertain rollback faults the capture");
        CHECK(mut_trace_is(tr,
                           {
                               mut_w("set_offload:", FAM | IFNET_RX_CSUM | LRO),
                               mut_wm("caps_s:", CAPBASE | 0x200u | CAPLRO, 0x200u),
                               mut_w("set_offload:", FAM | IFNET_RX_CSUM),
                               mut_wm("caps_s:", CAPBASE | 0x200u, CAPLRO | 0x200u),
                               mut_wm("caps_e:", CAPBASE | 0x200u, CAPLRO | 0x200u),
                           }),
              "the uncertain rollback still ran the exact correction/restore "
              "requests (its set_offload ATTEMPT is recorded at entry)");
        CHECK(L.caps.faulted(), "the fault latches");
        CHECK(L.caps.lroOwned(), "the LRO obligation is RETAINED: a fault never silently drops it");
        CHECK_U64(g_if_a.assists, FAM | LRO, "and the LRO assists physically remain: cleanup is impossible");
        CHECK_U64(g_if_a.supported, CAPBASE | 0x200u, "the rollback DID put both capability words back exactly");
        CHECK_U64(g_if_a.enabled, CAPBASE | 0x200u, "only the assist restore stayed uncertain");
        CHECK_U64(g_if_a.n_mtu_set, 0u, "nothing was ever published");
        Claim c2;
        Ticket t2;
        Req q2 = make_req(9000, 1600, 1, true, true, true);
        q2.expected_revision = L.caps.revision();
        CHECK(L.caps.prepareColdMtu(q2, t2, c2) == PR::faulted, "the faulted unit refuses any further preparation");
    }
}

/* =========================================================================
 * S12 - setter authority and slot discipline. Authority is UNIT-SCOPED and
 *       THREAD-BOUND: only the original claim, on its own unit, on its owner
 *       thread, exactly once. Both units here are READY on the SAME scripted
 *       interface (identical visible identity), so every refusal proves
 *       claim ownership, not an identity accident; every scenario disposes
 *       its slot before finish (no unfinished slots). The nested exclusion
 *       runs in the commit's pre-write reproof window - NEVER inside the
 *       forbidden publication callback, and is HARD-GUARDED to run before
 *       the first publication callback began. Control gates are time-bounded
 *       with a diagnostic + _Exit(2) timeout; join() itself is not bounded
 *       in-process - the runner's 15-second whole-executable watchdog is the
 *       backstop. Routing a claim to a foreign thread is itself a violation
 *       of the integration contract (ONE coordinator per live ifnet, worker
 *       routing externally bound); this probe exercises the defensive gate,
 *       and NO cross-coordinator ticket-intrusion scenario is tested.
 * ========================================================================= */
void m12_commit_authority_gates() {
    scenario = "commit authority gates";
    {
        Lab L1;
        Lab L2;        /* both bound to the SAME   */
        cold_normal(); /* scripted interface       */
        uint64_t rev1 = 0, rev2 = 0;
        REQUIRE(bind_cold(L1.caps, 9000, 1, rev1), "L1 bound G1");
        REQUIRE(bind_cold(L2.caps, 9000, 1, rev2), "L2 bound G1: same ifnet, epoch and generation as L1");
        const unsigned st = fake_total_sets();
        Claim mine, theirs, foreign;
        Ticket tk1, tk2;
        REQUIRE(to_ready(L1.caps, tk1, mine, 1, 9000, 1500), "L1 READY");
        REQUIRE(to_ready(L2.caps, tk2, theirs, 1, 9000, 1500), "L2 READY");
        PubCtl pub{PUB_HONEST, 0};
        CHECK(L1.caps.commitPreparedMtu(foreign, publish_cb, &pub) == PM::refused,
              "a default (foreign) claim is refused while the unit is READY");
        CHECK(L2.caps.commitPreparedMtu(mine, publish_cb, &pub) == PM::refused,
              "L1's ready claim has NO authority on L2 even though the "
              "visible identity there is identical");
        CHECK(L1.caps.commitPreparedMtu(theirs, publish_cb, &pub) == PM::refused,
              "mirror: L2's ready claim has no authority on L1 either");
        CHECK_U64(pub.calls, 0u, "no refused path reached the callback");
        CHECK_U64(g_if_a.n_mtu_set, 0u, "nothing published by the refusals");
        CHECK(L2.caps.abortPreparedMtu(tk2), "the foreign unit's ready state disposes cleanly (no unfinished "
                                             "slot when its Lab finishes)");
        CHECK(!L2.caps.lroOwned(), "L2 owns nothing");
        CHECK(L1.caps.commitPreparedMtu(mine, publish_cb, &pub) == PM::committed,
              "positive legitimate continuation: the owner claim still "
              "commits on its own unit after every refusal");
        CHECK_U64(pub.calls, 1u, "exactly one definitive publish");
        CHECK_U64(g_if_a.n_mtu_set, 1u, "exactly one definitive publication");
        CHECK_U64(g_if_a.mtu, 1500u, "the interface MTU published");
        CHECK_U64(g_if_a.max_tu, 1500u, "and the framework readback verifies too");
        CHECK(L1.caps.verifyCommittedMtu(fake_ifnet_a(), EPOCH, 1, 1500, L1.caps.revision(), false),
              "the legitimate continuation verifies");
        CHECK_U64(fake_total_sets(), st, "the authority discipline touched ZERO capability KPIs");
        note_rev(L1.caps, "authority");
    }
    scenario = "claim thread binding";
    {
        Lab L;
        uint64_t rev = 0;
        REQUIRE(bind_cold(L.caps, 9000, 1, rev), "bound G1");
        Claim claim;
        Ticket tk;
        REQUIRE(to_ready(L.caps, tk, claim, 1, 9000, 1500), "ready");
        PubCtl pub{PUB_HONEST, 0};
        std::mutex mx;
        std::condition_variable cv;
        bool at_gate = false, go = false;
        PM wres = PM::committed;
        std::thread worker([&] {
            std::unique_lock<std::mutex> lk(mx);
            at_gate = true;
            cv.notify_all();
            if (!cv.wait_for(lk, std::chrono::seconds(2), [&] { return go; })) infra_stop("worker never released");
            lk.unlock();
            wres = L.caps.commitPreparedMtu(claim, publish_cb, &pub);
        });
        {
            std::unique_lock<std::mutex> lk(mx);
            if (!cv.wait_for(lk, std::chrono::seconds(2), [&] { return at_gate; }))
                infra_stop("worker never reached the gate");
            go = true;
            cv.notify_all();
        }
        worker.join();
        CHECK(wres == PM::refused, "a foreign THREAD cannot consume the owner's claim");
        CHECK_U64(pub.calls, 0u, "the wrong thread never reached the callback");
        CHECK(!L.caps.faulted(), "a refused commit changes nothing");
        CHECK(L.caps.commitPreparedMtu(claim, publish_cb, &pub) == PM::committed,
              "the OWNER thread still commits normally");
        CHECK_U64(pub.calls, 1u, "exactly one definitive publish");
        const PM late = L.caps.commitPreparedMtu(claim, publish_cb, &pub);
        CHECK(late == PM::refused, "a consumed claim can never commit again (checked commit once)");
        CHECK_U64(pub.calls, 1u, "the late commit never published again");
        Claim c2;
        Ticket t2;
        Req q2 = make_req(1500, 9000, 1);
        q2.expected_revision = L.caps.revision();
        CHECK(L.caps.prepareColdMtu(q2, t2, c2) == PR::prepared,
              "the coordinator re-arms with a FRESH claim after the commit");
        CHECK(L.caps.abortPreparedMtu(t2), "cleanup");
        note_rev(L.caps, "thread binding");
    }
    scenario = "claim slot discipline";
    { /* (a) the ORIGINAL claim is premature BEFORE capture */
        Lab L;
        uint64_t rev = 0;
        REQUIRE(bind_cold(L.caps, 9000, 1, rev), "bound G1");
        Claim cl;
        Ticket tk;
        Req q = make_req(9000, 1500, 1);
        q.expected_revision = rev;
        REQUIRE(L.caps.prepareColdMtu(q, tk, cl) == PR::prepared, "prepared");
        PubCtl pub{PUB_HONEST, 0};
        CHECK(L.caps.commitPreparedMtu(cl, publish_cb, &pub) == PM::refused,
              "the ORIGINAL claim has no setter authority before capture");
        CHECK_U64(pub.calls, 0u, "the premature claim never reached the callback");
        CHECK(L.caps.abortPreparedMtu(tk), "the prepared slot disposes");
    }
    { /* (b) abandonment in READY state */
        Lab L;
        uint64_t rev = 0;
        REQUIRE(bind_cold(L.caps, 9000, 1, rev), "bound G1");
        alignas(Claim) unsigned char mem[sizeof(Claim)];
        Claim *claim = new (mem) Claim();
        Ticket tk;
        REQUIRE(to_ready(L.caps, tk, *claim, 1, 9000, 1500), "ready");
        claim->~Claim(); /* abandon in READY: from this */
                         /* point NOTHING may ever      */
                         /* touch that storage again    */
        PubCtl pub{PUB_HONEST, 0};
        {
            Claim stranger; /* live stranger, m9/m10 style */
            CHECK(L.caps.commitPreparedMtu(stranger, publish_cb, &pub) == PM::refused,
                  "an abandoned READY transition can never publish: a fresh "
                  "LIVE stranger claim is refused");
        }
        CHECK_U64(pub.calls, 0u, "the late attempt never reached the callback");
        CHECK(L.caps.capturePreparedMtu(tk) == PC::not_prepared,
              "the transition is abort-only now (stale capture: no success)");
        CHECK(!L.caps.faulted(), "clean abandonment never faults");
        CHECK(L.caps.abortPreparedMtu(tk), "the abort disposes the ready slot");
        CHECK(L.caps.verifyCommittedMtu(fake_ifnet_a(), EPOCH, 1, 9000, L.caps.revision(), false),
              "the old state verifies untouched");
        Claim c2;
        Ticket t2;
        Req q2 = make_req(9000, 1500, 1);
        q2.expected_revision = L.caps.revision();
        CHECK(L.caps.prepareColdMtu(q2, t2, c2) == PR::prepared,
              "the coordinator re-arms after a clean ready abandonment");
        CHECK(L.caps.abortPreparedMtu(t2), "cleanup");
    }
    scenario = "abandon during unlocked capture read";
    { /* abandonment lands in the capture's UNLOCKED READ window, BEFORE
         * the active grant ever runs: no success, ZERO mutation requests, no
         * grant, exact late cleanup, and the burned G stays burned. */
        Lab L;
        uint64_t rev = 0;
        REQUIRE(bind_cold(L.caps, 9000, 1, rev), "bound G1");
        alignas(Claim) unsigned char mem[sizeof(Claim)];
        Claim *claim = new (mem) Claim();
        Ticket tk;
        Req q = make_req(9000, 1500, 1, true, true, true);
        q.expected_revision = rev;
        REQUIRE(L.caps.prepareColdMtu(q, tk, *claim) == PR::prepared, "active prepared (G1 burned by the prepare)");
        const unsigned tr = (unsigned)g_if_a.calls.size();
        bool abandoned_now = false;
        g_if_a.on_offload_read = [claim, &abandoned_now] {
            if (abandoned_now) return; /* one-shot guard: the slot   */
            abandoned_now = true;      /* NEVER self-clears live     */
            claim->~Claim();           /* abandon during the READ     */
        }; /* window, before any grant    */
        CHECK(L.caps.capturePreparedMtu(tk) == PC::not_cold,
              "cancellation during the unlocked read returns no success");
        g_if_a.on_offload_read = nullptr;                             /* fixture clears the slot   */
        if (!abandoned_now)                                           /* FAILURE-PATH GUARD: without */
            infra_stop("mid-read rendezvous never fired");            /* the rendezvous every  */
        CHECK(abandoned_now,                                          /* later expectation here is  */
              "the rendezvous fired on readSample()'s first getter"); /* confounded */
        CHECK(mut_trace_is(tr, {}), "abandoned BEFORE the grant: the capture issued ZERO mutations");
        CHECK(!L.caps.lroOwned(), "no grant ran, so nothing is owned");
        CHECK(!L.caps.faulted(), "clean mid-read abandonment never faults");
        PubCtl pub{PUB_HONEST, 0};
        {
            Claim stranger; /* the DEAD storage is never */
            CHECK(L.caps.commitPreparedMtu(stranger, publish_cb, &pub) == PM::refused,
                  "a late commit attempt on the abandoned transition is "
                  "refused (probed with a fresh LIVE stranger, never with "
                  "the destroyed object)");
        }
        CHECK_U64(pub.calls, 0u, "the abandoned transition never reached a callback");
        CHECK(L.caps.capturePreparedMtu(tk) == PC::not_prepared,
              "revocation is permanent: a stale capture reports the abort-only "
              "transition, never a success");
        CHECK(L.caps.abortPreparedMtu(tk), "the abort verifies the UNTOUCHED old state (exact cleanup)");
        CHECK(L.caps.verifyCommittedMtu(fake_ifnet_a(), EPOCH, 1, 9000, L.caps.revision(), false),
              "the old MTU verifies at the post-abort revision");
        CHECK_U64(g_if_a.n_mtu_set, 0u, "nothing was published");
        CHECK_U64(g_if_a.mtu, 9000u, "old readback 1: interface MTU untouched");
        CHECK_U64(g_if_a.max_tu, 9000u, "old readback 2: max-transfer-unit untouched");
        CHECK(!L.caps.grantLro(fake_ifnet_a(), EPOCH, 1), "the active G stays burned after the abandonment: no reuse");
        Claim c3;
        Ticket t3;
        Req q3 = make_req(9000, 1600, 1, true, true, true);
        q3.expected_revision = L.caps.revision();
        CHECK(L.caps.prepareColdMtu(q3, t3, c3) == PR::stale,
              "a fresh-generation active request on the burned G is stale");
        Claim c4;
        Ticket t4;
        Req q4 = make_req(9000, 1500, 1);
        q4.expected_revision = L.caps.revision();
        CHECK(L.caps.prepareColdMtu(q4, t4, c4) == PR::prepared, "cold re-preparation works after the exact cleanup");
        CHECK(L.caps.abortPreparedMtu(t4), "cleanup");
        note_rev(L.caps, "slot discipline");
    }
    scenario = "nested commit exclusion";
    { /* control first (ensures unconfounded): the IDENTICAL sequence
         * without a nested call commits in a fresh lab */
        Lab base;
        uint64_t brev = 0;
        REQUIRE(bind_cold(base.caps, 9000, 1, brev), "control bound");
        Claim bc;
        Ticket bt;
        REQUIRE(to_ready(base.caps, bt, bc, 1, 9000, 1500), "control ready");
        PubCtl bpub{PUB_HONEST, 0};
        REQUIRE(base.caps.commitPreparedMtu(bc, publish_cb, &bpub) == PM::committed,
                "control: this environment commits cleanly");
        CHECK_U64(bpub.calls, 1u, "control published exactly once");
    }
    {
        Lab L;
        uint64_t rev = 0;
        REQUIRE(bind_cold(L.caps, 9000, 1, rev), "bound G1");
        Claim claim;
        Ticket tk;
        REQUIRE(to_ready(L.caps, tk, claim, 1, 9000, 1500), "ready");
        PR nested_prep = PR::busy;
        PM nested_com = PM::committed;
        bool nested_ab = true, nested_read = true, in_window = false;
        unsigned pub_at_hook = 999u; /* callbacks seen when the    */
        PubCtl pub{PUB_HONEST, 0};   /* nested attempts ran        */
        PubCtl npub{PUB_HONEST, 0};
        g_if_a.on_mtu_read = [&] {
            if (in_window) return;         /* one-shot: the reproof read */
            in_window = true;              /* fires FIRST on current     */
                                           /* production; publish_cb's   */
                                           /* own readback re-enters the */
                                           /* getter and is neutralised  */
            pub_at_hook = pub.calls;       /* here by this very guard    */
            if (pub_at_hook != 0u) return; /* HARD CONTRACT GUARD: never */
            nested_com = L.caps.commitPreparedMtu(claim, publish_cb, &npub);
            Claim nc;
            Ticket nt;                        /* attempt anything once the  */
            Req nq = make_req(9000, 1600, 1); /* forbidden callback has     */
            nq.expected_revision = L.caps.revision();
            nested_prep = L.caps.prepareColdMtu(nq, nt, nc);
            nested_ab = L.caps.abortPreparedMtu(tk); /* begun - also future-proofs */
            nested_read = L.caps.sample(fake_ifnet_a(), EPOCH, 1).valid;
            /* any change to read order   */
        };
        CHECK(L.caps.commitPreparedMtu(claim, publish_cb, &pub) == PM::committed,
              "the OUTER commit completes after every nested attempt refused");
        g_if_a.on_mtu_read = nullptr;
        CHECK(in_window, "the rendezvous fired in the pre-write reproof window");
        CHECK_U64(pub_at_hook, 0u,
                  "EVERY nested attempt ran BEFORE the outer publication (zero "
                  "callbacks had begun): never from inside the publication itself");
        CHECK(nested_com == PM::refused, "a same-thread, same-claim commit inside the commit's pre-write "
                                         "window is refused (authority was detached exactly once); the "
                                         "nested call is NEVER made from inside the publication callback");
        CHECK(nested_prep == PR::busy, "unambiguous exclusivity: a fresh prepare reports BUSY inside "
                                       "the window (this outcome cannot be confounded with staleness)");
        CHECK(!nested_ab, "abort cannot interleave with an in-flight commit");
        CHECK(!nested_read, "fresh reads are precluded inside the window");
        CHECK_U64(npub.calls, 0u, "the nested attempt never reached a callback");
        CHECK_U64(pub.calls, 1u, "the outer callback ran exactly once");
        CHECK_U64(g_if_a.n_mtu_set, 1u, "ONE publication survived the reentry");
        CHECK_U64(g_if_a.mtu, 1500u, "the outer commit published");
        CHECK_U64(g_if_a.max_tu, 1500u, "and the readback verifies");
        note_rev(L.caps, "nested exclusion");
    }
}

/* =========================================================================
 * S13 - the honest checked commit, exactly once: the cold commit publishes
 *       the one definitive MTU write, both readbacks land together,
 *       verification is revision-bound, and refusals invalidate nothing.
 * ========================================================================= */
void m13_checked_commit_exactly_once() {
    scenario = "checked commit exactly once";
    Lab L;
    uint64_t rev = 0;
    REQUIRE(bind_cold(L.caps, 9000, 1, rev), "bound G1");
    Claim cl;
    Ticket tk;
    REQUIRE(to_ready(L.caps, tk, cl, 1, 9000, 1500), "cold ready");
    const unsigned st0 = fake_total_sets();
    PubCtl pub{PUB_HONEST, 0};
    CHECK(L.caps.commitPreparedMtu(cl, publish_cb, &pub) == PM::committed, "the honest checked commit lands");
    CHECK_U64(fake_total_sets(), st0, "the MTU commit wrote ZERO capability KPIs");
    CHECK_U64(g_if_a.n_mtu_set, 1u, "exactly ONE definitive publication happened (in the callback)");
    CHECK_U64(g_if_a.mtu, 1500u, "the interface MTU published");
    CHECK_U64(g_if_a.max_tu, 1500u, "the framework max-transfer-unit readback landed together");
    CHECK_U64(L.caps.committedMtu(), 1500u, "the new MTU is the binding");
    CHECK(L.caps.verifyCommittedMtu(fake_ifnet_a(), EPOCH, 1, 1500, L.caps.revision(), false),
          "the committed MTU verifies at the expected revision");
    CHECK(!L.caps.verifyCommittedMtu(fake_ifnet_a(), EPOCH, 1, 1500, L.caps.revision() + 1, false),
          "never at a different revision");
    CHECK(!L.caps.verifyCommittedMtu(fake_ifnet_a(), EPOCH, 1, 9000, L.caps.revision(), false),
          "never for the superseded MTU");
    CHECK(!L.caps.verifyCommittedMtu(fake_ifnet_a(), EPOCH, 1, 1500, L.caps.revision(), true),
          "want_active must match");
    CHECK(L.caps.verifyCold(fake_ifnet_a(), EPOCH, 1), "pre-observation refusals left the base certifying");
    CHECK(!L.caps.lroOwned(), "a cold commit owns nothing");
    CHECK_U64(fake_total_sets(), st0, "verification after the commit also wrote nothing");
    /* the coordinator re-arms with a fresh claim; the published MTU stays */
    Claim fresh_claim;
    Ticket tk2;
    Req q = make_req(1500, 1400, 1);
    q.expected_revision = L.caps.revision();
    CHECK(L.caps.prepareColdMtu(q, tk2, fresh_claim) == PR::prepared,
          "a fresh claim re-arms after a successful commit");
    CHECK(L.caps.abortPreparedMtu(tk2), "cleanup");
    CHECK_U64(L.caps.committedMtu(), 1500u, "the abort restored nothing to undo");
    note_rev(L.caps, "honest commit");
}

/* =========================================================================
 * S14 - interruption during the commit's pre-write reproof, both sides of
 *       the NON-ATOMIC sample pinned. readSample() consults offload, then
 *       supported, then enabled, then MTU: drift injected INSIDE the first
 *       getter (on_offload_read) is seen by the reproof - ABORTED before any
 *       publish, claim detached, clean abort after the drift reverses. The
 *       original trace is PRESERVED as its own scenario: drift injected
 *       during the MTU read lands AFTER supported was already sampled, so
 *       the reproof CANNOT see it; the publication happens and the
 *       POST-callback exact check faults the commit - one setter executed,
 *       no adoption, reuse blocked. Never assume an atomic sample.
 * ========================================================================= */
void m14_prereproof_interruption() {
    scenario = "pre-write reproof interruption";
    {
        Lab L;
        uint64_t rev = 0;
        REQUIRE(bind_cold(L.caps, 9000, 1, rev), "bound G1");
        Claim cl;
        Ticket tk;
        REQUIRE(to_ready(L.caps, tk, cl, 1, 9000, 1500), "cold ready");
        bool drift_once = false;
        g_if_a.on_offload_read = [&drift_once] {                             /* fire BEFORE the getters  */
                                                 if (drift_once) return;     /* the reproof still has to  */
                                                 drift_once = true;          /* consult: supported is    */
                                                 g_if_a.supported |= 0x200u; /* read SECOND, offload 1st */
        };
        PubCtl pub{PUB_HONEST, 0};
        CHECK(L.caps.commitPreparedMtu(cl, publish_cb, &pub) == PM::aborted,
              "a failed pre-write reproof ABORTS before any publish");
        g_if_a.on_offload_read = nullptr;
        CHECK(drift_once, "the rendezvous fired on the reproof's first getter");
        CHECK_U64(pub.calls, 0u, "the definitive publish is unreachable behind a failed reproof");
        CHECK_U64(g_if_a.n_mtu_set, 0u, "no MTU write occurred");
        CHECK_U64(g_if_a.mtu, 9000u, "BSD still shows the old MTU");
        CHECK_U64(g_if_a.max_tu, 9000u, "and the framework readback too");
        CHECK(!L.caps.faulted(), "a reproof abort with the claim detached must not fault");
        CHECK(L.caps.commitPreparedMtu(cl, publish_cb, &pub) == PM::refused,
              "the detached claim can never retry (no late commit)");
        {
            Claim stranger;
            CHECK(L.caps.commitPreparedMtu(stranger, publish_cb, &pub) == PM::refused,
                  "and a stranger never can either");
        }
        g_if_a.supported &= ~0x200u; /* the drift reverses itself */
        CHECK(L.caps.abortPreparedMtu(tk), "with the drift gone the abort verifies the untouched old state");
        CHECK(L.caps.verifyCommittedMtu(fake_ifnet_a(), EPOCH, 1, 9000, L.caps.revision(), false),
              "the old MTU still verifies");
        CHECK_U64(g_if_a.n_mtu_set, 0u, "still zero publishes");
        Claim c2;
        Ticket t2;
        Req q2 = make_req(9000, 1500, 1);
        q2.expected_revision = L.caps.revision();
        CHECK(L.caps.prepareColdMtu(q2, t2, c2) == PR::prepared,
              "the coordinator re-arms after the aborted transition");
        CHECK(L.caps.abortPreparedMtu(t2), "cleanup");
        note_rev(L.caps, "reproof interruption");
    }
    scenario = "late change hidden by non-atomic sample faults at post-check";
    { /* the ORIGINAL trace, preserved as its own pinned POST-check fault:
         * the change lands during ifnet_mtu() - AFTER the sample already read
         * supported - so neither the pre-write reproof nor the callback can
         * see it. The publish executes; the coordinator's OWN post-callback
         * exact read then contradicts the prepared evidence: FAULTED.
         * Exactly ONE setter ran, NOTHING is adopted, and reuse is blocked. */
        Lab L;
        uint64_t rev = 0;
        REQUIRE(bind_cold(L.caps, 9000, 1, rev), "bound G1");
        Claim cl;
        Ticket tk;
        REQUIRE(to_ready(L.caps, tk, cl, 1, 9000, 1500), "cold ready");
        bool drift_once = false;
        g_if_a.on_mtu_read = [&drift_once] {                         /* TOO-LATE injection: the   */
                                             if (drift_once) return; /* supported word was read   */
                                             drift_once = true;      /* BEFORE this getter ran    */
                                             g_if_a.supported |= 0x200u;
        };
        PubCtl pub{PUB_HONEST, 0};
        CHECK(L.caps.commitPreparedMtu(cl, publish_cb, &pub) == PM::faulted,
              "the hidden change is caught by the POST-callback exact check");
        g_if_a.on_mtu_read = nullptr;
        CHECK(drift_once, "the rendezvous fired inside the MTU read");
        CHECK_U64(pub.calls, 1u, "the callback ran exactly once");
        CHECK_U64(g_if_a.n_mtu_set, 1u, "ONE definitive setter executed (the honest publish landed)");
        CHECK_U64(g_if_a.mtu, 1500u, "the out-of-band publication is in the store");
        CHECK_U64(g_if_a.max_tu, 1500u, "with BOTH readbacks moved");
        CHECK_U64(L.caps.committedMtu(), 9000u, "NO ADOPTION: the coordinator refuses the unverified commit");
        CHECK(L.caps.faulted(), "the post-check fault latches");
        CHECK(L.caps.commitPreparedMtu(cl, publish_cb, &pub) == PM::refused,
              "reuse blocked: the detached claim can never commit again");
        Claim c2;
        Ticket t2;
        Req q2 = make_req(9000, 1600, 1);
        q2.expected_revision = L.caps.revision();
        CHECK(L.caps.prepareColdMtu(q2, t2, c2) == PR::faulted,
              "reuse blocked: the faulted unit refuses further preparation");
    }
}

/* =========================================================================
 * S15 - the evidence matrix, ONE independently-false element per case (Main):
 *       every wrong boolean, every wrong VALUE (shifted away from both the
 *       actual readback and the target), and the callback RETURN alone, each
 *       injected with everything else truthful. The commit accepts ONLY a
 *       truthful packet (checked setter + both booleans + both values ==
 *       target) AND its own fresh exact reproving read. Every case faults,
 *       keeps the committed MTU at the old value, and blocks reuse; the
 *       model seeds the framework readback with the actual old MTU and BOTH
 *       readbacks are checked on every refusal path. The packet describes
 *       the ORIGINAL CALLER's checked setter - not any worker.
 * ========================================================================= */
void m15_commit_evidence_matrix() {
    scenario = "commit evidence matrix";
    /* Expected OBSERVATIONS per mode (independent of the coordinator's
     * verdict): the store's checked verdict, the setter ATTEMPTS already
     * counted inside the callback, the exact evidence packet handed over,
     * and the callback's return value. */
    struct ModeCase {
        PubMode mode;
        bool publish_refused;
        bool exp_setter, exp_iface, exp_fw, exp_ret;
        uint32_t exp_mtu, exp_maxtu;
        const char *msg;
    };
    const ModeCase cases[] = {
        /* mode, refused, setter_ok, iface_ok, fw_ok, ret, ev_mtu, ev_maxtu */
        {PUB_HONEST, true, false, false, false, false, 9000, 9000,
         "an honest REFUSED publish fails the callback: faulted"},
        {PUB_OPTIMISTIC_LIE, true, true, true, true, true, 1500, 1500,
         "an all-green packet over a refused publish is refuted by the coordinator's own read (spanning control: store "
         "outcome AND truthfulness differ from the honest refused case - NOT a single-bit mutant of it)"},
        {PUB_CB_FALSE_VALID, false, true, true, true, false, 1500, 1500,
         "a false callback RETURN with an otherwise FULLY VALID packet faults on its own"},
        {PUB_LIE_SETTER, false, false, true, true, true, 1500, 1500,
         "the caller disowning its own successful checked setter faults"},
        {PUB_LIE_INTERFACE_BOOL, false, true, false, true, true, 1500, 1500,
         "a falsely-FAILED interface_ok boolean (values honest) faults"},
        {PUB_LIE_FRAMEWORK_BOOL, false, true, true, false, true, 1500, 1500,
         "a falsely-FAILED framework_ok boolean (values honest) faults"},
        {PUB_LIE_IFNET_VALUE, false, true, true, true, true, 1501, 1500,
         "an interface-MTU value different from the actual readback faults"},
        {PUB_LIE_MAXTU_VALUE, false, true, true, true, true, 1500, 1501,
         "a max-transfer-unit value different from the actual readback faults"},
    };
    for (const ModeCase &mc : cases) {
        Lab L;
        uint64_t rev = 0;
        if (!bind_cold(L.caps, 9000, 1, rev)) {
            ++failures;
            printf("FAIL [%s] setup: bind failed for %s\n", scenario, mc.msg);
            continue;
        }
        if (mc.publish_refused) g_if_a.mtu_set_fail_calls = {1};
        Claim cl;
        Ticket tk;
        if (!to_ready(L.caps, tk, cl, 1, 9000, 1500)) {
            ++failures;
            printf("FAIL [%s] setup: could not ready for %s\n", scenario, mc.msg);
            continue;
        }
        PubCtl pub{mc.mode, 0};
        CHECK(L.caps.commitPreparedMtu(cl, publish_cb, &pub) == PM::faulted, mc.msg);
        CHECK(L.caps.faulted(), "a failed commit latches the fault");
        CHECK_U64(L.caps.committedMtu(), 9000u, "the committed MTU stays at the old value: no half-success");
        CHECK_U64(pub.calls, 1u, "the callback ran exactly once per attempt");
        /* INDEPENDENT of the verdict: pin what the caller actually observed,
         * attempted and reported under this mode (Main). */
        CHECK(pub.setter_landed == !mc.publish_refused,
              "the store's checked verdict inside the callback is as scripted");
        CHECK_U64(pub.sets_at_cb, 1u, "exactly ONE definitive setter ATTEMPT was made inside the callback");
        CHECK(pub.ev_setter == mc.exp_setter, "observed packet: checked_setter_ok exactly as scripted");
        CHECK(pub.ev_iface == mc.exp_iface, "observed packet: interface_ok exactly as scripted");
        CHECK(pub.ev_fw == mc.exp_fw, "observed packet: framework_ok exactly as scripted");
        CHECK_U64(pub.ev_mtu, mc.exp_mtu, "observed packet: the exact interface-MTU value handed over");
        CHECK_U64(pub.ev_maxtu, mc.exp_maxtu, "observed packet: the exact max-transfer-unit value handed over");
        CHECK(pub.ret == mc.exp_ret, "the callback RETURN itself is exactly as scripted");
        if (mc.publish_refused) {
            CHECK_U64(g_if_a.mtu, 9000u, "the refused publish left BSD unchanged");
            CHECK_U64(g_if_a.max_tu, 9000u, "the refused publish left the readback unchanged too");
        } else {
            /* HONEST OBSERVATION: the callback's publication happened OUTSIDE
             * the coordinator; the coordinator correctly refuses to ADOPT an
             * unverified commit, so committedMtu stays old while the scripted
             * store shows 1500. Recovering that externally-published state is
             * the integration bridge's problem, not this layer's: the layer
             * never claims to undo a publication it cannot verify. */
            CHECK_U64(g_if_a.mtu, 1500u, "the out-of-band publication landed (documented divergence)");
            CHECK_U64(g_if_a.max_tu, 1500u, "BOTH readbacks moved (documented divergence)");
        }
        CHECK(!L.caps.lroOwned(), "a cold commit attempt never owned anything");
        CHECK(!L.caps.verifyCommittedMtu(fake_ifnet_a(), EPOCH, 1, 9000, L.caps.revision(), false),
              "a faulted unit certifies nothing, not even the old MTU");
        Claim c2;
        Ticket t2;
        Req q = make_req(9000, 1600, 1);
        q.expected_revision = L.caps.revision();
        CHECK(L.caps.prepareColdMtu(q, t2, c2) == PR::faulted, "the faulted coordinator refuses further preparation");
    }
}
} // namespace

int main() {
    struct Step {
        void (*fn)();
        const char *name;
    };
    const Step steps[] = {
        {m1_prepare_request_gates, "mtu prepare request gates"},
        {m2_boundaries_and_saved_binding, "mtu boundary and saved binding"},
        {m3_stale_gates, "mtu stale gates"},
        {m4_same_mtu_verify_required, "same mtu verify required"},
        {m5_cold_cycle_old_bsd_readiness, "cold cycle old bsd readiness"},
        {m6_ticket_tampering, "prepared ticket tampering"},
        {m7_contradiction_invalidation_reproof, "contradiction invalidation and reproof"},
        {m8_generation_burning, "active generation burning"},
        {m9_abandon_before_capture, "abandon before capture"},
        {m10_abandon_during_grant, "abandon during grant cleanup"},
        {m11_capture_grant_failure, "capture grant failure paths"},
        {m12_commit_authority_gates, "commit authority gates"},
        {m13_checked_commit_exactly_once, "checked commit exactly once"},
        {m14_prereproof_interruption, "pre-write reproof interruption"},
        {m15_commit_evidence_matrix, "commit evidence matrix"},
    };
    for (const Step &st : steps) {
        st.fn();
        printf("progress: %s done, %d failure(s) so far\n", st.name, failures);
        fflush(stdout);
    }
    printf("managed-capabilities-mtu fixture: %d failure(s)\n", failures);
    return failures ? 1 : 0;
}
