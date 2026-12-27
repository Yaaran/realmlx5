/* ManagedCapabilities real-source fixture (managed-only build).
 *
 * Under test, compiled verbatim from the applied capabilities patch:
 * driver/kext/ethernet_capabilities.{hpp,cpp} as authored by
 * the applied capabilities patch. The fixture compiles unchanged against
 * each candidate revision of that patch (v3/v4/v5/v6); v3 and v4 are
 * negative controls, v6 is the current candidate. The MTU coordinator
 * revision (v7) is ALSO supported: where v7 intentionally moved the
 * evidence-invalidation contract (failed mutating paths and contradictory
 * fresh reads invalidate the cached base immediately; stale samples no
 * longer pass current()), the expectation branches explicitly via
 * has_mtu_coordinator instead of silently redefining the v6 pins - the
 * v6-and-older branch stays byte-identical to the reviewed text.
 * The KPI surface is the portable fake headers under
 * tests/fixtures/managed_capabilities/fakes (declarations only, constants pinned to
 * the target kernel 26B131 capability contract) backed by the scripted
 * store in fake_kpi_ifnet.cpp. No production implementation is copied.
 * Controls never abort and never sleep.
 *
 * Expectations encode the reviewed target-kernel contract (kernel 26B131)
 * and the capability review findings, not any one author pass.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <functional>
#include <string>
#include <type_traits>
#include <vector>
#include "ethernet_capabilities.hpp"
#include "fake_kpi_ifnet.hpp"

namespace {
/* conditional compatibility: the fixture compiles against v3/v4 (no
 * current()) as well as v6 (with current()). */
template <class T, class = void> struct has_current : std::false_type {};
template <class T>
struct has_current<T, std::void_t<decltype(std::declval<const T &>().current(
                          std::declval<ifnet_t>(), std::declval<const typename T::Sample &>(), true))>>
    : std::true_type {};
/* v7 detection: the MTU coordinator surface (prepareColdMtu et al.). v7
 * deliberately changes evidence-invalidation timing: a failed mutating
 * path or a contradictory fresh read invalidates the cached base
 * immediately, and a stale sample no longer passes current() merely
 * because the revision stands still. Stage identities are preserved
 * across v3/v4/v5/v6 and v7; where the CONTRACT moved, the expectation
 * branches EXPLICITLY via this trait instead of silently redefining the
 * v6 pins. The v6-and-older branch below stays byte-identical to the
 * historical reviewed text. */
template <class T, class = void> struct has_mtu_coordinator : std::false_type {};
template <class T> struct has_mtu_coordinator<T, std::void_t<decltype(&T::prepareColdMtu)>> : std::true_type {};
using cx5_native::ManagedCapabilities;
using S = ManagedCapabilities::Sample;

/* The pinned capabilities API must provide current(). Older revisions are
 * permitted only via the explicit compile macro (older-only skips), never
 * silently: without the macro a missing current() is a compile error. */
#ifndef REALMLX5_CAPS_ALLOW_MISSING_CURRENT
static_assert(has_current<ManagedCapabilities>::value, "current() is required on the pinned capabilities API; compile "
                                                       "older revisions with -DREALMLX5_CAPS_ALLOW_MISSING_CURRENT");
#endif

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

void note_rev(ManagedCapabilities &c, const char *where) {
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
    ManagedCapabilities caps;
    Lab() { REQUIRE_INIT(); }
    void REQUIRE_INIT() {
        fake_reset();
        last_rev = 0;
        if (!caps.init()) {
            ++failures;
            printf("FAIL init\n");
        }
    }
    ~Lab() { caps.finish(); }
};

/* ---- lifecycle and preflight refusals: no KPI writes, no revision drift -- */
void c1_lifecycle_preflight() {
    scenario = "lifecycle and preflight refusals";
    Lab L;
    CHECK(!L.caps.grantLro(fake_ifnet_a(), EPOCH, 0), "grant before any base");
    CHECK(!L.caps.withdrawLro(fake_ifnet_a(), EPOCH, 1), "withdraw before any base");
    CHECK(!L.caps.ensureBaseOnce(nullptr, EPOCH, 0), "null ifnet");
    CHECK(!L.caps.ensureBaseOnce(fake_ifnet_a(), 0, 0), "zero epoch");
    CHECK_U64(L.caps.revision(), 0, "no revision drift on preflight refusals");
    CHECK_U64(fake_total_sets(), 0, "preflight refusals never touch the KPI");
    S bad = L.caps.sample(fake_ifnet_a(), EPOCH, 0);
    CHECK(!bad.valid, "sample before base is invalid");
    CHECK(!L.caps.verifyCold(fake_ifnet_a(), EPOCH, 0), "verify before base");
    CHECK(!L.caps.faulted(), "preflight refusals do not fault");
    CHECK(!L.caps.init(), "double init refused");
}

/* ---- happy base on the canonical cold interface + idempotent verify ------ */
void c2_base_canonical_cold() {
    scenario = "initial base on canonical cold, idempotent verify";
    Lab L;
    cold_normal();
    REQUIRE(L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 0), "ensure(0) on the canonical cold interface");
    CHECK(!L.caps.faulted(), "no fault");
    CHECK(!L.caps.lroOwned(), "base is unowned");
    CHECK_U64(L.caps.attachmentEpoch(), EPOCH, "epoch pinned");
    CHECK_U64(L.caps.generation(), 0, "G0 after initial base");
    CHECK_U64(L.caps.revision(), 1, "base establishment counts as one change");
    note_rev(L.caps, "base");
    CHECK(L.caps.verifyCold(fake_ifnet_a(), EPOCH, 0), "full cold verified");
    CHECK(!L.caps.verifyActive(fake_ifnet_a(), EPOCH, 0), "not active yet");
    S s = L.caps.sample(fake_ifnet_a(), EPOCH, 0);
    CHECK(s.valid && !s.owned, "sample names the unowned cold state");
    CHECK_U64(s.revision, 1, "sample carries the revision");
    CHECK_U64(s.assists, FAM, "assist readback never contains RX");
    CHECK_U64(s.supported, CAPBASE, "0x63 supported");
    CHECK_U64(s.enabled, CAPBASE, "0x63 enabled");
    unsigned sets = fake_total_sets();
    uint64_t rev = L.caps.revision();
    CHECK(L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 0), "idempotent ensure");
    CHECK(L.caps.verifyCold(fake_ifnet_a(), EPOCH, 0), "still cold");
    (void)L.caps.sample(fake_ifnet_a(), EPOCH, 0);
    CHECK_U64(fake_total_sets(), sets, "idempotent verify never writes");
    CHECK_U64(L.caps.revision(), rev, "idempotent verify does not bump revision");
    CHECK(!L.caps.ensureBaseOnce(fake_ifnet_b(), EPOCH, 0), "pointer mismatch");
    CHECK(!L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH + 1, 0), "epoch mismatch");
    CHECK_U64(L.caps.revision(), rev, "identity refusals do not bump revision");
}

/* ---- the documented generation sequence --------------------------------- */
void c3_generation_sequence() {
    scenario = "ensure(0)->ensure(1)->grant(1)->ensure(1)->withdraw(1)->"
               "ensure(2)->grant(2)->withdraw(2)";
    Lab L;
    cold_normal();
    REQUIRE(L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 0), "ensure(0)");
    uint64_t rev = L.caps.revision();
    REQUIRE(L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 1), "ensure(1) advance");
    CHECK(L.caps.revision() > rev, "generation advance is a real change");
    rev = L.caps.revision();
    CHECK(!L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 0), "G0 must not alias the live generation (no G0 aliasing)");
    CHECK_U64(L.caps.revision(), rev, "G0 alias refusal does not bump revision");
    CHECK(L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 1), "idempotent ensure(1)");
    CHECK_U64(L.caps.revision(), rev, "idempotent ensure does not bump revision");
    CHECK(!L.caps.grantLro(fake_ifnet_a(), EPOCH, 0), "grant demands exact nonzero G");
    CHECK(!L.caps.grantLro(fake_ifnet_a(), EPOCH, 2), "grant refuses a future G");
    CHECK(!L.caps.grantLro(fake_ifnet_b(), EPOCH, 1), "grant refuses wrong pointer");
    REQUIRE(L.caps.grantLro(fake_ifnet_a(), EPOCH, 1), "grant(1)");
    CHECK(L.caps.lroOwned(), "LRO obligation recorded");
    CHECK(L.caps.verifyActive(fake_ifnet_a(), EPOCH, 1), "full active verified");
    CHECK(!L.caps.verifyCold(fake_ifnet_a(), EPOCH, 1), "cold fails while active");
    S s = L.caps.sample(fake_ifnet_a(), EPOCH, 1);
    CHECK(s.valid && s.owned, "sample names the owned active state");
    CHECK_U64(s.assists & LRO, LRO, "both LRO assists set");
    CHECK_U64(s.enabled & CAPLRO, CAPLRO, "both LRO caps enabled");
    rev = L.caps.revision();
    CHECK(L.caps.grantLro(fake_ifnet_a(), EPOCH, 1), "idempotent grant(1)");
    CHECK(L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 1), "ensure exact G verifies full active");
    CHECK(!L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 2), "G may only advance once the obligation is withdrawn");
    CHECK_U64(L.caps.revision(), rev, "idempotent grant/ensure do not bump revision");
    CHECK(!L.caps.withdrawLro(fake_ifnet_a(), EPOCH, 0), "withdraw refuses G0");
    CHECK(!L.caps.withdrawLro(fake_ifnet_a(), EPOCH, 2), "withdraw refuses a future G");
    REQUIRE(L.caps.withdrawLro(fake_ifnet_a(), EPOCH, 1), "the first owned withdrawal must succeed (real happy path)");
    CHECK(!L.caps.lroOwned(), "obligation retired");
    CHECK(L.caps.verifyCold(fake_ifnet_a(), EPOCH, 1), "full cold after withdrawal");
    const uint64_t rev_w = L.caps.revision();
    CHECK(L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 1),
          "same-G ensure after withdrawal re-verifies the full cold state");
    CHECK_U64(L.caps.revision(), rev_w, "idempotent re-verify does not bump revision");
    REQUIRE(L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 2), "ensure(2) after withdraw");
    REQUIRE(L.caps.grantLro(fake_ifnet_a(), EPOCH, 2), "grant(2)");
    REQUIRE(L.caps.withdrawLro(fake_ifnet_a(), EPOCH, 2), "withdraw(2)");
    CHECK(L.caps.verifyCold(fake_ifnet_a(), EPOCH, 2), "cold again at G2");
    note_rev(L.caps, "sequence end");
    /* the interface is the exact same 0x600067/0x63 canonical cold */
    s = L.caps.sample(fake_ifnet_a(), EPOCH, 2);
    CHECK(s.valid && !s.owned && s.assists == FAM && s.supported == CAPBASE && s.enabled == CAPBASE &&
              s.tso4 == 65521 && s.tso6 == 65521,
          "the documented sequence leaves the canonical cold state");
}

/* ---- partial snapshot: missing assists tolerate expected EINVAL ---------- */
void c4_ensure_from_partial_snapshot() {
    scenario = "initial base from a partial snapshot (missing assists)";
    Lab L;
    fake_reset();
    /* Valid unrelated extras: the kernel's enabled setter REFUSES merged
     * bits supported lacks, so the seeded enabled subset stays inside
     * supported while the snapshot is still partial (assist-missing,
     * ceilings EINVAL, owned caps not yet enabled). */
    g_if_a.supported = CAPBASE | 0x2000 | 0x200;
    g_if_a.enabled = 0x2000 | 0x200;
    g_if_a.tso4 = g_if_a.tso6 = 0; /* unreadable until assists */
    CHECK(L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 0),
          "EINVAL with a missing assist is the expected reading: base may "
          "establish assists and repair");
    CHECK(!L.caps.faulted(), "established repair must not fault");
    CHECK(L.caps.verifyCold(fake_ifnet_a(), EPOCH, 0), "repaired to full cold");
    CHECK_U64(ifnet_offload(fake_ifnet_a()), FAM, "assist readback, RX stripped");
    CHECK_U64(g_if_a.tso4, 65521, "v4 ceiling repaired");
    CHECK_U64(g_if_a.tso6, 65521, "v6 ceiling repaired");
    CHECK((g_if_a.supported & 0x2000) && (g_if_a.enabled & 0x200), "unrelated capabilities are preserved");
}

/* ---- readable zero ceilings are repairable ------------------------------- */
void c5_readable_zero_repair() {
    scenario = "readable zero ceilings repair on initial base";
    Lab L;
    fake_reset();
    g_if_a.assists = FAM;
    g_if_a.supported = g_if_a.enabled = CAPBASE;
    g_if_a.tso4 = g_if_a.tso6 = 0;
    CHECK(L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 0),
          "a readable zero (below the ceiling) may be repaired, not refused");
    CHECK(!L.caps.faulted(), "no fault on repair");
    CHECK(L.caps.verifyCold(fake_ifnet_a(), EPOCH, 0), "full cold after repair");
    CHECK_U64(g_if_a.tso4, 65521, "v4 repaired");
}

/* ---- getter failures refuse before any write; no revision drift ---------- */
void c6_getter_refusals() {
    scenario = "unexpected getter error refuses before writing";
    {
        Lab L;
        cold_normal();
        g_if_a.force_get4_err = EPERM; /* error despite the assist */
        CHECK(!L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 0),
              "a failed getter despite an advertised assist is a refusal");
        CHECK_U64(L.caps.revision(), 0, "preflight refusal: no revision drift");
        CHECK_U64(fake_total_sets(), 0, "preflight refusal: no KPI writes at all");
        CHECK(!L.caps.faulted(), "refusal before mutation does not fault");
    }
    scenario = "non-EINVAL getter error with a missing assist refuses";
    {
        Lab L;
        fake_reset();
        g_if_a.force_get6_err = EPERM;
        CHECK(!L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 0), "only EINVAL with a missing assist is expected");
        CHECK_U64(L.caps.revision(), 0, "no revision drift");
        CHECK_U64(fake_total_sets(), 0, "refused before writing");
    }
    scenario = "getter fails in the established snapshot";
    {
        Lab L;
        fake_reset();                 /* assist missing */
        g_if_a.get4_fail_calls = {2}; /* fail on the post-establish read */
        const bool ok = L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 0);
        CHECK(!ok, "a getter failure in the established snapshot refuses");
        CHECK(!L.caps.faulted() || (ifnet_offload(fake_ifnet_a()) == 0 && g_if_a.supported == 0 && g_if_a.enabled == 0),
              "either rollback is proven or the state is provably unchanged");
        CHECK(!L.caps.faulted(), "a verifiable rollback must not latch a fault");
        CHECK_U64(ifnet_offload(fake_ifnet_a()), 0, "assists back to the original");
        note_rev(L.caps, "established failure");
    }
}

/* ---- untouched-zero rollback vs changed MTU-below rollback --------------- */
void c7_rollback_flavours() {
    scenario = "untouched readable zero needs no write-back (no fault)";
    {
        Lab L;
        fake_reset();
        g_if_a.tso_set4_fail_calls = {1}; /* ceiling never changed */
        CHECK(!L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 0), "a failed ceiling write fails the transaction");
        CHECK(!L.caps.faulted(), "a never-changed readable zero is verified, never written back, "
                                 "so restoration is provable and must not fault");
        CHECK_U64(ifnet_offload(fake_ifnet_a()), 0, "assists restored");
        note_rev(L.caps, "untouched zero");
    }
    scenario = "changed MTU-below ceiling: unverifiable restore latches fault";
    {
        Lab L;
        fake_reset();
        g_if_a.tso_set6_fail_calls = {1}; /* v4 changed, v6 write fails */
        CHECK(!L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 0), "a failed second-ceiling write fails the transaction");
        /* Exact pin (no either/or): a changed readable zero whose ceiling
         * write fails is UNRECOVERABLE: the fault must latch and the
         * assists must be retained. */
        CHECK(L.caps.faulted(), "changed-zero with a failed ceiling restore must latch the fault");
        CHECK_U64(ifnet_offload(fake_ifnet_a()), FAM, "the unrecoverable changed-zero retains the assists");
        CHECK(!L.caps.verifyCold(fake_ifnet_a(), EPOCH, 0), "a faulted unit refuses all verification");
        CHECK(!L.caps.grantLro(fake_ifnet_a(), EPOCH, 0), "no grant while faulted");
        note_rev(L.caps, "changed zero");
    }
    scenario = "supported failure after assists establish the zero: "
               "uncertainty follows the changed below-MTU ceiling";
    {
        Lab L;
        fake_reset(); /* assist missing: EINVAL only */
        /* Valid retained extras in both words: they force the in-mutation
         * supported correction that the script below fails. */
        g_if_a.supported = 0x200;
        g_if_a.enabled = 0x200;
        g_if_a.caps_s_fail_calls = {1};
        CHECK(!L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 0), "a failed supported write fails the transaction");
        /* Correct explanation, directly probed: at ENTRY the zero is truly
         * unobservable - the getter is assist-gated and answers EINVAL. The
         * transaction's own set_offload is what establishes the assists and
         * makes the zero readable, and the repair path records that newly
         * readable zero as the restore target (snap = established value,
         * "record only newly readable ones"). When the supported write then
         * fails, rollback must put the ceiling back to that below-MTU zero,
         * which no ceiling write accepts - the restore bails BEFORE the
         * assists are dropped. That is precisely the changed below-MTU
         * ceiling shape from the scenario above, so the contract matches it
         * exactly: the fault LATCHES and the assists are RETAINED. */
        CHECK(L.caps.faulted(), "a below-MTU zero restore is impossible: the uncertainty latches");
        CHECK_U64(ifnet_offload(fake_ifnet_a()), FAM,
                  "the assists are retained: the rollback must rewrite the "
                  "changed below-MTU zero, which no ceiling write accepts");
        CHECK(!L.caps.verifyCold(fake_ifnet_a(), EPOCH, 0), "a faulted unit refuses all verification");
        CHECK(!L.caps.grantLro(fake_ifnet_a(), EPOCH, 0), "no grant while faulted");
        note_rev(L.caps, "inaccessible restore");
    }
}

/* ---- set_offload refused first: proven rollback, no fault ---------------- */
void c8_offload_refusal_proven_rollback() {
    scenario = "refused set_offload rolls back provably (no fault)";
    Lab L;
    cold_normal();
    REQUIRE(L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 0), "base");
    REQUIRE(L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 1), "advance");
    const FakeIf before = g_if_a;
    g_if_a.offload_fail_calls = {int(g_if_a.n_set_offload + 1)}; /* grant's first setter */
    CHECK(!L.caps.grantLro(fake_ifnet_a(), EPOCH, 1), "grant fails");
    CHECK(!L.caps.faulted(), "nothing changed and the exact restore is provable: no fault");
    CHECK(!L.caps.lroOwned(), "no obligation from a failed grant");
    CHECK(!L.caps.verifyActive(fake_ifnet_a(), EPOCH, 1), "state is still cold");
    CHECK(g_if_a.assists == before.assists && g_if_a.supported == before.supported &&
              g_if_a.enabled == before.enabled && g_if_a.tso4 == before.tso4 && g_if_a.tso6 == before.tso6,
          "interface state byte-identical to before the attempted grant");
    note_rev(L.caps, "offload refusal");
}

/* ---- silent rebuild + independent per-setter failure with rollback ------- */
void c9_silent_rebuild_failures() {
    scenario = "explicit correction: enabled-setter EINVAL rolls back exactly";
    {
        Lab L;
        cold_normal();
        REQUIRE(L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 0), "base");
        REQUIRE(L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 1), "advance");
        g_if_a.supported = CAPBASE | 0x200; /* valid retained extras: the   */
        g_if_a.enabled = CAPBASE | 0x200;   /* implicit rebuild strips them */
        FakeIf before;
        fake_snapshot(g_if_a, before);
        [[maybe_unused]] ManagedCapabilities::Sample prior{};
        if constexpr (has_mtu_coordinator<ManagedCapabilities>::value) {
            /* PRIOR EVIDENCE (Main): sampled AFTER the 0x200 extras exist,
             * while the base is still VALID, and PROVEN accepted - with the
             * evidence mtu/hdrlen exactly equal to the live store - so the
             * rejection checked after the renewal is a real lifecycle
             * observation, not an artifact of invalid-from-birth bytes. */
            prior = L.caps.sample(fake_ifnet_a(), EPOCH, 1);
            REQUIRE(prior.valid, "pre-failure evidence samples VALID (extras in place)");
            CHECK(L.caps.current(fake_ifnet_a(), prior, false),
                  "the pre-failure evidence is ACCEPTED before the failure");
            CHECK(prior.mtu == g_if_a.mtu, "pre-renewal: evidence MTU equals the live interface MTU");
            CHECK(prior.hdrlen == g_if_a.hdrlen, "pre-renewal: evidence header length equals the live value");
        }
        g_if_a.caps_e_fail_calls = {int(g_if_a.n_caps_e + 1)};
        CHECK(!L.caps.grantLro(fake_ifnet_a(), EPOCH, 1), "the explicit enabled correction returns a real EINVAL; the "
                                                          "fresh readback must catch the enabled shortfall");
        CHECK(!L.caps.faulted(), "a proven rollback must not fault");
        CHECK(!L.caps.lroOwned(), "obligation retired after the failed grant");
        if constexpr (has_mtu_coordinator<ManagedCapabilities>::value) {
            /* v7 explicit meaning: a FAILED mutating-setter path invalidates
             * the cached evidence immediately (invalidate_on_fail), even when
             * the rollback is proven. The store IS provably rolled back (the
             * exact-snapshot pin below still holds) but the coordinator no
             * longer certifies a saved base until a fresh observation
             * re-proves it - here a read-only renewal. Renewal discipline
             * (Main/Astra): verify the exact pre-renewal restoration FIRST,
             * then require ZERO setter delta during the renewal, a STRICT
             * revision increase, and the pre-renewal evidence STILL stale
             * after it. */
            CHECK(!L.caps.verifyCold(fake_ifnet_a(), EPOCH, 1), "v7: a failed mutating path invalidates the cached "
                                                                "evidence, even a verifiably rolled-back one");
            const ManagedCapabilities::Sample s_fail = L.caps.sample(fake_ifnet_a(), EPOCH, 1);
            CHECK(!s_fail.valid, "the invalidating window refuses a fresh sample");
            CHECK(g_if_a.assists == before.assists && g_if_a.supported == before.supported &&
                      g_if_a.enabled == before.enabled && g_if_a.tso4 == before.tso4 && g_if_a.tso6 == before.tso6,
                  "exact restored state verified BEFORE the renewal (the "
                  "proven rollback already put every word back)");
            const unsigned renew_sets = fake_total_sets();
            const uint64_t renew_rev = L.caps.revision();
            CHECK(L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 1),
                  "v7: the exact read-only re-proof restores the cold base");
            CHECK_U64(fake_total_sets(), renew_sets, "the renewal performed ZERO setter calls");
            CHECK(L.caps.revision() > renew_rev, "the renewal strictly increases the revision");
            const ManagedCapabilities::Sample s_new = L.caps.sample(fake_ifnet_a(), EPOCH, 1);
            CHECK(s_new.valid && L.caps.current(fake_ifnet_a(), s_new, false),
                  "fresh evidence certifies the renewed cold base");
            CHECK(!L.caps.current(fake_ifnet_a(), prior, false),
                  "evidence that was VERIFIED ACCEPTED pre-failure is now "
                  "rejected: the invalidation survives the renewal and the "
                  "stale packet is never silently re-adopted");
        } else {
            CHECK(L.caps.verifyCold(fake_ifnet_a(), EPOCH, 1), "still full cold");
        }
        CHECK(g_if_a.assists == before.assists && g_if_a.supported == before.supported &&
                  g_if_a.enabled == before.enabled,
              "exact snapshot restored after the enabled failure");
        note_rev(L.caps, "caps_e failure");
    }
    scenario = "independent supported-setter failure rolls back exactly";
    {
        Lab L;
        cold_normal();
        REQUIRE(L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 0), "base");
        REQUIRE(L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 1), "advance");
        g_if_a.supported = CAPBASE | 0x200; /* valid retained extras force */
        g_if_a.enabled = CAPBASE | 0x200;   /* the explicit corrections    */
        FakeIf before;
        fake_snapshot(g_if_a, before);
        g_if_a.caps_s_fail_calls = {int(g_if_a.n_caps_s + 1)};
        CHECK(!L.caps.grantLro(fake_ifnet_a(), EPOCH, 1), "supported failure is independent and fatal");
        CHECK(!L.caps.faulted(), "proven rollback: no fault");
        CHECK(g_if_a.assists == before.assists && g_if_a.supported == before.supported &&
                  g_if_a.enabled == before.enabled && g_if_a.tso4 == before.tso4 && g_if_a.tso6 == before.tso6,
              "exact snapshot restored (assists, supported, enabled, both "
              "ceilings) after the supported failure");
        note_rev(L.caps, "caps_s failure");
    }
}

/* ---- SYNTHETIC reentry hook: reserved, never corrupting --------------------
 * on_caps_supported is a TEST HOOK inside the fake setter. It MODELS the
 * reentry window a BSD notification could create; it is NOT evidence that
 * the real kernel notifies BSD at this point. */
void c10_reentrant_notification() {
    scenario = "synthetic reentry hook during a setter sees the reservation";
    Lab L;
    cold_normal();
    REQUIRE(L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 0), "base");
    REQUIRE(L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 1), "advance");
    bool re_grant = true, re_sample_valid = true, re_verify = true, fired = false;
    g_if_a.supported = CAPBASE | 0x200;                 /* valid retained extras force the   */
    g_if_a.enabled = CAPBASE | 0x200;                   /* explicit supported correction     */
    g_if_a.on_caps_supported = [&] {                    /* whose SYNTHETIC hook reenters below */
                                     if (fired) return; /* one-shot guard: a hook NEVER */
                                     fired = true;      /* reassigns its own slot while */
                                     re_grant = L.caps.grantLro(fake_ifnet_a(), EPOCH, 1);
                                     re_sample_valid = L.caps.sample(fake_ifnet_a(), EPOCH, 1).valid;
                                     re_verify = L.caps.verifyActive(fake_ifnet_a(), EPOCH, 1);
    }; /* its own call; the FIXTURE    */
    CHECK(L.caps.grantLro(fake_ifnet_a(), EPOCH, 1), "the outer grant completes");
    g_if_a.on_caps_supported = nullptr; /* clears the slot only AFTER   */
    CHECK(fired, "the synthetic hook actually ran mid-setter");
    CHECK(!re_grant, "the reentrant grant is refused by the reservation");
    CHECK(!re_sample_valid, "the reentrant sample is refused (reserved read)");
    CHECK(!re_verify, "the reentrant verify reports nothing while reserved");
    CHECK(L.caps.verifyActive(fake_ifnet_a(), EPOCH, 1), "after the transaction the active state verifies");
    note_rev(L.caps, "reentry");
}

/* ---- active vs owned disagreement --------------------------------------- */
void c11_active_owned_disagreement() {
    scenario = "owned state contradicted by the interface: refuse, keep obligation";
    Lab L;
    cold_normal();
    REQUIRE(L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 0), "base");
    REQUIRE(L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 1), "advance");
    REQUIRE(L.caps.grantLro(fake_ifnet_a(), EPOCH, 1), "grant(1)");
    const uint64_t rev = L.caps.revision();
    unsigned sets = fake_total_sets();
    g_if_a.assists &= ~LRO; /* external sabotage */
    g_if_a.enabled &= ~CAPLRO;
    CHECK(!L.caps.verifyActive(fake_ifnet_a(), EPOCH, 1), "active predicate fails");
    CHECK(!L.caps.verifyCold(fake_ifnet_a(), EPOCH, 1), "owned: cold fails too");
    CHECK(!L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 1),
          "idempotent ensure must validate the complete current observation");
    CHECK(!L.caps.grantLro(fake_ifnet_a(), EPOCH, 1), "a claimed-active-but-cold interface refuses grant");
    CHECK(!L.caps.withdrawLro(fake_ifnet_a(), EPOCH, 1), "withdrawal cannot mutate from a contradicted state");
    CHECK(L.caps.lroOwned(), "the obligation survives the disagreement");
    CHECK_U64(fake_total_sets(), sets, "refusals wrote nothing behind the conflict");
    CHECK_U64(L.caps.revision(), rev, "refused verification bumps nothing");
    note_rev(L.caps, "disagreement");
}

/* ---- unrestorable rollback latches the fault ----------------------------- */
void c12_unrestorable_faults() {
    scenario = "an unverifiable restoration latches the fault until finish";
    Lab L;
    cold_normal();
    REQUIRE(L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 0), "base");
    REQUIRE(L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 1), "advance");
    g_if_a.supported = CAPBASE | 0x200;                    /* valid retained extras force the */
    g_if_a.enabled = CAPBASE | 0x200;                      /* scripted explicit correction    */
    g_if_a.caps_e_fail_calls = {int(g_if_a.n_caps_e + 1)}; /* grant's enable */
    /* Fail every v4 ceiling read from the restore onward (the before-snapshot
     * read is +1). The restore's post-check read can therefore never confirm
     * the snapshot, so no revision of the unit can prove the rollback. */
    const int base_get4 = int(g_if_a.n_get4);
    for (int o = base_get4 + 2; o <= base_get4 + 12; ++o)
        g_if_a.get4_fail_calls.insert(o);
    CHECK(!L.caps.grantLro(fake_ifnet_a(), EPOCH, 1), "grant fails");
    CHECK(L.caps.faulted(), "a rollback whose verification reads cannot be performed is "
                            "unprovable and must latch the fault");
    CHECK(!L.caps.grantLro(fake_ifnet_a(), EPOCH, 1), "no grant after a fault");
    CHECK(!L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 1), "no ensure after a fault");
    CHECK(!L.caps.sample(fake_ifnet_a(), EPOCH, 1).valid, "no sample after a fault");
    CHECK(!L.caps.verifyCold(fake_ifnet_a(), EPOCH, 1), "no verify after a fault");
    CHECK(!L.caps.withdrawLro(fake_ifnet_a(), EPOCH, 1), "no withdraw after a fault");
    CHECK(!L.caps.lroOwned() || L.caps.faulted(), "an uncertain rollback may only claim the obligation defensively, "
                                                  "with the fault latched alongside it");
    L.caps.finish();
    CHECK(L.caps.faulted(), "a finished faulted unit reports the fault");
    CHECK(!L.caps.grantLro(fake_ifnet_a(), EPOCH, 1), "a finished unit refuses all operations");
    CHECK(!L.caps.verifyCold(fake_ifnet_a(), EPOCH, 1), "a finished unit refuses all verification");
}

/* ---- current(): coordinator-side evidence validation ---------------------- */
/* current() runs INSIDE the commit exclusion: it validates coordinator
 * bookkeeping and must perform no BSD KPI calls at all. Detecting external
 * drift belongs to sample()/verifyActive(), which run outside the
 * exclusion. The counters below prove the exclusion discipline: every
 * current() call goes through current0(), which counts EVERY BSD getter
 * (offload, supported, enabled, mtu, hdrlen and both TSO getters) across
 * BOTH PFs plus every mutating call, and fails the scenario if anything
 * at all moves during one. */
[[maybe_unused]] unsigned g_cur_reads = 0, g_cur_sets = 0;
template <class Cap> bool current0(Cap &caps, const typename Cap::Sample &smp, bool want) {
    const unsigned rd = fake_all_gets(g_if_a) + fake_all_gets(g_if_b);
    const unsigned st = fake_total_sets();
    const bool r = caps.current(fake_ifnet_a(), smp, want);
    g_cur_reads += (fake_all_gets(g_if_a) + fake_all_gets(g_if_b)) - rd;
    g_cur_sets += fake_total_sets() - st;
    return r;
}
template <class Cap> void c14_current_evidence_impl() {
    Cap caps;
    fake_reset();
    g_cur_reads = 0;
    g_cur_sets = 0;
    last_rev = 0;
    if (!caps.init()) {
        ++failures;
        printf("FAIL [current] init\n");
        return;
    }
    struct Finisher {
        Cap &c;
        ~Finisher() { c.finish(); }
    } finisher{caps};
    cold_normal();
    if (!caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 0) || !caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 1)) {
        ++failures;
        printf("FAIL [current] setup\n");
        return;
    }
    typename Cap::Sample cold_s = caps.sample(fake_ifnet_a(), EPOCH, 1);
    if (!caps.grantLro(fake_ifnet_a(), EPOCH, 1)) {
        ++failures;
        printf("FAIL [current] grant\n");
        return;
    }
    typename Cap::Sample act = caps.sample(fake_ifnet_a(), EPOCH, 1);
    REQUIRE(act.valid && act.owned, "active evidence sampled");
    REQUIRE(caps.verifyActive(fake_ifnet_a(), EPOCH, 1), "unit starts fully active");
    /* bookkeeping gates, all zero-BSD */
    CHECK(current0(caps, act, true), "fresh active evidence passes");
    CHECK(!current0(caps, act, false), "want_active must match the unit's actual ownership");
    {
        const unsigned rd = fake_all_gets(g_if_a) + fake_all_gets(g_if_b);
        const unsigned st = fake_total_sets();
        CHECK(!caps.current(fake_ifnet_b(), act, true), "ifnet identity is exact");
        g_cur_reads += (fake_all_gets(g_if_a) + fake_all_gets(g_if_b)) - rd;
        g_cur_sets += fake_total_sets() - st;
    }
    typename Cap::Sample t = act;
    t.attachment_epoch = EPOCH + 1;
    CHECK(!current0(caps, t, true), "evidence epoch must match");
    t = act;
    t.generation = 2;
    CHECK(!current0(caps, t, true), "evidence generation must match");
    t = act;
    t.owned = false;
    CHECK(!current0(caps, t, true), "evidence ownership must match the actual ownership");
    t = act;
    t.revision = 0;
    CHECK(!current0(caps, t, true), "zero revision never passes");
    t = act;
    t.tso6_ok = false;
    CHECK(!current0(caps, t, true), "both getters must be ok");
    /* LRO is modelled INDEPENDENTLY: the assist advertisement and the
     * enabled bit are separate controls; drift detection is verifyActive/
     * sample's job (they run outside the exclusion); current() must stay
     * pure bookkeeping and never consult the interface itself. */
    typename Cap::Sample recov{};
    if constexpr (has_mtu_coordinator<Cap>::value) {
        /* v7 explicit (Main/Astra): a failed FRESH read invalidates the base
         * IMMEDIATELY, so chained drifts are NOT chained observations - once
         * the base is invalid, sample()/verifyActive() refuse at the gate
         * and read NOTHING: a second back-to-back drift would never actually
         * be observed. Each contradiction flavour is therefore exercised
         * INDEPENDENTLY and ends with: exact restored state verified BEFORE
         * the renewal, ZERO setter delta DURING the renewal, a STRICT
         * revision increase, FRESH valid evidence accepted, and the prior
         * evidence STILL STALE after the renewal. */
        const unsigned sets_before = fake_total_sets();
        /* ---- enabled-only contradiction ---- */
        FakeIf keep_e;
        fake_snapshot(g_if_a, keep_e);
        g_if_a.enabled &= ~CAPLRO; /* enabled bit removed */
        const unsigned rd_e0 = fake_all_gets(g_if_a) + fake_all_gets(g_if_b);
        CHECK(!caps.verifyActive(fake_ifnet_a(), EPOCH, 1),
              "enabled-only drift: verifyActive reads the interface and is false");
        CHECK(fake_all_gets(g_if_a) + fake_all_gets(g_if_b) > rd_e0,
              "the invalidating read performed REAL getter activity");
        const unsigned rd_e1 = fake_all_gets(g_if_a) + fake_all_gets(g_if_b);
        typename Cap::Sample s_e = caps.sample(fake_ifnet_a(), EPOCH, 1);
        CHECK(!current0(caps, s_e, true), "the refused (invalid) fresh sample is rejected as evidence");
        CHECK(fake_all_gets(g_if_a) + fake_all_gets(g_if_b) == rd_e1,
              "once invalid, follow-on probes read nothing - the confound a "
              "chained second drift would silently hide");
        CHECK(!current0(caps, act, true), "v7: pre-drift evidence is rejected while the base is invalid");
        g_if_a.enabled |= CAPLRO; /* drift reversed */
        CHECK(g_if_a.assists == keep_e.assists && g_if_a.supported == keep_e.supported &&
                  g_if_a.enabled == keep_e.enabled && g_if_a.mtu == keep_e.mtu && g_if_a.tso4 == keep_e.tso4 &&
                  g_if_a.tso6 == keep_e.tso6 && g_if_a.hdrlen == keep_e.hdrlen,
              "exact restored state BEFORE the renewal (enabled-only)");
        CHECK(!caps.verifyActive(fake_ifnet_a(), EPOCH, 1), "v7: repairing the interface alone cannot re-certify an "
                                                            "invalidated base");
        const unsigned st_e = fake_total_sets();
        const uint64_t rev_e = caps.revision();
        CHECK(caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 1),
              "v7: the exact read-only renewal re-proves the active base "
              "and keeps the withdrawal obligation");
        CHECK_U64(fake_total_sets(), st_e, "the renewal performed ZERO setter calls (enabled-only)");
        CHECK(caps.revision() > rev_e, "the renewal STRICTLY increases the revision (enabled-only)");
        CHECK(caps.verifyActive(fake_ifnet_a(), EPOCH, 1), "restored unit is fully active after the re-proof");
        recov = caps.sample(fake_ifnet_a(), EPOCH, 1);
        REQUIRE(recov.valid && recov.owned, "FRESH active evidence sampled after the renewal");
        CHECK(current0(caps, recov, true), "fresh valid evidence is accepted after the base was re-proved");
        CHECK(!current0(caps, act, true), "prior evidence stays stale after the renewal");
        /* ---- assist-only contradiction (same independent shape) ---- */
        FakeIf keep_a;
        fake_snapshot(g_if_a, keep_a);
        g_if_a.assists &= ~LRO; /* advertisement removed */
        const unsigned rd_a0 = fake_all_gets(g_if_a) + fake_all_gets(g_if_b);
        CHECK(!caps.verifyActive(fake_ifnet_a(), EPOCH, 1),
              "assist-only drift: verifyActive reads the interface and is false");
        CHECK(fake_all_gets(g_if_a) + fake_all_gets(g_if_b) > rd_a0,
              "the invalidating read performed REAL getter activity");
        const unsigned rd_a1 = fake_all_gets(g_if_a) + fake_all_gets(g_if_b);
        typename Cap::Sample s_a = caps.sample(fake_ifnet_a(), EPOCH, 1);
        CHECK(!current0(caps, s_a, true), "the refused (invalid) fresh sample is rejected as evidence");
        CHECK(fake_all_gets(g_if_a) + fake_all_gets(g_if_b) == rd_a1,
              "once invalid, follow-on probes read nothing (assist-only too)");
        CHECK(!current0(caps, recov, true), "v7: the previous block's evidence is rejected while invalid");
        g_if_a.assists |= LRO; /* assist back */
        CHECK(g_if_a.assists == keep_a.assists && g_if_a.supported == keep_a.supported &&
                  g_if_a.enabled == keep_a.enabled && g_if_a.mtu == keep_a.mtu && g_if_a.tso4 == keep_a.tso4 &&
                  g_if_a.tso6 == keep_a.tso6 && g_if_a.hdrlen == keep_a.hdrlen,
              "exact restored state BEFORE the renewal (assist-only)");
        CHECK(!caps.verifyActive(fake_ifnet_a(), EPOCH, 1),
              "v7: repairing the interface alone cannot re-certify here either");
        const unsigned st_a = fake_total_sets();
        const uint64_t rev_a = caps.revision();
        CHECK(caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 1),
              "v7: the exact read-only renewal re-proves the active base");
        CHECK_U64(fake_total_sets(), st_a, "the renewal performed ZERO setter calls (assist-only)");
        CHECK(caps.revision() > rev_a, "the renewal STRICTLY increases the revision (assist-only)");
        CHECK(caps.verifyActive(fake_ifnet_a(), EPOCH, 1), "the unit is fully active after the assist-only re-proof");
        CHECK(!current0(caps, recov, true), "the PREVIOUS renewal's evidence is stale again AFTER this "
                                            "renewal (the revision moved) - pinned BEFORE overwriting it "
                                            "(the enabled block covers 'act' the same way)");
        recov = caps.sample(fake_ifnet_a(), EPOCH, 1);
        REQUIRE(recov.valid && recov.owned, "FRESH active evidence sampled after the assist-only renewal");
        CHECK(current0(caps, recov, true), "fresh valid evidence is accepted after the assist-only renewal");
        CHECK_U64(fake_total_sets(), sets_before, "both independent contradiction blocks used ZERO setters");
    } else {
        g_if_a.assists &= ~LRO; /* advertisement removed */
        CHECK(!caps.verifyActive(fake_ifnet_a(), EPOCH, 1),
              "verifyActive is false after external removal of the LRO assist bits");
        typename Cap::Sample s1 = caps.sample(fake_ifnet_a(), EPOCH, 1);
        CHECK(!current0(caps, s1, true), "fresh contradictory evidence (assist removed) is rejected");
        g_if_a.assists |= LRO;     /* assist back */
        g_if_a.enabled &= ~CAPLRO; /* enabled bit removed */
        CHECK(!caps.verifyActive(fake_ifnet_a(), EPOCH, 1),
              "verifyActive is false after external removal of the LRO enabled bits");
        typename Cap::Sample s2 = caps.sample(fake_ifnet_a(), EPOCH, 1);
        CHECK(!current0(caps, s2, true), "fresh contradictory evidence (enabled removed) is rejected");
        CHECK(current0(caps, act, true), "current() validates bookkeeping only: with the revision standing "
                                         "still it passes the old evidence because it never reads the "
                                         "interface (zero BSD counters prove this)");
        g_if_a.enabled |= CAPLRO;
        CHECK(caps.verifyActive(fake_ifnet_a(), EPOCH, 1), "restored unit is fully active");
        recov = caps.sample(fake_ifnet_a(), EPOCH, 1);
        REQUIRE(recov.valid && recov.owned, "FRESH restored evidence sampled");
        CHECK(current0(caps, recov, true), "acceptance after external drift requires FRESH restored evidence");
    }
    /* a failed mutation that rolls back VERIFIABLY still invalidates every
     * evidence sample taken before the attempt: the coordinator cannot
     * certify what it just failed to change and put back blind. */
    FakeIf keep_w;
    fake_snapshot(g_if_a, keep_w);
    g_if_a.offload_fail_calls = {int(g_if_a.n_set_offload) + 1};
    CHECK(!caps.withdrawLro(fake_ifnet_a(), EPOCH, 1), "the scripted offload write makes this withdrawal fail");
    CHECK(!caps.faulted(), "a verified rollback must not latch a fault");
    if constexpr (has_mtu_coordinator<Cap>::value) {
        /* v7 explicit: like the c9 case, the failed mutating path
         * invalidates the cached evidence even though the rollback verified;
         * re-proof renews it. (The old evidence stays stale either way.)
         * Renewal discipline is pinned the same way: exact pre-renewal
         * restoration first, zero setter delta during the renewal, strict
         * revision increase, and the pre-attempt evidence still stale after
         * it (pinned right below). */
        CHECK(!caps.verifyActive(fake_ifnet_a(), EPOCH, 1),
              "v7: the failed-with-verified-rollback path also invalidates "
              "the cached evidence");
        CHECK(g_if_a.assists == keep_w.assists && g_if_a.supported == keep_w.supported &&
                  g_if_a.enabled == keep_w.enabled && g_if_a.mtu == keep_w.mtu && g_if_a.tso4 == keep_w.tso4 &&
                  g_if_a.tso6 == keep_w.tso6 && g_if_a.hdrlen == keep_w.hdrlen,
              "exact pre-renewal restoration: the verified rollback put every "
              "word back exactly as it was before the failed withdrawal");
        const unsigned st_w = fake_total_sets();
        const uint64_t rev_w = caps.revision();
        CHECK(caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 1), "v7: read-only renewal restores the active base");
        CHECK_U64(fake_total_sets(), st_w, "the renewal performed ZERO setter calls (failed mutation)");
        CHECK(caps.revision() > rev_w, "the renewal STRICTLY increases the revision (failed mutation)");
    } else {
        CHECK(caps.verifyActive(fake_ifnet_a(), EPOCH, 1), "the unit remains fully active after the verified rollback");
    }
    CHECK(!current0(caps, recov, true), "pre-attempt evidence is invalidated by the failed mutation even "
                                        "though the rollback verified");
    /* a getter failure must be visible from the verification path: fresh
     * evidence that failed a getter never passes current() */
    g_if_a.force_get4_err = EIO;
    typename Cap::Sample broken = caps.sample(fake_ifnet_a(), EPOCH, 1);
    CHECK(!current0(caps, broken, true), "evidence from a failed getter never passes current()");
    g_if_a.force_get4_err = 0;
    /* stale revision: any later real change invalidates older evidence */
    CHECK(caps.withdrawLro(fake_ifnet_a(), EPOCH, 1), "withdraw(1)");
    CHECK(!current0(caps, recov, true), "active evidence went stale");
    CHECK(!current0(caps, cold_s, false), "pre-grant evidence is stale once the revision has moved");
    /* totals recorded AFTER the final two stale current0() calls so they
     * cover every current() call made in this scenario */
    CHECK_U64(g_cur_reads, 0u, "current() performs ZERO BSD reads across the scenario");
    CHECK_U64(g_cur_sets, 0u, "current() performs ZERO BSD writes across the scenario");
}

void c14_current_evidence() {
    scenario = "current(ifnet,evidence,want_active) evidence gates";
    if constexpr (has_current<ManagedCapabilities>::value)
        c14_current_evidence_impl<ManagedCapabilities>();
    else
        printf("skip: current() absent (older revision reached only via "
               "-DREALMLX5_CAPS_ALLOW_MISSING_CURRENT)\n");
}

/* ---- uncertain ceiling rollback retains the assists (readable) ----------- */
void c15_uncertain_rollback_retains_assists() {
    scenario = "uncertain ceiling rollback retains assists, never unreads";
    Lab L;
    fake_reset();
    g_if_a.assists = FAM;
    g_if_a.supported = (CAPBASE & ~0x40u) | 0x200;         /* corrections due, plus a valid  */
    g_if_a.enabled = (CAPBASE & ~0x40u) | 0x200;           /* retained extra forcing setter  */
    g_if_a.tso4 = g_if_a.tso6 = 0;                         /* readable zero to repair */
    g_if_a.caps_s_fail_calls = {int(g_if_a.n_caps_s + 1)}; /* after repair */
    CHECK(!L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 0),
          "a failed capability write after a ceiling repair fails the base");
    CHECK(L.caps.faulted(), "restoring the changed below-MTU ceiling is "
                            "impossible, so the uncertainty latches");
    CHECK_U64(ifnet_offload(fake_ifnet_a()), FAM,
              "rollback stops before the offload restore: the family assists "
              "are retained and no getter is made unreadable");
    uint32_t probe = 0;
    CHECK(ifnet_get_tso_mtu(fake_ifnet_a(), AF_INET, &probe) == 0 &&
              ifnet_get_tso_mtu(fake_ifnet_a(), AF_INET6, &probe) == 0,
          "both ceilings remain readable after the uncertain rollback");
    CHECK(!L.caps.lroOwned(), "no LRO obligation was ever established");
    CHECK_U64(L.caps.attachmentEpoch(), EPOCH, "the uncertain first base records the exact ifnet+epoch");
    CHECK(!L.caps.verifyCold(fake_ifnet_a(), EPOCH, 0), "a faulted unit refuses verification");
}

/* ---- forced supported-before-enabled correction after the rebuild ------ */
void c13_narrow_ordering() {
    scenario = "rebuild strips valid extras: forced supported-before-enabled correction, exact merge";
    Lab L;
    fake_reset();
    g_if_a.assists = FAM;
    g_if_a.supported = CAPBASE | 0x2000 | 0x200; /* valid unrelated extras  */
    g_if_a.enabled = CAPBASE | 0x200;            /* valid subset of same    */
    g_if_a.tso4 = g_if_a.tso6 = 65521;
    REQUIRE(L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 0), "base");
    REQUIRE(L.caps.ensureBaseOnce(fake_ifnet_a(), EPOCH, 1), "advance");
    /* 26B131: ifnet_set_offload rebuilds the capability words WHOLE from
     * its original request (+0x7c..0x108), so the implicit rebuild strips
     * the unrelated extras and the unit's explicit (req, mask) corrections
     * must restore exactly them. Both base builds ran with corrections;
     * both words are back at their exact full values: */
    CHECK_U64(g_if_a.supported, CAPBASE | 0x2000 | 0x200, "the base builds leave supported at the exact full word");
    CHECK_U64(g_if_a.enabled, CAPBASE | 0x200, "the base builds leave enabled at the exact full word");
    const size_t after_base = g_if_a.calls.size();
    REQUIRE(L.caps.grantLro(fake_ifnet_a(), EPOCH, 1), "grant");
    /* The grant drove corrections because the implicit rebuild reduced BOTH
     * words to 0x80e3 first: supported correction (0x80e3 -> 0xa2e3, xor
     * mask 0x2200) then enabled correction (0x80e3 -> 0x82e3, xor mask
     * 0x200), supported BEFORE enabled, exactly one call per setter. The
     * merge semantics (req & mask) | (old & ~mask) mean the request word
     * legitimately carries unchanged bits outside the mask - the recorded
     * req and mask are pinned exactly. */
    long fs = -1, fe = -1;
    uint32_t req_s = 0, mask_s = 0, req_e = 0, mask_e = 0;
    unsigned n_s = 0, n_e = 0;
    for (size_t i = after_base; i < g_if_a.calls.size(); ++i) {
        const std::string &c = g_if_a.calls[i];
        if (c.rfind("caps_s:", 0) != 0 && c.rfind("caps_e:", 0) != 0) continue;
        const size_t colon = c.find(':');
        const size_t slash = c.find('/');
        const uint32_t req = uint32_t(strtoul(c.c_str() + colon + 1, nullptr, 10));
        const uint32_t mask = uint32_t(strtoul(c.c_str() + slash + 1, nullptr, 10));
        CHECK(c.find("4294967295") == std::string::npos, "capability masks are narrow, never the broad 0xffffffff");
        CHECK(mask != 0xffffffffu && (mask & ~0xffffu) == 0, "capability masks stay inside the capability domains");
        CHECK((req >> 17) == 0, "requested words stay inside the kernel's 17-bit capability limit");
        if (c.rfind("caps_s:", 0) == 0) {
            ++n_s;
            if (fs < 0) {
                fs = long(i);
                req_s = req;
                mask_s = mask;
            }
        } else {
            ++n_e;
            if (fe < 0) {
                fe = long(i);
                req_e = req;
                mask_e = mask;
            }
        }
    }
    REQUIRE(fs >= 0, "the grant ran a supported correction (the rebuild made one due)");
    REQUIRE(fe >= 0, "the grant ran an enabled correction (the rebuild made one due)");
    CHECK(n_s == 1u && n_e == 1u, "exactly one correction call per setter");
    CHECK(fs < fe, "supported is corrected before enabled");
    CHECK_U64(req_s, CAPBASE | 0x2000 | 0x200 | 0x8080, "the supported request word is the exact full target");
    CHECK_U64(mask_s, 0x2200u, "the supported mask is the exact XOR of the actual-after-rebuild and target");
    CHECK_U64(req_e, CAPBASE | 0x200 | 0x8080, "the enabled request word is the exact full target");
    CHECK_U64(mask_e, 0x200u, "the enabled mask is the exact XOR of the actual-after-rebuild and target");
    CHECK_U64(g_if_a.supported, CAPBASE | 0x2000 | 0x200 | 0x8080,
              "active supported is the exact full word, extras retained");
    CHECK_U64(g_if_a.enabled, CAPBASE | 0x200 | 0x8080, "active enabled is the exact full word, extras retained");
    CHECK((g_if_a.enabled & ~g_if_a.supported) == 0,
          "enabled stays a subset of supported: nothing outside it survives");
    /* RX_CSUM: requested in the initial AND the grant offload writes even
     * though this kernel never reads it back and it contributes nothing
     * to the derived capability word. */
    bool rx_init = false, rx_grant = false;
    for (size_t i = 0; i < g_if_a.calls.size(); ++i) {
        const std::string &c = g_if_a.calls[i];
        if (c.rfind("set_offload:", 0) != 0) continue;
        const uint64_t req = strtoull(c.c_str() + 12, nullptr, 10);
        if ((req & 0x20000000ull) == 0) continue;
        if (i < after_base)
            rx_init = true;
        else
            rx_grant = true;
    }
    CHECK(rx_init, "the initial offload write requests RX_CSUM");
    CHECK(rx_grant, "the grant offload write requests RX_CSUM");
    CHECK_U64(ifnet_offload(fake_ifnet_a()) & 0x20000000ull, 0,
              "RX_CSUM never appears on readback under this kernel mask");
    CHECK(L.caps.verifyActive(fake_ifnet_a(), EPOCH, 1), "still full active");
    note_rev(L.caps, "forced correction");
    /* The kernel contract itself, pinned directly last (receipts cited in
     * the fake's header): zero derived word leaves both words alone, the
     * checksum domain rebuilds from the ORIGINAL input alone, EVERY decoded
     * KC-q request->capability pair maps in its ONE direction only, the LRO
     * bits stay independent, and each refusal stores nothing. */
    {
        const uint32_t sup0 = g_if_a.supported, en0 = g_if_a.enabled;
        CHECK(ifnet_set_offload(fake_ifnet_a(), IFNET_RX_CSUM) == 0, "the RX-only offload write returns zero");
        CHECK(g_if_a.supported == sup0 && g_if_a.enabled == en0,
              "a generated zero capability word leaves BOTH words alone");
        CHECK_U64(ifnet_offload(fake_ifnet_a()), 0, "RX_CSUM is not even stored behind the assist mask");
        CHECK(ifnet_set_offload(fake_ifnet_a(), 0x1u) == 0,
              "a true checksum-only write (bit 0: in 0x306f, no vector pair)");
        CHECK_U64(g_if_a.supported, 0x3u, "checksum 0x306f rebuilds RXCSUM|TXCSUM from the ORIGINAL input alone");
        CHECK_U64(g_if_a.enabled, 0x3u, "enabled takes the same rebuilt word");
        CHECK(ifnet_set_offload(fake_ifnet_a(), 0x1000u) == 0, "bit 12 is BOTH checksum-mask and vector input 12->13");
        CHECK_U64(g_if_a.supported, 0x2003u, "0x1000 genuinely rebuilds 0x3|0x2000, never 0x3 alone");
        CHECK_U64(g_if_a.enabled, 0x2003u, "enabled takes the same 0x2003");
        CHECK(ifnet_set_offload(fake_ifnet_a(), IFNET_LRO) == 0, "an LRO-only offload write (vector 28->7)");
        CHECK_U64(g_if_a.supported, 0x80u, "the LRO bits are independent: 0x8000 never rides on 0x80");
        CHECK(ifnet_set_offload(fake_ifnet_a(), IFNET_LRO_NUM_SEG) == 0,
              "an LRO_NUM_SEG-only offload write (vector 30->15)");
        CHECK_U64(g_if_a.supported, 0x8000u,
                  "supported rebuilds WHOLE to the single independent bit 15 "
                  "(IFCAP_LRO_NUM_SEG 0x8000): the prior word is replaced, not merged");
        /* every ADDED vector pair in the FORWARD direction
         * (23->9, 24->11, 25->12, 12->13, 13->14, 31->16, 17->2, 16->3): */
        CHECK(ifnet_set_offload(fake_ifnet_a(), (uint32_t)((1u << 23) | (1u << 24) | (1u << 25) | (1u << 12) |
                                                           (1u << 13) | (1u << 31) | (1u << 17) | (1u << 16))) == 0,
              "the forward composite write");
        CHECK_U64(g_if_a.supported, 0x17A0Fu, "forward vector: 0x3|0x4|0x8|0x200|0x800|0x1000|0x2000|0x4000|0x10000");
        CHECK_U64(g_if_a.enabled, 0x17A0Fu, "enabled takes the same forward word");
        /* the SAME bit pattern presented on the capability side must NOT
         * re-create the assist-side pairs: only checksum membership and the
         * genuinely shared request bits (12, 13, 16) fire: */
        CHECK(ifnet_set_offload(fake_ifnet_a(), (uint32_t)((1u << 9) | (1u << 11) | (1u << 12) | (1u << 13) |
                                                           (1u << 14) | (1u << 16) | (1u << 2) | (1u << 3))) == 0,
              "the reverse composite write");
        CHECK_U64(g_if_a.supported, 0x600Bu, "reverse direction: 0x3|0x2000|0x4000|0x8 exactly, never 0x17A0C");
        CHECK_U64(g_if_a.enabled, 0x600Bu, "enabled takes the same reverse word");
        CHECK(ifnet_set_capabilities_enabled(fake_ifnet_a(), 0x100u, 0x100u) == EINVAL,
              "enabled refuses a merged bit outside supported");
        CHECK_U64(g_if_a.enabled, 0x600Bu, "the refused enabled store wrote nothing");
        CHECK(ifnet_set_capabilities_supported(fake_ifnet_a(), 0x20000u, 0x20000u) == EINVAL,
              "supported refuses a merged word above 0x1ffff");
        CHECK_U64(g_if_a.supported, 0x600Bu, "the refused supported store wrote nothing");
        CHECK(ifnet_set_capabilities_supported(fake_ifnet_a(), 0x100u, 0x100u) == 0,
              "the explicit supported write accepts an in-range bit");
        CHECK_U64(g_if_a.supported, 0x610Bu, "supported moved by the merge");
        CHECK_U64(g_if_a.enabled, 0x600Bu, "explicit supported writes touch ONLY supported: enabled unchanged");
    }
}
} // namespace

int main() {
    struct Step {
        void (*fn)();
        const char *name;
    };
    const Step steps[] = {
        {c1_lifecycle_preflight, "lifecycle and preflight"},
        {c2_base_canonical_cold, "base on canonical cold"},
        {c3_generation_sequence, "generation sequence"},
        {c4_ensure_from_partial_snapshot, "partial snapshot base"},
        {c5_readable_zero_repair, "readable zero repair"},
        {c6_getter_refusals, "getter refusals"},
        {c7_rollback_flavours, "rollback flavours"},
        {c8_offload_refusal_proven_rollback, "offload refusal rollback"},
        {c9_silent_rebuild_failures, "silent rebuild failures"},
        {c10_reentrant_notification, "reentrant notification"},
        {c11_active_owned_disagreement, "active/owned disagreement"},
        {c12_unrestorable_faults, "unrestorable faults"},
        {c14_current_evidence, "current evidence gates"},
        {c15_uncertain_rollback_retains_assists, "uncertain rollback assists"},
        {c13_narrow_ordering, "narrow ordering"},
    };
    for (const Step &st : steps) {
        st.fn();
        printf("progress: %s done, %d failure(s) so far\n", st.name, failures);
        fflush(stdout);
    }
    printf("managed-capabilities fixture: %d failure(s)\n", failures);
    return failures ? 1 : 0;
}
