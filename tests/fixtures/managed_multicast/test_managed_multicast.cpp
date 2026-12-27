/* Managed multicast state fixture for the v6 public RdmaNetwork API.
 *
 * The production managed code is run verbatim: extract_managed_multicast.py
 * copies the v6 declarations, the row parser and every managed_* definition
 * out of the patched tree, and the normalizer comes from the real
 * driver/kext/managed_multicast.hpp. Only the BSD multicast list, the firmware
 * callback and IOSimpleLock are faked (fake_multicast_bsd.cpp). No sleeps,
 * no aborting controls, no live operations.
 *
 * Against the v6 chain every check passes. Against the superseded v5 chain
 * the same binary is the negative control: the cold capture -> new_steering
 * -> apply run is NOT reconciled there, ordinary lists authorize cold
 * steering, an active generation accepts an initial seed, an empty seed
 * inherits the old mode, a null list is freed, a retire keeps firmware
 * failure at generation zero and a recovery keeps withdrawal-failure
 * evidence. Those failures are the point of the control run.
 */
#include <net/if_dl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <vector>

#include "fake_multicast_kernel.hpp"
#include "cx5_ethernet_queue.hpp"
#include "managed_multicast.hpp"

namespace cx5_native {
#include "generated_network_path.inc"
#include "generated_managed_structs.inc"

/* The class assembles ONLY extracted declarations plus one test seam. The
 * extracted member definitions below compile against it unchanged. */
class RdmaNetwork {
public:
#include "generated_managed_api.inc"
    /* production installs the path via bind(); the harness reaches the same
     * extracted member to wire the fake firmware callback. */
    NetworkDataPath *path_for_testing() { return &path_; }

private:
#include "generated_managed_private.inc"
#include "generated_managed_fields.inc"
#include "generated_managed_support.inc"
};

#include "generated_managed_impl.inc"
} // namespace cx5_native

namespace {
using cx5_native::ManagedMulticastStatus;
using cx5_native::RdmaNetwork;

int failures = 0;
const char *scenario = "";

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

const uint8_t HCA[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
const uint8_t ALL_NODES[6] = {0x33, 0x33, 0x00, 0x00, 0x00, 0x01};
const uint8_t SOLICITED[6] = {0x33, 0x33, 0xff, 0x33, 0x44, 0x55};
const uint8_t EAPOL[6] = {0x01, 0x80, 0xc2, 0x00, 0x00, 0x03};

void ip4(int i, uint8_t m[6]) {
    m[0] = 0x01;
    m[1] = 0x00;
    m[2] = 0x5e;
    m[3] = 0x00;
    m[4] = 0x00;
    m[5] = (uint8_t)i;
}
std::string t6(const uint8_t m[6]) {
    char b[18];
    snprintf(b, sizeof b, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
    return b;
}
std::string ip4_text(int i) {
    uint8_t m[6];
    ip4(i, m);
    return t6(m);
}

FakeRowSpec link(const uint8_t mac[6]) {
    FakeRowSpec r{};
    r.family = FR_AF_LINK;
    memcpy(r.mac, mac, 6);
    r.alen = 6;
    r.len_override = -1;
    return r;
}
FakeRowSpec alen(const uint8_t mac[6], unsigned a) {
    FakeRowSpec r = link(mac);
    r.alen = a;
    return r;
}
FakeRowSpec slen(const uint8_t mac[6], unsigned s, int len) {
    FakeRowSpec r = link(mac);
    r.slen = s;
    r.len_override = len;
    return r;
}
FakeRowSpec lenset(const uint8_t mac[6], int len) {
    FakeRowSpec r = link(mac);
    r.len_override = len;
    return r;
}
FakeRowSpec copyfail(const uint8_t mac[6]) {
    FakeRowSpec r = link(mac);
    r.copy_fail = 1;
    return r;
}
FakeRowSpec unspec(const uint8_t mac[6], int len = -1) {
    FakeRowSpec r{};
    r.family = FR_AF_UNSPEC;
    memcpy(r.mac, mac, 6);
    r.len_override = len;
    return r;
}
FakeRowSpec otherrow(int fam) {
    FakeRowSpec r{};
    r.family = FR_OTHER;
    r.other_family = fam;
    r.len_override = -1;
    return r;
}

std::vector<std::string> fw() {
    int n = 0;
    const char *const *p = fake_firmware_log(&n);
    return std::vector<std::string>(p, p + n);
}
void expect_fw(const std::vector<std::string> &want, const char *msg) {
    const std::vector<std::string> got = fw();
    if (got == want) return;
    ++failures;
    printf("FAIL [%s] %s (line %d)\n  want:", scenario, msg, __LINE__);
    for (const std::string &s : want)
        printf(" [%s]", s.c_str());
    printf("\n  got:");
    for (const std::string &s : got)
        printf(" [%s]", s.c_str());
    printf("\n");
}

struct Lab {
    RdmaNetwork net;
    ifnet_t iface;
    Lab() : iface(reinterpret_cast<ifnet_t>(this)) {
        fake_reset();
        CHECK(net.managed_init(HCA), "managed_init accepts the HCA mac");
        net.path_for_testing()->multicast = &fixture_multicast_cb;
    }
    ~Lab() { net.managed_finish(); }
    ManagedMulticastStatus st() {
        ManagedMulticastStatus s = net.managed_multicast_status();
        CHECK(!s.applying, "no call returns still applying");
        return s;
    }
};

void row_ip4(int i) {
    uint8_t m[6];
    ip4(i, m);
    FakeRowSpec r = link(m);
    fake_add_row(&r);
}

/* ---- v6: the cold chain reconciles before any other replacement ---- */
void s1_cold_first_reconciliation() {
    scenario = "cold seed, new steering, apply: reconciled with no mode call";
    Lab L;
    row_ip4(1);
    {
        FakeRowSpec r = link(ALL_NODES);
        fake_add_row(&r);
    }
    {
        FakeRowSpec r = link(SOLICITED);
        fake_add_row(&r);
    }
    row_ip4(2);
    {
        FakeRowSpec r = link(EAPOL);
        fake_add_row(&r);
    }
    CHECK(L.net.managed_multicast_capture(L.iface, true), "initial capture accepts a validated cold seed");
    ManagedMulticastStatus s = L.st();
    CHECK(s.mode, "a non-empty cold seed infers mode on without any set_mode");
    CHECK(!s.list_pending && !s.invalid, "seed settles pending and invalid");
    CHECK(s.accepted_list != 0, "seed is accepted");
    CHECK_U64(s.accepted_list, s.latest_list, "accepted is the latest list");
    CHECK_U64(s.generation, 0, "still no steering generation");
    CHECK_U64(s.list_generation, 0, "cold seed keeps list generation zero");

    const uint64_t g = L.net.managed_new_steering();
    CHECK(g != 0, "cold seed token authorizes new steering");
    s = L.st();
    CHECK_U64(s.generation, g, "steering adopted the generation");
    CHECK_U64(s.list_generation, g, "the first steering adopts the seed for G");

    CHECK(L.net.managed_multicast_apply(g), "apply publishes the cold seed");
    expect_fw({"join " + ip4_text(1), "join " + ip4_text(2)}, "mandatory and link-control rows never reach firmware");
    s = L.st();
    CHECK_U64(s.applied_work, s.work, "apply accounted every revision");
    CHECK(s.reconciled, "cold capture -> new_steering -> apply is reconciled before any "
                        "other replacement");
    CHECK(!s.firmware_failure.valid && !s.withdrawal_failure.valid, "clean chain reports no failure evidence");

    uint8_t gs[2][6];
    ip4(2, gs[0]);
    ip4(1, gs[1]);
    CHECK(L.net.managed_multicast_replace(gs, 2), "reordered replacement is accepted");
    CHECK(L.net.managed_multicast_apply(g), "reordered apply succeeds");
    s = L.st();
    CHECK(s.reconciled, "reordered set reconciles: delta is set-based");
}

/* ---- ordinary lists never authorize cold steering ---- */
void s2_ordinary_lists_do_not_authorize() {
    scenario = "replace and capture(false) cannot authorize cold steering";
    Lab L;
    uint8_t one[1][6];
    ip4(1, one[0]);
    CHECK(!L.net.managed_multicast_apply(1), "nothing to apply before seeds");
    CHECK(L.net.managed_multicast_replace(one, 1), "ordinary replacement ok");
    CHECK(L.net.managed_new_steering() == 0, "a replacement alone never authorizes cold steering");
    CHECK(!L.st().mode, "a replacement alone cannot seed the mode");
    row_ip4(1);
    CHECK(L.net.managed_multicast_capture(L.iface, false), "capture(false) accepted");
    CHECK(L.net.managed_new_steering() == 0, "capture(false) alone never authorizes cold steering");
    CHECK(!L.st().mode, "capture(false) cannot seed the mode");
    CHECK(L.net.managed_multicast_capture(L.iface, true), "the real initial capture still works");
    CHECK(L.st().mode, "the validated cold seed infers mode on");
    const uint64_t g = L.net.managed_new_steering();
    CHECK(g != 0, "steering after the initial capture");
    CHECK(L.net.managed_multicast_apply(g), "apply publishes");
    expect_fw({"join " + ip4_text(1)}, "exactly the seeded group joins");

    /* a newer ordinary attempt invalidates an older cold seed */
    Lab M;
    uint8_t two[1][6];
    ip4(2, two[0]);
    FakeRowSpec ign = otherrow(AF_INET); /* ignored: yields an empty seed */
    fake_add_row(&ign);
    CHECK(M.net.managed_multicast_capture(M.iface, true), "cold seed on M");
    CHECK(M.net.managed_multicast_replace(two, 1), "an ordinary replacement runs after the cold seed");
    CHECK(M.net.managed_new_steering() == 0, "the replacement invalidated the older cold seed token");
}

/* ---- retirement: no reuse, fresh seed required ---- */
void s3_retire_no_reuse() {
    scenario = "retirement prevents reuse and requires a fresh seed";
    Lab L;
    row_ip4(1);
    row_ip4(2);
    CHECK(L.net.managed_multicast_capture(L.iface, true), "seed");
    const uint64_t g = L.net.managed_new_steering();
    CHECK(g != 0, "steering");
    CHECK(L.net.managed_multicast_apply(g), "apply");
    CHECK(L.net.managed_retire(g), "retirement accepts the live generation");
    ManagedMulticastStatus s = L.st();
    CHECK_U64(s.generation, 0, "retired table has no generation");
    CHECK_U64(s.accepted_list, 0, "retirement invalidates the accepted seed");
    CHECK(s.latest_list > s.accepted_list, "retirement bumped the list token");
    CHECK(!L.net.managed_multicast_apply(g), "a retired generation can never be applied again");
    CHECK(!L.net.managed_multicast_withdraw(g), "a retired generation can never be withdrawn");
    CHECK(L.net.managed_new_steering() == 0, "no steering without a fresh seed");
    CHECK(!L.net.managed_retire(g), "double retirement is refused");
    CHECK(!L.net.managed_retire(0), "retiring zero is refused");
    CHECK(L.net.managed_multicast_capture(L.iface, true), "a fresh seed is accepted after retirement");
    const uint64_t g2 = L.net.managed_new_steering();
    CHECK(g2 != 0 && g2 != g, "fresh seed yields a fresh generation");
    CHECK(!L.net.managed_multicast_apply(g), "the old generation stays dead");
    CHECK(L.net.managed_multicast_apply(g2), "the fresh generation applies");
    CHECK(L.st().reconciled, "the reseeded chain reconciles like any cold chain");
}

/* ---- explicit mode beats cold; active generation rejects an initial seed ---- */
void s4_explicit_mode_and_active_initial() {
    scenario = "explicit OFF beats the cold seed; active initial is rejected";
    Lab L;
    CHECK(L.net.managed_multicast_set_mode(false), "explicit OFF accepted");
    row_ip4(1);
    CHECK(L.net.managed_multicast_capture(L.iface, true), "cold seed still stores the validated list");
    CHECK(!L.st().mode, "explicit mode beats the cold seed");
    const uint64_t g = L.net.managed_new_steering();
    CHECK(g != 0, "steering with explicit OFF");
    CHECK(L.net.managed_multicast_apply(g), "apply with mode off");
    expect_fw({}, "mode off programs nothing");
    CHECK(L.st().reconciled, "explicit-off cold chain reconciles");

    CHECK(!L.net.managed_multicast_capture(L.iface, true), "an active generation rejects an initial seed");
    ManagedMulticastStatus s = L.st();
    CHECK(s.invalid, "the rejected initial is recorded as invalid");
    CHECK(!s.list_pending, "the rejection settles pending");
    CHECK(!L.net.managed_multicast_apply(g), "refusal blocks apply");
    CHECK(L.net.managed_multicast_set_mode(true), "explicit ON");
    CHECK(!L.net.managed_multicast_apply(g), "a mode change alone does not lift the refusal");
    uint8_t one[1][6];
    ip4(1, one[0]);
    CHECK(L.net.managed_multicast_replace(one, 1), "a valid ordinary list clears the refusal");
    CHECK(L.net.managed_multicast_apply(g), "apply after the valid list");
    s = L.st();
    CHECK(!s.invalid, "the valid list cleared invalid");
    CHECK(s.reconciled, "and the table reconciles");
    expect_fw({"join " + ip4_text(1)}, "only the mode-on apply programs joins");
}

/* ---- an empty cold seed clears an inferred mode ---- */
void s5_empty_cold_seed() {
    scenario = "an empty cold seed is a real OFF";
    Lab L;
    row_ip4(1);
    CHECK(L.net.managed_multicast_capture(L.iface, true), "non-empty seed");
    CHECK(L.st().mode, "inferred on");
    /* an empty valid list: only a link-control row, skipped by the policy */
    fake_clear_rows();
    {
        FakeRowSpec r = link(EAPOL);
        fake_add_row(&r);
    }
    CHECK(L.net.managed_multicast_capture(L.iface, true), "empty cold seed");
    CHECK(!L.st().mode, "the empty cold seed clears the previously inferred mode");
    CHECK(L.net.managed_new_steering() != 0, "the empty cold seed still authorizes steering");
}

/* ---- capacity, duplicates, mandatory rows, invalid refusals ---- */
void s6_capacity_identity() {
    scenario = "15 extra groups pass, a 16th refuses, invalid keeps entries";
    Lab L;
    std::vector<std::string> want_joins;
    for (int i = 1; i <= 15; ++i) {
        row_ip4(i);
        want_joins.push_back("join " + ip4_text(i));
    }
    {
        FakeRowSpec r = link(ALL_NODES);
        fake_add_row(&r);
    }
    {
        FakeRowSpec r = link(SOLICITED);
        fake_add_row(&r);
    }
    {
        FakeRowSpec r = link(EAPOL);
        fake_add_row(&r);
    }
    row_ip4(3); /* duplicate row */
    CHECK(L.net.managed_multicast_capture(L.iface, true), "15 distinct groups with duplicates and mandatory rows pass");
    CHECK(!L.st().invalid, "no invalidity at exactly 15");
    const uint64_t g = L.net.managed_new_steering();
    CHECK(g != 0, "steering");
    CHECK(L.net.managed_multicast_apply(g), "apply");
    expect_fw(want_joins, "dedup happened, mandatory and link-control rows never joined");
    CHECK(L.st().reconciled, "15-group table reconciles");

    uint8_t g16[16][6];
    for (int i = 0; i < 15; ++i)
        ip4(i + 1, g16[i]);
    ip4(200, g16[15]);
    CHECK(!L.net.managed_multicast_replace(g16, 16), "a sixteenth distinct group refuses the whole replacement");
    ManagedMulticastStatus s = L.st();
    CHECK(s.invalid, "the refusal is recorded");
    CHECK(s.latest_list != s.accepted_list, "only the latest token moved");
    CHECK(s.applied_work < s.work, "applied lags the refused revision");
    CHECK(!L.net.managed_multicast_apply(g), "the refusal blocks apply");
    fake_firmware_clear_log();
    CHECK(!L.net.managed_multicast_withdraw(g), "withdrawal without mode off is refused: live entries untouched");
    expect_fw({}, "nothing was programmed behind the refusal");

    /* explicit OFF after the refusal: the live entries leave exactly once */
    CHECK(L.net.managed_multicast_set_mode(false), "explicit OFF");
    std::vector<std::string> want;
    for (int i = 1; i <= 15; ++i)
        want.push_back("leave " + ip4_text(i));
    CHECK(L.net.managed_multicast_withdraw(g), "the refusal makes the OFF token eligible and the entries leave");
    expect_fw(want, "exactly the live table left, in installed order");
    CHECK(!L.net.managed_multicast_withdraw(g), "the OFF token is consumed: exactly once OFF");
    fake_firmware_clear_log();

    /* recovery through a valid ordinary list */
    CHECK(L.net.managed_multicast_set_mode(true), "explicit ON again");
    uint8_t g15[15][6];
    for (int i = 0; i < 15; ++i)
        ip4(i + 1, g15[i]);
    CHECK(L.net.managed_multicast_replace(g15, 15), "valid list accepted");
    CHECK(!L.st().invalid, "the valid list cleared the refusal");
    CHECK(L.net.managed_multicast_apply(g), "apply after recovery");
    expect_fw(want_joins, "the 15 groups rejoin");
    CHECK(L.st().reconciled, "recovered table reconciles");
}

/* ---- malformed AF_LINK/AF_UNSPEC rows fail the snapshot ---- */
void s7_malformed_rows() {
    scenario = "malformed AF_LINK/AF_UNSPEC rows refuse the capture";
    const auto variants = [](const char *name, const FakeRowSpec &bad) {
        printf("  variant %s\n", name);
        Lab L;
        row_ip4(1);
        fake_add_row(&bad);
        CHECK(!L.net.managed_multicast_capture(L.iface, true), "the malformed row fails the whole snapshot");
        ManagedMulticastStatus s = L.st();
        CHECK(s.invalid, "malformed snapshot is recorded invalid");
        CHECK(!s.list_pending, "pending settled");
        expect_fw({}, "nothing was programmed");
        CHECK(L.net.managed_new_steering() == 0, "an invalid state never authorizes steering");
    };
    uint8_t m[6];
    ip4(7, m);
    {
        FakeRowSpec b = unspec(m, 7);
        variants("AF_UNSPEC sa_len below the MAC", b);
    }
    {
        FakeRowSpec b = alen(m, 5);
        variants("AF_LINK sdl_alen != 6", b);
    }
    {
        FakeRowSpec b = slen(m, 2, 13);
        variants("AF_LINK sdl_slen beyond sdl_len", b);
    }
    {
        FakeRowSpec b = lenset(m, 10);
        variants("AF_LINK truncated before the MAC", b);
    }
    {
        FakeRowSpec b = lenset(m, 6);
        variants("AF_LINK shorter than the header", b);
    }
    {
        FakeRowSpec b = copyfail(m);
        variants("ifmaddr_address refuses the row", b);
    }
    { /* an AF_INET row is ignored, not malformed */
        Lab L;
        row_ip4(1);
        FakeRowSpec ig = otherrow(AF_INET);
        fake_add_row(&ig);
        CHECK(L.net.managed_multicast_capture(L.iface, true), "AF_INET row ignored");
        CHECK(L.net.managed_new_steering() != 0, "seed valid despite AF_INET");
    }
    { /* a well-formed AF_UNSPEC row carries a usable MAC */
        Lab L;
        uint8_t u[6];
        ip4(9, u);
        FakeRowSpec r = unspec(u);
        fake_add_row(&r);
        CHECK(L.net.managed_multicast_capture(L.iface, true), "AF_UNSPEC with a MAC is accepted");
        const uint64_t g = L.net.managed_new_steering();
        CHECK(g != 0, "steering");
        CHECK(L.net.managed_multicast_apply(g), "apply");
        expect_fw({"join " + ip4_text(9)}, "AF_UNSPEC row became a join");
    }
}

/* ---- list failures free nothing ---- */
void s8_list_failure_no_free() {
    scenario = "null or failed list: capture refuses and never frees null";
    {
        Lab L;
        fake_list_fail(1);
        CHECK(!L.net.managed_multicast_capture(L.iface, true), "a failing get refuses the capture");
        CHECK(L.st().invalid, "the failed snapshot is recorded invalid");
        const FakeCounters *c = fake_counters();
        CHECK_U64(c->get_calls, 1, "one get");
        CHECK_U64(c->free_calls, 0, "a failed get has nothing to free");
    }
    {
        Lab L;
        fake_list_null_success(1);
        CHECK(!L.net.managed_multicast_capture(L.iface, true), "null success is an error");
        CHECK(L.st().invalid, "null success is recorded invalid");
        const FakeCounters *c = fake_counters();
        CHECK_U64(c->free_null_calls, 0, "a null list is never passed to ifnet_free_multicast_list");
        CHECK_U64(c->free_calls, 0, "no free call at all for a null list");
    }
    {
        Lab L;
        CHECK(!L.net.managed_multicast_capture(nullptr, true), "a null interface is refused");
        const FakeCounters *c = fake_counters();
        CHECK_U64(c->get_calls, 0, "no snapshot attempted");
        CHECK_U64(L.st().latest_list, 0, "no list revision for a refusal");
    }
}

/* ---- firmware failure: exact prefix accounting and no re-run ---- */
void s9_prefix_accounting() {
    scenario = "failed joins keep the successful prefix exactly accounted";
    Lab L;
    row_ip4(1);
    row_ip4(2);
    row_ip4(3);
    CHECK(L.net.managed_multicast_capture(L.iface, true), "seed A,B,C");
    const uint64_t g = L.net.managed_new_steering();
    CHECK(g != 0, "steering");
    uint8_t bad[6];
    ip4(2, bad);
    fake_firmware_deny(bad, true);
    CHECK(!L.net.managed_multicast_apply(g), "a refused join fails the apply");
    expect_fw({"join " + ip4_text(1), "join " + ip4_text(2)}, "A joined, B was attempted, C was never attempted");
    ManagedMulticastStatus s = L.st();
    CHECK(s.firmware_failure.valid, "the firmware failure is recorded");
    CHECK_U64(s.firmware_failure.generation, g, "the failure names the actual generation, not zero");
    CHECK_U64(s.firmware_failure.list, s.accepted_list, "the failure names the attempted list");
    CHECK(s.firmware_failure.work != 0, "the failure names the work");
    CHECK_U64(s.applied_work, 0, "nothing was accounted as applied");
    CHECK(!s.reconciled, "a failed apply is not reconciled");
    fake_firmware_clear_log();
    CHECK(!L.net.managed_multicast_apply(g), "the failed list is not re-run under the same token");
    expect_fw({}, "the same-list refusal programs nothing");

    uint8_t abc[3][6];
    ip4(1, abc[0]);
    ip4(2, abc[1]);
    ip4(3, abc[2]);
    CHECK(L.net.managed_multicast_replace(abc, 3), "new valid list");
    CHECK(L.net.managed_multicast_apply(g), "a newer valid list recovers the failed table");
    expect_fw({"join " + ip4_text(2), "join " + ip4_text(3)},
              "only the missing B and C join: A stays installed, never rejoin");
    s = L.st();
    CHECK(!s.firmware_failure.valid, "success clears the firmware ledger");
    CHECK(s.reconciled, "recovered and reconciled");
    fake_firmware_clear_log();

    uint8_t onlya[1][6];
    ip4(1, onlya[0]);
    CHECK(L.net.managed_multicast_replace(onlya, 1), "shrink to A");
    CHECK(L.net.managed_multicast_apply(g), "apply the shrink");
    expect_fw({"leave " + ip4_text(2), "leave " + ip4_text(3)}, "the delta leaves exactly B and C in installed order");
    CHECK(L.st().reconciled, "shrink reconciled");
}

/* ---- firmware failure never survives as a generation-zero report ---- */
void s10_failure_not_reported_at_zero() {
    scenario = "retirement clears firmware failure; it is never seen at gen 0";
    Lab L;
    row_ip4(1);
    CHECK(L.net.managed_multicast_capture(L.iface, true), "seed");
    const uint64_t g = L.net.managed_new_steering();
    CHECK(g != 0, "steering");
    uint8_t bad[6];
    ip4(1, bad);
    fake_firmware_deny(bad, true);
    CHECK(!L.net.managed_multicast_apply(g), "apply fails on firmware");
    ManagedMulticastStatus s = L.st();
    CHECK(s.firmware_failure.valid, "failure recorded while live");
    CHECK_U64(s.firmware_failure.generation, g, "with the actual generation");
    CHECK(L.net.managed_retire(g), "retirement");
    s = L.st();
    CHECK_U64(s.generation, 0, "generation is zero after retirement");
    CHECK(!s.firmware_failure.valid, "failure evidence never outlives the generation it names");
}

/* ---- withdrawal: snapshot failure identity, consumed OFF, recovery ---- */
void s11_withdrawal_ledger() {
    scenario = "withdrawal failure identities, consumed OFF, clean recovery";
    Lab L;
    row_ip4(1);
    row_ip4(2);
    CHECK(L.net.managed_multicast_capture(L.iface, true), "seed A,B");
    const uint64_t g = L.net.managed_new_steering();
    CHECK(g != 0, "steering");
    CHECK(L.net.managed_multicast_apply(g), "apply joins A,B");
    fake_firmware_clear_log();

    /* create a refusal so an OFF token becomes eligible: a bad replacement */
    uint8_t g16[16][6];
    for (int i = 0; i < 15; ++i)
        ip4(i + 1, g16[i]);
    ip4(200, g16[15]);
    CHECK(!L.net.managed_multicast_replace(g16, 16), "sixteenth refuses");
    CHECK(L.net.managed_multicast_set_mode(false), "explicit OFF");
    const uint64_t work_at_off = L.st().work;

    uint8_t deny[6];
    ip4(1, deny);
    fake_firmware_deny(deny, false); /* refuse the first leave */
    CHECK(!L.net.managed_multicast_withdraw(g), "a failed withdrawal reports failure");
    expect_fw({"leave " + ip4_text(1)}, "the leave prefix stops at the first refusal");
    ManagedMulticastStatus s = L.st();
    CHECK(s.withdrawal_failure.valid, "the withdrawal failure is recorded");
    CHECK_U64(s.withdrawal_failure.generation, g, "with the attempted generation");
    CHECK(s.withdrawal_failure.off_revision != 0, "naming the consumed OFF revision");
    CHECK_U64(s.withdrawal_failure.work, work_at_off, "recording the work attempted at consumption");
    CHECK(!L.net.managed_multicast_withdraw(g), "the consumed OFF is never re-run, even after failure");
    expect_fw({"leave " + ip4_text(1)}, "at most one OFF attempt per intent");

    /* a successful apply of a later valid list clears both ledgers */
    uint8_t ab[2][6];
    ip4(1, ab[0]);
    ip4(2, ab[1]);
    CHECK(L.net.managed_multicast_replace(ab, 2), "valid replacement");
    fake_firmware_clear_log();
    CHECK(L.net.managed_multicast_apply(g), "a newer valid list applies despite the withdrawal failure");
    expect_fw({"leave " + ip4_text(1), "leave " + ip4_text(2)}, "mode is still off: the live entries leave cleanly");
    s = L.st();
    CHECK(!s.withdrawal_failure.valid, "a successful apply clears the withdrawal ledger");
    CHECK(!s.firmware_failure.valid, "and no firmware ghost remains");
    CHECK(s.reconciled, "the table is reconciled after recovery");
}

void s12_controls() {
    scenario = "fixture controls";
    CHECK(fake_lock_violations() == 0, "the extracted code never deadlocks or unlocks unbalancedly");
}
} // namespace

int main() {
    s1_cold_first_reconciliation();
    s2_ordinary_lists_do_not_authorize();
    s3_retire_no_reuse();
    s4_explicit_mode_and_active_initial();
    s5_empty_cold_seed();
    s6_capacity_identity();
    s7_malformed_rows();
    s8_list_failure_no_free();
    s9_prefix_accounting();
    s10_failure_not_reported_at_zero();
    s11_withdrawal_ledger();
    s12_controls();
    printf("managed-multicast fixture: %d failure(s)\n", failures);
    return failures ? 1 : 0;
}
