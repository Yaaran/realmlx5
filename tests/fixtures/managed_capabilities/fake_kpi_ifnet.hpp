/* Scriptable 26B131 ifnet store behind the fake <net/kpi_interface.h>.
 * Semantics pinned to the target kernel receipts (26B131):
 * - assists read back masked by 0xd3f330ff (RX_CSUM 0x20000000 is a
 *   request-only bit and is never readable);
 * - ifnet_set_offload (+0x3c..0x124) stores that masked word but rebuilds
 *   the capability advertisement from the ORIGINAL request, never from the
 *   stored assists: the derived word carries IFCAP_SKYWALK (0x400) from the
 *   old supported word, RXCSUM|TXCSUM whenever the request touches the
 *   checksum mask 0x306f, and IFNET_TSO_IPV4/6, IFNET_LRO and
 *   IFNET_LRO_NUM_SEG each independently.  A derived word of zero leaves
 *   BOTH capability words alone (+0xec).  Otherwise supported is rebuilt
 *   whole from the derived word (+0x108) - arbitrary strays inside the
 *   17-bit capability space do not survive - and enabled then receives the
 *   kernel's own set_capabilities_enabled(derived, 0x1ffff) merge (+0x114)
 *   whose result the offload setter IGNORES: it still returns zero.
 *   Model scope: the derived word is modelled for EVERY decoded pair -
 *   the checksum domain 0x306f -> RXCSUM|TXCSUM plus the twelve KC-q
 *   request-bit -> capability-bit mappings (23->9, 24->11, 25->12, 12->13,
 *   13->14, 31->16, 21->5, 22->6, 28->7, 17->2, 30->15, 16->3), all one
 *   direction.  A derived word of zero leaves BOTH words alone (+0xec).
 *   Otherwise supported is rebuilt WHOLE from the derived word (+0x108) -
 *   arbitrary strays inside the 17-bit capability space do not survive -
 *   and enabled then receives the kernel's own set_capabilities_enabled(derived,
 *   0x1ffff) merge (+0x114) whose result the offload setter IGNORES: it still
 *   returns zero.
 * - capability setters merge (requested & mask) | (old & ~mask) and refuse
 *   (EINVAL) a merged word above 0x1ffff; the enabled setter additionally
 *   refuses (bics wzr, merged, supported = merged & ~supported) any merged
 *   bit outside supported.  The supported setter does NOT rewrite enabled.
 * - TSO getters are assist-gated (EINVAL without the family assist) and the
 *   setter accepts only [mtu,65535]; every BSD getter is counted per PF.
 * Everything here is test code; controls never abort. */
#pragma once
#include <stdint.h>
#include <functional>
#include <set>
#include <string>
#include <vector>
#include <net/kpi_interface.h>

struct FakeIf {
    /* state */
    uint32_t assists = 0, supported = 0, enabled = 0;
    uint32_t mtu = 9000, tso4 = 0, tso6 = 0;
    uint8_t hdrlen = 14;
    /* scripting (1-based ordinals of the named call) */
    std::set<int> offload_fail_calls, caps_s_fail_calls, caps_e_fail_calls;
    std::set<int> tso_set4_fail_calls, tso_set6_fail_calls;
    std::set<int> get4_fail_calls, get6_fail_calls; /* e.g. EPERM mid-transaction */
    int force_get4_err = 0, force_get6_err = 0;     /* honoured even with assist */
    std::function<void()> on_caps_supported;        /* SYNTHETIC reentry hook: a
                                                * test model of the reentry
                                                * window; NOT evidence that
                                                * the real kernel notifies
                                                * BSD at this point */
    /* evidence: every mutating call AND every BSD getter, per PF */
    unsigned n_set_offload = 0, n_caps_s = 0, n_caps_e = 0, n_get4 = 0, n_get6 = 0, n_set4 = 0, n_set6 = 0;
    unsigned n_off_get = 0, n_sup_get = 0, n_en_get = 0, n_mtu_get = 0, n_hdrlen_get = 0;
    std::vector<std::string> calls;
    /* ---- isolated MTU-fixture world (test_managed_capabilities_mtu.cpp) ----
     * The production MTU coordinator NEVER publishes the live MTU; its one
     * commit callback performs the single definitive publication plus the two
     * readbacks OUTSIDE the coordinator. fake_publish_mtu() models that
     * publication (interface MTU and the framework max-transfer-unit readback
     * land together; a scripted ordinal refuses it and leaves BOTH unchanged).
     * max_tu and n_mtu_set are TEST-MODEL state, not claimed 26B131 KPI
     * receipts, and are deliberately OUTSIDE fake_total_sets()/fake_all_gets()
     * so every historical v6 count stays untouched.
     * The rendezvous hooks are TEST SCHEDULING seams inside the scripted
     * store, used only to pin interleavings deterministically. They assert
     * NOTHING about BSD - unlike on_caps_supported above, which stands in
     * SYNTHETICALLY for a possible kernel notification (a model, never
     * evidence about the real kernel). Hook discipline: a hook callable must
     * NEVER reassign its own std::function slot while live (destroying the
     * callable during its own call is UB); fixtures therefore install
     * one-shot guards INSIDE the lambda and clear the slot from outside,
     * after the observed operation has returned. */
    /* The model seeds max_tu (framework max-transfer-unit readback) WITH the
     * actual old interface MTU: cold default 9000 matches the default store;
     * a successful publication moves BOTH words together, a refusal moves
     * NEITHER. */
    uint32_t max_tu = 9000;
    unsigned n_mtu_set = 0;
    std::set<int> mtu_set_fail_calls;      /* ordinals of fake_publish_mtu */
    std::function<void()> on_offload_read; /* runs inside ifnet_offload()  */
    std::function<void()> on_mtu_read;     /* runs inside ifnet_mtu()      */
    std::function<void()> on_caps_s_entry; /* runs inside the caps_s write */
};

extern FakeIf g_if_a, g_if_b;
void fake_reset(void);
struct fake_ifnet;
ifnet_t fake_ifnet_a(void);
ifnet_t fake_ifnet_b(void);
unsigned fake_total_sets(void);             /* every mutating KPI call */
unsigned fake_all_gets(const FakeIf &f);    /* every BSD getter on one PF */
void fake_snapshot(FakeIf &f, FakeIf &out); /* copy state only */
/* MTU-fixture model helpers (see the FakeIf MTU-world block): NOT kernel
 * KPIs. fake_publish_mtu() is the single definitive BSD publication the
 * coordinator itself never performs; fake_framework_max_tu() is the
 * framework-side readback. */
bool fake_publish_mtu(ifnet_t ifp, uint32_t mtu);
uint32_t fake_framework_max_tu(ifnet_t ifp);
