/* Scriptable 26B131 ifnet store behind the fake <net/kpi_interface.h>.
 * Behaviour mirrors the target-kernel receipts (see the header); no
 * production implementation is copied. */
#include "fake_kpi_ifnet.hpp"
#include <net/kpi_interface.h>
#include <net/if.h>
#include <string.h>

FakeIf g_if_a, g_if_b;

struct fake_ifnet {
    FakeIf *self;
};
static fake_ifnet FA = {&g_if_a}, FB = {&g_if_b};

ifnet_t fake_ifnet_a(void) {
    return &FA;
}
ifnet_t fake_ifnet_b(void) {
    return &FB;
}

void fake_reset(void) {
    g_if_a = FakeIf{};
    g_if_b = FakeIf{};
}

unsigned fake_total_sets(void) {
    const FakeIf *fs[] = {&g_if_a, &g_if_b};
    unsigned n = 0;
    for (const FakeIf *f : fs)
        n += f->n_set_offload + f->n_caps_s + f->n_caps_e + f->n_set4 + f->n_set6;
    return n;
}

unsigned fake_all_gets(const FakeIf &f) {
    return f.n_get4 + f.n_get6 + f.n_off_get + f.n_sup_get + f.n_en_get + f.n_mtu_get + f.n_hdrlen_get;
}

void fake_snapshot(FakeIf &f, FakeIf &out) {
    out.assists = f.assists;
    out.supported = f.supported;
    out.enabled = f.enabled;
    out.mtu = f.mtu;
    out.tso4 = f.tso4;
    out.tso6 = f.tso6;
    out.hdrlen = f.hdrlen;
}

namespace {
uint32_t family_bit(sa_family_t fam) {
    return fam == AF_INET ? IFNET_TSO_IPV4 : IFNET_TSO_IPV6;
}
bool scripted(const std::set<int> &calls, unsigned ordinal) {
    return calls.find(int(ordinal)) != calls.end();
}
FakeIf *store(ifnet_t ifp) {
    return ifp ? ifp->self : nullptr;
}
} // namespace

uint32_t ifnet_offload(ifnet_t ifp) {
    FakeIf *f = store(ifp);
    if (!f) return 0;
    ++f->n_off_get;
    if (f->on_offload_read)
        f->on_offload_read(); /* TEST rendezvous seam only:
                                                    * scheduling, no semantics;
                                                    * production readSample()
                                                    * consults this getter
                                                    * FIRST, before supported,
                                                    * enabled and MTU */
    return f->assists & FAKE_IFNET_ASSIST_MASK;
}

/* 26B131 ifnet_set_offload (receipts: net-contract ifnet_set_offload.log).
 * The masked assist word comes from the ORIGINAL request (+0x3c-48); the
 * capability words are rebuilt from that same ORIGINAL request, not from
 * the stored assists (+0x7c..0xe8): 0x400 carries over from the old
 * supported word, the checksum mask 0x306f implies RXCSUM|TXCSUM, and every
 * decoded KC-q request->capability pair ORs in (23->9, 24->11, 25->12,
 * 12->13, 13->14, 31->16, 21->5, 22->6, 28->7, 17->2, 30->15, 16->3; the
 * TSO4/TSO6/LRO/LRO_NUM_SEG pair is 21->5, 22->6, 28->7, 30->15; one
 * direction only). A derived word of zero leaves both
 * capability words untouched (+0xec); otherwise supported is stored WHOLE
 * (+0x100-108, only when the old supported has no bits above 0x1ffff) and
 * enabled receives the internal set_capabilities_enabled(derived, 0x1ffff)
 * merge (+0x114) whose outcome this setter IGNORES - it returns 0 even
 * when that merge was refused. */
errno_t ifnet_set_offload(ifnet_t ifp, ifnet_offload_t requested) {
    FakeIf *f = store(ifp);
    if (!f) return EINVAL;
    ++f->n_set_offload;
    f->calls.push_back("set_offload:" + std::to_string(requested));
    if (scripted(f->offload_fail_calls, f->n_set_offload)) return EINVAL;
    const uint32_t req = uint32_t(requested);
    f->assists = req & FAKE_IFNET_ASSIST_MASK; /* RX stripped */
    uint32_t derived = f->supported & 0x400u;  /* SKYWALK carried  */
    if (req & 0x306fu) derived |= IFCAP_RXCSUM | IFCAP_TXCSUM;
    /* KC q constants, _ifnet_set_offload +0x90..e8 (0xfffffe000700fb20):
     * each original-request bit index ORs its capability bit index into the
     * derived word - decoded and applied for EVERY pair, uint32_t only.
     * (21->5, 22->6, 28->7 and 30->15 are the TSO4/TSO6/LRO/LRO_NUM_SEG
     * pair the earlier model already carried; the remaining eight are the
     * additions. Mappings are one-directional: capability-side request
     * bits never reproduce assist-side bits.) */
    static const uint32_t kReqBits[] = {1u << 23, 1u << 24, 1u << 25, 1u << 12, 1u << 13, 1u << 31,
                                        1u << 21, 1u << 22, 1u << 28, 1u << 17, 1u << 30, 1u << 16};
    static const uint32_t kCapBits[] = {1u << 9, 1u << 11, 1u << 12, 1u << 13, 1u << 14, 1u << 16,
                                        1u << 5, 1u << 6,  1u << 7,  1u << 2,  1u << 15, 1u << 3};
    for (unsigned i = 0; i < sizeof(kReqBits) / sizeof(kReqBits[0]); ++i)
        if (req & kReqBits[i]) derived |= kCapBits[i];
    if (derived == 0) return 0;                            /* zero word: both words alone */
    if ((f->supported >> 17) == 0) f->supported = derived; /* whole rebuild */
    const uint32_t merged = (derived & 0x1ffffu) | (f->enabled & ~0x1ffffu);
    if ((merged >> 17) == 0 && (merged & ~f->supported) == 0) f->enabled = merged; /* internal merge; result is  */
    return 0;                                                                      /* IGNORED, zero is returned  */
}

uint32_t ifnet_capabilities_supported(ifnet_t ifp) {
    FakeIf *f = store(ifp);
    if (!f) return 0;
    ++f->n_sup_get;
    return f->supported;
}
uint32_t ifnet_capabilities_enabled(ifnet_t ifp) {
    FakeIf *f = store(ifp);
    if (!f) return 0;
    ++f->n_en_get;
    return f->enabled;
}

/* 26B131 ifnet_set_capabilities_supported (+0x28-44): merge
 * (requested & mask) | (old & ~mask); a merged word above 0x1ffff is
 * refused EINVAL; enabled is NOT rewritten. */
errno_t ifnet_set_capabilities_supported(ifnet_t ifp, uint32_t requested, uint32_t mask) {
    FakeIf *f = store(ifp);
    if (!f) return EINVAL;
    ++f->n_caps_s;
    f->calls.push_back("caps_s:" + std::to_string(requested) + "/" + std::to_string(mask));
    if (f->on_caps_s_entry)
        f->on_caps_s_entry(); /* TEST rendezvous seam only:
                                                    * scheduling, no semantics */
    if (scripted(f->caps_s_fail_calls, f->n_caps_s)) return EINVAL;
    const uint32_t merged = (requested & mask) | (f->supported & ~mask);
    if ((merged >> 17) != 0) return EINVAL; /* > 0x1ffff refused */
    f->supported = merged;
    if (f->on_caps_supported) f->on_caps_supported(); /* SYNTHETIC reentry hook (test model) */
    return 0;
}

/* 26B131 ifnet_set_capabilities_enabled (+0x40-60): the same merge; a
 * merged word above 0x1ffff is refused, and bics wzr, merged, supported
 * (merged & ~supported) refuses any merged bit outside supported. */
errno_t ifnet_set_capabilities_enabled(ifnet_t ifp, uint32_t requested, uint32_t mask) {
    FakeIf *f = store(ifp);
    if (!f) return EINVAL;
    ++f->n_caps_e;
    f->calls.push_back("caps_e:" + std::to_string(requested) + "/" + std::to_string(mask));
    if (scripted(f->caps_e_fail_calls, f->n_caps_e)) return EINVAL;
    const uint32_t merged = (requested & mask) | (f->enabled & ~mask);
    if ((merged >> 17) != 0 || (merged & ~f->supported) != 0) return EINVAL; /* outside-supported  */
    f->enabled = merged;                                                     /* bits are refused */
    return 0;
}

unsigned int ifnet_mtu(ifnet_t ifp) {
    FakeIf *f = store(ifp);
    if (!f) return 0;
    ++f->n_mtu_get;
    if (f->on_mtu_read)
        f->on_mtu_read(); /* TEST rendezvous seam only:
                                             * scheduling, no semantics */
    return f->mtu;
}
uint8_t ifnet_hdrlen(ifnet_t ifp) {
    FakeIf *f = store(ifp);
    if (!f) return 0;
    ++f->n_hdrlen_get;
    return f->hdrlen;
}

errno_t ifnet_get_tso_mtu(ifnet_t ifp, sa_family_t family, uint32_t *tso) {
    FakeIf *f = store(ifp);
    if (!f || !tso) return EINVAL;
    const bool v4 = family == AF_INET;
    if (v4)
        ++f->n_get4;
    else
        ++f->n_get6;
    f->calls.push_back(std::string("get_tso:") + (v4 ? "4" : "6"));
    if (scripted(v4 ? f->get4_fail_calls : f->get6_fail_calls, v4 ? f->n_get4 : f->n_get6)) return EPERM;
    const int forced = v4 ? f->force_get4_err : f->force_get6_err;
    if (forced) return errno_t(forced);
    if (!(f->assists & family_bit(family))) return EINVAL; /* assist-gated */
    *tso = v4 ? f->tso4 : f->tso6;
    return 0;
}

errno_t ifnet_set_tso_mtu(ifnet_t ifp, sa_family_t family, uint32_t tso) {
    FakeIf *f = store(ifp);
    if (!f) return EINVAL;
    const bool v4 = family == AF_INET;
    if (v4)
        ++f->n_set4;
    else
        ++f->n_set6;
    f->calls.push_back("set_tso:" + std::to_string(tso) + (v4 ? "4" : "6"));
    if (scripted(v4 ? f->tso_set4_fail_calls : f->tso_set6_fail_calls, v4 ? f->n_set4 : f->n_set6)) return EINVAL;
    if (!(f->assists & family_bit(family))) return EINVAL; /* assist-gated */
    if (tso < f->mtu || tso > 65535u) return EINVAL;       /* [mtu,65535] */
    if (v4)
        f->tso4 = tso;
    else
        f->tso6 = tso;
    return 0;
}

/* ---- MTU-fixture model helpers (test_managed_capabilities_mtu.cpp only) ----
 * NOT kernel KPIs and never called by production: fake_publish_mtu models the
 * ONE definitive BSD publication the commit callback performs outside the
 * coordinator. Interface MTU and the framework max-transfer-unit readback are
 * modelled to land together; a scripted ordinal refuses the publication and
 * leaves BOTH unchanged. Excluded from fake_total_sets()/fake_all_gets() by
 * design, so historical v6 evidence is untouched. */
bool fake_publish_mtu(ifnet_t ifp, uint32_t mtu) {
    FakeIf *f = store(ifp);
    if (!f) return false;
    ++f->n_mtu_set;
    f->calls.push_back("mtu_publish:" + std::to_string(mtu));
    if (scripted(f->mtu_set_fail_calls, f->n_mtu_set)) return false;
    f->mtu = mtu;
    f->max_tu = mtu;
    return true;
}

uint32_t fake_framework_max_tu(ifnet_t ifp) {
    const FakeIf *f = store(ifp);
    return f ? f->max_tu : 0u;
}
