// SPDX-License-Identifier: Apache-2.0
// ManagedCapabilities (declared in ethernet_capabilities.hpp): what the
// Ethernet interface tells macOS it can do (checksum and segmentation
// offload, large receive, MTU) and the steps of changing an MTU, each
// captured, committed or abandoned as a whole.
#include "ethernet_capabilities.hpp"
#include <net/if.h>
#include <sys/socket.h>
#include <sys/errno.h>

namespace cx5_native {
namespace {
constexpr uint32_t kAssistMask = IFNET_CSUM_IP | IFNET_CSUM_TCP | IFNET_CSUM_UDP | IFNET_CSUM_TCPIPV6 |
                                 IFNET_CSUM_UDPIPV6 | IFNET_TSO_IPV4 | IFNET_TSO_IPV6;
constexpr uint32_t kRxRequest = IFNET_RX_CSUM;
constexpr uint32_t kLroAssist = IFNET_LRO | IFNET_LRO_NUM_SEG;
constexpr uint32_t kCapBase = IFCAP_RXCSUM | IFCAP_TXCSUM | IFCAP_TSO4 | IFCAP_TSO6;
constexpr uint32_t kCapLro = IFCAP_LRO | IFCAP_LRO_NUM_SEG;
constexpr uint32_t kAssistOwned = kAssistMask | kLroAssist | kRxRequest;
constexpr uint32_t kCapOwned = kCapBase | kCapLro;
} // namespace

bool ManagedCapabilities::init() {
    if (lock_) return false;
    lock_ = IOLockAlloc();
    return lock_ != nullptr;
}
void ManagedCapabilities::finish() {
    if (lock_) {
        IOLockFree(lock_);
        lock_ = nullptr;
    }
}
bool ManagedCapabilities::readSample(ifnet_t ifnet, Sample &s) const {
    s = Sample{};
    if (!ifnet) return false;
    s.origin_ = this;
    s.ifnet_ = ifnet;
    s.assists = uint32_t(ifnet_offload(ifnet));
    s.supported = ifnet_capabilities_supported(ifnet);
    s.enabled = ifnet_capabilities_enabled(ifnet);
    s.mtu = ifnet_mtu(ifnet);
    s.hdrlen = ifnet_hdrlen(ifnet);
    const errno_t t4 = ifnet_get_tso_mtu(ifnet, AF_INET, &s.tso4);
    const errno_t t6 = ifnet_get_tso_mtu(ifnet, AF_INET6, &s.tso6);
    s.tso4_ok = t4 == 0;
    s.tso6_ok = t6 == 0;
    s.tso4_errno = int32_t(t4);
    s.tso6_errno = int32_t(t6);
    s.valid = s.tso4_ok && s.tso6_ok;
    return true; // domains are readable even when a TSO getter is not
}
bool ManagedCapabilities::fullCold(const Sample &s, bool owned, uint32_t mtu) const {
    return s.valid && !owned && mtu >= 1280 && mtu <= 9000 && s.mtu == mtu && s.hdrlen == 14 && s.tso4 == 65521 &&
           s.tso6 == 65521 && (s.assists & kAssistMask) == kAssistMask && (s.assists & kLroAssist) == 0 &&
           (s.supported & kCapBase) == kCapBase && (s.enabled & kCapBase) == kCapBase && (s.enabled & kCapLro) == 0;
}
bool ManagedCapabilities::fullActive(const Sample &s, bool owned, uint32_t mtu) const {
    return s.valid && owned && mtu >= 1280 && mtu <= 9000 && s.mtu == mtu && s.hdrlen == 14 && s.tso4 == 65521 &&
           s.tso6 == 65521 && (s.assists & kAssistMask) == kAssistMask && (s.assists & kLroAssist) == kLroAssist &&
           (s.supported & (kCapBase | kCapLro)) == (kCapBase | kCapLro) &&
           (s.enabled & (kCapBase | kCapLro)) == (kCapBase | kCapLro);
}
bool ManagedCapabilities::reserve(ifnet_t ifnet, uint64_t epoch, uint64_t generation, Purpose purpose, Identity &id) {
    if (!lock_ || !ifnet || !epoch) return false;
    IOLockLock(lock_);
    if (busy_ || fault_) {
        IOLockUnlock(lock_);
        return false;
    }
    if (revision_ == 0xffffffffffffffffull) {
        // No revision headroom for any mutation; fail closed before side effects.
        fault_ = true;
        IOLockUnlock(lock_);
        return false;
    }
    if (!ifnet_) {
        if (purpose != Purpose::ensure || generation != 0) {
            IOLockUnlock(lock_);
            return false; // initial base is G0 only
        }
    } else {
        if (ifnet_ != ifnet || epoch_ != epoch) {
            IOLockUnlock(lock_);
            return false;
        }
        if (purpose == Purpose::ensure) {
            if (generation == 0 && generation_ != 0) {
                IOLockUnlock(lock_);
                return false; // G0 only initial base
            }
            if (generation < generation_) {
                IOLockUnlock(lock_);
                return false;
            }
            if (generation > generation_ && (lro_owned_ || !base_ready_)) {
                IOLockUnlock(lock_);
                return false;
            }
        } else if (!generation || generation != generation_) {
            IOLockUnlock(lock_);
            return false; // grant/withdraw exact nonzero G
        }
        if (purpose == Purpose::grant && !base_ready_) {
            IOLockUnlock(lock_);
            return false;
        }
        if (purpose == Purpose::withdraw && !base_ready_ && !lro_owned_) {
            IOLockUnlock(lock_);
            return false;
        }
    }
    busy_ = true;
    id.ifnet = ifnet;
    id.epoch = epoch;
    id.generation = generation;
    IOLockUnlock(lock_);
    return true;
}
// End a reserved operation and record its result: on success the interface,
// generation, MTU and whether large receive is held; on failure, optionally,
// that what was known can no longer be relied on. `uncertain` (a failed
// change that could not be put back) sets the fault that stops further
// changes.
void ManagedCapabilities::commit(bool ok, bool uncertain, const Identity &id, bool base, bool owned, bool changed,
                                 uint32_t mtu, bool invalidate_on_fail) {
    IOLockLock(lock_);
    busy_ = false;
    if (uncertain) fault_ = true;
    if (changed) {
        if (!revisionHeadroom(revision_, 1))
            fault_ = true;
        else
            ++revision_;
    }
    if (ok) {
        ifnet_ = id.ifnet;
        epoch_ = id.epoch;
        generation_ = id.generation;
        base_ready_ = base;
        lro_owned_ = owned;
        if (mtu >= 1280 && mtu <= 9000)
            mtu_ = mtu;
        else
            fault_ = true;
    } else {
        if (invalidate_on_fail) invalidateEvidenceLocked();
        if (uncertain) {
            if (!ifnet_) {
                ifnet_ = id.ifnet;
                epoch_ = id.epoch;
                generation_ = id.generation;
                invalidateEvidenceLocked();
                if (mtu >= 1280 && mtu <= 9000) mtu_ = mtu;
            }
            lro_owned_ = lro_owned_ || owned;
        }
    }
    IOLockUnlock(lock_);
}
// Put the interface's offload words back to a saved sample, the
// segmentation ceilings first, and read them back. True only if what is
// read is exactly the sample.
bool ManagedCapabilities::restore(const Identity &id, const Sample &snap, bool orig4_ok, bool orig6_ok) {
    if (snap.mtu < 1280 || snap.mtu > 9000) return false;
    // Use the actual current MTU for both ceiling recoverability floors, not
    // the saved snapshot value. Both TSO ceilings themselves remain 65521.
    const uint32_t current_mtu = ifnet_mtu(id.ifnet);
    if (current_mtu < 1280 || current_mtu > 9000) return false;
    bool ok = true;
    // Restore mutated ceilings while the family assists are still present.
    uint32_t now4 = 0, now6 = 0;
    const bool get4 = ifnet_get_tso_mtu(id.ifnet, AF_INET, &now4) == 0;
    const bool get6 = ifnet_get_tso_mtu(id.ifnet, AF_INET6, &now6) == 0;
    if (get4 && snap.tso4_ok && now4 != snap.tso4) {
        if (snap.tso4 < current_mtu || ifnet_set_tso_mtu(id.ifnet, AF_INET, snap.tso4) != 0) ok = false;
    }
    if (get6 && snap.tso6_ok && now6 != snap.tso6) {
        if (snap.tso6 < current_mtu || ifnet_set_tso_mtu(id.ifnet, AF_INET6, snap.tso6) != 0) ok = false;
    }
    uint32_t check4 = 0, check6 = 0;
    if (snap.tso4_ok && (ifnet_get_tso_mtu(id.ifnet, AF_INET, &check4) != 0 || check4 != snap.tso4)) ok = false;
    if (snap.tso6_ok && (ifnet_get_tso_mtu(id.ifnet, AF_INET6, &check6) != 0 || check6 != snap.tso6)) ok = false;
    if (!ok) return false; // never drop assists on uncertain ceilings
    const uint32_t rx = (snap.supported & IFCAP_RXCSUM) ? kRxRequest : 0;
    if (ifnet_set_offload(id.ifnet, ifnet_offload_t(snap.assists | rx)) != 0) ok = false;
    uint32_t actual_s = ifnet_capabilities_supported(id.ifnet);
    const uint32_t mask_s = actual_s ^ snap.supported;
    if (mask_s && ifnet_set_capabilities_supported(id.ifnet, snap.supported, mask_s) != 0) ok = false;
    uint32_t actual_e = ifnet_capabilities_enabled(id.ifnet);
    const uint32_t mask_e = actual_e ^ snap.enabled;
    if (mask_e && ifnet_set_capabilities_enabled(id.ifnet, snap.enabled, mask_e) != 0) ok = false;
    Sample final{};
    if (!readSample(id.ifnet, final)) return false;
    const bool tso4_exact = orig4_ok
                                ? (final.tso4_ok && final.tso4 == snap.tso4)
                                : (!(snap.assists & IFNET_TSO_IPV4) ? (!final.tso4_ok && final.tso4_errno == EINVAL)
                                                                    : (final.tso4_ok && final.tso4 == snap.tso4));
    const bool tso6_exact = orig6_ok
                                ? (final.tso6_ok && final.tso6 == snap.tso6)
                                : (!(snap.assists & IFNET_TSO_IPV6) ? (!final.tso6_ok && final.tso6_errno == EINVAL)
                                                                    : (final.tso6_ok && final.tso6 == snap.tso6));
    const bool exact = final.assists == snap.assists && final.supported == snap.supported &&
                       final.enabled == snap.enabled && final.mtu == snap.mtu && final.hdrlen == snap.hdrlen &&
                       tso4_exact && tso6_exact;
    return ok && exact;
}
// The one place the interface's offload words are written: set the driver's
// checksum and segmentation offloads, with or without large receive, leave
// every bit the driver does not own as it was, and read the result back.
// A change that fails is put back; `uncertain` says that could not be
// confirmed. `repair` is the first call on a new interface, which also
// sets the segmentation ceilings.
bool ManagedCapabilities::mutate(const Identity &id, bool lro, bool withdrawing, bool repair, const Sample &before,
                                 uint32_t mtu, bool &attempted, bool &uncertain, Sample *after_out) {
    attempted = false;
    uncertain = false;
    const bool orig4 = before.tso4_ok, orig6 = before.tso6_ok;
    if (mtu < 1280 || mtu > 9000 || before.mtu != mtu || before.hdrlen != 14) return false;
    if (!withdrawing && ((before.assists & kLroAssist) || (before.enabled & kCapLro))) return false;
    if (!repair) {
        if (!before.valid || (!withdrawing && !fullCold(before, false, mtu)) ||
            (withdrawing && !fullActive(before, true, mtu)))
            return false;
        if (before.tso4 != 65521 || before.tso6 != 65521) return false;
    } else {
        // A getter failure despite an advertised matching assist is refusal.
        if (!orig4 && ((before.assists & IFNET_TSO_IPV4) || before.tso4_errno != EINVAL)) return false;
        if (!orig6 && ((before.assists & IFNET_TSO_IPV6) || before.tso6_errno != EINVAL)) return false;
    }

    Sample snap = before;
    attempted = true; // first setter follows
    const uint32_t target_assist = (before.assists & ~kAssistOwned) | kAssistMask | kRxRequest | (lro ? kLroAssist : 0);
    if (ifnet_set_offload(id.ifnet, ifnet_offload_t(target_assist)) != 0) {
        uncertain = !restore(id, snap, orig4, orig6);
        return false;
    }
    if (repair) {
        Sample established{};
        if (!readSample(id.ifnet, established)) {
            uncertain = !restore(id, snap, orig4, orig6);
            return false;
        }
        // Preserve already readable values; record only newly readable ones.
        if (!orig4) {
            snap.tso4 = established.tso4;
            snap.tso4_ok = established.tso4_ok;
        }
        if (!orig6) {
            snap.tso6 = established.tso6;
            snap.tso6_ok = established.tso6_ok;
        }
        if (!established.tso4_ok || !established.tso6_ok) {
            uncertain = !restore(id, snap, orig4, orig6);
            return false;
        }
        if (established.tso4 != 65521 && ifnet_set_tso_mtu(id.ifnet, AF_INET, 65521) != 0) {
            uncertain = !restore(id, snap, orig4, orig6);
            return false;
        }
        if (established.tso6 != 65521 && ifnet_set_tso_mtu(id.ifnet, AF_INET6, 65521) != 0) {
            uncertain = !restore(id, snap, orig4, orig6);
            return false;
        }
    }

    bool ok = true;
    const uint32_t actual_s = ifnet_capabilities_supported(id.ifnet);
    const uint32_t target_s = (before.supported & ~kCapOwned) | kCapBase | (lro ? kCapLro : 0);
    const uint32_t mask_s = actual_s ^ target_s;
    if (mask_s) ok = ifnet_set_capabilities_supported(id.ifnet, target_s, mask_s) == 0;
    const uint32_t actual_e = ifnet_capabilities_enabled(id.ifnet);
    const uint32_t target_e = (before.enabled & ~kCapOwned) | kCapBase | (lro ? kCapLro : 0);
    const uint32_t mask_e = actual_e ^ target_e;
    if (ok && mask_e) ok = ifnet_set_capabilities_enabled(id.ifnet, target_e, mask_e) == 0;

    Sample after{};
    if (ok && readSample(id.ifnet, after)) {
        const uint32_t ownAssist = lro ? (kAssistMask | kLroAssist) : kAssistMask;
        const uint32_t ownCaps = lro ? (kCapBase | kCapLro) : kCapBase;
        ok = (after.assists & ownAssist) == ownAssist &&
             (after.assists & ~kAssistOwned) == (before.assists & ~kAssistOwned) &&
             (after.supported & ownCaps) == ownCaps &&
             (after.supported & ~kCapOwned) == (before.supported & ~kCapOwned) &&
             (after.enabled & ownCaps) == ownCaps && (after.enabled & ~kCapOwned) == (before.enabled & ~kCapOwned) &&
             after.mtu == mtu && after.tso4 == 65521 && after.tso6 == 65521 &&
             (lro ? fullActive(after, true, mtu) : fullCold(after, false, mtu));
    } else
        ok = false;
    if (!ok) uncertain = !restore(id, snap, orig4, orig6);
    if (ok && after_out) *after_out = after;
    return ok;
}
// Make sure the interface advertises the base offloads at this MTU. The
// first call on an interface sets them; later calls only read and confirm
// that nothing has changed them since.
bool ManagedCapabilities::ensureBaseOnce(ifnet_t ifnet, uint64_t epoch, uint64_t generation, uint32_t mtu) {
    if (mtu < 1280 || mtu > 9000) return false;
    Identity id{};
    if (!reserve(ifnet, epoch, generation, Purpose::ensure, id)) return false;
    IOLockLock(lock_);
    const bool existing = ifnet_ != nullptr;
    const uint32_t bind_mtu = mtu_;
    IOLockUnlock(lock_);
    if (existing && mtu != bind_mtu) {
        // Wrong expected MTU is refused before any observation/invalidation.
        commit(false, false, id, true, lro_owned_, false, bind_mtu, false);
        return false;
    }
    Sample now{};
    if (!readSample(ifnet, now)) {
        commit(false, false, id, false, false, false, mtu, true);
        return false;
    }
    IOLockLock(lock_);
    const bool have = base_ready_ && ifnet_ == ifnet && epoch_ == epoch;
    const bool owned = lro_owned_;
    const uint64_t stored = generation_;
    const uint32_t committed = mtu_;
    if (have && owned && generation > active_generation_high_)
        active_generation_high_ = generation; // ensure(active G) burns it
    IOLockUnlock(lock_);
    if (have) {
        if (committed != mtu) {
            commit(false, false, id, true, owned, false, committed, false);
            return false; // wrong expected MTU, do not invalidate a bound base
        }
        const bool exact = owned ? fullActive(now, true, mtu) : fullCold(now, false, mtu);
        if (id.generation == stored && exact) {
            commit(true, false, id, true, owned, false, mtu, false);
            return true;
        }
        if (id.generation > stored && !owned && fullCold(now, false, mtu)) {
            commit(true, false, id, true, false, true, mtu, false);
            return true;
        }
        commit(false, false, id, true, owned, false, committed, true);
        return false;
    }
    if (ifnet_) {
        // Noninitial recovery is a fresh exact observation only. It must use
        // the exact previous committed MTU and the same binding; it never
        // changes the commit and never performs TSO repair.
        if (mtu != committed || ifnet_ != ifnet || epoch_ != epoch || generation_ != generation) {
            commit(false, false, id, true, owned, false, committed, false);
            return false;
        }
        // Exact read-only renewal of a temporarily invalidated binding:
        // cold or owned-active, same pointer/epoch/G/MTU. No regrant/repair.
        const bool exact = owned ? fullActive(now, true, committed) : fullCold(now, false, committed);
        if (!exact) {
            commit(false, false, id, true, owned, false, committed, true);
            return false;
        }
        commit(true, false, id, true, owned, true, committed, false);
        return true;
    }
    if (id.generation != 0 || now.mtu != mtu || now.hdrlen != 14 || (now.assists & kLroAssist) ||
        (now.enabled & kCapLro)) {
        commit(false, false, id, false, false, false, mtu, false);
        return false;
    }
    bool attempted = false, uncertain = false;
    const bool ok = mutate(id, false, false, true, now, mtu, attempted, uncertain);
    commit(ok, uncertain, id, ok, false, ok || attempted, mtu, true);
    return ok;
}
// Advertise large receive for this engine generation. A generation that
// has had it once is not given it again.
bool ManagedCapabilities::grantLro(ifnet_t ifnet, uint64_t epoch, uint64_t generation) {
    Identity id{};
    if (!reserve(ifnet, epoch, generation, Purpose::grant, id)) return false;
    IOLockLock(lock_);
    const bool owned = lro_owned_;
    const uint32_t committed = mtu_;
    if (!owned && generation <= active_generation_high_) {
        IOLockUnlock(lock_);
        commit(false, false, id, true, false, false, committed, false);
        return false; // burned active G cannot be regranted
    }
    if (generation > active_generation_high_) active_generation_high_ = generation; // burn before mutation
    IOLockUnlock(lock_);
    Sample now{};
    if (!readSample(ifnet, now)) {
        commit(false, false, id, true, owned, false, committed, true);
        return false;
    }
    if (committed < 1280 || committed > 9000) {
        commit(false, false, id, true, owned, false, committed, true);
        return false;
    }
    if (owned) {
        const bool ok = fullActive(now, true, committed);
        commit(ok, false, id, true, true, false, committed, true);
        return ok;
    }
    if (!fullCold(now, false, committed)) {
        commit(false, false, id, true, false, false, committed, true);
        return false;
    }
    bool attempted = false, uncertain = false;
    const bool ok = mutate(id, true, false, false, now, committed, attempted, uncertain);
    commit(ok, uncertain && !ok, id, true, ok ? true : uncertain, attempted, committed, true);
    return ok;
}
// Stop advertising large receive. Where it was not held, this only
// confirms the interface is in its base state and writes nothing.
bool ManagedCapabilities::withdrawLro(ifnet_t ifnet, uint64_t epoch, uint64_t generation) {
    Identity id{};
    if (!reserve(ifnet, epoch, generation, Purpose::withdraw, id)) return false;
    IOLockLock(lock_);
    const bool owned = lro_owned_;
    const uint32_t committed = mtu_;
    if (owned && generation > active_generation_high_)
        active_generation_high_ = generation; // active withdrawal burns G
    IOLockUnlock(lock_);
    Sample now{};
    if (!readSample(ifnet, now)) {
        commit(false, false, id, true, owned, false, committed, true);
        return false;
    }
    if (committed < 1280 || committed > 9000) {
        commit(false, false, id, true, owned, false, committed, true);
        return false;
    }
    if (!owned) {
        const bool cold = fullCold(now, false, committed);
        commit(cold, false, id, true, false, false, committed, true);
        return cold; // idempotent unowned withdrawal verifies cold, no write
    }
    if (!fullActive(now, true, committed)) {
        commit(false, false, id, true, true, false, committed, true);
        return false;
    }
    bool attempted = false, uncertain = false;
    const bool ok = mutate(id, false, true, false, now, committed, attempted, uncertain);
    commit(ok, uncertain && !ok, id, true, ok ? false : true, attempted, committed, true);
    return ok;
}
static bool sameCapabilityEvidence(const ManagedCapabilities::Sample &a, const ManagedCapabilities::Sample &b) {
    return a.assists == b.assists && a.supported == b.supported && a.enabled == b.enabled && a.hdrlen == b.hdrlen &&
           a.tso4 == b.tso4 && a.tso6 == b.tso6 && a.tso4_ok == b.tso4_ok && a.tso6_ok == b.tso6_ok;
}

bool ManagedCapabilities::mtuTicketLocked(const MtuTicket &ticket, MtuPhase phase) const {
    return ticket.token != 0 && ticket.token == mtu_token_ && ticket.revision != 0 && ticket.revision == revision_ &&
           ticket.ifnet == ifnet_ && ticket.epoch == epoch_ && ticket.generation == generation_ &&
           ticket.from_mtu != 0 && ticket.from_mtu == mtu_from_ && ticket.from_mtu == mtu_ &&
           ticket.target_mtu == mtu_target_ && mtu_phase_ == phase;
}

bool ManagedCapabilities::mtuIdentityLocked(const MtuTicket &ticket) const {
    return ticket.token != 0 && ticket.token == mtu_token_ && ticket.revision != 0 && ticket.revision == revision_ &&
           ticket.ifnet == ifnet_ && ticket.epoch == epoch_ && ticket.generation == generation_ &&
           ticket.from_mtu != 0 && ticket.from_mtu == mtu_from_ && ticket.target_mtu == mtu_target_;
}

void ManagedCapabilities::clearMtuPreparedLocked() {
    mtu_claim_token_ = 0;
    mtu_owner_thread_ = nullptr;
    mtu_claim_revoked_ = false;
    mtu_phase_ = MtuPhase::idle;
    busy_ = false;
    mtu_owned_ = false;
    mtu_from_ = 0;
    mtu_target_ = 0;
    mtu_revision_ = 0;
    mtu_old_ = Sample{};
    mtu_prepared_evidence_ = Sample{};
}

ManagedCapabilities::MtuClaim::~MtuClaim() {
    if (owner_ && reserved_) owner_->abandonMtuClaim(token_, owner_thread_);
    owner_ = nullptr;
    reserved_ = false;
}

void ManagedCapabilities::abandonMtuClaim(uint64_t token, thread_t thread) {
    if (!lock_) return;
    IOLockLock(lock_);
    if (token != 0 && token == mtu_claim_token_ && thread == mtu_owner_thread_) {
        mtu_claim_revoked_ = true;
        if (mtu_phase_ == MtuPhase::prepared || mtu_phase_ == MtuPhase::ready || mtu_phase_ == MtuPhase::abort_only) {
            // Pre-publication abandonment permanently revokes the setter.
            // Keep the ticket/rollback obligation alive for late abort.
            invalidateEvidenceLocked();
            mtu_phase_ = MtuPhase::abort_only;
        }
        // In capturing/committing, leave phase/busy/evidence alone; the
        // operation records exact grant/uncertainty and cannot publish.
        mtu_claim_token_ = 0;
        mtu_owner_thread_ = nullptr;
    }
    IOLockUnlock(lock_);
}

bool ManagedCapabilities::revisionHeadroom(uint64_t revision, uint32_t need) {
    return revision <= (0xffffffffffffffffull - need);
}

void ManagedCapabilities::invalidateEvidenceLocked() const {
    // Saved samples cannot satisfy current() once base evidence is invalid.
    // lro_owned_ is deliberately preserved: an active withdrawal obligation
    // survives a contradictory readback.
    base_ready_ = false;
}

ManagedCapabilities::MtuPrepareResult ManagedCapabilities::prepareColdMtu(const MtuRequest &request, MtuTicket &ticket,
                                                                          MtuClaim &claim) {
    if (!lock_) return MtuPrepareResult::faulted;
    if (!request.ifnet || !request.epoch || !request.expected_revision || !request.expected_mtu || request.mtu < 1280 ||
        request.mtu > 9000 || !request.engine_retired)
        return MtuPrepareResult::invalid;
    if (request.want_owned && !request.generation) return MtuPrepareResult::invalid; // G0 is valid only for cold
    IOLockLock(lock_);
    if (fault_) {
        IOLockUnlock(lock_);
        return MtuPrepareResult::faulted;
    }
    if (busy_ || mtu_phase_ != MtuPhase::idle || claim.reserved_ || claim.used_) {
        IOLockUnlock(lock_);
        return MtuPrepareResult::busy;
    }
    if (ifnet_ != request.ifnet || epoch_ != request.epoch || generation_ != request.generation || !base_ready_ ||
        revision_ == 0 || mtu_ < 1280 || mtu_ > 9000 || request.expected_revision != revision_ ||
        request.expected_mtu != mtu_) {
        IOLockUnlock(lock_);
        return MtuPrepareResult::stale;
    }
    if (lro_owned_) {
        IOLockUnlock(lock_);
        return MtuPrepareResult::lro_owned;
    }
    if (request.mtu == mtu_) {
        IOLockUnlock(lock_);
        return MtuPrepareResult::verify_required; // no unverified success
    }
    if (request.want_owned && (!request.fresh_generation || request.generation <= active_generation_high_)) {
        IOLockUnlock(lock_);
        return MtuPrepareResult::stale; // active needs a fresh never-used G
    }
    if (mtu_token_ == 0xffffffffffffffffull || !revisionHeadroom(revision_, 2)) {
        // One revision is needed for prepare and one for a possible abort.
        fault_ = true;
        IOLockUnlock(lock_);
        return MtuPrepareResult::faulted;
    }
    const uint64_t old_revision = revision_;
    const uint64_t token = ++mtu_token_;
    const uint32_t from = mtu_;
    busy_ = true;
    mtu_phase_ = MtuPhase::preparing;
    mtu_owned_ = request.want_owned;
    mtu_from_ = from;
    mtu_target_ = request.mtu;
    mtu_revision_ = 0;
    IOLockUnlock(lock_);

    // Keep BSD at the old actual MTU while proving the old cold evidence.
    Sample before{};
    const bool read_ok = readSample(request.ifnet, before);

    IOLockLock(lock_);
    const bool still = mtu_phase_ == MtuPhase::preparing && mtu_token_ == token && revision_ == old_revision &&
                       ifnet_ == request.ifnet && epoch_ == request.epoch && generation_ == request.generation &&
                       mtu_ == from && mtu_from_ == from && mtu_target_ == request.mtu &&
                       mtu_owned_ == request.want_owned && !fault_;
    if (!still) {
        if (mtu_phase_ == MtuPhase::preparing && mtu_token_ == token) clearMtuPreparedLocked();
        const bool faulted = fault_;
        IOLockUnlock(lock_);
        return faulted ? MtuPrepareResult::faulted : MtuPrepareResult::stale;
    }
    const bool cold =
        read_ok && before.valid && !before.owned && before.mtu == from && fullCold(before, false, from) && !lro_owned_;
    if (!cold) {
        // Contradictory cold evidence invalidates the cached base until a
        // later satisfactory fresh observation. No noninitial repair.
        invalidateEvidenceLocked();
        clearMtuPreparedLocked();
        IOLockUnlock(lock_);
        return MtuPrepareResult::not_cold;
    }
    if (!revisionHeadroom(revision_, 2)) {
        fault_ = true;
        clearMtuPreparedLocked();
        IOLockUnlock(lock_);
        return MtuPrepareResult::faulted;
    }
    const uint64_t fresh = ++revision_;
    mtu_revision_ = fresh;
    invalidateEvidenceLocked();
    if (request.want_owned) active_generation_high_ = request.generation; // burn this active G
    before.revision = old_revision;
    mtu_old_ = before;
    mtu_prepared_evidence_ = before;
    mtu_phase_ = MtuPhase::prepared;
    claim.owner_ = this;
    claim.reserved_ = true;
    claim.used_ = true;
    claim.owner_thread_ = current_thread();
    claim.token_ = token;
    claim.revision_ = fresh;
    claim.epoch_ = request.epoch;
    claim.generation_ = request.generation;
    claim.ifnet_ = request.ifnet;
    claim.from_mtu_ = from;
    claim.target_mtu_ = request.mtu;
    mtu_claim_token_ = token;
    mtu_owner_thread_ = claim.owner_thread_;
    mtu_claim_revoked_ = false;
    MtuTicket prepared{};
    prepared.token = token;
    prepared.revision = fresh;
    prepared.ifnet = request.ifnet;
    prepared.epoch = request.epoch;
    prepared.generation = request.generation;
    prepared.from_mtu = from;
    prepared.target_mtu = request.mtu;
    IOLockUnlock(lock_);
    ticket = prepared;
    return MtuPrepareResult::prepared;
}

// MTU change, second step (after prepare): read the interface afresh,
// confirm it is as prepare found it, and grant large receive where the new
// engine wants it. Nothing here writes the MTU itself.
ManagedCapabilities::MtuCaptureResult ManagedCapabilities::capturePreparedMtu(const MtuTicket &ticket) {
    if (!lock_) return MtuCaptureResult::faulted;
    IOLockLock(lock_);
    if (!mtuTicketLocked(ticket, MtuPhase::prepared)) {
        const bool faulted = fault_;
        const MtuPhase phase = mtu_phase_;
        IOLockUnlock(lock_);
        if (faulted) return MtuCaptureResult::faulted;
        if (phase == MtuPhase::ready || phase == MtuPhase::committing) return MtuCaptureResult::not_ready;
        return MtuCaptureResult::not_prepared;
    }
    if (mtu_claim_revoked_) {
        // The caller abandoned final authority before capture; no mutation.
        mtu_phase_ = MtuPhase::abort_only;
        IOLockUnlock(lock_);
        return MtuCaptureResult::not_prepared;
    }
    const bool want_owned = mtu_owned_;
    const uint32_t from = mtu_from_;
    mtu_phase_ = MtuPhase::capturing; // exclusive before dropping the lock
    IOLockUnlock(lock_);

    // Fresh exact old evidence is required immediately before any optional
    // LRO grant; saved evidence is never fed to mutate.
    Sample before{};
    const bool read_ok = readSample(ticket.ifnet, before);

    IOLockLock(lock_);
    if (!mtuTicketLocked(ticket, MtuPhase::capturing) || fault_) {
        if (mtuIdentityLocked(ticket)) {
            fault_ = true;
            invalidateEvidenceLocked();
            clearMtuPreparedLocked();
        }
        const bool faulted = fault_;
        IOLockUnlock(lock_);
        return faulted ? MtuCaptureResult::faulted : MtuCaptureResult::stale;
    }
    const bool old_exact = read_ok && before.valid && !before.owned && before.mtu == from &&
                           fullCold(before, false, from) && !lro_owned_ && sameCapabilityEvidence(before, mtu_old_);
    if (!old_exact) {
        // Contradictory cold readback invalidates the cached base. No retry of
        // this prepared transition; abort or re-prove and prepare again.
        invalidateEvidenceLocked();
        mtu_phase_ = MtuPhase::abort_only;
        IOLockUnlock(lock_);
        return MtuCaptureResult::not_cold;
    }
    if (mtu_claim_revoked_) {
        // Cancellation during the unlocked read is checked before cold ready
        // or any new mutation. No captured/ready success is returned.
        mtu_phase_ = MtuPhase::abort_only;
        IOLockUnlock(lock_);
        return MtuCaptureResult::not_cold;
    }
    if (!want_owned) {
        mtu_prepared_evidence_ = before;
        mtu_owned_ = false;
        mtu_phase_ = MtuPhase::ready;
        IOLockUnlock(lock_);
        return MtuCaptureResult::captured;
    }
    Identity id{};
    id.ifnet = ticket.ifnet;
    id.epoch = ticket.epoch;
    id.generation = ticket.generation;
    IOLockUnlock(lock_);
    bool attempted = false, uncertain = false;
    Sample after_grant{};
    const bool granted = mutate(id, true, false, false, before, from, attempted, uncertain, &after_grant);
    IOLockLock(lock_);
    if (!mtuTicketLocked(ticket, MtuPhase::capturing) || fault_) {
        if (mtuIdentityLocked(ticket)) {
            fault_ = true;
            invalidateEvidenceLocked();
            clearMtuPreparedLocked();
        }
        const bool faulted = fault_;
        IOLockUnlock(lock_);
        return faulted ? MtuCaptureResult::faulted : MtuCaptureResult::stale;
    }
    if (granted) {
        lro_owned_ = true;
        after_grant.revision = mtu_revision_;
        after_grant.attachment_epoch = ticket.epoch;
        after_grant.generation = ticket.generation;
        after_grant.owned = true;
        // Record the exact successful mutate readback before any other
        // sampling, even if abandonment raced through this mutation.
        mtu_prepared_evidence_ = after_grant;
    }
    if (mtu_claim_revoked_) {
        // Abandonment during the unlocked grant permanently revokes the
        // setter. The ticket and exact rollback obligation remain live.
        if (!granted && uncertain) {
            fault_ = true;
            invalidateEvidenceLocked();
            lro_owned_ = true;
            clearMtuPreparedLocked();
            IOLockUnlock(lock_);
            return MtuCaptureResult::faulted;
        }
        mtu_phase_ = MtuPhase::abort_only;
        IOLockUnlock(lock_);
        return granted ? MtuCaptureResult::not_active
                       : (attempted ? MtuCaptureResult::not_active : MtuCaptureResult::not_cold);
    }
    if (!granted) {
        if (uncertain) {
            fault_ = true;
            invalidateEvidenceLocked();
            lro_owned_ = true;
            clearMtuPreparedLocked();
            IOLockUnlock(lock_);
            return MtuCaptureResult::faulted;
        }
        if (attempted) {
            lro_owned_ = false;
            mtu_phase_ = MtuPhase::abort_only; // no retry of failed mutating capture
            IOLockUnlock(lock_);
            return MtuCaptureResult::not_active;
        }
        mtu_phase_ = MtuPhase::prepared; // no mutation occurred
        IOLockUnlock(lock_);
        return MtuCaptureResult::not_cold;
    }
    const bool active_exact = after_grant.valid && after_grant.mtu == from && fullActive(after_grant, true, from);
    if (!active_exact) {
        mtu_phase_ = MtuPhase::abort_only; // no retry of failed mutating capture
        IOLockUnlock(lock_);
        return MtuCaptureResult::not_active;
    }
    mtu_owned_ = true;
    mtu_phase_ = MtuPhase::ready;
    IOLockUnlock(lock_);
    return MtuCaptureResult::captured;
}

// Abandon a prepared MTU change: take back what capture granted and
// confirm the interface is as it was before prepare.
bool ManagedCapabilities::abortPreparedMtu(const MtuTicket &ticket) {
    if (!lock_) return false;
    IOLockLock(lock_);
    const bool allowed =
        mtu_phase_ == MtuPhase::prepared || mtu_phase_ == MtuPhase::ready || mtu_phase_ == MtuPhase::abort_only;
    if (fault_ || !allowed || !mtuTicketLocked(ticket, mtu_phase_)) {
        IOLockUnlock(lock_);
        return false;
    }
    if (!revisionHeadroom(revision_, 1)) {
        // Headroom is required before abort mutates/restores.
        fault_ = true;
        invalidateEvidenceLocked();
        clearMtuPreparedLocked();
        IOLockUnlock(lock_);
        return false;
    }
    const bool owned = lro_owned_;
    const uint32_t from = mtu_from_;
    const Sample old = mtu_old_;
    const Sample prepared = mtu_prepared_evidence_;
    Identity id{};
    id.ifnet = ticket.ifnet;
    id.epoch = ticket.epoch;
    id.generation = ticket.generation;
    mtu_phase_ = MtuPhase::aborting; // exclusive before dropping the lock
    IOLockUnlock(lock_);

    if (owned) {
        // Verify fresh actual active words against the exact successful
        // post-mutation readback saved by capture. Never hypothesize
        // kRxRequest or other words stripped by this kernel.
        const bool prepared_active =
            (prepared.assists & kLroAssist) && (prepared.enabled & kCapLro) && prepared.mtu == from;
        if (!prepared_active) {
            IOLockLock(lock_);
            if (mtu_phase_ == MtuPhase::aborting && mtu_token_ == ticket.token) {
                fault_ = true;
                lro_owned_ = true;
                invalidateEvidenceLocked();
                clearMtuPreparedLocked();
            }
            IOLockUnlock(lock_);
            return false;
        }
        const Sample expected = prepared;
        Sample active{};
        const bool active_ok = readSample(ticket.ifnet, active);
        const bool active_exact = active_ok && active.valid && active.mtu == from &&
                                  sameCapabilityEvidence(active, expected) && fullActive(active, true, from);
        if (!active_exact) {
            IOLockLock(lock_);
            if (mtu_phase_ == MtuPhase::aborting && mtu_token_ == ticket.token) {
                fault_ = true;
                lro_owned_ = true;
                invalidateEvidenceLocked();
                clearMtuPreparedLocked();
            }
            IOLockUnlock(lock_);
            return false;
        }
        bool attempted = false, uncertain = false;
        const bool withdrew = mutate(id, false, true, false, active, from, attempted, uncertain);
        if (!withdrew || uncertain) {
            IOLockLock(lock_);
            if (mtu_phase_ == MtuPhase::aborting && mtu_token_ == ticket.token) {
                fault_ = true;
                lro_owned_ = true;
                invalidateEvidenceLocked();
                clearMtuPreparedLocked();
            }
            IOLockUnlock(lock_);
            return false;
        }
        // Explicitly restore original cold words, including
        // supported-but-disabled LRO. restore() reads actual current MTU.
        if (!restore(id, old, old.tso4_ok, old.tso6_ok)) {
            IOLockLock(lock_);
            if (mtu_phase_ == MtuPhase::aborting && mtu_token_ == ticket.token) {
                fault_ = true;
                lro_owned_ = true;
                invalidateEvidenceLocked();
                clearMtuPreparedLocked();
            }
            IOLockUnlock(lock_);
            return false;
        }
    }

    Sample now{};
    const bool read_ok = readSample(ticket.ifnet, now);

    IOLockLock(lock_);
    if (!mtuTicketLocked(ticket, MtuPhase::aborting) || fault_) {
        if (mtuIdentityLocked(ticket)) {
            fault_ = true;
            lro_owned_ = owned;
            invalidateEvidenceLocked();
            clearMtuPreparedLocked();
        }
        IOLockUnlock(lock_);
        return false;
    }
    const bool cold =
        read_ok && now.valid && now.mtu == from && sameCapabilityEvidence(now, old) && fullCold(now, false, from);
    if (!cold) {
        fault_ = true;
        lro_owned_ = owned;
        invalidateEvidenceLocked();
        clearMtuPreparedLocked();
        IOLockUnlock(lock_);
        return false;
    }
    if (!revisionHeadroom(revision_, 1)) {
        fault_ = true;
        lro_owned_ = owned;
        invalidateEvidenceLocked();
        clearMtuPreparedLocked();
        IOLockUnlock(lock_);
        return false;
    }
    ++revision_;
    mtu_ = from;
    base_ready_ = true;
    lro_owned_ = false; // proven by exact cold restoration
    clearMtuPreparedLocked();
    IOLockUnlock(lock_);
    return true;
}

// MTU change, last step: confirm the interface once more, then have the
// caller's callback write the new MTU, which is the one write of it, and
// record the result. Only the holder of the claim may do this, once.
ManagedCapabilities::MtuCommitResult ManagedCapabilities::commitPreparedMtu(MtuClaim &claim, MtuCommitCallback callback,
                                                                            void *context) {
    if (!lock_ || !callback) return MtuCommitResult::refused;
    IOLockLock(lock_);
    const bool exact = claim.owner_ == this && claim.reserved_ && claim.owner_thread_ == mtu_owner_thread_ &&
                       current_thread() == mtu_owner_thread_ && !mtu_claim_revoked_ && !fault_ &&
                       mtu_phase_ == MtuPhase::ready && claim.token_ != 0 && claim.token_ == mtu_token_ &&
                       claim.revision_ != 0 && claim.revision_ == revision_ && claim.ifnet_ == ifnet_ &&
                       claim.epoch_ == epoch_ && claim.generation_ == generation_ && claim.from_mtu_ == mtu_from_ &&
                       claim.from_mtu_ == mtu_ && claim.target_mtu_ == mtu_target_;
    if (!exact) {
        IOLockUnlock(lock_);
        return MtuCommitResult::refused;
    }
    claim.reserved_ = false; // detach final authority before unlocking
    const uint64_t token = claim.token_;
    const uint64_t revision = claim.revision_;
    const ifnet_t ifnet = claim.ifnet_;
    const uint64_t epoch = claim.epoch_;
    const uint64_t generation = claim.generation_;
    const uint32_t from = claim.from_mtu_;
    const uint32_t target = claim.target_mtu_;
    const bool owned = mtu_owned_;
    const Sample prepared = mtu_prepared_evidence_;
    mtu_claim_token_ = 0;
    mtu_owner_thread_ = nullptr;
    mtu_phase_ = MtuPhase::committing;
    IOLockUnlock(lock_);

    // Fresh pre-write reproof on the original pinned caller path.
    Sample old{};
    const bool read_old = readSample(ifnet, old);

    IOLockLock(lock_);
    const bool pre_still = !fault_ && !mtu_claim_revoked_ && mtu_phase_ == MtuPhase::committing &&
                           token == mtu_token_ && revision == revision_ && ifnet == ifnet_ && epoch == epoch_ &&
                           generation == generation_ && from == mtu_from_ && from == mtu_ && target == mtu_target_;
    if (!pre_still) {
        fault_ = true;
        invalidateEvidenceLocked();
        clearMtuPreparedLocked();
        IOLockUnlock(lock_);
        return MtuCommitResult::faulted;
    }
    const bool old_exact = read_old && old.valid && old.mtu == from && sameCapabilityEvidence(old, prepared) &&
                           (owned ? fullActive(old, true, from) : fullCold(old, false, from));
    if (!old_exact) {
        // No write may follow a failed pre-reproof; pre-write abort remains.
        invalidateEvidenceLocked();
        mtu_phase_ = MtuPhase::abort_only;
        IOLockUnlock(lock_);
        return MtuCommitResult::aborted;
    }
    IOLockUnlock(lock_);

    // The caller's typed callback performs the one checked definitive setter
    // and framework getter/readbacks outside all coordinator locks. No worker
    // may perform the BSD write and the callback must not re-enter this object.
    MtuCommitEvidence evidence{};
    const bool callback_ok = callback(context, ifnet, target, evidence);
    const MtuCommitEvidence observed = evidence;

    Sample now{};
    const bool read_now = readSample(ifnet, now);

    IOLockLock(lock_);
    const bool post_still = !fault_ && !mtu_claim_revoked_ && mtu_phase_ == MtuPhase::committing &&
                            token == mtu_token_ && revision == revision_ && ifnet == ifnet_ && epoch == epoch_ &&
                            generation == generation_ && from == mtu_from_ && from == mtu_ && target == mtu_target_;
    if (!post_still || !callback_ok) {
        fault_ = true;
        invalidateEvidenceLocked();
        clearMtuPreparedLocked();
        IOLockUnlock(lock_);
        return MtuCommitResult::faulted;
    }
    const bool evidence_ok = observed.checked_setter_ok && observed.interface_ok && observed.framework_ok &&
                             observed.ifnet_mtu == target && observed.max_transfer_unit == target;
    const bool exact_after = read_now && now.valid && now.mtu == target && sameCapabilityEvidence(now, prepared) &&
                             (owned ? fullActive(now, true, target) : fullCold(now, false, target));
    if (evidence_ok && exact_after) {
        mtu_ = target;
        base_ready_ = true;
        lro_owned_ = owned;
        clearMtuPreparedLocked();
        IOLockUnlock(lock_);
        return MtuCommitResult::committed;
    }
    fault_ = true;
    invalidateEvidenceLocked();
    clearMtuPreparedLocked();
    IOLockUnlock(lock_);
    return MtuCommitResult::faulted;
}

// Read the interface and confirm it still shows the committed MTU and
// offloads. A mismatch discards what was known.
bool ManagedCapabilities::verifyCommittedMtu(ifnet_t ifnet, uint64_t epoch, uint64_t generation, uint32_t mtu,
                                             uint64_t expected_revision, bool want_active) {
    if (!lock_ || !ifnet || !epoch || !expected_revision) return false;
    IOLockLock(lock_);
    if (busy_ || fault_ || !base_ready_ || ifnet_ != ifnet || epoch_ != epoch || generation_ != generation ||
        mtu != mtu_ || expected_revision != revision_ || want_active != lro_owned_) {
        IOLockUnlock(lock_);
        return false; // busy/stale/wrong caller refuses before observation
    }
    busy_ = true;
    const uint64_t revision = expected_revision;
    IOLockUnlock(lock_);

    Sample now{};
    const bool read_ok = readSample(ifnet, now);

    IOLockLock(lock_);
    const bool still =
        !fault_ && ifnet_ == ifnet && epoch_ == epoch && generation_ == generation && revision_ == revision && busy_;
    busy_ = false;
    if (!still) {
        IOLockUnlock(lock_);
        return false;
    }
    const bool exact = read_ok && now.valid && now.mtu == mtu &&
                       (want_active ? fullActive(now, true, mtu) : fullCold(now, false, mtu));
    if (!exact) invalidateEvidenceLocked();
    IOLockUnlock(lock_);
    return exact;
}

uint32_t ManagedCapabilities::committedMtu() const {
    if (!lock_) return 0;
    IOLockLock(lock_);
    const uint32_t mtu = mtu_;
    IOLockUnlock(lock_);
    return mtu;
}

// The interface's offload words and MTU as read now, or an empty sample if
// an operation is under way or they are not what was committed.
ManagedCapabilities::Sample ManagedCapabilities::sample(ifnet_t ifnet, uint64_t epoch, uint64_t generation) const {
    Sample out{};
    if (!lock_ || !ifnet || !epoch) return out;
    IOLockLock(lock_);
    if (busy_ || fault_ || ifnet_ != ifnet || epoch_ != epoch || generation_ != generation || !base_ready_) {
        IOLockUnlock(lock_);
        return out;
    }
    busy_ = true; // serialize reads with setters
    const uint64_t revision = revision_;
    const uint32_t committed = mtu_;
    const bool owned = lro_owned_;
    IOLockUnlock(lock_);
    Sample read{};
    const bool ok = readSample(ifnet, read);
    IOLockLock(lock_);
    const bool same =
        !fault_ && ifnet_ == ifnet && epoch_ == epoch && generation_ == generation && revision_ == revision;
    bool exact = false;
    if (same) {
        exact = ok && read.valid && read.mtu == committed &&
                (owned ? fullActive(read, true, committed) : fullCold(read, false, committed));
        if (!exact) invalidateEvidenceLocked();
    }
    busy_ = false;
    IOLockUnlock(lock_);
    if (!ok || !same || !exact) return Sample{};
    read.revision = revision;
    read.attachment_epoch = epoch;
    read.generation = generation;
    read.owned = owned;
    return read;
}
bool ManagedCapabilities::current(ifnet_t ifnet, const Sample &evidence, bool want_active) const {
    if (!lock_ || !ifnet) return false;
    IOLockLock(lock_);
    const bool actual_owned = lro_owned_;
    const uint32_t actual_mtu = mtu_;
    const bool ok =
        evidence.origin_ == this && evidence.ifnet_ == ifnet && !busy_ && !fault_ && base_ready_ && evidence.valid &&
        evidence.tso4_ok && evidence.tso6_ok && evidence.revision != 0 && evidence.revision == revision_ &&
        ifnet_ == ifnet && evidence.attachment_epoch == epoch_ && evidence.generation == generation_ &&
        evidence.mtu == actual_mtu && want_active == actual_owned && evidence.owned == actual_owned &&
        (want_active ? fullActive(evidence, actual_owned, actual_mtu) : fullCold(evidence, actual_owned, actual_mtu));
    IOLockUnlock(lock_);
    return ok;
}

bool ManagedCapabilities::verifyCold(ifnet_t ifnet, uint64_t epoch, uint64_t generation) const {
    const Sample s = sample(ifnet, epoch, generation);
    return current(ifnet, s, false);
}
bool ManagedCapabilities::verifyActive(ifnet_t ifnet, uint64_t epoch, uint64_t generation) const {
    const Sample s = sample(ifnet, epoch, generation);
    return current(ifnet, s, true);
}
bool ManagedCapabilities::faulted() const {
    if (!lock_) return true;
    IOLockLock(lock_);
    const bool f = fault_;
    IOLockUnlock(lock_);
    return f;
}
uint64_t ManagedCapabilities::revision() const {
    if (!lock_) return 0;
    IOLockLock(lock_);
    const uint64_t r = revision_;
    IOLockUnlock(lock_);
    return r;
}
bool ManagedCapabilities::lroOwned() const {
    if (!lock_) return false;
    IOLockLock(lock_);
    const bool o = lro_owned_;
    IOLockUnlock(lock_);
    return o;
}
uint64_t ManagedCapabilities::attachmentEpoch() const {
    if (!lock_) return 0;
    IOLockLock(lock_);
    const uint64_t e = epoch_;
    IOLockUnlock(lock_);
    return e;
}
uint64_t ManagedCapabilities::generation() const {
    if (!lock_) return 0;
    IOLockLock(lock_);
    const uint64_t g = generation_;
    IOLockUnlock(lock_);
    return g;
}
} // namespace cx5_native
