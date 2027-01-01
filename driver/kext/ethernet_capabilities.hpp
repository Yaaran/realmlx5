// SPDX-License-Identifier: Apache-2.0
// ManagedCapabilities: the Ethernet interface's offload capabilities and MTU
// as macOS sees them, kept consistent with what the card is set to.
#pragma once
#include <IOKit/IOLib.h>
#include <net/kpi_interface.h>
#include <stdint.h>

namespace cx5_native {

class ManagedCapabilities {
public:
    ManagedCapabilities() = default;
    ManagedCapabilities(const ManagedCapabilities &) = delete;
    ManagedCapabilities &operator=(const ManagedCapabilities &) = delete;
    ManagedCapabilities(ManagedCapabilities &&) = delete;
    ManagedCapabilities &operator=(ManagedCapabilities &&) = delete;
    struct Sample {
        uint64_t revision = 0, attachment_epoch = 0, generation = 0;
        uint32_t supported = 0, enabled = 0, assists = 0;
        uint32_t mtu = 0, tso4 = 0, tso6 = 0;
        uint8_t hdrlen = 0;
        bool tso4_ok = false, tso6_ok = false, owned = false, valid = false;
        int32_t tso4_errno = 0, tso6_errno = 0;

    private:
        friend class ManagedCapabilities;
        const ManagedCapabilities *origin_ = nullptr;
        ifnet_t ifnet_ = nullptr;
    };
    enum class MtuPrepareResult : uint8_t {
        prepared,
        verify_required,
        invalid,
        stale,
        busy,
        faulted,
        lro_owned,
        not_cold
    };
    enum class MtuCaptureResult : uint8_t {
        captured,
        not_prepared,
        not_ready,
        stale,
        refused,
        not_cold,
        not_active,
        faulted
    };
    enum class MtuCommitResult : uint8_t { committed, aborted, faulted, refused };
    struct MtuRequest {
        ifnet_t ifnet = nullptr;
        uint64_t epoch = 0, generation = 0;
        uint64_t expected_revision = 0;
        uint32_t expected_mtu = 0;
        uint32_t mtu = 0;
        bool engine_retired = false;
        bool want_owned = false;
        bool fresh_generation = false;
    };
    struct MtuTicket {
        uint64_t token = 0, revision = 0, epoch = 0, generation = 0;
        ifnet_t ifnet = nullptr;
        uint32_t from_mtu = 0, target_mtu = 0;
    };
    struct MtuCommitEvidence {
        bool checked_setter_ok = false;
        bool interface_ok = false;
        bool framework_ok = false;
        uint32_t ifnet_mtu = 0;
        uint32_t max_transfer_unit = 0;
    };
    // Distinct, noncopyable final-publication claim reserved by prepare and
    // consumed exactly once by the single synchronous commit continuation.
    class MtuClaim {
    public:
        MtuClaim() = default;
        MtuClaim(const MtuClaim &) = delete;
        MtuClaim &operator=(const MtuClaim &) = delete;
        MtuClaim(MtuClaim &&) = delete;
        MtuClaim &operator=(MtuClaim &&) = delete;
        ~MtuClaim();

    private:
        friend class ManagedCapabilities;
        ManagedCapabilities *owner_ = nullptr;
        uint64_t token_ = 0, revision_ = 0, epoch_ = 0, generation_ = 0;
        ifnet_t ifnet_ = nullptr;
        uint32_t from_mtu_ = 0, target_mtu_ = 0;
        thread_t owner_thread_ = nullptr;
        bool reserved_ = false, used_ = false;
    };

    bool init();
    void finish();
    bool ensureBaseOnce(ifnet_t, uint64_t epoch, uint64_t generation, uint32_t mtu = 9000);
    // Exclusive prepared cold MTU transition. The caller pins exact
    // ifnet/epoch/G, has already retired the engine and owns no LRO. BSD stays
    // at the old actual MTU through all fallible preparation. Active targets
    // require a fresh never-used G; saved startup MTU is supported in G0/cold.
    // Claim gates the one definitive publication; only the claim owner may
    // publish or fault. This layer never writes the live MTU.
    // The MtuTicket is a caller/worker-local immutable operating handle. Only
    // the original caller retains the noncopyable MtuClaim; the controller and
    // coordinator must outlive every claim/ticket/worker/callback.
    MtuPrepareResult prepareColdMtu(const MtuRequest &, MtuTicket &, MtuClaim &);
    MtuCaptureResult capturePreparedMtu(const MtuTicket &);
    bool abortPreparedMtu(const MtuTicket &);
    using MtuCommitCallback = bool (*)(void *context, ifnet_t ifnet, uint32_t target, MtuCommitEvidence &evidence);
    MtuCommitResult commitPreparedMtu(MtuClaim &, MtuCommitCallback callback, void *context);
    bool verifyCommittedMtu(ifnet_t, uint64_t epoch, uint64_t generation, uint32_t mtu, uint64_t expected_revision,
                            bool want_active);
    uint32_t committedMtu() const;
    bool grantLro(ifnet_t, uint64_t epoch, uint64_t generation);
    bool withdrawLro(ifnet_t, uint64_t epoch, uint64_t generation);
    bool verifyCold(ifnet_t, uint64_t epoch, uint64_t generation) const;
    bool verifyActive(ifnet_t, uint64_t epoch, uint64_t generation) const;
    Sample sample(ifnet_t, uint64_t epoch, uint64_t generation) const;
    bool current(ifnet_t, const Sample &evidence, bool want_active) const;
    bool faulted() const;
    uint64_t revision() const;
    bool lroOwned() const;
    uint64_t attachmentEpoch() const;
    uint64_t generation() const;

private:
    enum class Purpose : uint8_t { ensure, grant, withdraw };
    struct Identity {
        ifnet_t ifnet = nullptr;
        uint64_t epoch = 0, generation = 0;
    };
    bool reserve(ifnet_t, uint64_t, uint64_t, Purpose, Identity &);
    void commit(bool ok, bool uncertain, const Identity &, bool base, bool owned, bool changed, uint32_t mtu,
                bool invalidate_on_fail);
    bool readSample(ifnet_t, Sample &) const;
    bool fullCold(const Sample &, bool owned, uint32_t mtu) const;
    bool fullActive(const Sample &, bool owned, uint32_t mtu) const;
    bool mutate(const Identity &, bool lro, bool withdrawing, bool repair, const Sample &before, uint32_t mtu,
                bool &attempted, bool &uncertain, Sample *after_out = nullptr);
    bool restore(const Identity &, const Sample &snapshot, bool orig4_ok, bool orig6_ok);
    enum class MtuPhase : uint8_t { idle, preparing, prepared, capturing, ready, aborting, abort_only, committing };
    bool mtuTicketLocked(const MtuTicket &, MtuPhase) const;
    bool mtuIdentityLocked(const MtuTicket &) const;
    void clearMtuPreparedLocked();
    void abandonMtuClaim(uint64_t token, thread_t thread);
    void invalidateEvidenceLocked() const;
    static bool revisionHeadroom(uint64_t revision, uint32_t need);

    IOLock *lock_ = nullptr;
    mutable bool busy_ = false;
    bool fault_ = false, lro_owned_ = false;
    mutable bool base_ready_ = false;
    uint64_t revision_ = 0;
    ifnet_t ifnet_ = nullptr;
    uint64_t epoch_ = 0, generation_ = 0;
    uint32_t mtu_ = 0;
    uint64_t mtu_token_ = 0, mtu_revision_ = 0;
    uint32_t mtu_from_ = 0, mtu_target_ = 0;
    MtuPhase mtu_phase_ = MtuPhase::idle;
    uint64_t active_generation_high_ = 0;
    uint64_t mtu_claim_token_ = 0;
    thread_t mtu_owner_thread_ = nullptr;
    bool mtu_claim_revoked_ = false;
    bool mtu_owned_ = false;
    Sample mtu_old_{};
    Sample mtu_prepared_evidence_{};
};
} // namespace cx5_native
