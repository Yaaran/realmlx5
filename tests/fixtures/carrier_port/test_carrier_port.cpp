/* Managed port-sample fixture (managed-only build).
 *
 * Real code under test, compiled from the carrier-patched tree with
 *: Hca::port_active(active,physical,valid),
 * AppleProvider::sample_port(active,physical,valid) and
 * AppleProvider::try_sample_port(active,physical,valid). Only the firmware
 * transport (tests/fakes/fake_kernel_transport.cpp) and the ibcore/IOKit seams
 * below are fakes. No sleeps, no aborting controls, no live operations.
 *
 * The transport scripts PAOS, PTYS and PFCC independently. Media tests
 * use the target SDK's real Ethernet subtypes and option words.
 *
 * Coverage: PAOS up with an inactive vport, PAOS down, missing and live GID
 * gates, every skipped and failed result reporting valid=false with the
 * committed cache intact (skips) or cleared (failures), and quiescence that
 * begins after the firmware command started: neither the blocking nor the
 * try path commits, and no callbacks run under those locks.
 */
#include "apple_provider.hpp"
#include "fake_kernel_transport.hpp"
#include "managed_media.hpp"
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <atomic>
#include <future>
#include <thread>
#include <vector>
using namespace cx5_native;
using namespace cx5_test;
namespace {
bool build_supported = true;
unsigned seam_violations = 0, pins = 0, port_events = 0;
void *bound_network = nullptr, *default_gid_context = nullptr;
template <class T> void put(void *o, size_t off, T v) {
    memcpy((uint8_t *)o + off, &v, sizeof v);
}
template <class T> T get(const void *o, size_t off) {
    T v;
    memcpy(&v, (const uint8_t *)o + off, sizeof v);
    return v;
}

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
/* a failed setup makes the rest of the scenario meaningless: record and
 * return, never abort */
#define REQUIRE(cond, msg)                                                                                             \
    do {                                                                                                               \
        if (!(cond)) {                                                                                                 \
            ++failures;                                                                                                \
            printf("FAIL [%s] setup: %s (line %d)\n", scenario, msg, __LINE__);                                        \
            return;                                                                                                    \
        }                                                                                                              \
    } while (0)

void reset() {
    seam_violations = 0;
    bound_network = nullptr;
    default_gid_context = nullptr;
    port_events = 0;
    sim = Simulation{};
}

bool empty(const Hca::PortMedia &m) {
    return !m.protocols && !m.extended && !m.rate_100mbps && !m.connector && !m.pause;
}

/* the committed-cache observer: query_port serves port_valid_/port_active_
 * with network and GID gates, without ever touching firmware */
uint32_t port_cache(AppleProvider &p) {
    alignas(8) uint8_t attr[0x48]{};
    if (AppleProvider::query_port(p.device(), 1, attr)) {
        ++failures;
        return 0;
    }
    return get<uint32_t>(attr, 8);
}
} // namespace

/* ---------------- ibcore / IOKit seams (non-aborting) ---------------- */
extern "C" ib_device *_ib_alloc_device(size_t size) {
    if (size != AppleProvider::device_bytes) {
        ++seam_violations;
        return nullptr;
    }
    auto *device = (ib_device *)calloc(1, size);
    put<uint64_t>(device, 0x690, 0x1efcf1f6b3full); // legacy ops absent
    return device;
}
extern "C" void ib_dealloc_device(ib_device *p) {
    free(p);
}
extern "C" void ib_set_device_ops(ib_device *p, const void *ops) {
    memcpy((uint8_t *)p + 8, ops, AppleProvider::ops_bytes);
}
extern "C" void *alloc_netdev(const char *name) {
    if (!strcmp(name, "missing")) return nullptr;
    auto *network = (uint8_t *)calloc(1, 0x50);
    network[0x10] = !strcmp(name, "wrong") ? 4 : 2;
    network[0x15] = 0x10;
    return network;
}
extern "C" void free_netdev(void *network) {
    free(network);
}
extern "C" int ib_device_set_netdev(ib_device *, void *network, uint32_t port) {
    if (port != 1) {
        ++seam_violations;
        return -1;
    }
    bound_network = network;
    return 0;
}
extern "C" void ib_cache_gid_set_default_gid(ib_device *device, uint32_t port, void *network, uint64_t types,
                                             int mode) {
    if (port != 1 || types != 4 || network != bound_network) {
        ++seam_violations;
        return;
    }
    alignas(8) uint8_t attr[0x30]{};
    put(attr, 0, network);
    put(attr, 8, device);
    if (AppleProvider::query_gid(device, 1, 0, attr + 0x10)) {
        ++seam_violations;
        return;
    }
    put<uint32_t>(attr, 0x20, 2);
    put<uint32_t>(attr, 0x28, 1);
    if (!mode) {
        if (AppleProvider::add_gid(attr, &default_gid_context)) ++seam_violations;
    } else {
        put<void *>(attr, 0, nullptr); // _del_gid clears ndev first
        if (AppleProvider::del_gid(attr, &default_gid_context)) ++seam_violations;
    }
}
// Only an aggregate's RDMA device has its address table refilled.
extern "C" void ib_cache_cleanup_one(ib_device *) {
    ++seam_violations;
}
extern "C" void rdma_roce_rescan_device(ib_device *) {
    ++seam_violations;
}
extern "C" void ib_dispatch_event(const void *event) {
    if (!get<ib_device *>(event, 0) || get<uint64_t>(event, 8) != 1) {
        ++seam_violations;
        return;
    }
    const uint32_t code = get<uint32_t>(event, 16);
    if (code != 9 && code != 10) {
        ++seam_violations;
        return;
    }
    port_events = code;
}
namespace cx5_native {
bool supported_build() {
    return build_supported;
}
bool aggregate_build() {
    return false;
}
IOReturn UserMemory::pin(ib_ucontext *context, uint64_t start, uint64_t length, uint32_t access) {
    if (!context || umem_ || !length || start > UINT64_MAX - length || (access & ~7u) ||
        ((access & 2) && !(access & 1)))
        return kIOReturnBadArgument;
    struct Pin {
        uint64_t dma;
    };
    umem_ = reinterpret_cast<ib_umem *>(new Pin{0x90000000 + uint64_t(pins) * 0x400000});
    start_ = start;
    length_ = length;
    ++pins;
    return 0;
}
// Not exercised here: the command channel's own pinning.
IOReturn UserMemory::pin_task(task_t, IOMapper *, uint64_t, uint64_t, bool) {
    return kIOReturnUnsupported;
}
IOReturn UserMemory::translate(uint64_t alias, uint64_t *pages, size_t capacity, size_t &count, unsigned &log_page,
                               unsigned) const {
    if (!umem_) {
        count = 0;
        return kIOReturnBadArgument;
    }
    struct Pin {
        uint64_t dma;
    };
    const cx5::Segment segment{start_ & ~uint64_t(4095), reinterpret_cast<Pin *>(umem_)->dma,
                               ((start_ & 4095) + length_ + 4095) & ~uint64_t(4095)};
    log_page = cx5::choose_log_page(&segment, 1, start_, length_, alias, capacity);
    if (!log_page) {
        count = 0;
        return kIOReturnNoSpace;
    }
    count = cx5::page_list(&segment, 1, start_, length_, log_page, pages, capacity);
    return count ? kIOReturnSuccess : kIOReturnUnsupported;
}
uint64_t UserMemory::physical(uint64_t) const {
    return 0;
}
bool UserMemory::read(uint64_t, void *, size_t) const {
    return false;
}
void UserMemory::release() {
    if (!umem_) return;
    struct Pin {
        uint64_t dma;
    };
    delete reinterpret_cast<Pin *>(umem_);
    umem_ = nullptr;
    --pins;
}
} // namespace cx5_native

namespace {
using SS = AppleProvider::SampleStatus;

/* ---- Hca::port_active: entry rejection and every PAOS/vport mix ---- */
void s1_hca_entry_and_semantics() {
    scenario = "Hca::port_active entry rejection";
    {
        reset();
        Hca hca; /* never started */
        bool a = true, p = true, v = true;
        CHECK(!hca.port_active(a, p, v), "a transport that never came up rejects on entry");
        CHECK(!a && !p && !v, "all outputs false on entry rejection");
        CHECK_U64(sim.calls, 0, "no firmware command is issued behind the gate");
    }
    scenario = "Hca::port_active PAOS/vport semantics";
    {
        reset();
        Hca hca;
        REQUIRE(hca.start(), "hca.start()");
        bool a = false, p = false, v = false;
        CHECK(hca.port_active(a, p, v) && a && p && v,
              "PAOS 1 with both vport nibbles 1 is active, physical and valid");
        sim.vport = 0x10;
        CHECK(hca.port_active(a, p, v) && !a && p && v, "PAOS up with an inactive vport stays physical but not active");
        sim.vport = 0x11;
        sim.paos_state = 0;
        CHECK(hca.port_active(a, p, v) && !a && !p && v,
              "PAOS down: physical false, and the vport bits cannot revive it");
        sim.paos_state = 1;
        const unsigned calls_before = sim.calls;
        sim.fail_opcode = 0x805;
        CHECK(!hca.port_active(a, p, v) && !a && !p && !v, "a refused PAOS query is an invalid result");
        CHECK_U64(sim.calls - calls_before, 1, "a failed PAOS never runs the vport query");
        sim.fail_opcode = 0x750;
        CHECK(!hca.port_active(a, p, v) && !a && !p && !v,
              "a refused vport query is invalid and clears the physical bit");
        sim.fail_opcode = 0;
        CHECK(hca.port_active(a, p, v) && a && p && v, "recovery reports active");
        CHECK(hca.stop(), "hca.stop()");
        CHECK_U64(sim.buffers, 0, "no buffer leak");
    }
}

/* ---- missing and live GID gates, network gate, cache commits ---- */
void s2_gid_network_gates() {
    scenario = "network and GID gates";
    reset();
    Hca hca;
    AppleProvider provider;
    REQUIRE(hca.start() && provider.prepare(hca), "start+prepare");
    bool a = true, p = false, v = false;
    CHECK(provider.sample_port(a, p, v) == SS::ok && v && p && !a,
          "no network bound: valid physical sample, effective active gated off");
    CHECK_U64(port_cache(provider), 1, "the cache is not active without a network");
    CHECK(!provider.bind_network("missing"), "an allocation refusal refuses the bind");
    CHECK(!provider.bind_network("wrong"), "a mac mismatch refuses the bind");
    REQUIRE(provider.bind_network("test-only-interface"), "bind_network");
    CHECK(provider.sample_port(a, p, v) == SS::ok && v && p && !a, "network bound, no GID: still gated off but valid");
    CHECK_U64(port_cache(provider), 1, "a missing GID keeps the cache inactive");
    CHECK_U64(port_events, 0, "sampling never dispatches a callback");
    REQUIRE(provider.install_default_gid(), "install_default_gid");
    CHECK(provider.sample_port(a, p, v) == SS::ok && v && p && a, "live GID lifts the gate: the sample reports active");
    CHECK_U64(port_cache(provider), 4, "the cache serves active");
    bool legacy = false;
    CHECK(provider.sample_port(legacy) && legacy, "the legacy one-arg path agrees");
    provider.remove_default_gid();
    CHECK(provider.sample_port(a, p, v) == SS::ok && v && p && !a,
          "the GID withdrawal re-gates active, still a valid sample");
    CHECK_U64(port_cache(provider), 1, "the cache returns to inactive");
    CHECK_U64(port_events, 0, "no callbacks run on the sample paths");
    CHECK(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty(), "clean teardown");
    CHECK_U64(seam_violations, 0, "ibcore seams used correctly");
}

/* ---- PAOS down / vport inactive commit as a valid OFF ---- */
void s3_paos_down_commits() {
    scenario = "PAOS down is a valid committed OFF";
    reset();
    Hca hca;
    AppleProvider provider;
    REQUIRE(hca.start() && provider.prepare(hca) && provider.bind_network("test-only-interface") &&
                provider.install_default_gid(),
            "ready bound gid-live provider");
    bool a = false, p = false, v = false;
    REQUIRE(provider.sample_port(a, p, v) == SS::ok && a && p && v, "baseline ON");
    REQUIRE(port_cache(provider) == 4, "baseline cache active");
    sim.paos_state = 0;
    CHECK(provider.sample_port(a, p, v) == SS::ok && v && !p && !a,
          "PAOS down: valid=true, physical=false, active=false");
    CHECK_U64(port_cache(provider), 1, "the OFF commits: no stale ON in the cache");
    sim.paos_state = 1;
    sim.vport = 0x10;
    CHECK(provider.sample_port(a, p, v) == SS::ok && v && p && !a,
          "PAOS back up, vport still inactive: physical true, active false, valid");
    CHECK_U64(port_cache(provider), 1, "inactive stays committed");
    sim.vport = 0x11;
    CHECK(provider.sample_port(a, p, v) == SS::ok && v && p && a, "back ON");
    CHECK_U64(port_cache(provider), 4, "ON committed");
    CHECK(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty(), "clean teardown");
}

/* ---- every skip: valid=false, cache intact, counters honest ---- */
void s4_skips_are_invalid_and_never_commit() {
    scenario = "quiescing entry: skipped, invalid, no command";
    reset();
    Hca hca;
    AppleProvider provider;
    REQUIRE(hca.start() && provider.prepare(hca) && provider.bind_network("test-only-interface") &&
                provider.install_default_gid(),
            "ready provider");
    bool a = true, p = true, v = true;
    REQUIRE(provider.sample_port(a, p, v) == SS::ok && a && v, "baseline ON");
    const unsigned calls = sim.calls;
    provider.quiesce();
    a = p = v = true;
    CHECK(provider.sample_port(a, p, v) == SS::skipped && !a && !p && !v,
          "a quiescing provider skips the round and reports invalid");
    CHECK_U64(sim.calls - calls, 0, "a skipped round never reaches firmware");
    const auto post = provider.sampler_counters();
    CHECK_U64(post.failures, 0, "a skip is not a failure");
    CHECK(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty(),
          "disposal under quiescence stays possible");

    scenario = "try path: command and provider lock contention";
    reset();
    {
        Hca hca2;
        AppleProvider provider2;
        REQUIRE(hca2.start() && provider2.prepare(hca2) && provider2.bind_network("test-only-interface") &&
                    provider2.install_default_gid(),
                "ready provider");
        bool a2 = false, p2 = false, v2 = false;
        REQUIRE(provider2.sample_port(a2, p2, v2) == SS::ok && a2, "baseline ON");
        /* record the provider's real lock objects through a legacy round */
        std::vector<IOLock *> seen;
        test_lock_attempt = [&](IOLock *lock) {
            seen.push_back(lock);
        };
        bool ignored = false;
        CHECK(provider2.sample_port(ignored), "legacy round records the lock order");
        test_lock_attempt = nullptr;
        REQUIRE(seen.size() >= 2 && seen[0] && seen[1] && seen[0] != seen[1], "two distinct locks captured");
        IOLock *command_lock = seen[0], *data_lock = seen[1];

        std::promise<void> acquired;
        std::atomic<bool> release{false};
        std::thread holder([&] {
            IOLockLock(command_lock);
            acquired.set_value();
            while (!release.load())
                std::this_thread::yield();
            IOLockUnlock(command_lock);
        });
        acquired.get_future().wait();
        const auto before = provider2.sampler_counters();
        Hca::PortMedia media{1, 2, 3, 4, true};
        a2 = p2 = v2 = true;
        CHECK(provider2.try_sample_port(a2, p2, v2, &media) == SS::skipped && !a2 && !p2 && !v2 && empty(media) &&
                  !sim.ptys.calls,
              "a busy command lock skips and clears media");
        CHECK_U64(provider2.sampler_counters().command_busy - before.command_busy, 1,
                  "command_busy accounted exactly once");
        CHECK_U64(port_cache(provider2), 4, "the committed ON survives the skip");
        release.store(true);
        holder.join();

        std::promise<void> data_acquired;
        std::atomic<bool> data_release{false};
        std::thread data_holder([&] {
            IOLockLock(data_lock);
            data_acquired.set_value();
            while (!data_release.load())
                std::this_thread::yield();
            IOLockUnlock(data_lock);
        });
        data_acquired.get_future().wait();
        a2 = p2 = v2 = true;
        CHECK(provider2.try_sample_port(a2, p2, v2) == SS::skipped && !v2,
              "a busy data lock skips before the command runs");
        CHECK_U64(provider2.sampler_counters().provider_busy, before.provider_busy + 1, "provider_busy accounted");
        data_release.store(true);
        data_holder.join();
        CHECK_U64(port_cache(provider2), 4, "still no commit behind the skip");

        /* Deny the commit lock while the firmware is answering. Both
         * optional registers must be read without the data lock held. */
        sim.ptys.reply[0x25] = 0x10;
        sim.pfcc.reply[8] = sim.pfcc.reply[12] = 0x40;
        sim.port_gate = true;
        SS status = SS::ok;
        bool committed_valid = true;
        std::thread sampler([&] {
            bool sa = false, sp = false, sv = false;
            status = provider2.try_sample_port(sa, sp, sv, &media);
            committed_valid = sv;
        });
        sim.port_arrived.get_future().wait();
        std::promise<void> pub_acquired;
        std::atomic<bool> pub_release{false};
        std::thread pub_holder([&] {
            IOLockLock(data_lock);
            pub_acquired.set_value();
            while (!pub_release.load())
                std::this_thread::yield();
            IOLockUnlock(data_lock);
        });
        pub_acquired.get_future().wait();
        sim.port_continue.set_value();
        sampler.join();
        pub_release.store(true);
        pub_holder.join();
        sim.port_gate = false;
        CHECK(status == SS::skipped && !committed_valid && empty(media),
              "a commit-time data-lock race discards the entire media sample");
        CHECK(sim.ptys.calls == 1 && sim.pfcc.calls == 1 && sim.ptys.locks == std::vector<IOLock *>{command_lock} &&
                  sim.pfcc.locks == sim.ptys.locks,
              "both media commands ran under the command lock alone");
        CHECK_U64(provider2.sampler_counters().publish_busy, before.publish_busy + 1,
                  "publish_busy accounted exactly once");
        CHECK_U64(provider2.sampler_counters().failures, before.failures,
                  "the lock race never counts as a firmware failure");
        CHECK_U64(port_cache(provider2), 4, "the ON cache stays intact");
        CHECK(provider2.dispose() && hca2.stop() && !sim.buffers && sim.objects.empty(), "clean teardown");
    }
}

/* ---- quiescence that begins mid-firmware: no commit on either path ---- */
void s5_post_firmware_quiesce() {
    scenario = "blocking path quiesced mid-firmware";
    {
        reset();
        Hca hca;
        AppleProvider provider;
        REQUIRE(hca.start() && provider.prepare(hca) && provider.bind_network("test-only-interface") &&
                    provider.install_default_gid(),
                "ready provider");
        bool a = false, p = false, v = false;
        REQUIRE(provider.sample_port(a, p, v) == SS::ok && a && v, "baseline ON");
        sim.ptys.reply[0x25] = 0x10;
        Hca::PortMedia media{1, 2, 3, 4, true};
        sim.port_gate = true;
        SS status = SS::ok;
        bool out_v = true, out_a = true, out_p = true;
        unsigned events_before = port_events;
        std::thread sampler([&] { status = provider.sample_port(out_a, out_p, out_v, nullptr, &media); });
        sim.port_arrived.get_future().wait();
        provider.quiesce(); /* only the data lock */
        sim.port_continue.set_value();
        sampler.join();
        sim.port_gate = false;
        CHECK(status == SS::skipped && !out_v && !out_a && !out_p && empty(media),
              "a sample returned during quiescence is skipped and invalid");
        CHECK_U64(provider.sampler_counters().failures, 0, "never counted as failed");
        CHECK_U64(port_events, events_before, "no link callback ran under the command or data lock");
        CHECK(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty(),
              "clean teardown after quiescence");
    }
    scenario = "try path quiesced mid-firmware";
    {
        reset();
        Hca hca;
        AppleProvider provider;
        REQUIRE(hca.start() && provider.prepare(hca) && provider.bind_network("test-only-interface") &&
                    provider.install_default_gid(),
                "ready provider");
        bool a = false, p = false, v = false;
        REQUIRE(provider.sample_port(a, p, v) == SS::ok && a, "baseline ON");
        sim.port_gate = true;
        SS status = SS::ok;
        bool out_v = true;
        std::thread sampler([&] {
            bool sa = false, sp = false;
            status = provider.try_sample_port(sa, sp, out_v);
        });
        sim.port_arrived.get_future().wait();
        provider.quiesce();
        sim.port_continue.set_value();
        sampler.join();
        sim.port_gate = false;
        CHECK(status == SS::skipped && !out_v,
              "the revalidation after the post-firmware commit sees quiescing: skipped");
        CHECK_U64(provider.sampler_counters().failures, 0, "not a failure");
        CHECK(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty(),
              "clean teardown after quiescence");
    }
}

/* ---- firmware refusals: failed, invalid, cache cleared ---- */
void s6_failures_clear_the_cache() {
    scenario = "failed PAOS: invalid result clears the committed cache";
    reset();
    Hca hca;
    AppleProvider provider;
    REQUIRE(hca.start() && provider.prepare(hca) && provider.bind_network("test-only-interface") &&
                provider.install_default_gid(),
            "ready provider");
    bool a = false, p = false, v = false;
    REQUIRE(provider.sample_port(a, p, v) == SS::ok && a && p && v, "baseline ON");
    sim.fail_opcode = 0x805;
    a = p = true;
    v = true;
    CHECK(provider.sample_port(a, p, v) == SS::failed && !a && !p && !v,
          "a refused PAOS query: failed, every output false");
    CHECK_U64(port_cache(provider), 1, "port_valid_=false committed: cache never serves ON");
    const auto before = provider.sampler_counters();
    a = p = true;
    v = true;
    CHECK(provider.try_sample_port(a, p, v) == SS::failed && !a && !p && !v,
          "the try path reports the refusal as failed, not skipped");
    const auto after = provider.sampler_counters();
    CHECK_U64(after.failures - before.failures, 1, "failures accounted once");
    CHECK_U64(after.command_busy - before.command_busy, 0, "no busy skip for a refusal");
    sim.fail_opcode = 0;
    CHECK(provider.sample_port(a, p, v) == SS::ok && a && p && v, "recovery re-commits ON");
    CHECK_U64(port_cache(provider), 4, "the cache serves active again");

    scenario = "failed vport query: physical never survives";
    sim.fail_opcode = 0x750;
    a = p = true;
    v = true;
    CHECK(provider.sample_port(a, p, v) == SS::failed && !a && !p && !v,
          "a refused QUERY_VPORT_STATE fails the sample and drops physical");
    CHECK_U64(port_cache(provider), 1, "and clears the committed state");
    sim.fail_opcode = 0;
    CHECK(provider.try_sample_port(a, p, v) == SS::ok && a && v, "the try path recovers with valid=true");
    CHECK_U64(port_cache(provider), 4, "cache serves the recovered ON");
    CHECK(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty(), "clean teardown");
    CHECK_U64(seam_violations, 0, "ibcore seams used correctly");
}

void s7_hca_media_read() {
    scenario = "managed media register frames and operational fields";
    reset();
    Hca hca;
    Hca::PortMedia media{1, 2, 3, 4, true};
    CHECK(!hca.read_port_media(media) && empty(media), "uninitialized transport clears every field");
    REQUIRE(hca.start(), "hca.start()");
    auto &ptys = sim.ptys.reply;
    auto &pfcc = sim.pfcc.reply;
    ptys[0x0c] = ptys[0x18] = 0xff; // capability and admin are not operational
    CHECK(hca.read_port_media(media) && empty(media) && !sim.pfcc.calls, "no operational evidence: no pause read");
    ptys[6] = 1;
    ptys[7] = 0xf4;
    ptys[0x22] = 0x02;
    ptys[0x24] = 0x40;
    ptys[0x2f] = 0x27;
    pfcc[8] = pfcc[12] = 0x40;
    REQUIRE(hca.read_port_media(media), "raw PTYS and PFCC read");
    CHECK(media.protocols == (1u << 30) && media.extended == (1u << 9) && media.rate_100mbps == 500 &&
              media.connector == 7 && media.pause,
          "big-endian masks and rate, low connector nibble, bilateral operational pause");
    std::vector<uint8_t> request(80);
    request[0] = 8;
    request[1] = 5;
    request[7] = 1;
    request[10] = 0x50;
    request[11] = 4;
    request[17] = 1;
    request[19] = 4;
    CHECK(sim.ptys.request == request && sim.ptys.out_bytes == 80 && sim.ptys.calls == 2,
          "PTYS: read, local port one, Ethernet only, no other selectors");
    request.resize(48);
    request[11] = 7;
    request[19] = 0;
    CHECK(sim.pfcc.request == request && sim.pfcc.out_bytes == 48 && sim.pfcc.calls == 1,
          "PFCC: read local operational parameters");
    pfcc[8] = pfcc[12] = 0x80;
    CHECK(hca.read_port_media(media) && !media.pause, "admin directions do not prove active pause");
    pfcc[8] = 0xc0;
    CHECK(hca.read_port_media(media) && !media.pause, "one active direction is insufficient");
    CHECK(media.pause_transmit && !media.pause_receive, "each direction is reported by itself: transmit alone");
    pfcc[8] = 0x80;
    pfcc[12] = 0xc0;
    CHECK(hca.read_port_media(media) && !media.pause && media.pause_receive && !media.pause_transmit, "receive alone");
    pfcc[8] = 0xc0;
    CHECK(hca.read_port_media(media) && media.pause && media.pause_receive && media.pause_transmit, "both");
    pfcc[12] = 0xc0;
    for (unsigned i : {9, 13, 10}) {
        pfcc[i] = 1;
        CHECK(hca.read_port_media(media) && !media.pause, "PFC in either direction or disabled TX excludes pause");
        CHECK(!media.pause_transmit && (i == 10 ? media.pause_receive : !media.pause_receive),
              "PFC excludes both directions; disabled TX only its own");
        pfcc[i] = 0;
    }
    sim.pfcc.refuse = true;
    CHECK(hca.read_port_media(media) && media.protocols == (1u << 30) && media.rate_100mbps == 500 && !media.pause,
          "optional PFCC refusal preserves PTYS");
    sim.pfcc.refuse = false;
    CHECK(hca.read_port_media(media) && media.pause, "operational pause recovers");
    const unsigned reads = sim.pfcc.calls;
    sim.ptys.refuse = true;
    CHECK(!hca.read_port_media(media) && empty(media), "refused PTYS clears previous media");
    sim.ptys.refuse = false;
    ptys.fill(0xff);
    CHECK(!hca.read_port_media(media) && empty(media) && sim.pfcc.calls == reads,
          "invalid or refused PTYS never queries PFCC");
    CHECK(hca.stop() && !sim.buffers, "clean teardown");
}

void s8_media_provider_contract() {
    scenario = "media follows physical carrier independently of RDMA";
    reset();
    Hca hca;
    AppleProvider provider;
    REQUIRE(hca.start() && provider.prepare(hca) && provider.bind_network("test-only-interface"),
            "bound provider without a GID");
    sim.ptys.reply[0x25] = 0x10;
    sim.ptys.reply[0x2f] = 7;
    sim.pfcc.reply[8] = sim.pfcc.reply[12] = 0x40;
    bool a = false, p = false, v = false;
    CHECK(provider.sample_port(a) && provider.sample_port(a, p, v) == SS::ok &&
              provider.try_sample_port(a, p, v) == SS::ok && !sim.ptys.calls && !sim.pfcc.calls,
          "callers that did not request media incur no additional firmware commands");
    AppleProvider::PortBinding binding{};
    Hca::PortMedia media{};
    CHECK(provider.sample_port(a, p, v, &binding, &media) == SS::ok && v && p && !a && binding.raw_active &&
              !binding.gid.live && media.protocols == (1u << 20) && media.pause,
          "a single sample returns the raw physical mode despite a missing GID");
    sim.paos_state = 0;
    CHECK(provider.try_sample_port(a, p, v, &media) == SS::ok && v && !p && !a && empty(media) && sim.ptys.calls == 1,
          "carrier down: no media read");
    sim.paos_state = 1;
    sim.vport = 0x10;
    CHECK(provider.try_sample_port(a, p, v, &media) == SS::ok && v && p && !a && media.pause,
          "an inactive vport does not suppress physical media");
    sim.vport = 0x11;
    REQUIRE(provider.install_default_gid(), "install_default_gid");
    sim.fail_opcode = 0x750;
    CHECK(provider.sample_port(a, p, v, &binding, &media) == SS::failed && !v && !p && !a && empty(media) &&
              !binding.raw_active && sim.ptys.calls == 2,
          "invalid vport clears all outputs");
    sim.fail_opcode = 0;
    sim.ptys.refuse = true;
    CHECK(provider.try_sample_port(a, p, v, &media) == SS::ok && v && p && a && empty(media) &&
              port_cache(provider) == 4,
          "PTYS refusal does not invalidate carrier");
    sim.ptys.refuse = false;
    CHECK(provider.sample_port(a, p, v, &binding, &media) == SS::ok && v && p && a && binding.gid.live && media.pause,
          "next valid sample recovers the live mode");
    sim.pfcc.fault = true;
    CHECK(provider.try_sample_port(a, p, v, &media) == SS::skipped && !a && !p && !v && empty(media) &&
              hca.transport.quarantined,
          "transport fault suppresses the complete sample");
    hca.transport.quarantined = false; // release the simulated fault for fixture teardown
    CHECK(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty(), "clean teardown");
}

void s9_media_mapping() {
    scenario = "Darwin media type, connector and rate agreement";
    const uint32_t fdx = IFM_ETHER | IFM_FDX;
    const uint32_t cr4 = fdx | IFM_100G_CR4;
    auto expect = [](Hca::PortMedia port, uint32_t type, unsigned gbps, const char *why) {
        const auto actual = managed_media(port);
        CHECK(actual.type == type && actual.speed == gbps * 1000000000ull, why);
    };
    expect({1u << 20, 0, 1000, 7}, cr4, 100, "legacy 100GBase-CR4, full duplex");
    expect({1u << 20, 0, 0, 0, true}, cr4 | IFM_FLOW, 100, "legacy CR4 plus known pause");
    expect({1u << 20, 1u << 9, 1000, 7}, cr4, 100, "agreeing operational masks");
    expect({0, 1u << 9, 1000, 7}, cr4, 100, "extended mode with direct attach");
    expect({0, 1u << 9, 1000, 0}, 0, 100, "extended mode alone cannot identify copper");
    // The modes of later cards, with and without the data rate field.
    expect({0, 1u << 8, 0, 7}, fdx | IFM_50G_CP, 50, "50G over one lane, no data rate");
    expect({0, 1u << 10, 0, 7}, fdx | IFM_100G_CP2, 100, "100G over two lanes");
    expect({0, 1u << 11, 1000, 7}, fdx | IFM_100G_CR_PAM4, 100, "100G over one lane");
    expect({0, 1u << 12, 0, 7}, fdx | IFM_200G_CR4_PAM4, 200, "200G over four lanes, no data rate");
    expect({0, 1u << 13, 2000, 7}, 0, 200, "200G over two lanes: speed only");
    expect({0, 1u << 16, 0, 7}, 0, 400, "400G over four lanes, no data rate");
    expect({0, 1u << 15, 4000, 6}, 0, 400, "400G over eight lanes on fibre");
    expect({0, 1u << 12, 1000, 7}, 0, 0, "200G mode contradicted by the data rate");
    expect({0, 1u << 22, 0, 7}, 0, 0, "unknown extended mode, no data rate");
    expect({0, 1u << 22, 8000, 7}, 0, 800, "unknown extended mode: the data rate alone");
    expect({1u << 21, 0, 1000, 6}, fdx | IFM_100G_SR4, 100, "fibre SR4");
    expect({1u << 22, 0, 1000, 1}, fdx | IFM_100G_KR4, 100, "backplane KR4");
    expect({1u << 21, 1u << 9, 1000, 7}, 0, 100, "direct attach conflicts with SR4");
    expect({1u << 20, 0, 1000, 6}, 0, 100, "fibre conflicts with CR4");
    expect({1u << 23, 0, 1000, 6}, 0, 100, "LR4 or ER4: speed only");
    expect({1u << 6, 0, 400, 7}, fdx | IFM_40G_CR4, 40, "40G copper");
    expect({1u << 29, 0, 250, 6}, fdx | IFM_25G_SR, 25, "25G fibre");
    expect({1u << 30, 0, 500, 7}, fdx | IFM_50G_CR2, 50, "50G copper");
    expect({1u << 20, 0, 400, 7}, 0, 0, "contradictory data rate");
    expect({1u << 20, 1u << 5, 0, 7}, 0, 0, "incompatible masks");
    // Masks that name no single known mode fall back to the data rate.
    // Several operational modes of one rate: the cable picks the medium.
    expect({0x00b00000, 0, 0, 7, true}, cr4 | IFM_FLOW, 100, "observed CR4+SR4+LR4 on direct attach, no data rate");
    expect({0x00b00000, 0, 0, 6}, fdx | IFM_100G_SR4, 100, "the same mask on fibre selects SR4");
    expect({0x00b00000, 0, 0, 0}, 0, 100, "the same mask with no connector: speed only");
    expect({0x00b00000, 0, 0, 1}, 0, 100, "the same mask on a backplane: speed only");
    expect({0x00b00000, 0, 1000, 7}, cr4, 100, "the same mask with an agreeing data rate");
    expect({0x00b00000, 0, 400, 7}, 0, 0, "the same mask with a contradictory data rate");
    expect({0x00b00000, 1u << 9, 0, 7}, cr4, 100, "the same mask with the agreeing extended mode");
    expect({0x00b00000, 1u << 5, 0, 7}, 0, 0, "the same mask with a 40G extended mode");
    expect({(1u << 20) | (1u << 6), 0, 0, 7}, 0, 0, "modes of two rates without a data rate");
    expect({(1u << 20) | (1u << 6), 0, 400, 7}, fdx | IFM_40G_CR4, 40, "modes of two rates: the data rate decides");
    expect({(1u << 20) | (1u << 9), 0, 0, 7}, 0, 0, "a known and an unknown mode without a data rate");
    expect({3u << 20, 0, 1000, 7}, cr4, 100, "CR4 and SR4 on direct attach");
    expect({0, 3u << 8, 1000, 7}, cr4, 100, "ambiguous extended mask: rate and direct attach");
    expect({0, 3u << 8, 1000, 7, true}, cr4 | IFM_FLOW, 100, "fallback keeps known pause");
    expect({0, 1u << 22, 1000, 7}, cr4, 100, "unknown extended mode: rate and direct attach");
    expect({1u << 9, 0, 1000, 7}, cr4, 100, "unknown legacy mode: rate and direct attach");
    expect({0, 0, 1000, 7}, cr4, 100, "no operational mask: rate and direct attach");
    expect({0, 0, 400, 7}, fdx | IFM_40G_CR4, 40, "rate fallback at 40G copper");
    expect({3u << 20, 0, 1000, 6}, fdx | IFM_100G_SR4, 100, "CR4 and SR4 on fibre");
    expect({(1u << 20) | (1u << 9), 0, 1000, 6}, 0, 100, "a known and an unknown mode on fibre: speed only");
    expect({0, 1u << 22, 1000, 0}, 0, 100, "unknown mode and connector: speed only");
    expect({0, 0, 2000, 7}, 0, 200, "a rate with no Darwin copper medium: speed only");
    expect({3u << 20, 0, 0, 7}, cr4, 100, "CR4 and SR4 on direct attach without a data rate");
    expect({0, 1u << 22, 0, 7}, 0, 0, "unknown mode without a data rate");
    expect({0, 0, 1005, 7}, 0, 0, "a fractional data rate is not a link speed");
    expect({1u << 20, 1u << 22, 1000, 7}, cr4, 100, "unknown extended mode beside a known legacy mode");
    expect({1u << 20, 1u << 22, 0, 7}, 0, 0, "unknown extended mode without a data rate");
    expect({0, 0, 0, 7, true}, 0, 0, "pause and cable alone do not identify a link");
}

void s10_media_schedule() {
    scenario = "media publication deadlines across watchdog cadence changes";
    constexpr uint64_t ms = 1000000;
    const uint64_t base = (1ull << 40) + 1;
    ManagedMediaSchedule clock;
    bool pcie = true;
    clock.start(base, false);
    CHECK(clock.limit(base, 500) == 100 && clock.limit(base, 1) == 1 && clock.limit(base + 98 * ms + 1, 50) == 2,
          "bound idle retry without delaying packet service");
    CHECK(!clock.due(base + 100 * ms - 1, pcie) && !pcie && clock.due(base + 100 * ms, pcie) && !pcie,
          "retry first publication at 100 ms");
    // Skip two attempts, as when the provider command lock is busy.
    CHECK(clock.limit(base + 101 * ms, 500) == 99 && clock.due(base + 200 * ms, pcie) && !pcie &&
              clock.due(base + 300 * ms, pcie) && !pcie,
          "skips retain the short cadence");
    clock.published(base + 300 * ms, true);
    CHECK(clock.limit(base + 300 * ms, 500) == 500 && clock.due(base + 800 * ms, pcie) && !pcie,
          "successful retry restores the ordinary interval");
    clock.published(base + 800 * ms, false);
    CHECK(clock.limit(base + 900 * ms, 500) == 1 && clock.due(base + 900 * ms, pcie) && !pcie &&
              clock.due(base + 1000 * ms, pcie) && pcie,
          "an overdue retry cannot sleep a whole watchdog period or accelerate PCIe reads");
    clock.published(base + 1000 * ms, true);
    CHECK(clock.due(base + 1500 * ms, pcie) && !pcie && clock.due(base + 2000 * ms, pcie) && pcie,
          "ordinary 500 ms media and one second PCIe cadence");
}

void s11_media_under_interrupts() {
    scenario = "continuations preserve the earliest pending poll";
    constexpr uint64_t ms = 1000000, base = (1ull << 40) + 1;
    struct OneShot {
        uint64_t now = 0, expiry = 0;
        bool fail = false;
        int setTimeoutMS(unsigned delay) {
            if (fail) return -1;
            expiry = now + delay * 1000000ull; // replaces even a signalled wake
            return 0;
        }
    } timer;
    ManagedPollTimer poll;
    ManagedMediaSchedule clock;
    clock.start(base, false);
    timer.now = base;
    CHECK(poll.request(base, 50) && !poll.request(base + ms, 50) && !poll.request(base + ms, 1) &&
              poll.take(base + 2 * ms) == 1 && !poll.take(base + 2 * ms),
          "one signal carries the earliest publisher or MTU request");
    timer.fail = true;
    CHECK(!poll.arm(timer, base, 1), "failed timer request does not establish a deadline");
    timer.fail = false;
    CHECK(poll.arm(timer, base, 50) && timer.expiry == base + 50 * ms, "initial watchdog armed");
    unsigned ticks = 0;
    std::vector<uint64_t> samples;
    // Productive continuations every 200 us, including just before dispatch
    // of an expired timer. Unconditionally replacing the one-shot starves it.
    for (timer.now = base; timer.now <= base + 601 * ms; timer.now += ms / 5) {
        poll.arm(timer, timer.now, 1);
        if (timer.now < timer.expiry) continue;
        poll.fired();
        ++ticks;
        bool pcie = false;
        if (clock.due(timer.now, pcie)) {
            samples.push_back(timer.now - base);
            clock.published(timer.now, true);
        }
        poll.arm(timer, timer.now, clock.limit(timer.now, 50));
        poll.arm(timer, timer.now, 1);
    }
    CHECK(ticks == 601 && samples.size() == 2 && samples[0] == 100 * ms && samples[1] == 600 * ms,
          "continuous productive IRQs allow both pending retry and normal sampling");
    poll.fired();
    poll.arm(timer, timer.now, 50);
    const uint64_t watchdog = timer.expiry;
    timer.now = watchdog - ms / 2;
    poll.arm(timer, timer.now, 1);
    CHECK(timer.expiry == watchdog, "a near-due watchdog beats a fresh continuation");
}
} // namespace

int main() {
    struct Step {
        void (*fn)();
        const char *name;
    };
    const Step steps[] = {
        {s1_hca_entry_and_semantics, "hca entry and PAOS/vport semantics"},
        {s2_gid_network_gates, "network and GID gates"},
        {s3_paos_down_commits, "PAOS down commits"},
        {s4_skips_are_invalid_and_never_commit, "skips invalid, no commit"},
        {s5_post_firmware_quiesce, "post-firmware quiesce"},
        {s6_failures_clear_the_cache, "firmware refusals clear cache"},
        {s7_hca_media_read, "media read frame, decode and refusals"},
        {s8_media_provider_contract, "media sample contract"},
        {s9_media_mapping, "negotiated Ethernet media mapping"},
        {s10_media_schedule, "media retry timing"},
        {s11_media_under_interrupts, "media deadlines under sustained productive interrupts"},
    };
    for (const Step &st : steps) {
        st.fn();
        printf("progress: %s done, %d failure(s) so far\n", st.name, failures);
        fflush(stdout);
    }
    printf("carrier-port fixture: %d failure(s)\n", failures);
    return failures ? 1 : 0;
}
