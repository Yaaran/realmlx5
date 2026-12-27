/* Budget-48 RX shard-poll regression (permanent, guarded target).
 *
 * Real Hca + fake firmware transport. Each variant owns one fresh queue generation:
 * ethernet_create 8 RQ / 8 TX / 8 workers (RQT log 3, general software LRO,
 * empty flow), ethernet_ip_start at the MTU under test, firmware-staged CQEs
 * through the rig's WQE-named staging, then the public
 * ethernet_ip_rx_poll_shard.
 *
 * Fixed expectations against the RX poll policy:
 *  - unmanaged starts and managed MTU 1501/4096/9000 -> cap 32, drain 18;
 *    managed 2034 -> cap 48, drain 11; managed 1500 -> cap 64, drain 7
 *    (1+7+2 passes x 64 = 640 fit, the next pass would exceed); opt-in via
 *    q.rx_poll_managed immediately before ethernet_ip_start (consumed and
 *    cleared there); no last partial pass, generation and ABI unchanged;
 *  - a wave beyond cap splits exactly at the cap (a 49-CQE wave splits only
 *    below cap; at cap 64 it arrives whole with no hit), a lone CQE arrives in
 *    strict stage order, and the private ready ring squeezes the effective
 *    budget to 40 (at-cap for cap 32, below-cap for 48 and 64) and to 30
 *    (below-cap for all);
 *  - 9 fixed 40-CQE waves carry the consumer past 512 with order intact;
 *  - cap 48 (managed 2034) additionally: 48 mergeable frames seal as 3x16
 *    segments (segment cap unchanged), and a CQE poisoned at position 49
 *    yields no fault while poll 1 stops exactly at the cap; the fault
 *    appears only when poll 2 harvests it (that poll 1 performs no extra
 *    owner load is established by source review, not by this test);
 *  - cap 64 (managed 1500) additionally: 64 mergeables seal as 4x16; cap-1,
 *    at-cap and cap+1 waves; a full pass fills the 64-slot staging ring, a
 *    repeated call then delivers and advances nothing, and the 65th CQE lands
 *    only after a take frees room; 63 free slots clamp a full-budget pass to
 *    63 (below hit); a CQE poisoned at position 65 is neither peeked nor
 *    advanced while the ring is full and faults only once room frees for its
 *    harvest.
 *
 * No sleeps, no live operations, no aborting controls.
 */
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>

#pragma push_macro("main")
#define main budget48_rig_main_unused_
#include <test_kernel_hca.cpp> // rig: reset, sim, lro_build, stage_lro_frame
#pragma pop_macro("main")

namespace {
int failures = 0;
#define CHECK(c)                                                                                                       \
    do {                                                                                                               \
        if (!(c)) {                                                                                                    \
            ++failures;                                                                                                \
            std::printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #c);                                                    \
        }                                                                                                              \
    } while (0)

using Counters = cx5_native::RxLroCounters;
Hca *g_hca = nullptr;

constexpr unsigned wrap_waves = 9; // 182 + 9*40 = 542: crosses the 512 ring

void stage_batch(Hca::EthernetQueues &q, uint8_t *w, uint32_t seq0, unsigned n, bool mergeable = false) {
    LroFrame f{};
    if (mergeable) {
        f.ts = true;
        f.flags = 0x10;
    } // ACK-only, mergeable
    else
        f.flags = 0x18; // PSH: singleton
    f.pay = 40;
    f.win = 100;
    f.ttl = 55;
    for (unsigned i = 0; i < n; ++i) {
        // Mergeable streams must continue by payload size; singletons by 1.
        f.seq = mergeable ? seq0 + i * 40u : seq0 + i;
        const uint16_t len = lro_build(w, g_hca->mac, f);
        stage_lro_frame(q, 3, i, w, len, 0x06, 0x48, 0, 9);
    }
}

struct Drain {
    uint32_t next;
};

void take_frame(Hca &hca, Hca::EthernetQueues &q, Drain &d, uint16_t want_bytes, uint8_t want_segments,
                uint32_t step = 1) {
    static uint8_t out[2048];
    uint16_t bytes = 0;
    uint8_t origin = 0xC5, segs = 0;
    if (!hca.ethernet_ip_rx_take_shard(q, 3, out, sizeof out, bytes, nullptr, &segs, &origin)) {
        CHECK(false);
        return;
    }
    CHECK(bytes == want_bytes && segs == want_segments && origin == 3);
    if (cx5::read_be32(out + 38) != d.next) { // aggregate carries first seq
        ++failures;
        std::printf("FAIL seq: want=%u got=%u bytes=%u segs=%u\n", d.next, cx5::read_be32(out + 38), bytes, segs);
    }
    d.next = d.next + step; // aggregates cover 16 seqs
}

void take_order(Hca &hca, Hca::EthernetQueues &q, Drain &d, unsigned want) {
    for (unsigned i = 0; i < want; ++i)
        take_frame(hca, q, d, 94, 0);
}

unsigned poll_consumed(Hca &hca, Hca::EthernetQueues &q) {
    unsigned consumed = 0xBADF00D;
    hca.ethernet_ip_rx_poll_shard(q, 3, 8, &consumed);
    return consumed;
}

struct Snap {
    uint64_t cqes, hits, at, below, merged, seg_limit;
};
Snap snap(const Counters &c) {
    return {c.poll_cqes,   c.poll_budget_hits,  c.poll_budget_hits_at_cap, c.poll_budget_hits_below_cap,
            c.seal_merged, c.seal_segment_limit};
}

void scenario(Hca &hca, Hca::EthernetQueues &q, Counters &c, uint16_t mtu, bool managed, uint32_t seq0) {
    const unsigned cap = managed ? (mtu == 2034 ? 48u : mtu == 1500 ? 64u : 32u) : 32u;
    CHECK(q.rx_poll_policy.budget_cap == cap);
    CHECK(q.rx_poll_policy.drain_passes == (cap == 48u ? 11u : cap == 64u ? 7u : 18u));
    CHECK(!q.rx_poll_managed); // consumed and cleared at start
    unsigned consumed = 7;
    CHECK(!hca.ethernet_ip_rx_poll_shard(q, 8, 8, &consumed) && consumed == 0);
    CHECK(!hca.ethernet_ip_rx_poll_shard(q, 0, 0, &consumed));
    CHECK(!hca.ethernet_ip_rx_poll_shard(q, 1, 4, &consumed));

    static uint8_t w[2048];
    Drain d{seq0};
    uint32_t sb = seq0; // staging sequence cursor
    const Snap gen0 = snap(c);

    // A. 49 singletons: below cap, pass 1 == cap (at-cap hit), pass 2 the
    //    remainder; at cap 64 the whole wave arrives in one pass, no hit.
    stage_batch(q, w, sb, 49);
    sb += 49;
    const unsigned a_want = cap < 49u ? cap : 49u; // expected, not measured
    Snap s = snap(c);
    CHECK(poll_consumed(hca, q) == a_want);
    CHECK(poll_consumed(hca, q) == 49u - a_want);
    CHECK(c.poll_budget_hits - s.hits == (a_want == cap ? 1u : 0u) &&
          c.poll_budget_hits_at_cap - s.at == (a_want == cap ? 1u : 0u) && c.poll_budget_hits_below_cap - s.below == 0);
    CHECK(poll_consumed(hca, q) == 0);
    take_order(hca, q, d, 49);

    // B. One CQE, its own pass.
    stage_batch(q, w, sb, 1);
    sb += 1;
    s = snap(c);
    CHECK(poll_consumed(hca, q) == 1);
    CHECK(c.poll_budget_hits - s.hits == 0);
    take_order(hca, q, d, 1);

    // C. 40 free slots: cap 32 clamps to itself, caps 48 and 64 clamp to 40.
    stage_batch(q, w, sb, 24);
    sb += 24;
    CHECK(poll_consumed(hca, q) == 24); // one call: 24 < any cap
    CHECK(poll_consumed(hca, q) == 0);
    stage_batch(q, w, sb, 42);
    sb += 42;
    const unsigned want_c = cap == 32u ? 32u : 40u; // expected, not measured
    s = snap(c);
    CHECK(poll_consumed(hca, q) == want_c);
    CHECK(c.poll_budget_hits - s.hits == 1 &&
          (cap == 32u ? c.poll_budget_hits_at_cap - s.at == 1 : c.poll_budget_hits_below_cap - s.below == 1));
    take_order(hca, q, d, 24 + want_c);
    CHECK(poll_consumed(hca, q) == 42u - want_c);
    take_order(hca, q, d, 42u - want_c);

    // D. 30 free slots: effective budget 30 < any cap -> below counter.
    stage_batch(q, w, sb, 34);
    sb += 34;
    s = snap(c);
    if (cap == 32u) {
        CHECK(poll_consumed(hca, q) == 32u && c.poll_budget_hits_at_cap - s.at == 1);
        CHECK(poll_consumed(hca, q) == 2u);
    } else {
        CHECK(poll_consumed(hca, q) == 34u);
        CHECK(c.poll_budget_hits - s.hits == 0);
    }
    CHECK(poll_consumed(hca, q) == 0); // 34 sit in the ring
    stage_batch(q, w, sb, 32);
    sb += 32;
    s = snap(c);
    CHECK(poll_consumed(hca, q) == 30u);
    CHECK(c.poll_budget_hits - s.hits == 1 && c.poll_budget_hits_below_cap - s.below == 1 &&
          c.poll_budget_hits_at_cap - s.at == 0);
    take_order(hca, q, d, 64);
    CHECK(poll_consumed(hca, q) == 2u);
    take_order(hca, q, d, 2);

    // E. CQ wrap: fixed wave count, fixed pass pattern per wave, exact
    //    consumer accounting; 182 -> 542 crosses the 512-entry boundary.
    for (unsigned wave = 0; wave < wrap_waves; ++wave) {
        stage_batch(q, w, sb, 40);
        sb += 40;
        if (cap == 32u) {
            CHECK(poll_consumed(hca, q) == 32u);
            take_order(hca, q, d, 32);
            CHECK(poll_consumed(hca, q) == 8u);
            take_order(hca, q, d, 8);
        } else {
            CHECK(poll_consumed(hca, q) == 40u); // caps 48 and 64: whole wave
            take_order(hca, q, d, 40);
        }
    }
    CHECK(q.rx[3].consumer == 542u);
    CHECK(c.poll_cqes - gen0.cqes == d.next - seq0 && d.next == sb);

    if (managed && mtu == 2034) {
        // 48 mergeable frames at cap 48: exactly 3 aggregates of 16 segments.
        stage_batch(q, w, d.next, 48, /*mergeable=*/true);
        s = snap(c);
        CHECK(poll_consumed(hca, q) == 48u);
        CHECK(poll_consumed(hca, q) == 0);
        CHECK(c.poll_budget_hits_at_cap - s.at == 1);
        const uint16_t agg = uint16_t(66 + 16 * 40); // ts header 66 B + 16*40
        for (unsigned a = 0; a < 3; ++a)
            take_frame(hca, q, d, agg, 16, 16 * 40u);
        CHECK(c.seal_merged - s.merged == 3 && c.seal_segment_limit - s.seg_limit == 3);
        // CQE 49 poisoned (opcode 15, owner bit kept): poll 1 stops at the cap
        // having consumed 48 with no fault; poll 2 faults harvesting it.
        auto &rx = q.rx[3];
        stage_batch(q, w, d.next, 49);
        auto *bad = rx.cq.buffer.cpu + ((rx.consumer + 48) & 511u) * 64;
        bad[63] = uint8_t((15u << 4) | (bad[63] & 1u));
        const uint32_t mal = rx.malformed;
        CHECK(poll_consumed(hca, q) == 48u);
        CHECK(!rx.fault && rx.malformed == mal); // stopped at cap, no fault from 49 yet
        CHECK(poll_consumed(hca, q) == 0);
        CHECK(rx.fault && rx.malformed == mal + 1); // fault only on harvest of 49
        take_order(hca, q, d, 48);
    } else if (managed && mtu == 1500) {
        // cap 64 / drain 7: one full pass fills the 64-slot staging ring.
        // 64 mergeable frames seal as exactly 4 aggregates of 16 segments.
        stage_batch(q, w, d.next, 64, /*mergeable=*/true);
        s = snap(c);
        CHECK(poll_consumed(hca, q) == 64u);
        CHECK(poll_consumed(hca, q) == 0);
        CHECK(c.poll_budget_hits_at_cap - s.at == 1);
        const uint16_t agg = uint16_t(66 + 16 * 40);
        for (unsigned a = 0; a < 4; ++a)
            take_frame(hca, q, d, agg, 16, 16 * 40u);
        CHECK(c.seal_merged - s.merged == 4 && c.seal_segment_limit - s.seg_limit == 4);
        auto &rx = q.rx[3];
        // cap-1: 63 staged arrive whole (CQ empty), no budget hit.
        stage_batch(q, w, d.next, 63);
        s = snap(c);
        CHECK(poll_consumed(hca, q) == 63u && c.poll_budget_hits - s.hits == 0);
        take_order(hca, q, d, 63);
        // At cap and beyond: 65 staged; pass 1 == 64 (at-cap hit) fills the ring,
        // a repeated call delivers nothing and advances nothing, and the 65th
        // CQE lands only after the consumer frees room.
        stage_batch(q, w, d.next, 65);
        s = snap(c);
        CHECK(poll_consumed(hca, q) == 64u);
        CHECK(c.poll_budget_hits - s.hits == 1 && c.poll_budget_hits_at_cap - s.at == 1 &&
              c.poll_budget_hits_below_cap - s.below == 0);
        const uint32_t full = rx.consumer;
        CHECK(poll_consumed(hca, q) == 0 && rx.consumer == full); // full ring: no advance
        take_order(hca, q, d, 64);
        CHECK(poll_consumed(hca, q) == 1); // the 65th, no new hit
        CHECK(c.poll_budget_hits - s.hits == 1);
        take_order(hca, q, d, 1);
        // 63 free slots: one frame sits in the ring, the full-budget pass is
        // clamped to 63 (below hit); the last CQE arrives only after a take.
        stage_batch(q, w, d.next, 1);
        CHECK(poll_consumed(hca, q) == 1);
        stage_batch(q, w, d.next + 1, 64);
        s = snap(c);
        CHECK(poll_consumed(hca, q) == 63u);
        CHECK(c.poll_budget_hits - s.hits == 1 && c.poll_budget_hits_below_cap - s.below == 1 &&
              c.poll_budget_hits_at_cap - s.at == 0);
        CHECK(poll_consumed(hca, q) == 0); // ring full again
        take_order(hca, q, d, 64);
        CHECK(poll_consumed(hca, q) == 1);
        take_order(hca, q, d, 1);
        // CQE 65 poisoned (opcode 15, owner bit kept) behind a full ring: the
        // cap pass stops with no fault, repeated full-ring calls neither peek
        // nor advance, and the fault appears only once a take frees room for
        // the harvest.
        stage_batch(q, w, d.next, 65);
        auto *bad = rx.cq.buffer.cpu + ((rx.consumer + 64) & 511u) * 64;
        bad[63] = uint8_t((15u << 4) | (bad[63] & 1u));
        const uint32_t mal = rx.malformed;
        CHECK(poll_consumed(hca, q) == 64u); // at cap, ring full
        CHECK(!rx.fault && rx.malformed == mal);
        const uint32_t stopped = rx.consumer;
        CHECK(poll_consumed(hca, q) == 0 && rx.consumer == stopped && !rx.fault &&
              rx.malformed == mal); // no peek, no advance
        take_order(hca, q, d, 1);   // frees room
        CHECK(poll_consumed(hca, q) == 0);
        CHECK(rx.fault && rx.malformed == mal + 1); // fault at harvest
        take_order(hca, q, d, 63);
    }
    std::printf("OBS mtu=%u %s cap=%u poll_cqes=%u consumer=%u\n", mtu, managed ? "managed" : "unmanaged", cap,
                unsigned(c.poll_cqes - gen0.cqes), q.rx[3].consumer);
}

bool variant(uint16_t mtu, bool managed, uint32_t seq0) {
    reset();
    sim.eth_lro_cap = true;
    sim.eth_lro_min_mss = 536;
    sim.eth_lro_timers[0] = 300;
    sim.eth_log_max_rqt_size = 3;
    Hca hca;
    g_hca = &hca;
    auto q = std::make_unique<Hca::EthernetQueues>();
    static Counters cn[8];
    if (!hca.attach_and_start(nullptr, nullptr) || !hca.configure_ethernet_mtu(9000) ||
        !hca.ethernet_create(*q, 2, 3, true, true, true, cx5::EthernetLroFlow{}, true, true, true, 8, 8, 8)) {
        CHECK(false);
        return false;
    }
    CHECK(q->rx_count == 8 && q->tx_count == 8 && q->rx_workers == 8 && q->rqt_entries == 8);
    CHECK(sim.rq_logs.size() == 8);
    for (unsigned i = 0; i < sim.rq_logs.size(); ++i)
        CHECK(sim.rq_logs[i] == 9);
    if (managed) q->rx_poll_managed = true; // managed mode-2 opt-in
    const bool started = hca.ethernet_ip_start(*q, mtu);
    CHECK(started);
    for (unsigned i = 0; i < 8 && started; ++i) {
        CHECK(q->rx[i].geometry.slots() == 512u && q->rx[i].geometry.credits == 496u);
        const uint64_t align = 1ull << q->rx[i].geometry.page_log;
        CHECK(q->rx[i].pool_cpu && q->rx[i].pool.cpu);
        CHECK((q->rx[i].pool_dma & (align - 1u)) == 0);
        CHECK(size_t(q->rx[i].pool_cpu - q->rx[i].pool.cpu) == size_t(q->rx[i].pool_dma - q->rx[i].pool.dma));
        q->rx[i].lro_counters = &cn[i];
    }
    if (started) scenario(hca, *q, cn[3], mtu, managed, seq0);
    CHECK(hca.ethernet_ip_stop(*q));
    CHECK(hca.ethernet_destroy(*q));
    CHECK(hca.stop());
    return started;
}

int run_all() {
    for (uint16_t mtu : {uint16_t(1500), uint16_t(2034), uint16_t(9000)})
        variant(mtu, false, uint32_t(mtu) << 16);
    for (uint16_t mtu : {uint16_t(1500), uint16_t(1501), uint16_t(2034), uint16_t(4096), uint16_t(9000)})
        variant(mtu, true, (uint32_t(mtu) << 16) | 0x8000u);
    CHECK(sim.buffers == 0); // nothing mapped past teardown
    std::printf("BUDGET48-SHARD failures=%d\n", failures);
    return failures ? 1 : 0;
}
} // namespace

int main() {
    return run_all();
}
