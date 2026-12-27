/* RxHandoff on real threads: per-lane order, exactly-once ownership, bounded
 * overflow, re-entry from delivery, and joins while producers' packets are
 * still queued. */
#include "rx_handoff.hpp"
#include <atomic>
#include <stdio.h>
#include <thread>
#include <unistd.h>
#include <vector>

struct fake_mbuf {
    fake_mbuf *next = nullptr;
    unsigned lane = 0, sequence = 0;
    std::atomic<unsigned> delivered{0}, freed{0};
};
mbuf_t mbuf_nextpkt(mbuf_t m) {
    return m->next;
}
void mbuf_setnextpkt(mbuf_t m, mbuf_t n) {
    m->next = n;
}
void mbuf_freem_list(mbuf_t m) {
    while (m) {
        mbuf_t n = m->next;
        ++m->freed;
        m = n;
    }
}

using cx5_native::RxHandoff;
static unsigned failures = 0;
static void check(bool ok, const char *what) {
    printf("%s %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok) ++failures;
}

struct Sink {
    std::atomic<unsigned> packets{0}, active{0}, overlap{0}, disorder{0};
    unsigned next[RxHandoff::lane_limit]{};
    std::atomic<bool> hold{false};
    RxHandoff *reenter = nullptr;
    std::atomic<unsigned> reentered{0};
    static void deliver(void *context, mbuf_t head, unsigned packets, uint32_t) {
        auto &s = *static_cast<Sink *>(context);
        const unsigned now = ++s.active;
        unsigned seen = s.overlap;
        while (now > seen && !s.overlap.compare_exchange_weak(seen, now)) {}
        while (s.hold)
            usleep(50);
        unsigned count = 0;
        for (mbuf_t m = head; m;) {
            mbuf_t n = m->next;
            if (m->sequence != s.next[m->lane]) ++s.disorder;
            s.next[m->lane] = m->sequence + 1;
            ++m->delivered;
            ++count;
            m = n;
        }
        if (count != packets) ++s.disorder;
        if (s.reenter) {
            (void)s.reenter->totals();
            ++s.reentered;
        }
        s.packets += packets;
        --s.active;
    }
};

static void ordered() {
    constexpr unsigned lanes = 8, each = 20000;
    std::vector<fake_mbuf> pool(lanes * each);
    Sink sink;
    RxHandoff h;
    sink.reenter = &h;
    check(h.start(lanes, Sink::deliver, &sink), "ordered: start");
    std::vector<std::thread> producers;
    for (unsigned l = 0; l < lanes; ++l)
        producers.emplace_back([&, l] {
            for (unsigned i = 0; i < each;) {
                const unsigned run = 1 + (i % 7) < each - i ? 1 + (i % 7) : each - i;
                fake_mbuf *head = &pool[l * each + i], *tail = head;
                for (unsigned k = 0; k < run; ++k) {
                    fake_mbuf *m = &pool[l * each + i + k];
                    m->lane = l;
                    m->sequence = i + k;
                    m->next = nullptr;
                    if (k) tail->next = m;
                    tail = m;
                }
                while (!h.push(l, head, tail, run, run * 100))
                    usleep(20);
                i += run;
            }
        });
    for (auto &p : producers)
        p.join();
    while (sink.packets != lanes * each)
        usleep(100);
    h.stop();
    bool once = true;
    for (auto &m : pool)
        once = once && m.delivered == 1 && m.freed == 0;
    check(once, "ordered: every packet delivered exactly once");
    check(sink.disorder == 0, "ordered: each lane kept its order");
    check(sink.overlap > 1, "ordered: lanes delivered at the same time");
    check(h.totals().packets == lanes * each && sink.reentered > 0, "ordered: totals survive stop");
}

static void bounded_and_stopped() {
    constexpr unsigned extra = 100, total = RxHandoff::packet_limit + 1 + extra;
    std::vector<fake_mbuf> pool(total);
    Sink sink;
    RxHandoff h;
    sink.hold = true;
    check(h.start(1, Sink::deliver, &sink), "bounded: start");
    for (unsigned i = 0; i < total; ++i)
        pool[i].sequence = i;
    check(h.push(0, &pool[0], &pool[0], 1, 1), "bounded: first accepted");
    while (!sink.active)
        usleep(50);
    unsigned refused = 0;
    for (unsigned i = 1; i < total; ++i)
        if (!h.push(0, &pool[i], &pool[i], 1, 1)) ++refused;
    check(refused == extra && h.totals().dropped == extra, "bounded: refuses past the limit");
    check(!h.push(0, &pool[total - 1], &pool[total - 1], 1, RxHandoff::byte_limit),
          "bounded: refuses past the byte limit");
    std::thread stopper([&] { h.stop(); });
    usleep(20000);
    sink.hold = false;
    stopper.join();
    bool owned = true;
    for (unsigned i = 0; i < total; ++i) {
        const unsigned consumed = pool[i].delivered + pool[i].freed;
        owned = owned && consumed == (i <= RxHandoff::packet_limit ? 1u : 0u);
    }
    check(owned, "stop: queued packets freed once, refused ones left to the caller");
    check(h.required() && !h.push(0, &pool[0], &pool[0], 1, 1), "stop: stays required, accepts nothing");
    h.stop();
    check(true, "stop: repeat is harmless");
}

static void failed_start() {
    Sink sink;
    RxHandoff h;
    fake_thread_failures = 4;
    check(!h.start(8, Sink::deliver, &sink) && !h.required(), "failed start: unwinds the lanes already running");
    fake_thread_failures = 0;
    check(!h.start(0, Sink::deliver, &sink) && !h.start(9, Sink::deliver, &sink), "failed start: lane count checked");
    check(h.start(8, Sink::deliver, &sink), "failed start: a later start works");
    h.cancel();
    check(!h.required(), "cancel: direct delivery allowed again");
    for (unsigned i = 0; i < 200; ++i) {
        RxHandoff again;
        again.start(8, Sink::deliver, &sink);
        again.stop();
    }
    check(true, "start/stop: 200 immediate joins");
}

int main() {
    ordered();
    bounded_and_stopped();
    failed_start();
    printf("%u failures\n", failures);
    return failures != 0;
}
