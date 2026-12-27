/* Managed Ethernet stats fixture for the system-ethernet counter paths.
 *
 * The production methods run verbatim: extract_managed_stats.py copies the
 * shared types and every counter-touching definition (confirm_output,
 * outputManaged, submit_rx, count_rx_failure, the packet callbacks, the
 * data-path gate) out of the patched tree, and the real
 * cx5::ethernet_output_list from core/ stages TX lists. Only the BSD seam is
 * faked: the ifnet_stat counter store is real storage snapshotted before and
 * after each call, so every assertion is the total movement BSD would see —
 * stack-side synchronous accounting and driver increments alike. No sleeps,
 * no live kernel, no counter-source other than the scripted store.
 *
 * The RX block pins the managed bracket contract: on a Skywalk-capable port
 * the driver credits the saved post-LRO totals exactly once, only when its
 * two samples prove nothing else moved the input counters; any synchronous
 * stack movement (full, packets-only, bytes-only), a changed capability or a
 * failed read suppresses the driver credit, and a failed read never fails
 * delivery. Ordinary (non-Skywalk) ports stay counted once by the stack
 * alone, with no driver sampling at all.
 */
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/errno.h>
#include <unistd.h>

#include "cx5_ethernet_queue.hpp"
#include "fake_stats_bsd.hpp"
#include "rx_handoff.hpp"

namespace cx5_native {
#include "generated_stats_path.inc"

/* The class assembles ONLY extracted declarations. The extracted member
 * definitions below compile against it unchanged. */
class RdmaNetwork {
public:
#include "generated_stats_decls.inc"
};
#include "generated_stats_impl.inc"
} // namespace cx5_native

namespace {

unsigned failures = 0;

void check(bool ok, const char *what) {
    printf("%s %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok) ++failures;
}

struct Snap {
    uint64_t p, b, e;
};
Snap snap_in(const cx5_native::RdmaNetwork &, fake_ifnet *i) {
    return {i->st.packets_in, i->st.bytes_in, i->st.errors_in};
}
Snap snap_out(const cx5_native::RdmaNetwork &, fake_ifnet *i) {
    return {i->st.packets_out, i->st.bytes_out, i->st.errors_out};
}
void delta(const char *what, const Snap &a, const Snap &b, uint64_t p, uint64_t by, uint64_t e) {
    const uint64_t dp = b.p - a.p, db = b.b - a.b, de = b.e - a.e;
    if (dp == p && db == by && de == e) {
        printf("PASS %s\n", what);
        return;
    }
    ++failures;
    printf("FAIL %s (moved %" PRIu64 "/%" PRIu64 "/%" PRIu64 ", want "
           "%" PRIu64 "/%" PRIu64 "/%" PRIu64 ")\n",
           what, dp, db, de, p, by, e);
}

unsigned g_tx_calls = 0, g_tx_ok = 999;
int transmit(void *, const cx5::EthernetFrameSource &frame, uint16_t &bytes) {
    bytes = (uint16_t)frame.length;
    return ++g_tx_calls > g_tx_ok ? ENOBUFS : 0;
}
void service(void *context) {
    static_cast<fake_ifnet *>(context)->service_calls++;
}

using Rig_Net = cx5_native::RdmaNetwork;
struct Rig {
    fake_ifnet *iface;
    Rig_Net net;
};
Rig rig(uint32_t caps) {
    g_tx_calls = 0;
    g_tx_ok = 999;
    Rig r;
    r.iface = stats_iface(caps);
    r.net.interface_ = r.iface;
    r.net.if_up_ = true;
    r.net.data_path(true);
    r.net.managed_ = true;
    r.net.path_ = cx5_native::NetworkDataPath{r.iface, transmit, service, nullptr, nullptr};
    return r;
}

fake_mbuf *chain(unsigned n, uint8_t size) {
    fake_mbuf *head = nullptr, *tail = nullptr;
    for (unsigned i = 0; i < n; ++i) {
        fake_mbuf *m = stats_mbuf(size, (uint8_t)i);
        if (tail)
            tail->nextpkt = m;
        else
            head = m;
        tail = m;
    }
    return head;
}
bool freed_once(fake_mbuf *head) {
    for (; head; head = head->nextpkt)
        if (head->frees != 1) return false;
    return true;
}

/* one aggregate among two ordinary frames; submit_rx must never re-read the
 * consumed list: the batch totals are the only RX accounting source. */
const uint16_t kL2[3] = {1064, 64, 4096};
const uint8_t kSeg[3] = {1, 1, 4};
const uint64_t kL2Sum = 1064 + 64 + 4096, kL3Sum = kL2Sum - 3 * 14;
fake_mbuf *fill_batch(Rig_Net::RxBatch &b) {
    b = Rig_Net::RxBatch{};
    fake_mbuf *head = nullptr, *tail = nullptr;
    for (unsigned i = 0; i < 3; ++i) {
        fake_mbuf *m = stats_mbuf(kL2[i], (uint8_t)(0x30 + i));
        if (tail)
            tail->nextpkt = m;
        else
            head = m;
        tail = m;
        b.items[i].l2 = kL2[i];
        b.items[i].l3 = kL2[i] - 14;
        b.items[i].segments = kSeg[i];
        b.items[i].claim = i == 0   ? cx5::EthernetRxChecksum::ipv4
                           : i == 2 ? cx5::EthernetRxChecksum::ipv6
                                    : cx5::EthernetRxChecksum::none;
        b.l2 += kL2[i];
        ++b.count;
    }
    b.head = head;
    b.tail = tail;
    return head;
}

/* ---------------------------------------------------------------- TX ---- */

void tx_confirm_managed() {
    Rig r = rig(0);
    const Snap s0 = snap_out(r.net, r.iface);
    r.net.confirm_output(3, 4500);
    delta("confirm managed: BSD gains packets only", s0, snap_out(r.net, r.iface), 3, 0, 0);
    check(r.net.statistics_.out_packets == 3 && r.net.statistics_.out_bytes == 4500,
          "confirm managed: internal totals unchanged by the patch");
    check(r.iface->out_calls == 1, "confirm managed: one increment call");
}
void tx_confirm_legacy() {
    Rig r = rig(0);
    r.net.managed_ = false;
    const Snap s0 = snap_out(r.net, r.iface);
    r.net.confirm_output(3, 4500);
    delta("confirm legacy: bytes still charged", s0, snap_out(r.net, r.iface), 3, 4500, 0);
}
void tx_confirm_zero() {
    Rig r = rig(0);
    const Snap s0 = snap_out(r.net, r.iface);
    r.net.confirm_output(0, 4500);
    delta("confirm zero: stays silent", s0, snap_out(r.net, r.iface), 0, 0, 0);
}
void tx_down_managed() {
    Rig r = rig(0);
    r.net.data_path(false);
    fake_mbuf *list = chain(2, 64);
    const Snap s0 = snap_out(r.net, r.iface);
    check(r.net.outputManaged(list) == ENETDOWN, "output managed down: ENETDOWN");
    delta("output managed down: one BSD error", s0, snap_out(r.net, r.iface), 0, 0, 1);
    check(freed_once(list) && g_tx_calls == 0, "output managed down: list freed, never staged");
    check(r.net.statistics_.out_errors == 1, "output managed down: internal error counted once");
}
void tx_down_legacy() {
    Rig r = rig(0);
    r.net.managed_ = false;
    fake_mbuf *list = chain(2, 64);
    const Snap s0 = snap_out(r.net, r.iface);
    check(r.net.outputManaged(list) == ENETDOWN, "output legacy down: ENETDOWN unchanged");
    delta("output legacy down: no new BSD credit", s0, snap_out(r.net, r.iface), 0, 0, 0);
    check(freed_once(list) && r.net.statistics_.out_errors == 1, "output legacy down: freed with internal error only");
}
void tx_errors() {
    Rig r = rig(0);
    g_tx_ok = 1;
    fake_mbuf *list = chain(3, 64);
    const Snap s0 = snap_out(r.net, r.iface);
    check(r.net.outputManaged(list) == ENOBUFS, "output errors: first error returned");
    delta("output errors: failed packets credited once each", s0, snap_out(r.net, r.iface), 0, 0, 2);
    check(freed_once(list) && r.iface->service_calls == 1,
          "output errors: every packet released once, one service kick");
    check(r.net.statistics_.out_errors == 2, "output errors: internal errors match report");
}
void tx_success() {
    Rig r = rig(0);
    fake_mbuf *list = chain(2, 64);
    const Snap s0 = snap_out(r.net, r.iface);
    check(r.net.outputManaged(list) == 0, "output success: accepted");
    delta("output success: TX counters untouched here", s0, snap_out(r.net, r.iface), 0, 0, 0);
    check(freed_once(list) && r.iface->service_calls == 1, "output success: released once, one service kick");
}

/* ---------------------------------------------------------------- RX ---- */

void rx_skywalk_clean() {
    Rig r = rig(IFCAP_SKYWALK);
    Rig_Net::RxBatch b;
    fake_mbuf *head = fill_batch(b);
    const Snap s0 = snap_in(r.net, r.iface);
    check(r.net.submit_rx(b) == 0, "skywalk clean: handoff accepted");
    delta("skywalk clean: post-LRO totals credited exactly once", s0, snap_in(r.net, r.iface), 3, kL2Sum, 0);
    check(r.iface->stat_reads == 2 && r.iface->inputs == 1, "skywalk clean: exactly one bracket around one handoff");
    check(freed_once(head) && r.iface->taps == 3, "skywalk clean: consumed list tapped, mbufs owned by the stack");
    check(b.count == 0 && b.head == nullptr, "skywalk clean: batch reset after delivery");
    const auto &st = r.net.statistics_;
    check(st.in_packets == 3 && st.in_bytes == kL2Sum && st.in_lro_aggregates == 1 && st.in_lro_segments == 4 &&
              st.in_lro_bytes == kL2[2] - 14 && st.in_claims_ipv4 == 1 && st.in_claims_ipv6 == 1,
          "skywalk clean: internal per-item totals unaffected");
}
void rx_compat_full() {
    Rig r = rig(IFCAP_SKYWALK);
    r.iface->move_packets = true;
    r.iface->move_packet_count = 3;
    r.iface->move_bytes = true;
    r.iface->move_byte_count = kL3Sum; /* L3-style */
    Rig_Net::RxBatch b;
    fill_batch(b);
    const Snap s0 = snap_in(r.net, r.iface);
    check(r.net.submit_rx(b) == 0, "compat handler: handoff accepted");
    delta("compat handler: stack-only totals, no driver double-credit", s0, snap_in(r.net, r.iface), 3, kL3Sum, 0);
    check(r.iface->in_calls == 0 && r.iface->stat_reads == 2, "compat handler: driver sampled but credited nothing");
}
void rx_compat_packets_only() {
    Rig r = rig(IFCAP_SKYWALK);
    r.iface->move_packets = true;
    r.iface->move_packet_count = 3;
    Rig_Net::RxBatch b;
    fill_batch(b);
    const Snap s0 = snap_in(r.net, r.iface);
    check(r.net.submit_rx(b) == 0, "packets-only movement: handoff accepted");
    delta("packets-only movement: no guessed byte top-up", s0, snap_in(r.net, r.iface), 3, 0, 0);
    check(r.iface->in_calls == 0, "packets-only movement: driver stayed out");
}
void rx_compat_bytes_only() {
    Rig r = rig(IFCAP_SKYWALK);
    r.iface->move_bytes = true;
    r.iface->move_byte_count = 1234;
    Rig_Net::RxBatch b;
    fill_batch(b);
    const Snap s0 = snap_in(r.net, r.iface);
    check(r.net.submit_rx(b) == 0, "bytes-only movement: handoff accepted");
    delta("bytes-only movement: no guessed packet top-up", s0, snap_in(r.net, r.iface), 0, 1234, 0);
    check(r.iface->in_calls == 0, "bytes-only movement: driver stayed out");
}
void rx_pre_sample_fails() {
    Rig r = rig(IFCAP_SKYWALK);
    r.iface->stat_fail_call = 1;
    Rig_Net::RxBatch b;
    fill_batch(b);
    const Snap s0 = snap_in(r.net, r.iface);
    check(r.net.submit_rx(b) == 0, "failed pre-sample: delivery still succeeds");
    delta("failed pre-sample: nothing credited", s0, snap_in(r.net, r.iface), 0, 0, 0);
    check(r.iface->stat_reads == 1, "failed pre-sample: no second read attempted");
    check(r.net.statistics_.in_packets == 3, "failed pre-sample: internal totals still advance");
}
void rx_post_sample_fails() {
    Rig r = rig(IFCAP_SKYWALK);
    r.iface->stat_fail_call = 2;
    Rig_Net::RxBatch b;
    fill_batch(b);
    const Snap s0 = snap_in(r.net, r.iface);
    check(r.net.submit_rx(b) == 0, "failed post-sample: delivery still succeeds");
    delta("failed post-sample: nothing credited", s0, snap_in(r.net, r.iface), 0, 0, 0);
    check(r.iface->stat_reads == 2 && r.iface->in_calls == 0, "failed post-sample: bracket closed, nothing credited");
}
void rx_caps_flip() {
    Rig r = rig(IFCAP_SKYWALK);
    r.iface->drop_skywalk_in_input = true;
    Rig_Net::RxBatch b;
    fill_batch(b);
    const Snap s0 = snap_in(r.net, r.iface);
    check(r.net.submit_rx(b) == 0, "capability lost in handoff: delivery still succeeds");
    delta("capability lost in handoff: no driver credit", s0, snap_in(r.net, r.iface), 0, 0, 0);
    check(r.iface->stat_reads == 2, "capability lost in handoff: bracket still closed once");
}
void rx_ordinary_once() {
    Rig r = rig(0);
    r.iface->move_from_list = true;
    Rig_Net::RxBatch b;
    fill_batch(b);
    const Snap s0 = snap_in(r.net, r.iface);
    check(r.net.submit_rx(b) == 0, "ordinary port: handoff accepted");
    delta("ordinary port: stack counted the list once, driver never sampled", s0, snap_in(r.net, r.iface), 3, kL2Sum,
          0);
    check(r.iface->stat_reads == 0 && r.iface->in_calls == 0,
          "ordinary port: zero driver sampling, zero driver credit");
}
void rx_high_values() {
    Rig r = rig(IFCAP_SKYWALK);
    r.iface->st.packets_in = UINT64_MAX - 1;
    r.iface->st.bytes_in = UINT64_MAX - 5000;
    Rig_Net::RxBatch b;
    fill_batch(b);
    const Snap s0 = snap_in(r.net, r.iface);
    check(r.net.submit_rx(b) == 0, "near-wrap counters: handoff accepted");
    delta("near-wrap counters: equal samples still credit once", s0, snap_in(r.net, r.iface), 3, kL2Sum, 0);
}
void rx_input_fails() {
    Rig r = rig(IFCAP_SKYWALK);
    r.iface->input_status = ENOBUFS;
    Rig_Net::RxBatch b;
    fake_mbuf *head = fill_batch(b);
    const Snap s0 = snap_in(r.net, r.iface);
    check(r.net.submit_rx(b) == ENOBUFS, "failed handoff: status returned");
    delta("failed handoff: errors only, never packet credit", s0, snap_in(r.net, r.iface), 0, 0, 3);
    check(r.iface->stat_reads == 1 && r.iface->taps == 3 && freed_once(head),
          "failed handoff: list already owned, no post-sample");
    check(b.count == 0 && r.net.statistics_.in_packets == 0 && r.net.rx_failures_.deliver == 3,
          "failed handoff: batch reset, failures recorded per item");
}
void rx_empty() {
    Rig r = rig(IFCAP_SKYWALK);
    Rig_Net::RxBatch b;
    const Snap s0 = snap_in(r.net, r.iface);
    check(r.net.submit_rx(b) == 0, "empty batch: accepted without work");
    delta("empty batch: nothing moved", s0, snap_in(r.net, r.iface), 0, 0, 0);
    check(r.iface->stat_reads == 0 && r.iface->inputs == 0 && r.iface->taps == 0,
          "empty batch: no sampling, no handoff, no taps");
}
void rx_admin_down() {
    Rig r = rig(IFCAP_SKYWALK);
    r.net.if_up_ = false;
    Rig_Net::RxBatch b;
    fake_mbuf *head = fill_batch(b);
    const Snap s0 = snap_in(r.net, r.iface);
    check(r.net.submit_rx(b) == ENETDOWN, "admin down: ENETDOWN");
    delta("admin down: errors only", s0, snap_in(r.net, r.iface), 0, 0, 3);
    check(r.iface->inputs == 0 && r.iface->stat_reads == 0 && r.iface->taps == 0 && freed_once(head),
          "admin down: freed before any handoff");
}
void rx_managed_data_path_down() {
    Rig r = rig(IFCAP_SKYWALK);
    r.net.data_path(false);
    Rig_Net::RxBatch b;
    fake_mbuf *head = fill_batch(b);
    const Snap s0 = snap_in(r.net, r.iface);
    check(r.net.submit_rx(b) == ENETDOWN, "managed data-path stop: ENETDOWN");
    delta("managed data-path stop: silent drop, no counters", s0, snap_in(r.net, r.iface), 0, 0, 0);
    check(freed_once(head) && b.count == 0, "managed data-path stop: list freed, batch reset");
}

/* ----------------------------------------------- synchronous-input lanes */

/* Three queues' worth of frames through the real lanes. The counter store is
 * read only after handoff_stop() has joined every lane. */
void rx_handoff_credit(const char *name, uint32_t caps, bool stack_counts) {
    Rig r = rig(caps);
    if (caps) {
        r.iface->move_packets = r.iface->move_bytes = stack_counts;
        r.iface->move_packet_count = 1;
        r.iface->move_byte_count = 1;
    } else
        r.iface->move_from_list = true;
    check(r.net.handoff_start(8), "handoff: lanes started");
    const Snap s0 = snap_in(r.net, r.iface);
    fake_mbuf *frames[60];
    unsigned made = 0;
    for (unsigned n = 0; n < 20; ++n) {
        Rig_Net::RxBatch b;
        fake_mbuf *m = fill_batch(b);
        for (unsigned i = 0; i < 3; ++i, m = m->nextpkt) {
            b.items[i].lane = (uint8_t)(i ? 5 : 2);
            frames[made++] = m;
        }
        if (r.net.submit_rx(b) != 0 || b.count || b.head) check(false, "handoff: accepted");
    }
    while (r.net.handoff_.totals().packets != 60)
        usleep(100);
    r.net.handoff_stop();
    bool once = true;
    for (fake_mbuf *m : frames)
        once = once && m->frees == 1;
    check(once, "handoff: each packet reached the stack exactly once");
    check(r.iface->taps == 60 && r.net.statistics_.in_packets == 60 && r.net.statistics_.in_bytes == 20 * kL2Sum &&
              r.net.statistics_.in_lro_aggregates == 20,
          "handoff: internal totals per item");
    if (caps && stack_counts)
        check(r.iface->in_calls == 0, name);
    else
        delta(name, s0, snap_in(r.net, r.iface), 60, 20 * kL2Sum, 0);
    check(r.iface->stat_reads == (caps ? 2 : 0), "handoff: ownership probed once at most");
    Rig_Net::RxBatch b;
    fake_mbuf *late = fill_batch(b), *rest[3] = {late, late->nextpkt, late->nextpkt->nextpkt};
    const int inputs = r.iface->inputs;
    check(r.net.submit_rx(b) == ENOBUFS && r.iface->inputs == inputs && rest[0]->frees == 1 && rest[1]->frees == 1 &&
              rest[2]->frees == 1,
          "handoff: after stop a frame is dropped, never delivered directly");
}
void rx_handoff_cancelled() {
    Rig r = rig(0);
    r.iface->move_from_list = true;
    check(r.net.handoff_start(8), "handoff cancel: started");
    r.net.handoff_cancel();
    Rig_Net::RxBatch b;
    fill_batch(b);
    check(r.net.submit_rx(b) == 0 && r.iface->inputs == 1, "handoff cancel: ordinary direct delivery returns");
}

} // namespace

int main() {
    rx_handoff_credit("handoff: Skywalk port credited by the driver once", IFCAP_SKYWALK, false);
    rx_handoff_credit("handoff: compatibility handler counts, driver stays out", IFCAP_SKYWALK, true);
    rx_handoff_credit("handoff: ordinary port counted by the stack alone", 0, true);
    rx_handoff_cancelled();
    tx_confirm_managed();
    tx_confirm_legacy();
    tx_confirm_zero();
    tx_down_managed();
    tx_down_legacy();
    tx_errors();
    tx_success();
    rx_skywalk_clean();
    rx_compat_full();
    rx_compat_packets_only();
    rx_compat_bytes_only();
    rx_pre_sample_fails();
    rx_post_sample_fails();
    rx_caps_flip();
    rx_ordinary_once();
    rx_high_values();
    rx_input_fails();
    rx_empty();
    rx_admin_down();
    rx_managed_data_path_down();
    stats_teardown(); /* every scripted iface/mbuf/data block, post free-count checks */
    printf(failures ? "%u STATS FIXTURE FAILURES\n" : "ALL MANAGED STATS FIXTURES PASS\n", failures);
    return failures ? 1 : 0;
}
