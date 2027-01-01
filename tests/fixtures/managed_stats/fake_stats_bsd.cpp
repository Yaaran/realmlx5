/* Scripted store behind fake_stats_bsd.hpp. Every branch below is a choice
 * the scenarios make deliberately: no hidden defaults beyond "does nothing
 * until scripted". ifnet_input owns and frees the handed list, exactly as
 * the production comment demands, and moves the counter store synchronously
 * only as scripted. A failed handoff consumes the list but credits nothing. */
#include "fake_stats_bsd.hpp"
#include <stdlib.h>
#include <string.h>
#include <mutex>
#include <vector>

static std::vector<fake_mbuf *> g_mbufs;
static std::vector<fake_ifnet *> g_ifaces;
/* Lane threads reach the store together. Recursion is never needed. */
static std::mutex g_store;
#define STORE std::lock_guard<std::mutex> store_guard(g_store)

fake_ifnet *stats_iface(uint32_t caps) {
    fake_ifnet *i = new fake_ifnet{};
    i->caps = caps;
    g_ifaces.push_back(i);
    return i;
}

void stats_teardown() {
    for (fake_mbuf *m : g_mbufs) {
        free(m->data);
        delete m;
    }
    g_mbufs.clear();
    for (fake_ifnet *i : g_ifaces)
        delete i;
    g_ifaces.clear();
}

fake_mbuf *stats_mbuf(size_t bytes, uint8_t seed) {
    fake_mbuf *m = new fake_mbuf{};
    m->pktlen = bytes;
    m->data = (uint8_t *)malloc(bytes ? bytes : 1);
    memset(m->data, seed, bytes);
    memset(m->hdr, 0xA5, sizeof(m->hdr));
    m->csum_ok = m->tso_ok = true;
    g_mbufs.push_back(m);
    return m;
}

mbuf_t mbuf_nextpkt(mbuf_t m) {
    return m ? m->nextpkt : nullptr;
}
void mbuf_setnextpkt(mbuf_t m, mbuf_t next) {
    m->nextpkt = next;
}
size_t mbuf_pkthdr_len(mbuf_t m) {
    return m ? m->pktlen : 0;
}
void *mbuf_pkthdr_header(mbuf_t m) {
    return m ? (void *)m->hdr : nullptr;
}

mbuf_t mbuf_next(mbuf_t) {
    return nullptr;
}
size_t mbuf_len(mbuf_t m) {
    return m ? m->pktlen : 0;
}
void *mbuf_data(mbuf_t m) {
    return m ? m->data : nullptr;
}
addr64_t mbuf_data_to_physical(void *p) {
    return addr64_t(uintptr_t(p));
}
int mbuf_copydata(mbuf_t m, size_t off, size_t len, void *dst) {
    if (!m || off + len > m->pktlen) return EINVAL;
    memcpy(dst, m->data + off, len);
    return 0;
}

void mbuf_freem(mbuf_t m) {
    if (m) ++m->frees;
}
void mbuf_freem_list(mbuf_t m) {
    for (; m; m = m->nextpkt)
        ++m->frees;
}

int mbuf_get_csum_requested(mbuf_t m, mbuf_csum_request_flags_t *flags, uint32_t *value) {
    if (!m || !m->csum_ok) return EINVAL;
    *flags = 0;
    *value = 0; /* scripted: every frame is already final */
    return 0;
}
int mbuf_get_tso_requested(mbuf_t m, mbuf_tso_request_flags_t *flags, uint32_t *mss) {
    if (!m || !m->tso_ok) return EINVAL;
    *flags = 0;
    *mss = 0;
    return 0;
}

errno_t ifnet_input(ifnet_t i, mbuf_t list, const struct ifnet_stat_increment_param *) {
    STORE;
    ++i->inputs;
    int packets = 0;
    uint64_t bytes = 0;
    for (fake_mbuf *m = list; m; m = m->nextpkt) {
        ++packets;
        bytes += m->pktlen;
    }
    i->input_packets_seen = packets;
    i->input_bytes_seen = bytes;
    mbuf_freem_list(list);                       /* the handoff owns the list */
    if (i->input_status) return i->input_status; /* consumed, uncounted */
    if (i->caps & IFCAP_SKYWALK) {
        /* Skywalk suppresses ordinary DLIL accounting. A compatibility
         * handler may still move either counter, or only one of them. */
        if (i->move_packets) i->st.packets_in += i->move_packet_count;
        if (i->move_bytes) i->st.bytes_in += i->move_byte_count;
        if (i->drop_skywalk_in_input) i->caps &= ~IFCAP_SKYWALK;
    } else if (i->move_from_list) {
        i->st.packets_in += (uint64_t)packets; /* ordinary synchronous */
        i->st.bytes_in += bytes;               /* DLIL accounting */
    }
    return 0;
}

int ifnet_stat(ifnet_t i, ifnet_stats_param *out) {
    STORE;
    ++i->stat_reads;
    if (i->stat_fail_call == i->stat_reads) return ENXIO;
    *out = i->st;
    return 0;
}

uint32_t ifnet_capabilities_supported(ifnet_t i) {
    return i->caps;
}

errno_t ifnet_stat_increment_in(ifnet_t i, uint32_t p, uint32_t b, uint32_t e) {
    STORE;
    ++i->in_calls;
    i->st.packets_in += p;
    i->st.bytes_in += b;
    i->st.errors_in += e;
    return 0;
}
errno_t ifnet_stat_increment_out(ifnet_t i, uint32_t p, uint32_t b, uint32_t e) {
    ++i->out_calls;
    i->st.packets_out += p;
    i->st.bytes_out += b;
    i->st.errors_out += e;
    return 0;
}

void bpf_tap_in(ifnet_t i, uint32_t type, mbuf_t, void *header, uint32_t len) {
    STORE;
    ++i->taps;
    (void)type;
    (void)header;
    (void)len;
}
