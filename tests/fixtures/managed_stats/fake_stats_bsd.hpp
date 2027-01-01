/* Offline stand-in for the BSD stats seam, TEST COMPILE+RUN ONLY.
 * Declares only what the extracted RdmaNetwork methods touch: the mbuf list
 * callbacks, the Skywalk capability query, the bracketing ifnet_stat sample
 * and the two increment entry points. The counter store is a real struct:
 * the fixture snapshots it before and after each call, and ifnet_input
 * emulates the stack's synchronous accounting inside the handoff (ordinary
 * DLIL credits the list unless the Skywalk capability is set; a scripted
 * compatibility handler can still move the counters on a Skywalk port).
 * Nothing here can be read as production behaviour it was not scripted to
 * emulate. */
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <sys/errno.h>

/* XNU spelling of the kernel error type, as the extracted code uses it. */
typedef int errno_t;

typedef struct fake_ifnet *ifnet_t;
typedef struct fake_mbuf *mbuf_t;
typedef uint32_t mbuf_csum_request_flags_t;
typedef uint32_t mbuf_tso_request_flags_t;

/* Names and values pinned to the real SDK 27.3 Kernel.framework headers
 * (net/kpi_interface.h, sys/kpi_mbuf.h): capability query and stat
 * increments are uint32_t, and the ifnet_input cookie is the optional
 * ifnet_stat_increment_param the production caller passes as null. */
#define IFCAP_SKYWALK 0x00000400u
#define DLT_EN10MB 1u
enum : uint32_t {
    MBUF_CSUM_REQ_IP = 0x00000001,
    MBUF_CSUM_REQ_TCP = 0x00000002,
    MBUF_CSUM_REQ_UDP = 0x00000004,
    MBUF_CSUM_REQ_TCPIPV6 = 0x00000020,
    MBUF_CSUM_REQ_UDPIPV6 = 0x00000040,
};
enum : uint32_t { MBUF_TSO_IPV4 = 0x100000, MBUF_TSO_IPV6 = 0x200000 };

struct ifnet_stat_increment_param; /* forward: ifnet_input's optional cookie */

struct ifnet_stats_param {
    uint64_t packets_in, bytes_in, errors_in;
    uint64_t packets_out, bytes_out, errors_out;
};

struct fake_ifnet {
    /* script */
    uint32_t caps;                 /* IFCAP_SKYWALK gates the managed sampling */
    int input_status;              /* errno the next handoff returns */
    bool move_from_list;           /* ordinary DLIL: credit the list's L2 sum */
    bool move_packets, move_bytes; /* compatibility handler movement */
    uint64_t move_packet_count, move_byte_count;
    bool drop_skywalk_in_input; /* capability changes during the handoff */
    int stat_fail_call;         /* fail the Nth ifnet_stat call (1-based) */
    /* observed */
    ifnet_stats_param st;
    int stat_reads, inputs, taps, in_calls, out_calls, service_calls;
    int input_packets_seen;
    uint64_t input_bytes_seen;
};

fake_ifnet *stats_iface(uint32_t caps);
/* Frees every scripted interface, mbuf and data block the seam allocated.
 * Call once after all scenarios (and their free-count checks) are done. */
void stats_teardown();

/* mbuf seam: one data block per mbuf, nextpkt linkage, exact free counts. */
struct fake_mbuf {
    fake_mbuf *nextpkt;
    size_t pktlen;
    uint8_t *data;
    uint8_t hdr[14];
    unsigned frees;
    bool csum_ok, tso_ok;
};
fake_mbuf *stats_mbuf(size_t bytes, uint8_t seed);

/* KPI surface used by the extracted production code. */
errno_t ifnet_input(ifnet_t, mbuf_t, const struct ifnet_stat_increment_param *);
int ifnet_stat(ifnet_t, ifnet_stats_param *);
uint32_t ifnet_capabilities_supported(ifnet_t);
errno_t ifnet_stat_increment_in(ifnet_t, uint32_t, uint32_t, uint32_t);
errno_t ifnet_stat_increment_out(ifnet_t, uint32_t, uint32_t, uint32_t);
void bpf_tap_in(ifnet_t, uint32_t, mbuf_t, void *, uint32_t);

mbuf_t mbuf_nextpkt(mbuf_t);
void mbuf_setnextpkt(mbuf_t, mbuf_t);
size_t mbuf_pkthdr_len(mbuf_t);
void *mbuf_pkthdr_header(mbuf_t);
int mbuf_copydata(mbuf_t, size_t, size_t, void *);
/* One data block per mbuf: no chain, and its address stands for itself. */
mbuf_t mbuf_next(mbuf_t);
size_t mbuf_len(mbuf_t);
void *mbuf_data(mbuf_t);
typedef uint64_t addr64_t;
addr64_t mbuf_data_to_physical(void *);
#ifndef PAGE_SIZE
#define PAGE_SIZE 16384u
#define PAGE_MASK (PAGE_SIZE - 1)
#endif
void mbuf_freem(mbuf_t);
void mbuf_freem_list(mbuf_t);
int mbuf_get_csum_requested(mbuf_t, mbuf_csum_request_flags_t *, uint32_t *);
int mbuf_get_tso_requested(mbuf_t, mbuf_tso_request_flags_t *, uint32_t *);
