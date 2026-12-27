/* The including test defines the packet type and these three calls. */
#pragma once
typedef struct fake_mbuf *mbuf_t;
mbuf_t mbuf_nextpkt(mbuf_t);
void mbuf_setnextpkt(mbuf_t, mbuf_t);
void mbuf_freem_list(mbuf_t);
