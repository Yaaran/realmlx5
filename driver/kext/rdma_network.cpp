// SPDX-License-Identifier: Apache-2.0
// clang-format off
// Not formatted: the offline fixtures in tests/fixtures/managed_multicast and
// tests/fixtures/managed_stats lift code out of this file by its exact lines.
#include "rdma_network.hpp"
#include "managed_multicast.hpp"
#include <stddef.h>
#include "cx5_ethernet_queue.hpp"
#include <IOKit/IOLib.h>
#include <kern/thread.h>
#include <ptrauth.h>
#include <net/if.h>
#include <net/if_dl.h>
#include <net/if_ether.h>
#include <net/if_types.h>
extern "C" {
#include <net/bpf.h>
}
#include <sys/errno.h>
#include <sys/socket.h>
#include <sys/kpi_mbuf.h>
#include <sys/sockio.h>
#include <string.h>
#include "rx_loan_pool.hpp"

namespace cx5_native {
namespace { constexpr uint32_t lro_offload_mask=IFNET_LRO|IFNET_LRO_NUM_SEG; }
void *RdmaNetwork::packet_next(void *,void *packet) {
    return mbuf_nextpkt(static_cast<mbuf_t>(packet));
}

uint32_t RdmaNetwork::packet_length(void *,void *packet) {
    const size_t length=mbuf_pkthdr_len(static_cast<mbuf_t>(packet));
    return length>UINT32_MAX ? UINT32_MAX : uint32_t(length);
}

size_t RdmaNetwork::packet_read(void *,void *packet,uint64_t offset,uint8_t *destination,
                                size_t length) {
    auto mbuf=static_cast<mbuf_t>(packet);
    if (!mbuf || !destination || !length) return 0;
    const size_t total=mbuf_pkthdr_len(mbuf);
    if (offset>total || length>total-size_t(offset)) return 0;
    // mbuf_copydata walks the m_next data chain, never the nextpkt list.
    return mbuf_copydata(mbuf,size_t(offset),length,destination)==0 ? length : 0;
}

void RdmaNetwork::packet_release(void *context,void *packet) {
    auto *self=static_cast<RdmaNetwork *>(context);
    if (self && self->path_.send_forget) self->path_.send_forget(packet);
    mbuf_freem(static_cast<mbuf_t>(packet));
}

// Where a run of the packet's bytes lies, for the card to read it there:
// each buffer of the chain, cut at page ends (two pages that follow each
// other for the kernel need not for the card) and joined again where the
// card's addresses do follow.
size_t RdmaNetwork::packet_pieces(void *context,void *packet,uint64_t offset,uint32_t length,
                                  cx5::EthernetTxPiece *out,size_t capacity) {
    auto *self=static_cast<RdmaNetwork *>(context);
    if (!self || !self->path_.send_address || !packet || !out || !capacity || !length) return 0;
    // Behind an IOMMU a page has an address only once it is mapped. The
    // pages of this packet are mapped here in one call and stay mapped
    // until it is freed: a page cannot leave the stack while a packet
    // that holds it lives. First the runs and their pages, then the
    // mapping, then the pieces.
    constexpr uint32_t most=48;
    struct Run { uint64_t physical; uint32_t bytes; uint32_t page; } runs[most];
    uint64_t pages[most],addresses[most];
    uint32_t run_count=0,page_count=0;
    bool mapped=false;
    for (mbuf_t m=static_cast<mbuf_t>(packet);m && length;m=mbuf_next(m)) {
        const size_t have=mbuf_len(m);
        if (offset>=have) { offset-=have; continue; }
        auto *data=static_cast<uint8_t *>(mbuf_data(m));
        if (!data) return 0;
        data+=offset;
        size_t left=have-size_t(offset);
        offset=0;
        if (left>length) left=length;
        while (left) {
            const size_t to_page_end=PAGE_SIZE-(uintptr_t(data)&PAGE_MASK);
            const uint32_t run=uint32_t(left<to_page_end ? left : to_page_end);
            const addr64_t physical=mbuf_data_to_physical(data);
            if (!physical || run_count==most) return 0;
            uint64_t dma=0;
            if (!mapped && self->path_.send_address(self->path_.context,physical,run,dma) && dma) {
                // No IOMMU: the address is known at once.
                runs[run_count++]=Run{dma,run,UINT32_MAX};
            } else {
                if (!self->path_.send_map || !self->path_.send_forget) return 0;
                // Mixed answers within one packet do not happen; refuse.
                if (!mapped && run_count) return 0;
                mapped=true;
                const uint64_t base=physical&~uint64_t(PAGE_MASK);
                if (!page_count || pages[page_count-1]!=base) {
                    if (page_count==most) return 0;
                    pages[page_count++]=base;
                }
                runs[run_count++]=Run{physical,run,page_count-1};
            }
            data+=run; left-=run; length-=run;
        }
    }
    if (length) return 0;
    if (mapped) {
        self->path_.send_forget(packet);
        if (!self->path_.send_map(self->path_.context,packet,pages,page_count,addresses)) return 0;
    }
    size_t count=0;
    for (uint32_t i=0;i<run_count;++i) {
        const uint64_t dma=mapped ? addresses[runs[i].page]+(runs[i].physical&PAGE_MASK) : runs[i].physical;
        if (count && out[count-1].dma+out[count-1].bytes==dma) {
            out[count-1].bytes+=runs[i].bytes;
        } else {
            if (count==capacity) {
                if (mapped) self->path_.send_forget(packet);
                return 0;
            }
            out[count++]=cx5::EthernetTxPiece{dma,runs[i].bytes};
        }
    }
    return count;
}

bool RdmaNetwork::packet_offload(void *,void *packet,cx5::EthernetTxMetadata &metadata) {
    auto mbuf=static_cast<mbuf_t>(packet);
    metadata=cx5::EthernetTxMetadata{};
    if (!mbuf) return false;
    // The stack sets these flags only when the driver advertised the matching
    // capability in ifnet_set_offload(); until then the call reports no
    // request and every frame is posted exactly as the stack wrote it.
    mbuf_csum_request_flags_t request=0;
    u_int32_t value=0;
    mbuf_tso_request_flags_t tso=0;
    u_int32_t mss=0;
    // Both requests are read before either is judged: a TSO frame also carries
    // a checksum request, so returning early on "no checksums" would drop the
    // segmentation half. A query that fails cannot be read as "nothing
    // requested" — the frame is refused instead, never posted unfinished.
    const bool csum_ok=mbuf_get_csum_requested(mbuf,&request,&value)==0;
    const bool tso_ok=mbuf_get_tso_requested(mbuf,&tso,&mss)==0;
    if (!csum_ok||!tso_ok) { metadata.invalid=true; return true; }
    if (!request&&!tso) return false;
    // A request we cannot interpret is not the same as no request: the stack
    // has left a checksum unfinished, so the frame must be refused rather than
    // posted as if it were final.
    constexpr mbuf_csum_request_flags_t known=MBUF_CSUM_REQ_IP|MBUF_CSUM_REQ_TCP|
        MBUF_CSUM_REQ_UDP|MBUF_CSUM_REQ_TCPIPV6|MBUF_CSUM_REQ_UDPIPV6;
    const unsigned protocols=((request&MBUF_CSUM_REQ_TCP)?1u:0u)+
        ((request&MBUF_CSUM_REQ_UDP)?1u:0u)+((request&MBUF_CSUM_REQ_TCPIPV6)?1u:0u)+
        ((request&MBUF_CSUM_REQ_UDPIPV6)?1u:0u);
    if ((request&~known)||protocols>1) {
        metadata.invalid=true;
        return true;
    }
    // `value` is documented as currently unsupported, so the offsets come
    // from the frame and not from the stack. The family and protocol the stack
    // named are kept: the frame has to agree with them later.
    uint16_t flags=0;
    uint8_t family=0, protocol=0;
    if (request&MBUF_CSUM_REQ_IP) { flags|=cx5::ethernet_tx_csum_l3; family=4; }
    if (request&(MBUF_CSUM_REQ_TCP|MBUF_CSUM_REQ_UDP)) {
        flags|=cx5::ethernet_tx_csum_l4;
        family=4;
        protocol=(request&MBUF_CSUM_REQ_TCP) ? 6 : 17;
    }
    if (request&(MBUF_CSUM_REQ_TCPIPV6|MBUF_CSUM_REQ_UDPIPV6)) {
        flags|=cx5::ethernet_tx_csum_l4;
        if (family&&family!=6) { metadata.invalid=true; return true; }
        family=6;
        protocol=(request&MBUF_CSUM_REQ_TCPIPV6) ? 6 : 17;
    }
    // Segmentation is only offered by the stack for TCP, and only with the
    // per-segment L4 completion that names the protocol; a TSO request without
    // it cannot be described.
    if (tso) {
        const bool v4=(tso&MBUF_TSO_IPV4)!=0, v6=(tso&MBUF_TSO_IPV6)!=0;
        if (v4==v6) { metadata.invalid=true; return true; }
        const uint8_t tso_family=v4?4:6;
        if (family&&family!=tso_family) { metadata.invalid=true; return true; }
        if (!(flags&cx5::ethernet_tx_csum_l4)||protocol!=6||!mss||mss>0xffff) {
            metadata.invalid=true;
            return true;
        }
        family=tso_family;
        flags|=cx5::ethernet_tx_lso;
        metadata.mss=uint16_t(mss);
    }
    if (!flags) return false;
    metadata.flags=flags;
    metadata.family=family;
    metadata.protocol=protocol;
    return true;
}

bool RdmaNetwork::interface_totals(cx5::WireTotals &totals) const {
    totals=cx5::WireTotals{};
    ifnet_stats_param counters{};
    if (!interface_ || ifnet_stat(interface_,&counters)) return false;
    totals.rx_frames=counters.packets_in; totals.rx_bytes=counters.bytes_in;
    totals.tx_frames=counters.packets_out; totals.tx_bytes=counters.bytes_out;
    return true;
}
void RdmaNetwork::credit_wire(const cx5::WireTotals &add) {
    if (!interface_) return;
    // The call takes 32-bit counts; a round is bounded far above them.
    for (uint64_t frames=add.rx_frames, bytes=add.rx_bytes;frames || bytes;) {
        const uint32_t f=frames>0x7fffffff ? 0x7fffffff : uint32_t(frames), b=bytes>0x7fffffff ? 0x7fffffff : uint32_t(bytes);
        ifnet_stat_increment_in(interface_,f,b,0); frames-=f; bytes-=b;
    }
    for (uint64_t frames=add.tx_frames, bytes=add.tx_bytes;frames || bytes;) {
        const uint32_t f=frames>0x7fffffff ? 0x7fffffff : uint32_t(frames), b=bytes>0x7fffffff ? 0x7fffffff : uint32_t(bytes);
        ifnet_stat_increment_out(interface_,f,b,0); frames-=f; bytes-=b;
    }
}
void RdmaNetwork::confirm_output(uint32_t packets,uint32_t bytes) {
    if (!packets) return;
    statistics_.out_packets+=packets;
    statistics_.out_bytes+=bytes;
    // IONetworkInterface charges the original mbuf bytes at output. Only
    // the confirmed packet count is missing, including one unit per LSO.
    if (managed_) bytes=0;
    if (interface_) ifnet_stat_increment_out(interface_,packets,bytes,0);
}

uint32_t RdmaNetwork::actual_offloads() const {
    return interface_ ? uint32_t(ifnet_offload(interface_)) : 0;
}

uint32_t RdmaNetwork::actual_mtu() const {
    return interface_ ? ifnet_mtu(interface_) : 0;
}

bool RdmaNetwork::multicast_activate() {
    if (managed_) {
        uint64_t generation=0;
        unsigned capture_attempts=0;
        for (unsigned attempt=0;attempt<8;++attempt) {
            if (!generation) {
                if (capture_attempts++>=2 ||
                    !managed_multicast_capture(interface_,true)) continue;
                generation=managed_new_steering();
                if (!generation) {
                    const auto status=managed_multicast_status();
                    if (status.invalid || status.firmware_failure.valid) break;
                    continue;
                }
            }
            if (managed_multicast_apply(generation)) return true;
            const auto status=managed_multicast_status();
            if (status.invalid || status.firmware_failure.valid) break;
        }
        return false;
    }
    return false;
}

bool RdmaNetwork::multicast_reconcile() {
    if (managed_) {
        const auto status=managed_multicast_status();
        if (status.reconciled) return true;
        if (status.invalid) return false;
        return status.generation &&
            managed_multicast_apply(status.generation);
    }
    return false;
}

namespace {
enum class ManagedRow { ok, ignore, malformed };
ManagedRow managed_multicast_row(ifmultiaddr_t row,uint8_t mac[6]) {
    if (!row || !mac) return ManagedRow::malformed;
    sockaddr_storage storage{};
    if (ifmaddr_address(row,reinterpret_cast<struct sockaddr *>(&storage),
                        sizeof storage)) return ManagedRow::malformed;
    const auto *sa=reinterpret_cast<const struct sockaddr *>(&storage);
    if (sa->sa_len>sizeof storage ||
        sa->sa_len<offsetof(struct sockaddr,sa_data)) return ManagedRow::malformed;
    if (sa->sa_family==AF_UNSPEC) {
        if (sa->sa_len<offsetof(struct sockaddr,sa_data)+6)
            return ManagedRow::malformed;
        memcpy(mac,sa->sa_data,6);
        return ManagedRow::ok;
    }
    if (sa->sa_family==AF_LINK) {
        if (sa->sa_len<offsetof(struct sockaddr_dl,sdl_data))
            return ManagedRow::malformed;
        const auto *dl=reinterpret_cast<const struct sockaddr_dl *>(sa);
        if (dl->sdl_len>sizeof storage || dl->sdl_alen!=6)
            return ManagedRow::malformed;
        const size_t start=offsetof(struct sockaddr_dl,sdl_data)+size_t(dl->sdl_nlen);
        const size_t needed=start+6+size_t(dl->sdl_slen);
        if (needed>dl->sdl_len) return ManagedRow::malformed;
        memcpy(mac,reinterpret_cast<const uint8_t *>(&storage)+start,6);
        return ManagedRow::ok;
    }
    return ManagedRow::ignore;
}
}

bool RdmaNetwork::managed_init(const uint8_t mac[6]) {
    if (!mac || managed_lock_) return false;
    managed_lock_=IOSimpleLockAlloc();
    if (!managed_lock_) return false;
    memcpy(managed_hca_,mac,6);
    managed_generation_=0; managed_next_generation_=1;
    managed_work_revision_=0; managed_applied_work_=0;
    managed_list_token_=0; managed_accepted_list_token_=0;
    managed_list_begin_work_=0; managed_list_generation_=0;
    managed_failed_work_=0; managed_failed_list_token_=0;
    managed_invalid_work_=0; managed_off_revision_=0; managed_off_consumed_=0;
    managed_withdraw_failed_generation_=0;
    managed_withdraw_failed_off_=0;
    managed_withdraw_failed_work_=0;
    managed_mode_=false; managed_mode_explicit_=false;
    managed_list_pending_=false; managed_list_invalid_=false;
    managed_firmware_failed_=false; managed_applying_=false;
    managed_installed_valid_=false;
    managed_published_reconciled_=false;
    managed_desired_count_=0; managed_installed_count_=0;
    return true;
}

void RdmaNetwork::managed_finish() {
    if (managed_lock_) { IOSimpleLockFree(managed_lock_); managed_lock_=nullptr; }
}

uint64_t RdmaNetwork::managed_begin_list() {
    IOSimpleLockLock(managed_lock_);
    const uint64_t token=++managed_list_token_;
    managed_list_pending_=true;
    managed_list_invalid_=false;
    managed_list_generation_=managed_generation_;
    if (managed_generation_==0) managed_cold_seed_token_=0;
    managed_list_begin_work_=++managed_work_revision_;
    managed_published_reconciled_=false;
    IOSimpleLockUnlock(managed_lock_);
    return token;
}

// Accept (or refuse) the multicast list whose capture began with `token`:
// refused if a newer capture or another generation overtook it, or if the
// list is not valid. An accepted list becomes the one to program.
bool RdmaNetwork::managed_finish_list(uint64_t token,
                                      const ManagedMulticastNormalizer &normalized,
                                      bool initial_seed) {
    IOSimpleLockLock(managed_lock_);
    if (token!=managed_list_token_ ||
        managed_list_generation_!=managed_generation_) {
        IOSimpleLockUnlock(managed_lock_);
        return false; // old-generation capture cannot seed/replace next table
    }
    ++managed_work_revision_;
    if (!normalized.valid()) {
        managed_list_pending_=false;
        managed_list_invalid_=true;
        managed_invalid_work_=managed_list_begin_work_; // OFF during pending is eligible
        managed_published_reconciled_=false;
        IOSimpleLockUnlock(managed_lock_);
        return false;
    }
    if (initial_seed && managed_generation_!=0) {
        // An active generation cannot accept a cold pre-enable seed.
        managed_list_pending_=false;
        managed_list_invalid_=true;
        managed_invalid_work_=managed_list_begin_work_;
        managed_published_reconciled_=false;
        IOSimpleLockUnlock(managed_lock_);
        return false;
    }
    memcpy(managed_desired_,normalized.groups(),
           normalized.count()*sizeof(managed_desired_[0]));
    managed_desired_count_=normalized.count();
    managed_accepted_list_token_=token;
    managed_list_pending_=false;
    managed_list_invalid_=false;
    managed_invalid_work_=0;
    if (initial_seed) {
        managed_cold_seed_token_=token;
        managed_list_generation_=0;
        if (!managed_mode_explicit_)
            managed_mode_=normalized.count()!=0; // empty seed is a real OFF
    } else {
        managed_cold_seed_token_=0;
        managed_list_generation_=managed_generation_;
    }
    managed_published_reconciled_=false;
    IOSimpleLockUnlock(managed_lock_);
    return true;
}

// The receive steering was built anew: start a multicast generation for
// it, with nothing installed yet. 0 unless a list was accepted beforehand.
uint64_t RdmaNetwork::managed_new_steering() {
    if (!managed_lock_) return 0;
    IOSimpleLockLock(managed_lock_);
    if (managed_generation_!=0 || managed_applying_ ||
        managed_list_pending_ || managed_list_invalid_ ||
        managed_accepted_list_token_==0 || managed_cold_seed_token_==0 ||
        managed_cold_seed_token_!=managed_accepted_list_token_ ||
        managed_list_generation_!=0) {
        IOSimpleLockUnlock(managed_lock_);
        return 0;
    }
    managed_generation_=managed_next_generation_++;
    if (!managed_generation_) managed_generation_=managed_next_generation_++;
    managed_list_generation_=managed_generation_;
    managed_cold_seed_token_=0;
    managed_installed_count_=0; managed_installed_valid_=false;
    managed_applied_work_=0;
    managed_published_reconciled_=false;
    managed_off_revision_=0; managed_off_consumed_=0;
    managed_firmware_failed_=false; managed_failed_work_=0;
    managed_failed_generation_=0;
    managed_failed_list_token_=0;
    managed_withdraw_failed_generation_=0;
    managed_withdraw_failed_off_=0;
    managed_withdraw_failed_work_=0;
    ++managed_work_revision_;
    const uint64_t generation=managed_generation_;
    IOSimpleLockUnlock(managed_lock_);
    return generation;
}

bool RdmaNetwork::managed_retire(uint64_t generation) {
    if (!managed_lock_) return false;
    IOSimpleLockLock(managed_lock_);
    if (!generation || generation!=managed_generation_ || managed_applying_) {
        IOSimpleLockUnlock(managed_lock_);
        return false;
    }
    managed_generation_=0;
    ++managed_list_token_; // invalidate any in-flight old capture
    managed_list_generation_=0;
    managed_cold_seed_token_=0;
    managed_accepted_list_token_=0;
    managed_desired_count_=0;
    managed_firmware_failed_=false; managed_failed_work_=0;
    managed_failed_list_token_=0; managed_failed_generation_=0;
    managed_withdraw_failed_generation_=0;
    managed_withdraw_failed_off_=0;
    managed_withdraw_failed_work_=0;
    managed_list_pending_=false;
    managed_list_invalid_=false;
    managed_installed_count_=0; managed_installed_valid_=false;
    managed_applied_work_=0;
    managed_published_reconciled_=false;
    managed_mode_explicit_=false;
    managed_off_revision_=0; managed_off_consumed_=0;
    IOSimpleLockUnlock(managed_lock_);
    return true;
}

bool RdmaNetwork::managed_multicast_set_mode(bool on) {
    if (!managed_lock_) return false;
    IOSimpleLockLock(managed_lock_);
    managed_mode_=on;
    managed_mode_explicit_=true;
    ++managed_work_revision_;
    if (!on) managed_off_revision_=managed_work_revision_;
    managed_published_reconciled_=false;
    IOSimpleLockUnlock(managed_lock_);
    return true;
}

bool RdmaNetwork::managed_multicast_replace(const uint8_t (*groups)[6],
                                             uint32_t count) {
    if (!managed_lock_) return false;
    const uint64_t token=managed_begin_list();
    ManagedMulticastNormalizer normalized;
    normalized.hca(managed_hca_);
    if (count && !groups) normalized.add(nullptr);
    else for (uint32_t i=0;i<count;++i)
        if (!normalized.add(groups[i])) break;
    return managed_finish_list(token,normalized,false);
}

bool RdmaNetwork::managed_multicast_capture(ifnet_t interface,bool initial_seed) {
    if (!managed_lock_ || !interface) return false;
    const uint64_t token=managed_begin_list();
    ManagedMulticastNormalizer normalized;
    normalized.hca(managed_hca_);
    ifmultiaddr_t *list=nullptr;
    bool snapshot_ok=ifnet_get_multicast_list(interface,&list)==0;
    if (snapshot_ok && !list) snapshot_ok=false; // null success is an error
    if (snapshot_ok) for (ifmultiaddr_t *row=list;*row;++row) {
        uint8_t mac[6]{};
        const ManagedRow result=managed_multicast_row(*row,mac);
        if (result==ManagedRow::ignore) continue;
        if (result==ManagedRow::malformed) { snapshot_ok=false; break; }
        if (!normalized.add(mac)) break;
    }
    if (list) ifnet_free_multicast_list(list);
    if (!snapshot_ok) normalized.add(nullptr);
    return managed_finish_list(token,normalized,initial_seed);
}

// Bring the card's multicast rules from `installed` to `desired`: leaves
// first, then joins. `installed` is kept true to the card at every step,
// so a failure part-way leaves an accurate record.
bool RdmaNetwork::managed_program_delta(const uint8_t (*desired)[6],
                                        uint32_t desired_count,
                                        uint8_t (*installed)[6],
                                        uint32_t &installed_count) {
    const auto delta=cx5::ethernet_multicast_delta(
        installed,installed_count,desired,desired_count);
    bool success=true;
    __atomic_store_n(&multicast_programming_,true,__ATOMIC_RELEASE);
    for (uint32_t i=0;i<delta.leave_count;++i) {
        if (!path_.multicast(path_.context,delta.leave[i],false)) {
            success=false; break;
        }
        for (uint32_t at=0;at<installed_count;++at) {
            if (memcmp(installed[at],delta.leave[i],6)) continue;
            for (uint32_t move=at+1;move<installed_count;++move)
                memcpy(installed[move-1],installed[move],6);
            --installed_count;
            break;
        }
    }
    if (success) for (uint32_t i=0;i<delta.join_count;++i) {
        if (!path_.multicast(path_.context,delta.join[i],true)) {
            success=false; break;
        }
        if (installed_count<managed_multicast_extra_limit)
            memcpy(installed[installed_count++],delta.join[i],6);
    }
    __atomic_store_n(&multicast_programming_,false,__ATOMIC_RELEASE);
    return success;
}

// Program the accepted multicast list for this generation. A firmware
// failure is recorded against the generation and list it happened on.
bool RdmaNetwork::managed_multicast_apply(uint64_t generation) {
    if (!managed_lock_ || !path_.multicast || !generation) return false;
    IOSimpleLockLock(managed_lock_);
    if (generation!=managed_generation_ || managed_applying_) {
        IOSimpleLockUnlock(managed_lock_);
        return false;
    }
    managed_applying_=true;
    IOSimpleLockUnlock(managed_lock_);

    bool published=false;
    for (unsigned attempt=0;attempt<4;++attempt) {
        uint8_t desired[managed_multicast_extra_limit][6]{};
        uint8_t installed[managed_multicast_extra_limit][6]{};
        uint32_t desired_count=0,installed_count=0;
        uint64_t target_work=0,target_list=0;
        bool mode=false,installed_valid=false;
        IOSimpleLockLock(managed_lock_);
        if (generation!=managed_generation_ || managed_list_pending_ ||
            managed_list_invalid_ || managed_accepted_list_token_==0 ||
            managed_list_generation_!=generation ||
            (managed_firmware_failed_ &&
             managed_failed_list_token_==managed_accepted_list_token_)) {
            IOSimpleLockUnlock(managed_lock_);
            break;
        }
        target_work=managed_work_revision_;
        target_list=managed_accepted_list_token_;
        if (target_work==managed_applied_work_ &&
            managed_published_reconciled_) {
            published=true; IOSimpleLockUnlock(managed_lock_); break;
        }
        mode=managed_mode_;
        installed_valid=managed_installed_valid_;
        if (installed_valid) {
            installed_count=managed_installed_count_;
            memcpy(installed,managed_installed_,sizeof installed);
        }
        if (mode) {
            desired_count=managed_desired_count_;
            memcpy(desired,managed_desired_,sizeof desired);
        }
        IOSimpleLockUnlock(managed_lock_);
        if (!target_work) break;

        bool success=managed_program_delta(desired,desired_count,
                                           installed,installed_count);
        const auto residual=cx5::ethernet_multicast_delta(
            installed,installed_count,desired,desired_count);
        if (residual.join_count || residual.leave_count) success=false;

        IOSimpleLockLock(managed_lock_);
        if (generation!=managed_generation_) {
            IOSimpleLockUnlock(managed_lock_);
            break; // stale token: account nothing
        }
        memcpy(managed_installed_,installed,sizeof installed);
        managed_installed_count_=installed_count;
        if (installed_valid || installed_count) managed_installed_valid_=true;
        const bool current=target_list==managed_accepted_list_token_ &&
            target_work==managed_work_revision_ &&
            !managed_list_pending_ && !managed_list_invalid_ &&
            !(managed_firmware_failed_ &&
              managed_failed_list_token_==managed_accepted_list_token_) &&
            mode==managed_mode_;
        if (success && current) {
            managed_applied_work_=target_work;
            managed_firmware_failed_=false;
            managed_failed_work_=0; managed_failed_list_token_=0;
            managed_failed_generation_=0;
            managed_withdraw_failed_generation_=0;
            managed_withdraw_failed_off_=0;
            managed_withdraw_failed_work_=0;
            managed_published_reconciled_=true;
            published=true;
        } else if (!success) {
            // Any genuine failure is recorded against the actual attempted
            // generation/work/list, even if superseded during the command.
            managed_firmware_failed_=true;
            managed_failed_work_=target_work;
            managed_failed_list_token_=target_list;
            managed_failed_generation_=generation;
            managed_published_reconciled_=false;
        } else {
            managed_published_reconciled_=false;
        }
        IOSimpleLockUnlock(managed_lock_);
        if (!success || published) break;
    }
    IOSimpleLockLock(managed_lock_);
    managed_applying_=false;
    IOSimpleLockUnlock(managed_lock_);
    return published;
}

// Remove the multicast rules still installed, in the one case that needs
// it: a list was refused or firmware failed, and multicast was explicitly
// switched off after that. Each switch-off is good for one attempt.
bool RdmaNetwork::managed_multicast_withdraw(uint64_t generation) {
    if (!managed_lock_ || !path_.multicast || !generation) return false;
    uint8_t installed[managed_multicast_extra_limit][6]{};
    uint32_t installed_count=0;
    IOSimpleLockLock(managed_lock_);
    if (generation!=managed_generation_ || managed_applying_) {
        IOSimpleLockUnlock(managed_lock_);
        return false;
    }
    managed_applying_=true;
    const uint64_t attempt_generation=managed_generation_;
    const uint64_t attempt_work=managed_work_revision_;
    const uint64_t refusal_work=managed_invalid_work_>managed_failed_work_ ?
        managed_invalid_work_ : managed_failed_work_;
    const bool refused=managed_list_invalid_ || managed_firmware_failed_;
    const bool allowed=!managed_mode_ && !managed_list_pending_ &&
        refused && managed_installed_valid_ && managed_installed_count_ &&
        managed_off_revision_>managed_off_consumed_ &&
        managed_off_revision_>refusal_work;
    if (allowed) {
        // Consume the explicit OFF token once, even if firmware then fails.
        managed_off_consumed_=managed_off_revision_;
        installed_count=managed_installed_count_;
        memcpy(installed,managed_installed_,sizeof installed);
    }
    IOSimpleLockUnlock(managed_lock_);
    if (!allowed) {
        IOSimpleLockLock(managed_lock_); managed_applying_=false;
        IOSimpleLockUnlock(managed_lock_);
        return false;
    }

    const uint8_t empty[1][6] = {{0,0,0,0,0,0}};
    bool success=managed_program_delta(empty,0,installed,installed_count);

    IOSimpleLockLock(managed_lock_);
    if (generation!=managed_generation_) {
        managed_applying_=false;
        IOSimpleLockUnlock(managed_lock_);
        return false;
    }
    memcpy(managed_installed_,installed,sizeof installed);
    managed_installed_count_=installed_count;
    if (success) {
        managed_installed_valid_=false;
        managed_withdraw_failed_generation_=0;
        managed_withdraw_failed_off_=0;
        managed_withdraw_failed_work_=0;
    } else {
        managed_installed_valid_=installed_count!=0;
        managed_withdraw_failed_generation_=attempt_generation;
        managed_withdraw_failed_off_=managed_off_consumed_;
        managed_withdraw_failed_work_=attempt_work;
    }
    // Refusal and firmware-failure evidence stay until a successful apply of
    // a later valid list; withdrawal never clears them.
    managed_published_reconciled_=false;
    managed_applying_=false;
    IOSimpleLockUnlock(managed_lock_);
    return success;
}

// A consistent copy of the multicast state. `reconciled`: the card holds
// exactly the latest accepted list and nothing is pending or failed.
ManagedMulticastStatus RdmaNetwork::managed_multicast_status() const {
    ManagedMulticastStatus status;
    if (!managed_lock_) return status;
    IOSimpleLockLock(managed_lock_);
    status.generation=managed_generation_;
    status.work=managed_work_revision_;
    status.latest_list=managed_list_token_;
    status.accepted_list=managed_accepted_list_token_;
    status.applied_work=managed_applied_work_;
    status.list_generation=managed_list_generation_;
    status.mode=managed_mode_;
    status.list_pending=managed_list_pending_;
    status.invalid=managed_list_invalid_;
    status.applying=managed_applying_;
    status.firmware_failure.generation=managed_failed_generation_;
    status.firmware_failure.work=managed_failed_work_;
    status.firmware_failure.list=managed_failed_list_token_;
    status.firmware_failure.valid=managed_firmware_failed_;
    status.withdrawal_failure.generation=managed_withdraw_failed_generation_;
    status.withdrawal_failure.off_revision=managed_withdraw_failed_off_;
    status.withdrawal_failure.work=managed_withdraw_failed_work_;
    status.withdrawal_failure.valid=managed_withdraw_failed_generation_!=0;
    status.reconciled=managed_published_reconciled_ &&
        !managed_applying_ && !managed_list_pending_ &&
        !managed_list_invalid_ && !managed_firmware_failed_ &&
        managed_withdraw_failed_generation_==0 &&
        managed_generation_!=0 &&
        managed_list_generation_==managed_generation_ &&
        managed_accepted_list_token_==managed_list_token_ &&
        managed_applied_work_==managed_work_revision_;
    IOSimpleLockUnlock(managed_lock_);
    return status;
}

bool RdmaNetwork::set_lro(bool enable) {
    if (managed_) return managedSetLro(enable);
    (void)enable;
    return false;
}

bool RdmaNetwork::lro_advertised() const {
    if (!interface_) return false;
    return (uint32_t(ifnet_offload(interface_))&lro_offload_mask)==
           lro_offload_mask;
}

bool RdmaNetwork::attachManaged(ifnet_t interface,const uint8_t mac[6],
        uint16_t mtu,ManagedCapabilities *capabilities,uint64_t epoch,
        uint64_t generation,bool admin_up) {
    if (!interface || !mac || !capabilities || mtu<1280 || mtu>9000 ||
        interface_ || managed_ || ifnet_reference(interface)!=0) return false;
    const char *prefix=ifnet_name(interface);
    const uint32_t unit=ifnet_unit(interface);
    const int length=prefix?snprintf(name_,sizeof name_,"%s%u",prefix,unit):-1;
    if (length<=0 || size_t(length)>=sizeof name_) {
        ifnet_release(interface);
        return false;
    }
    if (generation==0 ||
        !capabilities->ensureBaseOnce(interface,epoch,0,mtu) ||
        !capabilities->ensureBaseOnce(interface,epoch,generation,mtu) ||
        !capabilities->verifyCold(interface,epoch,generation)) {
        ifnet_release(interface);
        return false;
    }
    interface_=interface;
    rx_credit_votes_=0;
    __atomic_store_n(&rx_credit_mode_,rx_credit_learning,__ATOMIC_RELEASE);
    capabilities_=capabilities;
    capabilities_epoch_=epoch;
    capabilities_generation_=generation;
    managed_mtu_=mtu;
    managed_=true;
    attached_=true;
    offload_=0;
    __atomic_store_n(&if_up_,admin_up,__ATOMIC_RELEASE);
    return true;
}
bool RdmaNetwork::managedAdmin(bool up) {
    if (!managed_ || !interface_ || !capabilities_) return false;
    if (up) {
        const bool cold=capabilities_->verifyCold(interface_,capabilities_epoch_,
                                                   capabilities_generation_);
        const bool active=cold || capabilities_->verifyActive(
            interface_,capabilities_epoch_,capabilities_generation_);
        if (!active) return false;
    }
    __atomic_store_n(&if_up_,up,__ATOMIC_RELEASE);
    return true;
}
bool RdmaNetwork::managedSetLro(bool enable) {
    if (!managed_ || !capabilities_) return false;
    const bool ok=enable?
        capabilities_->grantLro(interface_,capabilities_epoch_,
                                capabilities_generation_):
        capabilities_->withdrawLro(interface_,capabilities_epoch_,
                                   capabilities_generation_);
    lro_offload_fault_=capabilities_->faulted();
    return ok;
}
bool RdmaNetwork::managedRenew(uint64_t fresh_generation) {
    if (!managed_ || !capabilities_ || fresh_generation<=capabilities_generation_)
        return false;
    if (!capabilities_->ensureBaseOnce(interface_,capabilities_epoch_,
                                       fresh_generation,managed_mtu_) ||
        !capabilities_->verifyCold(interface_,capabilities_epoch_,
                                   fresh_generation)) return false;
    capabilities_generation_=fresh_generation;
    return true;
}
bool RdmaNetwork::managedMtuBinding(ifnet_t interface,uint16_t current) const {
    return managed_ && attached_ && interface && interface_==interface &&
        managed_mtu_==current && capabilities_ && capabilities_epoch_ &&
        capabilities_generation_ && capabilities_->attachmentEpoch()==capabilities_epoch_ &&
        capabilities_->generation()==capabilities_generation_ &&
        capabilities_->committedMtu()==current && !capabilities_->faulted();
}
bool RdmaNetwork::managedColdMask(uint32_t required,uint32_t forbidden,
                                  uint32_t mtu) const {
    if (!managed_ || !capabilities_) return false;
    const auto sample=capabilities_->sample(interface_,capabilities_epoch_,
                                            capabilities_generation_);
    return sample.valid &&
        capabilities_->verifyCold(interface_,capabilities_epoch_,
                                  capabilities_generation_) &&
        sample.mtu==mtu &&
        (sample.enabled&required)==required &&
        (sample.enabled&forbidden)==0;
}
bool RdmaNetwork::managedActiveMask(uint32_t required,uint32_t forbidden,
                                    uint32_t mtu) const {
    if (!managed_ || !capabilities_) return false;
    const auto sample=capabilities_->sample(interface_,capabilities_epoch_,
                                            capabilities_generation_);
    return sample.valid &&
        capabilities_->verifyActive(interface_,capabilities_epoch_,
                                    capabilities_generation_) &&
        sample.mtu==mtu &&
        (sample.enabled&required)==required &&
        (sample.enabled&forbidden)==0;
}
errno_t RdmaNetwork::outputManaged(mbuf_t packets) {
    if (!packets) return 0;
    if (!managed_ || !data_path() ||
        !__atomic_load_n(&if_up_,__ATOMIC_ACQUIRE) || !path_.transmit) {
        // What the stack loses while the interface is not up: it is told
        // ENETDOWN and has to find out the frames are gone by its timers.
        uint64_t lost=0;
        for (mbuf_t p=packets;p;p=mbuf_nextpkt(p)) ++lost;
        __atomic_add_fetch(&out_down_,lost,__ATOMIC_RELAXED);
        mbuf_freem_list(packets);
        ++statistics_.out_errors;
        if (managed_ && interface_) ifnet_stat_increment_out(interface_,0,0,1);
        return ENETDOWN;
    }
    const cx5::EthernetPacketOps ops{this,packet_next,packet_length,
                                     packet_read,packet_release,packet_offload,
                                     path_.send_address ? packet_pieces : nullptr};
    const auto report=cx5::ethernet_output_list(ops,packets,
        [](void *context,const cx5::EthernetFrameSource &frame,uint16_t &bytes) {
            auto *owner=static_cast<RdmaNetwork *>(context);
            return owner->path_.transmit(owner->path_.context,frame,bytes);
        },this);
    statistics_.out_errors+=report.errors;
    if (report.errors && interface_)
        ifnet_stat_increment_out(interface_,0,0,report.errors);
    if (path_.service) path_.service(path_.context);
    // A frame refused for want of room, told to the stack, makes TCP cut the
    // connection's window to one segment, and in a list of several it leaves
    // a hole the stack does not know of in front of frames that were sent.
    // Untold, it is a lost frame like any other, which TCP repairs at speed.
    if (report.error==ENOBUFS && __atomic_load_n(&out_full_quiet_,__ATOMIC_RELAXED)) {
        __atomic_add_fetch(&out_full_untold_,1,__ATOMIC_RELAXED);
        return 0;
    }
    return report.error;
}

bool RdmaNetwork::detach() {
    // Before the interface reference goes: a lane may be inside the stack.
    data_path(false);
    handoff_stop();
    if (managed_) {
        data_path(false);
        if (interface_) ifnet_release(interface_);
        const auto status=managed_multicast_status();
        if (status.generation) (void)managed_retire(status.generation);
        managed_finish();
        interface_=nullptr; capabilities_=nullptr; managed_=false;
        attached_=false; __atomic_store_n(&if_up_,false,__ATOMIC_RELEASE);
        return true;
    }
    // Nothing was attached: there is no interface to give back.
    return !interface_;
}

// The segment-count KPI is private to KERNEL_PRIVATE headers; weak so a
// kernel without it leaves LRO off instead of failing the load. Its reference
// implementation returns EINVAL even when it writes the field, so the return
// value is not a success test.
namespace {
// Exact-build raw path (owner override, lab only). The unexported LRO KPIs
// sit at fixed distances below the exported mbuf_set_csum_performed in the
// same __TEXT_EXEC region. Default off; the guard must pass before a call.
// Two layouts are known, both read from the 26C91 Kernel Debug Kit: the
// kernel a Mac runs, and the one Apple's virtual machines run (VMAPPLE),
// whose functions have no landing instruction and so sit closer and start
// one instruction later.
struct LroSites {
    uintptr_t set_delta, get_delta;
    uint8_t set_prologue[16], get_prologue[16];
};
const LroSites lro_sites[]={
    {0x68,0xa4,
     {0x5f,0x24,0x03,0xd5,0xe0,0x00,0x00,0xb4,0x3f,0x04,0x00,0x71,0xa0,0x00,0x00,0x54},
     {0x5f,0x24,0x03,0xd5,0x60,0x00,0x00,0xb4,0x08,0x3c,0x40,0x79,0x68,0x00,0x08,0x37}},
    {0x60,0x98,
     {0xe0,0x00,0x00,0xb4,0x3f,0x04,0x00,0x71,0xa0,0x00,0x00,0x54,0x82,0x00,0x00,0x35},
     {0x60,0x00,0x00,0xb4,0x08,0x3c,0x40,0x79,0x68,0x00,0x08,0x37,0xc0,0x02,0x80,0x52}},
};
}

bool RdmaNetwork::lro_raw_guard() {
    // Owner-directed lab mode: no build-name pinning. Only the anchor-relative
    // deltas and the instruction prologues guard the call.
    const uintptr_t anchor=reinterpret_cast<uintptr_t>(ptrauth_strip(
        reinterpret_cast<void *>(&mbuf_set_csum_performed),ptrauth_key_function_pointer));
    for (const LroSites &sites : lro_sites) {
        uintptr_t setter=0,getter=0;
        if (cx5::ethernet_lro_raw_sites(anchor,sites.set_delta,sites.get_delta,setter,getter) &&
            cx5::ethernet_lro_prologue_matches(reinterpret_cast<const uint8_t *>(setter),
                                               sites.set_prologue) &&
            cx5::ethernet_lro_prologue_matches(reinterpret_cast<const uint8_t *>(getter),
                                               sites.get_prologue)) {
            lro_raw_set_=setter; lro_raw_get_=getter;
            return true;
        }
    }
    // A failed guard must not leave earlier sites usable.
    lro_raw_set_=lro_raw_get_=0;
    return false;
}

bool RdmaNetwork::lro_raw_request(bool enable) {
    if (enable) {
        if (lro_raw_faulted_) {
            lro_raw_requested_=false;
            lro_passthrough_=false;
            lro_raw_set_=lro_raw_get_=0;
            return false;
        }
        // The two functions are not where this kernel build is known to keep
        // them: nothing is called. Receive still runs, with every frame
        // delivered alone (the driver is told through lro_passthrough() to
        // merge nothing), so a build that moved them costs merging and not
        // the interface.
        lro_passthrough_=!lro_raw_guard();
        // A successful raw request is the explicit rearm: the previous fault
        // count and any unconsumed one-shot test are reset here, never by the
        // sampler.
        lro_raw_fault_count_=0;
        lro_test_fault_armed_=false;
        lro_raw_requested_=true;
    } else {
        lro_raw_requested_=false;
        lro_passthrough_=false;
        lro_raw_set_=lro_raw_get_=0;
    }
    return true;
}

void RdmaNetwork::lro_raw_clear() {
    lro_raw_requested_=false;
    lro_raw_faulted_=false;
    lro_passthrough_=false;
    lro_raw_set_=lro_raw_get_=0;
    lro_raw_fault_count_=0;
    lro_test_fault_armed_=false;
}

bool RdmaNetwork::lro_test_fault_arm() {
    // Off-stage request only becomes armed once the raw request and its guard
    // are live; otherwise it stays pending in the service state.
    if (!lro_delivery_available()) return false;
    lro_test_fault_armed_=true;
    return true;
}

void RdmaNetwork::lro_raw_disable() {
    // The deferred fault stop withdraws the configuration but keeps the
    // observed count for the owner. faulted_ goes false so the stop is not
    // re-entered and a later raw request can rearm; the count survives until
    // that rearm or an explicit lro_raw_clear().
    lro_raw_requested_=false;
    lro_raw_faulted_=false;
    lro_passthrough_=false;
    lro_raw_set_=lro_raw_get_=0;
    lro_test_fault_armed_=false;
}

bool RdmaNetwork::lro_delivery_available() const {
    return lro_raw_requested_ && !lro_raw_faulted_ &&
           (lro_passthrough_ || (lro_raw_set_ && lro_raw_get_));
}

errno_t RdmaNetwork::raw_set_lro(mbuf_t mbuf,uint8_t segments) {
    using Fn=errno_t (*)(mbuf_t,uint8_t,uint8_t);
    auto fn=reinterpret_cast<Fn>(ptrauth_sign_unauthenticated(
        reinterpret_cast<void *>(lro_raw_set_),ptrauth_key_function_pointer,0));
    return fn(mbuf,segments,0);
}

errno_t RdmaNetwork::raw_get_lro(mbuf_t mbuf,uint8_t *segments,uint8_t *duplicates) {
    using Fn=errno_t (*)(mbuf_t,uint8_t *,uint8_t *);
    auto fn=reinterpret_cast<Fn>(ptrauth_sign_unauthenticated(
        reinterpret_cast<void *>(lro_raw_get_),ptrauth_key_function_pointer,0));
    return fn(mbuf,segments,duplicates);
}

void RdmaNetwork::note_rx_retry_drop(uint16_t bytes,cx5::EthernetReceiveStage stage,
                                     int error) {
    count_rx_failure(stage,error,bytes);
}
void RdmaNetwork::count_rx_failure(cx5::EthernetReceiveStage stage,int error,
                                   uint16_t bytes) {
    switch (stage) {
    case cx5::EthernetReceiveStage::allocate: ++rx_failures_.allocate; break;
    case cx5::EthernetReceiveStage::copy: ++rx_failures_.copy; break;
    case cx5::EthernetReceiveStage::frame: ++rx_failures_.frame; break;
    case cx5::EthernetReceiveStage::deliver: ++rx_failures_.deliver; break;
    default: ++rx_failures_.frame; break;
    }
    if (bytes<1500) ++rx_failures_.short_frames;
    else if (bytes==cx5::ethernet_max_wire_frame) ++rx_failures_.jumbo_frames;
    else ++rx_failures_.other_frames;
    rx_failures_.last_error=error; rx_failures_.last_bytes=bytes;
    rx_failures_.last_stage=uint8_t(stage);
    ++statistics_.in_errors; ++statistics_.in_dropped;
    if (interface_) ifnet_stat_increment_in(interface_,0,0,1);
}

bool RdmaNetwork::copy_rx(RxCopy &copy,const cx5::EthernetRxRing::View &view) {
    if (copy.packet) {
        // Never overwrite or free an owned packet. The packet stays with its
        // owner; the failure fields let prepare_rx() consume and clear the
        // record exactly once as a failed copy.
        copy.error=EBUSY;
        copy.stage=cx5::EthernetReceiveStage::copy;
        return false;
    }
    copy.error=0;
    copy.bytes=0;
    copy.stage=cx5::EthernetReceiveStage::none;
    if (!view.data || !view.bytes) {
        copy.error=EINVAL;
        copy.stage=cx5::EthernetReceiveStage::frame;
        return false;
    }
    mbuf_t packet=nullptr;
    int status=mbuf_gethdr(MBUF_DONTWAIT,MBUF_TYPE_DATA,&packet);
    if (status!=0) {
        copy.error=status;
        copy.stage=cx5::EthernetReceiveStage::allocate;
        return false;
    }
    status=mbuf_copyback(packet,0,view.bytes,view.data,MBUF_DONTWAIT);
    if (status!=0) {
        // The copy is discarded whole: a short packet is never handed on.
        mbuf_freem(packet);
        copy.error=status;
        copy.stage=cx5::EthernetReceiveStage::copy;
        return false;
    }
    copy.packet=packet;
    copy.bytes=view.bytes;
    return true;
}

bool RdmaNetwork::loan_rx(RxCopy &copy,const cx5::EthernetRxRing::View &view,uint8_t *buffer,uint32_t piece) {
    if (copy.packet || !buffer || view.data!=buffer || !view.bytes ||
        piece<RxLoanPool::piece_bytes_min || piece>RxLoanPool::piece_bytes_default)
        return false;
    copy.error=0;
    copy.bytes=0;
    copy.stage=cx5::EthernetReceiveStage::none;
    // This thread's hold keeps the buffer out of the pool while the chain is
    // built, whatever is freed on the way.
    uint32_t &holds=RxLoanPool::holds(buffer);
    __atomic_store_n(&holds,1u,__ATOMIC_RELEASE);
    mbuf_t head=nullptr,tail=nullptr;
    bool whole=true;
    for (uint32_t offset=0; offset<view.bytes; offset+=piece) {
        const uint32_t bytes=view.bytes-offset<piece ? view.bytes-offset : piece;
        mbuf_t part=nullptr;
        if ((head ? mbuf_get(MBUF_DONTWAIT,MBUF_TYPE_DATA,&part)
                  : mbuf_gethdr(MBUF_DONTWAIT,MBUF_TYPE_DATA,&part))!=0 || !part) {
            whole=false;
            break;
        }
        // A refusal has freed the mbuf and never calls the free routine.
        __atomic_add_fetch(&holds,1,__ATOMIC_ACQ_REL);
        if (mbuf_attachcluster(MBUF_DONTWAIT,MBUF_TYPE_DATA,&part,reinterpret_cast<caddr_t>(buffer+offset),
                               RxLoanPool::piece_free,bytes,reinterpret_cast<caddr_t>(buffer))!=0 || !part) {
            __atomic_sub_fetch(&holds,1,__ATOMIC_ACQ_REL);
            whole=false;
            break;
        }
        // From here freeing the piece gives its hold back.
        if (head) mbuf_setnext(tail,part); else head=part;
        tail=part;
        if (mbuf_setdata(part,buffer+offset,bytes)!=0) {
            whole=false;
            break;
        }
    }
    if (!whole || !head) {
        // The pieces made so far give their holds back; with this thread's
        // dropped as well the buffer is the caller's again, bytes intact.
        if (head) mbuf_freem(head);
        __atomic_store_n(&holds,0u,__ATOMIC_RELEASE);
        return false;
    }
    mbuf_pkthdr_setlen(head,view.bytes);
    RxLoanPool::lent();
    // The stack's now: the last piece freed returns the buffer.
    __atomic_sub_fetch(&holds,1,__ATOMIC_ACQ_REL);
    copy.packet=head;
    copy.bytes=view.bytes;
    return true;
}

void RdmaNetwork::discard_rx_copy(RxCopy &copy) {
    if (copy.packet) mbuf_freem(copy.packet);
    copy=RxCopy{};
}

RdmaNetwork::RxPrepState RdmaNetwork::prepare_rx(
        RxBatch &batch, const cx5::EthernetRxRing::View &view,
        cx5::EthernetReceiveStage &stage, int &error, RxCopy *copy) {
    stage=cx5::EthernetReceiveStage::none;
    error=0;
    // Admission first, exactly as the serial path: a frame seen while the
    // interface is admin-down must report ENETDOWN even when an optional copy
    // was already attempted and failed. Discarding the copy here keeps its
    // single ownership exact.
    if (!rx_prepare_admitted()) {
        if (copy) discard_rx_copy(*copy);
        error=ENETDOWN;
        stage=cx5::EthernetReceiveStage::frame;
        return RxPrepState::retryable;
    }
    if (!batch.has_room(view.bytes)) {
        if (copy) discard_rx_copy(*copy);
        error=ENOBUFS;
        stage=cx5::EthernetReceiveStage::frame;
        return RxPrepState::retryable;
    }
    if (copy && !(copy->packet &&
                  copy->stage==cx5::EthernetReceiveStage::none &&
                  copy->error==0)) {
        // An attempted copy that failed, or a copy record that does not
        // describe one whole packet, is consumed and reported as retryable.
        const bool had_packet=copy->packet!=nullptr;
        stage=copy->stage!=cx5::EthernetReceiveStage::none?
            copy->stage:cx5::EthernetReceiveStage::allocate;
        error=copy->error?copy->error:(had_packet?EINVAL:EIO);
        discard_rx_copy(*copy);
        return RxPrepState::retryable;
    }
    struct PrepareContext {
        RdmaNetwork *self;
        RxBatch *batch;
        RxCopy *copy;
        bool metadata_fault=false;
        cx5::EthernetRxChecksum claim=cx5::EthernetRxChecksum::none;
        uint16_t l2=0;
        uint8_t segments=0;
        uint8_t lane=0;
        int error=0;
        cx5::EthernetReceiveStage stage=cx5::EthernetReceiveStage::none;

        void latch_metadata_fault() {
            ++self->lro_raw_fault_count_;
            self->lro_raw_faulted_=true;
            metadata_fault=true;
        }
    } context{this,&batch,copy};
    context.l2=view.bytes;
    context.segments=view.segments;
    context.lane=uint8_t(view.queue);
    const cx5::EthernetReceiveOps ops{
        &context,
        [](void *opaque,uint32_t) -> void * {
            auto *context=static_cast<PrepareContext *>(opaque);
            if (context->copy) {
                // Hand the pre-copied packet over exactly once; the copy
                // record is empty from this point on.
                mbuf_t packet=context->copy->packet;
                if (!packet) {
                    context->error=ENOBUFS;
                    context->stage=cx5::EthernetReceiveStage::allocate;
                    return nullptr;
                }
                context->copy->packet=nullptr;
                return packet;
            }
            mbuf_t packet=nullptr;
            const int status=mbuf_gethdr(MBUF_DONTWAIT,MBUF_TYPE_DATA,&packet);
            if (status!=0) {
                context->error=status;
                context->stage=cx5::EthernetReceiveStage::allocate;
                return nullptr;
            }
            return packet;
        },
        [](void *opaque,void *packet,const uint8_t *data,uint32_t length) -> bool {
            auto *context=static_cast<PrepareContext *>(opaque);
            if (context->copy) {
                // The bytes were already copied; refuse a view that does not
                // match the copy so metadata can never describe other bytes.
                if (length!=context->copy->bytes) {
                    context->error=EINVAL;
                    context->stage=cx5::EthernetReceiveStage::copy;
                    return false;
                }
                return true;
            }
            const int status=mbuf_copyback(static_cast<mbuf_t>(packet),0,length,
                                           data,MBUF_DONTWAIT);
            if (status!=0) {
                context->error=status;
                context->stage=cx5::EthernetReceiveStage::copy;
                return false;
            }
            return true;
        },
        [](void *opaque,void *packet,uint32_t header) -> bool {
            auto *context=static_cast<PrepareContext *>(opaque);
            auto mbuf=static_cast<mbuf_t>(packet);
            if (!mbuf || header!=cx5::ethernet_l2_header_bytes ||
                mbuf_len(mbuf)<header || mbuf_pkthdr_len(mbuf)<header) {
                context->error=EINVAL;
                context->stage=cx5::EthernetReceiveStage::frame;
                return false;
            }
            // Keep the L2 bytes in the first mbuf segment and publish them as
            // the packet header. mbuf_adj moves DATA to L3 while preserving
            // the header pointer and reducing the packet length.
            void *link=mbuf_data(mbuf);
            if (!link) {
                context->error=EIO;
                context->stage=cx5::EthernetReceiveStage::frame;
                return false;
            }
            mbuf_pkthdr_setheader(mbuf,link);
            mbuf_adj(mbuf,int(header));
            if (mbuf_pkthdr_len(mbuf)<
                cx5::ethernet_min_wire_frame-cx5::ethernet_l2_header_bytes) {
                context->error=EINVAL;
                context->stage=cx5::EthernetReceiveStage::frame;
                return false;
            }
            return true;
        },
        [](void *,void *packet) {
            mbuf_freem(static_cast<mbuf_t>(packet));
        },
        [](void *opaque,void *packet) -> int {
            // The prepare policy owns this mbuf until it appends it to the
            // batch. ifnet_input owns the eventual list, including failures.
            auto *context=static_cast<PrepareContext *>(opaque);
            const int status=mbuf_pkthdr_setrcvif(static_cast<mbuf_t>(packet),
                                                  context->self->interface_);
            if (status!=0) {
                mbuf_freem(static_cast<mbuf_t>(packet));
                context->error=status;
                context->stage=cx5::EthernetReceiveStage::frame;
                return status;
            }
            mbuf_setnextpkt(static_cast<mbuf_t>(packet),nullptr);
            if (context->batch->tail)
                mbuf_setnextpkt(context->batch->tail,static_cast<mbuf_t>(packet));
            else
                context->batch->head=static_cast<mbuf_t>(packet);
            context->batch->tail=static_cast<mbuf_t>(packet);
            context->batch->items[context->batch->count]={
                context->l2,0,context->claim,context->segments,context->lane};
            ++context->batch->count;
            return 0;
        },
        [](void *opaque,void *packet,cx5::EthernetRxChecksum claim) -> bool {
            auto *context=static_cast<PrepareContext *>(opaque);
            auto mbuf=static_cast<mbuf_t>(packet);
            if (!mbuf) return false;
            mbuf_csum_performed_flags_t flags=
                MBUF_CSUM_DID_DATA|MBUF_CSUM_PSEUDO_HDR;
            if (claim==cx5::EthernetRxChecksum::ipv4)
                flags|=MBUF_CSUM_DID_IP|MBUF_CSUM_IP_GOOD;
            if (mbuf_set_csum_performed(mbuf,flags,0xffff)!=0) return false;
            // A claim is recorded only after the setter succeeds. For an
            // aggregate, a missing claim is a mandatory metadata failure.
            context->claim=claim;
            return true;
        },
        [](void *opaque,void *packet,uint8_t segments) -> bool {
            auto *context=static_cast<PrepareContext *>(opaque);
            // Without the two functions nothing was to be merged: an
            // aggregate here is a fault, and neither address is called.
            if (!packet || !context->self->lro_delivery_available() ||
                context->self->lro_passthrough_ ||
                (segments>=2 && context->claim==cx5::EthernetRxChecksum::none)) {
                context->latch_metadata_fault();
                return false;
            }
            bool forced=false;
            if (context->self->lro_test_fault_armed_) {
                context->self->lro_test_fault_armed_=false;
                forced=true;
            }
            // The raw setter always reports EINVAL by contract; success is
            // proven by the getter returning the exact count with no
            // duplicates. Any disagreement is terminal for this generation.
            (void)context->self->raw_set_lro(static_cast<mbuf_t>(packet),segments);
            uint8_t read_back=0, duplicates=0;
            const errno_t status=context->self->raw_get_lro(
                static_cast<mbuf_t>(packet),&read_back,&duplicates);
            if (forced || status!=0 || read_back!=segments || duplicates!=0) {
                context->latch_metadata_fault();
                return false;
            }
            return true;
        },
        [](void *,void *packet,uint16_t tci) -> bool {
            return packet && mbuf_set_vlan_tag(static_cast<mbuf_t>(packet),tci)==0;
        }};
    const auto report=cx5::ethernet_receive_frame(
        ops,view.data,view.bytes,view.checksum,view.segments,view.vlan);
    if (report.delivered) {
        batch.items[batch.count-1].l3=report.payload;
        batch.l2+=view.bytes;
        if (copy) *copy=RxCopy{};
        return RxPrepState::prepared;
    }
    stage=context.stage!=cx5::EthernetReceiveStage::none?
        context.stage:report.stage;
    error=context.error?context.error:(report.error?report.error:EIO);
    // discarding is idempotent: it frees a packet the policy never took (frame
    // validation before the allocation callback) and clears a spent record.
    if (copy) discard_rx_copy(*copy);
    return context.metadata_fault?RxPrepState::terminal:RxPrepState::retryable;
}

errno_t RdmaNetwork::submit_rx(RxBatch &batch) {
    if (!batch.head || !batch.count) return 0;
    if (managed_ && !data_path()) {
        mbuf_freem_list(batch.head);
        batch=RxBatch{};
        return ENETDOWN;
    }
    if (!__atomic_load_n(&if_up_,__ATOMIC_ACQUIRE)) {
        mbuf_freem_list(batch.head);
        for (unsigned i=0;i<batch.count;++i)
            count_rx_failure(cx5::EthernetReceiveStage::deliver,ENETDOWN,batch.items[i].l2);
        batch=RxBatch{}; return ENETDOWN;
    }
    if (managed_ && handoff_.required()) return handoff_submit(batch);
    if (managed_) {
        for (mbuf_t p=batch.head;p;p=mbuf_nextpkt(p))
            bpf_tap_in(interface_,DLT_EN10MB,p,mbuf_pkthdr_header(p),14);
    }
    // DLIL skips the ordinary input counters on Skywalk-capable interfaces.
    // A compatibility handler can still credit the list inside ifnet_input.
    // Bracket that one serialized handoff, not each packet or a whole second.
    // Whether the stack counts such a list is a property of the attachment:
    // it is learned from the first lists, which the caller serializes, and
    // then applied without a look, so that lists may be handed up side by
    // side.
    const uint8_t credit=__atomic_load_n(&rx_credit_mode_,__ATOMIC_ACQUIRE);
    ifnet_stats_param counters{};
    const bool sampled=credit==rx_credit_learning && managed_ &&
        (ifnet_capabilities_supported(interface_)&IFCAP_SKYWALK) && ifnet_stat(interface_,&counters)==0;
    const uint64_t packets=counters.packets_in, bytes=counters.bytes_in;
    const errno_t status=ifnet_input(interface_,batch.head,nullptr);
    if (status) {
        for (unsigned i=0;i<batch.count;++i) {
            count_rx_failure(cx5::EthernetReceiveStage::deliver,status,
                             batch.items[i].l2);
        }
        batch=RxBatch{};
        return status;
    }
    // Never guess a partial delta. The list is consumed; only the saved
    // post-LRO totals remain valid. A failed sample cannot fail delivery.
    if (credit==rx_credit_ours) {
        ifnet_stat_increment_in(interface_,batch.count,batch.l2,0);
    } else if (credit==rx_credit_learning) {
        if (!managed_) {
            // Nothing is ever added for an interface that is not ours.
            __atomic_store_n(&rx_credit_mode_,rx_credit_stack,__ATOMIC_RELEASE);
        } else if (sampled && ifnet_stat(interface_,&counters)==0) {
            const bool ours=counters.packets_in==packets && counters.bytes_in==bytes &&
                (ifnet_capabilities_supported(interface_)&IFCAP_SKYWALK);
            if (ours) ifnet_stat_increment_in(interface_,batch.count,batch.l2,0);
            // The same answer rx_credit_lists times running settles it; a
            // change of answer starts the count again.
            if (rx_credit_votes_ && rx_credit_last_!=ours) rx_credit_votes_=0;
            rx_credit_last_=ours;
            if (++rx_credit_votes_>=rx_credit_lists)
                __atomic_store_n(&rx_credit_mode_,ours?rx_credit_ours:rx_credit_stack,__ATOMIC_RELEASE);
        }
    }
    for (unsigned i=0;i<batch.count;++i) credit_rx(batch.items[i]);
    batch=RxBatch{};
    return 0;
}

bool RdmaNetwork::submit_rx_own_thread(RxBatch &batch) {
    if (!batch.head || !batch.count) return true;
    if (!managed_ || !handoff_.required() || !data_path() || !__atomic_load_n(&if_up_,__ATOMIC_ACQUIRE))
        return false;
    // A receive queue's frames stay in order: this thread is their only
    // source, as its lane was.
    handoff_deliver(batch.head,batch.count,batch.l2);
    for (unsigned i=0;i<batch.count;++i) credit_rx(batch.items[i]);
    batch=RxBatch{};
    return true;
}

// Lists may be credited from several threads at once.
void RdmaNetwork::credit_rx(const RxBatch::Item &it) {
    __atomic_add_fetch(&statistics_.in_packets,1,__ATOMIC_RELAXED);
    __atomic_add_fetch(&statistics_.in_bytes,it.l2,__ATOMIC_RELAXED);
    if (it.claim==cx5::EthernetRxChecksum::ipv4) __atomic_add_fetch(&statistics_.in_claims_ipv4,1,__ATOMIC_RELAXED);
    else if (it.claim==cx5::EthernetRxChecksum::ipv6) __atomic_add_fetch(&statistics_.in_claims_ipv6,1,__ATOMIC_RELAXED);
    if (it.segments>=2) {
        __atomic_add_fetch(&statistics_.in_lro_aggregates,1,__ATOMIC_RELAXED);
        __atomic_add_fetch(&statistics_.in_lro_segments,it.segments,__ATOMIC_RELAXED);
        __atomic_add_fetch(&statistics_.in_lro_bytes,it.l3,__ATOMIC_RELAXED);
    }
}

bool RdmaNetwork::handoff_start(unsigned lanes) {
    if (handoff_.required() || handoff_probe_lock_) return false;
    handoff_probe_lock_=IOLockAlloc();
    if (!handoff_probe_lock_) return false;
    __atomic_store_n(&handoff_credit_,uint8_t(0),__ATOMIC_RELEASE);
    if (handoff_.start(lanes,[](void *context,mbuf_t head,unsigned packets,
                                uint32_t bytes) {
            static_cast<RdmaNetwork *>(context)->handoff_deliver(head,packets,bytes);
        },this)) return true;
    IOLockFree(handoff_probe_lock_); handoff_probe_lock_=nullptr;
    return false;
}

void RdmaNetwork::handoff_cancel() {
    handoff_.cancel();
    if (handoff_probe_lock_) { IOLockFree(handoff_probe_lock_); handoff_probe_lock_=nullptr; }
}

void RdmaNetwork::handoff_stop() {
    handoff_.stop();
    if (handoff_probe_lock_) { IOLockFree(handoff_probe_lock_); handoff_probe_lock_=nullptr; }
}

// Runs under the same serialization as a direct submit. The batch can mix
// receive queues, so split it into runs that share one, in order.
errno_t RdmaNetwork::handoff_submit(RxBatch &batch) {
    errno_t status=0;
    mbuf_t next=batch.head;
    for (unsigned i=0;i<batch.count && next;) {
        const uint8_t lane=batch.items[i].lane;
        mbuf_t head=next,tail=next;
        uint32_t bytes=batch.items[i].l2;
        unsigned end=i+1;
        next=mbuf_nextpkt(tail);
        while (end<batch.count && next && batch.items[end].lane==lane) {
            tail=next; bytes+=batch.items[end].l2; ++end;
            next=mbuf_nextpkt(tail);
        }
        mbuf_setnextpkt(tail,nullptr);
        if (handoff_.push(lane,head,tail,end-i,bytes)) {
            for (;i<end;++i) credit_rx(batch.items[i]);
        } else {
            mbuf_freem_list(head);
            for (;i<end;++i)
                count_rx_failure(cx5::EthernetReceiveStage::deliver,ENOBUFS,
                                 batch.items[i].l2);
            status=ENOBUFS;
        }
    }
    batch=RxBatch{};
    return status;
}

// Lane thread, no driver lock held. Several lanes run at once, so the
// per-handoff counter bracket of submit_rx cannot be used: another lane's
// credit would look like the stack's. The first list decides who counts while
// the other lanes wait; every later list uses that answer.
void RdmaNetwork::handoff_deliver(mbuf_t head,unsigned packets,uint32_t bytes) {
    for (mbuf_t p=head;p;p=mbuf_nextpkt(p))
        bpf_tap_in(interface_,DLT_EN10MB,p,mbuf_pkthdr_header(p),14);
    const bool skywalk=(ifnet_capabilities_supported(interface_)&IFCAP_SKYWALK)!=0;
    uint8_t credit=__atomic_load_n(&handoff_credit_,__ATOMIC_ACQUIRE);
    bool probing=false;
    ifnet_stats_param before{},after{};
    if (skywalk && !credit) {
        IOLockLock(handoff_probe_lock_);
        credit=__atomic_load_n(&handoff_credit_,__ATOMIC_ACQUIRE);
        if (credit) IOLockUnlock(handoff_probe_lock_);
        else probing=true;
    }
    const bool sampled=probing && ifnet_stat(interface_,&before)==0;
    const errno_t status=ifnet_input(interface_,head,nullptr);
    if (status) {
        __atomic_add_fetch(&handoff_refused_,packets,__ATOMIC_RELAXED);
        ifnet_stat_increment_in(interface_,0,0,packets);
    } else if (sampled && ifnet_stat(interface_,&after)==0) {
        credit=after.packets_in==before.packets_in && after.bytes_in==before.bytes_in?2:1;
        __atomic_store_n(&handoff_credit_,credit,__ATOMIC_RELEASE);
    }
    if (!status && skywalk && credit==2)
        ifnet_stat_increment_in(interface_,packets,bytes,0);
    if (probing) IOLockUnlock(handoff_probe_lock_);
}

}
