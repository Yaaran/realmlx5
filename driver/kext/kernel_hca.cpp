// SPDX-License-Identifier: Apache-2.0
// The card as the kernel drives it (KernelHca, declared in kernel_hca.hpp): the
// firmware commands of start-up and shutdown, and the commands that make,
// change and destroy every hardware object the driver uses. The offline tests
// compile this file unchanged over a simulated transport.
#include "kernel_hca.hpp"
#include "cx5_cq_observer.h"
#include "cx5_ethernet_queue.hpp"
#include "cx5_ethernet_frame.hpp"
#include "realmlx5_sriov.h"
#include <string.h>
#ifdef CX5_NATIVE_TEST
#include <new>
#include <stdlib.h>
#endif

namespace cx5_native {
void (*Hca::rx_storage_release)(uint8_t *) = nullptr;
namespace {
// TxQueue is large (about 1.28 MiB with its SQ, pool and rings) and contains
// pointers. A plain new would
// construct it before any null check; allocate fallibly first, then placement-
// construct, and pair that with the destructor and matching free.
Hca::TxQueue *ethernet_tx_alloc() {
#ifdef CX5_NATIVE_TEST
    void *raw = malloc(sizeof(Hca::TxQueue));
#else
    void *raw = IOMalloc(sizeof(Hca::TxQueue));
#endif
    if (!raw) return nullptr;
    return new (raw) Hca::TxQueue;
}
cx5::EthernetRxRing *ethernet_rx_ring_alloc() {
#ifdef CX5_NATIVE_TEST
    void *raw = malloc(sizeof(cx5::EthernetRxRing));
#else
    void *raw = IOMalloc(sizeof(cx5::EthernetRxRing));
#endif
    if (!raw) return nullptr;
    return new (raw) cx5::EthernetRxRing;
}
void ethernet_rx_ring_free(cx5::EthernetRxRing *ring) {
    if (!ring) return;
    for (uint32_t slot = 0; slot < cx5::ethernet_rx_ready_slots; ++slot)
        if (uint8_t *buffer = ring->storage(slot)) {
            ring->set_storage(slot, nullptr);
            if (Hca::rx_storage_release) Hca::rx_storage_release(buffer);
        }
    ring->~EthernetRxRing();
#ifdef CX5_NATIVE_TEST
    free(ring);
#else
    IOFree(ring, sizeof(cx5::EthernetRxRing));
#endif
}
void ethernet_tx_free(Hca::TxQueue *queue) {
    if (!queue) return;
    queue->~TxQueue();
#ifdef CX5_NATIVE_TEST
    free(queue);
#else
    IOFree(queue, sizeof(Hca::TxQueue));
#endif
}
cx5::RxPollPolicy select_rx_poll_policy(const Hca::EthernetQueues &q, bool managed_opt_in, uint16_t mtu) {
    const cx5::RxPollPolicy fallback = cx5::rx_poll_default_policy(q.rx[0].geometry.slots());
    if (!managed_opt_in || !cx5::rx_poll_small_mtu(mtu) || !q.rss || !q.tss ||
        !Hca::ethernet_profile_size(q.rx_count) || q.tx_count != q.rx_count || q.rx_workers != q.rx_count || !q.lro ||
        !q.lro_general || !q.lro_software || q.lro_experimental || !q.lro_flow.empty())
        return fallback;
    for (unsigned i = 0; i < q.rx_count; ++i) {
        const auto &geometry = q.rx[i].geometry;
        if (geometry.log != 9 || geometry.slots() != 512 || geometry.credits != Hca::ethernet_rx_deep_credits)
            return fallback;
    }
    return mtu == 1500 ? cx5::rx_poll_1500_policy() : cx5::rx_poll_large_policy();
}
} // namespace

void Hca::header(uint16_t opcode, uint16_t modifier) {
    memset(input_, 0, sizeof(input_));
    cx5::write_be32(input_, uint32_t(opcode) << 16);
    cx5::write_be32(input_ + 4, modifier);
}
bool Hca::call(size_t in_bytes, size_t out_bytes) {
    memset(output_, 0, sizeof(output_));
    if (transport.execute(input_, in_bytes, output_, out_bytes)) return true;
    if (transport.last.firmware_status) {
        last_refused = (uint32_t(transport.last.opcode) << 16) | (transport.last.firmware_status & 0xffff);
        last_refused_syndrome = transport.last.syndrome;
    }
    return false;
}
bool Hca::simple(uint16_t opcode, uint16_t modifier, size_t out_bytes) {
    header(opcode, modifier);
    return call(16, out_bytes);
}
bool Hca::create(HardwareObject &object, size_t in_bytes) {
    if (object.live) return false;
    const uint16_t uid = takes_identity(uint16_t(cx5::read_be32(input_) >> 16)) ? create_uid : 0;
    stamp(uid);
    if (!call(in_bytes)) return false;
    object.id = cx5::read_be32(output_ + 8) & 0xffffff;
    object.live = true;
    object.uid = uid;
    ++transport.resources;
    return true;
}
bool Hca::create_long(HardwareObject &object, const uint8_t *input, size_t in_bytes) {
    if (object.live) return false;
    memset(output_, 0, sizeof(output_));
    if (!transport.execute_long(input, in_bytes, output_, 16)) return false;
    object.id = cx5::read_be32(output_ + 8) & 0xffffff;
    object.live = true;
    ++transport.resources;
    return true;
}
bool Hca::destroy(HardwareObject &object, uint16_t opcode) {
    if (!object.live) return true;
    if (!transport.detached()) {
        header(opcode);
        cx5::write_be32(input_ + 8, object.id);
        stamp(object.uid);
        if (!call()) return false;
    }
    object = {};
    --transport.resources;
    return true;
}
// Start-up: ask the firmware how many pages it wants for this phase (boot or
// init), allocate and map them, and give them. The step reached is kept in
// startup_page_step for the registry, so a failed start says where.
bool Hca::provide(Pool &p, uint16_t phase) {
    startup_page_phase = phase;
    startup_page_step = 1; // QUERY_PAGES
    startup_page_count = 0;
    if (!simple(0x107, phase)) return false;
    const int32_t count = int32_t(cx5::read_be32(output_ + 12));
    startup_page_count = count;
    startup_page_step = 2; // Validate the firmware's signed page request.
    if (count < 0 || uint32_t(count) > max_startup_pages || p.buffer.memory) {
        startup_error = kIOReturnBadArgument;
        return false;
    }
    // One pool holds 64 MiB. A card that wants more for a phase (none seen:
    // the ConnectX-5 Ex asks for far less) gets the rest in further pools,
    // kept in the list the pages asked for after start are kept in.
    const uint32_t total = uint32_t(count);
    p.count = total > max_pages ? max_pages : total;
    p.function = uint16_t(cx5::read_be32(output_ + 8));
    if (!p.count) {
        startup_page_step = 0;
        startup_page_phase = 0;
        return true;
    }
    auto give = [&](Pool &pool) {
        startup_page_step = 3; // Allocate and map the page pool.
        const IOReturn allocated = pool.buffer.allocate(transport.mapper(), uint64_t(pool.count) * 4096);
        if (allocated) {
            startup_error = allocated;
            return false;
        }
        for (uint32_t offset = 0; offset < pool.count;) {
            uint32_t batch = pool.count - offset;
            if (batch > 256) batch = 256;
            startup_page_step = 4; // MANAGE_PAGES give command.
            header(0x108, 1);
            cx5::write_be32(input_ + 8, pool.function);
            cx5::write_be32(input_ + 12, batch);
            for (uint32_t j = 0; j < batch; ++j)
                cx5::write_be64(input_ + 16 + j * 8, pool.buffer.dma + uint64_t(offset + j) * 4096);
            if (!call(16 + batch * 8)) return false;
            for (uint32_t j = 0; j < batch; ++j)
                pool.mark_given(offset + j);
            pool.owned += batch;
            offset += batch;
        }
        return true;
    };
    if (!give(p)) return false;
    for (uint32_t left = total - p.count; left;) {
        auto *node = new RuntimePool{};
        if (!node) {
            startup_error = kIOReturnNoMemory;
            return false;
        }
        node->pool.count = left > max_pages ? max_pages : left;
        node->pool.function = p.function;
        // Linked before the give: stop() reclaims whatever firmware took.
        node->next = runtime_pools_;
        runtime_pools_ = node;
        const bool given = give(node->pool);
        publish_dma();
        if (!given) return false;
        runtime_pages += node->pool.count;
        left -= node->pool.count;
    }
    startup_page_step = 0;
    startup_page_phase = 0;
    return true;
}
bool Hca::reclaim(Pool &p) {
    while (p.owned && !transport.quarantined) {
        uint32_t batch = p.owned;
        if (batch > 256) batch = 256;
        header(0x108, 2);
        cx5::write_be32(input_ + 8, p.function);
        cx5::write_be32(input_ + 12, batch);
        if (!call(16, 16 + batch * 8)) return false;
        const uint32_t returned = cx5::read_be32(output_ + 8);
        if (!returned || returned > batch) {
            transport.quarantined = true;
            return false;
        }
        for (uint32_t j = 0; j < returned; ++j) {
            const uint64_t dma = cx5::read_be64(output_ + 16 + j * 8);
            Pool *owner = page_owner(p.function, dma);
            if (!owner || !owner->take_given(uint32_t((dma - owner->buffer.dma) / 4096))) {
                transport.quarantined = true;
                return false;
            }
            --owner->owned;
        }
    }
    return p.owned == 0;
}
Hca::Pool *Hca::page_owner(uint16_t function, uint64_t dma) {
    if (dma & 4095) return nullptr;
    auto holds = [&](Pool &candidate) {
        return candidate.function == function && candidate.buffer.memory && dma >= candidate.buffer.dma &&
               dma - candidate.buffer.dma < uint64_t(candidate.count) * 4096;
    };
    if (holds(boot_)) return &boot_;
    if (holds(initial_)) return &initial_;
    for (auto *node = runtime_pools_; node; node = node->next)
        if (holds(node->pool)) return &node->pool;
    return nullptr;
}
// The firmware asked for more memory while a command was waiting: give it
// the whole amount in one answer, on the second command slot, so the
// waiting command can finish. A refusal is answered "cannot give".
bool Hca::give_pages(uint16_t function, uint32_t pages) {
    // The answer goes out on the second command slot with its own buffers:
    // input_ and output_ hold the command that is waiting for these pages.
    uint8_t out[16];
    auto refuse = [&] {
        // MANAGE_PAGES "cannot give": firmware fails the waiting command
        // instead of holding it until the timeout.
        uint8_t *in = page_input_;
        memset(in, 0, 16);
        cx5::write_be32(in, uint32_t(0x108) << 16);
        cx5::write_be32(in + 8, function);
        ++page_refusals;
        (void)transport.execute_side(in, 16, out);
        return false;
    };
    while (pages) {
        uint32_t count = pages > max_pages ? max_pages : pages;
        auto *node = new RuntimePool{};
        if (!node) return refuse();
        if (node->pool.buffer.allocate(transport.mapper(), uint64_t(count) * 4096)) {
            delete node;
            return refuse();
        }
        node->pool.count = count;
        node->pool.function = function;
        node->next = runtime_pools_;
        runtime_pools_ = node;
        publish_dma();
        // The whole request in one command, as Linux answers it (give_pages
        // in pagealloc.c). Answered 256 pages at a time, the card asked again
        // for the rest after the first of them (4096, then 3840), was given
        // both, and with a request of more than one round left the command
        // that wanted the pages unanswered: a key of 16 GiB could not be made.
        const size_t bytes = 16 + size_t(count) * 8;
        auto *in = static_cast<uint8_t *>(IOMallocData(bytes));
        if (!in) return refuse();
        memset(in, 0, 16);
        cx5::write_be32(in, uint32_t(0x108) << 16);
        cx5::write_be32(in + 4, 1);
        cx5::write_be32(in + 8, function);
        cx5::write_be32(in + 12, count);
        for (uint32_t j = 0; j < count; ++j)
            cx5::write_be64(in + 16 + size_t(j) * 8, node->pool.buffer.dma + uint64_t(j) * 4096);
        // A refused or lost give leaves pages the firmware may or may not
        // hold: the pool stays, and stop() reclaims whatever it owns.
        const bool given = transport.execute_side_long(in, bytes, out);
        IOFreeData(in, bytes);
        if (!given) return false;
        for (uint32_t j = 0; j < count; ++j)
            node->pool.mark_given(j);
        node->pool.owned += count;
        runtime_pages += count;
        pages -= count;
    }
    return true;
}
void Hca::service_events() {
    service_faults();
    if (!page_events_ || !eq_.live || !eq_buffer_.cpu || transport.quarantined) return;
    unsigned consumed = 0;
    for (; consumed < 32; ++consumed, ++eq_consumer_) {
        const uint8_t *entry = eq_buffer_.cpu + (eq_consumer_ & 31) * 64;
        if ((static_cast<const volatile uint8_t *>(entry)[63] & 1) != ((eq_consumer_ >> 5) & 1)) break;
        acquire_dma();
        if (entry[1] != 0x0b) continue;
        // Page request: the function at +34, a signed page count at +36.
        const uint16_t function = uint16_t((uint16_t(entry[34]) << 8) | entry[35]);
        const int32_t pages = int32_t(cx5::read_be32(entry + 36));
        const uint32_t slot = page_event_total++ % page_event_count;
        page_events[slot] = pages;
        page_event_functions[slot] = function;
        page_event_given[slot] = false;
        if (pages > 0) {
            ++page_requests;
            page_event_given[slot] = give_pages(function, uint32_t(pages));
        } else if (pages < 0) {
            ++page_return_requests;
            const uint32_t count = uint32_t(-int64_t(pages));
            // One command for one request, as Linux answers it, and here
            // of at most what the second slot's reply holds: the card asks
            // again for what is left after each (seen: 2568, 2312, 2056).
            // Taking a whole request back in a run of commands brought one
            // such event for each, unread until the run ended: 64 of them
            // for the table of a 32 GiB key, in a queue of 32, and the
            // command that was waiting was never answered.
            // One request is held at a time, so one already held for
            // another function is answered before this takes its place.
            // Seen with three virtual functions removed together: only
            // the last one's pages came back, and the card then refused
            // to enable the first again (syndrome 0x5add95).
            if (return_pending_ && return_function_ != function) return_pages();
            return_function_ = function;
            return_pending_ = count > 256 ? 256 : count;
        }
    }
    if (consumed) (void)transport.write_eq_ci((eq_consumer_ & 0xffffff) | (eq_.id << 24), false);
    if (return_pending_) return_pages();
}
// The firmware offered pages back: take them, on the second command slot,
// and free a pool once the firmware holds none of it.
void Hca::return_pages() {
    // Firmware asked for pages back (a page request with a negative count),
    // as it does after a batch of objects is destroyed. The answer is
    // MANAGE_PAGES "take" for that many, as Linux gives it, and at once as
    // Linux does, on the second command slot: the card has left CREATE_DCT
    // unanswered for a minute while a request of this kind waited for the
    // command to finish. It uses its own buffers: input_ and output_ hold
    // the command that is waiting.
    uint8_t in[16], *out = page_input_;
    while (return_pending_ && !transport.quarantined) {
        uint32_t batch = return_pending_ > 256 ? 256 : return_pending_;
        memset(in, 0, 16);
        cx5::write_be32(in, uint32_t(0x108) << 16);
        cx5::write_be32(in + 4, 2);
        cx5::write_be32(in + 8, return_function_);
        cx5::write_be32(in + 12, batch);
        if (!transport.execute_side(in, 16, out, 16 + batch * 8)) {
            // Refused by firmware: nothing changed hands, and the request
            // is dropped, as Linux drops it. Anything else quarantined.
            ++page_return_refusals;
            return_pending_ = 0;
            return;
        }
        const uint32_t returned = cx5::read_be32(out + 8);
        if (returned > batch) {
            transport.quarantined = true;
            return;
        }
        for (uint32_t j = 0; j < returned; ++j) {
            const uint64_t dma = cx5::read_be64(out + 16 + j * 8);
            Pool *owner = page_owner(return_function_, dma);
            if (!owner || !owner->take_given(uint32_t((dma - owner->buffer.dma) / 4096))) {
                transport.quarantined = true;
                return;
            }
            --owner->owned;
            ++pages_returned;
            if (owner != &boot_ && owner != &initial_ && runtime_pages) --runtime_pages;
        }
        return_pending_ -= batch;
        if (returned < batch) return_pending_ = 0; // it has no more to give
    }
    // A pool given after startup with nothing left in firmware's hands is
    // unmapped and freed, so that create and destroy in turn do not use up
    // the device's mapping window.
    for (RuntimePool **link = &runtime_pools_; *link;) {
        auto *node = *link;
        if (!node->pool.owned && !node->pool.buffer.release()) {
            *link = node->next;
            delete node;
            publish_dma();
        } else
            link = &node->next;
    }
}
bool Hca::attach_and_start(IOPCIDevice *device, IOService *owner) {
    startup_error = transport.attach(device, owner);
    // Before the command queue and bus mastering: the only moment the path's
    // payload size can change. Refused, the card runs at what it had.
    payload_note[0] = 0;
    if (!startup_error) (void)transport.raise_payload(max_payload_requested, payload_note, sizeof(payload_note));
    // start() owns command-queue opening; doing it here too rejects startup.
    return !startup_error && start();
}
bool Hca::start() {
    startup_page_phase = startup_page_step = 0;
    startup_page_count = 0;
    blueflame_capable = blueflame_enabled = user_blueflame = false;
    blueflame_buffer_bytes = 0;
    blueflame_posts = 0;
    startup_error = transport.open();
    if (startup_error) return false;
    {
        const uint32_t revision = transport.read32(0), sub = transport.read32(4);
        firmware_major = uint16_t(revision);
        firmware_minor = uint16_t(revision >> 16);
        firmware_sub = uint16_t(sub);
    }
    // A successful command can still be followed by a local validation or
    // allocation failure; never publish a zero startup error in that case.
    startup_error = kIOReturnIOError;
    if (!simple(0x104) || !simple(0x10a, 0, 112) || !(output_[111] & 2)) return false;
    header(0x10b);
    cx5::write_be32(input_ + 8, 1);
    if (!call() || !provide(boot_, 1) || !simple(0x100, 1, 4112)) return false;
    uar_shift_ = 12 + uint32_t(cx5::get_bits(output_ + 16, 4096, 0x490, 16));
    cyclic_receive_pool = cx5::get_bits(output_ + 16, 4096, 0x380, 1) != 0;
    cq_moderation = cx5::get_bits(output_ + 16, 4096, 0x222, 1) != 0;
    unreliable_connected = cx5::get_bits(output_ + 16, 4096, 0x23e, 1) != 0;
    { // log_max_ra_req_qp and log_max_ra_res_qp, six bits each.
        const auto requester = unsigned(cx5::get_bits(output_ + 16, 4096, 0x14a, 6));
        const auto responder = unsigned(cx5::get_bits(output_ + 16, 4096, 0x15a, 6));
        log_read_requester_max = uint8_t(requester < cx5::max_read_depth_log ? requester : cx5::max_read_depth_log);
        log_read_responder_max = uint8_t(responder < cx5::max_read_depth_log ? responder : cx5::max_read_depth_log);
    }
    // QUERY_HCA_CAP general fields, NVIDIA PRM: bf and log_bf_reg_size.
    const auto bf_log = uint32_t(cx5::get_bits(output_ + 16, 4096, 0x26b, 5));
    blueflame_capable = cx5::get_bits(output_ + 16, 4096, 0x260, 1) && bf_log >= 8 && bf_log <= 11;
    if (blueflame_capable) blueflame_buffer_bytes = uint32_t(1) << (bf_log - 1);
    if (uar_shift_ != 12 && !(uar_shift_ == 14 && user_queues_requested)) return false;
    // Userspace doorbells need one firmware UAR per mappable 16 KiB host
    // page. This is negotiated before the init pages, as the vendor driver
    // orders it; a refusal keeps 4 KiB pages and only disables user queues.
    // Firmware may retain the negotiated size across a warm driver restart.
    // A current-capability query already confirming 16 KiB needs no rewrite.
    user_queues = user_queues_requested && uar_shift_ == 14;
    if (user_queues_requested && !user_queues && configure_uar_pages()) {
        uar_shift_ = 14;
        user_queues = true;
    }
    // The general capabilities are still in output_ (the page-size change
    // ends by reading them again): whether atomics are offered at all.
    ece = cx5::get_bits(output_ + 16, 4096, 0xa3, 1) != 0;
    scatter = cx5::get_bits(output_ + 16, 4096, 0x215, 1) != 0;
    scatter_dc_req = cx5::get_bits(output_ + 16, 4096, 0x20c, 1) != 0;
    const bool paging_offered = cx5::get_bits(output_ + 16, 4096, 0x227, 1) != 0; // pg
    // sq_ts_format and rq_ts_format: zero on a card with a free-running
    // completion clock alone (the ConnectX-5). A later card can have, or be
    // set to have only, a real-time one; its queues are then made with the
    // "default" format, as Linux makes them (mlx5_get_rq_default_ts).
    sq_ts_format_ = cx5::get_bits(output_ + 16, 4096, 0x440, 2) ? 1 : 0;
    rq_ts_format_ = cx5::get_bits(output_ + 16, 4096, 0x442, 2) ? 1 : 0;
    configure_atomics(cx5::get_bits(output_ + 16, 4096, 0x21e, 1) != 0);
    configure_paging(paging_offered);
    // The same for queue pairs, from the RoCE capabilities (qp_ts_format).
    // Asked only of a card that has the choice; a refusal leaves zero.
    qp_ts_format_ = 0;
    if ((sq_ts_format_ || rq_ts_format_) && simple(0x100, uint16_t((4 << 1) | 1), 4112))
        qp_ts_format_ = cx5::get_bits(output_ + 16, 4096, 0x1e, 2) ? 1 : 0;
    if (!provide(initial_, 2) || !simple(0x102)) return false;
    // UARs are 4 KiB but Apple VM pages are 16 KiB. Hold the first-page IDs
    // until a disjoint UAR is allocated, so WC never aliases control MMIO.
    // With 16 KiB UAR pages only index 0 aliases the control page.
    const unsigned first_disjoint = uar_shift_ == 14 ? 1 : 4;
    for (unsigned attempt = 0; attempt < 5; ++attempt) {
        header(0x802);
        if (!create(uar_, 16)) return false;
        if (uar_.id >= first_disjoint) break;
        for (const auto &held : skipped_uars_)
            if (held.live && held.id == uar_.id) {
                transport.quarantined = true;
                return false;
            }
        if (attempt == 4) return false;
        skipped_uars_[attempt] = uar_;
        uar_ = {};
    }
    const uint64_t uar_offset = uint64_t(uar_.id) << uar_shift_;
    if (blueflame_capable) blueflame_enabled = transport.configure_blueflame(uar_offset, blueflame_buffer_bytes);
    if (!blueflame_enabled && !transport.configure_doorbell(uar_offset)) return false;
    user_blueflame = user_queues && blueflame_enabled && user_blueflame_requested;
    // A dedicated 16 KiB UAR page keeps Ethernet notification doorbells
    // uncached while the kernel page may be write-combining for BlueFlame.
    // Without 16 KiB pages the two cannot be guaranteed disjoint, so the
    // ordinary path stays on the polled fallback.
    if (uar_shift_ == 14) {
        if (!alloc_uar(eth_uar_, true) || !transport.configure_eth_uar(uint64_t(eth_uar_.id) << uar_shift_))
            return false;
        // A second page lets each receive queue arm through its own doorbell
        // page. It is optional: a refusal leaves both queues on the first page.
        if (alloc_uar(eth_uar2_, true) && transport.configure_eth_uar2(uint64_t(eth_uar2_.id) << uar_shift_)) {
            eth_uar2_mapped_ = true;
        } else {
            // A page that was allocated but could not be mapped must be gone
            // before any queue can select it. A refused release, or a
            // quarantined transport that cannot confirm one, aborts startup:
            // a live-but-unmapped UAR page must never back a doorbell.
            if (eth_uar2_.live && !dealloc_uar(eth_uar2_)) return false;
            eth_uar2_mapped_ = false;
            // Quarantine is checked on its own: an unconfirmed release and a
            // transport that may hold DMA both forbid continuing, whether or
            // not this page had become live.
            if (transport.quarantined) return false;
        }
    }
    if (eq_buffer_.allocate(transport.mapper(), 4096)) return false;
    for (unsigned i = 0; i < 32; ++i)
        eq_buffer_.cpu[i * 64 + 63] = 1;
    // With an uncached Ethernet UAR page the control event queue can be
    // read and acknowledged, so it subscribes to firmware's page requests
    // (event 0x0b) and every command's wait answers them. Without one the
    // queue stays silent, as before.
    page_events_ = eth_uar_.live && transport.side_slot();
    eq_consumer_ = 0;
    header(0x301);
    cx5::set_bits(input_ + 16, 64, 0x63, 5, 5);
    cx5::set_bits(input_ + 16, 64, 0x68, 24, uar_page_index(page_events_ ? eth_uar_ : uar_));
    if (page_events_) cx5::write_be64(input_ + 0x58, uint64_t(1) << 0x0b);
    cx5::write_be64(input_ + 0x110, eq_buffer_.dma);
    if (!create(eq_, 0x118)) return false;
    if (page_events_) transport.set_service(service, this);
    // Optional: without it completion queues are polled only, as before.
    completion_events = completion_vector != 0xff && eth_uar_.live && create_completion_eq();
    if (transport.quarantined) return false;
    if (!configure_roce()) return false;
    startup_error = kIOReturnSuccess;
    // Optional as well: paging without it only counts faults.
    if (paging && paging_events) (void)umr_start();
    if (transport.quarantined) return false;
    return true;
}
// The completion event queue has Linux's size for one: 1024 entries. A
// completion queue reports at most once per arming, so it fills only if
// that many armed queues complete before one interrupt is served.
static constexpr unsigned completion_eq_log = 10;
// The event queue that reports completions for RDMA completion queues and
// the events of objects processes own. A device that refuses the longer
// event list still gets a queue for completions alone.
bool Hca::create_completion_eq() {
    const uint32_t bytes = (1u << completion_eq_log) * 64u, pages = bytes / 4096u;
    if (comp_eq_.live || comp_eq_buffer_.memory || completion_vector >= 64) return false;
    if (comp_eq_buffer_.allocate(transport.mapper(), bytes)) return false;
    memset(comp_eq_buffer_.cpu, 0, bytes);
    for (unsigned i = 0; i < (1u << completion_eq_log); ++i)
        comp_eq_buffer_.cpu[i * 64 + 63] = 1;
    comp_eq_consumer_ = 0;
    // Besides completions the queue asks for the events of the objects
    // processes own: path migrated (0x01) or failed (0x07), communication
    // established (0x02), send queue drained (0x03), completion queue error
    // (0x04), queue pair fatal (0x05), request (0x10) and access (0x11)
    // errors, shared receive queue failed (0x12), last receive taken (0x13)
    // and limit reached (0x14). Firmware that refuses the list still gets a
    // queue for completions alone.
    constexpr uint64_t object_events = (uint64_t(1) << 0x01) | (uint64_t(1) << 0x02) | (uint64_t(1) << 0x03) |
                                       (uint64_t(1) << 0x04) | (uint64_t(1) << 0x05) | (uint64_t(1) << 0x07) |
                                       (uint64_t(1) << 0x10) | (uint64_t(1) << 0x11) | (uint64_t(1) << 0x12) |
                                       (uint64_t(1) << 0x13) | (uint64_t(1) << 0x14);
    async_events = false;
    port_events = false;
    paging_events = false;
    // With the port's link changes where they were asked for; firmware
    // that refuses that list is asked for the usual one, as always. Page
    // faults (0x0c) are asked for when paging is on, and the whole list is
    // tried again without them if firmware will not have them here.
    for (unsigned faults = paging ? 1 : 0; faults < 2 && !comp_eq_.live; --faults)
        for (unsigned attempt = port_events_requested ? 0 : 1; attempt < 3; ++attempt) {
            header(0x301);
            cx5::set_bits(input_ + 16, 64, 0x63, 5, completion_eq_log);
            cx5::set_bits(input_ + 16, 64, 0x68, 24, uar_page_index(eth_uar_));
            cx5::set_bits(input_ + 16, 64, 0xb4, 12, completion_vector);
            if (attempt < 2)
                cx5::write_be64(input_ + 0x58, object_events | (attempt ? 0 : uint64_t(1) << port_event) |
                                                   (faults ? uint64_t(1) << 0x0c : 0));
            for (uint32_t page = 0; page < pages; ++page)
                cx5::write_be64(input_ + 0x110 + page * 8, comp_eq_buffer_.dma + uint64_t(page) * 4096u);
            if (create(comp_eq_, 0x110 + pages * 8)) {
                async_events = attempt < 2;
                port_events = !attempt;
                paging_events = faults && attempt < 2;
                break;
            }
            if (transport.quarantined) return false;
        }
    if (!comp_eq_.live) {
        (void)comp_eq_buffer_.release();
        return false;
    }
    return transport.write_eq_ci(comp_eq_.id << 24, true);
}
bool Hca::arm_cq(HardwareCQ &cq, bool solicited) {
    if (!completion_events || !cq.events || !cq.object.live || !cq.buffer.cpu) return false;
    // The record holds the consumer whoever polls, kernel or process. A
    // stale value only makes the hardware report at once.
    const uint32_t consumer = cx5::read_be32(cq.buffer.cpu + cq.dbr_offset) & 0xffffff;
    const uint32_t word = ((cq.arm_sn & 3) << 28) | (solicited ? 1u << 24 : 0) | consumer;
    cx5::write_be32(cq.buffer.cpu + cq.dbr_offset + 4, word);
    publish_dma();
    if (cq.user_armed) return true;
    return transport.write_cq_arm(cq.object.id, word);
}
unsigned Hca::completion_drain(void (*deliver)(void *, uint32_t), void *context,
                               void (*other)(void *, uint8_t, uint32_t)) {
    if (!completion_events || !comp_eq_.live || !comp_eq_buffer_.cpu) return 0;
    unsigned consumed = 0;
    for (;;) {
        const uint32_t slot = comp_eq_consumer_ & ((1u << completion_eq_log) - 1);
        const uint8_t *entry = comp_eq_buffer_.cpu + uint64_t(slot) * 64;
        if ((entry[63] & 1) != ((comp_eq_consumer_ >> completion_eq_log) & 1)) break;
        acquire_dma();
        // The event's data starts at +32. A completion and a queue pair or
        // shared queue event name their object in its last word; a
        // completion queue error names the queue in its first.
        // A port event carries what happened in the entry's subtype.
        if (entry[1] == 0) {
            if (deliver) deliver(context, cx5::read_be32(entry + 56) & 0xffffff);
        }
        // A function has one port, the first; an event naming another is
        // not this port's link.
        else if (entry[1] == port_event && port_events) {
            if (other && (entry[40] >> 4) == 1) other(context, port_event, entry[3]);
        }
        // A page fault: its kind in the subtype, the rest from +32. Kept
        // for the thread that may issue commands.
        else if (entry[1] == 0x0c) {
            ++page_faults;
            const uint32_t made = fault_made_;
            if (made - __atomic_load_n(&fault_taken_, __ATOMIC_ACQUIRE) >= fault_ring)
                ++page_faults_dropped;
            else {
                uint8_t *fault = faults_[made % fault_ring];
                fault[0] = entry[3];
                memcpy(fault + 1, entry + 32, 32);
                __atomic_store_n(&fault_made_, made + 1, __ATOMIC_RELEASE);
            }
        } else {
            // A completion queue error: its number, and why at +43 (1 the
            // queue overran, 2 it could not be written), as mlx5_eqe_cq_err.
            if (entry[1] == 0x04) {
                cq_error_last = (uint32_t(entry[43]) << 24) | (cx5::read_be32(entry + 32) & 0xffffff);
                ++cq_errors;
            }
            if (other) other(context, entry[1], cx5::read_be32(entry + (entry[1] == 0x04 ? 32 : 56)) & 0xffffff);
        }
        ++comp_eq_consumer_;
        if (++consumed >= (1u << completion_eq_log)) break;
    }
    // An event queue reports once per arming, like a completion queue.
    (void)transport.write_eq_ci((comp_eq_consumer_ & 0xffffff) | (comp_eq_.id << 24), true);
    return consumed;
}
bool Hca::configure_uar_pages() {
    // output_ holds the current general capabilities just queried. Request
    // log_uar_page_sz=2 (16 KiB) through SET_HCA_CAP, then trust only the
    // value the firmware reports back.
    header(0x109, 0);
    memcpy(input_ + 16, output_ + 16, 4096);
    cx5::set_bits(input_ + 16, 4096, 0x490, 16, 2);
    if (!call(4112)) return false;
    if (!simple(0x100, 1, 4112)) return false;
    return cx5::get_bits(output_ + 16, 4096, 0x490, 16) == 2;
}
// Atomics, decided as Linux decides them (handle_hca_cap_atomic,
// get_atomic_caps, get_atomic_mode). The requester's answer is asked for in
// host byte order where the device can give it, before the device is
// initialised. Nothing here is fatal: a device that refuses simply does none.
// On-demand paging, switched on as Linux switches it on: what the card can
// do at most for the transports it leaves off by default (XRC and DC, and
// receives from a shared queue) is copied into its current capabilities.
// The transfer scheme only; the card here does not offer the other. Nothing
// is fatal: a card that refuses simply pages nothing.
void Hca::configure_paging(bool offered) {
    paging = false;
    memset(paging_transports, 0, sizeof(paging_transports));
    if (!paging_requested || !offered || !simple(0x100, (2u << 1) | 0u, 4112)) return;
    uint8_t most[5];
    for (unsigned t = 0; t < 5; ++t)
        most[t] = output_[16 + 0x10 + 4 * t];
    if (!simple(0x100, (2u << 1) | 1u, 4112)) return;
    header(0x109, 2u << 1);
    memcpy(input_ + 16, output_ + 16, 4096);
    // send receive write read atomic srq-receive, from the top bit down.
    input_[16 + 0x10 + 4 * 0] |= most[0] & 0x04; // rc: receives from a shared queue
    input_[16 + 0x10 + 4 * 2] |= most[2] & 0x04; // ud: the same
    input_[16 + 0x10 + 4 * 3] |= most[3] & 0xfc; // xrc: all it has
    input_[16 + 0x10 + 4 * 4] |= most[4] & 0xfc; // dc: all it has
    if (!call(4112) || !simple(0x100, (2u << 1) | 1u, 4112)) return;
    for (unsigned t = 0; t < 5; ++t)
        paging_transports[t] = output_[16 + 0x10 + 4 * t] & 0xfc;
    paging = true;
}
// The key-update queue pair, as Linux makes its own (mlx5r_umr_resource_init
// and the REG_UMR cases of its queue pair code): service type 0xc, no
// receive queue, sixteen 64-byte send blocks, one completion queue polled
// here. Its three moves name the port, then nothing, with the largest
// message size as for a datagram queue pair. The entries of one update
// travel in `umr_table_`, registered in the same domain.
static constexpr unsigned umr_log_sq = 4;
#ifdef CX5_NATIVE_TEST
void test_umr_rung(uint32_t qpn); // the fake card acts on the request
#endif
bool Hca::umr_move(uint16_t opcode) {
    memset(input_, 0, 272);
    cx5::write_be32(input_, uint32_t(opcode) << 16);
    cx5::write_be32(input_ + 8, umr_qp_.id);
    auto *q = input_ + 24;
    cx5::set_bits(q, 232, 0x8, 8, 0xc);
    cx5::set_bits(q, 232, 0x13, 2, 3);
    cx5::set_bits(q, 232, 0x28, 24, umr_pd_.id);
    cx5::set_bits(q, 232, 0x3e8, 24, umr_cq_.object.id);
    cx5::set_bits(q, 232, 0x4e8, 24, umr_cq_.object.id);
    cx5::set_bits(q, 232, 0x40, 3, 5);
    cx5::set_bits(q, 232, 0x43, 5, 12);
    if (opcode == 0x502) {
        cx5::set_bits(q, 232, 0xc0 + 0x128, 8, 1);
        cx5::set_bits(q, 232, 0x500, 64, umr_queue_.dma + 4096);
    }
    return call(272);
}
// Make the driver's own queue pair for writing memory-key entries (UMR),
// which on-demand paging uses to map and unmap chunks. paging_umr says
// whether it came up; umr_stage says how far it got.
bool Hca::umr_start() {
    paging_umr = false;
    umr_stage = 0;
    umr_producer_ = 0;
    struct Own {
        Hca *hca;
        uint16_t uid;
        ~Own() { hca->create_uid = uid; }
    } own{this, create_uid};
    create_uid = 0;
    if (umr_qp_.live || umr_queue_.memory || umr_table_.memory) return false;
    if (!alloc_pd(umr_pd_)) return false;
    umr_stage = 1;
    if (!create_cq(umr_cq_)) return false;
    umr_stage = 2;
    if (umr_table_.allocate(transport.mapper(), uint64_t(umr_table_entries) * 8)) return false;
    {
        uint64_t pages[umr_table_entries * 8 / 4096];
        for (unsigned i = 0; i < sizeof(pages) / sizeof(pages[0]); ++i)
            pages[i] = umr_table_.dma + uint64_t(i) * 4096;
        if (!register_mr(umr_table_key_, umr_pd_.id, umr_table_.dma, uint64_t(umr_table_entries) * 8, pages,
                         sizeof(pages) / sizeof(pages[0]), 0, umr_table_lkey_, 12))
            return false;
    }
    umr_stage = 3;
    // One 4 KiB page of send blocks, then the doorbell record.
    if (umr_queue_.allocate(transport.mapper(), 8192)) return false;
    header(0x500);
    auto *q = input_ + 24;
    if (qp_ts_format_) cx5::set_bits(q, 232, 0x58, 2, qp_ts_format_);
    cx5::set_bits(q, 232, 0x8, 8, 0xc);
    cx5::set_bits(q, 232, 0x13, 2, 3);
    cx5::set_bits(q, 232, 0x28, 24, umr_pd_.id);
    cx5::set_bits(q, 232, 0x43, 5, 30);
    cx5::set_bits(q, 232, 0x51, 4, umr_log_sq);
    cx5::set_bits(q, 232, 0x565, 3, 3); // no receive queue
    // On the register page that is always written plainly; the other may
    // be mapped for whole-request writes only.
    cx5::set_bits(q, 232, 0x68, 24, uar_page_index(eth_uar_.live ? eth_uar_ : uar_));
    cx5::set_bits(q, 232, 0x3e8, 24, umr_cq_.object.id);
    cx5::set_bits(q, 232, 0x4e8, 24, umr_cq_.object.id);
    cx5::set_bits(q, 232, 0x500, 64, umr_queue_.dma + 4096);
    cx5::write_be64(input_ + 0x110, umr_queue_.dma);
    if (!create(umr_qp_, 0x118)) return false;
    umr_stage = 4;
    if (!umr_move(0x502)) return false;
    umr_stage = 5;
    if (!umr_move(0x503)) return false;
    umr_stage = 6;
    if (!umr_move(0x504)) return false;
    umr_stage = 7;
    paging_umr = true;
    // Tried once before anything depends on it: a key of eight entries is
    // made, brought to life with the table's own pages as its translation,
    // has them taken away again, and is destroyed.
    HardwareObject trial{};
    uint32_t key = 0;
    if (!create_paged_key(trial, 8, 12, key)) {
        paging_umr = false;
        return false;
    }
    umr_stage = 8;
    uint64_t entries[8];
    for (unsigned i = 0; i < 8; ++i)
        entries[i] = (umr_table_.dma + uint64_t(i) * 4096) | 3u;
    const PagedKey paged{key, umr_pd_.id, 1u, umr_table_.dma, 32768, 12};
    bool worked = umr_write(paged, 0, entries, 8, true);
    if (worked) {
        umr_stage = 9;
        memset(entries, 0, sizeof(entries));
        worked = umr_write(paged, 0, entries, 8, false);
    }
    if (worked) umr_stage = 10;
    if (!destroy(trial, 0x202)) return false;
    paging_umr = worked;
    return worked;
}
bool Hca::umr_stop() {
    paging_umr = false;
    if (!destroy(umr_qp_, 0x501)) return false;
    if (!destroy(umr_table_key_, 0x202)) return false;
    if (umr_cq_.object.live || umr_cq_.buffer.memory) {
        umr_cq_.outstanding = 0;
        if (!destroy_cq(umr_cq_)) return false;
    }
    if (!destroy(umr_pd_, 0x801)) return false;
    if ((umr_queue_.memory || umr_table_.memory) && transport.quarantined && !transport.detached()) return false;
    if (umr_queue_.memory && umr_queue_.release()) return false;
    if (umr_table_.memory && umr_table_.release()) return false;
    return true;
}
// As Linux's reg_create makes a key for memory that is not pinned: free,
// open to updates by the queue pair above, in that queue pair's domain
// until it is brought to life, and with pg_access, which is what gives the
// low bits of its entries their meaning. No entry travels with the command.
bool Hca::create_paged_key(HardwareObject &mr, uint64_t entries, unsigned log_page, uint32_t &key) {
    if (mr.live || !paging_umr || !entries || (entries & 7) || entries / 2 > UINT32_MAX || log_page < 12 ||
        log_page > 30)
        return false;
    if (++next_key_ == 0) ++next_key_;
    header(0x200);
    input_[12] |= 0x80; // pg_access
    auto *m = input_ + 16;
    cx5::set_bits(m, 64, 0x1, 1, 1);
    cx5::set_bits(m, 64, 0x10, 1, 1); // free, umr_en
    cx5::set_bits(m, 64, 0x15, 1, 1);
    cx5::set_bits(m, 64, 0x16, 2, 1); // local read; MTT
    cx5::set_bits(m, 64, 0x20, 24, 0xffffff);
    cx5::set_bits(m, 64, 0x38, 8, next_key_);
    cx5::set_bits(m, 64, 0x68, 24, umr_pd_.id);
    cx5::set_bits(m, 64, 0xc0, 64, entries << log_page);
    cx5::set_bits(m, 64, 0x1a0, 32, entries / 2);
    cx5::set_bits(m, 64, 0x1da, 6, log_page);
    if (!create(mr, 0x110)) return false;
    key = (mr.id << 8) | next_key_;
    return true;
}
bool Hca::umr_write(const PagedKey &paged, uint64_t first, const uint64_t *entries, unsigned count, bool enable) {
    if (!paging_umr || !umr_qp_.live || !entries || !count || (count & 7) || (first & 7) || count > umr_table_entries ||
        transport.quarantined)
        return false;
    for (unsigned i = 0; i < count; ++i)
        cx5::write_be64(umr_table_.cpu + uint64_t(i) * 8, entries[i]);
    const uint32_t bytes = count * 8;
    uint8_t wqe[192] = {};
    cx5::write_be32(wqe, ((umr_producer_ & 0xffffu) << 8) | 0x25u);
    cx5::write_be32(wqe + 4, (umr_qp_.id << 8) | 9u);
    wqe[11] = 0x08 | 0x20; // report it; small fence
    cx5::write_be32(wqe + 12, paged.key);
    auto *control = wqe + 16;
    // Linux's flags: fail if the key is not free when bringing it to life,
    // fail if it is free otherwise; the offset always counts.
    control[0] = uint8_t((enable ? 0x20 : 0x40) | 0x10);
    control[4] = uint8_t((bytes / 16) >> 8);
    control[5] = uint8_t(bytes / 16);
    const uint64_t offset = first * 8 / 16;
    control[6] = uint8_t(offset >> 8);
    control[7] = uint8_t(offset);
    cx5::write_be32(control + 16, uint32_t(offset >> 16));
    // What changes besides the entries: nothing, or everything that makes
    // the key usable (key and free; rights; domain; length, page size and
    // address).
    uint64_t mask = 0;
    if (enable)
        mask = (uint64_t(1) << 13) | (uint64_t(1) << 29) | (uint64_t(1) << 17) | (uint64_t(1) << 18) |
               (uint64_t(1) << 19) | (uint64_t(1) << 20) | (atomics ? uint64_t(1) << 21 : 0) | (uint64_t(1) << 7) |
               (uint64_t(1) << 0) | (uint64_t(1) << 1) | (uint64_t(1) << 6);
    cx5::write_be64(control + 8, mask);
    auto *m = wqe + 64;
    cx5::set_bits(m, 64, 0x11, 1, (paged.access & 8) != 0 && atomics);
    cx5::set_bits(m, 64, 0x12, 1, (paged.access & 2) != 0);
    cx5::set_bits(m, 64, 0x13, 1, (paged.access & 4) != 0);
    cx5::set_bits(m, 64, 0x14, 1, (paged.access & 1) != 0);
    cx5::set_bits(m, 64, 0x15, 1, 1);
    cx5::set_bits(m, 64, 0x20, 24, 0xffffff);
    cx5::set_bits(m, 64, 0x38, 8, paged.key & 0xff);
    cx5::set_bits(m, 64, 0x68, 24, paged.pd);
    cx5::set_bits(m, 64, 0x80, 64, paged.address);
    cx5::set_bits(m, 64, 0xc0, 64, paged.length);
    cx5::set_bits(m, 64, 0x1da, 6, paged.log_page);
    cx5::write_be32(wqe + 128, bytes);
    cx5::write_be32(wqe + 132, umr_table_lkey_);
    cx5::write_be64(wqe + 136, umr_table_.dma);
    const uint32_t blocks = 1u << umr_log_sq;
    for (unsigned i = 0; i < 3; ++i)
        memcpy(umr_queue_.cpu + uint64_t((umr_producer_ + i) & (blocks - 1)) * 64, wqe + i * 64, 64);
    publish_dma();
    cx5::write_be32(umr_queue_.cpu + 4096 + 4, umr_producer_ + 3);
    publish_dma();
    uint64_t doorbell;
    memcpy(&doorbell, wqe, 8);
    const bool rung = eth_uar_.live ? transport.write_eth64((uint64_t(eth_uar_.id) << uar_shift_) + 0x800, doorbell)
                                    : transport.write64((uint64_t(uar_.id) << uar_shift_) + 0x800, doorbell);
    // Not rung: the card never saw it, and the same blocks are written again
    // by the next request.
    if (!rung) {
        ++umr_failures;
        umr_last_error = 0xfffffffeu;
        paging_umr = false;
        return false;
    }
    umr_producer_ += 3;
    ++umr_posts;
#ifdef CX5_NATIVE_TEST
    test_umr_rung(umr_qp_.id);
#endif
    // One request at a time, so the next entry is its answer.
    auto &cq = umr_cq_;
    const volatile uint8_t *entry = cq.buffer.cpu + uint64_t(cq.consumer & cq.capacity()) * 64;
    bool arrived = false;
    // The card answers in well under a millisecond, but rarely within the
    // first quick looks: wait in steps of a few microseconds before giving
    // the processor up, which costs a millisecond each time (measured: 1.2 ms
    // a request when the sleep came straight after the looks).
    for (unsigned turn = 0; turn < 20000 + 1000 + 2000 && !arrived; ++turn) {
        const uint8_t owner = entry[63];
        arrived = (owner >> 4) != 15 && (owner & 1) == ((cq.consumer >> cq.log_entries) & 1);
        if (!arrived && turn >= 20000 + 1000)
            IOSleep(1);
        else if (!arrived && turn >= 20000)
            IODelay(5);
    }
    if (!arrived) {
        ++umr_failures;
        umr_last_error = 0xffffffffu;
        paging_umr = false;
        return false;
    }
    acquire_dma();
    const uint8_t kind = uint8_t(entry[63] >> 4);
    const uint32_t error = (uint32_t(entry[54]) << 8) | entry[55];
    if (((uint32_t(entry[60]) << 8) | entry[61]) != ((umr_producer_ - 3) & 0xffffu)) ++umr_out_of_step;
    ++cq.consumer;
    cx5::write_be32(cq.buffer.cpu + cq.dbr_offset, cq.consumer & 0xffffff);
    publish_dma();
    if (kind != 0) {
        // An error leaves the queue pair in its error state: nothing more
        // can be written until the port starts again.
        ++umr_failures;
        umr_last_error = (uint32_t(kind) << 16) | error;
        paging_umr = false;
        return false;
    }
    return true;
}
// A fault the card reported, taken off the ring the interrupt filled. With
// nothing paged there is nothing to map, so each is answered as failed
// (PAGE_FAULT_RESUME with the error bit), which is what lets the queue pair
// go on to its error rather than wait for ever. On the side slot: this runs
// while another command may be in flight.
bool Hca::take_fault(uint8_t *fault) {
    const uint32_t taken = fault_taken_;
    if (taken == __atomic_load_n(&fault_made_, __ATOMIC_ACQUIRE)) return false;
    memcpy(fault, faults_[taken % fault_ring], 33);
    memcpy(page_fault_last, fault, 33);
    __atomic_store_n(&fault_taken_, taken + 1, __ATOMIC_RELEASE);
    return true;
}
bool Hca::resume_fault(const uint8_t *fault, bool failed) {
    const uint8_t subtype = fault[0];
    const uint8_t *data = fault + 1;
    const uint32_t last = cx5::read_be32(data + 24);
    const uint32_t kind = (last >> 24) & 7u;
    const uint32_t token = subtype == 0 ? cx5::read_be32(data + 12) & 0xffffffu : last & 0xffffffu;
    const uint32_t queue = subtype == 0 ? last & 0xffffffu : token;
    header(0x204);
    cx5::write_be32(input_ + 8, (failed ? 0x80000000u : 0) | (kind << 24) | queue);
    cx5::write_be32(input_ + 12, token);
    if (!call()) {
        ++page_fault_refusals;
        return false;
    }
    ++page_fault_resumes;
    if (!failed) ++page_faults_resolved;
    return true;
}
void Hca::service_faults() {
    while (paging_events && !faults_elsewhere && !transport.quarantined) {
        const uint32_t taken = fault_taken_;
        if (taken == __atomic_load_n(&fault_made_, __ATOMIC_ACQUIRE)) return;
        const uint8_t *fault = faults_[taken % fault_ring];
        const uint8_t subtype = fault[0];
        const uint8_t *data = fault + 1;
        memcpy(page_fault_last, fault, 33);
        // The transfer scheme's two kinds end in a word of kind and number:
        // for a work request the queue's number, with the token before it;
        // for a remote read or write the token.
        const uint32_t last = cx5::read_be32(data + 24);
        const uint32_t kind = (last >> 24) & 7u;
        const uint32_t token = subtype == 0 ? cx5::read_be32(data + 12) & 0xffffffu : last & 0xffffffu;
        const uint32_t queue = subtype == 0 ? last & 0xffffffu : token;
        uint8_t in[16] = {}, out[16] = {};
        cx5::write_be32(in, 0x204u << 16);
        cx5::write_be32(in + 8, 0x80000000u | (kind << 24) | queue);
        cx5::write_be32(in + 12, token);
        if (transport.execute_side(in, 16, out, 16))
            ++page_fault_resumes;
        else
            ++page_fault_refusals;
        __atomic_store_n(&fault_taken_, taken + 1, __ATOMIC_RELEASE);
    }
}
// Read the atomic capabilities and choose the mode queue pairs are given:
// the extended operations at the largest size offered (eight bytes at
// least) where the device has them, else the plain compare-and-swap and
// fetch-and-add where it offers both, else none.
void Hca::configure_atomics(bool offered) {
    atomics = false;
    atomic_mode = atomic_mode_dc = 0;
    if (!offered || !simple(0x100, (3u << 1) | 1u, 4112)) return;
    const auto *caps = output_ + 16;
    if (cx5::get_bits(caps, 4096, 0x46, 1) == 1) {
        header(0x109, 3u << 1);
        cx5::set_bits(input_ + 16, 4096, 0x40, 2, 1);
        if (!call(4112) || !simple(0x100, (3u << 1) | 1u, 4112)) return;
    }
    const auto order = unsigned(cx5::get_bits(caps, 4096, 0x40, 2));
    const auto operations = unsigned(cx5::get_bits(caps, 4096, 0x90, 16));
    const auto size_qp = unsigned(cx5::get_bits(caps, 4096, 0xb0, 16)),
               size_dc = unsigned(cx5::get_bits(caps, 4096, 0xd0, 16));
    const auto mode = [operations](unsigned sizes) -> uint8_t {
        unsigned chosen = 0;
        if (operations & (4u | 8u)) { // the extended forms: the largest size, eight bytes at least
            unsigned mask = sizes & 0x1ffu, log = 0;
            while (mask >> (log + 1))
                ++log;
            if (mask) chosen = log > 3 ? log : 3;
        }
        if (!chosen && (operations & 3u) == 3u) chosen = 1;
        return uint8_t(chosen);
    };
    atomic_mode = mode(size_qp);
    atomic_mode_dc = mode(size_dc);
    atomics = (operations & 3u) == 3u && (size_qp & 8u) && order && atomic_mode;
    if (!atomics) atomic_mode = atomic_mode_dc = 0;
}
bool Hca::alloc_uar(HardwareObject &uar, bool kernel_use) {
    if ((!user_queues && !kernel_use) || uar.live) return false;
    header(0x802);
    if (!create(uar, 16)) return false;
    if (uar.id == 0) { // Aliases control MMIO; never expose it.
        destroy(uar, 0x803);
        return false;
    }
    return true;
}
bool Hca::dealloc_uar(HardwareObject &uar) {
    return destroy(uar, 0x803);
}
bool Hca::stop() {
    if (!umr_stop()) return false;
    ethernet_pools_trim();
    uint32_t owned = uint32_t(uar_.live) + uint32_t(eq_.live) + uint32_t(eth_uar_.live) + uint32_t(eth_uar2_.live) +
                     uint32_t(comp_eq_.live) + uint32_t(user_eq_.live);
    for (const auto &held : skipped_uars_)
        owned += uint32_t(held.live);
    if (transport.resources > owned) return false;
    transport.set_service(nullptr, nullptr);
    completion_events = false;
    async_events = false;
    port_events = false;
    __atomic_store_n(&user_events_, false, __ATOMIC_RELEASE);
    if (!destroy(user_eq_, 0x302)) return false;
    if (!destroy(comp_eq_, 0x302)) return false;
    if (!destroy(eq_, 0x302) || !destroy(uar_, 0x803)) return false;
    if (eth_uar2_.live && !destroy(eth_uar2_, 0x803)) return false;
    eth_uar2_mapped_ = false;
    if (eth_uar_.live && !destroy(eth_uar_, 0x803)) return false;
    for (auto &held : skipped_uars_)
        if (!destroy(held, 0x803)) return false;
    if (!transport.detached()) {
        if (transport.quarantined) return false;
        if (transport.initialized && !simple(0x103)) return false;
        if (!reclaim(initial_) || !reclaim(boot_)) return false;
        for (auto *node = runtime_pools_; node; node = node->next)
            if (!reclaim(node->pool)) return false;
        if (transport.enabled && !simple(0x105)) return false;
    }
    while (runtime_pools_) {
        auto *node = runtime_pools_;
        if (node->pool.buffer.release()) return false;
        runtime_pools_ = node->next;
        delete node;
    }
    if (comp_eq_buffer_.memory && (transport.quarantined && !transport.detached())) return false;
    if (comp_eq_buffer_.memory && comp_eq_buffer_.release()) return false;
    if (user_eq_buffer_.memory && (transport.quarantined && !transport.detached())) return false;
    if (user_eq_buffer_.memory && user_eq_buffer_.release()) return false;
    if (eq_buffer_.release() || initial_.buffer.release() || boot_.buffer.release()) return false;
    return transport.close() == kIOReturnSuccess;
}
bool Hca::configure_roce() {
    if (!simple(0x754, 0, 272)) return false;
    memcpy(permanent_mac, output_ + 262, 6);
    const bool virtual_function = cx5::pci_device_virtual(transport.device_id());
    if (virtual_function && !managed_scope::valid_mac(permanent_mac)) {
        // The host gave this virtual function no address. One made from
        // the system's identity and the function's place, the same at
        // every start.
        uint8_t seed[80]{};
        cx5::derived_mac(seed, transport.system_seed(seed, sizeof(seed)), permanent_mac);
    }
    if (!set_address(permanent_mac)) return false;
    header(0x755);
    cx5::write_be32(input_ + 12, 2);
    input_[259] = 1;
    if (!call(512)) return false;
    if (!source_gid(true)) return false;
    header(0x805);
    cx5::write_be32(input_ + 8, 0x5006);
    input_[17] = 1;
    input_[18] = 1;
    input_[20] = 0x80;
    // The port's administrative state is the physical function's to set.
    // A virtual function asks as Linux does, and as Linux does goes on
    // whatever the card answers.
    if (!call(32, 32) && !virtual_function) return false;
    if (!configure_ethernet_mtu(1500)) return false;
    // A virtual function's address reaches the host's switch through its
    // vport's list of addresses; a physical function needs no telling.
    if (virtual_function) (void)vport_address_list(mac);
    // What the port's own queues send is not to come back to them (see
    // ethernet_tir_no_own_frames): MODIFY_NIC_VPORT_CONTEXT, field_select
    // disable_mc_local_lb and disable_uc_local_lb, both set. A card that
    // does not offer it refuses; the receive path drops such frames anyway.
    header(0x755);
    cx5::write_be32(input_ + 12, (1u << 10) | (1u << 11));
    input_[259] = 0x06;
    local_loopback_off = call(512);
    return transport.ready() && !transport.quarantined;
}
bool Hca::query_mtu(MtuState &state) {
    header(0x805, 1);
    cx5::write_be32(input_ + 8, 0x5003);
    input_[17] = 1;
    if (!call(32, 32)) return false;
    state.maximum = uint16_t(cx5::get_bits(output_ + 16, 16, 0x20, 16));
    state.admin = uint16_t(cx5::get_bits(output_ + 16, 16, 0x40, 16));
    state.oper = uint16_t(cx5::get_bits(output_ + 16, 16, 0x60, 16));
    if (!simple(0x754, 0, 272)) return false;
    state.vport = uint16_t(cx5::get_bits(output_ + 16, 256, 0x130, 16));
    return state.maximum >= 1522 && state.admin >= 1280 && state.admin <= state.maximum;
}
bool Hca::write_port_mtu(uint16_t bytes) {
    header(0x805);
    cx5::write_be32(input_ + 8, 0x5003);
    input_[17] = 1;
    cx5::set_bits(input_ + 16, 16, 0x40, 16, bytes);
    return call(32, 32);
}
bool Hca::write_vport_mtu(uint16_t bytes) {
    header(0x755);
    cx5::write_be32(input_ + 12, 1u << 6);
    cx5::set_bits(input_ + 256, 256, 0x130, 16, bytes);
    return call(512);
}
bool Hca::read_mtu_raw(MtuState &state) {
    state = {};
    if (!transport.ready() || !transport.initialized || transport.quarantined) return false;
    header(0x805, 1);
    cx5::write_be32(input_ + 8, 0x5003);
    input_[17] = 1;
    if (!call(32, 32)) return false;
    state.maximum = uint16_t(cx5::get_bits(output_ + 16, 16, 0x20, 16));
    state.admin = uint16_t(cx5::get_bits(output_ + 16, 16, 0x40, 16));
    state.oper = uint16_t(cx5::get_bits(output_ + 16, 16, 0x60, 16));
    if (!transport.ready() || !transport.initialized || transport.quarantined) return false;
    if (!simple(0x754, 0, 272)) return false;
    state.vport = uint16_t(cx5::get_bits(output_ + 16, 256, 0x130, 16));
    return true;
}
bool Hca::read_mtu(MtuReadback &state) {
    MtuState raw{};
    if (!read_mtu_raw(raw)) return false;
    state.maximum = raw.maximum;
    state.admin = raw.admin;
    state.oper = raw.oper;
    state.vport = raw.vport;
    // A virtual function has no say over the port's own frame size, which
    // stays its host's: what it sets, and what a change is judged by, is
    // its port in the card's switch.
    // And the most it may have is what the port runs at, as at its start.
    if (cx5::pci_device_virtual(transport.device_id())) {
        state.admin = raw.vport;
        state.maximum = raw.oper;
    }
    return true;
}
bool Hca::write_mtu_admin(uint16_t frame_bytes) {
    if (!transport.ready() || !transport.initialized || transport.quarantined) return false;
    // Refused or ignored on a virtual function; see read_mtu.
    return write_port_mtu(frame_bytes) || cx5::pci_device_virtual(transport.device_id());
}
bool Hca::write_mtu_vport(uint16_t frame_bytes) {
    if (!transport.ready() || !transport.initialized || transport.quarantined) return false;
    return write_vport_mtu(frame_bytes);
}
bool Hca::commit_mtu(uint16_t bytes, const MtuReadback &state) {
    if (bytes < 1280 || bytes > 9000 || state.maximum < 1522 || state.maximum > 65535) return false;
    const uint32_t frame = uint32_t(bytes) + 22;
    if (frame > state.maximum || state.admin != frame || state.vport != frame || state.oper < frame ||
        state.oper > state.maximum)
        return false;
    ethernet_mtu = bytes;
    max_ethernet_mtu = uint16_t(state.maximum - 22);
    frame_admin_mtu = state.admin;
    frame_oper_mtu = state.oper;
    vport_frame_mtu = state.vport;
    return true;
}
bool Hca::acquire_scope_observation(const managed_scope::ScopeAcquisitionInput &input,
                                    managed_scope::ScopeAcquisitionOutput &output) {
    using namespace managed_scope;
    output = ScopeAcquisitionOutput{};
    ScopeDiagnostic local{};
    auto &diagnostic = input.diagnostic ? *input.diagnostic : local;
    diagnostic = {};
    auto *report = input.report;
    if (report) *report = {};
    if (!acquisition_context_valid(input)) return false;
    // One function held with no sibling of this driver's: what is compared
    // with a second function, or with the registry's numbering of the card,
    // is not required (managed_scope_single.hpp says what and why).
    const bool alone = single_function(input.board);
    auto transport_ready = [&]() -> bool {
        return (!input.admitted || (input.guard && input.admitted(input.guard))) && transport.ready() &&
               transport.initialized && !transport.quarantined && !transport.detached();
    };
    if (!transport_ready()) return false;
    if (transport.vendor_id() != input.location.vendor_id || transport.device_id() != input.location.device_id)
        return false;
    if (!valid_mac(permanent_mac)) return false;
    if (cx5::pci_device_virtual(transport.device_id())) {
        // A virtual function: its own port's context in the card's switch
        // is read, for the frame size a change is checked against, and
        // nothing else. The registers a physical function is examined by
        // are its host's (the function's own masks of them read empty).
        header(0x0754u, 0u);
        const bool asked = call(16u, 272u);
        diagnostic = {0x0754u, 0u, uint8_t(transport.last.firmware_status), ScopeError::none, transport.last.syndrome};
        if (!asked || !transport_ready()) {
            diagnostic.error = ScopeError::command_failed;
            return false;
        }
        ScopeAcquisitionOutput staged{};
        staged.complete = true;
        staged.current = true;
        staged.owner = input.owner;
        staged.epoch = input.epoch;
        staged.round = input.round;
        staged.location = input.location;
        staged.sharing = input.sharing;
        staged.board = input.board;
        staged.observation.complete = true;
        staged.observation.epoch = input.epoch;
        staged.observation.board = input.board;
        staged.observation.location = input.location;
        staged.observation.pci = input.sharing;
        staged.observation.vport.mtu = uint16_t(cx5::get_bits(output_ + 16, 256, 0x130, 16));
        memcpy(staged.observation.vport.permanent_mac, permanent_mac, 6);
        if (report) {
            report->vport_mtu = staged.observation.vport.mtu;
            report->finished = true;
        }
        output = staged;
        diagnostic = {};
        return true;
    }
    // Build the raw decoder input from the actual command result metadata.
    // transport.execute already enforces its exact reply length through
    // transport_error; opcode, completion, delivery, firmware status and the
    // naked reply status byte are all consumed here/decoder validation.
    auto result_for = [&](uint16_t opcode, uint16_t op_mod, uint16_t request_bytes, uint16_t reply_bytes,
                          uint16_t reg) -> RawCommandResult {
        RawCommandResult r{};
        r.opcode = opcode;
        r.op_mod = op_mod;
        r.request_bytes = request_bytes;
        r.reply_bytes = reply_bytes;
        r.access_register = reg;
        r.request = input_;
        r.reply = output_;
        r.firmware_status = transport.last.firmware_status;
        diagnostic = {opcode, reg, uint8_t(r.firmware_status), ScopeError::none, transport.last.syndrome};
        if (transport.last.completed == 1u && transport.last.opcode == opcode && transport.last.transport_error == 0u &&
            transport.last.delivery_status == 0u && transport.last.firmware_status == 0u)
            r.state = CommandState::success;
        else if (transport.last.firmware_status != 0u)
            r.state = CommandState::firmware_failed;
        else
            r.state = CommandState::transport_failed;
        if (r.state != CommandState::success) diagnostic.error = ScopeError::command_failed;
        return r;
    };
    if (!transport_ready()) return false;
    header(0x0100u, 1u);
    bool called = call(16u, 4112u);
    const RawCommandResult caps_raw = result_for(0x0100u, 1u, 16u, 4112u, 0u);
    const ScopeResult<CapsEvidence> caps = decode_caps(caps_raw, alone);
    diagnostic.error = caps.error;
    if (!called || !transport_ready() || !caps.ok) return false;
    uint32_t mcam_bit = 0u, pcam_bit = 0u;
    if (!read_payload_bits(caps_raw, 16u, 0x1a9u, 1u, mcam_bit) ||
        !read_payload_bits(caps_raw, 16u, 0x1aau, 1u, pcam_bit))
        return false;
    // The port mapping requires both mask registers and PMLP/PMTU;
    // an advertised mask is mandatory evidence, never assumed from absence.
    if (mcam_bit == 0u || pcam_bit == 0u) {
        diagnostic.error = ScopeError::mask_invalid;
        return false;
    }

    if (!transport_ready()) return false;
    header(0x0754u, 0u);
    called = call(16u, 272u);
    const RawCommandResult vport_raw = result_for(0x0754u, 0u, 16u, 272u, 0u);
    const ScopeResult<VportEvidence> vport = decode_vport(vport_raw, permanent_mac);
    diagnostic.error = vport.error;
    if (!called || !transport_ready() || !vport.ok) return false;
    if (report) {
        report->native_port = caps.value.native_port_num;
        report->vhca = caps.value.vhca_id;
        report->vport_mtu = vport.value.mtu;
    }

    if (!transport_ready()) return false;
    header(0x0842u, 0u);
    called = call(16u, 16u);
    const RawCommandResult lag_raw = result_for(0x0842u, 0u, 16u, 16u, 0u);
    ScopeResult<LagEvidence> lag = decode_lag(lag_raw);
    // An aggregate somebody else made means the port is not this
    // function's alone, and an MTU change is refused. One this driver made
    // for a bond is known: each function still writes its own port's MTU,
    // as a bond asks of each member. Refused, a bond stayed at the MTU it
    // was made with (seen 2026-12-24: "Operation not supported").
    if (!lag.ok && lag.error == ScopeError::lag_active && __atomic_load_n(&lag_expected, __ATOMIC_ACQUIRE))
        lag = {true, LagEvidence{0u}, ScopeError::none};
    diagnostic.error = lag.error;
    if (!called || !transport_ready() || !lag.ok) return false;

    if (!transport_ready()) return false;
    header(0x0805u, 1u);
    cx5::write_be32(input_ + 8, 0x907fu);
    called = call(88u, 88u);
    const RawCommandResult mcam_raw = result_for(0x0805u, 1u, 88u, 88u, 0x907fu);
    McamEvidence mcam{};
    if (!called || !transport_ready()) return false;
    if (!decode_mcam_group0(mcam_raw, mcam)) {
        diagnostic.error = ScopeError::mask_invalid;
        return false;
    }

    if (!transport_ready()) return false;
    header(0x0805u, 1u);
    cx5::write_be32(input_ + 8, 0x507fu);
    called = call(96u, 96u);
    const RawCommandResult pcam_raw = result_for(0x0805u, 1u, 96u, 96u, 0x507fu);
    PcamEvidence pcam{};
    if (!called || !transport_ready()) return false;
    if (!decode_pcam_group0(pcam_raw, pcam)) {
        diagnostic.error = ScopeError::mask_invalid;
        return false;
    }
    // Only the initial read-only inspection supplies a report. With valid
    // masks, finish independent advertised reads after a semantic refusal,
    // without repeating a command or allowing a later success to clear it.
    // Refreshes, command failures and revocation always stop immediately.
    if (report) report->host_id_supported = mcam.host_id_supported;
    ScopeDiagnostic first{};
    auto checked = [&](ScopeReport::Index index, ScopeError error) {
        const bool live = called && transport_ready();
        diagnostic.error = live ? error : ScopeError::command_failed;
        if (report) report->reads[index] = diagnostic;
        if (!live) return false;
        if (error == ScopeError::none) return true;
        if (first.error == ScopeError::none) first = diagnostic;
        return report != nullptr;
    };

    if (!transport_ready()) return false;
    header(0x0805u, 1u);
    cx5::write_be32(input_ + 8, 0x5002u);
    input_[17] = 1u;
    called = call(80u, 80u);
    const RawCommandResult pmlp_raw = result_for(0x0805u, 1u, 80u, 80u, 0x5002u);
    const ScopeResult<PmlpEvidence> pmlp = decode_pmlp(pmlp_raw, input.board);
    if (report && called && pmlp_raw.state == CommandState::success) {
        report->width = output_[19];
        report->separate_rx = (output_[16] & 0x80u) != 0;
        for (unsigned i = 0; i < 4 && i < report->width; ++i) {
            const auto *lane = output_ + 20 + 4 * i;
            report->module[i] = lane[3];
            report->tx[i] = lane[1] & 15u;
            report->rx[i] = report->separate_rx ? lane[0] & 15u : report->tx[i];
        }
    }
    if (!checked(ScopeReport::pmlp, pmlp.error)) return false;

    // Optional registers are queried only when the authoritative group-0
    // masks advertise them. Each successful decoder marks advertised+observed;
    // an advertised read failure or contradiction clears output and refuses.
    MmhiEvidence mmhi{};
    if (mcam.mmhi) {
        if (!transport_ready()) return false;
        header(0x0805u, 1u);
        cx5::write_be32(input_ + 8, 0x904au);
        called = call(144u, 144u);
        const RawCommandResult raw = result_for(0x0805u, 1u, 144u, 144u, 0x904au);
        if (!checked(ScopeReport::mmhi, decode_mmhi(raw, mmhi, report) ? ScopeError::none : ScopeError::mmhi_invalid))
            return false;
    }

    MpirEvidence mpir{};
    if (mcam.mpir) {
        if (!transport_ready()) return false;
        header(0x0805u, 1u);
        cx5::write_be32(input_ + 8, 0x9059u);
        input_[24] = 1u;
        called = call(32u, 32u);
        const RawCommandResult raw = result_for(0x0805u, 1u, 32u, 32u, 0x9059u);
        auto error = ScopeError::none;
        if (!decode_mpir(raw, mcam.lp_msb_supported, mcam.host_id_supported, mpir, report))
            error = ScopeError::mpir_invalid;
        else if (!alone && !mpir_matches(mpir, input.location))
            error = ScopeError::bdf_mismatch;
        else if (mmhi.observed && mcam.host_id_supported && mpir.host_index != mmhi.host_number)
            error = ScopeError::host_unverified;
        if (!checked(ScopeReport::mpir, error)) return false;
    }

    MpeinEvidence mpein{};
    if (mcam.mpein) {
        if (!transport_ready()) return false;
        header(0x0805u, 1u);
        cx5::write_be32(input_ + 8, 0x9050u);
        called = call(64u, 64u);
        const RawCommandResult raw = result_for(0x0805u, 1u, 64u, 64u, 0x9050u);
        const uint16_t expected_bdf0 =
            uint16_t((uint16_t(input.location.bus) << 8) | (uint16_t(input.location.device) << 3));
        auto error = ScopeError::none;
        if (!decode_mpein(raw, mpein, report, alone))
            error = ScopeError::mpein_invalid;
        else if (!alone && mpein.bdf0 != expected_bdf0)
            error = ScopeError::bdf_mismatch;
        if (!checked(ScopeReport::mpein, error)) return false;
    }

    PpcrEvidence ppcr{};
    if (pcam.ppcr) {
        if (!transport_ready()) return false;
        header(0x0805u, 1u);
        cx5::write_be32(input_ + 8, 0x504cu);
        input_[17] = 1u;
        called = call(32u, 32u);
        const RawCommandResult raw = result_for(0x0805u, 1u, 32u, 32u, 0x504cu);
        if (!checked(ScopeReport::ppcr,
                     decode_ppcr(raw, ppcr, report, alone) ? ScopeError::none : ScopeError::ppcr_invalid))
            return false;
    }
    if (report) report->finished = true;
    if (first.error != ScopeError::none) {
        diagnostic = first;
        return false;
    }

    ScopeObservation observation{};
    observation.complete = true;
    observation.epoch = input.epoch;
    observation.board = input.board;
    observation.caps = caps.value;
    observation.vport = vport.value;
    observation.lag = lag.value;
    observation.pmlp = pmlp.value;
    observation.location = input.location;
    observation.pci = input.sharing;
    diagnostic.error = validate_observation(observation);
    if (diagnostic.error != ScopeError::none) return false;

    // Build the complete aggregate privately and publish it only after the
    // full consistency validator accepts it. Output was cleared on entry and
    // is never touched on any failure path.
    ScopeAcquisitionOutput staged{};
    staged.complete = true;
    staged.current = true;
    staged.owner = input.owner;
    staged.epoch = input.epoch;
    staged.round = input.round;
    staged.location = input.location;
    staged.sharing = input.sharing;
    staged.board = input.board;
    staged.observation = observation;
    staged.caps_mcam_advertised = mcam_bit != 0u;
    staged.caps_pcam_advertised = pcam_bit != 0u;
    staged.mcam = mcam;
    staged.pcam = pcam;
    staged.mmhi = mmhi;
    staged.mpir = mpir;
    staged.mpein = mpein;
    staged.ppcr = ppcr;
    if (!acquisition_output_consistent(staged)) return false;
    output = staged;
    diagnostic = {};
    return true;
}
bool Hca::configure_ethernet_mtu(uint16_t bytes) {
    if (!transport.ready() || !transport.initialized || transport.quarantined || !mtu_qps_idle() || bytes < 1280 ||
        bytes > 9000)
        return false;
    MtuState before{}, after{};
    if (!query_mtu(before)) return false;
    const uint16_t frame = uint16_t(bytes + 22);
    if (frame > before.maximum) return false;
    // The port's own size is the physical function's to set. A virtual
    // function asks as Linux does, and what it is held to is its vport's
    // size and that the port, as its host has it, carries the frame; the
    // largest it can then use is what the port carries now.
    const bool virtual_function = cx5::pci_device_virtual(transport.device_id());
    if ((write_port_mtu(frame) || virtual_function) && write_vport_mtu(frame) && query_mtu(after) &&
        (virtual_function || after.admin == frame) && after.oper >= frame && after.vport == frame) {
        ethernet_mtu = bytes;
        max_ethernet_mtu = uint16_t((virtual_function ? after.oper : after.maximum) - 22);
        frame_admin_mtu = virtual_function ? after.vport : after.admin;
        frame_oper_mtu = after.oper;
        vport_frame_mtu = after.vport;
        return true;
    }
    // Restore both settings independently while the transport is usable.
    // No command is issued after a command has quarantined the transport.
    MtuState restored{};
    bool port_ok = false, vport_ok = false, read_ok = false;
    if (!transport.quarantined && transport.ready() && transport.initialized) port_ok = write_port_mtu(before.admin);
    if (!transport.quarantined && transport.ready() && transport.initialized) vport_ok = write_vport_mtu(before.vport);
    if (!transport.quarantined && transport.ready() && transport.initialized) read_ok = read_mtu_raw(restored);
    const bool restored_ok =
        port_ok && vport_ok && read_ok && restored.admin == before.admin && restored.vport == before.vport;
    if (!restored_ok && !transport.quarantined) transport.quarantined = true;
    return false;
}
bool Hca::set_address(const uint8_t next[6]) {
    bool valid = false;
    for (unsigned i = 0; next && i < 6; ++i)
        valid |= next[i] != 0;
    if (!valid || (next[0] & 1)) return false;
    // The receive path compares frames with `mac` without a lock; a frame
    // read against a half-written address is dropped as foreign, in the
    // same moment the rules for it are being replaced.
    memcpy(mac, next, 6);
    memset(gid, 0, sizeof gid);
    gid[0] = 0xfe;
    gid[1] = 0x80;
    gid[8] = mac[0] ^ 2;
    gid[9] = mac[1];
    gid[10] = mac[2];
    gid[11] = 0xff;
    gid[12] = 0xfe;
    memcpy(gid + 13, mac + 3, 3);
    return true;
}
bool Hca::vport_address_list(const uint8_t address[6]) {
    if (!address || !transport.ready() || !transport.initialized || transport.quarantined) return false;
    // MODIFY_NIC_VPORT_CONTEXT, field_select addresses_list: one unicast
    // address (allowed_list_type 0), in the first entry after the context.
    header(0x755);
    cx5::write_be32(input_ + 12, 1u << 2);
    cx5::set_bits(input_ + 256, 264, 0x790, 16, 1);
    memcpy(input_ + 256 + 256 + 2, address, 6);
    return call(520);
}
bool Hca::lag_create(unsigned affinity_1, unsigned affinity_2) {
    if (!transport.ready() || !transport.initialized || transport.quarantined) return false;
    const size_t bytes = cx5::encode_create_lag(input_, sizeof(input_), affinity_1, affinity_2);
    if (!bytes || !call(bytes)) return false;
    // CREATE_VPORT_LAG, as Linux issues it for the pair's RDMA device: what
    // arrives on the second port for RDMA is this function's too. Without
    // it the card dropped every RoCE frame that came in on port 2 (seen
    // 2026-12-24). The aggregate stands without it; what firmware said is kept.
    lag_vport = simple(0x844);
    lag_vport_status = lag_vport ? 0 : transport.last.firmware_status;
    lag_vport_syndrome = lag_vport ? 0 : transport.last.syndrome;
    lag_demux_status = 0;
    lag_demux_syndrome = 0;
    if (lag_vport) {
        size_t made = cx5::encode_create_lag_demux_table(input_, sizeof(input_), receive_root_id, demux_level());
        bool ok = made && create(lag_demux, made);
        if (ok && over_first()) // the table ahead, or the claim's, stays first
            ok = demux_level() && (ahead_first() ? ahead_miss_point(lag_demux.id) : claim_lacp(true));
        else if (ok) {
            made = cx5::encode_set_flow_table_root(input_, sizeof(input_), lag_demux.id);
            ok = made && call(made);
        }
        if (!ok) {
            lag_demux_status = transport.last.firmware_status ? transport.last.firmware_status : 0xff;
            lag_demux_syndrome = transport.last.syndrome;
            (void)lag_demux_end();
            (void)simple(0x845);
            lag_vport = false;
        }
    }
    return true;
}
// The first table is the port's own again, then the demux table goes.
bool Hca::lag_demux_end() {
    if (!lag_demux.live) return true;
    if (transport.detached()) {
        lag_demux = {};
        --transport.resources;
        return true;
    }
    // Nothing may still send to it: the table ahead sends to the port's own again.
    if (ahead_st && ahead_st->ahead_miss && ahead_miss_dest == lag_demux.id && receive_root_live &&
        !ahead_miss_point(receive_root_id))
        return false;
    if (claim_st && claim_st->claim_lacp_entry && !claim_lacp(false)) return false;
    if (receive_root_live && !over_first()) {
        const size_t bytes = cx5::encode_set_flow_table_root(input_, sizeof(input_), receive_root_id);
        if (!bytes || !call(bytes)) return false;
    }
    const size_t bytes = cx5::encode_destroy_flow_table(input_, sizeof(input_), lag_demux.id);
    if (!bytes || !call(bytes)) return false;
    lag_demux = {};
    --transport.resources;
    return true;
}
// The entry onward of the table ahead, to `table_id`: taken out and put in
// again, so what no rule takes is dropped for that moment.
bool Hca::ahead_miss_point(uint32_t table_id) {
    EthernetSteering *const st = ahead_st;
    if (!st || !st->ahead_table.live || !st->ahead_miss_group.live) return false;
    if (st->ahead_miss && ahead_miss_dest == table_id) return true;
    if (st->ahead_miss) {
        const size_t bytes =
            cx5::encode_delete_flow_entry(input_, sizeof(input_), st->ahead_table.id, cx5::ethernet_ahead_miss_entry);
        if (!bytes || !call(bytes)) return false;
        st->ahead_miss = false;
    }
    const size_t bytes = cx5::encode_set_flow_entry_any(input_, sizeof(input_), st->ahead_table.id,
                                                        st->ahead_miss_group.id, cx5::ethernet_ahead_miss_entry, 0);
    if (!bytes || !cx5::flow_entry_to_table(input_, bytes, table_id) || !call(bytes)) return false;
    st->ahead_miss = true;
    ahead_miss_dest = table_id;
    ++ahead_repoints;
    return true;
}
// The claim's entry for the aggregate's own frames (slow protocols, to
// their group address): on to the demux table, so each port's reach its
// own function and the system keeps the bond.
bool Hca::claim_lacp(bool on) {
    EthernetSteering *const st = claim_st;
    if (!st || !st->claim_table.live) return false;
    if (!on) {
        if (!st->claim_lacp_entry) return true;
        const size_t bytes = cx5::encode_delete_flow_entry(input_, sizeof(input_), st->claim_table.id, 0);
        if (!bytes || !call(bytes)) return false;
        st->claim_lacp_entry = false;
        return true;
    }
    if (st->claim_lacp_entry || st->claim_lacp_user) return true;
    if (!lag_demux.live) return false;
    if (!st->claim_lacp_group.live) {
        const size_t bytes = cx5::encode_create_mac_group(input_, sizeof(input_), st->claim_table.id, 0, 0);
        if (!bytes || !create(st->claim_lacp_group, bytes)) return false;
    }
    static const uint8_t slow[6] = {0x01, 0x80, 0xc2, 0x00, 0x00, 0x02};
    const size_t bytes = cx5::encode_set_flow_entry(input_, sizeof(input_), st->claim_table.id, st->claim_lacp_group.id,
                                                    0, slow, cx5::ethernet_slow_ethertype, 0);
    if (!bytes || !cx5::flow_entry_to_table(input_, bytes, lag_demux.id) || !call(bytes)) return false;
    st->claim_lacp_entry = true;
    ++claim_lacp_sets;
    return true;
}
bool Hca::receive_root(uint32_t table_id, bool name) {
    if (lag_demux_again && lag_vport && !lag_demux.live) {
        // The demux table again, now that there is a table to name.
        lag_demux_again = false;
        size_t made = cx5::encode_create_lag_demux_table(input_, sizeof(input_), table_id, demux_level());
        bool ok = made && create(lag_demux, made);
        if (ok) {
            made = cx5::encode_set_flow_table_root(input_, sizeof(input_), lag_demux.id);
            ok = made && call(made);
        }
        if (ok) {
            ++lag_demux_remade;
            receive_root_id = table_id;
            receive_root_live = true;
            return true;
        }
        lag_demux_status = transport.last.firmware_status ? transport.last.firmware_status : 0xff;
        lag_demux_syndrome = transport.last.syndrome;
        receive_root_id = 0;
        receive_root_live = false;
        (void)lag_demux_end();
        (void)simple(0x845);
        lag_vport = false;
        name = true; // the port's table by itself, named
    }
    if (lag_demux.live) {
        const size_t bytes = cx5::encode_modify_lag_demux_table(input_, sizeof(input_), lag_demux.id, table_id);
        if (!bytes || !call(bytes)) return false;
    } else if (name) {
        const size_t bytes = cx5::encode_set_flow_table_root(input_, sizeof(input_), table_id);
        if (!bytes || !call(bytes)) return false;
    }
    receive_root_id = table_id;
    receive_root_live = true;
    return true;
}
// The first table goes (an MTU change makes the port's tables again): the
// demux table that names it goes first, and comes back with the next one.
// Naming no table in its place was the first form; on hardware an MTU
// change under a bond then failed at the retirement (2026-12-24), which
// command is not known.
void Hca::receive_root_gone(uint32_t table_id) {
    if (!receive_root_live || receive_root_id != table_id) return;
    receive_root_id = 0;
    receive_root_live = false;
    if (!lag_demux.live) return;
    lag_demux_again = lag_demux_end() && !transport.detached();
}
bool Hca::lag_modify(unsigned affinity_1, unsigned affinity_2) {
    if (!transport.ready() || !transport.initialized || transport.quarantined) return false;
    const size_t bytes = cx5::encode_modify_lag(input_, sizeof(input_), affinity_1, affinity_2);
    return bytes && call(bytes);
}
// End the link aggregate and put the port's receive steering back. The
// second part works around a card that delivered nothing to this function
// after some bonds ended; the comment inside records what was seen.
bool Hca::lag_destroy() {
    if (transport.detached()) return true; // gone with the card
    if (!transport.ready() || !transport.initialized || transport.quarantined) return false;
    // DESTROY_VPORT_LAG first, as Linux; asked whether or not this life of
    // the driver made it, and a refusal is no obstacle.
    lag_demux_again = false;
    if (!lag_demux_end()) return false;
    (void)simple(0x845);
    lag_vport = false;
    const size_t bytes = cx5::encode_destroy_lag(input_, sizeof(input_));
    if (!bytes || !call(bytes)) return false;
    // After a bond during which the demux table's next table had been
    // changed (rules ahead, a whole-port claim) or the demux table made
    // again (an MTU change), this function received nothing once the bond
    // ended (seen twice, 2026-12-24); after a bond without either it
    // received. Naming the first table once more did not help. What did,
    // both times, was a process's rules ahead coming and going, which
    // names another table first and then this one again. So that is done
    // here with a table of no entries: first for a moment, then the
    // port's own again, then gone. Why firmware needs it is not known.
    lag_root_at_destroy = receive_root_id;
    lag_root_again = 0;
    if (receive_root_live) {
        HardwareObject other;
        size_t bytes = cx5::encode_create_flow_table(input_, sizeof(input_), 0, cx5::ethernet_ahead_table_level);
        bool moved = bytes && create(other, bytes);
        if (moved) {
            bytes = cx5::encode_set_flow_table_root(input_, sizeof(input_), other.id);
            moved = bytes && call(bytes);
        }
        bytes = cx5::encode_set_flow_table_root(input_, sizeof(input_), over_first() ? over_table() : receive_root_id);
        const bool back = bytes && call(bytes);
        if (other.live) {
            bytes = cx5::encode_destroy_flow_table(input_, sizeof(input_), other.id);
            if (bytes && call(bytes)) {
                other = {};
                --transport.resources;
            }
        }
        lag_root_again = !back ? 2 : moved ? 1 : 3;
    }
    return true;
}
bool Hca::lag_query(cx5::LagState &state, bool &active) {
    state = cx5::LagState();
    active = false;
    if (!transport.ready() || !transport.initialized || transport.quarantined) return false;
    const size_t bytes = cx5::encode_query_lag(input_, sizeof(input_));
    if (!bytes) return false;
    // Firmware that refuses the query has no aggregate to describe. One
    // that answers describes an aggregate when the state or a mapping is
    // set; what it answers in between has only been seen as all zero.
    if (!call(bytes, 16)) return transport.last.completed == 1 && transport.last.firmware_status != 0;
    if (!cx5::decode_query_lag(output_, 16, state)) return false;
    active = state.state || state.affinity_1 || state.affinity_2;
    return true;
}
bool Hca::source_gid(bool enable) {
    if (!transport.ready() || !transport.initialized) return false;
    header(0x761);
    input_[11] = 1;
    if (enable) {
        memcpy(input_ + 16, gid, 16);
        memcpy(input_ + 34, mac, 6);
        input_[42] = 1;
        input_[43] = 2;
    }
    return call(48);
}
bool Hca::source_gid_entry(unsigned index, const uint8_t address[16], bool enable) {
    if (!transport.ready() || !transport.initialized || !index || index > 0xff || (enable && !address)) return false;
    header(0x761);
    input_[8] = uint8_t(index >> 8);
    input_[9] = uint8_t(index);
    input_[11] = 1;
    if (enable) {
        static const uint8_t mapped[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
        if (!memcmp(address, mapped, 12)) {
            memcpy(input_ + 16 + 12, address + 12, 4); // roce_l3_type 0: IPv4
        } else {
            memcpy(input_ + 16, address, 16);
            input_[42] = 1; // roce_l3_type 1: IPv6
        }
        memcpy(input_ + 34, mac, 6);
        input_[43] = 2;
    }
    return call(48);
}
bool Hca::port_active(bool &active) {
    active = false;
    if (!transport.ready() || !transport.initialized) return false;
    header(0x805, 1);
    cx5::write_be32(input_ + 8, 0x5006);
    input_[17] = 1;
    // A virtual function's link is its vport's state, which its host
    // sets ("follow the wire" reads as an administrative state of 2, not
    // 1); the port's own register is the physical function's, and whatever
    // it answers a virtual function is not what decides.
    const bool virtual_function = cx5::pci_device_virtual(transport.device_id());
    const bool port_read = call(32, 32);
    if (!port_read && !virtual_function) return false;
    active = virtual_function || output_[19] == 1;
    if (!simple(0x750)) {
        active = false;
        return false;
    }
    // QUERY_VPORT_STATE packs admin_state and state into separate nibbles.
    // The known-good hardware readback is 0x11, not a scalar state of 2.
    active = active && (output_[15] & 0xf) == 1 && (virtual_function || (output_[15] >> 4) == 1);
    return true;
}
bool Hca::port_active(bool &active, bool &physical, bool &valid) {
    active = false;
    physical = false;
    valid = false;
    if (!transport.ready() || !transport.initialized) return false;
    header(0x805, 1);
    cx5::write_be32(input_ + 8, 0x5006);
    input_[17] = 1;
    const bool virtual_function = cx5::pci_device_virtual(transport.device_id());
    const bool port_read = call(32, 32);
    if (!port_read && !virtual_function) return false;
    physical = port_read && output_[19] == 1;
    if (!simple(0x750)) {
        physical = false;
        return false;
    }
    // As in the other reading: a virtual function's link is its vport's.
    if (virtual_function) physical = (output_[15] & 0xf) == 1;
    active = physical && (output_[15] & 0xf) == 1 && (virtual_function || (output_[15] >> 4) == 1);
    valid = true;
    return true;
}
// Command channel: take an entry of the card's packet-pacing rate table for
// the given rate, and answer its index. A rate of zero is refused: that is
// how an entry is cleared.
Hca::UserResult Hca::rate_add(const uint8_t context[rate_context_bytes], uint16_t &index) {
    index = 0;
    if (!context || !transport.ready() || !transport.initialized || transport.quarantined) return UserResult::failed;
    if (!rate_known_) {
        // The QoS capabilities, current values.
        if (simple(0x100, uint16_t((0xc << 1) | 1), 4112)) {
            rate_known_ = true;
            rate_table_ = (output_[16] & 0x80) ? uint16_t((output_[16 + 18] << 8) | output_[16 + 19]) : 0;
        } else if (transport.last.completed == 1 && transport.last.firmware_status)
            rate_known_ = true; // none
        else
            return UserResult::failed;
    }
    // A rate of zero is how an entry is cleared, not a limit.
    if (!rate_table_ || !cx5::read_be32(context)) return UserResult::refused;
    unsigned slot = 0;
    const unsigned entries = rate_table_ < rate_limit_entries ? rate_table_ : rate_limit_entries;
    while (slot < entries && rate_used_[slot])
        ++slot;
    if (slot == entries) return UserResult::full;
    uint8_t copy[rate_context_bytes];
    memcpy(copy, context, sizeof(copy));
    header(0x780);
    input_[2] = 0xff;
    input_[3] = 0xff; // the shared identity, as for the event queue
    input_[10] = uint8_t((slot + 1) >> 8);
    input_[11] = uint8_t(slot + 1);
    memcpy(input_ + 16, copy, sizeof(copy));
    if (!call(64, 16))
        return transport.last.completed == 1 && transport.last.firmware_status ? UserResult::firmware
                                                                               : UserResult::failed;
    rate_used_[slot] = true;
    index = uint16_t(slot + 1);
    return UserResult::ok;
}
bool Hca::rate_remove(uint16_t index) {
    if (!index || index > rate_limit_entries || !rate_used_[index - 1]) return true;
    if (!transport.detached()) {
        if (transport.quarantined || !transport.ready()) return false;
        header(0x780);
        input_[2] = 0xff;
        input_[3] = 0xff;
        input_[10] = uint8_t(index >> 8);
        input_[11] = uint8_t(index);
        if (!call(64, 16)) return false;
    }
    rate_used_[index - 1] = false;
    return true;
}
bool Hca::read_clock(uint64_t &ticks) {
    ticks = 0;
    if (!transport.ready() || !transport.initialized) return false;
    // internal_timer in the initialization segment: high word, low word.
    uint32_t high = transport.read32(0x1000);
    uint32_t low = transport.read32(0x1004);
    const uint32_t again = transport.read32(0x1000);
    if (again != high) {
        high = again;
        low = transport.read32(0x1004);
    } // the low word wrapped between the reads
    if (high == UINT32_MAX && low == UINT32_MAX) return false; // the device is gone
    ticks = (uint64_t(high) << 32) | low;
    return true;
}
bool Hca::set_port_pause(bool receive, bool transmit) {
    if (!transport.ready() || !transport.initialized || transport.quarantined) return false;
    // ACCESS_REG write of PFCC: 16-byte header and the 32-byte register.
    header(0x805, 0);
    cx5::write_be32(input_ + 8, 0x5007);
    input_[17] = 1;
    input_[16 + 8] = transmit ? 0x80 : 0; // pptx
    input_[16 + 12] = receive ? 0x80 : 0; // pprx
    return call(48, 48);
}
bool Hca::wake_modes(uint8_t &modes) {
    modes = 0;
    if (!transport.ready() || !transport.initialized || transport.quarantined) return false;
    header(0x831, 0);
    if (!call(16, 16)) return false;
    modes = output_[11];
    return true;
}
bool Hca::set_wake_modes(uint8_t modes) {
    if (!transport.ready() || !transport.initialized || transport.quarantined || (modes & ~wake_supported))
        return false;
    header(0x830, 0);
    input_[8] = 0x40; // the wake modes are given (the second bit; the first is for a reboot on LAN)
    input_[11] = modes;
    return call(16, 16);
}
bool Hca::read_congestion(uint8_t protocol, uint8_t settings[congestion_bytes]) {
    if (!transport.ready() || !transport.initialized || transport.quarantined || (protocol != 1 && protocol != 2))
        return false;
    // QUERY_CONG_PARAMS: the protocol in the low four bits of the third word.
    header(0x824, 0);
    input_[11] = protocol;
    if (!call(16, 16 + congestion_bytes)) return false;
    memcpy(settings, output_ + 16, congestion_bytes);
    return true;
}
bool Hca::set_congestion(uint8_t protocol, uint8_t select_bit, uint16_t offset, uint32_t value) {
    if (!transport.ready() || !transport.initialized || transport.quarantined || (protocol != 1 && protocol != 2) ||
        select_bit > 31 || (offset & 3) || offset > congestion_bytes - 4)
        return false;
    // MODIFY_CONG_PARAMS: the protocol, one bit that names the field, sixteen
    // reserved bytes, then the settings with that one field filled in.
    header(0x825, 0);
    input_[11] = protocol;
    cx5::write_be32(input_ + 12, uint32_t(1) << select_bit);
    cx5::write_be32(input_ + 32 + offset, value);
    return call(32 + congestion_bytes, 16);
}
bool Hca::read_port_counters(uint64_t counters[port_counter_count]) {
    for (unsigned i = 0; i < port_counter_count; ++i)
        counters[i] = 0;
    if (!transport.ready() || !transport.initialized) return false;
    if (cx5::pci_device_virtual(transport.device_id())) {
        // The port's own counters are the whole port's and not a virtual
        // function's to read. Its own port in the card's switch is, as
        // Linux reads it: QUERY_VPORT_COUNTER for itself. Put where the
        // port's frames and bytes are, with the frame check the port
        // counts and the switch does not.
        realmlx5_sriov_vport_counters own{};
        if (realmlx5_sriov_query_vport_counter(input_, sizeof(input_), 0) != 32 ||
            !call(32, REALMLX5_VPORT_COUNTER_REPLY_BYTES) || !transport.ready() || !transport.initialized ||
            !realmlx5_sriov_vport_counters_decode(output_, REALMLX5_VPORT_COUNTER_REPLY_BYTES, &own))
            return false;
        counters[0] = own.tx_packets;
        counters[1] = own.rx_packets;
        counters[4] = own.tx_bytes + 4 * own.tx_packets;
        counters[5] = own.rx_bytes + 4 * own.rx_packets;
        vport_rdma[0] = own.rdma_rx_packets;
        vport_rdma[1] = own.rdma_rx_bytes;
        vport_rdma[2] = own.rdma_tx_packets;
        vport_rdma[3] = own.rdma_tx_bytes;
        vport_counters_read = true;
        return true;
    }
    // ACCESS_REG read of PPCNT: 16-byte header and the 256-byte register.
    // Local port one, group 0, no clear.
    header(0x805, 1);
    cx5::write_be32(input_ + 8, 0x5008);
    input_[17] = 1;
    if (!call(272, 272) || !transport.ready() || !transport.initialized) return false;
    for (unsigned i = 0; i < port_counter_count; ++i)
        counters[i] = cx5::read_be64(output_ + 16 + 8 + 8 * i);
    return true;
}
bool Hca::read_port_discards(uint64_t counters[port_discard_count]) {
    for (unsigned i = 0; i < port_discard_count; ++i)
        counters[i] = 0;
    if (!transport.ready() || !transport.initialized) return false;
    // The same register, group 1.
    header(0x805, 1);
    cx5::write_be32(input_ + 8, 0x5008);
    input_[17] = 1;
    input_[19] = 1;
    if (!call(272, 272) || !transport.ready() || !transport.initialized) return false;
    for (unsigned i = 0; i < port_discard_count; ++i)
        counters[i] = cx5::read_be64(output_ + 16 + 8 + 8 * i);
    return true;
}
bool Hca::port_group_known(uint8_t group, uint8_t priority) {
    switch (group) {
    case 0x00:
    case 0x01:
    case 0x02:
    case 0x03:
    case 0x05:
    case 0x12:
    case 0x16: return priority == 0;
    case 0x10:
    case 0x11: return priority < 8;
    default: return false;
    }
}
bool Hca::read_port_group(uint8_t group, uint8_t priority, uint8_t out[port_group_bytes]) {
    memset(out, 0, port_group_bytes);
    if (!port_group_known(group, priority) || !transport.ready() || !transport.initialized) return false;
    // PPCNT again: local port one, the group, the priority or class, no clear.
    header(0x805, 1);
    cx5::write_be32(input_ + 8, 0x5008);
    input_[17] = 1;
    input_[19] = group;
    input_[23] = priority;
    if (!call(272, 272) || !transport.ready() || !transport.initialized) return false;
    memcpy(out, output_ + 16 + 8, port_group_bytes);
    return true;
}
// Whether a port command from the settings tool is one of those allowed:
// reads and writes of the listed port registers and the RoCE congestion
// commands, nothing else. `changes` says whether it writes.
bool Hca::port_admin_valid(const uint8_t *in, size_t in_bytes, size_t out_bytes, bool &changes) {
    changes = false;
    if (!in || in_bytes < 16 || in_bytes > port_admin_bytes || in_bytes % 4 || out_bytes < 16 ||
        out_bytes > port_admin_bytes || out_bytes % 4)
        return false;
    const unsigned opcode = unsigned(in[0]) << 8 | in[1], modifier = unsigned(in[6]) << 8 | in[7];
    if (in[2] || in[3] || in[4] || in[5]) return false; // no user context, nothing reserved
    if (opcode >= 0x822 && opcode <= 0x825) {           // RoCE congestion status and parameters
        changes = opcode == 0x823 || opcode == 0x825;
        return modifier == 0;
    }
    if (opcode != 0x805 || modifier > 1 || in_bytes < 20 || in[8] || in[9] || in[12] || in[13] || in[14] || in[15])
        return false;
    // The register, and whether it may be written.
    static constexpr struct {
        uint16_t id;
        bool write;
    } registers[] = {
        {0x5004, true},  // PTYS: speeds offered, autonegotiation
        {0x5023, true},  // PPLM: error correction
        {0x5007, true},  // PFCC: pause and priority flow control
        {0x5006, true},  // PAOS: administrative state
        {0x4005, true},  // QETCR: scheduling of the traffic classes
        {0x400a, true},  // QTCT: priority to traffic class
        {0x4011, true},  // QPTS: what a frame's priority is taken from
        {0x4013, true},  // QPDPM: DSCP to priority
        {0x501c, true},  // PBMC: receive buffers
        {0x500b, true},  // PPTB: priority to buffer
        {0x5031, false}, // PDDR: link diagnostics
        {0x507f, false}, // PCAM
        {0x4019, false}, // QCAM
        {0x907f, false}, // MCAM
        {0x900a, false}, // MTMP: temperature
        {0x9050, false}, // MPEIN: the PCIe link
        {0x9024, false}, // MNVDA: one item of the card's non-volatile configuration (read)
        {0x9030, false}, // MNVQC: whether the card has such an item
        {0x9034, false}, // MNVGC: what of that configuration can be read
    };
    const unsigned id = unsigned(in[10]) << 8 | in[11];
    for (const auto &r : registers)
        if (r.id == id) {
            changes = modifier == 0;
            // The port's registers name the port in their second byte: this one.
            return (!changes || r.write) && (id >= 0x9000 || in[17] <= 1);
        }
    return false;
}
bool Hca::port_admin(const uint8_t *in, size_t in_bytes, uint8_t *out, size_t out_bytes) {
    bool changes = false;
    if (!out || !port_admin_valid(in, in_bytes, out_bytes, changes)) return false;
    memset(out, 0, out_bytes);
    if (!transport.ready() || !transport.initialized || transport.quarantined) return false;
    memset(input_, 0, sizeof(input_));
    memcpy(input_, in, in_bytes);
    if (in[0] == 0x08 && in[1] == 0x05 && (unsigned(in[10]) << 8 | in[11]) < 0x9000) input_[17] = 1;
    const bool done = call(in_bytes, out_bytes);
    memcpy(out, output_, out_bytes);
    return done;
}
bool Hca::module_read_valid(uint8_t i2c, uint16_t offset, uint8_t length) {
    return (i2c == 0x50 || i2c == 0x51) && length && length <= module_read_limit && offset < 256 &&
           offset + length <= 256;
}
bool Hca::read_module(uint8_t i2c, uint8_t page, uint16_t offset, uint8_t length, uint8_t *out,
                      uint8_t &module_status) {
    module_status = 0;
    memset(out, 0, length <= module_read_limit ? length : 0);
    if (!module_read_valid(i2c, offset, length) || !transport.ready() || !transport.initialized) return false;
    // Which module the port's lanes go to: PMLP, local port one.
    header(0x805, 1);
    cx5::write_be32(input_ + 8, 0x5002);
    input_[17] = 1;
    if (!call(80, 80) || !transport.ready() || !transport.initialized) return false;
    const uint8_t module = output_[16 + 7];
    // MCIA: the module, the bus address, the page, where and how much.
    header(0x805, 1);
    cx5::write_be32(input_ + 8, 0x9014);
    input_[17] = module;
    input_[20] = i2c;
    input_[21] = page;
    input_[22] = uint8_t(offset >> 8);
    input_[23] = uint8_t(offset);
    input_[27] = length;
    if (!call(80, 80) || !transport.ready() || !transport.initialized) return false;
    module_status = output_[19];
    if (module_status) return true;
    memcpy(out, output_ + 32, length);
    return true;
}
bool Hca::set_port_speeds(uint32_t offer) {
    if (!transport.ready() || !transport.initialized || transport.quarantined) return false;
    header(0x805, 1);
    cx5::write_be32(input_ + 8, 0x5004);
    input_[17] = 1;
    input_[19] = 4;
    if (!call(80, 80)) return false;
    const uint32_t capable = cx5::read_be32(output_ + 16 + 0x0c);
    offer = offer ? offer & capable : capable;
    if (!offer) return false;
    header(0x805, 0);
    cx5::write_be32(input_ + 8, 0x5004);
    input_[17] = 1;
    input_[19] = 4;
    cx5::write_be32(input_ + 16 + 0x18, offer);
    if (!call(80, 80)) return false;
    // PAOS: administratively down, then up; the port negotiates afresh.
    static constexpr uint8_t states[2] = {2, 1};
    for (const uint8_t state : states) {
        header(0x805, 0);
        cx5::write_be32(input_ + 8, 0x5006);
        input_[17] = 1;
        input_[18] = state;
        input_[20] = 0x80;
        if (!call(32, 32)) return false;
    }
    return true;
}
// The port's link as the card reports it: speed and protocol (PTYS), what
// it can run, and pause (PFCC). A refused pause read leaves the speed valid.
bool Hca::read_port_media(PortMedia &media) {
    media = {};
    if (!transport.ready() || !transport.initialized) return false;
    // ACCESS_REG read: 16-byte header + CX5's 64-byte PTYS. Local port
    // one, Ethernet protocol mask, plane zero. Selectors need not echo.
    header(0x805, 1);
    cx5::write_be32(input_ + 8, 0x5004);
    input_[17] = 1;
    input_[19] = 4;
    if (!call(80, 80) || !transport.ready() || !transport.initialized) return false;
    const uint8_t *ptys = output_ + 16;
    bool all_ones = true;
    for (unsigned i = 0; i < 64; ++i)
        if (ptys[i] != 0xff) {
            all_ones = false;
            break;
        }
    if (all_ones) return false;
    PortMedia value{};
    value.protocols = cx5::read_be32(ptys + 0x24);
    value.capable = cx5::read_be32(ptys + 0x0c);
    value.extended = cx5::read_be32(ptys + 0x20);
    value.rate_100mbps = uint16_t(cx5::read_be32(ptys + 4));
    value.connector = ptys[0x2f] & 0xf;
    if (value.protocols || value.extended || value.rate_100mbps) {
        // PFCC defaults to local operational parameters. A completed
        // firmware refusal leaves the negotiated speed usable without pause.
        header(0x805, 1);
        cx5::write_be32(input_ + 8, 0x5007);
        input_[17] = 1;
        const bool ok = call(48, 48);
        if (!transport.ready() || !transport.initialized) return false;
        if (ok) {
            const uint32_t tx = cx5::read_be32(output_ + 16 + 8);
            const uint32_t rx = cx5::read_be32(output_ + 16 + 12);
            constexpr uint32_t active = 1u << 30, pfc = 0xffu << 16, tx_disabled = 1u << 8;
            value.pause = (tx & rx & active) && !((tx | rx) & pfc) && !(tx & tx_disabled);
            value.pause_transmit = (tx & active) && !((tx | rx) & pfc) && !(tx & tx_disabled);
            value.pause_receive = (rx & active) && !((tx | rx) & pfc);
        } else if (transport.last.completed != 1 || transport.last.transport_error || transport.last.delivery_status ||
                   !transport.last.firmware_status) {
            return false;
        }
    }
    media = value;
    return true;
}

bool Hca::capability_page(unsigned type, uint8_t *page) {
    if (!page || type > 0x7f || !transport.ready() || !transport.initialized || transport.quarantined) return false;
    if (!simple(0x100, uint16_t((type << 1) | 1), 4112)) return false;
    memcpy(page, output_ + 16, 4096);
    return true;
}
// Firmware lets a process's completion queue name only an event queue made
// under the shared identity (0xffff, as Linux makes its completion event
// queues); one of the kernel's own "does not exist" for it. This one is for
// processes alone: 64 entries, no events asked for, never armed, so it stays
// silent until event delivery to processes is built on it. Made when the
// first process connects, kept until stop.
bool Hca::create_user_eq() {
    if (user_eq_.live) return true;
    if (user_eq_buffer_.memory || transport.quarantined) return false;
    if (user_eq_buffer_.allocate(transport.mapper(), 4096)) return false;
    memset(user_eq_buffer_.cpu, 0, 4096);
    for (unsigned i = 0; i < 64; ++i)
        user_eq_buffer_.cpu[i * 64 + 63] = 1;
    header(0x301);
    input_[2] = 0xff;
    input_[3] = 0xff;
    cx5::set_bits(input_ + 16, 64, 0x63, 5, 6);
    cx5::set_bits(input_ + 16, 64, 0x68, 24, uar_page_index(eth_uar_.live ? eth_uar_ : uar_));
    // On the completion vector where there is one, so that a process that
    // arms its completion queue can be told; otherwise the queue is silent
    // and processes poll.
    if (completion_events) cx5::set_bits(input_ + 16, 64, 0xb4, 12, completion_vector);
    cx5::write_be64(input_ + 0x110, user_eq_buffer_.dma);
    if (!create(user_eq_, 0x118)) {
        // Refused: nothing holds the buffer. Timed out: firmware may, so it
        // stays until stop.
        if (!transport.quarantined) (void)user_eq_buffer_.release();
        return false;
    }
    user_eq_consumer_ = 0;
    if (completion_events && transport.write_eq_ci(user_eq_.id << 24, true))
        __atomic_store_n(&user_events_, true, __ATOMIC_RELEASE);
    return true;
}
unsigned Hca::user_event_drain(void (*deliver)(void *, uint32_t), void *context) {
    if (!user_events() || !user_eq_buffer_.cpu) return 0;
    unsigned consumed = 0;
    for (;;) {
        const uint8_t *entry = user_eq_buffer_.cpu + uint64_t(user_eq_consumer_ & 63u) * 64;
        if ((entry[63] & 1) != ((user_eq_consumer_ >> 6) & 1)) break;
        acquire_dma();
        // A completion names its queue in the last word of the event's data.
        if (entry[1] == 0 && deliver) deliver(context, cx5::read_be32(entry + 56) & 0xffffff);
        ++user_eq_consumer_;
        if (++consumed >= 64) break;
    }
    // An event queue reports once per arming.
    (void)transport.write_eq_ci((user_eq_consumer_ & 0xffffff) | (user_eq_.id << 24), true);
    return consumed;
}
bool Hca::user_context_open(UserContext &context, bool raw) {
    if (context.uctx.live || !context.objects || !context.capacity || !transport.ready() || !transport.initialized ||
        transport.quarantined)
        return false;
    // Optional: without it the process can still make everything but a
    // completion queue. A timeout here quarantines, and the open fails below.
    (void)create_user_eq();
    if (transport.quarantined) return false;
    header(cx5::user_context_create_opcode);
    cx5::write_be32(input_ + 16, raw ? cx5::user_context_cap_raw_tx : 0u);
    if (!create(context.uctx, 64)) return false;
    context.uctx.id &= 0xffff;
    context.live = 0;
    context.next_order = 0;
    context.steering = false;
    context.plain = !raw;
    if (!context.uctx.id) {
        destroy(context.uctx, cx5::user_context_destroy_opcode);
        return false;
    }
    return true;
}
bool Hca::user_context_steer(UserContext &context) {
    if (!user_steering_allowed || context.plain || !context.uctx.live || context.live || context.closing ||
        !transport.ready() || !transport.initialized || transport.quarantined)
        return false;
    if (context.steering) return true;
    if (!destroy(context.uctx, cx5::user_context_destroy_opcode)) return false;
    header(cx5::user_context_create_opcode);
    cx5::write_be32(input_ + 16, cx5::user_context_cap_raw_tx | cx5::user_context_cap_device_resources);
    if (create(context.uctx, 64)) {
        context.uctx.id &= 0xffff;
        if (context.uctx.id) {
            context.steering = true;
            return true;
        }
        destroy(context.uctx, cx5::user_context_destroy_opcode);
        transport.last = {};
    }
    // As it was. The refusal above is what the caller is told.
    const auto refusal = transport.last;
    if (transport.quarantined) return false;
    header(cx5::user_context_create_opcode);
    cx5::write_be32(input_ + 16, cx5::user_context_cap_raw_tx);
    if (create(context.uctx, 64)) {
        context.uctx.id &= 0xffff;
        if (!context.uctx.id) destroy(context.uctx, cx5::user_context_destroy_opcode);
    }
    transport.last = refusal;
    return false;
}
// Command channel: one firmware command a process built itself. It is run
// only if the rule for its opcode allows it and every object it names is
// the process's own; it is sent under the channel's identity, and an object
// it makes is recorded so that it can be destroyed when the process is gone.
// `handle` names that record.
Hca::UserResult Hca::user_command(UserContext &context, uint8_t *in, size_t in_bytes, uint8_t *out, size_t out_bytes,
                                  uint32_t *handle) {
    if (handle) *handle = 0;
    cx5::UserCommandRule rule;
    // The Ethernet objects (0x900 to 0x9ff: receive and send queues, their
    // interfaces and tables, flow tables and counters) are for a channel an
    // administrator opened; the device would refuse most of them to an
    // identity without the capability, and none is left to it.
    if (context.plain && in && in_bytes >= 2 && in[0] == 0x09) return UserResult::refused;
    if (!context.uctx.live || !out ||
        !cx5::user_command_prepare(in, in_bytes, out_bytes, uint16_t(context.uctx.id), rule, context.steering))
        return UserResult::refused;
    // A group, an entry or a query names a table: one this process made.
    if (uint32_t type = 0, table = 0; cx5::user_command_names_table(in, type, table)) {
        bool own = false;
        for (uint32_t i = 0; i < context.capacity && !own; ++i)
            own = context.objects[i].destroy == cx5::flow_table_destroy_opcode && context.objects[i].id == table &&
                  context.objects[i].aux == type;
        if (!own) return UserResult::refused;
    }
    // A change or a read of an object: one this channel made. The card does
    // not hold an identity to its own objects (cx5_user_command.hpp).
    if (uint16_t kind = 0, type = 0; rule.kind != cx5::UserCommandKind::create) {
        uint32_t id = 0;
        if (cx5::user_command_names_object(in, kind, id, type)) {
            bool own = false;
            for (uint32_t i = 0; i < context.capacity && !own; ++i)
                own = cx5::user_object_named(context.objects[i], kind, id, type);
            if (!own) return UserResult::refused;
        }
    }
    // A queue counter is read under the kernel's identity, so nothing but
    // this stops a process reading one that is not its own.
    if (in[0] == 0x07 && in[1] == 0x73) {
        bool own = false;
        for (uint32_t i = 0; i < context.capacity && !own; ++i)
            own = context.objects[i].destroy == 0x772 && context.objects[i].id == cx5::user_queue_counter_queried(in);
        if (!own) return UserResult::refused;
    }
    // A flow counter query may read a run of counters and may have firmware
    // write the result into memory. The run lies inside one block this
    // process made, and the memory is named by a key this process made
    // over its own registered memory: nothing here relies on firmware
    // checking the owner of either.
    if (in[0] == 0x09 && in[1] == 0x3b) {
        cx5::UserFlowCounterQuery query;
        if (!cx5::user_flow_counter_query(in, in_bytes, query)) return UserResult::refused;
        const uint64_t last = uint64_t(query.first) + (query.count ? query.count : 1u);
        bool own = false, keyed = !query.to_memory;
        for (uint32_t i = 0; i < context.capacity; ++i) {
            const cx5::UserObject &object = context.objects[i];
            if (object.destroy == cx5::flow_counter_destroy_opcode)
                own |= query.first >= object.id && last <= uint64_t(object.id) + (object.aux ? object.aux : 1u);
            if (object.destroy == 0x202 && !object.kernel) keyed |= (object.id & 0xffffff) == query.key >> 8;
        }
        if (!own || !keyed) return UserResult::refused;
    }
    if (!transport.ready() || !transport.initialized || transport.quarantined) return UserResult::failed;
    uint32_t slot = 0;
    if (rule.kind == cx5::UserCommandKind::create) {
        // Find room first: an object nobody recorded could never be destroyed.
        if (!handle) return UserResult::refused;
        while (slot < context.capacity && context.objects[slot].destroy)
            ++slot;
        if (slot == context.capacity) return UserResult::full;
    }
    memset(out, 0, out_bytes);
    if (!transport.execute(in, in_bytes, out, out_bytes)) {
        if (!transport.last.firmware_status) return UserResult::failed;
        last_refused = (uint32_t(transport.last.opcode) << 16) | (transport.last.firmware_status & 0xffff);
        last_refused_syndrome = transport.last.syndrome;
        memset(out, 0, 16);
        out[0] = uint8_t(transport.last.firmware_status);
        cx5::write_be32(out + 4, transport.last.syndrome);
        return UserResult::firmware;
    }
    // A process is not told the card pages: the driver's paging is chosen by
    // the registration's size, not asked for, and a library that saw the
    // card's own answer would ask for what is refused (IBV_ACCESS_ON_DEMAND)
    // or for a key over its whole address space, which is not here.
    if (in_bytes >= 16 && ((uint32_t(in[0]) << 8) | in[1]) == 0x100) {
        const uint32_t type = ((uint32_t(in[14]) << 8) | in[15]) >> 1;
        if (type == 0 && out_bytes > 16 + 0x44) out[16 + 0x44] &= uint8_t(~0x01u); // pg
        if (type == 2 && out_bytes > 16) memset(out + 16, 0, out_bytes - 16);
    }
    if (rule.kind == cx5::UserCommandKind::create) {
        cx5::UserObject object = cx5::user_object_created(rule, in, out);
        object.order = ++context.next_order;
        context.objects[slot] = object;
        ++context.live;
        ++transport.resources;
        *handle = slot + 1;
    }
    return UserResult::ok;
}
bool Hca::user_doorbell_hold(UserContext &context, uint32_t handle, uint64_t &offset) {
    offset = 0;
    // Only where one doorbell page is one whole 16 KiB page: with smaller
    // ones a mapping would take in its neighbours.
    if (!context.uctx.live || !handle || handle > context.capacity || uar_shift_ != 14) return false;
    cx5::UserObject &object = context.objects[handle - 1];
    // Page 0 aliases the control registers and is never anyone's doorbell.
    if (object.destroy != cx5::user_doorbell_destroy_opcode || !object.id || object.id > 0xffffff) return false;
    HardwareObject page;
    page.id = object.id;
    offset = uar_page_offset(page);
    object.held = true;
    return true;
}
// Command channel: destroy one recorded object with the command its kind
// takes. A DC target is drained first.
Hca::UserResult Hca::user_object_destroy(UserContext &context, uint32_t handle) {
    if (!context.uctx.live || !handle || handle > context.capacity || !context.objects[handle - 1].destroy)
        return UserResult::unknown;
    cx5::UserObject &object = context.objects[handle - 1];
    if (object.held && !context.closing) return UserResult::refused;
    if (!transport.detached()) {
        if (!transport.ready() || transport.quarantined) return UserResult::failed;
        if (object.destroy == 0x711) {
            // A DC target is drained first and destroyed when firmware says
            // it has drained (Linux: mlx5_core_destroy_dct, which a DevX
            // object's cleanup calls). One that never became ready has
            // nothing to drain, and firmware says so by refusing.
            header(0x712);
            cx5::write_be32(input_ + 8, object.id);
            stamp(uint16_t(context.uctx.id));
            if (call()) {
                for (unsigned tries = 0;; ++tries) {
                    header(0x713);
                    cx5::write_be32(input_ + 8, object.id);
                    stamp(uint16_t(context.uctx.id));
                    if (!call(16, 128) || (output_[16] & 0x0f) == 2 || tries >= 2000) break;
                    IOSleep(1);
                }
            }
        }
        uint8_t command[cx5::user_destroy_bytes];
        const size_t bytes = cx5::user_object_destroy_command(object, uint16_t(context.uctx.id), command);
        memset(output_, 0, 16);
        if (!transport.execute(command, bytes, output_, 16))
            return transport.last.firmware_status ? UserResult::firmware : UserResult::failed;
    }
    if (object.destroy == cx5::general_object_destroy_opcode && object.type == cx5::steering_memory_object_type)
        icm_release(object.aux);
    object = {};
    --context.live;
    --transport.resources;
    return UserResult::ok;
}
// Device memory capabilities (device_mem_cap): where each kind of steering
// memory starts, how much there is and in what unit it is handed out.
bool Hca::icm_query(uint64_t start[icm_kinds], uint32_t blocks[icm_kinds]) {
    for (unsigned i = 0; i < icm_kinds; ++i) {
        start[i] = 0;
        blocks[i] = 0;
    }
    if (!transport.ready() || !transport.initialized || transport.quarantined) return false;
    if (!simple(0x100, uint16_t((0xf << 1) | 1), 4112)) return false;
    const uint8_t *cap = output_ + 16;
    // steering_sw_icm_start_address, header_modify_sw_icm_start_address and
    // header_modify_pattern_sw_icm_start_address, with the size of each;
    // one unit (log_sw_icm_alloc_granularity) for all three.
    const unsigned log_block = cap[34] & 0x3f, log_bytes[icm_kinds] = {cap[35], cap[33], cap[39]};
    if (log_block < 12 || log_block > 24) return false;
    icm_log_block_ = uint8_t(log_block);
    start[0] = cx5::read_be64(cap + 24);
    start[1] = cx5::read_be64(cap + 40);
    start[2] = cx5::read_be64(cap + 56);
    for (unsigned i = 0; i < icm_kinds; ++i) {
        // No more than the map can hold: 2^24 blocks a kind.
        if (!start[i] || log_bytes[i] < log_block || log_bytes[i] > 63) {
            start[i] = 0;
            continue;
        }
        const unsigned log_count = log_bytes[i] - log_block;
        blocks[i] = 1u << (log_count > 24 ? 24 : log_count);
    }
    return true;
}
bool Hca::icm_attach(unsigned kind, uint64_t start, uint32_t blocks, uint64_t *bits) {
    if (kind >= icm_kinds || !start || !blocks || (blocks & (blocks - 1)) || !bits || icm_[kind].bits) return false;
    icm_[kind].start = start;
    icm_[kind].blocks = blocks;
    icm_[kind].bits = bits;
    return true;
}
uint64_t Hca::icm_live() const {
    return icm_live_bytes_;
}
void Hca::icm_release(uint32_t where) {
    const unsigned kind = where >> 30, log_count = (where >> 24) & 0x1f;
    const uint32_t first = where & 0xffffff;
    if (kind >= icm_kinds) return;
    IcmSpace &space = icm_[kind];
    if (!space.bits || uint64_t(first) + (1ull << log_count) > space.blocks) return;
    for (uint32_t i = first; i < first + (1u << log_count); ++i)
        space.bits[i >> 6] &= ~(1ull << (i & 63));
    const uint64_t bytes = uint64_t(1) << (log_count + icm_log_block_);
    icm_live_bytes_ -= bytes > icm_live_bytes_ ? icm_live_bytes_ : bytes;
}
Hca::UserResult Hca::user_icm_alloc(UserContext &context, unsigned kind, unsigned log_bytes, uint32_t *handle,
                                    uint64_t &address) {
    address = 0;
    if (handle) *handle = 0;
    if (!context.uctx.live || !context.steering || context.closing || !handle || kind >= icm_kinds ||
        !icm_[kind].bits || log_bytes < icm_log_block_ || log_bytes > icm_log_piece_max)
        return UserResult::refused;
    IcmSpace &space = icm_[kind];
    const unsigned log_count = log_bytes - icm_log_block_;
    const uint32_t count = 1u << log_count;
    if (count > space.blocks) return UserResult::refused;
    if (!transport.ready() || !transport.initialized || transport.quarantined) return UserResult::failed;
    if (icm_live_bytes_ + (uint64_t(1) << log_bytes) > icm_live_max) return UserResult::full;
    uint32_t slot = 0;
    while (slot < context.capacity && context.objects[slot].destroy)
        ++slot;
    if (slot == context.capacity) return UserResult::full;
    // The first free run that starts on a multiple of its own size.
    uint32_t first = space.blocks;
    for (uint32_t at = 0; at + count <= space.blocks && first == space.blocks; at += count) {
        if (count >= 64) {
            bool free = true;
            for (uint32_t w = at >> 6; w < (at + count) >> 6 && free; ++w)
                free = !space.bits[w];
            if (free) first = at;
        } else if (space.bits[at >> 6] == ~0ull)
            at = ((at >> 6) + 1) * 64 - count; // a full word: on to the next
        else if (!((space.bits[at >> 6] >> (at & 63)) & ((1ull << count) - 1)))
            first = at;
    }
    if (first == space.blocks) return UserResult::full;
    // CREATE_GENERAL_OBJECT of a sw_icm: its size and where it starts.
    header(cx5::general_object_create_opcode);
    input_[2] = uint8_t(context.uctx.id >> 8);
    input_[3] = uint8_t(context.uctx.id);
    input_[6] = uint8_t(cx5::steering_memory_object_type >> 8);
    input_[7] = uint8_t(cx5::steering_memory_object_type);
    input_[16 + 11] = uint8_t(log_bytes);
    const uint64_t at = space.start + (uint64_t(first) << icm_log_block_);
    cx5::write_be32(input_ + 32, uint32_t(at >> 32));
    cx5::write_be32(input_ + 36, uint32_t(at));
    // Firmware takes host pages for the piece before it answers.
    transport.patient = true;
    const bool made = call(80);
    transport.patient = false;
    if (!made) {
        if (!transport.last.firmware_status) return UserResult::failed;
        last_refused = (uint32_t(transport.last.opcode) << 16) | (transport.last.firmware_status & 0xffff);
        last_refused_syndrome = transport.last.syndrome;
        return UserResult::firmware;
    }
    for (uint32_t i = first; i < first + count; ++i)
        space.bits[i >> 6] |= 1ull << (i & 63);
    icm_live_bytes_ += uint64_t(1) << log_bytes;
    cx5::UserObject object;
    object.destroy = cx5::general_object_destroy_opcode;
    object.type = cx5::steering_memory_object_type;
    object.id = cx5::read_be32(output_ + 8);
    object.aux = (uint32_t(kind) << 30) | (uint32_t(log_count) << 24) | first;
    object.order = ++context.next_order;
    context.objects[slot] = object;
    ++context.live;
    ++transport.resources;
    *handle = slot + 1;
    address = at;
    return UserResult::ok;
}
// A key over one piece of steering memory, for the queue pair the process
// writes its entries through: CREATE_MKEY in the steering-memory access
// mode (4: one in bits 4-2), local and remote read and write, under the
// kernel's identity as Linux makes it, naming the process's own domain.
Hca::UserResult Hca::user_icm_key(UserContext &context, uint32_t memory, uint32_t domain, uint32_t *handle,
                                  uint32_t &key) {
    key = 0;
    if (handle) *handle = 0;
    uint32_t pdn = 0;
    if (!context.uctx.live || !context.steering || context.closing || !handle || !memory || memory > context.capacity ||
        !user_object_number(context, domain, 0x801, pdn) || pdn > 0xffffff)
        return UserResult::refused;
    const cx5::UserObject &piece = context.objects[memory - 1];
    if (piece.destroy != cx5::general_object_destroy_opcode || piece.type != cx5::steering_memory_object_type)
        return UserResult::refused;
    const unsigned kind = piece.aux >> 30, log_count = (piece.aux >> 24) & 0x1f;
    if (kind >= icm_kinds || !icm_[kind].bits) return UserResult::refused;
    if (!transport.ready() || !transport.initialized || transport.quarantined) return UserResult::failed;
    uint32_t slot = 0;
    while (slot < context.capacity && context.objects[slot].destroy)
        ++slot;
    if (slot == context.capacity) return UserResult::full;
    const uint64_t at = icm_[kind].start + (uint64_t(piece.aux & 0xffffff) << icm_log_block_),
                   bytes = 1ull << (log_count + icm_log_block_);
    header(0x200);
    input_[16] = 0x04;
    input_[18] = 0x3c;
    input_[20] = 0xff;
    input_[21] = 0xff;
    input_[22] = 0xff;
    input_[29] = uint8_t(pdn >> 16);
    input_[30] = uint8_t(pdn >> 8);
    input_[31] = uint8_t(pdn);
    cx5::write_be32(input_ + 32, uint32_t(at >> 32));
    cx5::write_be32(input_ + 36, uint32_t(at));
    cx5::write_be32(input_ + 40, uint32_t(bytes >> 32));
    cx5::write_be32(input_ + 44, uint32_t(bytes));
    if (!call(272)) {
        if (!transport.last.firmware_status) return UserResult::failed;
        last_refused = (uint32_t(transport.last.opcode) << 16) | (transport.last.firmware_status & 0xffff);
        last_refused_syndrome = transport.last.syndrome;
        return UserResult::firmware;
    }
    cx5::UserObject object;
    object.destroy = 0x202;
    object.id = cx5::read_be32(output_ + 8) & 0xffffff;
    object.kernel = true;
    object.order = ++context.next_order;
    context.objects[slot] = object;
    ++context.live;
    ++transport.resources;
    *handle = slot + 1;
    key = object.id << 8;
    return UserResult::ok;
}
bool Hca::user_memory_create(UserContext &context, HardwareObject &memory, const uint64_t *pages, size_t count,
                             unsigned log_page, uint32_t page_offset, bool writable) {
    if (!context.uctx.live || memory.live || count > cx5::max_long_mkey_pages || !transport.ready() ||
        !transport.initialized || transport.quarantined)
        return false;
    const size_t need = cx5::user_memory_header_bytes + count * 8;
    uint8_t *wire = input_;
    size_t room = sizeof(input_);
    if (need > sizeof(input_)) {
        wire = static_cast<uint8_t *>(IOMallocData(need));
        room = need;
        if (!wire) return false;
    }
    const size_t size =
        cx5::user_memory_command(wire, room, uint16_t(context.uctx.id), pages, count, log_page, page_offset, writable);
    const bool created = size && (wire == input_ ? create(memory, size) : create_long(memory, wire, size));
    if (wire != input_) IOFreeData(wire, need);
    return created;
}
bool Hca::user_memory_destroy(UserContext &context, HardwareObject &memory) {
    if (!memory.live) return true;
    if (!transport.detached()) {
        header(cx5::user_memory_destroy_opcode);
        input_[2] = uint8_t(context.uctx.id >> 8);
        input_[3] = uint8_t(context.uctx.id);
        cx5::write_be32(input_ + 8, memory.id);
        if (!call()) return false;
    }
    memory = {};
    --transport.resources;
    return true;
}
bool Hca::user_objects_close(UserContext &context) {
    if (!context.uctx.live) return true;
    context.closing = true;
    // Newest first. An object another still refers to is refused; it goes
    // on a later pass, once what referred to it is gone.
    for (bool progress = true; progress && context.live;) {
        progress = false;
        for (;;) {
            uint32_t best = 0, order = 0;
            for (uint32_t i = 0; i < context.capacity; ++i)
                if (context.objects[i].destroy && context.objects[i].order > order) {
                    order = context.objects[i].order;
                    best = i + 1;
                }
            if (!best) break;
            if (user_object_destroy(context, best) == UserResult::ok) {
                progress = true;
                continue;
            }
            if (transport.quarantined || !transport.ready()) return false;
            // Skip it for this pass: push it behind everything else.
            context.objects[best - 1].order = 0;
        }
        for (uint32_t i = 0; i < context.capacity; ++i)
            if (context.objects[i].destroy && !context.objects[i].order)
                context.objects[i].order = ++context.next_order;
    }
    return !context.live;
}
bool Hca::user_context_close(UserContext &context) {
    if (!context.uctx.live) return true;
    if (!user_objects_close(context)) return false;
    return destroy(context.uctx, cx5::user_context_destroy_opcode);
}
// The Ethernet capabilities the data path depends on, read from the
// general block and from the separate Ethernet-offload block.
bool Hca::query_ethernet_caps(EthernetCaps &caps) {
    caps = EthernetCaps{};
    if (!transport.ready() || !transport.initialized || transport.quarantined) return false;
    // GET_CUR general capabilities; the same block startup already reads for
    // BlueFlame and UAR page size.
    if (!simple(0x100, 1, 4112)) return false;
    const uint8_t *cap = output_ + 16; // command header, then the 4096-byte block
    caps.nic_flow_table = cx5::get_bits(cap, 4096, 0x1A6, 1) != 0;
    caps.vport_group_manager = cx5::get_bits(cap, 4096, 0x1A0, 1) != 0;
    caps.log_max_rq = unsigned(cx5::get_bits(cap, 4096, 0x363, 5));
    caps.log_max_sq = unsigned(cx5::get_bits(cap, 4096, 0x36B, 5));
    caps.log_max_tir = unsigned(cx5::get_bits(cap, 4096, 0x373, 5));
    caps.log_max_tis = unsigned(cx5::get_bits(cap, 4096, 0x37B, 5));
    caps.log_max_wq_sz = unsigned(cx5::get_bits(cap, 4096, 0x3DB, 5));
    caps.log_max_rqt_size = unsigned(cx5::get_bits(cap, 4096, 0x393, 5));
    caps.cqe_compression = cx5::get_bits(cap, 4096, 0x5BF, 1) != 0;
    caps.cqe_compression_timeout = unsigned(cx5::get_bits(cap, 4096, 0x5C0, 16));
    caps.cqe_compression_max_num = unsigned(cx5::get_bits(cap, 4096, 0x5D0, 16));
    caps.cqe_compression_enhanced = cx5::get_bits(cap, 4096, 0x5B0, 1) != 0;
    caps.cqe_mini_stride_index = cx5::get_bits(cap, 4096, 0x5BC, 1) != 0;
    caps.cqe_compression_128 = cx5::get_bits(cap, 4096, 0x5BE, 1) != 0;
    // Ethernet offload capabilities are a separate capability type: op_mod
    // 3 is capability type 1 (Ethernet) with GET_CUR. They are not in the
    // general block.
    if (simple(0x100, 3, 4112)) {
        cap = output_ + 16;
        caps.lro_cap = cx5::get_bits(cap, 4096, 0x02, 1) != 0;
        caps.lro_psh_flag = cx5::get_bits(cap, 4096, 0x03, 1) != 0;
        caps.lro_timestamp = cx5::get_bits(cap, 4096, 0x04, 1) != 0;
        caps.lro_min_mss = unsigned(cx5::get_bits(cap, 4096, 0x50, 16));
        for (unsigned period = 0; period < 4; ++period)
            caps.lro_timer_periods[period] = uint32_t(cx5::get_bits(cap, 4096, 0x180 + period * 32, 32));
    }
    caps.valid = true;
    return true;
}

// One event queue for the Ethernet completion queues, on the given
// interrupt vector (0xff for none). A buffer the firmware may still reach
// after a timed-out command is kept, not freed.
bool Hca::ethernet_eq_create(EthernetQueues &q, unsigned index, uint8_t vector) {
    if (index >= EthernetQueues::ethernet_eq_count) return false;
    if (q.eq_live[index] || q.eq_buffer[index].memory) return false;
    // 0xff is the "no interrupt vector" sentinel; anything else must be a
    // valid MSI-X source index.
    if (vector != 0xff && vector >= 64) return false;
    if (q.eq_buffer[index].allocate(transport.mapper(), 4096)) return false;
    // EQ entries start hardware-owned (owner 1). The first pass has phase 0,
    // so an untouched entry is never mistaken for a completion event; the
    // hardware writes owner 0 for its first pass and flips it per wrap.
    memset(q.eq_buffer[index].cpu, 0, 4096);
    for (unsigned i = 0; i < (1u << q.eq_log); ++i)
        q.eq_buffer[index].cpu[i * 64 + 63] = 1;
    header(0x301);
    cx5::set_bits(input_ + 16, 64, 0x63, 5, q.eq_log);
    cx5::set_bits(input_ + 16, 64, 0x68, 24, uar_page_index(eth_uar_.live ? eth_uar_ : uar_));
    if (vector != 0xff) cx5::set_bits(input_ + 16, 64, 0xb4, 12, vector);
    cx5::write_be64(input_ + 0x110, q.eq_buffer[index].dma);
    if (!create(q.eq[index], 0x118)) {
        // A refused command leaves no live EQ. A timed-out one may still have
        // DMA the firmware can reach, so retain the buffer until detach. If
        // the immediate release fails, the normal unwind retries it and marks
        // the transport quarantined when it still cannot be freed.
        if (!transport.quarantined) (void)q.eq_buffer[index].release();
        return false;
    }
    q.eq_consumer[index] = 0;
    q.eq_vector[index] = vector;
    q.eq_live[index] = true;
    return true;
}

bool Hca::ethernet_eq_destroy(EthernetQueues &q, unsigned index) {
    if (index >= EthernetQueues::ethernet_eq_count) return false;
    if (q.eq_live[index]) {
        if (!destroy(q.eq[index], 0x302)) return false;
        q.eq_live[index] = false;
        q.eq_vector[index] = 0xff;
    }
    // A failed CREATE_EQ can leave an allocated buffer with no live object.
    // Retain uncertain DMA while the transport is quarantined, and release it
    // only after detach. A live EQ follows the same rule after its destroy.
    if (!q.eq_buffer[index].memory) return true;
    if (transport.quarantined && !transport.detached()) return false;
    return q.eq_buffer[index].release() == kIOReturnSuccess;
}

unsigned Hca::ethernet_eq_drain(EthernetQueues &q, unsigned index, bool &rx_ready, bool &tx_ready) {
    rx_ready = tx_ready = false;
    if (index >= EthernetQueues::ethernet_eq_count || !q.eq_live[index] || !q.eq_buffer[index].cpu) return 0;
    unsigned consumed = 0;
    for (;;) {
        const uint32_t slot = q.eq_consumer[index] & ((1u << q.eq_log) - 1);
        const uint8_t *entry = q.eq_buffer[index].cpu + uint64_t(slot) * 64;
        const uint8_t owner = entry[63] & 1;
        const uint8_t phase = uint8_t((q.eq_consumer[index] >> q.eq_log) & 1);
        if (owner != phase) break;
        acquire_dma();
        if (entry[1] == 0) { // completion event
            // mlx5_eqe_comp: six reserved dwords, then the CQ number.
            const uint32_t cqn = cx5::read_be32(entry + 56) & 0xffffff;
            // Match only the completion queues that report to *this* event
            // queue: a completion named in the wrong EQ is not ours and must
            // not re-arm a queue whose event went elsewhere.
            const uint32_t eqn = q.eq[index].id;
            for (unsigned i = 0; i < q.rx_count; ++i) {
                auto &queue = q.rx[i];
                if (queue.eqn == eqn && queue.cq.object.live && cqn == queue.cq.object.id) {
                    ++queue.cq.arm_sn;
                    ++queue.interrupts;
                    rx_ready = true;
                }
            }
            for (unsigned i = 0; i < q.tx_count; ++i) {
                auto &queue = q.tx_at(i);
                if (queue.eqn == eqn && queue.cq.object.live && cqn == queue.cq.object.id) {
                    ++queue.cq.arm_sn;
                    tx_ready = true;
                }
            }
        }
        ++q.eq_consumer[index];
        ++consumed;
        if (consumed >= (1u << q.eq_log)) break;
    }
    if (consumed) {
        const uint32_t word = (q.eq_consumer[index] & 0xffffff) | (q.eq[index].id << 24);
        (void)transport.write_eq_ci(word, false);
    }
    return consumed;
}

// Ask for an interrupt at the next completion on the receive and/or send
// queues: every completion queue first, then the event queues behind them.
bool Hca::ethernet_cq_arm(EthernetQueues &q, bool rx, bool tx) {
    if (!q.eq_live[0]) return false;
    // The ordinary path tracks its consumer per direction; arming must use
    // that value, not the RC CQ's field, or the record would be reset to zero.
    auto arm = [&](HardwareCQ &cq, uint32_t consumer, bool second, bool owned = true) -> bool {
        if (!cq.object.live || !cq.buffer.cpu) return false;
        const uint32_t sn = cq.arm_sn & 3;
        // REQ_NOT (0): ordinary completions notify; REQ_NOT_SOL would ask for
        // solicited events only.
        const uint32_t word = (sn << 28) | (consumer & 0xffffff);
        // The consumer record belongs to whoever polls the queue. A send
        // queue serviced on its own may be polled at this moment by its
        // owner, which writes the record at every completion; writing an
        // older value over it here would move it backwards. Arming with a
        // consumer that has since advanced only raises the event at once.
        if (owned) cx5::write_be32(cq.buffer.cpu + cq.dbr_offset, consumer & 0xffffff);
        cx5::write_be32(cq.buffer.cpu + cq.dbr_offset + 4, word);
        publish_dma();
        return second ? transport.write_cq_arm2(cq.object.id, word) : transport.write_cq_arm(cq.object.id, word);
    };
    // Arm every completion queue first, then each event queue that reports
    // them: an EQ must not be armed before the CQs it names.
    // A channel arms its own completion queues and event queue.
    if (rx)
        for (unsigned i = 0; i < q.rx_count; ++i) {
            auto &queue = q.rx[i];
            if (q.channels && q.rx_workers && i % q.rx_workers) continue;
            if (queue.cq.object.live && !arm(queue.cq, queue.consumer, queue.uar2)) return false;
        }
    if (tx)
        for (unsigned i = 0; i < q.tx_count; ++i) {
            auto &queue = q.tx_at(i);
            if (q.channel_tx && q.rx_workers && i % q.rx_workers) continue;
            if (queue.cq.object.live &&
                !arm(queue.cq, __atomic_load_n(&queue.consumer, __ATOMIC_RELAXED), queue.uar2, !q.tx_lanes))
                return false;
        }
    for (unsigned index = 0; index < EthernetQueues::ethernet_eq_shared; ++index) {
        if (!q.eq_live[index]) continue;
        const uint32_t eq_word = (q.eq_consumer[index] & 0xffffff) | (q.eq[index].id << 24);
        if (!transport.write_eq_ci(eq_word, true)) return false;
    }
    return true;
}

unsigned Hca::ethernet_channel_drain(EthernetQueues &q, unsigned worker) {
    if (!worker || worker > q.channels) return 0;
    bool rx = false, tx = false;
    return ethernet_eq_drain(q, EthernetQueues::channel_eq(worker), rx, tx);
}

bool Hca::ethernet_channel_arm(EthernetQueues &q, unsigned worker) {
    if (!worker || worker > q.channels || !q.rx_live || !q.rx_workers) return false;
    const unsigned index = EthernetQueues::channel_eq(worker);
    if (!q.eq_live[index]) return false;
    // Completion queues first, then the event queue that reports them. Each
    // write is one store, so channels arm beside each other without a lock.
    for (unsigned i = worker; i < q.rx_count; i += q.rx_workers) {
        auto &queue = q.rx[i];
        HardwareCQ &cq = queue.cq;
        if (!cq.object.live || !cq.buffer.cpu) return false;
        const uint32_t word = ((cq.arm_sn & 3) << 28) | (queue.consumer & 0xffffff);
        cx5::write_be32(cq.buffer.cpu + cq.dbr_offset, queue.consumer & 0xffffff);
        cx5::write_be32(cq.buffer.cpu + cq.dbr_offset + 4, word);
        publish_dma();
        if (!(queue.uar2 ? transport.write_cq_arm2(cq.object.id, word) : transport.write_cq_arm(cq.object.id, word)))
            return false;
    }
    // Its send completion queues: the consumer record is the queue owner's
    // to write, so only the request goes out (see ethernet_cq_arm).
    if (q.channel_tx)
        for (unsigned i = worker; i < q.tx_count; i += q.rx_workers) {
            auto &queue = q.tx_at(i);
            HardwareCQ &cq = queue.cq;
            if (!cq.object.live || !cq.buffer.cpu) return false;
            const uint32_t consumer = __atomic_load_n(&queue.consumer, __ATOMIC_RELAXED);
            const uint32_t word = ((cq.arm_sn & 3) << 28) | (consumer & 0xffffff);
            cx5::write_be32(cq.buffer.cpu + cq.dbr_offset + 4, word);
            publish_dma();
            if (!(queue.uar2 ? transport.write_cq_arm2(cq.object.id, word)
                             : transport.write_cq_arm(cq.object.id, word)))
                return false;
        }
    return transport.write_eq_ci((q.eq_consumer[index] & 0xffffff) | (q.eq[index].id << 24), true);
}

static const uint8_t ethernet_rss_key[40] = {0x6d, 0x5a, 0x56, 0xda, 0x25, 0x5b, 0x0e, 0xc2, 0x41, 0x67,
                                             0x25, 0x3d, 0x43, 0xa3, 0x8f, 0xb0, 0xd0, 0xca, 0x2b, 0xcb,
                                             0xae, 0x7b, 0x30, 0xb4, 0x77, 0xcb, 0x2d, 0xae, 0x3d, 0x0e,
                                             0x4f, 0x4f, 0x3d, 0x3d, 0x0f, 0x3f, 0x3f, 0x3f, 0x3f, 0x3f};

bool Hca::ethernet_create(EthernetQueues &q, uint8_t vector0, uint8_t vector1, bool rss, bool tss, bool lro,
                          const cx5::EthernetLroFlow &lro_flow, bool lro_delivery, bool lro_general, bool lro_software,
                          unsigned rx_count, unsigned tx_count, unsigned rx_workers) {
    // The isolated LRO experiment exists only in an experimental build. A
    // shipped build accepts the selector for source compatibility and never
    // uses it.
    // 0 is the legacy sentinel: two RX objects even for a direct pair, and
    // one TX queue unless the old tss flag asked for two. Explicit counts are
    // authoritative and independently bounded.
    const bool explicit_rx = rx_count != 0;
    const bool explicit_tx = tx_count != 0;
    if (!rx_count) rx_count = EthernetQueues::ethernet_rx_queues;
    if (!tx_count) tx_count = tss ? EthernetQueues::ethernet_tx_queues : 1;
    if (rx_count < 1 || rx_count > EthernetQueues::ethernet_rx_queues_max || tx_count < 1 ||
        tx_count > EthernetQueues::ethernet_tx_queues_max)
        return false;
    if (rx_workers < 1 || rx_workers > EthernetQueues::ethernet_rx_workers_max || rx_workers > rx_count) return false;
    // Original gate: software LRO was never valid on a non-RSS request, even
    // when the implicit layout happened to be the ordinary two-queue pair.
    if (lro_software && !rss) return false;
    // An explicit numbered layout is a request for that exact topology. A
    // disabled selector must not be turned back on here: RX>1 without RSS or
    // TX>1 without TSS is refused before any object or mutation. Explicit
    // single-queue layouts remain direct.
    if (explicit_rx && rx_count > 1 && !rss) return false;
    if (explicit_tx && tx_count > 1 && !tss) return false;
    if (explicit_rx)
        rss = rx_count > 1;
    else
        rss = rss && rx_count > 1;
    if (explicit_tx) tss = tx_count > 1;
    if (rx_count < 2 && (lro_software || lro_general || lro_flow.complete())) return false;
    if (!lro_general && lro_flow.complete() && rx_count != 2) return false;
    // An explicit software request is self-contained: general mode, the
    // verified delivery guard and at least two RX queues, with no five-tuple
    // tuple attached. It never degrades into the dedicated five-tuple path or
    // a hardware-merging general path.
    if (lro_software && (!lro || !lro_delivery || rx_count < 2 || !lro_general || !lro_flow.empty())) return false;
    // A start that aborted part-way (for example a second UAR page whose
    // mapping failed) leaves the transport initialized; startup_error is the
    // record that this HCA must not build queues.
    if (q.live || q.owned || startup_error != kIOReturnSuccess || !transport.ready() || !transport.initialized ||
        transport.quarantined)
        return false;
    // Fresh diagnostics for this attempt. A refused create that is retried
    // must not publish the previous attempt's reason or ids, and no stale
    // failed object is reported as this generation's.
    q.fail_reason = 0;
    q.step = 0;
    q.failed_td = q.failed_tis = q.failed_rqt = q.failed_rq = q.failed_tir = q.failed_sq = 0;
    q.rqt_out[0] = q.rqt_out[1] = q.rqt_out[2] = q.rqt_out[3] = 0;
    q.last_error = {};
    q.rx_poll_managed = false;
    q.rx_poll_policy = cx5::RxPollPolicy{};
    for (auto &extra : q.tx_extra) {
        ethernet_tx_free(extra);
        extra = nullptr;
    }
    // One capability probe serves queue limits, RQT sizing and later LRO
    // negotiation. Explicit layouts are refused rather than silently
    // downgraded; legacy callers keep the historical direct fallback.
    EthernetCaps caps{};
    const bool explicit_layout = explicit_rx || explicit_tx;
    const bool software_lro = lro_software;
    if ((rss || explicit_layout) && !query_ethernet_caps(caps)) return false;
    if (explicit_layout) {
        // Cap the shifts at this driver's layout ceiling; the raw 5-bit logs
        // can otherwise describe object counts far outside the chosen set.
        const unsigned max_rq = caps.log_max_rq >= 5 ? EthernetQueues::ethernet_rx_queues_max : (1u << caps.log_max_rq);
        const unsigned max_sq = caps.log_max_sq >= 5 ? EthernetQueues::ethernet_tx_queues_max : (1u << caps.log_max_sq);
        const unsigned rx_log = software_lro ? 9 : 5;
        const unsigned wq_log = rx_log > 6 ? rx_log : 6;
        if (rx_count > max_rq || tx_count > max_sq || caps.log_max_wq_sz < wq_log || (rss && caps.log_max_rqt_size < 1))
            return false;
    }
    // Validate RQT capacity before allocating anything that a refusal would
    // have to unwind. Powers of two keep their exact count (so the legacy
    // two-RQ pair still builds a two-entry table). Other counts use the
    // largest supported power of two, capped at 256, at least the RQ count;
    // entry i names rq[i % count].
    unsigned rqt_entries = 0;
    if (rss) {
        if (caps.log_max_rqt_size < 1) {
            if (explicit_layout) return false;
            rss = false; // legacy hardware without an indirect table
        } else {
            const unsigned max_entries = 1u << (caps.log_max_rqt_size > 8 ? 8 : caps.log_max_rqt_size);
            const bool power_of_two = (rx_count & (rx_count - 1)) == 0;
            if (power_of_two) {
                rqt_entries = rx_count;
                if (rqt_entries > max_entries) {
                    if (explicit_layout) return false;
                    rss = false;
                    rqt_entries = 0;
                }
            } else {
                if (max_entries < rx_count) {
                    if (explicit_layout) return false;
                    rss = false;
                } else
                    rqt_entries = max_entries;
            }
        }
    }
    // Multi-worker RX requires a real RSS generation; zero-sentinel/no-RQT
    // fallback is a single active RX queue and must be refused here, before
    // any helper ring allocation.
    if (rx_workers > 1 && (!rss || !rqt_entries)) return false;
    q.rx_count = rx_count;
    q.tx_count = 0; // set only after every extra TX backing exists
    q.rqt_entries = rqt_entries;
    q.rss = rss && rqt_entries != 0;
    q.tss = tss;
    q.tx_rr = 0;
    q.rx_rr = 0;
    for (auto &rr : q.rx_shard_rr)
        rr = 0;
    q.rx_workers = 1;
    // Allocate only the additional worker rings. Allocation failure unwinds
    // here with q.owned still false, so no stale ownership is exposed.
    for (unsigned worker = 1; worker < rx_workers; ++worker) {
        q.rx_shard_extra[worker - 1] = ethernet_rx_ring_alloc();
        if (!q.rx_shard_extra[worker - 1]) {
            for (unsigned j = 1; j < worker; ++j) {
                ethernet_rx_ring_free(q.rx_shard_extra[j - 1]);
                q.rx_shard_extra[j - 1] = nullptr;
            }
            q.rx_count = 0;
            q.rqt_entries = 0;
            return false;
        }
    }
    q.rx_workers = rx_workers;
    q.eq_log = (rx_count + tx_count > 32) ? 6 : 5;
    q.owned = true;
    // Extra transmit queues are individual heap objects, stable for the whole
    // queue generation and released only after confirmed teardown.
    for (unsigned i = EthernetQueues::ethernet_tx_queues; i < tx_count; ++i) {
        q.tx_extra[i - EthernetQueues::ethernet_tx_queues] = ethernet_tx_alloc();
        if (!q.tx_extra[i - EthernetQueues::ethernet_tx_queues]) {
            for (unsigned j = EthernetQueues::ethernet_tx_queues; j < i; ++j) {
                ethernet_tx_free(q.tx_extra[j - EthernetQueues::ethernet_tx_queues]);
                q.tx_extra[j - EthernetQueues::ethernet_tx_queues] = nullptr;
            }
            for (auto &ring : q.rx_shard_extra) {
                ethernet_rx_ring_free(ring);
                ring = nullptr;
            }
            q.rx_workers = 0;
            q.channels = 0;
            q.channel_tx = false;
            q.spare0 = false;
            q.owned = false;
            q.rx_count = 0;
            q.rqt_entries = 0;
            return false;
        }
    }
    q.tx_count = tx_count;
    size_t bytes = 0;
    // General-mode merge settings, shared by the indirect TIR and the direct
    // fallback so both leave RQ0 with the same LRO state. Declared before the
    // first goto; populated after capability negotiation below. Every other
    // path leaves the pointer null.
    const cx5::EthernetLroConfig *general_merge = nullptr;
    // Hash the other TCP and UDP header types too; pointless when the table
    // names a single queue, as in the five-tuple experiment.
    bool spread = false;
    cx5::EthernetLroConfig aggregate{};
    bool deep_lro = false;
    q.step = 1;
    if (!alloc_pd(q.pd) || (q.step = 2, !ethernet_eq_create(q, 0, vector0))) goto failure;
    // The key for sends that leave their payload in the stack's buffers. A
    // card that refuses it sends everything through the copy, as before.
    q.tx_direct_key = 0;
    if (ethernet_tx_held_release && !q.tx_direct.live) {
        if (++next_key_ == 0) ++next_key_;
        bytes = cx5::create_physical_mkey(input_, sizeof(input_), q.pd.id, next_key_);
        if (bytes && create(q.tx_direct, bytes))
            q.tx_direct_key = (q.tx_direct.id << 8) | next_key_;
        else if (transport.quarantined)
            goto failure;
    }
    // A second vector gives the odd-indexed CQs a second event queue. It must
    // exist before any completion queue names it. Without it every queue
    // falls back to EQ0; a quarantined EQ creation fails the whole pair.
    if (vector1 != 0xff && !ethernet_eq_create(q, 1, vector1)) {
        if (transport.quarantined) goto failure;
    }
    // Channels: an event queue and a vector for each receive worker after the
    // first, all of them or none.
    q.channels = 0;
    q.channel_tx = false;
    q.spare0 = false;
    if (rx_workers > 1 && rx_workers <= EthernetQueues::ethernet_rx_workers_max &&
        ethernet_channel_vectors >= rx_workers - 1 && vector0 != 0xff) {
        unsigned made = 0;
        for (unsigned worker = 1; worker < rx_workers; ++worker, ++made)
            if (!ethernet_eq_create(q, EthernetQueues::channel_eq(worker),
                                    uint8_t(ethernet_channel_vector_base + worker - 1)))
                break;
        if (made == rx_workers - 1) {
            q.channels = made;
            q.channel_tx = ethernet_channel_tx;
            q.spare0 = ethernet_spare0 && rx_workers > 1 && rx_count > rx_workers - 1;
        } else {
            if (transport.quarantined) goto failure;
            for (unsigned worker = 1; worker <= made; ++worker)
                if (!ethernet_eq_destroy(q, EthernetQueues::channel_eq(worker))) goto failure;
        }
    }
    q.step = 3;
    for (unsigned i = 0; i < tx_count; ++i) {
        TxQueue &t = q.tx_at(i);
        t.eqn = q.channel_tx && i % rx_workers ? q.eq[EthernetQueues::channel_eq(i % rx_workers)].id
                : ((i & 1) && q.eq_live[1])    ? q.eq[1].id
                                               : q.eq[0].id;
        t.uar2 = ((i & 1) && eth_uar2_mapped_);
        cq_period_ = ethernet_tx_cq_period;
        cq_count_ = ethernet_tx_cq_count;
        const bool cq_made = create_cq(
            t.cq, t.eqn, uar_page_index(t.uar2 ? eth_uar2_ : (eth_uar_.live ? eth_uar_ : uar_)), TxQueue::cq_log);
        cq_period_ = cq_count_ = 0;
        if (!cq_made) goto failure;
        if (t.sq_page.allocate(transport.mapper(), TxQueue::sq_bytes + 4096)) goto failure;
    }
    q.step = 3;
    // The deeper RX geometry is selected only by the explicit software-LRO
    // request. Ordinary RSS, hardware general/five-tuple LRO, diagnostics,
    // RDMA and TX keep the 32-entry/2 MiB layout.
    deep_lro = software_lro;
    // Only the deep software set, whose poll path expands blocks, and only
    // when the device reports the capability. Everything else is unchanged.
    // The request chooses none, the basic layout, or the device's own
    // preference: the enhanced layout where it reports that one, as Linux
    // chooses (mlx5e_build_rx_cq_param).
    q.cqe_cap = caps.valid && caps.cqe_compression;
    q.cqe_cap_enhanced = q.cqe_cap && caps.cqe_compression_enhanced;
    q.cqe_layout = deep_lro ? cx5::ethernet_cqe_layout_for(ethernet_cqe_request, q.cqe_cap, q.cqe_cap_enhanced)
                            : cx5::EthernetCqeLayout::none;
    q.cqe_compress = q.cqe_layout != cx5::EthernetCqeLayout::none;
    q.cqe_compress_timeout = uint16_t(caps.cqe_compression_timeout);
    q.cqe_compress_max = uint16_t(caps.cqe_compression_max_num);
    for (unsigned i = 0; i < rx_count; ++i) {
        RxQueue &rx = q.rx[i];
        const uint32_t eqn = q.channels && i % rx_workers ? q.eq[EthernetQueues::channel_eq(i % rx_workers)].id
                             : ((i & 1) && q.eq_live[1])  ? q.eq[1].id
                                                          : q.eq[0].id;
        rx.eqn = eqn;
        rx.uar2 = ((i & 1) && eth_uar2_mapped_);
        rx.geometry = ethernet_rx_geometry(deep_lro);
        cq_period_ = ethernet_rx_cq_period;
        cq_count_ = ethernet_rx_cq_count;
        const bool cq_made =
            create_cq(rx.cq, eqn, uar_page_index(rx.uar2 ? eth_uar2_ : (eth_uar_.live ? eth_uar_ : uar_)),
                      rx.geometry.log, rx.geometry.log <= 6, q.cqe_layout);
        cq_period_ = cq_count_ = 0;
        if (!cq_made) goto failure;
        if (rx.rq_page.allocate(transport.mapper(), rx.geometry.rq_span())) goto failure;
    }
    q.step = 4;
    bytes = cx5::encode_alloc_transport_domain(input_, sizeof(input_));
    if (!bytes || !create(q.td, bytes)) goto failure;
    q.step = 5;
    bytes = cx5::encode_create_tis(input_, sizeof(input_), q.td.id, 0, lag_port);
    if (!bytes || !create(q.tis, bytes)) goto failure;
    // Every receive queue exists and reaches ready before any traffic. Only
    // queue 0 is named by a direct TIR, so the rest stay idle until the
    // indirect table replaces it; creating them now keeps the layout fixed.
    q.step = 6;
    // One queue counter for every receive queue: it counts the packets the
    // card dropped because no buffer was posted. The queues run without it.
    header(0x771);
    (void)create(q.q_counter, 16);
    for (unsigned i = 0; i < rx_count; ++i) {
        RxQueue &rx = q.rx[i];
        // The RQ ring and page count match the selected geometry. The public
        // one-page encoder keeps its log<=8 contract; the deep log9 path uses
        // the explicit two-page form with the doorbell after both pages.
        const uint64_t rq_dbr = rx.rq_page.dma + rx.geometry.rq_dbr_offset();
        if (rx.geometry.log <= 8)
            bytes = cx5::encode_create_rq(input_, sizeof(input_), q.pd.id, rx.cq.object.id, rq_dbr, rx.rq_page.dma,
                                          rx.geometry.log);
        else
            bytes = cx5::encode_create_rq_pages(input_, sizeof(input_), q.pd.id, rx.cq.object.id, rq_dbr,
                                                rx.rq_page.dma, rx.geometry.log, rx.geometry.rq_pages());
        if (bytes && rq_ts_format_) cx5::set_bits(input_ + 32, 240, 0x1a, 2, rq_ts_format_);
        if (bytes && q.q_counter.live) input_[32 + 12] = uint8_t(q.q_counter.id); // rqc.counter_set_id
        if (!bytes || !create(rx.rq, bytes)) goto failure;
        bytes = cx5::encode_modify_rq(input_, sizeof(input_), rx.rq.id, cx5::QueueState::reset, cx5::QueueState::ready);
        if (!bytes || !call(bytes)) goto failure;
        rx.state = 1;
    }
    // RSS capacity was settled before any object existed. Do not probe again
    // here: a second result could silently turn an explicit layout into a
    // direct pair after its RQT was already sized and built.
    if (!rss) q.rqt_entries = 0;
    q.rss = rss && q.td.live;
    // Software LRO needs both receive queues and the two-entry RSS table. If
    // the firmware refused that layout, fail the pair instead of silently
    // continuing without the requested software path.
    if (lro_software && !q.rss) {
        q.fail_reason = 10;
        goto failure;
    }
    // Aggregation rides the indirect TIR, and only when the device reports
    // LRO, a minimum MSS and a timer period it accepts. The smallest
    // supported period is used; the payload ceiling is bounded by the posted
    // receive buffer, not by the 64 KiB the firmware allows.
    q.lro = false;
    q.lro_timeout = 0;
    q.lro_experimental = false;
    q.lro_general = false;
    q.lro_flow = {};
    q.lro_software = false;
    q.lro_hw_merge = false;
    q.lro_hw_merge_seen = false;
    q.lro_hw_timeout = 0;
    // The aggregate must fit one posted receive buffer: 64 KiB minus room for
    // the headers, expressed in the firmware's 256-byte units.
    q.lro_max_payload = uint8_t((65536 - 256) >> 8);
    // Merging requires the device capability. General mode merges all
    // unfragmented IPv4 TCP on the general indirect TIR; the five-tuple mode
    // merges only the named flow on a second TIR. The two are exclusive.
    if (lro && lro_delivery && q.rss && (lro_general || lro_flow.complete())) {
        if (!caps.valid) (void)query_ethernet_caps(caps);
        if (caps.valid && caps.lro_cap && caps.lro_min_mss) {
            for (unsigned period = 0; period < 4; ++period) {
                const uint32_t value = caps.lro_timer_periods[period];
                if (value && value <= 0xffff && (!q.lro_timeout || value < q.lro_timeout))
                    q.lro_timeout = uint16_t(value);
            }
            {
                uint32_t wanted = 0, longest = 0;
                for (unsigned period = 0; period < 4; ++period) {
                    const uint32_t value = caps.lro_timer_periods[period];
                    if (!value || value > 0xffff) continue;
                    if (value > longest) longest = value;
                    if (value >= 32 && (!wanted || value < wanted)) wanted = value;
                }
                q.lro_hw_timeout = uint16_t(wanted ? wanted : longest);
            }
            if (q.lro_timeout) {
                q.lro = true;
                if (lro_general) {
                    q.lro_general = true;
                    // General mode can deliver aggregates in software instead
                    // of asking any TIR to merge. The capability, timer and
                    // metadata guard above still apply; only the TIR merge
                    // fields are withheld below.
                    q.lro_software = lro_software;
                } else {
                    q.lro_experimental = true;
                    q.lro_flow = lro_flow;
                }
            }
        }
    }
    // An explicit software request must actually negotiate. A missing LRO
    // capability, minimum MSS, refused query or unusable timer leaves
    // q.lro_software false. Unwind through the normal ownership failure path
    // instead of leaving a plain RSS pair that silently ignored the request.
    if (lro_software && !q.lro_software) {
        q.fail_reason = 11;
        goto failure;
    }
    // LRO is a per-RQ property, and a later TIR's settings replace an earlier
    // TIR's for every physical RQ it names. The direct fallback names RQ0 and
    // is created after the indirect TIR, so in general mode it must carry
    // precisely the same merge settings or it turns RQ0's aggregation off
    // while RQ1 keeps merging. One configuration object feeds the general
    // pair and the dedicated five-tuple TIR.
    // Software LRO keeps every TIR free of merge fields. The five-tuple path
    // still needs its dedicated direct TIR, and the hardware general path
    // still needs both RQ0 TIRs configured identically.
    if ((q.lro_general && !q.lro_software) || q.lro_experimental) {
        aggregate.merge_mask = 1;
        aggregate.timeout_usecs = q.lro_timeout;
        aggregate.max_payload = q.lro_max_payload;
        if (q.lro_general) general_merge = &aggregate;
    }
    q.step = 7;
    if (q.rss) {
        // The five-tuple experiment reserves RQ1 for the selected flow. Its
        // ordinary TCP table therefore names only RQ0, as a single-entry RQT
        // (the form mlx5e uses for a one-queue table), so no other flow can
        // inherit the merge state that the dedicated RQ1 TIR sets. Ordinary
        // RSS and the general mode publish the effective table built above.
        unsigned rqt_queues = q.rqt_entries;
        if (q.lro_experimental) rqt_queues = 1;
        if (!rqt_queues || rqt_queues > EthernetQueues::ethernet_rqt_entries_max) {
            q.fail_reason = 1;
            goto failure;
        }
        // Publish the table actually built: the five-tuple path deliberately
        // narrows the ordinary table to one entry.
        q.rqt_entries = rqt_queues;
        spread = rqt_queues > 1;
        if (q.spare0 && rqt_queues > 1) {
            // Only the channels' queues, in turn.
            unsigned next = 0;
            for (unsigned i = 0; i < rqt_queues; ++i) {
                while (next % q.rx_workers == 0)
                    next = (next + 1) % q.rx_count;
                ethernet_rqt_[i] = q.rx[next].rq.id;
                next = (next + 1) % q.rx_count;
            }
        } else
            for (unsigned i = 0; i < rqt_queues; ++i)
                ethernet_rqt_[i] = q.rx[i % q.rx_count].rq.id;
        bytes = cx5::encode_create_rqt(input_, sizeof(input_), ethernet_rqt_, rqt_queues);
        if (!bytes) {
            q.fail_reason = 1;
            goto failure;
        }
        if (!create(q.rqt, bytes)) {
            q.fail_reason = 2;
            goto failure;
        }
        for (unsigned word = 0; word < 4; ++word)
            q.rqt_out[word] = cx5::read_be32(output_ + word * 4);
    }
    if (q.rss) {
        // The selector hashes source and destination address plus both ports
        // of an unfragmented IPv4 TCP header. The key is fixed in the driver
        // so a flow keeps its queue across restarts.
        cx5::EthernetRssConfig config{};
        memcpy(config.key, ethernet_rss_key, sizeof ethernet_rss_key);
        config.selected_fields = 0x0f; // src IP, dst IP, L4 source, L4 destination
        // General mode puts the merge fields on this general TCP TIR; the
        // five-tuple mode leaves it unlabelled and uses tir_merge below.
        bytes = cx5::encode_create_tir_indirect(input_, sizeof(input_), q.td.id, q.rqt.id, config, general_merge);
        if (!bytes) {
            q.fail_reason = 3;
            goto failure;
        }
    } else {
        bytes = cx5::encode_create_tir(input_, sizeof(input_), q.td.id, q.rx[0].rq.id);
        if (!bytes) {
            q.fail_reason = 4;
            goto failure;
        }
    }
    if (!create(q.tir, bytes)) {
        q.fail_reason = 5;
        goto failure;
    }
    if (q.rss) {
        // The fallback reaches the same RQ0 the indirect table includes, so
        // it repeats the indirect TIR's merge settings in general mode. With
        // merging off this pointer is null and the bytes are unchanged.
        bytes = cx5::encode_create_tir(input_, sizeof(input_), q.td.id, q.rx[0].rq.id, general_merge);
        if (!bytes) {
            q.fail_reason = 6;
            goto failure;
        }
        if (!create(q.tir_fallback, bytes)) {
            q.fail_reason = 7;
            goto failure;
        }
    }
    if (spread) {
        // These name the same receive queues, so they repeat the indirect
        // TIR's merge settings for the same reason the fallback does.
        cx5::EthernetRssConfig config{};
        memcpy(config.key, ethernet_rss_key, sizeof ethernet_rss_key);
        config.selected_fields = 0x0f;
        for (unsigned i = 0; i < EthernetQueues::spread_count; ++i) {
            const auto kind = EthernetQueues::spread_kinds[i];
            config.ipv6 = kind.ethertype == cx5::ethernet_ipv6_ethertype;
            config.udp = kind.protocol == 17;
            bytes = cx5::encode_create_tir_indirect(input_, sizeof(input_), q.td.id, q.rqt.id, config, general_merge);
            if (!bytes || !create(q.tir_spread[i], bytes)) {
                q.fail_reason = 12;
                goto failure;
            }
        }
    }
    if (q.lro_experimental) {
        // RQ1 belongs exclusively to the selected tuple, so a direct TIR
        // scopes the merge settings to that queue instead of enabling LRO for
        // every flow in a shared RQT. The rule forwards the exact tuple, so
        // no RSS key or selector is needed on this path.
        bytes = cx5::encode_create_tir(input_, sizeof(input_), q.td.id, q.rx[1].rq.id, &aggregate);
        if (!bytes || !create(q.tir_merge, bytes)) goto failure;
    }
    q.step = 8;
    for (unsigned i = 0; i < tx_count; ++i) {
        TxQueue &t = q.tx_at(i);
        bytes = cx5::encode_create_sq_pages(input_, sizeof(input_), q.pd.id, t.cq.object.id, q.tis.id,
                                            uar_page_index(t.uar2 ? eth_uar2_ : (eth_uar_.live ? eth_uar_ : uar_)),
                                            t.sq_page.dma + TxQueue::sq_bytes, t.sq_page.dma, TxQueue::sq_log,
                                            TxQueue::sq_pages);
        if (bytes && sq_ts_format_) cx5::set_bits(input_ + 32, 240, 0x1a, 2, sq_ts_format_);
        if (!bytes || !create(t.sq, bytes)) goto failure;
        bytes = cx5::encode_modify_sq(input_, sizeof(input_), t.sq.id, cx5::QueueState::reset, cx5::QueueState::ready);
        if (!bytes || !call(bytes)) goto failure;
        t.state = 1;
    }
    // A created queue pair is a fresh generation: no diagnostic sequence, no
    // stale completion counters and no previous ip admission.
    q.ip_used = false;
    q.tx_active = 0;
    for (unsigned i = 0; i < tx_count; ++i) {
        TxQueue &t = q.tx_at(i);
        t.sent = t.completed = t.consumer = t.producer = 0;
        t.done_packets = t.done_bytes = t.ip_bytes = 0;
        t.errors = 0;
    }
    for (unsigned i = 0; i < rx_count; ++i) {
        auto &rx = q.rx[i];
        rx.consumer = rx.harvest = rx.producer = rx.next = 0;
        rx.cqe_block = cx5::EthernetCqeBlock{};
        rx.cqe_blocks = rx.cqe_block_packets = rx.cqe_block_refused = 0;
        rx.accepted = rx.malformed = rx.sequence_errors = 0;
        rx.malformed_short = rx.malformed_long = rx.malformed_foreign = 0;
        rx.csum_ipv4 = rx.csum_ipv6 = rx.frag_seen = rx.frag_claimed = 0;
        rx.queued = rx.dropped = rx.completions = rx.interrupts = 0;
        rx.bytes = 0;
        rx.lro_aggregates = rx.lro_segments = rx.lro_rejected = 0;
        rx.lro_seal_failures = 0;
        rx.lro_bytes = 0;
        rx.lro_last_seq = 0;
        rx.lro_last_bytes = 0;
        rx.lro_last_segments = 0;
        rx.lro_last_psh = 0;
        rx.hw_lro = {};
        rx.fault = false;
    }
    q.rx_live = false;
    for (unsigned i = 0; i < tx_count; ++i) {
        q.tx_at(i).fault = false;
        ethernet_tx_ring_drop(q.tx_at(i));
    }
    q.rx_ring.clear();
    q.mode = EthernetQueues::Mode::off;
    q.live = true;
    return true;
failure:
    q.last_error = transport.last; // still the failing command at this label
    q.failed_td = q.td.id;
    q.failed_tis = q.tis.id;
    q.failed_rqt = q.rqt.id;
    q.failed_rq = 0;
    for (unsigned i = 0; i < q.rx_count; ++i)
        if (q.rx[i].rq.live) q.failed_rq = q.rx[i].rq.id;
    q.failed_tir = q.tir.id;
    q.failed_sq = q.tx[0].sq.id;
    // A quarantined transport may have accepted a command whose completion we
    // never saw, including a CQ whose buffer is now reachable. Ordinary
    // unwind would free that buffer; retain everything instead and let the
    // failed-state path keep the driver resident.
    if (transport.quarantined && !transport.detached()) return false;
    if (!ethernet_destroy(q)) transport.quarantined = true;
    return false;
}

// Device merging on a running software-LRO set, on or off: every TIR that
// names the set's queues is changed alike, because the setting is a property
// of the receive queue and the last TIR written decides it. A refusal part
// of the way through is undone; if that fails too the set is left with
// merging accepted (lro_hw_merge_seen), which is safe either way.
// QUERY_Q_COUNTER: packets the card dropped on these receive queues for
// want of a posted buffer, since the queues were made.
bool Hca::ethernet_out_of_buffer(EthernetQueues &q, uint32_t &dropped) {
    if (!q.owned || !q.q_counter.live || transport.quarantined) return false;
    header(0x773);
    input_[31] = uint8_t(q.q_counter.id);
    if (!call(32, 256)) return false;
    dropped = cx5::read_be32(output_ + 0x30);
    return true;
}
bool Hca::ethernet_lro_merge(EthernetQueues &q, bool on) {
    if (!q.owned || !q.live || !q.lro || !q.lro_general || !q.lro_software || q.lro_experimental || !q.rss ||
        !q.lro_hw_timeout || !q.lro_max_payload || transport.quarantined)
        return false;
    if (q.lro_hw_merge == on) return true;
    cx5::EthernetLroConfig merge{};
    merge.merge_mask = 1;
    merge.timeout_usecs = q.lro_hw_timeout;
    merge.max_payload = q.lro_max_payload;
    HardwareObject *tirs[2 + EthernetQueues::spread_count];
    unsigned count = 0;
    tirs[count++] = &q.tir;
    tirs[count++] = &q.tir_fallback;
    for (auto &tir : q.tir_spread)
        tirs[count++] = &tir;
    auto write = [&](HardwareObject &tir, bool merging) {
        if (!tir.live) return true;
        const size_t bytes = cx5::encode_modify_tir_lro(input_, sizeof(input_), tir.id, merging ? &merge : nullptr);
        return bytes && call(bytes);
    };
    // Aggregates are accepted before the first TIR asks for them and until
    // the set is rebuilt.
    if (on) q.lro_hw_merge_seen = true;
    q.lro_hw_merge = on;
    for (unsigned i = 0; i < count; ++i) {
        if (write(*tirs[i], on)) continue;
        for (unsigned back = 0; back < i; ++back)
            (void)write(*tirs[back], !on);
        q.lro_hw_merge = !on;
        return false;
    }
    return true;
}

// Destroy the Ethernet queues in dependency order. Stops at the first step
// the card does not confirm and returns false with everything below it
// still live, because the firmware may still read those buffers.
bool Hca::ethernet_destroy(EthernetQueues &q) {
    if (!q.owned) return true;
    // While the transport is quarantined, no destroy can be confirmed. A
    // timed-out queue may never have acquired an object ID, so freeing its
    // buffer here would release DMA the firmware can still reach.
    if (transport.quarantined && !transport.detached()) return false;
    // Stop at the first unconfirmed step: a queue reset/destroy refusal means
    // firmware may still read the queue or DMA pages, so nothing below it may
    // be released. The objects stay live for a retry or for quarantine.
    // A direct TIR names the RQ, so remove it before the RQ. Linux's trap
    // queue, the closest analogue to this inline-RQN TIR, does the same; its
    // channel TIRs use RQTs and can therefore outlive their RQs. TIS and TD
    // follow their dependent queues.
    if (!destroy(q.tir, cx5::cmd_destroy_tir)) return false;
    if (!destroy(q.tir_merge, cx5::cmd_destroy_tir)) return false;
    // The fallback TIR names the same RQ directly; the RQT is only reachable
    // through the indirect TIR, so both go before any receive queue.
    if (!destroy(q.tir_fallback, cx5::cmd_destroy_tir)) return false;
    for (auto &tir : q.tir_spread)
        if (!destroy(tir, cx5::cmd_destroy_tir)) return false;
    if (!destroy(q.rqt, cx5::cmd_destroy_rqt)) return false;
    for (unsigned i = q.tx_count; i-- > 0;) {
        TxQueue &t = q.tx_at(i);
        if (!transport.detached()) {
            if (t.sq.live && t.state == 1) {
                size_t bytes = cx5::encode_modify_sq(input_, sizeof(input_), t.sq.id, cx5::QueueState::ready,
                                                     cx5::QueueState::reset);
                if (!bytes || !call(bytes)) return false;
                t.state = 0;
            }
        }
        if (!destroy(t.sq, cx5::cmd_destroy_sq)) return false;
        // The card can no longer read what this queue's sends pointed at.
        ethernet_tx_drop_held(t);
    }
    if (!ethernet_tx_release(q)) return false;
    // This path may sleep: what the staging rings held by reference goes.
    ethernet_tx_orphans_free();
    for (unsigned i = q.rx_count; i-- > 0;) {
        RxQueue &rx = q.rx[i];
        if (!transport.detached()) {
            if (rx.rq.live && rx.state == 1) {
                size_t bytes = cx5::encode_modify_rq(input_, sizeof(input_), rx.rq.id, cx5::QueueState::ready,
                                                     cx5::QueueState::reset);
                if (!bytes || !call(bytes)) return false;
                rx.state = 0;
            }
        }
        if (!destroy(rx.rq, cx5::cmd_destroy_rq)) return false;
    }
    if (!ethernet_rx_release(q)) return false;
    if (!destroy(q.q_counter, 0x772)) return false;
    if (!destroy(q.tis, cx5::cmd_destroy_tis)) return false;
    if (!destroy(q.td, cx5::cmd_dealloc_transport_domain)) return false;
    // A receive CQ is destroyed after its pool is released, and every CQ
    // before the event queue that reported it.
    for (unsigned i = 0; i < q.rx_count; ++i)
        if (!destroy_cq(q.rx[i].cq)) return false;
    for (unsigned i = 0; i < q.tx_count; ++i)
        if (!destroy_cq(q.tx_at(i).cq)) return false;
    for (unsigned index = EthernetQueues::ethernet_eq_count; index-- > 0;)
        if (!ethernet_eq_destroy(q, index)) return false;
    for (unsigned i = 0; i < q.tx_count; ++i)
        if (q.tx_at(i).sq_page.release()) return false;
    for (unsigned i = 0; i < q.rx_count; ++i)
        if (q.rx[i].rq_page.release()) return false;
    if (!destroy(q.tx_direct, 0x202)) return false;
    q.tx_direct_key = 0;
    if (!dealloc_pd(q.pd)) return false;
    // The generation is fully torn down; only now may the extra transmit
    // backing be freed. tx_count guards every accessor above.
    for (auto &extra : q.tx_extra) {
        ethernet_tx_free(extra);
        extra = nullptr;
    }
    for (auto &ring : q.rx_shard_extra) {
        ethernet_rx_ring_free(ring);
        ring = nullptr;
    }
    q.rx_workers = 0;
    q.channels = 0;
    q.channel_tx = false;
    q.spare0 = false;
    q.rx_count = 0;
    q.tx_count = 0;
    q.rqt_entries = 0;
    q.rss = q.tss = false;
    q.tx_rr = q.rx_rr = 0;
    q.tx_active = 0;
    q.owned = false;
    q.live = false;
    q.mode = EthernetQueues::Mode::off;
    q.rx_poll_managed = false;
    q.rx_poll_policy = cx5::RxPollPolicy{};
    return true;
}

// Build the port's receive steering: the flow table, its groups (port
// addresses, layer-4 rules, MAC rules) and the first entries, sending the
// port's own traffic to the given queues. Undoes what it made on failure.
bool Hca::ethernet_steer(EthernetSteering &st, const EthernetQueues &queues, cx5::EthernetSteeringScope scope) {
    if (st.live || st.owned || !queues.live || !queues.tir.live || !transport.ready() || !transport.initialized ||
        transport.quarantined)
        return false;
    st.owned = true;
    st.entry_count = 0;
    st.scope = scope;
    // Declared before the first goto: the MAC group starts at zero unless the
    // low range belongs to the L4 group.
    uint16_t mac_first = 0;
    uint16_t l4_first = cx5::ethernet_l4_entry_first;
    const uint16_t l4_last = cx5::ethernet_l4_entry_last;
    if (queues.lro_experimental && queues.tir_merge.live) {
        // The port group owns 0..3; the L4 group keeps 4..7.
        l4_first = cx5::ethernet_experimental_l4_entry_first;
    }
    st.step = 1;
    size_t bytes = 0;
    // Two levels down and named the first table, so that a table of process
    // rules can go ahead of it later. A device that refuses either gets the
    // table at the top, where it is the first table without being named.
    st.table_level = 0;
    for (unsigned attempt = 0; attempt < 2; ++attempt) {
        const unsigned level = attempt ? 0 : cx5::ethernet_port_table_level;
        bytes = cx5::encode_create_flow_table(input_, sizeof(input_), cx5::ethernet_flow_table_log_size, level);
        bool made = bytes && create(st.table, bytes);
        if (made && (level || root_named)) {
            made = receive_root(st.table.id);
            if (made) root_named = true;
        } else if (made)
            made = receive_root(st.table.id, false);
        if (made) {
            st.table_level = uint8_t(level);
            port_table_level = uint8_t(level);
            break;
        }
        if (!level || !(transport.last.completed == 1 && transport.last.firmware_status) || transport.quarantined)
            goto failure;
        if (st.table.live) {
            receive_root_gone(st.table.id);
            bytes = cx5::encode_destroy_flow_table(input_, sizeof(input_), st.table.id);
            if (!bytes || !call(bytes)) goto failure;
            st.table = {};
            --transport.resources;
        }
    }
    if (!st.table.live) goto failure;
    st.step = 2;
    // With RSS the low range is a separate L4 group, matched first, so only
    // an unfragmented TCP or UDP frame can enter it. Without RSS there is
    // one group over the whole range, exactly as before, which is the
    // rollback path.
    mac_first = queues.rss ? cx5::ethernet_mac_entry_first : 0;
    if (queues.lro_experimental && queues.tir_merge.live) {
        // Created before the L4 group so it outranks it: an earlier group in
        // this table matches first, and only this five-tuple may merge.
        bytes = cx5::encode_create_tcp_flow_group(input_, sizeof(input_), st.table.id, cx5::ethernet_port_entry_first,
                                                  cx5::ethernet_port_entry_last);
        if (!bytes || !create(st.group_port, bytes)) goto failure;
        st.tir_merge = queues.tir_merge.id;
    }
    if (queues.rss) {
        bytes = cx5::encode_create_ip_proto_group(input_, sizeof(input_), st.table.id, l4_first, l4_last, 6);
        if (!bytes || !create(st.group_l4, bytes)) goto failure;
    }
    bytes = cx5::encode_create_mac_group(input_, sizeof(input_), st.table.id, mac_first,
                                         cx5::ethernet_flow_entry_limit - 1);
    if (!bytes || !create(st.group, bytes)) goto failure;
    // The processes' groups are made when a process first asks for one.
    for (auto &entry : st.wide)
        entry = {};
    st.rest_own = false;
    ethernet_promiscuous_ = false;
    // The forwarding destination belongs to this queue set; only a live TIR
    // may be referenced by a new rule. With RSS active the L4 rules use the
    // indirect TIRs and everything else the direct one.
    st.tir = queues.tir_fallback.live ? queues.tir_fallback.id : queues.tir.id;
    st.step = 3;
    // The diagnostic stage installs exactly the G3 rule: the port address and
    // the experimental EtherType. Ordinary protocol rules are added only when
    // the data path is admitted, so the stages stay isolated.
    if (!ethernet_install_entry(st, mac, cx5::ethernet_steering_ethertype, true)) goto failure;
    if (scope != cx5::EthernetSteeringScope::diagnostic) {
        st.step = 4;
        if (!ethernet_install_entry(st, mac, cx5::ethernet_arp_ethertype, true) ||
            !ethernet_install_entry(st, mac, cx5::ethernet_ipv4_ethertype, true))
            goto failure;
        // These rules sit in the higher-priority group, so TCP and UDP reach
        // the indirect TIRs while ICMP and fragments fall through to the rule
        // above.
        if (queues.rss && !ethernet_install_l4_entry(st, mac, cx5::ethernet_ipv4_ethertype, 6, queues.tir.id))
            goto failure;
        if (!ethernet_install_spread(st, queues, cx5::ethernet_ipv4_ethertype)) goto failure;
        if (queues.lro_experimental && queues.tir_merge.live && !ethernet_install_port_entry(st, mac, queues.lro_flow))
            goto failure;
        static const uint8_t broadcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
        if (!ethernet_install_entry(st, broadcast, cx5::ethernet_arp_ethertype, true) ||
            !ethernet_install_entry(st, broadcast, cx5::ethernet_ipv4_ethertype, true))
            goto failure;
    }
    // IPv6 is separable so the first hardware gate can compare ARP/IPv4
    // against the RDMA baseline before the IPv6 rules exist at all.
    if (scope == cx5::EthernetSteeringScope::ipv6) {
        st.step = 5;
        static const uint8_t broadcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
        static const uint8_t all_nodes[6] = {0x33, 0x33, 0, 0, 0, 1};
        uint8_t solicited[6]{};
        // From the card's own address whatever the port uses now: the stack
        // joins the group of each address it has, and its list is kept apart
        // from this one by the same address (managed_multicast.hpp).
        cx5::ethernet_solicited_node_mac(permanent_mac + 3, solicited);
        if (!ethernet_install_entry(st, mac, cx5::ethernet_ipv6_ethertype, true) ||
            !ethernet_install_entry(st, broadcast, cx5::ethernet_ipv6_ethertype, true) ||
            !ethernet_install_entry(st, all_nodes, cx5::ethernet_ipv6_ethertype, true) ||
            !ethernet_install_entry(st, solicited, cx5::ethernet_ipv6_ethertype, true) ||
            !ethernet_install_spread(st, queues, cx5::ethernet_ipv6_ethertype))
            goto failure;
    }
    st.entry_set = true;
    st.live = true;
    return true;
failure:
    st.last_error = transport.last; // the failing command, before unwind
    if (!ethernet_unsteer(st)) transport.quarantined = true;
    return false;
}

int Hca::ethernet_entry_index(const EthernetSteering &st, const uint8_t destination[6], uint16_t ethertype) const {
    for (uint16_t slot = 0; slot < st.entry_count; ++slot)
        if (st.entries[slot].ethertype == ethertype && !memcmp(st.entries[slot].mac, destination, 6))
            return int(st.entries[slot].index);
    return -1;
}

bool Hca::user_object_number(const UserContext &context, uint32_t handle, uint16_t destroy, uint32_t &number) const {
    number = 0;
    if (!context.uctx.live || !handle || handle > context.capacity || !destroy ||
        context.objects[handle - 1].destroy != destroy)
        return false;
    number = context.objects[handle - 1].id;
    return true;
}
bool Hca::user_flow_counter(const UserContext &context, uint32_t handle, uint32_t offset, uint32_t &number) const {
    uint32_t first = 0;
    if (!user_object_number(context, handle, cx5::flow_counter_destroy_opcode, first)) return false;
    const uint32_t count = context.objects[handle - 1].aux ? context.objects[handle - 1].aux : 1u;
    if (offset >= count || first > UINT32_MAX - offset) {
        number = 0;
        return false;
    }
    number = first + offset;
    return true;
}
bool Hca::transmit_root_end() {
    if (tx_root_.rules) return true;
    if (transport.detached()) {
        if (tx_root_.group.live) {
            tx_root_.group = {};
            --transport.resources;
        }
        if (tx_root_.table.live) {
            tx_root_.table = {};
            --transport.resources;
        }
        return true;
    }
    if (!tx_root_.table.live) return true;
    if (transport.quarantined || !transport.ready()) return false;
    if (tx_root_.group.live) {
        const size_t bytes =
            cx5::encode_destroy_flow_group(input_, sizeof(input_), tx_root_.table.id, tx_root_.group.id);
        if (!bytes || !cx5::flow_command_transmit(input_, bytes) || !call(bytes)) return false;
        tx_root_.group = {};
        --transport.resources;
    }
    // With its table gone the port sends as it did before there was one.
    const size_t bytes = cx5::encode_destroy_flow_table(input_, sizeof(input_), tx_root_.table.id);
    if (!bytes || !cx5::flow_command_transmit(input_, bytes) || !call(bytes)) return false;
    tx_root_.table = {};
    --transport.resources;
    return true;
}
bool Hca::transmit_rule_add(uint32_t sqn, uint32_t table, uint16_t &index) {
    index = 0;
    if (!sqn || sqn > 0xffffff || !table || table > 0xffffff || transport.quarantined || !transport.ready() ||
        !transport.initialized)
        return false;
    unsigned slot = cx5::ethernet_transmit_entries;
    for (unsigned i = 0; i < cx5::ethernet_transmit_entries; ++i) {
        if (tx_root_.sqn[i] == sqn) return false; // one way out per send queue
        if (!tx_root_.sqn[i] && slot == cx5::ethernet_transmit_entries) slot = i;
    }
    if (slot == cx5::ethernet_transmit_entries) return false;
    // What was refused, not what taking the empty table away again says.
    auto failed = [&]() {
        const cx5_command_result last = transport.last;
        (void)transmit_root_end();
        transport.last = last;
        return false;
    };
    size_t bytes = 0;
    if (!tx_root_.table.live) {
        bytes = cx5::encode_create_transmit_table(input_, sizeof(input_));
        if (!bytes || !create(tx_root_.table, bytes)) return failed();
    }
    if (!tx_root_.group.live) {
        bytes = cx5::encode_create_source_queue_group(input_, sizeof(input_), tx_root_.table.id);
        if (!bytes || !create(tx_root_.group, bytes)) return failed();
    }
    if (!tx_root_.rules) {
        // Named the first transmit table, as Linux names every first table.
        bytes = cx5::encode_set_flow_table_root(input_, sizeof(input_), tx_root_.table.id);
        if (!bytes || !cx5::flow_command_transmit(input_, bytes) || !call(bytes)) return failed();
    }
    bytes = cx5::encode_set_source_queue_entry(input_, sizeof(input_), tx_root_.table.id, tx_root_.group.id,
                                               uint16_t(slot), sqn, table);
    if (!bytes || !call(bytes)) return failed();
    tx_root_.sqn[slot] = sqn;
    ++tx_root_.rules;
    index = uint16_t(slot + 1);
    return true;
}
bool Hca::transmit_rule_remove(uint16_t index) {
    if (index && index <= cx5::ethernet_transmit_entries && tx_root_.sqn[index - 1]) {
        if (!transport.detached()) {
            if (transport.quarantined || !transport.ready() || !tx_root_.table.live) return false;
            const size_t bytes =
                cx5::encode_delete_flow_entry(input_, sizeof(input_), tx_root_.table.id, uint16_t(index - 1));
            if (!bytes || !cx5::flow_command_transmit(input_, bytes) || !call(bytes)) return false;
        }
        tx_root_.sqn[index - 1] = 0;
        --tx_root_.rules;
    }
    // The last one: the table goes too. Asked again until it has.
    return transmit_root_end();
}
bool Hca::ethernet_process_rule_add(EthernetSteering &st, const uint8_t destination[6], uint16_t ethertype,
                                    uint32_t tirn) {
    const bool to_table = tirn == to_match_table;
    if (!st.owned || !st.live || !st.table.live || !st.group.live || !destination || (tirn > 0xffffff && !to_table) ||
        (to_table && ethertype) || transport.quarantined || !transport.ready() || !transport.initialized)
        return false;
    if (to_table && !ethernet_match_table(st)) {
        st.last_error = transport.last;
        return false;
    }
    if (!ethertype) {
        const uint8_t none[6] = {};
        const bool rest = !memcmp(destination, none, 6);
        const unsigned last = EthernetSteering::process_entries - 1;
        unsigned slot = last;
        // The group is made on first use and stays until the table goes.
        HardwareObject &group = rest ? st.group_rest : st.group_wide;
        if (!group.live) {
            const size_t made = rest ? cx5::encode_create_any_group(input_, sizeof(input_), st.table.id,
                                                                    cx5::ethernet_rest_entry, cx5::ethernet_rest_entry)
                                     : cx5::encode_create_mac_group(input_, sizeof(input_), st.table.id,
                                                                    cx5::ethernet_process_entry_first,
                                                                    cx5::ethernet_process_entry_last, 0);
            if (!made || !create(group, made)) {
                st.last_error = transport.last;
                return false;
            }
        }
        if (rest) {
            if (st.wide[last].used) return false;
        } else {
            for (unsigned i = 0; i < last; ++i) {
                if (st.wide[i].used) {
                    if (!memcmp(st.wide[i].mac, destination, 6)) return false;
                } else if (slot == last)
                    slot = i;
            }
            if (slot == last) return false;
        }
        const uint16_t index = rest ? cx5::ethernet_rest_entry : uint16_t(cx5::ethernet_process_entry_first + slot);
        const uint32_t target = to_table ? 0 : tirn;
        const size_t bytes =
            rest ? cx5::encode_set_flow_entry_any(input_, sizeof(input_), st.table.id, st.group_rest.id, index, target)
                 : cx5::encode_set_flow_entry(input_, sizeof(input_), st.table.id, st.group_wide.id, index, destination,
                                              0, target);
        if (!bytes || (to_table && !cx5::flow_entry_to_table(input_, bytes, st.match_table.id)) || !call(bytes)) {
            st.last_error = transport.last;
            return false;
        }
        st.wide[slot].used = true;
        st.wide[slot].index = index;
        memcpy(st.wide[slot].mac, destination, 6);
        return true;
    }
    // Never over a rule that exists: the port's own traffic stays the port's.
    if (ethernet_entry_index(st, destination, ethertype) >= 0) return false;
    if (!ethernet_install_entry(st, destination, ethertype, true, tirn, true)) {
        st.last_error = transport.last;
        return false;
    }
    return true;
}
bool Hca::ethernet_match_table(EthernetSteering &st) {
    if (st.match_table.live) return true;
    if (!st.owned || !st.table.live || transport.quarantined || !transport.ready()) return false;
    const size_t bytes =
        cx5::encode_create_flow_table(input_, sizeof(input_), cx5::ethernet_match_table_log_size, st.table_level + 1u);
    return bytes && create(st.match_table, bytes);
}
bool Hca::ethernet_claim(EthernetSteering &st) {
    if (st.claimed) return true;
    if (st.ahead) return false; // rules ahead of the port's are in use: not both
    if (!st.owned || !st.live || !st.table.live || transport.quarantined || !transport.ready() ||
        !transport.initialized)
        return false;
    if (!ethernet_match_table(st)) {
        st.last_error = transport.last;
        return false;
    }
    // A table beside the port's that sends everything on to the match
    // table. Firmware 16.28.2006 refuses a one-entry table there (0x3,
    // 0x31ed04), so two entries; and where it refuses that as well, the
    // match table itself is named as the first table.
    size_t bytes = cx5::encode_create_flow_table(input_, sizeof(input_), 1, 0);
    bool made = bytes && (st.claim_table.live || create(st.claim_table, bytes));
    const bool refused =
        !made && transport.last.completed == 1 && transport.last.firmware_status && !transport.quarantined;
    if (made && !st.claim_group.live) {
        bytes = cx5::encode_create_any_group(input_, sizeof(input_), st.claim_table.id, 1,
                                             1); // entry 0 is kept for the aggregate's frames
        made = bytes && create(st.claim_group, bytes);
    }
    if (made && !st.claim_entry) {
        bytes = cx5::encode_set_flow_entry_any(input_, sizeof(input_), st.claim_table.id, st.claim_group.id, 1, 0);
        made = bytes && cx5::flow_entry_to_table(input_, bytes, st.match_table.id) && call(bytes);
        st.claim_entry = made;
    }
    if (made || refused) {
        const uint32_t first = made ? st.claim_table.id : st.match_table.id;
        st.claim_way = made ? 1 : 2;
        if (made && demux_level()) {
            // Named first itself: under an aggregate both ports' frames meet it.
            claim_st = &st;
            st.claim_over = true;
            made = !lag_demux.live || claim_lacp(true);
            if (made) {
                bytes = cx5::encode_set_flow_table_root(input_, sizeof(input_), first);
                made = bytes && call(bytes);
            }
        } else
            made = receive_root(first);
    }
    if (!made) {
        // What was refused, not what the unwinding says.
        const cx5_command_result last = transport.last;
        st.claim_way = 0;
        (void)ethernet_release(st);
        transport.last = last;
        st.last_error = last;
        return false;
    }
    root_named = true;
    st.claimed = true;
    return true;
}
// End a process's whole-port claim: remove what was put ahead of the port's
// own table and make that table the first again.
bool Hca::ethernet_release(EthernetSteering &st) {
    if (transport.detached()) {
        if (st.claim_group.live) {
            st.claim_group = {};
            --transport.resources;
        }
        if (st.claim_lacp_group.live) {
            st.claim_lacp_group = {};
            --transport.resources;
        }
        if (st.claim_table.live) {
            st.claim_table = {};
            --transport.resources;
        }
        st.claim_entry = false;
        st.claimed = false;
        st.claim_way = 0;
        st.claim_over = false;
        st.claim_lacp_entry = false;
        if (claim_st == &st) claim_st = nullptr;
        return true;
    }
    if (!st.claim_table.live && !st.claimed) return true;
    if (transport.quarantined || !transport.ready()) return false;
    if (st.claimed) {
        // The port's own table first again, before the other one goes.
        if (!st.table.live) return false;
        if (st.claim_over) {
            const size_t bytes =
                cx5::encode_set_flow_table_root(input_, sizeof(input_), lag_demux.live ? lag_demux.id : st.table.id);
            if (!bytes || !call(bytes)) return false;
        } else if (!receive_root(st.table.id))
            return false;
        st.claimed = false;
        st.claim_way = 0;
        st.claim_over = false;
    }
    if (claim_st == &st) {
        if (st.claim_table.live && !claim_lacp(false)) return false;
        claim_st = nullptr;
    }
    if (!st.claim_table.live) return true;
    if (st.claim_lacp_group.live) {
        const size_t bytes =
            cx5::encode_destroy_flow_group(input_, sizeof(input_), st.claim_table.id, st.claim_lacp_group.id);
        if (!bytes || !call(bytes)) return false;
        st.claim_lacp_group = {};
        --transport.resources;
    }
    if (st.claim_entry) {
        const size_t bytes = cx5::encode_delete_flow_entry(input_, sizeof(input_), st.claim_table.id, 1);
        if (!bytes || !call(bytes)) return false;
        st.claim_entry = false;
    }
    if (st.claim_group.live) {
        const size_t bytes =
            cx5::encode_destroy_flow_group(input_, sizeof(input_), st.claim_table.id, st.claim_group.id);
        if (!bytes || !call(bytes)) return false;
        st.claim_group = {};
        --transport.resources;
    }
    const size_t bytes = cx5::encode_destroy_flow_table(input_, sizeof(input_), st.claim_table.id);
    if (!bytes || !call(bytes)) return false;
    st.claim_table = {};
    --transport.resources;
    return true;
}
bool Hca::ethernet_ahead(EthernetSteering &st) {
    if (st.ahead) return true;
    if (!st.owned || !st.live || !st.table.live || st.claimed || st.table_level <= cx5::ethernet_ahead_table_level ||
        transport.quarantined || !transport.ready() || !transport.initialized)
        return false;
    size_t bytes = 0;
    if (!st.ahead_table.live) {
        bytes = cx5::encode_create_flow_table(input_, sizeof(input_), cx5::ethernet_match_table_log_size,
                                              cx5::ethernet_ahead_table_level);
        if (!bytes || !create(st.ahead_table, bytes)) return false;
    }
    // What no rule takes goes on to the port's table, as if this one were not there.
    if (!st.ahead_miss_group.live) {
        bytes = cx5::encode_create_any_group(input_, sizeof(input_), st.ahead_table.id, cx5::ethernet_ahead_miss_entry,
                                             cx5::ethernet_ahead_miss_entry);
        if (!bytes || !create(st.ahead_miss_group, bytes)) return false;
    }
    // Under an aggregate that is the demux table, where its level allows it; else the port's own.
    ahead_st = &st;
    const bool over = lag_demux.live && demux_level();
    if (!ahead_miss_point(over ? lag_demux.id : st.table.id)) return false;
    if (lag_demux.live && !over) {
        if (!receive_root(st.ahead_table.id)) return false; // as the demux table's next: the first port's frames only
        st.ahead_under = true;
    } else {
        bytes = cx5::encode_set_flow_table_root(input_, sizeof(input_), st.ahead_table.id);
        if (!bytes || !call(bytes)) return false;
        st.ahead_under = false;
    }
    root_named = true;
    st.ahead = true;
    return true;
}
bool Hca::ethernet_ahead_end(EthernetSteering &st) {
    if (!st.ahead) return true;
    if (!transport.detached()) {
        if (transport.quarantined || !transport.ready() || !st.table.live) return false;
        if (st.ahead_under) {
            if (!receive_root(st.table.id)) return false;
        } else {
            // The demux table first again where there is one, else the port's own.
            const size_t bytes =
                cx5::encode_set_flow_table_root(input_, sizeof(input_), lag_demux.live ? lag_demux.id : st.table.id);
            if (!bytes || !call(bytes)) return false;
        }
    }
    st.ahead = false;
    st.ahead_under = false;
    return true;
}
bool Hca::ethernet_match_add(EthernetSteering &st, const uint8_t mask[cx5::ethernet_match_bytes],
                             const uint8_t value[cx5::ethernet_match_bytes], uint32_t tirn, uint16_t &index, bool ahead,
                             const cx5::MatchAction &action) {
    index = 0;
    if (!st.owned || !st.live || !mask || !value || (!action.drop && tirn > 0xffffff) ||
        (action.tagged && action.tag > 0xffffff) || transport.quarantined || !transport.ready() ||
        !transport.initialized)
        return false;
    // A value outside its mask could never match and firmware refuses it.
    unsigned bits = 0;
    for (unsigned i = 0; i < cx5::ethernet_match_bytes; ++i) {
        if (value[i] & ~mask[i]) return false;
        bits += unsigned(__builtin_popcount(mask[i]));
    }
    // What was refused, not what putting the port's table first again says.
    auto failed = [&](bool command) {
        const cx5_command_result last = transport.last;
        if (ahead && !st.ahead_rules) (void)ethernet_ahead_end(st);
        if (command) {
            transport.last = last;
            st.last_error = last;
        }
        return false;
    };
    if (!(ahead ? ethernet_ahead(st) : ethernet_match_table(st))) return failed(true);
    HardwareObject &table = ahead ? st.ahead_table : st.match_table;
    EthernetSteering::MatchGroup *const groups = ahead ? st.ahead_groups : st.match_groups;
    // The slot with this mask. Otherwise a free one that keeps the order
    // firmware matches in: after every mask with more bits and before
    // every mask with fewer, so that the narrower rule is always met
    // first. Among those, the one nearest to where this many bits belongs.
    const int slots = int(ahead ? cx5::ethernet_ahead_slots : cx5::ethernet_match_slots);
    // Two bits a slot up to 64 bits, where most masks are, so that masks
    // of nearly the same size leave room between them; eight above that.
    const unsigned back = bits <= 64 ? (bits + 1) / 2 : 32 + (bits - 64 + 7) / 8;
    const int wanted = slots - 1 - int(back < unsigned(slots) ? back : unsigned(slots - 1));
    int slot = -1, low = 0, high = slots - 1;
    for (int i = 0; i < slots; ++i) {
        if (!groups[i].group.live) continue;
        if (!memcmp(groups[i].mask, mask, cx5::ethernet_match_bytes)) {
            slot = i;
            break;
        }
        unsigned theirs = 0;
        for (unsigned b = 0; b < cx5::ethernet_match_bytes; ++b)
            theirs += unsigned(__builtin_popcount(groups[i].mask[b]));
        if (theirs > bits && i + 1 > low) low = i + 1;
        if (theirs < bits && i - 1 < high) high = i - 1;
    }
    if (slot < 0) {
        int nearest = slots;
        for (int i = low; i <= high; ++i) {
            if (groups[i].group.live) continue;
            const int away = i > wanted ? i - wanted : wanted - i;
            if (away < nearest) {
                nearest = away;
                slot = i;
            }
        }
        if (slot < 0) return failed(false); // no place left that keeps the order
        auto &made = groups[slot];
        const uint32_t first = uint32_t(slot) * cx5::ethernet_match_slot_entries;
        const size_t bytes = cx5::encode_create_match_group(input_, sizeof(input_), table.id, first,
                                                            first + cx5::ethernet_match_slot_entries - 1, mask);
        if (!bytes || !create(made.group, bytes)) return failed(true);
        memcpy(made.mask, mask, cx5::ethernet_match_bytes);
        made.used = 0;
    }
    auto &group = groups[slot];
    if (group.used == ~0ull) return failed(false);
    const unsigned entry = unsigned(__builtin_ctzll(~group.used));
    const uint32_t at = uint32_t(slot) * cx5::ethernet_match_slot_entries + entry;
    const size_t bytes =
        cx5::encode_set_match_entry(input_, sizeof(input_), table.id, group.group.id, at, value, tirn, action);
    if (bytes && action.to_table && (action.drop || !cx5::flow_entry_to_table(input_, bytes, tirn)))
        return failed(false);
    if (!bytes || !call(bytes)) return failed(true);
    group.used |= 1ull << entry;
    index = uint16_t(at + 1);
    if (ahead) {
        index |= cx5::ethernet_match_ahead;
        ++st.ahead_rules;
    }
    return true;
}
bool Hca::ethernet_match_remove(EthernetSteering &st, uint16_t index) {
    const bool ahead = (index & cx5::ethernet_match_ahead) != 0;
    index &= uint16_t(~cx5::ethernet_match_ahead);
    const unsigned slots = ahead ? cx5::ethernet_ahead_slots : cx5::ethernet_match_slots;
    if (!index || index > slots * cx5::ethernet_match_slot_entries) return true;
    const unsigned at = index - 1u;
    HardwareObject &table = ahead ? st.ahead_table : st.match_table;
    auto &group = (ahead ? st.ahead_groups : st.match_groups)[at / cx5::ethernet_match_slot_entries];
    const uint64_t bit = 1ull << (at % cx5::ethernet_match_slot_entries);
    if (!group.group.live || !(group.used & bit) || !table.live) return true; // went with the table
    if (!transport.detached()) {
        if (transport.quarantined || !transport.ready()) return false;
        const size_t bytes = cx5::encode_delete_flow_entry(input_, sizeof(input_), table.id, uint16_t(at));
        if (!bytes || !call(bytes)) {
            st.last_error = transport.last;
            return false;
        }
    }
    group.used &= ~bit;
    // The last rule ahead of the port's: the port's table is the first again.
    if (ahead && st.ahead_rules && !--st.ahead_rules) return ethernet_ahead_end(st);
    return true;
}
bool Hca::ethernet_process_rule_remove(EthernetSteering &st, const uint8_t destination[6], uint16_t ethertype) {
    if (!destination) return false;
    if (!ethertype) {
        for (auto &entry : st.wide) {
            if (!entry.used || memcmp(entry.mac, destination, 6)) continue;
            if (st.rest_own && &entry == &st.wide[EthernetSteering::process_entries - 1]) continue; // the system's
            if (st.table.live && !transport.detached()) {
                if (transport.quarantined || !transport.ready()) return false;
                const size_t bytes = cx5::encode_delete_flow_entry(input_, sizeof(input_), st.table.id, entry.index);
                if (!bytes || !call(bytes)) {
                    st.last_error = transport.last;
                    return false;
                }
            }
            entry = {};
        }
        return true;
    }
    uint16_t slot = 0;
    for (; slot < st.entry_count; ++slot)
        if (st.entries[slot].foreign && st.entries[slot].ethertype == ethertype &&
            !memcmp(st.entries[slot].mac, destination, 6))
            break;
    if (slot == st.entry_count || !st.table.live) return true; // went with the table
    if (!transport.detached()) {
        if (transport.quarantined || !transport.ready()) return false;
        const size_t bytes = cx5::encode_delete_flow_entry(input_, sizeof(input_), st.table.id, st.entries[slot].index);
        if (!bytes || !call(bytes)) {
            st.last_error = transport.last;
            return false;
        }
    }
    for (uint16_t move = slot + 1; move < st.entry_count; ++move)
        st.entries[move - 1] = st.entries[move];
    --st.entry_count;
    st.entry_set = st.entry_count != 0;
    return true;
}
// One rule in the MAC group: frames to `destination` (and of `ethertype`
// when given) go to a receive interface.
bool Hca::ethernet_install_entry(EthernetSteering &st, const uint8_t destination[6], uint16_t ethertype, bool mandatory,
                                 uint32_t tirn, bool foreign) {
    // Ownership, not a numeric ID: only a created table and group can receive
    // a new rule. Transient TIR IDs are not usable as a liveness test.
    if (st.entry_count >= cx5::ethernet_flow_entry_limit || !st.table.live || !st.group.live) return false;
    // Smallest unused index inside this group's range keeps a rebuild
    // deterministic while leaving the L4 range to the other group.
    uint16_t index = st.group_l4.live ? cx5::ethernet_mac_entry_first : 0;
    for (;;) {
        bool used = false;
        for (uint16_t slot = 0; slot < st.entry_count; ++slot)
            if (st.entries[slot].index == index) {
                used = true;
                break;
            }
        if (!used) break;
        if (++index >= cx5::ethernet_flow_entry_limit) return false;
    }
    const size_t bytes = cx5::encode_set_flow_entry(input_, sizeof(input_), st.table.id, st.group.id, index,
                                                    destination, ethertype, tirn == UINT32_MAX ? st.tir : tirn);
    if (!bytes || !call(bytes)) return false;
    auto &entry = st.entries[st.entry_count++];
    entry.index = index;
    memcpy(entry.mac, destination, 6);
    entry.ethertype = ethertype;
    entry.mandatory = mandatory;
    entry.l4 = false;
    entry.foreign = foreign;
    entry.protocol = 0;
    entry.tir = tirn == UINT32_MAX ? st.tir : tirn;
    st.entry_set = true;
    return true;
}

// One rule in the port group: a single TCP flow to the large-receive
// interface.
bool Hca::ethernet_install_port_entry(EthernetSteering &st, const uint8_t destination[6],
                                      const cx5::EthernetLroFlow &flow) {
    // Ownership, not a numeric id: the group is the liveness proof, and the
    // forwarding TIR was captured when that group was created.
    if (!st.table.live || !st.group_port.live || st.entry_count >= cx5::ethernet_flow_entry_limit) return false;
    uint16_t index = cx5::ethernet_port_entry_first;
    for (;;) {
        bool used = false;
        for (uint16_t slot = 0; slot < st.entry_count; ++slot)
            if (st.entries[slot].index == index) {
                used = true;
                break;
            }
        if (!used) break;
        if (++index > cx5::ethernet_port_entry_last) return false;
    }
    const size_t bytes = cx5::encode_set_flow_entry_tcp_flow(
        input_, sizeof(input_), st.table.id, st.group_port.id, index, destination, cx5::ethernet_ipv4_ethertype,
        flow.peer_ipv4, flow.local_ipv4, flow.peer_port, flow.local_port, st.tir_merge);
    if (!bytes || !call(bytes)) return false;
    auto &entry = st.entries[st.entry_count++];
    entry.index = index;
    memcpy(entry.mac, destination, 6);
    entry.ethertype = cx5::ethernet_ipv4_ethertype;
    entry.mandatory = true;
    entry.l4 = true;
    entry.foreign = false;
    entry.protocol = 6;
    entry.tir = st.tir_merge;
    st.entry_set = true;
    return true;
}

// The rules for one IP version's hashing TIRs; none exist without RSS.
bool Hca::ethernet_install_spread(EthernetSteering &st, const EthernetQueues &queues, uint16_t ethertype) {
    for (unsigned i = 0; i < EthernetQueues::spread_count; ++i) {
        const auto kind = EthernetQueues::spread_kinds[i];
        if (kind.ethertype == ethertype && queues.tir_spread[i].live &&
            !ethernet_install_l4_entry(st, mac, ethertype, kind.protocol, queues.tir_spread[i].id))
            return false;
    }
    return true;
}

// One rule in the layer-4 group: frames of an IP version and protocol go to
// the interface that hashes them across the receive queues.
bool Hca::ethernet_install_l4_entry(EthernetSteering &st, const uint8_t destination[6], uint16_t ethertype,
                                    uint8_t protocol, uint32_t tirn) {
    // Liveness comes from the created objects, never from a numeric id.
    if (!st.table.live || !st.group_l4.live || st.entry_count >= cx5::ethernet_flow_entry_limit) return false;
    uint16_t index = cx5::ethernet_l4_entry_first;
    if (st.group_port.live) index = cx5::ethernet_experimental_l4_entry_first;
    const uint16_t last = cx5::ethernet_l4_entry_last;
    for (;;) {
        bool used = false;
        for (uint16_t slot = 0; slot < st.entry_count; ++slot)
            if (st.entries[slot].index == index) {
                used = true;
                break;
            }
        if (!used) break;
        if (++index > last) return false;
    }
    const size_t bytes = cx5::encode_set_flow_entry_ip_proto(input_, sizeof(input_), st.table.id, st.group_l4.id, index,
                                                             destination, ethertype, protocol, tirn);
    if (!bytes || !call(bytes)) return false;
    auto &entry = st.entries[st.entry_count++];
    entry.index = index;
    memcpy(entry.mac, destination, 6);
    entry.ethertype = ethertype;
    entry.mandatory = true;
    entry.l4 = true;
    entry.foreign = false;
    entry.protocol = protocol;
    entry.tir = tirn;
    st.entry_set = true;
    return true;
}

namespace {
// 33:33:xx is IPv6 and the slow-protocols address carries only its own
// type; every other group address is matched for IPv4.
uint16_t multicast_ethertype(const uint8_t destination[6]) {
    if (cx5::ethernet_ipv6_multicast_address(destination)) return cx5::ethernet_ipv6_ethertype;
    if (cx5::ethernet_slow_protocols_address(destination)) return cx5::ethernet_slow_ethertype;
    return cx5::ethernet_ipv4_ethertype;
}
} // namespace
bool Hca::ethernet_multicast_add(EthernetSteering &st, const uint8_t destination[6]) {
    if (!st.owned || !st.live || !st.table.live || !st.group.live || !destination || !(destination[0] & 1) ||
        transport.quarantined || !transport.ready() || !transport.initialized)
        return false;
    // 33:33:xx is IPv6; other group addresses in the IPv4 range are matched
    // only for IPv4. A duplicate join is accepted without a second entry.
    const bool ipv6 = cx5::ethernet_ipv6_multicast_address(destination);
    if (ipv6 && st.scope != cx5::EthernetSteeringScope::ipv6) return true; // deferred
    const uint16_t ethertype = multicast_ethertype(destination);
    if (ethernet_entry_index(st, destination, ethertype) >= 0) return true;
    if (!ethernet_install_entry(st, destination, ethertype, false)) {
        st.last_error = transport.last;
        return false;
    }
    return true;
}

bool Hca::ethernet_multicast_remove(EthernetSteering &st, const uint8_t destination[6]) {
    if (!st.owned || transport.quarantined || !transport.ready() || !transport.initialized) return false;
    const int index = ethernet_entry_index(st, destination, multicast_ethertype(destination));
    // A group that was deferred (IPv6 rules absent), never joined, or is a
    // mandatory base rule stays in place; there is nothing to remove.
    if (index < 0) return true;
    for (uint16_t slot = 0; slot < st.entry_count; ++slot) {
        if (st.entries[slot].index != uint16_t(index)) continue;
        if (st.entries[slot].mandatory) return true;
        break;
    }
    const size_t bytes = cx5::encode_delete_flow_entry(input_, sizeof(input_), st.table.id, uint16_t(index));
    if (!bytes || !call(bytes)) {
        st.last_error = transport.last;
        return false;
    }
    for (uint16_t slot = 0; slot < st.entry_count; ++slot) {
        if (st.entries[slot].index != uint16_t(index)) continue;
        for (uint16_t move = slot + 1; move < st.entry_count; ++move)
            st.entries[move - 1] = st.entries[move];
        --st.entry_count;
        break;
    }
    st.entry_set = st.entry_count != 0;
    return true;
}

bool Hca::ethernet_entry_write(EthernetSteering &st, const EthernetFlowEntry &entry, const uint8_t destination[6]) {
    const size_t bytes =
        entry.l4 ? cx5::encode_set_flow_entry_ip_proto(input_, sizeof(input_), st.table.id, st.group_l4.id, entry.index,
                                                       destination, entry.ethertype, entry.protocol, entry.tir)
                 : cx5::encode_set_flow_entry(input_, sizeof(input_), st.table.id, st.group.id, entry.index,
                                              destination, entry.ethertype, entry.tir);
    return bytes && call(bytes);
}

bool Hca::ethernet_readdress(EthernetSteering &st, const uint8_t next[6]) {
    bool valid = false;
    for (unsigned i = 0; next && i < 6; ++i)
        valid |= next[i] != 0;
    if (!valid || (next[0] & 1)) return false;
    if (!st.owned || !memcmp(next, mac, 6)) return true;
    if (!st.live || !st.table.live || !st.group.live || st.group_port.live || transport.quarantined ||
        !transport.ready() || !transport.initialized)
        return false;
    // A rule a process has for that address stays the process's.
    for (uint16_t slot = 0; slot < st.entry_count; ++slot)
        if (st.entries[slot].foreign && !memcmp(st.entries[slot].mac, next, 6)) return false;
    for (const auto &entry : st.wide)
        if (entry.used && !memcmp(entry.mac, next, 6)) return false;
    uint8_t before[6];
    memcpy(before, mac, 6);
    // Every rule of the port's own for `from`, deleted and written for `to`
    // at the same index. One that can be written for neither is dropped
    // from the list: firmware no longer has it.
    auto move = [&](const uint8_t from[6], const uint8_t to[6]) {
        for (uint16_t slot = 0; slot < st.entry_count; ++slot) {
            auto &entry = st.entries[slot];
            if (entry.foreign || memcmp(entry.mac, from, 6)) continue;
            const size_t bytes = cx5::encode_delete_flow_entry(input_, sizeof(input_), st.table.id, entry.index);
            if (!bytes || !call(bytes)) return false;
            if (ethernet_entry_write(st, entry, to)) {
                memcpy(entry.mac, to, 6);
                continue;
            }
            const cx5_command_result refused = transport.last;
            if (!ethernet_entry_write(st, entry, from)) {
                for (uint16_t later = slot + 1; later < st.entry_count; ++later)
                    st.entries[later - 1] = st.entries[later];
                --st.entry_count;
            }
            transport.last = refused;
            return false;
        }
        return true;
    };
    auto failed = [&]() {
        st.last_error = transport.last;
        (void)move(next, before);
        transport.last = st.last_error;
        return false;
    };
    if (!move(before, next)) return failed();
    return true;
}

bool Hca::ethernet_promiscuous(EthernetSteering &st, bool on) {
    const unsigned last = EthernetSteering::process_entries - 1;
    if (!on) {
        if (!st.rest_own) return true;
        if (st.table.live && !transport.detached()) {
            if (transport.quarantined || !transport.ready()) return false;
            const size_t bytes =
                cx5::encode_delete_flow_entry(input_, sizeof(input_), st.table.id, cx5::ethernet_rest_entry);
            if (!bytes || !call(bytes)) {
                st.last_error = transport.last;
                return false;
            }
        }
        st.wide[last] = {};
        st.rest_own = false;
        ethernet_promiscuous_ = false;
        return true;
    }
    if (st.rest_own) return true;
    if (!st.owned || !st.live || !st.table.live || !st.group.live || st.wide[last].used ||
        st.scope == cx5::EthernetSteeringScope::diagnostic || transport.quarantined || !transport.ready() ||
        !transport.initialized)
        return false;
    if (!st.group_rest.live) {
        const size_t made = cx5::encode_create_any_group(input_, sizeof(input_), st.table.id, cx5::ethernet_rest_entry,
                                                         cx5::ethernet_rest_entry);
        if (!made || !create(st.group_rest, made)) {
            st.last_error = transport.last;
            return false;
        }
    }
    const size_t bytes = cx5::encode_set_flow_entry_any(input_, sizeof(input_), st.table.id, st.group_rest.id,
                                                        cx5::ethernet_rest_entry, st.tir);
    if (!bytes || !call(bytes)) {
        st.last_error = transport.last;
        return false;
    }
    st.wide[last].used = true;
    st.wide[last].index = cx5::ethernet_rest_entry;
    st.rest_own = true;
    ethernet_promiscuous_ = true;
    return true;
}

// Take the port's receive steering down: every entry, then the groups, then
// the table. An entry the card confirmed gone is forgotten at once, so a
// retry after a refusal never removes it twice.
bool Hca::ethernet_unsteer(EthernetSteering &st) {
    if (!st.owned) return true;
    if (transport.quarantined && !transport.detached()) return false;
    auto retire = [this](HardwareObject &object) {
        if (object.live) {
            object = {};
            --transport.resources;
        }
    };
    // The port's own table is the first again before anything of it goes.
    if (!ethernet_release(st)) return false;
    if (!ethernet_ahead_end(st)) return false;
    if (!transport.detached()) {
        while (st.entry_count) {
            if (!st.table.live) break;
            const auto &entry = st.entries[0];
            size_t bytes = cx5::encode_delete_flow_entry(input_, sizeof(input_), st.table.id, entry.index);
            if (!bytes || !call(bytes)) return false;
            // The formerly advertised rule set is no longer fully installed:
            // clear the active status as soon as the first rule is gone, even
            // if a later removal is refused and ownership is retained.
            st.live = false;
            // Remove the confirmed entry so a retry never resends it.
            for (uint16_t move = 1; move < st.entry_count; ++move)
                st.entries[move - 1] = st.entries[move];
            --st.entry_count;
        }
        st.entry_set = st.entry_count != 0;
        if (st.entry_count) return false;
        st.live = false;
        for (auto &entry : st.wide) {
            if (!entry.used || !st.table.live) {
                entry = {};
                continue;
            }
            const size_t bytes = cx5::encode_delete_flow_entry(input_, sizeof(input_), st.table.id, entry.index);
            if (!bytes || !call(bytes)) return false;
            entry = {};
        }
        st.rest_own = false;
        ethernet_promiscuous_ = false;
        // The table ahead of the port's is no longer the first one: its
        // entry onward, then its rules, groups and itself like the match
        // table's, which nothing points at now either.
        if (st.ahead_miss && st.ahead_table.live) {
            const size_t bytes = cx5::encode_delete_flow_entry(input_, sizeof(input_), st.ahead_table.id,
                                                               cx5::ethernet_ahead_miss_entry);
            if (!bytes || !call(bytes)) return false;
        }
        st.ahead_miss = false;
        if (ahead_st == &st) ahead_st = nullptr;
        if (st.ahead_miss_group.live) {
            const size_t bytes =
                cx5::encode_destroy_flow_group(input_, sizeof(input_), st.ahead_table.id, st.ahead_miss_group.id);
            if (!bytes || !call(bytes)) return false;
            retire(st.ahead_miss_group);
        }
        st.ahead_rules = 0;
        for (int which = 0; which < 2; ++which) {
            HardwareObject &table = which ? st.match_table : st.ahead_table;
            EthernetSteering::MatchGroup *const groups = which ? st.match_groups : st.ahead_groups;
            const unsigned slots = which ? cx5::ethernet_match_slots : cx5::ethernet_ahead_slots;
            for (unsigned slot = 0; slot < slots; ++slot) {
                auto &group = groups[slot];
                while (group.used && table.live) {
                    const unsigned entry = unsigned(__builtin_ctzll(group.used));
                    const size_t bytes = cx5::encode_delete_flow_entry(
                        input_, sizeof(input_), table.id, uint16_t(slot * cx5::ethernet_match_slot_entries + entry));
                    if (!bytes || !call(bytes)) return false;
                    group.used &= ~(1ull << entry);
                }
                group.used = 0;
                if (group.group.live) {
                    const size_t bytes =
                        cx5::encode_destroy_flow_group(input_, sizeof(input_), table.id, group.group.id);
                    if (!bytes || !call(bytes)) return false;
                    retire(group.group);
                }
            }
            if (table.live) {
                const size_t bytes = cx5::encode_destroy_flow_table(input_, sizeof(input_), table.id);
                if (!bytes || !call(bytes)) return false;
                retire(table);
            }
        }
        HardwareObject *const process_groups[2] = {&st.group_rest, &st.group_wide};
        for (HardwareObject *group : process_groups) {
            if (!group->live) continue;
            const size_t bytes = cx5::encode_destroy_flow_group(input_, sizeof(input_), st.table.id, group->id);
            if (!bytes || !call(bytes)) return false;
            retire(*group);
        }
        if (st.group_port.live) {
            size_t bytes = cx5::encode_destroy_flow_group(input_, sizeof(input_), st.table.id, st.group_port.id);
            if (!bytes || !call(bytes)) return false;
            retire(st.group_port);
        }
        if (st.group_l4.live) {
            size_t bytes = cx5::encode_destroy_flow_group(input_, sizeof(input_), st.table.id, st.group_l4.id);
            if (!bytes || !call(bytes)) return false;
            retire(st.group_l4);
        }
        if (st.group.live) {
            size_t bytes = cx5::encode_destroy_flow_group(input_, sizeof(input_), st.table.id, st.group.id);
            if (!bytes || !call(bytes)) return false;
            retire(st.group); // confirmed; a later table failure must not resend it
        }
        if (st.table.live) {
            receive_root_gone(st.table.id);
            size_t bytes = cx5::encode_destroy_flow_table(input_, sizeof(input_), st.table.id);
            if (!bytes || !call(bytes)) return false;
            retire(st.table);
        }
    } else {
        st.entry_count = 0;
        st.entry_set = false;
        st.live = false;
        for (auto &entry : st.wide)
            entry = {};
        st.rest_own = false;
        ethernet_promiscuous_ = false;
        for (auto &group : st.match_groups) {
            group.used = 0;
            retire(group.group);
        }
        retire(st.match_table);
        for (auto &group : st.ahead_groups) {
            group.used = 0;
            retire(group.group);
        }
        retire(st.ahead_miss_group);
        retire(st.ahead_table);
        st.ahead_miss = false;
        st.ahead = false;
        st.ahead_under = false;
        st.ahead_rules = 0;
        if (ahead_st == &st) ahead_st = nullptr;
        retire(st.group_rest);
        retire(st.group_wide);
        retire(st.group_port);
        retire(st.group_l4);
        retire(st.group);
        retire(st.table);
    }
    st.owned = false;
    st.tir = 0;
    st.scope = cx5::EthernetSteeringScope::diagnostic;
    return true;
}

// The pool is addressed through the geometry-selected CPU/DMA view. Ordinary
// pairs use 32 x 64 KiB (2 MiB) with a 4 KiB MKey page list. Explicit software
// LRO uses 512 x 64 KiB (32 MiB), aligned to 64 KiB inside an extra-64 KiB
// allocation, with 512 x 64 KiB pages. The extra headroom only absorbs IOVA
// alignment; the MKey and every WQE address the 32 MiB window from its aligned
// base, and Buffer::release still frees the original allocation.
bool Hca::ethernet_rx_open(EthernetQueues &q, unsigned index) {
    if (index >= q.rx_count) return false;
    RxQueue &rx = q.rx[index];
    if (!q.live || !rx.rq.live || rx.rq_page.cpu == nullptr) return false;
    if (rx.mr.live || rx.pool.cpu) return false;
    rx.pool_cpu = nullptr;
    rx.pool_dma = 0;
    const EthernetRxGeometry &geom = rx.geometry;
    if (!geom.credits || geom.credits >= geom.slots()) return false;
    const size_t size = size_t(geom.pool_bytes());
    const size_t alignment = size_t(1) << geom.page_log;
    const size_t allocation = size + (geom.page_log > 12 ? alignment : 0);
    q.open_failed(1, index, 0);
    if (!ethernet_pool_take(allocation, rx.pool)) {
        rx.pool.may_piece = true;
        const IOReturn result = rx.pool.allocate(transport.mapper(), allocation);
        if (result) return q.open_failed(1, index, uint32_t(result));
    }
    uint64_t dma = rx.pool.dma;
    uint8_t *cpu = rx.pool.cpu;
    if (geom.page_log > 12) {
        // The mapper only promises 4 KiB. Move both views to the next 64 KiB
        // boundary; the allocation has one extra 64 KiB for this.
        const uint64_t aligned = (dma + alignment - 1) & ~uint64_t(alignment - 1);
        const uint64_t delta = aligned - dma;
        if (delta > rx.pool.size || rx.pool.size - delta < size) {
            rx.pool.release();
            rx.pool_cpu = nullptr;
            rx.pool_dma = 0;
            return q.open_failed(2, index, 0);
        }
        dma = aligned;
        cpu = rx.pool.cpu + delta;
    }
    rx.pool_dma = dma;
    rx.pool_cpu = cpu;
    size_t pages = 0;
    if (geom.page_log == 12) {
        pages = cx5::kernel_page_list(dma, size, rx.pages, sizeof(rx.pages) / sizeof(rx.pages[0]));
    } else {
        const uint64_t page = uint64_t(1) << geom.page_log;
        pages = geom.mkey_pages();
        if (!pages || pages > sizeof(rx.pages) / sizeof(rx.pages[0])) {
            rx.pool.release();
            rx.pool_cpu = nullptr;
            rx.pool_dma = 0;
            return false;
        }
        for (size_t i = 0; i < pages; ++i)
            rx.pages[i] = dma + uint64_t(i) * page;
    }
    if (!pages) {
        rx.pool.release();
        rx.pool_cpu = nullptr;
        rx.pool_dma = 0;
        return false;
    }
    if (!register_mr(rx.mr, q.pd.id, dma, size, rx.pages, pages, 1, rx.key, geom.page_log)) {
        q.open_failed(3, index,
                      (uint32_t(transport.last.firmware_status) << 24) | (transport.last.syndrome & 0xffffff));
#ifdef CX5_NATIVE_TEST
        fprintf(stderr, "rx%u: mr pd=%u pages=%zu status=%u syndrome=%x\n", index, q.pd.id, pages,
                transport.last.firmware_status, transport.last.syndrome);
#endif
        if (!transport.quarantined) {
            rx.pool.release();
            rx.pool_cpu = nullptr;
            rx.pool_dma = 0;
        }
        return false;
    }
    for (uint32_t slot = 0; slot < geom.credits; ++slot)
        cx5::encode_receive_wqe(rx.rq_page.cpu + slot * cx5::ethernet_rx_stride, rx.key,
                                rx.pool_dma + uint64_t(slot) * EthernetRxGeometry::buffer_bytes,
                                EthernetRxGeometry::buffer_bytes);
    publish_dma();
    cx5::write_be32(rx.rq_page.cpu + rx.geometry.rq_dbr_offset(), geom.credits);
    publish_dma();
    rx.producer = geom.credits;
    rx.consumer = 0;
    rx.harvest = 0;
    rx.cqe_block = cx5::EthernetCqeBlock{};
    rx.fault = false;
    rx.accepted = rx.malformed = 0;
    return true;
}

bool Hca::ethernet_rx_start(EthernetQueues &q, uint32_t run, uint32_t sequence, uint16_t bytes) {
    if (q.rx_live || (q.mode != EthernetQueues::Mode::off && q.mode != EthernetQueues::Mode::diagnostic)) return false;
    if (!ethernet_rx_open(q, 0)) return false;
    q.rx[0].next = sequence;
    q.mode = EthernetQueues::Mode::diagnostic;
    q.rx_live = true;
    (void)run;
    (void)sequence;
    (void)bytes;
    return true;
}

// Diagnostic mode only: take the validation frames that arrived and check
// each against the expected run, order and length.
bool Hca::ethernet_rx_poll(EthernetQueues &q, uint32_t run, uint32_t sequence, uint16_t bytes) {
    RxQueue &rx = q.rx[0];
    if (!q.rx_live || q.mode != EthernetQueues::Mode::diagnostic || rx.fault || !rx.cq.buffer.cpu) return false;
    (void)sequence; // the expected sequence advances from rx.next
    const uint32_t entries = 1u << rx.geometry.log;
    bool any = false;
    for (unsigned round = 0; round < 32; ++round) {
        auto *entry = rx.cq.buffer.cpu + (rx.consumer & (entries - 1)) * 64;
        // Same ownership discipline as the RC path: volatile owner read, then
        // an acquire barrier, before any CQE or packet data is used.
        const uint8_t owner = static_cast<volatile uint8_t *>(static_cast<void *>(entry))[63];
        if ((owner & 1) != ((rx.consumer >> rx.geometry.log) & 1)) break;
        acquire_dma();
        cx5::EthernetCompletion completion;
        if (!cx5::decode_ethernet_cqe(entry, rx.consumer, rx.geometry.log, completion)) break;
        any = true;
        // The hardware must complete the posted credits in order. An error,
        // unknown counter or ownership inconsistency stops replenishment
        // rather than recycling a slot the firmware did not name.
        if (completion.error || !completion.receive || completion.bytes != bytes ||
            completion.wqe_counter != uint16_t(rx.harvest & 0xffff)) {
            ++rx.malformed;
            rx.fault = true;
            break;
        }
        const uint32_t index = rx.harvest & rx.geometry.mask();
        const uint8_t *frame = rx.pool_cpu + uint64_t(index) * Hca::EthernetRxGeometry::buffer_bytes;
        cx5::EthernetTestFrame parsed{};
        bool good = cx5::parse_ethernet_test_frame(frame, completion.bytes, parsed) && parsed.sequence == rx.next &&
                    cx5::check_ethernet_test_frame(frame, completion.bytes, mac, frame + 6, run, rx.next);
        if (good) {
            ++rx.accepted;
            ++rx.next;
        } else
            ++rx.malformed;
        ++rx.completions;
        ethernet_rx_replenish(q, 0);
        ++rx.consumer;
        cx5::write_be32(rx.cq.buffer.cpu + rx.cq.dbr_offset, rx.consumer & 0xffffff);
        publish_dma();
    }
    return any;
}

// Take completed receives from the given queues into the ring the stack is
// fed from, in turn starting at `cursor`, for as long as the ring has room.
// True if anything was taken.
bool Hca::ethernet_ip_rx_poll_impl(EthernetQueues &q, cx5::EthernetRxRing &ring, unsigned &cursor,
                                   const unsigned *indexes, unsigned count) {
    if (!count) return false;
    const uint32_t space = cx5::ethernet_rx_ready_slots - ring.count();
    if (!space) return true;
    uint8_t budget[EthernetQueues::ethernet_rx_queues_max];
    const uint32_t cap = q.rx_poll_policy.budget_cap;
    for (unsigned i = 0; i < count; ++i)
        budget[i] = uint8_t(cap);
    unsigned start = cursor % count;
    unsigned last = start;
    uint32_t remaining = space;
    bool any = false;
    for (unsigned round = 0; round < count && remaining; ++round) {
        bool round_progress = false;
        for (unsigned offset = 0; offset < count && remaining; ++offset) {
            const unsigned slot = (start + offset) % count;
            const unsigned index = indexes[slot];
            if (!budget[slot]) continue;
            unsigned share = (remaining + (count - offset) - 1) / (count - offset);
            if (share > budget[slot]) share = budget[slot];
            if (!share) continue;
            const uint32_t before = ring.count();
            const uint32_t before_cq = q.rx[index].completions;
            const bool more = ethernet_rx_poll_queue(q, ring, index, share);
            const uint32_t after = ring.count();
            const uint32_t after_cq = q.rx[index].completions;
            // uint32 subtraction is modulo-correct for one bounded pass.
            uint32_t consumed = after_cq - before_cq;
            if (consumed > share) consumed = share;
            if (consumed) {
                budget[slot] = uint8_t(budget[slot] - consumed);
                any = true;
                last = slot;
                round_progress = true;
            }
            if (more) any = true;
            if (after > before) remaining -= after - before;
        }
        if (!round_progress) break;
        start = (last + 1) % count;
    }
    if (any) cursor = (last + 1) % count;
    return any;
}

bool Hca::ethernet_ip_rx_poll(EthernetQueues &q) {
    if (!q.rx_live || q.mode != EthernetQueues::Mode::ip || !q.rx_count || q.rx_workers != 1) return false;
    unsigned indexes[EthernetQueues::ethernet_rx_queues_max];
    for (unsigned i = 0; i < q.rx_count; ++i)
        indexes[i] = i;
    return ethernet_ip_rx_poll_impl(q, q.rx_ring, q.rx_rr, indexes, q.rx_count);
}

bool Hca::ethernet_rx_shard_pending(const EthernetQueues &q, unsigned worker, unsigned workers) const {
    if (!q.rx_live || workers != q.rx_workers || worker >= workers) return false;
    if (q.rx_shard(worker).count()) return true;
    for (unsigned i = worker; i < q.rx_count; i += workers) {
        const auto &rx = q.rx[i];
        // A fault or an open block is the poll's to deal with.
        if (rx.fault || rx.cqe_block.left) return true;
        const uint32_t entries = 1u << rx.geometry.log;
        const auto *slot = static_cast<const volatile uint8_t *>(
            static_cast<const void *>(rx.cq.buffer.cpu + (rx.consumer & (entries - 1)) * 64));
        if (cx5::ethernet_cqe_slot_ready(slot, rx.consumer, rx.geometry.log, q.cqe_layout)) return true;
    }
    return false;
}

bool Hca::ethernet_ip_rx_poll_shard(EthernetQueues &q, unsigned worker, unsigned workers, unsigned *consumed) {
    if (consumed) *consumed = 0;
    if (!q.rx_live || q.mode != EthernetQueues::Mode::ip || !q.rx_count || workers != q.rx_workers || workers < 2 ||
        worker >= workers)
        return false;
    unsigned indexes[EthernetQueues::ethernet_rx_queues_max];
    unsigned count = 0;
    for (unsigned i = worker; i < q.rx_count; i += workers)
        indexes[count++] = i;
    uint32_t before[EthernetQueues::ethernet_rx_queues_max]{};
    for (unsigned i = 0; i < count; ++i)
        before[i] = q.rx[indexes[i]].completions;
    const bool any = ethernet_ip_rx_poll_impl(q, q.rx_shard(worker), q.rx_shard_rr[worker], indexes, count);
    if (consumed) {
        uint32_t total = 0;
        for (unsigned i = 0; i < count; ++i)
            total += uint32_t(q.rx[indexes[i]].completions - before[i]);
        *consumed = total;
    }
    return any;
}

namespace {
// The accumulator lives in the first frame's posted slot. That slot is not
// reposted until the producer tail reaches it, which is the selected
// geometry's slot count minus its posted credits (16 for the ordinary 32/16
// layout and 16 for the software log9 512/496 layout). This is geometry, not
// a knob.
constexpr unsigned software_lro_gap(const Hca::EthernetRxGeometry &g) {
    return g.slots() - g.credits;
}

// One ordinary frame parsed for software coalescing. Only the fields that
// must be equal across an aggregate are kept; no frame bytes are copied here.
struct SoftwareLroFrame {
    const uint8_t *frame = nullptr;
    bool ipv6 = false;
    uint16_t l2_bytes = 0;   // 14 + the declared IP packet length
    uint16_t payload_at = 0; // offset of the TCP payload in the slot
    uint16_t payload = 0;
    uint16_t ip_flags = 0;               // DF only (reserved is rejected), must not change
    uint8_t tcp_header = 0;              // 20 or 32
    uint8_t tos = 0, ttl = 0, flags = 0; // IPv6: tos stays 0, ttl is the hop limit
    bool psh = false;
    uint32_t seq = 0, ack = 0;
    uint16_t window = 0;
    uint32_t src = 0, dst = 0; // IPv4 only; IPv6 addresses are compared in place
    uint16_t sport = 0, dport = 0;
    uint8_t options[12]{};
};

// Exact untagged TCP data eligibility for IPv4 without options and IPv6
// without extension headers. The completion's checksum claim
// and L4 type are checked by the caller; this only inspects the wire bytes.
bool software_lro_parse(const uint8_t *frame, uint16_t bytes, const uint8_t local[6], SoftwareLroFrame &out) {
    out = SoftwareLroFrame{};
    if (!frame || bytes < cx5::ethernet_l2_header_bytes + 40) return false;
    const bool ipv6 = frame[12] == 0x86 && frame[13] == 0xdd;
    if (!ipv6 && (frame[12] != 0x08 || frame[13] != 0x00)) return false; // untagged IP
    if ((frame[0] & 1) || memcmp(frame, local, 6)) return false;         // our unicast only
    if (frame[6] & 1) return false;                                      // unicast source
    const uint8_t *ip = frame + cx5::ethernet_l2_header_bytes;
    const uint16_t ip_header = ipv6 ? 40 : 20;
    uint32_t total = 0;
    if (ipv6) {
        // Next header must be TCP itself: a fragment or any other extension
        // header keeps the frame a singleton.
        if (bytes < cx5::ethernet_l2_header_bytes + 60) return false;
        if ((ip[0] >> 4) != 6 || ip[6] != 6) return false;
        total = 40u + ((uint32_t(ip[4]) << 8) | ip[5]);
    } else {
        if ((ip[0] >> 4) != 4 || (ip[0] & 0x0f) != 5) return false; // no IP options
        total = (uint32_t(ip[2]) << 8) | ip[3];
    }
    if (total < ip_header + 20u || total + cx5::ethernet_l2_header_bytes > bytes) return false;
    const uint16_t l2 = uint16_t(cx5::ethernet_l2_header_bytes + total);
    // A frame whose declared length is below the Ethernet minimum relied on
    // padding. Two of them would form an even shorter aggregate that receive
    // admission rejects, so every padded sub-minimum frame stays a singleton.
    if (l2 < cx5::ethernet_min_wire_frame) return false;
    const uint16_t frag = ipv6 ? 0 : uint16_t((uint16_t(ip[6]) << 8) | ip[7]);
    // Reserved, MF and fragment offset are all refused; only DF may be set.
    // A frame with the reserved bit goes through as an ordinary singleton.
    if (frag & 0xbfff) return false;
    if (!ipv6 && ip[9] != 6) return false; // TCP
    const uint8_t *tcp = ip + ip_header;
    const uint8_t doff = uint8_t(tcp[12] >> 4);
    if (doff != 5 && doff != 8) return false; // fixed or timestamp
    if (tcp[12] & 0x0f) return false;         // reserved + NS clear
    const uint8_t flags = tcp[13];
    if ((flags & 0x10) == 0) return false;                 // ACK required
    if (flags & (0x20 | 0x40 | 0x80 | 0x07)) return false; // URG/ECE/CWR/FIN/SYN/RST
    const uint16_t tcp_header = uint16_t(doff) * 4;
    if (total <= uint32_t(ip_header) + tcp_header) return false; // data, not a bare ACK
    uint8_t options[12]{};
    if (doff == 8) {
        // Canonical NOP,NOP,kind 8,len 10. Any other option layout is
        // ineligible, so an aggregate never has to reinterpret options.
        if (tcp[20] != 1 || tcp[21] != 1 || tcp[22] != 8 || tcp[23] != 10) return false;
        memcpy(options, tcp + 20, 12);
    }
    out.frame = frame;
    out.ipv6 = ipv6;
    out.l2_bytes = l2;
    out.payload_at = uint16_t(cx5::ethernet_l2_header_bytes + ip_header + tcp_header);
    out.payload = uint16_t(total - ip_header - tcp_header);
    out.ip_flags = uint16_t(frag & 0x4000);
    out.tcp_header = uint8_t(tcp_header);
    out.ttl = ipv6 ? ip[7] : ip[8];
    out.flags = flags;
    if (!ipv6) {
        out.tos = ip[1];
        out.src = cx5::read_be32(ip + 12);
        out.dst = cx5::read_be32(ip + 16);
    }
    out.psh = (flags & 0x08) != 0;
    out.seq = cx5::read_be32(tcp + 4);
    out.ack = cx5::read_be32(tcp + 8);
    out.window = uint16_t((uint16_t(tcp[14]) << 8) | tcp[15]);
    out.sport = uint16_t((uint16_t(tcp[0]) << 8) | tcp[1]);
    out.dport = uint16_t((uint16_t(tcp[2]) << 8) | tcp[3]);
    memcpy(out.options, options, 12);
    return true;
}

// The completion's L4 type must be TCP. UDP (2) also yields an IPv4 checksum
// claim in EthernetCompletion::checksum(), so the claim alone is not enough.
bool software_lro_l4_tcp(const cx5::EthernetCompletion &completion) {
    const uint8_t l4 = uint8_t((completion.rx_type >> 4) & 0x7);
    return l4 == 1 || l4 == 3 || l4 == 4;
}

// A claim is only forwarded when the completion's L4 type names the protocol
// actually present in the frame. This keeps a mismatched CQE from granting a
// false IPv4/TCP claim to a singleton.
cx5::EthernetRxChecksum software_lro_claim(const uint8_t *frame, uint16_t bytes,
                                           const cx5::EthernetCompletion &completion) {
    const cx5::EthernetRxChecksum claim = completion.checksum();
    if (claim == cx5::EthernetRxChecksum::none) return claim;
    const uint8_t cqe_l4 = uint8_t((completion.rx_type >> 4) & 0x7);
    uint8_t wire_l4 = 0;
    if (bytes >= 34 && frame[12] == 0x08 && frame[13] == 0x00)
        wire_l4 = frame[14 + 9];
    else if (bytes >= 54 && frame[12] == 0x86 && frame[13] == 0xdd)
        wire_l4 = frame[14 + 6];
    if (wire_l4 == 6 && cqe_l4 != 1 && cqe_l4 != 3 && cqe_l4 != 4) return cx5::EthernetRxChecksum::none;
    if (wire_l4 == 17 && cqe_l4 != 2) return cx5::EthernetRxChecksum::none;
    return claim;
}

enum class SoftwareLroJoinResult : uint8_t { ok, segment_limit, mismatch, payload_frame_limit };

enum class SoftwareLroSealReason : uint8_t {
    psh,
    short_tail,
    segment_limit,
    mismatch,
    payload_frame_limit,
    non_candidate,
    bad_input_cq,
    poll_end_empty,
    poll_end_budget
};

SoftwareLroJoinResult software_lro_join(const SoftwareLroFrame &first, const SoftwareLroFrame &next,
                                        uint16_t accumulated_payload, uint16_t current_l2, uint8_t segments,
                                        unsigned limit) {
    if (segments >= limit) return SoftwareLroJoinResult::segment_limit;
    if (next.ipv6 != first.ipv6 || memcmp(next.frame, first.frame, 12)) return SoftwareLroJoinResult::mismatch;
    if (first.ipv6) {
        // Version, traffic class (with ECN) and flow label, then both
        // addresses. The hop limit is compared as the TTL below.
        const uint8_t *a = first.frame + cx5::ethernet_l2_header_bytes;
        const uint8_t *b = next.frame + cx5::ethernet_l2_header_bytes;
        if (memcmp(a, b, 4) || memcmp(a + 8, b + 8, 32)) return SoftwareLroJoinResult::mismatch;
    }
    if (next.tos != first.tos || next.ttl != first.ttl) return SoftwareLroJoinResult::mismatch;
    if (next.ack != first.ack || next.window != first.window) return SoftwareLroJoinResult::mismatch;
    if (next.tcp_header != first.tcp_header || memcmp(next.options, first.options, 12))
        return SoftwareLroJoinResult::mismatch;
    if (next.src != first.src || next.dst != first.dst || next.sport != first.sport || next.dport != first.dport)
        return SoftwareLroJoinResult::mismatch;
    if (next.ip_flags != first.ip_flags) return SoftwareLroJoinResult::mismatch; // DF must not change
    // Equal payload sizes are required; a shorter segment may finish the
    // aggregate, but a larger one never joins it.
    if (next.payload > first.payload) return SoftwareLroJoinResult::mismatch;
    if (next.seq != uint32_t(first.seq + accumulated_payload)) return SoftwareLroJoinResult::mismatch;
    if (uint32_t(accumulated_payload) + next.payload > 65280u || uint32_t(current_l2) + next.payload > 65535u)
        return SoftwareLroJoinResult::payload_frame_limit;
    return SoftwareLroJoinResult::ok;
}

bool software_lro_prepare_output(uint8_t *frame, uint16_t bytes, uint8_t segments, bool psh,
                                 const SoftwareLroFrame &first, cx5::EthernetRxChecksum &claim) {
    if (segments < 2) return true;
    cx5::EthernetLroFields fields{};
    fields.segments = segments;
    fields.psh = psh;
    fields.min_ttl = first.ttl;
    fields.window = first.window;
    fields.ack = first.ack;
    fields.checksum_ok = true;
    fields.l4_type = 4;
    fields.general = true;
    fields.software = true;
    uint16_t payload = 0;
    if (!cx5::ethernet_lro_reconstruct(frame, bytes, fields, payload)) return false;
    claim = first.ipv6 ? cx5::EthernetRxChecksum::ipv6 : cx5::EthernetRxChecksum::ipv4;
    return true;
}

void software_lro_account_output(Hca::RxQueue &rx, uint16_t bytes, uint8_t segments, bool psh, uint32_t first_seq,
                                 cx5::EthernetRxChecksum claim) {
    ++rx.queued;
    if (claim == cx5::EthernetRxChecksum::ipv4)
        ++rx.csum_ipv4;
    else if (claim == cx5::EthernetRxChecksum::ipv6)
        ++rx.csum_ipv6;
    if (segments >= 2) {
        ++rx.lro_aggregates;
        rx.lro_segments += segments;
        rx.lro_bytes += bytes;
        rx.lro_last_bytes = bytes;
        rx.lro_last_segments = segments;
        rx.lro_last_psh = psh ? 1 : 0;
        rx.lro_last_seq = first_seq;
    }
}

// Push one output frame. `segments` is 0 for an ordinary singleton and the
// real wire-segment count for an aggregate. The output counters are the units
// the identity queued = accepted - (segments - aggregates) uses. Every failed
// seal increments lro_seal_failures in addition to its category counter, so a
// lost output is never silent.
bool software_lro_push(cx5::EthernetRxRing &ring, unsigned index, Hca::RxQueue &rx, uint8_t *frame, uint16_t bytes,
                       uint8_t segments, bool psh, const SoftwareLroFrame &first, uint32_t first_seq,
                       cx5::EthernetRxChecksum claim) {
    if (!software_lro_prepare_output(frame, bytes, segments, psh, first, claim)) {
        ++rx.lro_rejected;
        ++rx.malformed;
        ++rx.lro_seal_failures;
        return false;
    }
    if (!ring.push(frame, bytes, claim, uint8_t(index), segments)) {
        ++rx.dropped;
        ++rx.lro_seal_failures;
        return false;
    }
    software_lro_account_output(rx, bytes, segments, psh, first_seq, claim);
    return true;
}

// Seal into the ring's exclusive unpublished tail. Reconstruction and output
// accounting are shared with software_lro_push(); only publication differs.
bool software_lro_push_staged(cx5::EthernetRxRing &ring, cx5::EthernetRxRing::StageToken &token, unsigned index,
                              Hca::RxQueue &rx, uint8_t *frame, uint16_t bytes, uint8_t segments, bool psh,
                              const SoftwareLroFrame &first, uint32_t first_seq, cx5::EthernetRxChecksum claim) {
    if (!software_lro_prepare_output(frame, bytes, segments, psh, first, claim)) {
        ring.cancel_stage(token);
        ++rx.lro_rejected;
        ++rx.malformed;
        ++rx.lro_seal_failures;
        return false;
    }
    if (!ring.commit_stage(token, bytes, claim, uint8_t(index), segments)) {
        ring.cancel_stage(token);
        ++rx.dropped;
        ++rx.lro_seal_failures;
        return false;
    }
    software_lro_account_output(rx, bytes, segments, psh, first_seq, claim);
    return true;
}

struct SoftwareLroAccumulator {
    SoftwareLroFrame first{};
    uint8_t *frame = nullptr;
    uint16_t bytes = 0, payload = 0, wire_bytes = 0;
    uint8_t segments = 0;
    bool psh = false;
    uint32_t seq = 0;
    cx5::EthernetRxChecksum claim = cx5::EthernetRxChecksum::none;
    cx5::EthernetRxRing::StageToken stage{};
};

void software_lro_start(SoftwareLroAccumulator &acc, uint8_t *frame, const SoftwareLroFrame &parsed,
                        uint16_t wire_bytes, cx5::EthernetRxChecksum claim) {
    acc.first = parsed;
    acc.frame = frame;
    acc.bytes = parsed.l2_bytes;
    acc.payload = parsed.payload;
    acc.wire_bytes = wire_bytes;
    acc.segments = 1;
    acc.psh = false;
    acc.seq = parsed.seq;
    acc.claim = claim;
}

bool software_lro_stage_enabled(const Hca::EthernetQueues &q, const Hca::RxQueue &rx) {
    return q.lro_software && Hca::ethernet_profile_size(q.rx_count) && q.rx_workers == q.rx_count &&
           rx.geometry.slots() == 512 && rx.geometry.credits == Hca::ethernet_rx_deep_credits;
}

void software_lro_begin(SoftwareLroAccumulator &acc, cx5::EthernetRxRing &ring, bool stage_enabled, uint8_t *frame,
                        const SoftwareLroFrame &parsed, uint16_t wire_bytes, cx5::EthernetRxChecksum claim) {
    if (stage_enabled && wire_bytes <= cx5::ethernet_rx_frame_limit) {
        cx5::EthernetRxRing::StageToken token{};
        uint8_t *tail = nullptr;
        if (ring.begin_stage(token, tail)) {
            memcpy(tail, frame, wire_bytes);
            SoftwareLroFrame rebased = parsed;
            rebased.frame = tail;
            software_lro_start(acc, tail, rebased, wire_bytes, claim);
            acc.stage = token;
            return;
        }
    }
    software_lro_start(acc, frame, parsed, wire_bytes, claim);
}

void software_lro_note_seal(RxLroCounters &c, SoftwareLroSealReason reason, bool merged) {
    switch (reason) {
    case SoftwareLroSealReason::psh: ++c.seal_psh; break;
    case SoftwareLroSealReason::short_tail: ++c.seal_short_tail; break;
    case SoftwareLroSealReason::segment_limit: ++c.seal_segment_limit; break;
    case SoftwareLroSealReason::mismatch: ++c.seal_mismatch; break;
    case SoftwareLroSealReason::payload_frame_limit: ++c.seal_payload_frame_limit; break;
    case SoftwareLroSealReason::non_candidate: ++c.seal_non_candidate; break;
    case SoftwareLroSealReason::bad_input_cq: ++c.seal_bad_input_cq; break;
    case SoftwareLroSealReason::poll_end_empty: ++c.seal_poll_end_empty; break;
    case SoftwareLroSealReason::poll_end_budget: ++c.seal_poll_end_budget; break;
    }
    if (merged)
        ++c.seal_merged;
    else
        ++c.seal_singleton;
}

void software_lro_push_direct(cx5::EthernetRxRing &ring, unsigned index, Hca::RxQueue &rx, uint8_t *frame,
                              uint16_t bytes, const SoftwareLroFrame &first, cx5::EthernetRxChecksum claim) {
    const bool pushed = software_lro_push(ring, index, rx, frame, bytes, 0, false, first, 0, claim);
    (void)pushed;
    if (rx.lro_counters) {
        if (pushed)
            ++rx.lro_counters->direct_singletons;
        else
            ++rx.lro_counters->direct_failed;
    }
}

void software_lro_seal(SoftwareLroAccumulator &acc, cx5::EthernetRxRing &ring, unsigned index, Hca::RxQueue &rx,
                       SoftwareLroSealReason reason) {
    (void)reason;
    if (!acc.frame || !acc.segments) return;
    RxLroCounters *const counters = rx.lro_counters;
    if (counters) software_lro_note_seal(*counters, reason, acc.segments >= 2);
    // A one-frame accumulator was never merged, so it is delivered with its
    // original wire length (including any padding) and checksum claim, exactly
    // as the ordinary path would. An aggregate uses the rebuilt length and
    // its family's validated claim.
    const uint16_t output = acc.segments >= 2 ? acc.bytes : acc.wire_bytes;
    const uint8_t segments = acc.segments >= 2 ? acc.segments : 0;
    const auto claim = acc.claim; // admission required the family's own claim
    const bool staged = acc.stage.ring != nullptr;
    const bool pushed =
        staged ? software_lro_push_staged(ring, acc.stage, index, rx, acc.frame, output, segments, acc.psh, acc.first,
                                          acc.seq, claim)
               : software_lro_push(ring, index, rx, acc.frame, output, segments, acc.psh, acc.first, acc.seq, claim);
    (void)pushed;
    if (staged) ring.cancel_stage(acc.stage);
    if (counters && !pushed) ++counters->seal_failed;
    acc = SoftwareLroAccumulator{};
}

// Consume one already validated ordinary completion. The common poll loop owns
// the CQE checks, completion counter, consumer update and the single replenish
// call; this function only classifies, accumulates and seals.
// One device-merged aggregate on a software-LRO queue set. The device closed
// its session before writing this completion, so any software run for the
// same queue is older and is sealed first to keep the stream in order. The
// aggregate is rebuilt in its own posted slot and copied to the staging ring
// before the caller reposts that slot; it never joins a software run.
void software_lro_hw_aggregate(SoftwareLroAccumulator &acc, cx5::EthernetRxRing &ring, unsigned index, Hca::RxQueue &rx,
                               const uint8_t mac[6], uint8_t *frame, const cx5::EthernetCompletion &completion) {
    software_lro_seal(acc, ring, index, rx, SoftwareLroSealReason::non_candidate);
    // Full-width length first: an aggregate is bounded by the posted buffer
    // and the staging slot, not by the port MTU.
    if (completion.bytes < cx5::ethernet_min_wire_frame || completion.bytes > cx5::ethernet_rx_frame_limit ||
        completion.bytes > Hca::EthernetRxGeometry::buffer_bytes) {
        ++rx.hw_lro.rejected;
        ++rx.lro_rejected;
        ++rx.malformed;
        return;
    }
    // Only our own unicast IPv4 is ever merged (the TIR mask names IPv4).
    if ((frame[0] & 1) || memcmp(frame, mac, 6) || frame[12] != 0x08 || frame[13] != 0x00) {
        ++rx.hw_lro.rejected;
        ++rx.lro_rejected;
        ++rx.malformed;
        return;
    }
    const uint16_t bytes = uint16_t(completion.bytes);
    cx5::EthernetLroFields fields{};
    fields.segments = completion.lro_num_seg;
    fields.psh = completion.tcp_psh;
    fields.min_ttl = completion.min_ttl;
    fields.window = completion.tcp_window;
    fields.ack = completion.tcp_ack;
    fields.tunnelled = completion.tunnelled;
    fields.checksum_ok = completion.checksum() == cx5::EthernetRxChecksum::ipv4;
    fields.l4_type = uint8_t((completion.rx_type >> 4) & 0x7);
    fields.general = true;
    uint16_t payload = 0;
    if (!cx5::ethernet_lro_reconstruct(frame, bytes, fields, payload)) {
        ++rx.hw_lro.rejected;
        ++rx.lro_rejected;
        ++rx.malformed;
        return;
    }
    // Admitted input: one completion, counted like any other accepted frame.
    ++rx.accepted;
    rx.bytes += completion.bytes;
    if (!ring.push(frame, bytes, cx5::EthernetRxChecksum::ipv4, uint8_t(index), completion.lro_num_seg)) {
        ++rx.dropped;
        return;
    }
    ++rx.queued;
    ++rx.csum_ipv4;
    ++rx.hw_lro.aggregates;
    rx.hw_lro.segments += completion.lro_num_seg;
    rx.hw_lro.bytes += bytes;
    if (completion.tcp_psh) ++rx.hw_lro.psh;
    if (completion.lro_timestamp_valid) ++rx.hw_lro.timestamp_valid;
    ++rx.hw_lro.abort[completion.lro_abort & 3];
}

// One received frame through the software merge stage: checked, then either
// joined to the TCP segment before it or passed on as it is.
void software_lro_consume(SoftwareLroAccumulator &acc, Hca::EthernetQueues &q, cx5::EthernetRxRing &ring,
                          bool stage_enabled, unsigned index, Hca::RxQueue &rx, const uint8_t mac[6],
                          const uint8_t own[6], bool promiscuous, bool no_merge, uint8_t *frame,
                          const cx5::EthernetCompletion &completion) {
    // An aggregate the device made, where it was asked to. One that was in
    // flight when merging was turned off again is as good as any other.
    if (completion.lro_num_seg >= 2 && (q.lro_hw_merge || q.lro_hw_merge_seen)) {
        software_lro_hw_aggregate(acc, ring, index, rx, mac, frame, completion);
        return;
    }
    // Hardware merging is disabled on every TIR in this mode, so a
    // multi-segment completion is an unexpected object.
    if (completion.lro_num_seg >= 2) {
        software_lro_seal(acc, ring, index, rx, SoftwareLroSealReason::bad_input_cq);
        ++rx.lro_rejected;
        ++rx.malformed;
        return;
    }
    // Validate the full-width completion length and admission before reading
    // any frame bytes or narrowing to 16 bits.
    const bool length_ok = completion.bytes >= cx5::ethernet_min_wire_frame &&
                           completion.bytes <= cx5::ethernet_ip_max_frame(q.ip_mtu) &&
                           completion.bytes <= Hca::EthernetRxGeometry::buffer_bytes;
    if (!length_ok) {
        software_lro_seal(acc, ring, index, rx, SoftwareLroSealReason::bad_input_cq);
        if (completion.bytes < cx5::ethernet_min_wire_frame)
            ++rx.malformed_short;
        else
            ++rx.malformed_long;
        ++rx.malformed;
        return;
    }
    if (cx5::ethernet_own_source(frame, mac, own)) {
        software_lro_seal(acc, ring, index, rx, SoftwareLroSealReason::bad_input_cq);
        ++rx.own_source;
        return;
    }
    if (!promiscuous && !cx5::ethernet_data_destination(frame, mac)) {
        software_lro_seal(acc, ring, index, rx, SoftwareLroSealReason::bad_input_cq);
        ++rx.malformed_foreign;
        ++rx.malformed;
        return;
    }
    const uint16_t bytes = uint16_t(completion.bytes);
    const auto claim = software_lro_claim(frame, bytes, completion);
    // One segment an aggregate where the stack cannot be told a count: every
    // frame then goes on alone.
    const unsigned limit = no_merge ? 1u : software_lro_gap(rx.geometry);
    SoftwareLroFrame parsed{};
    // A frame from a VLAN is never merged here: it goes on alone with its tag.
    const bool eligible = !completion.vlan && claim != cx5::EthernetRxChecksum::none &&
                          software_lro_l4_tcp(completion) && software_lro_parse(frame, bytes, mac, parsed) &&
                          claim == (parsed.ipv6 ? cx5::EthernetRxChecksum::ipv6 : cx5::EthernetRxChecksum::ipv4);
    // Every admitted input CQE is accepted and counted; queued is counted
    // once per output frame when it is sealed.
    ++rx.accepted;
    rx.bytes += completion.bytes;
    if (!eligible) {
        software_lro_seal(acc, ring, index, rx, SoftwareLroSealReason::non_candidate);
        if (completion.vlan) ring.tag_next(completion.vlan_tci);
        software_lro_push_direct(ring, index, rx, frame, bytes, parsed, claim);
        ring.tag_clear();
        if (completion.rx_type & 0x80) {
            ++rx.frag_seen;
            if (claim != cx5::EthernetRxChecksum::none) ++rx.frag_claimed;
        }
        return;
    }
    if (!acc.frame) {
        // A PSH-bearing frame can only finish an aggregate, never start one.
        // Nothing is held where nothing may be joined.
        if (parsed.psh || no_merge) {
            software_lro_push_direct(ring, index, rx, frame, bytes, parsed, claim);
            return;
        }
        software_lro_begin(acc, ring, stage_enabled, frame, parsed, bytes, claim);
        return;
    }
    // A changed DF or reserved bit seals the current aggregate and passes the
    // differing frame through unmodified.
    if (parsed.ip_flags != acc.first.ip_flags) {
        software_lro_seal(acc, ring, index, rx, SoftwareLroSealReason::mismatch);
        software_lro_push_direct(ring, index, rx, frame, bytes, parsed, claim);
        return;
    }
    const auto joined = software_lro_join(acc.first, parsed, acc.payload, acc.bytes, acc.segments, limit);
    if (joined == SoftwareLroJoinResult::ok) {
        memcpy(acc.frame + acc.bytes, frame + parsed.payload_at, parsed.payload);
        acc.bytes = uint16_t(acc.bytes + parsed.payload);
        acc.payload = uint16_t(acc.payload + parsed.payload);
        ++acc.segments;
        acc.psh = parsed.psh;
        // PSH, a shorter last segment, or the slot-safety cap seals now.
        if (parsed.psh)
            software_lro_seal(acc, ring, index, rx, SoftwareLroSealReason::psh);
        else if (parsed.payload < acc.first.payload)
            software_lro_seal(acc, ring, index, rx, SoftwareLroSealReason::short_tail);
        else if (acc.segments >= limit)
            software_lro_seal(acc, ring, index, rx, SoftwareLroSealReason::segment_limit);
        return;
    }
    const SoftwareLroSealReason reason =
        joined == SoftwareLroJoinResult::segment_limit         ? SoftwareLroSealReason::segment_limit
        : joined == SoftwareLroJoinResult::payload_frame_limit ? SoftwareLroSealReason::payload_frame_limit
                                                               : SoftwareLroSealReason::mismatch;
    software_lro_seal(acc, ring, index, rx, reason);
    if (parsed.psh || no_merge) {
        software_lro_push_direct(ring, index, rx, frame, bytes, parsed, claim);
        return;
    }
    software_lro_begin(acc, ring, stage_enabled, frame, parsed, bytes, claim);
}
} // namespace

bool Hca::ethernet_rx_poll_queue(EthernetQueues &q, cx5::EthernetRxRing &ring, unsigned index, unsigned budget) {
    RxQueue &rx = q.rx[index];
    RxLroCounters *const lro = rx.lro_counters;
    if (lro) ++lro->polls;
    if (rx.fault || !rx.cq.buffer.cpu) {
        if (lro) ++lro->poll_not_ready;
        return false;
    }
    // The caller apportions the shared ring fairly across live queues and
    // passes this queue's share. Never exceed the ring's current free space or
    // the immutable generation policy's CQE-per-RQ pass cap.
    const uint32_t space = cx5::ethernet_rx_ready_slots - ring.count();
    if (!space) {
        if (lro) ++lro->poll_zero_space;
        return true;
    }
    const uint32_t cap = q.rx_poll_policy.budget_cap;
    if (budget > space) budget = space;
    if (budget > cap) budget = cap;
    if (!budget) {
        if (lro) ++lro->poll_zero_budget;
        return true;
    }
    if (lro) lro->poll_effective_budget_sum += budget;
    const uint32_t entries = 1u << rx.geometry.log;
    const uint32_t lro_poll_before = rx.completions;
    const bool lro_stage = software_lro_stage_enabled(q, rx);
    SoftwareLroAccumulator software{};
    bool any = false;
    const bool enhanced = q.cqe_layout == cx5::EthernetCqeLayout::enhanced;
    for (unsigned round = 0; round < budget; ++round) {
        auto *entry = rx.cq.buffer.cpu + (rx.consumer & (entries - 1)) * 64;
        // The slot this pass consumes. `entry` is redirected to the expanded
        // copy while a compressed block is open; the slot itself then holds
        // a title, a mini array or nothing the device wrote this lap.
        uint8_t *const cq_slot = entry;
        uint8_t expanded[64];
        const bool in_block = rx.cqe_block.left != 0;
        // The lap the decoder checks the owner bit against. An ordinary
        // completion on an enhanced CQ is told by its validity byte alone,
        // as Linux tells it, so its owner bit is taken as it stands.
        uint32_t decode_consumer = rx.consumer;
        if (!in_block) {
            // The enhanced layout tells a written slot by its validity byte,
            // and an array's opcode bits are its count, so the slot is known
            // to be an ordinary completion before INVALID means anything.
            uint8_t op_own;
            if (enhanced) {
                if (!cx5::ethernet_cqe_slot_ready(entry, rx.consumer, rx.geometry.log, q.cqe_layout)) break;
                acquire_dma();
                op_own = entry[63];
                decode_consumer = uint32_t(op_own & 1) << rx.geometry.log;
            } else {
                op_own = static_cast<volatile uint8_t *>(static_cast<void *>(entry))[63];
                if ((op_own & 1) != ((rx.consumer >> rx.geometry.log) & 1)) break; // not complete yet
                acquire_dma();
            }
            const bool array = enhanced && cx5::ethernet_cqe_compressed(op_own);
            // An INVALID (15) or overrun control CQE is never "nothing to do":
            // it means the ring is out of sync and delivery must stop. Only this
            // queue stops; the other keeps serving.
            if (!array && (op_own >> 4) == 15) {
                software_lro_seal(software, ring, index, rx, SoftwareLroSealReason::bad_input_cq);
                ++rx.malformed;
                rx.fault = true;
                break;
            }
            if (cx5::ethernet_cqe_compressed(op_own)) {
                // A title, or in the enhanced layout a mini array. Its count
                // may not exceed the receives outstanding on this queue, and
                // a CQ that was not created compressing never produces one.
                const uint32_t outstanding = rx.producer - rx.harvest;
                const uint32_t limit = outstanding < entries ? outstanding : entries;
                const uint8_t *const beside =
                    rx.cq.buffer.cpu + ((rx.consumer + (enhanced ? entries - 1 : 1)) & (entries - 1)) * 64;
                const bool begun = !q.cqe_compress ? false
                                   : enhanced
                                       ? cx5::ethernet_cqe_enhanced_begin(
                                             rx.cqe_block, rx.cqe_block.title_behind ? beside : nullptr, entry, limit)
                                       : cx5::ethernet_cqe_block_begin(rx.cqe_block, entry, beside, limit);
                if (!begun) {
                    software_lro_seal(software, ring, index, rx, SoftwareLroSealReason::bad_input_cq);
                    ++rx.cqe_block_refused;
                    ++rx.malformed;
                    rx.fault = true;
                    break;
                }
                ++rx.cqe_blocks;
            }
        }
        const bool from_block = rx.cqe_block.left != 0;
        if (from_block && enhanced) {
            cx5::ethernet_cqe_enhanced_next(rx.cqe_block, rx.consumer, rx.geometry.log, expanded);
            entry = expanded;
            decode_consumer = rx.consumer;
            ++rx.cqe_block_packets;
            // The device wrote only the array's own slot. Give every slot the
            // array covers this lap's validity byte, so that one the device
            // keeps skipping is never 256 laps stale and taken for written.
            cq_slot[62] = uint8_t(rx.consumer >> rx.geometry.log);
        } else if (from_block) {
            cx5::ethernet_cqe_block_next(rx.cqe_block, cq_slot, rx.consumer, rx.geometry.log, expanded);
            entry = expanded;
            ++rx.cqe_block_packets;
            // The device wrote at most a title or a mini array here, so the
            // slot's owner byte is not a valid owner for the next lap. Leave
            // it as this lap's phase with the INVALID opcode: not complete
            // next lap until the device writes it again.
            cq_slot[63] = uint8_t(0xf0 | ((rx.consumer >> rx.geometry.log) & 1));
        }
        cx5::EthernetCompletion completion;
        if (!cx5::decode_ethernet_cqe(entry, decode_consumer, rx.geometry.log, completion)) {
            software_lro_seal(software, ring, index, rx, SoftwareLroSealReason::bad_input_cq);
            ++rx.malformed;
            rx.fault = true;
            break;
        }
        any = true;
        // Same strict ownership as the G3 verifier: an error completion, a
        // non-receive opcode or a counter mismatch faults the queue. The CQE
        // is not consumed, no replacement is posted and the buffer is never
        // reused for another frame.
        if (completion.error || !completion.receive || completion.wqe_counter != uint16_t(rx.harvest & 0xffff)) {
            if (completion.wqe_counter != uint16_t(rx.harvest & 0xffff)) ++rx.sequence_errors;
            software_lro_seal(software, ring, index, rx, SoftwareLroSealReason::bad_input_cq);
            ++rx.malformed;
            rx.fault = true;
            break;
        }
        const uint32_t slot = rx.harvest & rx.geometry.mask();
        uint8_t *frame = rx.pool_cpu + uint64_t(slot) * Hca::EthernetRxGeometry::buffer_bytes;
        // The device took the VLAN tag off: a minimum frame is four bytes
        // short of the minimum now, and is padded back as the wire would.
        if (completion.vlan && completion.bytes < cx5::ethernet_min_wire_frame &&
            completion.bytes + cx5::ethernet_vlan_tag_bytes >= cx5::ethernet_min_wire_frame) {
            memset(frame + completion.bytes, 0, cx5::ethernet_min_wire_frame - completion.bytes);
            completion.bytes = cx5::ethernet_min_wire_frame;
        }
        if (completion.vlan) ++rx.vlan_frames;
        if (q.lro_software) {
            software_lro_consume(software, q, ring, lro_stage, index, rx, mac, permanent_mac, ethernet_promiscuous_,
                                 ethernet_lro_no_merge, frame, completion);
        } else {
            // Ordinary frames have no fixed length or sequence. Validate the
            // completion and the wire length, admit only destinations this port
            // claims, then copy for delivery outside the data-path lock.
            // An aggregate is one buffer holding several wire segments, so it is
            // bounded by the posted buffer rather than the port MTU. Everything is
            // validated on the full 32-bit completion length before any narrowing,
            // and an aggregate is only meaningful when merging is enabled.
            uint8_t segments = 0;
            bool aggregate_ok = true;
            bool aggregate_psh = false;
            if (completion.lro_num_seg >= 2) {
                if (!q.lro || completion.bytes > cx5::ethernet_rx_frame_limit) {
                    ++rx.lro_rejected;
                    ++rx.malformed;
                    aggregate_ok = false;
                }
            }
            if (completion.lro_num_seg >= 2 && aggregate_ok) {
                cx5::EthernetLroFields fields{};
                fields.segments = completion.lro_num_seg;
                fields.psh = completion.tcp_psh;
                aggregate_psh = fields.psh;
                fields.min_ttl = completion.min_ttl;
                fields.window = completion.tcp_window;
                fields.ack = completion.tcp_ack;
                fields.tunnelled = completion.tunnelled;
                fields.checksum_ok = completion.checksum() != cx5::EthernetRxChecksum::none;
                fields.l4_type = uint8_t((completion.rx_type >> 4) & 0x7);
                fields.experimental = q.lro_experimental;
                fields.general = q.lro_general;
                if (fields.experimental) fields.expected = q.lro_flow;
                uint16_t payload = 0;
                if (!cx5::ethernet_lro_reconstruct(frame, uint16_t(completion.bytes), fields, payload)) {
                    ++rx.lro_rejected;
                    ++rx.malformed;
                    aggregate_ok = false;
                } else {
                    segments = completion.lro_num_seg;
                }
            }
            const bool length_ok =
                completion.bytes >= cx5::ethernet_min_wire_frame &&
                completion.bytes <= (segments ? cx5::ethernet_rx_frame_limit : cx5::ethernet_ip_max_frame(q.ip_mtu)) &&
                completion.bytes <= Hca::EthernetRxGeometry::buffer_bytes;
            if (!aggregate_ok) {
                // Refused above; the completion is still consumed and replenished.
            } else if (!length_ok) {
                if (completion.bytes < cx5::ethernet_min_wire_frame)
                    ++rx.malformed_short;
                else
                    ++rx.malformed_long;
                ++rx.malformed;
            } else if (cx5::ethernet_own_source(frame, mac, permanent_mac)) {
                ++rx.own_source;
            } else if (!ethernet_promiscuous_ && !cx5::ethernet_data_destination(frame, mac)) {
                ++rx.malformed_foreign;
                ++rx.malformed;
            } else if ((completion.vlan ? ring.tag_next(completion.vlan_tci) : ring.tag_clear()),
                       ring.push(frame, uint16_t(completion.bytes), completion.checksum(), uint8_t(index), segments)) {
                const auto claim = completion.checksum();
                if (completion.rx_type & 0x80) {
                    ++rx.frag_seen;
                    if (claim != cx5::EthernetRxChecksum::none) ++rx.frag_claimed;
                }
                if (claim == cx5::EthernetRxChecksum::ipv4)
                    ++rx.csum_ipv4;
                else if (claim == cx5::EthernetRxChecksum::ipv6)
                    ++rx.csum_ipv6;
                rx.bytes += completion.bytes;
                if (segments) {
                    ++rx.lro_aggregates;
                    rx.lro_segments += segments;
                    rx.lro_bytes += completion.bytes;
                    rx.lro_last_bytes = uint16_t(completion.bytes);
                    rx.lro_last_segments = segments;
                    rx.lro_last_psh = aggregate_psh ? 1 : 0;
                    // The aggregate starts at the first segment's sequence; this
                    // is the value the wire capture must show as the beginning of
                    // the merged range.
                    const uint16_t ethertype = uint16_t((frame[12] << 8) | frame[13]);
                    const size_t l3_at = cx5::ethernet_l2_header_bytes;
                    if (ethertype == cx5::ethernet_ipv4_ethertype && completion.bytes >= l3_at + 20) {
                        const size_t ihl = size_t(frame[l3_at] & 0x0f) * 4;
                        if (ihl >= 20 && completion.bytes >= l3_at + ihl + 8) {
                            const uint8_t *tcp = frame + l3_at + ihl;
                            rx.lro_last_seq =
                                uint32_t(tcp[4]) << 24 | uint32_t(tcp[5]) << 16 | uint32_t(tcp[6]) << 8 | tcp[7];
                        }
                    }
                }
                ++rx.accepted;
                ++rx.queued;
            } else {
                ++rx.dropped;
            }
        }
        ++rx.completions;
        ethernet_rx_replenish(q, index);
        ++rx.consumer;
        // An ordinary completion is the title of a mini array that follows
        // it (enhanced layout); it stays in its slot until then.
        rx.cqe_block.title_behind = enhanced && !from_block;
        cx5::write_be32(rx.cq.buffer.cpu + rx.cq.dbr_offset, rx.consumer & 0xffffff);
        publish_dma();
    }
    const bool budget_end = uint32_t(rx.completions - lro_poll_before) == budget;
    software_lro_seal(software, ring, index, rx,
                      budget_end ? SoftwareLroSealReason::poll_end_budget : SoftwareLroSealReason::poll_end_empty);
    if (lro) {
        const uint32_t consumed = uint32_t(rx.completions - lro_poll_before);
        lro->poll_cqes += consumed;
        if (consumed) ++lro->poll_nonempty;
        if (consumed == budget) {
            ++lro->poll_budget_hits;
            if (budget == cap)
                ++lro->poll_budget_hits_at_cap;
            else
                ++lro->poll_budget_hits_below_cap;
        }
    }
    return any;
}

bool Hca::ethernet_ip_rx_take(EthernetQueues &q, uint8_t *frame, size_t capacity, uint16_t &bytes,
                              cx5::EthernetRxChecksum *checksum, uint8_t *segments, uint8_t *queue) {
    if (q.mode != EthernetQueues::Mode::ip || q.rx_workers != 1) {
        bytes = 0;
        if (segments) *segments = 0;
        return false;
    }
    return q.rx_ring.take(frame, capacity, bytes, checksum, segments, queue);
}

bool Hca::ethernet_ip_rx_peek_shard(EthernetQueues &q, unsigned worker, cx5::EthernetRxRing::View &view) {
    view = cx5::EthernetRxRing::View{};
    if (q.mode != EthernetQueues::Mode::ip || !q.rx_live || q.rx_workers < 2 || worker >= q.rx_workers) return false;
    return q.rx_shard(worker).peek(view);
}
void Hca::ethernet_ip_rx_retire_shard(EthernetQueues &q, unsigned worker) {
    if (q.mode == EthernetQueues::Mode::ip && q.rx_live && q.rx_workers > 1 && worker < q.rx_workers)
        q.rx_shard(worker).retire();
}

bool Hca::ethernet_ip_rx_take_shard(EthernetQueues &q, unsigned worker, uint8_t *frame, size_t capacity,
                                    uint16_t &bytes, cx5::EthernetRxChecksum *checksum, uint8_t *segments,
                                    uint8_t *queue) {
    bytes = 0;
    if (segments) *segments = 0;
    if (q.mode != EthernetQueues::Mode::ip || !q.rx_live || q.rx_workers < 2 || worker >= q.rx_workers) return false;
    return q.rx_shard(worker).take(frame, capacity, bytes, checksum, segments, queue);
}

void Hca::ethernet_rx_replenish(EthernetQueues &q, unsigned index) {
    RxQueue &rx = q.rx[index];
    // Post the replacement at the producer tail, not the harvested slot.
    // Producer and harvest stay `credits` apart, so after the ring wraps the
    // tail slot was harvested `slots - credits` completions earlier (16 for
    // both geometries). On the first pass the slots between the initial
    // producer tail and the ring end are unused, so the first reuse has the
    // same safe distance.
    const uint32_t tail = rx.producer & rx.geometry.mask();
    cx5::encode_receive_wqe(rx.rq_page.cpu + tail * cx5::ethernet_rx_stride, rx.key,
                            rx.pool_dma + uint64_t(tail) * Hca::EthernetRxGeometry::buffer_bytes,
                            Hca::EthernetRxGeometry::buffer_bytes);
    ++rx.producer;
    ++rx.harvest;
    publish_dma();
    cx5::write_be32(rx.rq_page.cpu + rx.geometry.rq_dbr_offset(), rx.producer);
    publish_dma();
}

bool Hca::ethernet_rx_stop(EthernetQueues &q) {
    // Stop polling and replenishment only. The MKeys and pools stay owned
    // until steering is removed and the RQs destroyed, so firmware cannot
    // touch them; ethernet_rx_release runs inside queue destruction.
    q.rx_live = false;
    if (q.mode == EthernetQueues::Mode::diagnostic) q.mode = EthernetQueues::Mode::off;
    return true;
}

bool Hca::ethernet_tx_open(EthernetQueues &q, unsigned index) {
    if (index >= q.tx_count) return false;
    TxQueue &t = q.tx_at(index);
    if (!q.live || !t.sq.live || t.state != 1) return false;
    if (t.mr.live || t.pool.cpu) return false;
    constexpr uint32_t pool = EthernetQueues::tx_slots * EthernetQueues::tx_stride;
    q.open_failed(4, index, 0);
    if (!ethernet_pool_take(pool, t.pool)) {
        t.pool.may_piece = true;
        const IOReturn result = t.pool.allocate(transport.mapper(), pool);
        if (result) return q.open_failed(4, index, uint32_t(result));
    }
    const size_t pages = cx5::kernel_page_list(t.pool.dma, pool, t.pages, sizeof(t.pages) / sizeof(t.pages[0]));
    if (!pages) {
        t.pool.release();
        return false;
    }
    if (!register_mr(t.mr, q.pd.id, t.pool.dma, pool, t.pages, pages, 1, t.key, 12)) {
        q.open_failed(5, index,
                      (uint32_t(transport.last.firmware_status) << 24) | (transport.last.syndrome & 0xffffff));
        if (!transport.quarantined) t.pool.release();
        return false;
    }
    return true;
}

bool Hca::ethernet_tx_start(EthernetQueues &q, uint16_t bytes, uint32_t run, uint32_t sequence, uint32_t count,
                            const uint8_t peer[6]) {
    if (q.tx[0].live || (q.mode != EthernetQueues::Mode::off && q.mode != EthernetQueues::Mode::diagnostic) || !count ||
        bytes < 60 || bytes > 9014 || !peer || (peer[0] & 1))
        return false;
    if (!ethernet_tx_open(q, 0)) return false;
    memcpy(q.tx[0].peer, peer, 6);
    q.tx[0].bytes = bytes;
    q.tx[0].run = run;
    q.tx[0].sequence = sequence;
    q.tx[0].count = count;
    q.tx[0].sent = q.tx[0].completed = 0;
    q.tx[0].producer = q.tx[0].consumer = 0;
    q.tx[0].posted_head = q.tx[0].posted_tail = 0;
    q.mode = EthernetQueues::Mode::diagnostic;
    q.tx[0].live = true;
    return true; // the first pump runs under the provider lock in the caller
}

bool Hca::ethernet_ring_doorbell(EthernetQueues &q, unsigned index, const uint8_t *wqe) {
    // Prefer the dedicated uncached Ethernet UAR page. Without 16 KiB pages
    // the kernel UAR is the only page, and it is uncached whenever BlueFlame
    // is off; with BlueFlame on there is no safe notification page, so the
    // caller must not enable interrupt mode (the arm would fail).
    uint64_t doorbell = 0;
    memcpy(&doorbell, wqe, 8);
    // A scaled transmit queue rings through its own UAR page.
    if (eth_uar2_mapped_ && q.tx_at(index).uar2)
        return transport.write_eth2_64((uint64_t(eth_uar2_.id) << uar_shift_) + 0x800, doorbell);
    if (eth_uar_.live) return transport.write_eth64((uint64_t(eth_uar_.id) << uar_shift_) + 0x800, doorbell);
    if (blueflame_enabled) {
        // Legacy/offline configuration without a dedicated page: the kernel
        // UAR is write-combining, so the frame goes through BlueFlame.
        const bool posted = transport.write_blueflame(
            (uint64_t(uar_.id) << uar_shift_) + 0x800 + (blueflame_posts & 1) * blueflame_buffer_bytes, wqe);
        if (posted) ++blueflame_posts;
        return posted;
    }
    return transport.write64((uint64_t(uar_.id) << uar_shift_) + 0x800, doorbell);
}

bool Hca::ethernet_sq_nop(EthernetQueues &q, unsigned index, uint16_t blocks) {
    // One NOP per remaining block (opcode 0x00, DS=1), as the reference driver
    // posts them. The work-element index is the monotonic 16-bit counter; the
    // ring block is only where the NOP lives.
    if (!blocks || blocks > TxQueue::sq_blocks) return false;
    TxQueue &t = q.tx_at(index);
    for (uint16_t step = 0; step < blocks; ++step) {
        const uint16_t block = uint16_t(t.producer & (TxQueue::sq_blocks - 1));
        auto *wqe = t.sq_page.cpu + uint64_t(block) * cx5::ethernet_wqe_bytes;
        memset(wqe, 0, cx5::ethernet_wqe_bytes);
        cx5::write_be32(wqe + 0, (uint32_t(uint16_t(t.producer)) << 8) | cx5::ethernet_sq_opcode_nop);
        cx5::write_be32(wqe + 4, (t.sq.id << 8) | 1);
        ++t.producer;
        publish_dma();
        cx5::write_be32(t.sq_page.cpu + TxQueue::sq_bytes + cx5::ethernet_send_doorbell_offset,
                        uint32_t(uint16_t(t.producer)));
        publish_dma();
        if (step + 1 == blocks && !ethernet_ring_doorbell(q, index, wqe)) {
            transport.quarantined = true;
            return false;
        }
    }
    return true;
}

// Write one frame's work request on a send queue and ring its doorbell: a
// segmentation request for more than one segment becomes one LSO request,
// anything else an ordinary send. `outcome` says what was posted.
bool Hca::ethernet_post_frame(EthernetQueues &q, unsigned index, const uint8_t *frame, uint16_t bytes,
                              const cx5::EthernetTxMetadata &metadata, PostOutcome *outcome) {
    TxQueue &t = q.tx_at(index);
    PostOutcome result;
    // A segmented request that describes more than one segment becomes one
    // LSO work element; anything else is an ordinary SEND, including a
    // segmentation request whose payload fits a single MSS. That case is not
    // hypothetical: once TSO is advertised the stack flags every TCP packet.
    cx5::EthernetTxMetadata request = metadata;
    uint16_t mss = 0, payload = 0, shape = 0;
    bool segmented = false;
    if (request.flags & cx5::ethernet_tx_lso) {
        // Only a request that describes this frame may fall back. A malformed
        // segmentation request is refused, never quietly sent as a SEND with
        // an unfinished checksum.
        cx5::EthernetTxMetadata described = request;
        if (!cx5::ethernet_tx_metadata_prepare(frame, bytes, described)) return false;
        if (described.protocol != 6 || !described.mss) return false;
        segmented = cx5::ethernet_lso_segments(request, frame, bytes, mss, payload, shape);
        if (!segmented) {
            // A valid request whose whole payload fits one MSS is not
            // segmentation: the frame goes out as an ordinary SEND with the
            // per-segment checksum still completed by hardware.
            const uint32_t tcp_payload = uint32_t(described.l4_length) - described.l4;
            if (tcp_payload > described.mss) return false;
            if (bytes > cx5::ethernet_frame_limit) return false;
            request.flags &= uint16_t(~cx5::ethernet_tx_lso);
            request.mss = 0;
            result.fallback = true;
        }
    }
    const uint16_t blocks = segmented ? shape : uint16_t(1);
    uint16_t write_blocks = blocks; // the encoder reports the shape it wrote
    result.segmented = segmented;
    if (segmented) result.segments = uint16_t((payload + mss - 1) / mss);
    const uint32_t slot = t.slot_of(t.posted_head);
    const uint64_t frame_dma = t.pool.dma + uint64_t(slot) * EthernetQueues::tx_stride;
    // A WQE never crosses the end of the ring, so a shorter tail is filled
    // with NOPs first; the shape is known before anything is written.
    uint16_t start = uint16_t(t.producer & (TxQueue::sq_blocks - 1));
    if (uint32_t(start) + blocks > TxQueue::sq_blocks) {
        const uint16_t pad = uint16_t(TxQueue::sq_blocks - start);
        if (!ethernet_sq_nop(q, index, pad)) return false;
        result.nop_blocks = pad;
        start = 0;
    }
    // The work-element index hardware reports is the monotonic 16-bit
    // counter, not the masked block position.
    const uint16_t counter = uint16_t(t.producer);
    auto *wqe = t.sq_page.cpu + uint64_t(start) * cx5::ethernet_wqe_bytes;
    const size_t room = size_t(TxQueue::sq_blocks - start) * cx5::ethernet_wqe_bytes;
    if (segmented) {
        if (!cx5::encode_lso_frame(wqe, room, t.sq.id, counter, t.key, frame_dma, request, frame, bytes,
                                   write_blocks)) {
            result.segmented = false; // a refused encoder is not a post
            result.refused = true;    // and it is the only refusal we count
            if (outcome) *outcome = result;
            return false;
        }
    } else if (!cx5::encode_send_frame_offload(wqe, t.sq.id, counter, t.key, frame_dma + cx5::ethernet_l2_header_bytes,
                                               request, frame, bytes)) {
        return false;
    }
    // Publish the WQE, then the producer doorbell record, barrier, MMIO. The
    // record and the work-element index are the same monotonic counter.
    publish_dma();
    t.producer += blocks;
    cx5::write_be32(t.sq_page.cpu + TxQueue::sq_bytes + cx5::ethernet_send_doorbell_offset,
                    uint32_t(uint16_t(t.producer)));
    publish_dma();
    if (!ethernet_ring_doorbell(q, index, wqe)) {
        transport.quarantined = true;
        return false;
    }
    if (outcome) *outcome = result;
    t.posted_start[t.posted_head & TxQueue::posted_mask] = counter;
    ++t.posted_head;
    return true;
}

bool Hca::ethernet_tx_pump(EthernetQueues &q) {
    if (!q.tx[0].live || q.mode != EthernetQueues::Mode::diagnostic) return false;
    while (q.tx[0].sent < q.tx[0].count && q.tx[0].sent == q.tx[0].completed) { // one buffer, one outstanding
        auto *frame = q.tx[0].pool.cpu + uint64_t(q.tx[0].sent % EthernetQueues::tx_slots) * EthernetQueues::tx_stride;
        if (!cx5::build_ethernet_test_frame(frame, 16384, q.tx[0].peer, mac, q.tx[0].run,
                                            q.tx[0].sequence + q.tx[0].sent, q.tx[0].bytes))
            return false;
        if (!ethernet_post_frame(q, 0, frame, q.tx[0].bytes)) return false;
        ++q.tx[0].sent;
    }
    return true;
}

// Copy one frame from the stack into the send queue its flow hashes to. A
// frame over the MTU, or one whose queue is stopped, is refused, never sent
// on another queue.
Hca::EthernetTxResult Hca::ethernet_ip_tx_enqueue(EthernetQueues &q, const cx5::EthernetFrameSource &frame,
                                                  uint16_t &bytes) {
    bytes = 0;
    if (q.mode != EthernetQueues::Mode::ip) return EthernetTxResult::unavailable;
    const unsigned queues = q.tx_count;
    bool live = false;
    for (unsigned index = 0; index < queues; ++index)
        live = live || q.tx_at(index).live;
    if (!live) return EthernetTxResult::unavailable;
    // The stack should already honor the MTU; refuse an oversized frame here
    // so the queue never copies or posts more than the configured port.
    if (!frame.length || (frame.length > cx5::ethernet_ip_max_frame(q.ip_mtu) &&
                          !cx5::ethernet_frame_vlan_fits(frame, cx5::ethernet_ip_max_frame(q.ip_mtu))))
        return EthernetTxResult::invalid;
    // One deterministic queue per flow. A frame without a complete tuple uses
    // SQ0; a selected lane that is inactive or faulted refuses the frame and
    // is never rerouted.
    unsigned index = 0;
    if (q.tss && frame.read) {
        uint8_t header[128]{};
        const uint32_t want = frame.length < sizeof header ? frame.length : sizeof header;
        const size_t got = frame.read(frame.context, 0, header, want);
        // A short/invalid prefix cannot describe the flow. Refuse it rather
        // than hash a partial tuple and silently pin the frame to SQ0.
        if (got != want) return EthernetTxResult::invalid;
        // The hash includes the total frame length, matching AppleProvider,
        // so an IPv4/IPv6 header beyond the 128-byte prefix still selects the
        // same flow queue.
        const uint32_t hash = cx5::ethernet_flow_hash(header, uint16_t(got), frame.length);
        if (hash && queues) index = unsigned(hash % queues);
    }
    // Every selected lane, including single-SQ, refuses a faulted or inactive
    // queue. A flow is never moved to another queue behind the stack's back.
    if (!q.tx_at(index).live || q.tx_at(index).fault) return EthernetTxResult::unavailable;
    switch (q.tx_at(index).ring.push(frame, bytes)) {
    case cx5::EthernetTxQueue::Result::ok: return EthernetTxResult::ok;
    case cx5::EthernetTxQueue::Result::full: bytes = 0; return EthernetTxResult::full;
    case cx5::EthernetTxQueue::Result::refused: bytes = 0; return EthernetTxResult::invalid;
    }
    bytes = 0;
    return EthernetTxResult::invalid;
}

bool Hca::ethernet_ip_tx_complete(EthernetQueues &q) {
    if (q.mode != EthernetQueues::Mode::ip) return false;
    return ethernet_tx_poll(q);
}

const uint8_t *Hca::ethernet_ip_tx_ready(EthernetQueues &q, uint16_t &bytes, bool *dma_blocked) {
    bytes = 0;
    if (dma_blocked) *dma_blocked = false;
    if (q.mode != EthernetQueues::Mode::ip) return nullptr;
    const unsigned queues = q.tx_count;
    for (unsigned offset = 0; offset < queues; ++offset) {
        const unsigned index = (q.tx_rr + offset) % queues;
        bool blocked = false;
        const uint8_t *frame = ethernet_ip_tx_ready_lane(q, index, bytes, &blocked);
        if (blocked && dma_blocked) *dma_blocked = true;
        if (!frame) continue;
        q.tx_active = index;
        q.tx_rr = (index + 1) % queues;
        return frame;
    }
    bytes = 0;
    return nullptr;
}

const uint8_t *Hca::ethernet_ip_tx_ready_lane(EthernetQueues &q, unsigned index, uint16_t &bytes, bool *dma_blocked) {
    bytes = 0;
    if (dma_blocked) *dma_blocked = false;
    if (q.mode != EthernetQueues::Mode::ip || index >= q.tx_count) return nullptr;
    TxQueue &t = q.tx_at(index);
    if (!t.live || t.fault || !t.pool.cpu) return nullptr;
    // Capacity, not completion: up to tx_slots frames may be in flight.
    if (t.posted_head - t.posted_tail >= EthernetQueues::tx_slots) {
        uint16_t staged = 0;
        if (dma_blocked && t.ring.head(staged)) *dma_blocked = true;
        return nullptr;
    }
    return t.ring.head(bytes);
}

// Post the frame just copied into the active send queue's next slot.
bool Hca::ethernet_ip_tx_post(EthernetQueues &q, uint16_t bytes) {
    return ethernet_ip_tx_post_lane(q, q.tx_active, bytes);
}

bool Hca::ethernet_ip_tx_post_lane(EthernetQueues &q, unsigned index, uint16_t bytes) {
    if (index >= q.tx_count) return false;
    return ethernet_ip_tx_post_lane(q, index, bytes, q.tx_at(index).ring.head_metadata());
}

// The same for a frame that never was on the staging ring: its request comes
// with it.
bool Hca::ethernet_ip_tx_post_lane(EthernetQueues &q, unsigned index, uint16_t bytes,
                                   const cx5::EthernetTxMetadata &metadata) {
    if (index >= q.tx_count) return false;
    TxQueue &t = q.tx_at(index);
    if (q.mode != EthernetQueues::Mode::ip || !t.live || t.fault) return false;
    const uint32_t limit =
        (metadata.flags & cx5::ethernet_tx_lso) ? cx5::ethernet_superpacket_limit : cx5::ethernet_frame_limit;
    if (!bytes || bytes > limit || t.posted_head - t.posted_tail >= EthernetQueues::tx_slots) return false;
    const uint32_t slot = t.slot_of(t.posted_head);
    PostOutcome outcome;
    if (!ethernet_post_frame(q, index, ethernet_ip_tx_buffer_lane(q, index), bytes, metadata, &outcome)) {
        if (outcome.refused) ++t.lso_refused;
        ++t.errors;
        __atomic_store_n(&t.fault, uint8_t(1), __ATOMIC_RELAXED);
        __atomic_store_n(&t.live, uint8_t(0), __ATOMIC_RELAXED);
        return false;
    }
    if (metadata.flags || metadata.mss) __atomic_fetch_add(&t.offload_posted, 1, __ATOMIC_RELAXED);
    if (outcome.segmented) __atomic_fetch_add(&t.lso_posted, 1, __ATOMIC_RELAXED);
    if (outcome.fallback) ++t.lso_fallback;
    if (outcome.segments) __atomic_fetch_add(&t.lso_segments, outcome.segments, __ATOMIC_RELAXED);
    if (outcome.nop_blocks) __atomic_fetch_add(&t.sq_nop_blocks, outcome.nop_blocks, __ATOMIC_RELAXED);
    // Confirmed on this frame's completion: remember the slot's length.
    t.slot_bytes[slot] = bytes;
    t.ip_bytes = bytes;
    ++t.sent;
    return true;
}

// Every outstanding send at its largest, and one padding to the ring's end.
static_assert(Hca::TxQueue::slots * cx5::ethernet_gather_max_blocks + cx5::ethernet_gather_max_blocks - 1 <=
                  Hca::TxQueue::sq_blocks,
              "the send ring holds a full window of the largest work elements");

int Hca::ethernet_ip_tx_post_reference_lane(EthernetQueues &q, unsigned index, const uint8_t *staged, uint16_t bytes) {
    if (index >= q.tx_count || !staged || bytes != sizeof(cx5::EthernetTxReference)) return -1;
    cx5::EthernetTxReference ref;
    memcpy(&ref, staged, sizeof ref);
    TxQueue &t = q.tx_at(index);
    if (!t.live || t.fault || t.posted_head - t.posted_tail >= EthernetQueues::tx_slots) return -1;
    if (ethernet_ip_tx_post_gather_lane(q, index, ref.bytes, ref.metadata, ref.headers, ref.headers_bytes, ref.pieces,
                                        ref.count, ref.cookie, ref.generation))
        return 1;
    if (!t.live || t.fault) return -1;
    // Checked when it was staged, so this is not expected: the frame is
    // lost like any other the card would not take.
    ++t.errors;
    if (ethernet_tx_held_release && ref.cookie) ethernet_tx_held_release(ref.cookie);
    ethernet_tx_unhold(ref.generation, held_refused);
    return 0;
}

void Hca::ethernet_tx_ring_drop(TxQueue &t) {
    uint16_t bytes = 0;
    while (const uint8_t *staged = t.ring.head(bytes)) {
        if ((t.ring.head_metadata().flags & cx5::ethernet_tx_by_reference) &&
            bytes == sizeof(cx5::EthernetTxReference)) {
            cx5::EthernetTxReference ref;
            memcpy(&ref, staged, sizeof ref);
            ethernet_tx_unhold(ref.generation, held_ring);
            const unsigned room = sizeof ethernet_tx_orphans / sizeof ethernet_tx_orphans[0];
            if (ref.cookie && ethernet_tx_orphan_count >= room) ethernet_tx_held_note(held_orphans_lost);
            if (ref.cookie && ethernet_tx_orphan_count < room)
                ethernet_tx_orphans[ethernet_tx_orphan_count++] = ref.cookie;
        }
        t.ring.pop();
    }
    t.ring.clear();
}

void Hca::ethernet_tx_orphans_free() {
    while (ethernet_tx_orphan_count) {
        void *cookie = ethernet_tx_orphans[--ethernet_tx_orphan_count];
        if (ethernet_tx_held_release) ethernet_tx_held_release(cookie);
    }
}

void Hca::ethernet_tx_drop_held(TxQueue &t) {
    for (unsigned at = 0; at <= TxQueue::posted_mask; ++at) {
        void *&cookie = t.held[at];
        if (!cookie) continue;
        if (ethernet_tx_held_release) ethernet_tx_held_release(cookie);
        __atomic_fetch_sub(&ethernet_tx_held_now, 1, __ATOMIC_RELAXED);
        __atomic_fetch_sub(&ethernet_tx_held_of[t.held_generation[at] & 3], int64_t(1), __ATOMIC_SEQ_CST);
        ethernet_tx_held_note(held_destroyed);
        cookie = nullptr;
    }
}

bool Hca::ethernet_ip_tx_post_gather_lane(EthernetQueues &q, unsigned index, uint16_t bytes,
                                          const cx5::EthernetTxMetadata &metadata, const uint8_t *headers,
                                          uint16_t headers_bytes, const cx5::EthernetTxPiece *pieces, unsigned count,
                                          void *cookie, int held_generation) {
    if (index >= q.tx_count || !cookie || !q.tx_direct_key || !ethernet_tx_held_release) return false;
    TxQueue &t = q.tx_at(index);
    if (q.mode != EthernetQueues::Mode::ip || !t.live || t.fault) return false;
    if (!bytes || t.posted_head - t.posted_tail >= EthernetQueues::tx_slots) return false;
    uint16_t blocks = 0, header = 0;
    uint32_t payload = 0;
    // Refused before anything is written: the caller sends it by the copy.
    if (!cx5::ethernet_lso_gather_shape(metadata, headers, headers_bytes, bytes, count, blocks, header, payload))
        return false;
    uint16_t start = uint16_t(t.producer & (TxQueue::sq_blocks - 1));
    uint16_t pad = 0;
    if (uint32_t(start) + blocks > TxQueue::sq_blocks) {
        pad = uint16_t(TxQueue::sq_blocks - start);
        if (!ethernet_sq_nop(q, index, pad)) return false;
        start = 0;
    }
    const uint16_t counter = uint16_t(t.producer);
    auto *wqe = t.sq_page.cpu + uint64_t(start) * cx5::ethernet_wqe_bytes;
    const size_t room = size_t(TxQueue::sq_blocks - start) * cx5::ethernet_wqe_bytes;
    uint16_t written = 0;
    if (!cx5::encode_lso_gather(wqe, room, t.sq.id, counter, q.tx_direct_key, metadata, headers, headers_bytes, bytes,
                                pieces, count, written) ||
        written != blocks) {
        // Padding may have gone out; the element itself did not. The queue
        // is intact and the caller copies this frame.
        if (pad) __atomic_fetch_add(&t.sq_nop_blocks, pad, __ATOMIC_RELAXED);
        return false;
    }
    publish_dma();
    t.producer += blocks;
    cx5::write_be32(t.sq_page.cpu + TxQueue::sq_bytes + cx5::ethernet_send_doorbell_offset,
                    uint32_t(uint16_t(t.producer)));
    publish_dma();
    if (!ethernet_ring_doorbell(q, index, wqe)) {
        transport.quarantined = true;
        ++t.errors;
        __atomic_store_n(&t.fault, uint8_t(1), __ATOMIC_RELAXED);
        __atomic_store_n(&t.live, uint8_t(0), __ATOMIC_RELAXED);
        // The element is in the ring: the frame stays held with it.
        t.held[t.posted_head & TxQueue::posted_mask] = cookie;
        t.held_generation[t.posted_head & TxQueue::posted_mask] =
            held_generation < 0 ? ethernet_tx_hold() : uint8_t(held_generation & 3);
        t.posted_start[t.posted_head & TxQueue::posted_mask] = counter;
        ++t.posted_head;
        return true;
    }
    const uint32_t slot = t.slot_of(t.posted_head);
    t.held[t.posted_head & TxQueue::posted_mask] = cookie;
    t.held_generation[t.posted_head & TxQueue::posted_mask] =
        held_generation < 0 ? ethernet_tx_hold() : uint8_t(held_generation & 3);
    t.posted_start[t.posted_head & TxQueue::posted_mask] = counter;
    ++t.posted_head;
    __atomic_fetch_add(&t.offload_posted, 1, __ATOMIC_RELAXED);
    __atomic_fetch_add(&t.gather_posted, 1, __ATOMIC_RELAXED);
    cx5::EthernetTxMetadata request = metadata;
    if (cx5::ethernet_tx_metadata_prepare(headers, bytes, request) && request.mss) {
        if (payload <= request.mss) {
            // One segment: counted with the frames marked for segmentation
            // that needed none.
            ++t.lso_fallback;
        } else {
            __atomic_fetch_add(&t.lso_posted, 1, __ATOMIC_RELAXED);
            __atomic_fetch_add(&t.lso_segments, (payload + request.mss - 1) / request.mss, __ATOMIC_RELAXED);
        }
    }
    if (pad) __atomic_fetch_add(&t.sq_nop_blocks, pad, __ATOMIC_RELAXED);
    t.slot_bytes[slot] = bytes;
    t.ip_bytes = bytes;
    ++t.sent;
    return true;
}

void Hca::ethernet_ip_tx_retire(EthernetQueues &q) {
    ethernet_ip_tx_retire_lane(q, q.tx_active);
}

void Hca::ethernet_ip_tx_retire_lane(EthernetQueues &q, unsigned index) {
    if (index < q.tx_count) q.tx_at(index).ring.pop();
}

uint8_t *Hca::ethernet_ip_tx_buffer(EthernetQueues &q) {
    return ethernet_ip_tx_buffer_lane(q, q.tx_active);
}

uint8_t *Hca::ethernet_ip_tx_buffer_lane(EthernetQueues &q, unsigned index) {
    if (index >= q.tx_count) return nullptr;
    TxQueue &t = q.tx_at(index);
    if (!t.pool.cpu) return nullptr;
    // The DMA slot follows the posted ring, not the block position: a padding
    // NOP moves the block position without consuming a frame slot.
    // Only the queue's owner posts and takes completions, so nothing is
    // outstanding against the old base when it moves.
    if (ethernet_tx_slot_reuse && t.posted_head == t.posted_tail) t.slot_base = t.posted_head;
    return t.pool.cpu + uint64_t(t.slot_of(t.posted_head)) * EthernetQueues::tx_stride;
}

uint32_t Hca::ethernet_ip_tx_credit(const EthernetQueues &q) const {
    // Admission does not know which queue a flow will take, so report the
    // tightest live queue's credit.
    uint32_t credit = EthernetQueues::tx_slots;
    const unsigned queues = q.tx_count;
    for (unsigned index = 0; index < queues; ++index) {
        const TxQueue &t = q.tx_at(index);
        if (!t.live) continue;
        const uint32_t used = t.posted_head - t.posted_tail;
        credit = used >= EthernetQueues::tx_slots             ? 0
                 : (EthernetQueues::tx_slots - used) < credit ? (EthernetQueues::tx_slots - used)
                                                              : credit;
    }
    return credit;
}

bool Hca::ethernet_ip_pump(EthernetQueues &q) {
    uint16_t bytes = 0;
    // The queue slot is released once its bytes are in the DMA buffer; the
    // buffer owns them until the completion retires the frame. ready() rotates
    // across live queues, so one busy flow cannot starve the rest.
    while (const uint8_t *frame = ethernet_ip_tx_ready(q, bytes)) {
        if (q.tx_at(q.tx_active).ring.head_metadata().flags & cx5::ethernet_tx_by_reference) {
            if (ethernet_ip_tx_post_reference_lane(q, q.tx_active, frame, bytes) < 0) return false;
            ethernet_ip_tx_retire(q);
            continue;
        }
        memcpy(ethernet_ip_tx_buffer(q), frame, bytes);
        if (!ethernet_ip_tx_post(q, bytes)) return false;
        ethernet_ip_tx_retire(q);
    }
    return !q.tx_faulted();
}

bool Hca::ethernet_ip_tx_service(EthernetQueues &q) {
    if (q.mode != EthernetQueues::Mode::ip || !q.tx_count) return false;
    ethernet_tx_poll(q);
    bool live = false;
    for (unsigned i = 0; i < q.tx_count; ++i)
        live = live || q.tx_at(i).live;
    if (!live) return false;
    return ethernet_ip_pump(q);
}

bool Hca::ethernet_ip_start(EthernetQueues &q, uint16_t mtu) {
    // One ip generation per created queue pair. A second start over the same
    // SQ/CQ would reset counters while stale CQEs remain and could point the
    // pump at a previous run; the caller must recreate the queues.
    if (q.ip_used || q.mode != EthernetQueues::Mode::off || !q.live || q.tx_count < 1 || q.rx_count < 1 || mtu < 1280 ||
        mtu > 9000)
        return false;
    for (unsigned i = 0; i < q.tx_count; ++i) {
        const TxQueue &t = q.tx_at(i);
        if (!t.sq.live || t.state != 1 || t.live || t.mr.live) return false;
    }
    for (unsigned i = 0; i < q.rx_count; ++i) {
        const RxQueue &rx = q.rx[i];
        if (!rx.rq.live || rx.state != 1 || rx.mr.live || rx.pool.cpu) return false;
    }
    q.ip_used = true;
    q.rx_ring.clear();
    for (unsigned worker = 1; worker < q.rx_workers; ++worker)
        q.rx_shard(worker).clear();
    for (unsigned i = 0; i < q.tx_count; ++i)
        ethernet_tx_ring_drop(q.tx_at(i));
    q.ip_mtu = mtu;
    const bool managed = q.rx_poll_managed;
    q.rx_poll_managed = false;
    q.rx_poll_policy = select_rx_poll_policy(q, managed, mtu);
    for (unsigned i = 0; i < q.rx_count; ++i) {
        RxQueue &rx = q.rx[i];
        rx.sequence_errors = 0;
        rx.malformed_short = rx.malformed_long = rx.malformed_foreign = 0;
        rx.csum_ipv4 = rx.csum_ipv6 = rx.frag_seen = rx.frag_claimed = 0;
        rx.queued = rx.dropped = rx.completions = rx.interrupts = 0;
        rx.bytes = 0;
        rx.lro_aggregates = rx.lro_segments = rx.lro_rejected = 0;
        rx.lro_seal_failures = 0;
        rx.lro_bytes = 0;
        rx.lro_last_seq = 0;
        rx.lro_last_bytes = 0;
        rx.lro_last_segments = 0;
        rx.lro_last_psh = 0;
        rx.hw_lro = {};
        rx.fault = false;
    }
    // Arm every receive queue now, not when RSS starts. Each RQ is ready and
    // posted, so switching the TIR from direct to indirect later changes only
    // where frames arrive, never whether a queue can accept them.
    for (unsigned index = 0; index < q.rx_count; ++index)
        if (!ethernet_rx_open(q, index)) return false;
    for (unsigned index = 0; index < q.tx_count; ++index) {
        if (!ethernet_tx_open(q, index)) {
            // The RQs are now armed and can write their pools; the caller
            // must destroy the queues (which resets the RQs) before anything
            // is released. Do not keep opening later SQs after a refusal or
            // quarantine: fail fast with the same unwind contract.
            q.mode = EthernetQueues::Mode::off;
            return false;
        }
    }
    for (unsigned i = 0; i < q.tx_count; ++i) {
        TxQueue &t = q.tx_at(i);
        t.sent = t.completed = 0;
        t.producer = t.consumer = 0;
        ethernet_tx_drop_held(t);
        t.posted_head = t.posted_tail = 0;
        t.gather_posted = 0;
        t.done_packets = t.done_bytes = t.ip_bytes = 0;
        t.errors = 0;
        t.fault = false;
        t.offload_posted = t.lso_posted = t.lso_fallback = t.lso_refused = 0;
        t.lso_segments = t.sq_nop_blocks = 0;
        for (auto &length : t.slot_bytes)
            length = 0;
        t.busy = t.kick = 0;
        t.live = 1;
    }
    q.tx_active = 0;
    q.mode = EthernetQueues::Mode::ip;
    q.rx_live = true;
    // Every queue has its pool: one still kept is of a size or a count no
    // longer used.
    ethernet_pools_trim();
    return true;
}

bool Hca::ethernet_ip_stop(EthernetQueues &q) {
    // Stop engine use only. Steering is removed and the queues destroyed by
    // the caller while the firmware command path is still available.
    q.rx_live = false;
    for (unsigned i = 0; i < q.tx_count; ++i)
        q.tx_at(i).live = 0;
    // Staged frames are discarded at stop and charged to the queue that
    // delivered each one, so the per-queue drop counts stay meaningful once
    // several queues feed the ring.
    uint32_t discarded[EthernetQueues::ethernet_rx_queues_max]{};
    if (q.rx_workers > 1) {
        for (unsigned worker = 0; worker < q.rx_workers; ++worker)
            q.rx_shard(worker).discard(discarded, q.rx_count);
    } else {
        q.rx_ring.discard(discarded, q.rx_count);
    }
    for (unsigned index = 0; index < q.rx_count; ++index)
        q.rx[index].dropped += discarded[index];
    for (unsigned i = 0; i < q.tx_count; ++i)
        ethernet_tx_ring_drop(q.tx_at(i));
    q.tx_active = 0;
    if (q.mode == EthernetQueues::Mode::ip) q.mode = EthernetQueues::Mode::off;
    return true;
}

// Take the send completions of every send queue and free their slots. True
// if any queue made progress.
bool Hca::ethernet_tx_poll(EthernetQueues &q) {
    const unsigned queues = q.tx_count;
    bool any = false;
    for (unsigned index = 0; index < queues; ++index)
        any = ethernet_tx_poll_lane(q, index) || any;
    return any;
}

bool Hca::ethernet_tx_poll_lane(EthernetQueues &q, unsigned index, uint32_t *completed, void **freed,
                                unsigned *freed_count) {
    if (completed) *completed = 0;
    if (freed_count) *freed_count = 0;
    if (index >= q.tx_count) return false;
    TxQueue &t = q.tx_at(index);
    if (!t.live || !t.cq.buffer.cpu) return false;
    bool any = false;
    for (unsigned round = 0; round < 32; ++round) {
        auto *entry = t.cq.buffer.cpu + (t.consumer & ((1u << TxQueue::cq_log) - 1)) * 64;
        const uint8_t owner = static_cast<volatile uint8_t *>(static_cast<void *>(entry))[63];
        if ((owner & 1) != ((t.consumer >> TxQueue::cq_log) & 1)) break;
        acquire_dma();
        cx5::EthernetCompletion completion;
        if (!cx5::decode_ethernet_cqe(entry, t.consumer, TxQueue::cq_log, completion)) {
            ++t.errors;
            __atomic_store_n(&t.fault, uint8_t(1), __ATOMIC_RELAXED);
            __atomic_store_n(&t.live, uint8_t(0), __ATOMIC_RELAXED);
            break;
        }
        any = true;
        // A completion reports the start block of its WQE, which a NOP
        // pad can make different from the completion's own count.
        const bool counter_ok = completion.wqe_counter == t.posted_start[t.posted_tail & TxQueue::posted_mask];
        if (t.posted_head == t.posted_tail || completion.error || completion.receive || !counter_ok) {
            ++t.errors;
            __atomic_store_n(&t.fault, uint8_t(1), __ATOMIC_RELAXED);
            __atomic_store_n(&t.live, uint8_t(0), __ATOMIC_RELAXED);
            break;
        }
        ++t.completed;
        if (completed) ++*completed;
        if (q.mode == EthernetQueues::Mode::ip) {
            // One writer, the queue's owner; the confirmed totals are also
            // read by the counter snapshot, which does not own the queue.
            const uint32_t slot = t.slot_of(t.posted_tail);
            __atomic_store_n(&t.done_packets, t.done_packets + 1, __ATOMIC_RELAXED);
            __atomic_store_n(&t.done_bytes, t.done_bytes + t.slot_bytes[slot], __ATOMIC_RELAXED);
            t.slot_bytes[slot] = 0;
        }
        if (void *&cookie = t.held[t.posted_tail & TxQueue::posted_mask]) {
            // One pass takes at most TxQueue::slots completions.
            if (freed && freed_count && *freed_count < TxQueue::slots)
                freed[(*freed_count)++] = cookie;
            else if (ethernet_tx_held_release)
                ethernet_tx_held_release(cookie);
            cookie = nullptr;
            ethernet_tx_held_note(held_done);
            __atomic_fetch_sub(&ethernet_tx_held_now, 1, __ATOMIC_RELAXED);
            __atomic_fetch_sub(&ethernet_tx_held_of[t.held_generation[t.posted_tail & TxQueue::posted_mask] & 3],
                               int64_t(1), __ATOMIC_SEQ_CST);
        }
        __atomic_store_n(&t.consumer, t.consumer + 1, __ATOMIC_RELAXED);
        ++t.posted_tail;
        cx5::write_be32(t.cq.buffer.cpu + t.cq.dbr_offset, t.consumer & 0xffffff);
        publish_dma();
    }
    return any;
}

bool Hca::ethernet_tx_stop(EthernetQueues &q) {
    for (unsigned i = 0; i < q.tx_count; ++i)
        q.tx_at(i).live = false;
    return true;
}

bool Hca::ethernet_tx_release(EthernetQueues &q) {
    bool held = false;
    for (unsigned i = 0; i < q.tx_count; ++i) {
        const TxQueue &t = q.tx_at(i);
        held = held || t.mr.live || t.pool.cpu != nullptr;
    }
    for (unsigned i = 0; i < q.tx_count; ++i)
        ethernet_tx_ring_drop(q.tx_at(i));
    if (!held) return true;
    if (transport.quarantined && !transport.detached()) return false;
    for (unsigned i = 0; i < q.tx_count; ++i) {
        TxQueue &t = q.tx_at(i);
        if (t.mr.live && !deregister_mr(t.mr, t.key)) return false;
        if (ethernet_pool_put(t.pool)) return false;
    }
    return true;
}

void Hca::ethernet_pools_trim() {
    for (Buffer &spare : ethernet_pool_spare_)
        if (spare.memory || spare.mapping) (void)spare.release();
}

uint64_t Hca::ethernet_pools_kept() const {
    uint64_t bytes = 0;
    for (const Buffer &spare : ethernet_pool_spare_)
        if (spare.cpu) bytes += spare.size;
    return bytes;
}

// A Buffer's size is its request rounded up to 16 KiB.
bool Hca::ethernet_pool_take(uint64_t bytes, Buffer &pool) {
    const uint64_t size = (bytes + 16383) & ~uint64_t(16383);
    for (Buffer &spare : ethernet_pool_spare_) {
        if (!spare.cpu || spare.size != size) continue;
        pool = spare;
        spare = Buffer{};
        ++ethernet_pool_reused;
        return true;
    }
    return false;
}

IOReturn Hca::ethernet_pool_put(Buffer &pool) {
    if (pool.cpu && ethernet_pool_keep && !transport.quarantined && !transport.detached()) {
        for (Buffer &spare : ethernet_pool_spare_) {
            if (spare.cpu || spare.memory || spare.mapping) continue;
            spare = pool;
            pool = Buffer{};
            return kIOReturnSuccess;
        }
    }
    return pool.release();
}

bool Hca::ethernet_rx_release(EthernetQueues &q) {
    q.rx_ring.clear();
    for (unsigned worker = 1; worker < q.rx_workers; ++worker)
        q.rx_shard(worker).clear();
    bool held = false;
    for (unsigned i = 0; i < q.rx_count; ++i)
        held = held || q.rx[i].mr.live || q.rx[i].pool.cpu != nullptr;
    if (!held) return true;
    if (transport.quarantined && !transport.detached()) return false;
    for (unsigned i = 0; i < q.rx_count; ++i) {
        RxQueue &rx = q.rx[i];
        if (rx.mr.live && !deregister_mr(rx.mr, rx.key)) return false;
        if (ethernet_pool_put(rx.pool)) return false;
        rx.pool_cpu = nullptr;
        rx.pool_dma = 0;
    }
    return true;
}

bool Hca::query_pcie_counters(PcieCounters &counters) {
    counters = PcieCounters{};
    if (!transport.ready() || !transport.initialized) return false;
    // MPCNT register data: 8 bytes selecting PCIe index 0 and group 0 without
    // clearing, then 248 bytes of big-endian 32-bit counters.
    header(0x805, 1);
    cx5::write_be32(input_ + 8, 0x9051);
    if (!call(272, 272)) return false;
    const uint8_t *set = output_ + 24;
    counters.rx_errors = cx5::read_be32(set + 8);
    counters.tx_errors = cx5::read_be32(set + 12);
    counters.crc_error_dllp = cx5::read_be32(set + 32);
    counters.crc_error_tlp = cx5::read_be32(set + 36);
    counters.stalled_reads = cx5::read_be32(set + 48);
    counters.stalled_writes = cx5::read_be32(set + 52);
    counters.stalled_reads_events = cx5::read_be32(set + 56);
    counters.stalled_writes_events = cx5::read_be32(set + 60);
    return true;
}
bool Hca::alloc_pd(HardwareObject &pd) {
    header(0x800);
    return create(pd, 16);
}
bool Hca::dealloc_pd(HardwareObject &pd) {
    return destroy(pd, 0x801);
}
// Make a memory key over a list of device pages. A list too long for one
// command goes as a long command; rights the card refuses (atomics, relaxed
// ordering) are dropped and the key made without them.
bool Hca::register_mr(HardwareObject &mr, uint32_t pd, uint64_t address, uint64_t length, const uint64_t *pages,
                      size_t count, uint32_t access, uint32_t &key, unsigned log_page) {
    if (mr.live) return false;
    if (++next_key_ == 0) ++next_key_;
    bool relaxed = relaxed_ordering_requested && !relaxed_ordering_refused;
    // A page list too long for the command buffer is built in its own
    // allocation and sent as a long command.
    if (count > cx5::max_long_mkey_pages) return false;
    const size_t need = 0x110 + ((count + 1) & ~size_t(1)) * 8;
    uint8_t *wire = input_;
    size_t room = sizeof(input_);
    if (need > sizeof(input_)) {
        wire = static_cast<uint8_t *>(IOMallocData(need));
        room = need;
        if (!wire) return false;
    }
    uint32_t rights = access;
    const auto send = [&](bool ordering) {
        const size_t size =
            cx5::create_user_mkey(wire, room, pd, next_key_, address, length, pages, count, rights, log_page, ordering);
        return size && (wire == input_ ? create(mr, size) : create_long(mr, wire, size));
    };
    bool created = send(relaxed);
    // A card that does no atomics refuses a key with that right: the region
    // is then registered without it, as it was before the right was passed on.
    if (!created && (rights & 8) && !transport.quarantined && transport.last.completed &&
        transport.last.firmware_status) {
        rights &= ~8u;
        created = send(relaxed);
    }
    // A clean firmware refusal of the relaxed-ordering bits (not a transport
    // fault) falls back to strict ordering for this and later keys.
    if (!created && relaxed && !transport.quarantined && transport.last.completed && transport.last.firmware_status) {
        relaxed_ordering_refused = true;
        relaxed = false;
        created = send(false);
    }
    if (wire != input_) IOFreeData(wire, need);
    if (!created) return false;
    if (relaxed) ++relaxed_ordering_keys;
    key = (mr.id << 8) | next_key_;
    return true;
}
bool Hca::create_window(HardwareObject &window, uint32_t pd, bool invalidate, uint32_t &key) {
    if (window.live) return false;
    if (++next_key_ == 0) ++next_key_;
    const size_t size = cx5::create_window_mkey(input_, sizeof(input_), pd, next_key_, invalidate);
    if (!size || !create(window, size)) return false;
    key = (window.id << 8) | next_key_;
    return true;
}
bool Hca::destroy_window(HardwareObject &window) {
    return !window.live || destroy(window, 0x202);
}
bool Hca::deregister_mr(HardwareObject &mr, uint32_t key) {
    if (!mr.live) return true;
    if ((key >> 8) != mr.id || (!transport.detached() && mr_in_flight(key))) return false;
    return destroy(mr, 0x202);
}
// Make a completion queue of 2^log_entries entries with its buffer and
// doorbell record. `observer`: a queue a process maps and reads itself.
bool Hca::create_cq(HardwareCQ &cq, uint32_t eqn, uint32_t uar_page, unsigned log_entries, bool observer,
                    cx5::EthernetCqeLayout layout) {
    const bool compress = layout != cx5::EthernetCqeLayout::none;
    const uint32_t use_eqn = eqn == UINT32_MAX ? eq_.id : eqn;
    const uint32_t use_uar = uar_page == UINT32_MAX ? uar_page_index(uar_) : uar_page;
    if (cq.object.live || cq.buffer.memory || !use_eqn) return false;
    if (eqn == UINT32_MAX && !eq_.live) return false;
    // CQ descriptors are 64 bytes. The doorbell follows the descriptor pages;
    // log5/log6 need one 4 KiB page, log9 needs eight. No fallback to a smaller
    // ring: a failed span is a failed queue creation.
    if (log_entries < REALMLX5_CQ_MIN_LOG || log_entries > REALMLX5_CQ_MAX_LOG + (cq.wide ? 1u : 0u)) return false;
    // 128-byte entries: the process's own queue, never read here.
    if (cq.wide && (!observer || compress || !cq.ignore_overrun || log_entries <= REALMLX5_CQ_MIN_LOG)) return false;
    const uint32_t cq_bytes = (1u << log_entries) * 64u;
    const uint32_t pages = (cq_bytes + cx5::ethernet_queue_page_bytes - 1) / cx5::ethernet_queue_page_bytes;
    const uint32_t dbr = pages * cx5::ethernet_queue_page_bytes;
    // The live word sits one 4 KiB page after the record, never inside the
    // entries: an observed CQ's buffer is the layout userspace maps.
    if (dbr != realmlx5_cq_dbr_offset(log_entries)) return false;
    const size_t span =
        observer ? size_t(realmlx5_cq_map_bytes(log_entries)) : size_t(dbr) + cx5::ethernet_queue_page_bytes;
    if (cq.buffer.allocate(transport.mapper(), span)) return false;
    // Commit geometry and observer policy together with the buffer, before
    // CREATE_CQ. A timed-out create leaves the buffer allocated for a later
    // teardown; with default fields that teardown could write the live word
    // into CQE 128 of a deep ring. The early object/buffer guard above means
    // an existing CQ's policy is never overwritten here.
    cq.dbr_offset = dbr;
    cq.log_entries = uint8_t(log_entries);
    cq.observer = observer;
    for (unsigned i = 0; i < (1u << log_entries); ++i)
        cq.buffer.cpu[i * 64 + 63] = 0xf1;
    // The enhanced layout tells a written slot by its validity byte, the low
    // byte of the lap count: 0xff is no lap before the 256th, by when the
    // poll path has rewritten the byte of every slot it passed.
    if (layout == cx5::EthernetCqeLayout::enhanced)
        for (unsigned i = 0; i < (1u << log_entries); ++i)
            cq.buffer.cpu[i * 64 + 62] = 0xff;
    header(0x400);
    cx5::set_bits(input_ + 16, 64, 0x63, 5, log_entries - (cq.wide ? 1u : 0u));
    cx5::set_bits(input_ + 16, 64, 0x68, 24, use_uar);
    // cq_period (12 bits, microseconds) and cq_max_count (16 bits).
    if (cq_period_ || cq_count_) {
        cx5::set_bits(input_ + 16, 64, 0x84, 12, cq_period_ & 0xfff);
        cx5::set_bits(input_ + 16, 64, 0x90, 16, cq_count_);
    }
    // cqe_sz 1: 128 bytes. Marking every 64th byte's owner above marked each
    // entry's, at its end.
    if (cq.wide) cx5::set_bits(input_ + 16, 64, 0x8, 3, 1);
    // Linux mlx5_ib create_cq: cqc.oi from IB_UVERBS_CQ_FLAGS_IGNORE_OVERRUN.
    if (cq.ignore_overrun) cx5::set_bits(input_ + 16, 64, 0x0e, 1, 1);
    if (compress) {
        // cqe_comp_en, and mini_cqe_res_format 1: each mini-entry carries the
        // packet's checksum and byte count. cqe_compression_layout is 0 for
        // the basic layout and 1 for the enhanced one.
        cx5::set_bits(input_ + 16, 64, 0x11, 1, 1);
        cx5::set_bits(input_ + 16, 64, 0x12, 2, unsigned(cx5::EthernetCqeMiniFormat::checksum));
        if (layout == cx5::EthernetCqeLayout::enhanced) cx5::set_bits(input_ + 16, 64, 0x1e, 2, 1);
    }
    cx5::set_bits(input_ + 16, 64, 0xa0, 32, use_eqn);
    cx5::set_bits(input_ + 16, 64, 0x1c0, 64, cq.buffer.dma + dbr);
    for (uint32_t page = 0; page < pages; ++page)
        cx5::write_be64(input_ + 0x110 + page * 8, cq.buffer.dma + uint64_t(page) * cx5::ethernet_queue_page_bytes);
    if (!create(cq.object, 0x110 + pages * 8)) {
        if (!transport.quarantined) cq.buffer.release();
        return false;
    }
    cq.consumer = 0;
    cq.arm_sn = 0;
    if (observer) {
        realmlx5_cq_set_number(cq.buffer.cpu, log_entries, cq.object.id);
        realmlx5_cq_set_live(cq.buffer.cpu, log_entries, 1);
    }
    return true;
}
bool Hca::destroy_cq(HardwareCQ &cq) {
    if (cq.references || cq.outstanding || !destroy(cq.object, 0x401)) return false;
    // A timed-out CREATE_CQ leaves an allocated buffer with no live object;
    // destroy() then returns true without issuing a command. While the
    // transport is quarantined that storage may still be reachable by the
    // firmware, so retain it (and skip the observer write) until detach.
    if (cq.buffer.memory && transport.quarantined && !transport.detached()) return false;
    if (cq.observer && cq.buffer.cpu) realmlx5_cq_set_live(cq.buffer.cpu, cq.log_entries, 0);
    return cq.buffer.release() == kIOReturnSuccess;
}
bool Hca::alloc_xrcd(HardwareObject &xrcd) {
    if (xrcd.live || !user_queues) return false;
    header(0x80e);
    return create(xrcd, 16);
}
bool Hca::dealloc_xrcd(HardwareObject &xrcd) {
    for (auto *srq = srqs_; srq; srq = srq->next)
        if (srq->xrc && srq->xrcd == xrcd.id && xrcd.live) return false;
    return destroy(xrcd, 0x80f);
}
// The placeholder objects XRC and DC need before the first such queue pair
// is made, created once and shared.
bool Hca::xrc_begin(bool basic) {
    // The placeholders are the kernel's own whoever asks first: a joined
    // context's initiator names them as any other does (Linux's are made at
    // start, with no identity).
    struct Own {
        Hca *hca;
        uint16_t uid;
        ~Own() { hca->create_uid = uid; }
    } own{this, create_uid};
    create_uid = 0;
    if (xrc_users_) {
        if (basic && !dc_srq_.object.live && !create_srq(dc_srq_, xrc_pd_.id, REALMLX5_SRQ_MIN_LOG)) return false;
        ++xrc_users_;
        return true;
    }
    bool ok = true;
    if (!xrcd1_.live) {
        header(0x80e);
        ok = create(xrcd1_, 16);
    }
    if (ok && !xrc_pd_.live) ok = alloc_pd(xrc_pd_);
    if (ok && !xrc_cq_.object.live) ok = create_cq(xrc_cq_);
    if (ok && !xrc_srq_.object.live) ok = create_srq(xrc_srq_, xrc_pd_.id, REALMLX5_SRQ_MIN_LOG, &xrc_cq_);
    if (ok && basic && !dc_srq_.object.live) ok = create_srq(dc_srq_, xrc_pd_.id, REALMLX5_SRQ_MIN_LOG);
    if (!ok) {
        xrc_users_ = 1;
        xrc_end();
        return false;
    }
    xrc_users_ = 1;
    return true;
}
void Hca::xrc_end() {
    if (!xrc_users_ || --xrc_users_) return;
    // In the order that leaves nothing naming what goes next. A refusal
    // leaves the object for the next use or for the end of the device.
    if (xrc_srq_.object.live || xrc_srq_.buffer.memory) (void)destroy_srq(xrc_srq_);
    if (dc_srq_.object.live || dc_srq_.buffer.memory) (void)destroy_srq(dc_srq_);
    if (!xrc_srq_.object.live && (xrc_cq_.object.live || xrc_cq_.buffer.memory) && destroy_cq(xrc_cq_)) xrc_cq_ = {};
    if (!xrc_srq_.object.live && !dc_srq_.object.live && xrc_pd_.live) (void)dealloc_pd(xrc_pd_);
    if (xrcd1_.live) (void)destroy(xrcd1_, 0x80f);
}
bool Hca::create_srq(HardwareSRQ &srq, uint32_t pd, unsigned log_entries, HardwareCQ *cq, const HardwareObject *xrcd,
                     bool list) {
    // Userspace posts to a shared receive queue, so it needs the same
    // permission as a user-posted queue pair.
    if (!user_queues || srq.object.live || srq.buffer.memory || pd > 0xffffff || log_entries < REALMLX5_SRQ_MIN_LOG ||
        log_entries > REALMLX5_SRQ_MAX_LOG)
        return false;
    const uint32_t dbr = realmlx5_srq_dbr_offset(log_entries), pages = dbr / 4096;
    if (!xrcd_.live) {
        header(0x80e);
        if (!create(xrcd_, 16)) return false;
    } // ALLOC_XRCD
    if (srq.buffer.allocate(transport.mapper(), realmlx5_srq_map_bytes(log_entries))) return false;
    realmlx5_srq_init(srq.buffer.cpu, log_entries);
    // A ring where the firmware offers one: the hardware then takes entries
    // in index order instead of reading each entry's link to find the next.
    const bool xrc = cq != nullptr;
    if (xrc && (!cq->object.live || (xrcd && !xrcd->live))) {
        srq.buffer.release();
        return false;
    }
    const bool ring = !xrc && cyclic_receive_pool && !list_receive_pools && !list;
    srq.buffer.cpu[realmlx5_srq_form_offset(log_entries)] = ring ? REALMLX5_SRQ_FORM_RING : REALMLX5_SRQ_FORM_LIST;
    if (xrc) {
        // CREATE_XRC_SRQ: the same linked entries of 32 bytes, in a domain,
        // completing on the named CQ. The user index is the one that asks
        // for completions that carry the queue's number.
        const uint32_t domain = xrcd ? xrcd->id : xrcd_.id;
        header(0x705);
        auto *c = input_ + 16;
        cx5::set_bits(c, 64, 0x4, 4, log_entries);
        cx5::set_bits(c, 64, 0x25, 3, 1);
        cx5::set_bits(c, 64, 0x28, 24, domain);
        cx5::set_bits(c, 64, 0x48, 24, cq->object.id);
        cx5::set_bits(c, 64, 0x88, 24, 0xffffff);
        cx5::set_bits(c, 64, 0xc8, 24, pd);
        cx5::set_bits(c, 64, 0x140, 64, srq.buffer.dma + dbr);
        for (uint32_t page = 0; page < pages; ++page)
            cx5::write_be64(input_ + 0x110 + page * 8, srq.buffer.dma + uint64_t(page) * 4096);
        publish_dma();
        if (!create(srq.object, 0x110 + pages * 8)) {
            if (!transport.quarantined) srq.buffer.release();
            return false;
        }
        srq.pd = pd;
        srq.log_entries = uint8_t(log_entries);
        srq.references = 0;
        srq.xrc = true;
        srq.cq = cq;
        srq.xrcd = domain;
        ++cq->references;
        cq->user_mode = true;
        srq.next = srqs_;
        srqs_ = &srq;
        return true;
    }
    // CREATE_RMP: a receive memory pool in the ready state whose work queue
    // is a linked list of 32-byte entries.
    header(0x90c);
    cx5::set_bits(input_, 0x110 + pages * 8, 0x108, 4, 1);
    if (ring) cx5::set_bits(input_, 0x110 + pages * 8, 0x280, 4, 1); // wq_type cyclic
    cx5::set_bits(input_, 0x110 + pages * 8, 0x2c8, 24, pd);
    cx5::set_bits(input_, 0x110 + pages * 8, 0x300, 64, srq.buffer.dma + dbr);
    cx5::set_bits(input_, 0x110 + pages * 8, 0x38c, 4, 5);
    cx5::set_bits(input_, 0x110 + pages * 8, 0x39b, 5, log_entries);
    for (uint32_t page = 0; page < pages; ++page)
        cx5::write_be64(input_ + 0x110 + page * 8, srq.buffer.dma + uint64_t(page) * 4096);
    publish_dma();
    if (!create(srq.object, 0x110 + pages * 8)) {
        if (!transport.quarantined) srq.buffer.release();
        return false;
    }
    srq.pd = pd;
    srq.log_entries = uint8_t(log_entries);
    srq.references = 0;
    srq.next = srqs_;
    srqs_ = &srq;
    return true;
}
// The limit event, as Linux's mlx5_cmd_arm_srq asks for it: ARM_XRC_SRQ for
// an XRC queue (xrc_srqn at 0x48, lwm at 0x70, op_mod 1), and for a receive
// memory pool MODIFY_RMP in the ready state with the lwm bit of its bitmask
// (0xbf), the ready state again in the pool's context (0x108) and the work
// queue's lwm (the context is at 0x100, its work queue 0x180 further on,
// lwm 0x30 into that). Without the state in the context the card refuses
// (status 3, syndrome 0xd604a: seen 2026-12-25).
bool Hca::arm_srq(HardwareSRQ &srq, uint16_t limit) {
    if (!srq.object.live || !transport.ready() || transport.quarantined || limit > srq.capacity()) return false;
    if (srq.xrc) {
        header(0x708, 1);
        cx5::write_be32(input_ + 8, srq.object.id);
        stamp(srq.object.uid);
        cx5::set_bits(input_, 16, 0x70, 16, limit);
        return call(16, 16);
    }
    header(0x90d);
    stamp(srq.object.uid);
    cx5::set_bits(input_, 0x110, 0x40, 4, 1);
    cx5::set_bits(input_, 0x110, 0x48, 24, srq.object.id);
    cx5::set_bits(input_, 0x110, 0xbf, 1, 1);
    cx5::set_bits(input_, 0x110, 0x108, 4, 1);
    cx5::set_bits(input_, 0x110, 0x2b0, 16, limit);
    return call(0x110, 16);
}
// MODIFY_CQ as Linux's mlx5_core_modify_cq_moderation: cqn at 0x48, the
// fields changed at 0x60 (period 1, count 2), the queue's context at 0x80
// with the period (12 bits) and the count (16) in its word at 0x80.
bool Hca::moderate_cq(HardwareCQ &cq, uint16_t period, uint16_t count) {
    if (!cq.object.live || !cq_moderation || period > 0xfff || !transport.ready() || transport.quarantined)
        return false;
    header(0x403);
    cx5::write_be32(input_ + 8, cq.object.id);
    stamp(cq.object.uid);
    cx5::write_be32(input_ + 12, 3);
    cx5::write_be32(input_ + 16 + 0x10, (uint32_t(period) << 16) | count);
    return call(0x110, 16);
}
// ATTACH_TO_MCG and DETACH_FROM_MCG (Linux's mlx5_cmd_attach_mcg): qpn at
// 0x48, the group's address at 0x80.
bool Hca::multicast(HardwareQP &qp, const uint8_t *group, bool attach) {
    if (!qp.object.live || !qp.datagram || !group || !transport.ready() || transport.quarantined) return false;
    header(attach ? 0x806 : 0x807);
    cx5::write_be32(input_ + 8, qp.object.id);
    stamp(qp.object.uid);
    memcpy(input_ + 16, group, 16);
    return call(32, 16);
}
bool Hca::destroy_srq(HardwareSRQ &srq) {
    const bool was_live = srq.object.live;
    if (srq.references || !destroy(srq.object, srq.xrc ? 0x706 : 0x90e)) return false;
    if (was_live) {
        HardwareSRQ **link = &srqs_;
        while (*link && *link != &srq)
            link = &(*link)->next;
        if (*link) *link = srq.next;
        // Receives it completed and nobody read would name a queue that is gone.
        if (srq.xrc && srq.cq && srq.cq->object.live && !transport.detached())
            (void)purge_qp_completions(*srq.cq, srq.object.id, true);
        if (srq.cq && srq.cq->references) --srq.cq->references;
        if (!srqs_ && xrcd_.live) (void)destroy(xrcd_, 0x80f); // DEALLOC_XRCD
    }
    // As for a CQ: storage the firmware may still reach stays until detach.
    if (srq.buffer.memory && transport.quarantined && !transport.detached()) return false;
    if (srq.buffer.release()) return false;
    srq = {};
    return true;
}
bool Hca::create_qp(HardwareQP &qp, uint32_t pd, HardwareCQ &send, HardwareCQ &recv_wanted, uint32_t uar_page,
                    unsigned log_rq, unsigned log_sq, HardwareSRQ *srq) {
    // An initiator has no receive side: it names the driver's placeholder
    // CQ and receive queue. Only a process that posts for itself has one.
    // An initiator, XRC or DC: a send queue only. What it must still name
    // are the defaults Linux gives it (create_user_qp and create_dci).
    const bool xrc = log_rq == xrc_initiator, dci = log_rq == dc_initiator, initiator = xrc || dci;
    // A datagram queue pair is its process's to post to.
    if (qp.datagram && (initiator || uar_page == kernel_uar)) return false;
    if (qp.uc && (initiator || qp.datagram || !unreliable_connected)) return false;
    // A queue pair the kernel posts for completes through the kernel, which
    // no longer reads a CQ its process owns.
    if (uar_page == kernel_uar &&
        (send.owned || recv_wanted.owned || send.ignore_overrun || recv_wanted.ignore_overrun))
        return false;
    if (initiator) {
        if ((xrc && srq) || uar_page == kernel_uar || !send.object.live || qp.object.live) return false;
        if (!xrc_begin(dci && !srq)) return false;
        log_rq = 0;
        if (!srq) srq = xrc ? &xrc_srq_ : &dc_srq_;
    }
    const bool placeholder = srq == &xrc_srq_ || srq == &dc_srq_;
    HardwareCQ &recv = xrc ? xrc_cq_ : recv_wanted;
    struct Undo {
        Hca *hca;
        bool armed;
        ~Undo() {
            if (armed) hca->xrc_end();
        }
    } undo{this, initiator};
    if (!qp_index_.reserve() || qp_index_.size() == qp_index_.limit || qp.object.live || qp.buffer.memory ||
        qp.records || !send.object.live || !recv.object.live || pd > 0xffffff)
        return false;
    // The receive CQ holds back the shared queue's whole capacity, once for
    // each shared queue it serves.
    bool reserve = false;
    if (srq) {
        if (!srq->object.live || (srq->xrc && !xrc)) return false;
        reserve = !placeholder;
        for (auto *other = qps_; other; other = other->next)
            if (other->srq == srq && other->recv_cq == &recv) {
                reserve = false;
                break;
            }
        if (reserve && uint64_t(recv.outstanding) + recv.reserved + srq->capacity() > recv.capacity()) return false;
    }
    const bool user = uar_page != kernel_uar;
    if (user && (!user_queues || uar_page > 0xffffff || uar_page == uar_page_index(uar_))) return false;
    // No receive queue exactly when the receives come from a shared one.
    if ((log_rq == 0) != (srq != nullptr)) return false;
    realmlx5_queue_layout layout{};
    // Only a queue pair whose owner posts for itself has the larger queues.
    if (!user && (log_sq > REALMLX5_QUEUE_MAX_LOG || log_rq > REALMLX5_QUEUE_MAX_LOG)) return false;
    if (!realmlx5_queue_layout_make_sge(&layout, log_rq, log_sq, user && qp.recv_sge ? qp.recv_sge : 1)) return false;
    // Queues deeper than the built-in 32 slots keep their records here; a
    // user-posted QP has none, because userspace wrote its requests.
    const size_t receive_slots = !user && log_rq > 5 ? size_t(1) << log_rq : 0;
    const size_t send_slots = !user && log_sq > 5 ? size_t(1) << log_sq : 0;
    const size_t record_bytes = (receive_slots + send_slots) * sizeof(cx5::WorkRecord);
    cx5::WorkRecord *records = nullptr;
    if (record_bytes && !(records = static_cast<cx5::WorkRecord *>(IOMallocData(record_bytes)))) return false;
    if (qp.buffer.allocate(transport.mapper(), layout.map_bytes)) {
        if (records) IOFreeData(records, record_bytes);
        return false;
    }
    // The queues occupy whole 4 KiB pages up to the doorbell record.
    const uint32_t pages = layout.dbr_offset / 4096;
    header(0x500);
    auto *q = input_ + 24;
    if (qp_ts_format_) cx5::set_bits(q, 232, 0x58, 2, qp_ts_format_);
    cx5::set_bits(q, 232, 0x13, 2, 3);
    cx5::set_bits(q, 232, 0x28, 24, pd);
    cx5::set_bits(q, 232, 0x43, 5, 30);
    cx5::set_bits(q, 232, 0x49, 4, srq ? 0 : log_rq);
    cx5::set_bits(q, 232, 0x51, 4, log_sq);
    // Linux mlx5_ib: log_rq_stride is the receive entry's shift less 4.
    if (!srq && log_rq) cx5::set_bits(q, 232, 0x4d, 3, layout.rq_shift - 4);
    // rq_type 1: receives come from the pool named in srqn_rmpn_xrqn.
    if (srq) {
        // An initiator names a pool too (type 1, as Linux's get_rx_type has
        // it); the card refuses an initiator of type 3 (bad parameter).
        cx5::set_bits(q, 232, 0x565, 3, 1);
        cx5::set_bits(q, 232, 0x568, 24, srq->object.id);
        cx5::set_bits(q, 232, 0x4c8, 24, placeholder ? xrcd1_.id : xrcd_.id);
    }
    if (xrc) cx5::set_bits(q, 232, 0x8, 8, 3);         // service type XRC
    if (dci) cx5::set_bits(q, 232, 0x8, 8, 5);         // service type DCI
    if (qp.datagram) cx5::set_bits(q, 232, 0x8, 8, 2); // service type UD
    if (qp.uc) cx5::set_bits(q, 232, 0x8, 8, 1);       // service type UC
    cx5::set_bits(q, 232, 0x68, 24, user ? uar_page : uar_page_index(uar_));
    cx5::set_bits(q, 232, 0x3e8, 24, send.object.id);
    cx5::set_bits(q, 232, 0x4e8, 24, recv.object.id);
    cx5::set_bits(q, 232, 0x500, 64, qp.buffer.dma + layout.dbr_offset);
    for (uint32_t page = 0; page < pages; ++page)
        cx5::write_be64(input_ + 0x110 + page * 8, qp.buffer.dma + uint64_t(page) * 4096);
    // As rdma-core's mlx5 makes every queue pair where the device has the
    // capability: version 1 and no option, which is what lets a later
    // transition name options. The device answers what it offers.
    if (ece) cx5::write_be32(input_ + 20, 0x10000000u);
    if (qp.scatter_res) cx5::set_bits(q, 232, 0x638, 8, qp.scatter_res);
    if (qp.scatter_req) cx5::set_bits(q, 232, 0x630, 8, qp.scatter_req);
    qp.ece = 0;
    if (!create(qp.object, 0x110 + pages * 8)) {
        if (!transport.quarantined) qp.buffer.release();
        if (records) IOFreeData(records, record_bytes);
        return false;
    }
    if (ece) qp.ece = cx5::read_be32(output_ + 12);
    qp.layout = layout;
    qp.records = records;
    qp.record_bytes = record_bytes;
    if (receive_slots) qp.receives.bind(records, uint32_t(receive_slots));
    if (send_slots) qp.sends.bind(records + receive_slots, uint32_t(send_slots));
    qp.pd = pd;
    qp.send_cq = &send;
    qp.recv_cq = &recv;
    ++send.references;
    ++recv.references;
    qp.srq = srq;
    if (srq) {
        ++srq->references;
        if (reserve) recv.reserved += srq->capacity();
    }
    qp.user_posted = user;
    qp.xrc = xrc ? 1 : 0;
    qp.dc = dci ? 1 : 0;
    undo.armed = false;
    if (user) {
        send.user_mode = true;
        recv.user_mode = true;
    }
    qp.next = qps_;
    qps_ = &qp;
    if (!qp_index_.insert(qp.object.id, &qp)) {
        transport.quarantined = true;
        return false;
    }
    return true;
}
bool Hca::create_dc_target(HardwareQP &qp, uint32_t pd, HardwareCQ &cq, HardwareSRQ &srq, const DcTarget &target) {
    if (!user_queues || qp.object.live || qp.buffer.memory || qp.records || !cq.object.live || !srq.object.live ||
        srq.xrc || &srq == &dc_srq_ || pd > 0xffffff || !qp_index_.reserve() || qp_index_.size() == qp_index_.limit ||
        target.path_mtu < 1 || target.path_mtu > 5 || target.min_rnr_timer > 31 || target.flow_label > 0xfffff ||
        (target.access & ~14u) || ((target.access & 8u) && !atomic_mode_dc) || !target.port || target.port > 2)
        return false;
    // As for a queue pair on a shared queue: the CQ holds back the queue's
    // whole capacity, once.
    bool reserve = true;
    for (auto *other = qps_; other; other = other->next)
        if (other->srq == &srq && other->recv_cq == &cq) {
            reserve = false;
            break;
        }
    if (reserve && uint64_t(cq.outstanding) + cq.reserved + srq.capacity() > cq.capacity()) return false;
    // CREATE_DCT, with the context Linux's mlx5_ib_modify_dct has built by
    // the move to ready-to-receive. The user index asks for completions of
    // the first kind, which name the target by its number.
    header(0x710);
    auto *c = input_ + 16;
    cx5::set_bits(c, 64, 0x28, 24, 0xffffff);
    cx5::set_bits(c, 64, 0x48, 24, cq.object.id);
    cx5::set_bits(c, 64, 0x6c, 1, (target.access >> 2) & 1u);
    cx5::set_bits(c, 64, 0x6d, 1, (target.access >> 1) & 1u);
    if (target.access & 8u) {
        cx5::set_bits(c, 64, 0x6e, 1, 1);
        cx5::set_bits(c, 64, 0x68, 4, atomic_mode_dc);
    }
    if (target.scatter_res) cx5::set_bits(c, 64, 0x88, 8, target.scatter_res);
    cx5::set_bits(c, 64, 0x93, 5, target.min_rnr_timer);
    cx5::set_bits(c, 64, 0xa8, 24, srq.object.id);
    cx5::set_bits(c, 64, 0xc8, 24, pd);
    cx5::set_bits(c, 64, 0xe0, 8, target.traffic_class);
    cx5::set_bits(c, 64, 0xec, 20, target.flow_label);
    cx5::set_bits(c, 64, 0x100, 64, target.key);
    cx5::set_bits(c, 64, 0x145, 3, target.path_mtu);
    cx5::set_bits(c, 64, 0x148, 8, target.port);
    cx5::set_bits(c, 64, 0x150, 16, target.pkey_index);
    cx5::set_bits(c, 64, 0x168, 8, target.source_index);
    cx5::set_bits(c, 64, 0x178, 8, target.hop_limit);
    if (!create(qp.object, 128)) return false;
    qp.layout = {};
    qp.pd = pd;
    qp.send_cq = &cq;
    qp.recv_cq = &cq;
    cq.references += 2;
    cq.user_mode = true;
    qp.srq = &srq;
    ++srq.references;
    if (reserve) cq.reserved += srq.capacity();
    qp.user_posted = true;
    qp.dc = 2;
    qp.state = 2;
    qp.next = qps_;
    qps_ = &qp;
    if (!qp_index_.insert(qp.object.id, &qp)) {
        transport.quarantined = true;
        return false;
    }
    return true;
}
bool Hca::create_xrc_target(HardwareQP &qp, const HardwareObject &xrcd) {
    if (!user_queues || !xrcd.live || !qp_index_.reserve() || qp_index_.size() == qp_index_.limit || qp.object.live ||
        qp.buffer.memory || qp.records)
        return false;
    if (!xrc_begin()) return false;
    // Only a doorbell record: the queue pair has neither queue.
    if (qp.buffer.allocate(transport.mapper(), 4096)) {
        xrc_end();
        return false;
    }
    memset(qp.buffer.cpu, 0, 4096);
    header(0x500);
    auto *q = input_ + 24;
    if (qp_ts_format_) cx5::set_bits(q, 232, 0x58, 2, qp_ts_format_);
    cx5::set_bits(q, 232, 0x8, 8, 3);
    cx5::set_bits(q, 232, 0x13, 2, 3);
    cx5::set_bits(q, 232, 0x28, 24, xrc_pd_.id);
    cx5::set_bits(q, 232, 0x43, 5, 30);
    cx5::set_bits(q, 232, 0x50, 1, 1); // no send queue
    cx5::set_bits(q, 232, 0x565, 3, 1);
    cx5::set_bits(q, 232, 0x568, 24, xrc_srq_.object.id);
    cx5::set_bits(q, 232, 0x4c8, 24, xrcd.id);
    cx5::set_bits(q, 232, 0x3e8, 24, xrc_cq_.object.id);
    cx5::set_bits(q, 232, 0x4e8, 24, xrc_cq_.object.id);
    cx5::set_bits(q, 232, 0x500, 64, qp.buffer.dma);
    publish_dma();
    if (!create(qp.object, 0x110)) {
        if (!transport.quarantined) qp.buffer.release();
        xrc_end();
        return false;
    }
    qp.layout = {};
    qp.pd = xrc_pd_.id;
    qp.send_cq = &xrc_cq_;
    qp.recv_cq = &xrc_cq_;
    xrc_cq_.references += 2;
    qp.srq = nullptr;
    qp.user_posted = true;
    qp.xrc = 2;
    qp.next = qps_;
    qps_ = &qp;
    if (!qp_index_.insert(qp.object.id, &qp)) {
        transport.quarantined = true;
        return false;
    }
    return true;
}
bool Hca::error_qp(HardwareQP &qp) {
    // 2ERR_QP: from any state but reset. Firmware stops the queue pair and
    // completes everything outstanding, and anything posted later, as
    // flushed; the records and credits are released as those are read.
    if (!qp.object.live || !qp.state || !transport.ready()) return false;
    header(0x507);
    cx5::write_be32(input_ + 8, qp.object.id);
    stamp(qp.object.uid);
    if (!call()) return false;
    qp.state = 6;
    return true;
}
bool Hca::query_qp_state(HardwareQP &qp, uint8_t &state) {
    if (!qp.object.live || !transport.ready() || transport.quarantined) return false;
    // QUERY_QP: the queue pair's context starts at +0x18 of the answer and
    // its first four bits are the state, in firmware's numbering.
    header(0x50b);
    cx5::write_be32(input_ + 8, qp.object.id);
    stamp(qp.object.uid);
    if (!call(16, 272)) return false;
    static constexpr uint8_t ib_state[16] = {0, 1, 2, 3, 5, 4, 6, 4, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    state = ib_state[output_[0x18] >> 4];
    return state != 0xff;
}
// Move a queue pair to reset on the card, then remove its entries from the
// completion queues it shares, leaving other queue pairs' entries alone.
bool Hca::reset_qp(HardwareQP &qp) {
    const bool was_live = qp.object.live;
    const bool removed = transport.detached();
    if (was_live && !removed && !qp.user_posted &&
        (qp.send_cq->outstanding < qp.sends.pending() || qp.recv_cq->outstanding < qp.receives.pending() ||
         (qp.send_cq == qp.recv_cq && qp.send_cq->outstanding < qp.sends.pending() + qp.receives.pending()))) {
        transport.quarantined = true;
        return false;
    }
    if (was_live && qp.state && !removed) {
        header(0x50a);
        cx5::write_be32(input_ + 8, qp.object.id);
        stamp(qp.object.uid);
        if (!call()) return false;
        qp.state = 0;
    }
    if (was_live) {
        // A successful firmware RESET stops this QP before memory is released.
        // Remove its CQEs without discarding other QPs sharing either CQ.
        if (!removed && (!purge_qp_completions(*qp.send_cq, qp.object.id) ||
                         (qp.recv_cq != qp.send_cq && !purge_qp_completions(*qp.recv_cq, qp.object.id))))
            return false;
        // A target's receives are on the CQs of its domain's receive queues.
        if (!removed && qp.xrc == 2)
            for (auto *srq = srqs_; srq; srq = srq->next)
                if (srq->xrc && srq->cq != &xrc_cq_ && srq->cq->object.live &&
                    !purge_qp_completions(*srq->cq, qp.object.id))
                    return false;
        if (!removed) {
            qp.send_cq->outstanding -= qp.sends.pending();
            qp.recv_cq->outstanding -= qp.receives.pending();
        }
        qp.sends.removed();
        qp.receives.removed();
        if (removed) {
            // Recover software accounting from retained queues, not from a
            // corrupt shared total. This does not establish DMA-stop proof.
            qp.state = 0;
            rebuild_cq_accounting(*qp.send_cq);
            if (qp.recv_cq != qp.send_cq) rebuild_cq_accounting(*qp.recv_cq);
        }
        qp.producer = qp.recv_producer = 0;
        // Queues and doorbell record; the capability block stays.
        memset(qp.buffer.cpu, 0, qp.layout.info_offset);
        publish_dma();
    }
    return true;
}
// Destroy a queue pair. A DC target is drained first; the memory behind
// the queue pair is released only once the card has confirmed.
bool Hca::destroy_qp(HardwareQP &qp) {
    const bool was_live = qp.object.live;
    const uint32_t qpn = qp.object.id;
    const bool xrc = was_live && (qp.xrc || qp.dc == 1);
    if (qp.dc == 2) {
        // A DC target is drained first, and destroyed when firmware says it
        // has drained. Linux waits for the event; the state is read here.
        if (was_live && !transport.detached()) {
            if (qp.state != 6) {
                header(0x712);
                cx5::write_be32(input_ + 8, qpn);
                stamp(qp.object.uid);
                if (!call()) return false;
                qp.state = 6;
            }
            for (unsigned tries = 0;; ++tries) {
                header(0x713);
                cx5::write_be32(input_ + 8, qpn);
                stamp(qp.object.uid);
                if (!call(16, 128)) return false;
                if ((output_[16] & 0x0f) == 2) break;
                if (tries >= 2000) return false;
                IOSleep(1);
            }
            if (!purge_qp_completions(*qp.recv_cq, qpn)) return false;
        }
        if (!destroy(qp.object, 0x711)) return false;
    } else {
        if (!reset_qp(qp)) return false;
        if (!destroy(qp.object, 0x501)) return false;
    }
    if (was_live) {
        HardwareQP **link = &qps_;
        while (*link && *link != &qp)
            link = &(*link)->next;
        if (*link) *link = qp.next;
        qp_index_.erase(qpn, &qp);
        if (qp.srq && qp.srq->references) --qp.srq->references;
        rebuild_cq_accounting(*qp.send_cq);
        if (qp.recv_cq != qp.send_cq) rebuild_cq_accounting(*qp.recv_cq);
    }
    if (qp.buffer.release()) return false;
    if (qp.records) {
        qp.sends.unbind();
        qp.receives.unbind();
        IOFreeData(qp.records, qp.record_bytes);
    }
    qp = {};
    if (xrc) xrc_end();
    return true;
}
void Hca::rebuild_cq_accounting(HardwareCQ &cq) {
    cq.references = cq.outstanding = cq.reserved = 0;
    for (auto *srq = srqs_; srq; srq = srq->next)
        srq->counted = false;
    for (auto *qp = qps_; qp; qp = qp->next) {
        if (!qp->object.live) continue;
        if (qp->send_cq == &cq) {
            ++cq.references;
            cq.outstanding += qp->sends.pending();
        }
        if (qp->recv_cq == &cq) {
            ++cq.references;
            cq.outstanding += qp->receives.pending();
            if (qp->srq && !qp->srq->xrc && !qp->srq->counted) {
                qp->srq->counted = true;
                cq.reserved += qp->srq->capacity();
            }
        }
    }
    for (auto *srq = srqs_; srq; srq = srq->next)
        if (srq->xrc && srq->cq == &cq) ++cq.references;
}
bool Hca::purge_qp_completions(HardwareCQ &cq, uint32_t qpn, bool by_queue) {
    if (!cq.object.live || !transport.ready()) return false;
    // Its process discards what a destroyed queue pair left, as rdma-core's
    // provider does for a CQ it owns.
    if (cq.owned) return true;
    unsigned visible = 0;
    // Freeze the current published prefix; the hardware cannot reuse these
    // slots until we advance the CQ consumer doorbell below.
    const uint32_t log = cq.log_entries, slots = uint32_t(1) << log, mask = slots - 1;
    for (; visible < slots; ++visible) {
        const uint32_t index = cq.consumer + visible;
        auto *entry = cq.buffer.cpu + (index & mask) * 64;
        const uint8_t owner = static_cast<volatile uint8_t *>(entry)[63];
        if ((owner >> 4) == 15 || (owner & 1) != ((index >> log) & 1)) break;
        acquire_dma();
        cx5::Completion decoded{};
        if (cx5::decode_cqe(entry, index, log, decoded) == cx5::CQResult::unsupported) {
            transport.quarantined = true;
            return false;
        }
    }
    // User-posted QPs deliver completions the kernel never counted.
    if (!cq.user_mode && visible > cq.outstanding + cq.reserved) {
        transport.quarantined = true;
        return false;
    }
    unsigned discarded = 0;
    for (unsigned remaining = visible; remaining; --remaining) {
        const uint32_t index = cq.consumer + remaining - 1;
        auto *entry = cq.buffer.cpu + (index & mask) * 64;
        const uint8_t kind = entry[63] >> 4;
        if (by_queue ? (kind != 0 && kind != 13 && (cx5::read_be32(entry + 32) & 0xffffff) == qpn)
                     : (cx5::read_be32(entry + 56) & 0xffffff) == qpn) {
            ++discarded;
            continue;
        }
        if (discarded) {
            const uint32_t destination = index + discarded;
            auto *moved = cq.buffer.cpu + (destination & mask) * 64;
            memcpy(moved, entry, 64);
            moved[63] = uint8_t((moved[63] & 0xfe) | ((destination >> log) & 1));
        }
    }
    if (discarded) {
        cq.consumer += discarded;
        publish_dma();
        realmlx5_cq_set_consumer(cq.buffer.cpu, log, cq.consumer);
        publish_dma();
    }
    return true;
}
bool Hca::transition(HardwareQP &qp, uint16_t opcode, const cx5::RCConnection &requested) {
    cx5::RCConnection connection = requested;
    connection.log_ack_req_freq = ack_request_every_packet ? 0 : 8;
    if (!qp.object.live || connection.qpn != qp.object.id || connection.pd != qp.pd ||
        connection.cq != qp.send_cq->object.id || connection.doorbell != qp.buffer.dma + qp.layout.dbr_offset ||
        connection.responder_resources > (1u << log_read_responder_max) ||
        connection.initiator_depth > (1u << log_read_requester_max) || opcode != 0x502 + qp.state ||
        !cx5::encode_rc_transition(input_, sizeof(input_), opcode, connection))
        return false;
    cx5::set_bits(input_ + 24, 232, 0x4e8, 24, qp.recv_cq->object.id);
    if (qp.dc == 1) {
        cx5::set_bits(input_ + 24, 232, 0x8, 8, 5);
        if (opcode == 0x503) {
            // A DC initiator has no peer and answers nothing. Linux's
            // __mlx5_ib_modify_qp gives it only what its attributes name (the
            // path's size and source address) and no optional parameter: no
            // rights, no responder values, and no UDP source port, which
            // mlx5_set_path writes only for a queue pair with a destination.
            auto *q = input_ + 24;
            cx5::write_be32(input_ + 12, 0);
            cx5::set_bits(q, 232, 0x4a3, 5, 0);
            cx5::set_bits(q, 232, 0x488, 3, 0);
            cx5::set_bits(q, 232, 0x490, 2, 0);
            cx5::set_bits(q + 24, 44, 0x110, 16, 0);
        }
    }
    if (qp.uc) {
        // Unreliable connected, as Linux's __mlx5_ib_modify_qp moves one:
        // the service type with every move, and of the optional parameters
        // only what its table allows this type, which here is none. It
        // answers nothing, so it has no acknowledgement, retry or read
        // value; the remote-write right was given with initialization.
        auto *q = input_ + 24;
        cx5::set_bits(q, 232, 0x8, 8, 1);
        cx5::set_bits(q, 232, 0x380, 4, 0);
        if (opcode == 0x503) {
            cx5::write_be32(input_ + 12, 0);
            cx5::set_bits(q, 232, 0x4a3, 5, 0);
            cx5::set_bits(q, 232, 0x488, 3, 0);
            cx5::set_bits(q, 232, 0x490, 2, 0);
        }
    }
    if (qp.xrc) {
        // The service type goes with every transition; Linux names no CQ
        // where the queue pair has none of its own.
        cx5::set_bits(input_ + 24, 232, 0x8, 8, 3);
        cx5::set_bits(input_ + 24, 232, 0x4e8, 24, 0);
        if (qp.xrc == 2) cx5::set_bits(input_ + 24, 232, 0x3e8, 24, 0);
    }
    // The options go with the transition they were named for and the
    // device's answer is kept (Linux's mlx5_core_qp_modify).
    const bool named = ece && connection.ece;
    if (!named) cx5::write_be32(input_ + 20, 0);
    stamp(qp.object.uid);
    if (!call(272)) return false;
    if (named) qp.ece = cx5::read_be32(output_ + 12);
    ++qp.state;
    return true;
}
// As Linux's __mlx5_ib_modify_qp writes them for IB_QPT_UD: the service
// type, the migrated path state, the domain and the completion queues with
// every move, and the largest message (mtu 4096, log_msg_max 12) whatever
// the port's. No optional parameter is named.
bool Hca::datagram_transition(HardwareQP &qp, uint16_t opcode, uint32_t qkey, uint8_t tx_port, uint32_t send_psn) {
    if (!qp.object.live || !qp.datagram || !qp.user_posted || opcode != 0x502 + qp.state || opcode > 0x504 ||
        send_psn > 0xffffff || tx_port > 2 || !transport.ready())
        return false;
    memset(input_, 0, 272);
    cx5::write_be32(input_, uint32_t(opcode) << 16);
    cx5::write_be32(input_ + 8, qp.object.id);
    auto *q = input_ + 24;
    cx5::set_bits(q, 232, 0x8, 8, 2);
    cx5::set_bits(q, 232, 0x13, 2, 3);
    cx5::set_bits(q, 232, 0x28, 24, qp.pd);
    cx5::set_bits(q, 232, 0x3e8, 24, qp.send_cq->object.id);
    cx5::set_bits(q, 232, 0x4e8, 24, qp.recv_cq->object.id);
    cx5::set_bits(q, 232, 0x40, 3, 5);
    cx5::set_bits(q, 232, 0x43, 5, 12);
    if (tx_port) cx5::set_bits(q, 232, 0x4, 4, tx_port);
    if (opcode == 0x502) {
        cx5::set_bits(q, 232, 0x540, 32, qkey);
        cx5::set_bits(q, 232, 0xc0 + 0x128, 8, 1); // the port
        cx5::set_bits(q, 232, 0x500, 64, qp.buffer.dma + qp.layout.dbr_offset);
    } else if (opcode == 0x504)
        cx5::set_bits(q, 232, 0x3c8, 24, send_psn);
    stamp(qp.object.uid);
    if (!call(272)) return false;
    ++qp.state;
    return true;
}
bool Hca::post(HardwareQP &qp, uint64_t work_id, uint8_t opcode, uint64_t local, uint32_t lkey, uint32_t length,
               uint64_t remote, uint32_t rkey) {
    cx5::SendRequest request;
    request.opcode = opcode;
    request.remote = remote;
    request.rkey = rkey;
    request.flags = cx5::send_flag_signaled;
    request.sge[0] = {local, lkey, length};
    request.sge_count = 1;
    return post(qp, work_id, request);
}
bool Hca::post(HardwareQP &qp, uint64_t work_id, const cx5::SendRequest &request) {
    // Unreliable connected carries sends and writes only.
    if (qp.uc && request.opcode != cx5::wqe_send && request.opcode != cx5::wqe_send_imm &&
        request.opcode != cx5::wqe_write && request.opcode != cx5::wqe_write_imm)
        return false;
    if (qp.user_posted || !qp.object.live || qp.state != 3 || !transport.ready() || request.inline_data ||
        !send_room(qp, (request.flags & cx5::send_flag_signaled) != 0))
        return false;
    uint32_t length = 0;
    if (!cx5::request_check(request, length)) return false;
    auto *wqe = qp.buffer.cpu + qp.layout.sq_offset + (qp.producer & qp.layout.sq_mask) * 64;
    if (!cx5::encode_send_request(wqe, 64, qp.object.id, uint16_t(qp.producer), request)) return false;
    uint32_t lkeys[3];
    for (unsigned i = 0; i < request.sge_count; ++i)
        lkeys[i] = request.sge[i].lkey;
    // Every request holds a completion-queue credit until it is released: an
    // unsignalled one produces no entry when it succeeds, but one when it fails.
    if (!qp.sends.post(qp.producer, work_id, request.opcode, length, lkeys, request.sge_count,
                       (request.flags & cx5::send_flag_signaled) != 0))
        return false;
    ++qp.send_cq->outstanding;
    publish_dma();
    cx5::write_be32(qp.buffer.cpu + qp.layout.dbr_offset + 4, qp.producer + 1);
    publish_dma();
    const uint64_t uar = uint64_t(uar_.id) << uar_shift_;
    bool posted = false;
    if (blueflame_enabled) {
        // This register belongs to the HCA, not to a QP: alternate across all
        // serialized posts, including different QPs and QP resets.
        posted = transport.write_blueflame(uar + 0x800 + (blueflame_posts & 1) * blueflame_buffer_bytes, wqe);
        if (posted) ++blueflame_posts;
    } else {
        uint64_t doorbell;
        memcpy(&doorbell, wqe, 8);
        posted = transport.write64(uar + 0x800, doorbell);
    }
    if (!posted) {
        transport.quarantined = true;
        return false;
    }
    ++qp.producer;
    return true;
}
bool Hca::receive(HardwareQP &qp, uint64_t work_id, uint64_t address, uint32_t length, uint32_t lkey) {
    if (qp.user_posted || qp.srq || !qp.object.live || qp.state < 1 || !transport.ready() ||
        (length && (!lkey || address > UINT64_MAX - length)) || !qp.receives.can_post(qp.recv_producer) ||
        qp.recv_cq->outstanding + qp.recv_cq->reserved >= qp.recv_cq->capacity())
        return false;
    auto *wqe = qp.buffer.cpu + (qp.recv_producer & qp.layout.rq_mask) * 16;
    // No length is a receive with no buffer, for a zero-length SEND or the
    // immediate of an RDMA WRITE; its entry names no memory.
    if (!length) {
        lkey = cx5::invalid_lkey;
        address = 0;
    }
    cx5::write_be32(wqe, length);
    cx5::write_be32(wqe + 4, lkey);
    cx5::write_be64(wqe + 8, address);
    if (!qp.receives.post(qp.recv_producer, work_id, 0x0a, length, lkey)) return false;
    ++qp.recv_cq->outstanding;
    publish_dma();
    cx5::write_be32(qp.buffer.cpu + qp.layout.dbr_offset, qp.recv_producer + 1);
    publish_dma();
    ++qp.recv_producer;
    return true;
}
cx5::CQResult Hca::poll(HardwareCQ &cq, cx5::Completion &completion, cx5::WorkRecord &work, void **client_context,
                        bool *user_posted) {
    if (client_context) *client_context = nullptr;
    if (user_posted) *user_posted = false;
    if (!cq.object.live || !transport.ready()) return cx5::CQResult::unsupported;
    if (cq.owned) return cx5::CQResult::empty; // Its process reads it.
    const uint32_t log = cq.log_entries;
    auto *entry = cq.buffer.cpu + (cq.consumer & cq.capacity()) * 64;
    const uint8_t owner = static_cast<volatile uint8_t *>(entry)[63];
    if ((owner >> 4) == 15 || (owner & 1) != ((cq.consumer >> log) & 1)) return cx5::CQResult::empty;
    acquire_dma();
    auto result = cx5::decode_cqe(entry, cq.consumer, log, completion);
    if (result != cx5::CQResult::empty && result != cx5::CQResult::unsupported) {
        auto *qp = qp_index_.find(completion.qpn);
        const bool send = completion.opcode == 0 || completion.opcode == 13;
        // A target's receive completes on the CQ of the receive queue it
        // used, which the entry names.
        uint32_t xrc_queue = 0;
        if (qp && !send && qp->xrc == 2) {
            const uint32_t srqn = cx5::read_be32(entry + 32) & 0xffffff;
            for (auto *srq = srqs_; srq; srq = srq->next)
                if (srq->xrc && srq->cq == &cq && srq->object.id == srqn && srq != &xrc_srq_) {
                    xrc_queue = srqn;
                    break;
                }
        }
        if (!qp || (!xrc_queue && (send ? qp->send_cq : qp->recv_cq) != &cq)) {
            transport.quarantined = true;
            return cx5::CQResult::unsupported;
        }
        if (xrc_queue) {
            // The entry's index, with the queue's number above it.
            work = {};
            work.id = (uint64_t(xrc_queue) << 32) | completion.wqe_counter;
            work.counter = completion.wqe_counter;
            work.length = completion.bytes;
            work.occupied = false;
            if (user_posted) *user_posted = true;
        } else if (qp->user_posted || (!send && qp->srq)) {
            // No kernel record exists: the hardware counter is the identity
            // and userspace, which wrote the WQE, maps it to its own request.
            // A shared receive queue's counter is the entry's index.
            work = {};
            work.id = completion.wqe_counter;
            work.counter = completion.wqe_counter;
            work.length = completion.bytes;
            work.occupied = false;
            if (user_posted) *user_posted = true;
        } else {
            // A send completion also releases the unsignalled requests
            // posted before it, each with the credit it held.
            uint32_t released = 1;
            const bool matched = send ? qp->sends.complete_through(completion.wqe_counter, work, released)
                                      : qp->receives.complete(completion.wqe_counter, work);
            if (!matched || cq.outstanding < released) {
                transport.quarantined = true;
                return cx5::CQResult::unsupported;
            }
            cq.outstanding -= released;
        }
        if (client_context) *client_context = qp->client_context;
        ++cq.consumer;
        realmlx5_cq_set_consumer(cq.buffer.cpu, log, cq.consumer);
        publish_dma();
    }
    return result;
}
bool Hca::mr_in_flight(uint32_t key) const {
    for (auto *qp = qps_; qp; qp = qp->next)
        if (qp->sends.references(key) || qp->receives.references(key)) return true;
    return false;
}
void *Hca::qp_context(uint32_t qpn) const {
    auto *qp = qp_index_.find(qpn);
    return qp && qp->object.live ? qp->client_context : nullptr;
}
} // namespace cx5_native
