#include "managed_multicast.hpp"
#include "pcie_payload.hpp"
#include "cx5_ethernet_frame.hpp"
// Exercises the actual kernel_hca.cpp with a deterministic fake transport.
// This is not a hardware, Apple ABI, or native discovery test.
#include "kernel_hca.hpp"
#include "apple_data_verbs.hpp"
#include "cx5_cq_observer.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <set>
#include <vector>
#include <memory>
#include <sys/errno.h>

#include "fake_kernel_transport.hpp"
using namespace cx5_test;

namespace {
using namespace cx5_native;
void completion(HardwareCQ &cq, HardwareQP &qp, uint16_t counter, uint8_t opcode = 0, uint8_t syndrome = 0,
                unsigned ahead = 0) {
    auto *entry = cq.buffer.cpu + ((cq.consumer + ahead) & 31) * 64;
    memset(entry, 0, 64);
    cx5::write_be32(entry + 56, qp.object.id);
    entry[60] = uint8_t(counter >> 8);
    entry[61] = uint8_t(counter);
    entry[55] = syndrome;
    entry[63] = uint8_t((opcode << 4) | (((cq.consumer + ahead) >> 5) & 1));
}
void reset() {
    assert(!sim.buffers);
    sim = Simulation{};
}
void connect(Hca &hca, HardwareQP &qp) {
    cx5::RCConnection c{
        qp.object.id, qp.pd, qp.send_cq->object.id, 17, 0x123456, 0x654321, qp.buffer.dma + qp.layout.dbr_offset,
        {},           {}};
    c.remote_gid[0] = 0xfe;
    c.remote_gid[1] = 0x80;
    c.remote_mac[0] = 2;
    for (unsigned op = 0x502; op <= 0x504; ++op)
        assert(hca.transition(qp, uint16_t(op), c));
}
void payload_startup() {
    reset();
    {
        Hca plain;
        assert(plain.attach_and_start(nullptr, nullptr));
        // The payload size is asked for only when requested, before the queue opens; a refusal does not stop the start.
        assert(sim.payload_requests == 0 && plain.transport.max_payload_applied() == 0 && !plain.payload_note[0]);
        assert(plain.stop() && plain.transport.close() == kIOReturnSuccess);
    }
    {
        sim = Simulation{};
        Hca raised;
        raised.max_payload_requested = 256;
        assert(raised.attach_and_start(nullptr, nullptr) && sim.payload_requests == 1 &&
               raised.transport.max_payload_applied() == 256 && !strcmp(raised.payload_note, "applied"));
        assert(raised.stop() && raised.transport.close() == kIOReturnSuccess);
    }
    {
        sim = Simulation{};
        Hca refused;
        refused.max_payload_requested = 512;
        assert(refused.attach_and_start(nullptr, nullptr) && refused.transport.max_payload_applied() == 0 &&
               strstr(refused.payload_note, "does not support"));
        assert(refused.stop() && refused.transport.close() == kIOReturnSuccess);
    }
    {
        sim = Simulation{};
        sim.payload_path_limit = 512;
        Hca most;
        most.max_payload_requested = cx5::payload_auto;
        assert(most.attach_and_start(nullptr, nullptr) && most.transport.max_payload_applied() == 512 &&
               !strcmp(most.payload_note, "applied"));
        assert(most.stop() && most.transport.close() == kIOReturnSuccess);
    }
    puts("PASS payload size at start: asked only on request, applied, the most the path supports, refused without "
         "stopping the start");
}
void driver_startup() {
    reset();
    Hca hca;
    // Same composition called by the real IOService, with fake PCI/firmware.
    assert(hca.attach_and_start(nullptr, nullptr) && hca.startup_error == kIOReturnSuccess);
    assert(hca.transport.initialized && !sim.objects.empty());
    assert(hca.stop() && !sim.buffers);
}
void issue_9_page_query_without_firmware_error() {
    reset();
    sim.command_queue_high = 1;
    sim.command_queue_low = 0x56;
    Hca boot_owned;
    assert(!boot_owned.start());
    assert(boot_owned.startup_error == kIOReturnBusy && boot_owned.startup_page_phase == 0 &&
           boot_owned.startup_page_step == 0 && !sim.calls && !sim.buffers);
    assert(boot_owned.stop());

    // Both functions report this exact low word after the enclosure is
    // power-cycled. They must be able to reach QUERY_PAGES on first attach.
    reset();
    sim.command_queue_low = 0x80000156;
    Hca cold_boot;
    assert(cold_boot.start());
    assert(cold_boot.transport.last.opcode != 0 && sim.calls > 0);
    assert(cold_boot.stop() && !sim.buffers);

    // An address is protected while its interface is in full-driver mode, or
    // in a mode that is not known to be free.
    for (const auto low : {0x80000056u, 0x80001056u, 0x80000256u, 0x80000356u, 0x80000556u}) {
        for (const uint32_t high : {0u, 1u}) {
            reset();
            sim.command_queue_high = high;
            sim.command_queue_low = low;
            Hca occupied;
            assert(!occupied.start() && occupied.startup_error == kIOReturnBusy && !sim.calls);
            assert(occupied.stop() && !sim.buffers);
        }
    }
    // A disabled interface has no owner, whatever address was left in it: a
    // ConnectX-7 presents the last of these after a function level reset.
    for (const auto low : {0x80000156u, 0x80001156u, 0xc6d94156u}) {
        reset();
        sim.command_queue_high = 1;
        sim.command_queue_low = low;
        Hca left_over;
        assert(left_over.start() && sim.calls > 0);
        assert(left_over.stop() && !sim.buffers);
    }

    // QUERY_PAGES succeeded, then a local validation or allocation failed.
    // The issue's last-opcode/firmware fields alone cannot distinguish them.
    reset();
    sim.query_pages_count = (1 << 20) + 1;
    Hca invalid_count;
    assert(!invalid_count.start());
    assert(invalid_count.transport.last.opcode == 0x107 && invalid_count.transport.last.firmware_status == 0);
    assert(invalid_count.startup_error == kIOReturnBadArgument);
    assert(invalid_count.startup_page_phase == 1 && invalid_count.startup_page_step == 2 &&
           invalid_count.startup_page_count == (1 << 20) + 1);
    assert(invalid_count.stop() && !sim.buffers);

    reset();
    sim.query_pages_count = -1;
    Hca negative_count;
    assert(!negative_count.start());
    assert(negative_count.startup_error == kIOReturnBadArgument && negative_count.startup_page_step == 2 &&
           negative_count.startup_page_count == -1);
    assert(negative_count.stop() && !sim.buffers);

    reset();
    sim.fail_buffer_allocate_bytes = 8192;
    Hca no_memory;
    assert(!no_memory.start());
    assert(no_memory.transport.last.opcode == 0x107 && no_memory.transport.last.firmware_status == 0);
    assert(no_memory.startup_error == kIOReturnNoMemory);
    assert(no_memory.startup_page_phase == 1 && no_memory.startup_page_step == 3 && no_memory.startup_page_count == 2);
    assert(no_memory.stop() && !sim.buffers);
}
// A phase that wants more than one 64 MiB pool holds: the rest goes into
// further pools, and stopping takes every page back.
void startup_pages_over_one_pool() {
    reset();
    sim.query_initial_pages_count = 16384 * 2 + 100;
    Hca hca;
    assert(hca.start());
    assert(hca.startup_page_count == 16384 * 2 + 100 && hca.startup_page_step == 0);
    assert(hca.runtime_pages == 16384 + 100);
    assert(sim.pages.size() == 16384 * 2 + 100 + 2); // and the two boot pages
    assert(hca.stop() && sim.pages.empty() && !sim.buffers);
}
void issue_9_large_initial_page_request() {
    reset();
    sim.query_initial_pages_count = 8828;
    Hca hca;
    assert(hca.start());
    assert(hca.startup_error == kIOReturnSuccess && hca.startup_page_count == 8828);
    assert(sim.pages.size() == 8830);
    assert(hca.stop() && sim.pages.empty() && !sim.buffers);

    reset();
    sim.query_initial_pages_count = 8828;
    sim.fail_buffer_allocate_bytes = uint64_t(8828) * 4096;
    Hca allocation_failure;
    assert(!allocation_failure.start());
    assert(allocation_failure.startup_error == kIOReturnNoMemory && allocation_failure.startup_page_phase == 2 &&
           allocation_failure.startup_page_step == 3 && allocation_failure.startup_page_count == 8828);
    assert(allocation_failure.stop() && sim.pages.empty() && !sim.buffers);

    reset();
    sim.query_initial_pages_count = (1 << 20) + 1;
    Hca over_limit;
    assert(!over_limit.start());
    assert(over_limit.startup_error == kIOReturnBadArgument && over_limit.startup_page_phase == 2 &&
           over_limit.startup_page_step == 2 && over_limit.startup_page_count == (1 << 20) + 1);
    assert(over_limit.stop() && sim.pages.empty() && !sim.buffers);
}
void transport_access_guards() {
    reset();
    Transport transport;
    assert(!transport.ready() && !transport.write64(0x4800, 1) && transport.detached());
    assert(!transport.open() && transport.ready());
    assert(!transport.write64(0x4800, 1));
    assert(!transport.configure_doorbell(4096));
    assert(transport.configure_doorbell(16384));
    assert(!transport.configure_blueflame(16384, 256));
    const unsigned reads = sim.pci.config_reads;
    assert(transport.write64(0x4800, 0x123456789abcdef0ull));
    assert(sim.uar.words[0x800 / 8] == 0x123456789abcdef0ull && sim.doorbells == 1);
    assert(!transport.write64(1, 1) && !transport.write64(0x4900, 1));
    const auto length = sim.uar.length;
    sim.uar.length = 4;
    assert(!transport.write64(0x4800, 1));
    sim.uar.length = length;
    transport.quarantined = true;
    assert(!transport.ready() && !transport.write64(0x4800, 1));
    transport.quarantined = false;
    sim.pci.logically_inactive = true;
    assert(!transport.ready() && !transport.write64(0x4800, 1));
    assert(!transport.detached()); // Logical service termination cannot prove DMA stopped.
    sim.pci.logically_inactive = false;
    sim.removed = true;
    assert(!transport.ready() && !transport.write64(0x4800, 1) && transport.detached());
    assert(sim.doorbells == 1 && sim.pci.config_reads == reads + 2);
    sim.removed = false;
    sim.pci.vendor = 0xffff;
    assert(transport.detached() && sim.pci.config_reads == reads + 3);
    sim.pci.vendor = 0x15b3;
    assert(!transport.detached() && sim.pci.config_reads == reads + 4);
    assert(!transport.close() && !transport.ready() && !transport.write64(0x4800, 1));
}
void blueflame_full_wqe_and_shared_alternation() {
    reset();
    Hca hca;
    assert(hca.start());
    HardwareObject pd;
    HardwareCQ cq;
    HardwareQP a, b;
    assert(hca.alloc_pd(pd) && hca.create_cq(cq));
    assert(hca.create_qp(a, pd.id, cq, cq) && hca.create_qp(b, pd.id, cq, cq));
    connect(hca, a);
    connect(hca, b);
    // One UAR is shared by both QPs: two first posts must use opposite banks.
    assert(hca.post(a, 71, 0x08, 0x3000, 7, 4096, 0x9000, 9));
    assert(hca.post(b, 72, 0x10, 0x5000, 8, 1024, 0xa000, 10));
    const auto *bar = reinterpret_cast<const uint8_t *>(sim.uar.words.data());
    assert(!memcmp(bar + 0x800, a.buffer.cpu + 512, 64));
    assert(!memcmp(bar + 0x900, b.buffer.cpu + 512, 64));
    for (unsigned i = 64; i < 128; ++i)
        assert(!bar[0x800 + i] && !bar[0x900 + i]);
    completion(cq, a, 0);
    completion(cq, b, 0, 0, 0, 1);
    cx5::Completion c;
    cx5::WorkRecord w;
    assert(hca.poll(cq, c, w) == cx5::CQResult::success && w.id == 71);
    assert(hca.poll(cq, c, w) == cx5::CQResult::success && w.id == 72);
    assert(hca.reset_qp(a));
    connect(hca, a);
    assert(hca.post(a, 73, 0x08, 0x7000, 7, 4096, 0xb000, 9));
    assert(hca.blueflame_posts == 3 && !memcmp(bar + 0x800, a.buffer.cpu + 512, 64));
    assert(!memcmp(bar + 0x900, b.buffer.cpu + 512, 64));
    completion(cq, a, 0);
    assert(hca.poll(cq, c, w) == cx5::CQResult::success && w.id == 73);
    assert(hca.destroy_qp(a) && hca.destroy_qp(b) && hca.destroy_cq(cq));
    assert(hca.dealloc_pd(pd) && hca.stop() && !sim.buffers);
}
void blueflame_guards_and_fallback() {
    reset();
    Transport t;
    uint8_t wqe[64]{};
    assert(!t.write_blueflame(0x4800, wqe));
    assert(!t.open());
    assert(!t.configure_blueflame(1, 256) && !t.configure_blueflame(4096, 256));
    assert(!t.configure_blueflame(16384, 64) && !t.configure_blueflame(16384, 129));
    assert(!t.configure_blueflame(sim.bar.length, 256));
    assert(t.configure_blueflame(16384, 256));
    assert(!t.configure_blueflame(16384, 256) && !t.configure_doorbell(16384));
    assert(!t.write64(0x4800, 1)); // Never create/access a UC alias of WC UAR.
    assert(!t.write_blueflame(0x4808, wqe) && !t.write_blueflame(0x4a00, wqe));
    assert(!t.write_blueflame(0x4800, nullptr));
    const auto length = sim.uar.length;
    sim.uar.length = 0x87f;
    assert(!t.write_blueflame(0x4800, wqe));
    sim.uar.length = length;
    t.quarantined = true;
    assert(!t.write_blueflame(0x4800, wqe));
    t.quarantined = false;
    sim.removed = true;
    assert(!t.write_blueflame(0x4800, wqe));
    sim.removed = false;
    assert(!t.close() && !t.write_blueflame(0x4800, wqe));
    for (unsigned mode = 0; mode < 4; ++mode) {
        reset();
        sim.bf_capable = mode != 0;
        sim.bf_log = mode == 1 ? 7 : mode == 2 ? 12 : 9;
        sim.bf_map_fail = mode == 3;
        Hca hca;
        assert(hca.start() && !hca.blueflame_enabled);
        HardwareObject pd;
        HardwareCQ cq;
        HardwareQP qp;
        assert(hca.alloc_pd(pd) && hca.create_cq(cq) && hca.create_qp(qp, pd.id, cq, cq));
        connect(hca, qp);
        for (unsigned n = 0; n < 3; ++n) {
            assert(hca.post(qp, 80 + n, 0x08, 0x3000 + 4096 * n, 7, 4096, 0x9000, 9));
            const auto *bar = reinterpret_cast<const uint8_t *>(sim.uar.words.data());
            assert(!memcmp(bar + 0x800, qp.buffer.cpu + 512 + n * 64, 8));
            for (unsigned i = 8; i < 128; ++i)
                assert(bar[0x800 + i] == 0);
            completion(cq, qp, n);
            cx5::Completion c;
            cx5::WorkRecord w;
            assert(hca.poll(cq, c, w) == cx5::CQResult::success && w.id == 80 + n);
        }
        assert(hca.destroy_qp(qp) && hca.destroy_cq(cq) && hca.dealloc_pd(pd) && hca.stop());
    }
    // Holding all UARs from page0 prevents allocator reuse; failure at each
    // allocation and after mapping must reclaim every owned UAR and DMA page.
    for (unsigned failure = 0; failure < 7; ++failure) {
        reset();
        sim.next_id = 0;
        if (failure < 5) sim.fail_uar_allocation = failure + 1;
        if (failure == 5) sim.bf_map_fail = sim.uc_map_fail = true;
        if (failure == 6) sim.fail_opcode = 0x301;
        Hca hca;
        assert(!hca.start());
        sim.fail_opcode = 0;
        assert(hca.stop() && !sim.buffers && sim.objects.empty());
    }
    reset();
    sim.next_id = 0;
    Hca hca;
    assert(hca.start() && hca.blueflame_enabled && sim.uar_allocations == 5);
    assert(hca.stop() && sim.objects.empty());
}
void mtu_configuration() {
    reset();
    Hca hca;
    assert(hca.start());
    assert(hca.ethernet_mtu == 1500 && Hca::roce_mtu(hca.ethernet_mtu) == 3);
    assert(Hca::roce_mtu(0) == 0 && Hca::roce_mtu(4191) == 4 && Hca::roce_mtu(4192) == 5);
    unsigned before = sim.calls;
    assert(!hca.configure_ethernet_mtu(9001) && !hca.configure_ethernet_mtu(1279));
    assert(sim.calls == before);
    sim.max_frame = 9000;
    assert(!hca.configure_ethernet_mtu(9000));
    assert(sim.admin_frame == 1522 && sim.vport_frame == 1522 && hca.ethernet_mtu == 1500);
    sim.max_frame = 10000;
    sim.reject_jumbo_vport_once = true;
    assert(!hca.configure_ethernet_mtu(9000) && !hca.transport.quarantined);
    assert(sim.admin_frame == 1522 && sim.vport_frame == 1522 && hca.ethernet_mtu == 1500);
    sim.ignore_jumbo_port_once = true;
    assert(!hca.configure_ethernet_mtu(9000) && !hca.transport.quarantined);
    assert(sim.admin_frame == 1522 && sim.vport_frame == 1522 && hca.ethernet_mtu == 1500);
    assert(hca.configure_ethernet_mtu(9000));
    assert(hca.ethernet_mtu == 9000 && hca.max_ethernet_mtu == 9978);
    assert(hca.frame_admin_mtu == 9022 && hca.frame_oper_mtu == 9022 && hca.vport_frame_mtu == 9022);
    assert(Hca::roce_mtu(hca.ethernet_mtu) == 5);
    HardwareObject pd;
    HardwareCQ cq;
    HardwareQP qp;
    assert(hca.alloc_pd(pd) && hca.create_cq(cq) && hca.create_qp(qp, pd.id, cq, cq));
    // One that left reset stands in the way; one in reset or closed does not.
    assert(hca.mtu_qps_idle());
    qp.state = 1;
    before = sim.calls;
    assert(!hca.mtu_qps_idle() && !hca.configure_ethernet_mtu(1500) && sim.calls == before);
    qp.state = 6;
    assert(hca.mtu_qps_idle());
    qp.state = 0;
    assert(hca.destroy_qp(qp) && hca.destroy_cq(cq) && hca.dealloc_pd(pd));
    assert(hca.configure_ethernet_mtu(1500) && Hca::roce_mtu(hca.ethernet_mtu) == 3);
    assert(hca.stop() && !sim.buffers);
}
void pcie_counters() {
    reset();
    Hca hca;
    Hca::PcieCounters counters;
    assert(!hca.query_pcie_counters(counters) && !sim.mpcnt_queries);
    assert(hca.start());
    for (unsigned i = 0; i < 16; ++i)
        sim.mpcnt[i] = 0x01000000u + i;
    assert(hca.query_pcie_counters(counters) && sim.mpcnt_queries == 1);
    assert(counters.rx_errors == 0x01000002u && counters.tx_errors == 0x01000003u);
    assert(counters.crc_error_dllp == 0x01000008u && counters.crc_error_tlp == 0x01000009u);
    assert(counters.stalled_reads == 0x0100000cu && counters.stalled_writes == 0x0100000du);
    assert(counters.stalled_reads_events == 0x0100000eu && counters.stalled_writes_events == 0x0100000fu);
    // Firmware without the register: the query fails cleanly and the command
    // path stays usable for the port sampler.
    sim.mpcnt_supported = false;
    assert(!hca.query_pcie_counters(counters) && sim.mpcnt_queries == 2 && !counters.stalled_reads);
    bool active = false;
    assert(hca.port_active(active) && active);
    assert(hca.stop() && !sim.buffers);
}
void lifecycle() {
    reset();
    Hca hca;
    assert(hca.start() && sim.pages.size() == 4 && sim.buffers == 3);
    bool active = false;
    assert(hca.port_active(active) && active);
    for (uint8_t state : {uint8_t(0), uint8_t(1), uint8_t(2), uint8_t(0x10), uint8_t(0x12)}) {
        sim.vport = state;
        assert(hca.port_active(active) && !active);
    }
    sim.vport = 0x11;
    HardwareObject pd, mr;
    HardwareCQ cq;
    HardwareQP qp;
    assert(hca.alloc_pd(pd) && hca.create_cq(cq) && hca.create_qp(qp, pd.id, cq, cq));
    uint64_t pages[2] = {0x800000, 0x900000};
    uint32_t key = 0;
    assert(hca.register_mr(mr, pd.id, 0x12345001, 8191, pages, 2, 7, key));
    assert(!hca.stop() && !hca.destroy_cq(cq));
    connect(hca, qp);
    const auto config_before_data = sim.pci.config_reads;
    for (unsigned i = 0; i < 31; ++i)
        assert(hca.post(qp, 0x100000000ull + i, 0x08, 0x12345001, key, 4096, 0x55550000, 55));
    assert(sim.doorbells == 31 && !hca.post(qp, 9, 0x08, 0x12345001, key, 4096, 0x55550000, 55));
    assert(sim.pci.config_reads == config_before_data);
    assert(hca.mr_in_flight(key) && !hca.deregister_mr(mr, key));
    const auto config_before_poll = sim.pci.config_reads;
    for (unsigned i = 0; i < 31; ++i) {
        completion(cq, qp, uint16_t(i));
        cx5::Completion c;
        cx5::WorkRecord work;
        assert(hca.poll(cq, c, work) == cx5::CQResult::success && work.id == 0x100000000ull + i);
    }
    // Posting and reading DMA completion memory must not synchronously query PCI.
    assert(sim.pci.config_reads == config_before_poll);
    assert(!hca.mr_in_flight(key) && !cq.outstanding);
    // Error CQEs must preserve the originating work ID and hardware syndrome.
    assert(hca.post(qp, 987654321, 0x10, 0x12345001, key, 4096, 0x55550000, 55));
    completion(cq, qp, 31, 13, 0x13);
    cx5::Completion c;
    cx5::WorkRecord work;
    assert(hca.poll(cq, c, work) == cx5::CQResult::error && c.syndrome == 0x13 && work.id == 987654321);
    assert(hca.receive(qp, 99, 0x12345001, 4096, key));
    completion(cq, qp, 0, 2);
    assert(hca.poll(cq, c, work) == cx5::CQResult::success && work.id == 99);
    assert(hca.deregister_mr(mr, key));
    assert(hca.destroy_qp(qp));
    assert(hca.destroy_cq(cq));
    assert(hca.dealloc_pd(pd));
    assert(hca.stop());
    assert(!sim.buffers && sim.objects.empty() && sim.pages.empty());
}
void failed_create(bool timeout) {
    reset();
    Hca hca;
    assert(hca.start());
    HardwareCQ cq;
    sim.fail_opcode = 0x400;
    sim.timeout = timeout;
    assert(!hca.create_cq(cq));
    if (!timeout) {
        assert(!cq.buffer.memory && sim.buffers == 3);
        sim.fail_opcode = 0;
        assert(hca.stop());
    } else {
        assert(cq.buffer.memory && sim.buffers == 4 && !hca.stop());
        sim.removed = true;
        assert(hca.destroy_cq(cq));
        assert(hca.stop());
    }
    assert(!sim.buffers);
}
void corrupt_completion() {
    reset();
    Hca hca;
    assert(hca.start());
    HardwareObject pd;
    HardwareCQ cq;
    HardwareQP qp;
    assert(hca.alloc_pd(pd) && hca.create_cq(cq) && hca.create_qp(qp, pd.id, cq, cq));
    connect(hca, qp);
    assert(hca.post(qp, 1, 0x08, 0x10000000, 7, 4096, 0x20000000, 8));
    completion(cq, qp, 99);
    cx5::Completion c;
    cx5::WorkRecord work;
    assert(hca.poll(cq, c, work) == cx5::CQResult::unsupported && hca.transport.quarantined);
    assert(qp.sends.pending() == 1 && cq.outstanding == 1 && !hca.destroy_qp(qp));
    sim.removed = true;
    assert(hca.destroy_qp(qp));
    assert(!cq.outstanding);
    assert(hca.destroy_cq(cq) && hca.dealloc_pd(pd) && hca.stop());
    assert(!sim.buffers);
}
void corrupt_page_return() {
    reset();
    Hca hca;
    assert(hca.start());
    sim.bad_reclaim = true;
    assert(!hca.stop() && hca.transport.quarantined && sim.buffers == 3);
    sim.removed = true;
    assert(hca.stop() && !sim.buffers);
}
// A completion at the CQ's next ring position, for any ring size.
void ring_completion(HardwareCQ &cq, HardwareQP &qp, uint16_t counter, uint8_t opcode = 0, unsigned ahead = 0) {
    const uint32_t index = cq.consumer + ahead;
    auto *entry = cq.buffer.cpu + (index & cq.capacity()) * 64;
    memset(entry, 0, 64);
    cx5::write_be32(entry + 56, qp.object.id);
    entry[60] = uint8_t(counter >> 8);
    entry[61] = uint8_t(counter);
    entry[63] = uint8_t((opcode << 4) | ((index >> cq.log_entries) & 1));
}
void many_queue_pairs() {
    // The HCA's own bound. Hca::max_qps queue pairs are live at once, 64 to
    // a completion queue; one more is refused before anything is allocated
    // or sent, and is not a fault. Completions and key-in-flight checks find
    // the right queue pair among all of them, and every one is returned.
    constexpr unsigned most = Hca::max_qps, shared = 64;
    static_assert(most == 4096);
    reset();
    Hca hca;
    assert(hca.start() && hca.mtu_qps_idle());
    HardwareObject pd;
    assert(hca.alloc_pd(pd));
    std::vector<HardwareCQ> cqs(most / shared);
    std::vector<HardwareQP> qps(most + 1);
    for (auto &cq : cqs)
        assert(hca.create_cq(cq));
    const unsigned idle_buffers = sim.buffers;
    const size_t idle_objects = sim.objects.size();
    for (unsigned i = 0; i < most; ++i) {
        assert(hca.create_qp(qps[i], pd.id, cqs[i / shared], cqs[i / shared]));
        qps[i].client_context = &qps[i];
    }
    assert(sim.buffers == idle_buffers + most && sim.objects.size() == idle_objects + most && hca.mtu_qps_idle());
    const uint32_t calls = sim.calls;
    assert(!hca.create_qp(qps[most], pd.id, cqs[0], cqs[0]));
    assert(sim.calls == calls && sim.buffers == idle_buffers + most && !hca.transport.quarantined);
    assert(!qps[most].object.live && !qps[most].buffer.memory && !qps[most].records);
    for (auto &cq : cqs)
        assert(cq.references == 2 * shared);
    for (unsigned i = 0; i < most; ++i)
        assert(hca.qp_context(qps[i].object.id) == &qps[i]);
    for (unsigned i : {0u, 1u, shared - 1, most / 2, most - 1}) {
        auto &cq = cqs[i / shared];
        connect(hca, qps[i]);
        assert(!hca.mr_in_flight(0x700 + i));
        assert(hca.post(qps[i], 9000 + i, 0x08, 0x3000, 0x700 + i, 4096, 0x9000, 9));
        assert(hca.mr_in_flight(0x700 + i) && !hca.mr_in_flight(0x6ff));
        completion(cq, qps[i], 0);
        cx5::Completion c;
        cx5::WorkRecord w;
        void *client = nullptr;
        assert(hca.poll(cq, c, w, &client) == cx5::CQResult::success && w.id == 9000 + i);
        assert(c.qpn == qps[i].object.id && client == &qps[i] && !hca.mr_in_flight(0x700 + i));
        assert(hca.poll(cq, c, w) == cx5::CQResult::empty);
    }
    // Every other one goes; the rest stay findable and the room is usable.
    std::vector<uint32_t> numbers(most);
    for (unsigned i = 0; i < most; ++i)
        numbers[i] = qps[i].object.id;
    for (unsigned i = 0; i < most; i += 2)
        assert(hca.destroy_qp(qps[i]));
    for (unsigned i = 0; i < most; ++i)
        assert(hca.qp_context(numbers[i]) == (i & 1 ? &qps[i] : nullptr));
    assert(hca.create_qp(qps[most], pd.id, cqs[0], cqs[0]) && hca.destroy_qp(qps[most]));
    for (unsigned i = 1; i < most; i += 2)
        assert(hca.destroy_qp(qps[i]));
    assert(sim.buffers == idle_buffers && sim.objects.size() == idle_objects && hca.mtu_qps_idle());
    for (auto &cq : cqs)
        assert(!cq.references && !cq.outstanding && hca.destroy_cq(cq));
    assert(hca.dealloc_pd(pd) && hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS 4096 queue pairs on one HCA: limit one past without a fault, completion and key lookup among all, "
         "complete return");
}
void deep_rdma_queues() {
    reset();
    Hca hca;
    assert(hca.start());
    HardwareObject pd;
    HardwareCQ cq, small;
    HardwareQP qp, narrow;
    assert(hca.alloc_pd(pd));
    const unsigned idle = sim.buffers;
    assert(!hca.create_cq(cq, UINT32_MAX, UINT32_MAX, 15) && !hca.create_cq(cq, UINT32_MAX, UINT32_MAX, 4));
    assert(sim.buffers == idle);
    // An observed 4096-entry CQ: 64 pages of entries, the record on the next
    // 4 KiB boundary and the live word a page later, never inside the ring.
    assert(hca.create_cq(cq, UINT32_MAX, UINT32_MAX, 12));
    assert(cq.observer && cq.log_entries == 12 && cq.capacity() == 4095 && cq.dbr_offset == 262144);
    assert(cq.buffer.size == realmlx5_cq_map_bytes(12) && cq.buffer.size == 278528);
    assert(cx5::get_bits(sim.command.data() + 16, 64, 0x63, 5) == 12);
    assert(cx5::get_bits(sim.command.data() + 16, 64, 0x1c0, 64) == cq.buffer.dma + 262144);
    for (unsigned page = 0; page < 64; ++page)
        assert(cx5::read_be64(sim.command.data() + 0x110 + page * 8) == cq.buffer.dma + uint64_t(page) * 4096);
    assert(sim.command.size() == 0x110 + 64 * 8);
    uint32_t live = 0;
    memcpy(&live, cq.buffer.cpu + realmlx5_cq_live_offset(12), 4);
    assert(live == REALMLX5_CQ_LIVE_MAGIC && realmlx5_cq_live_offset(12) == 266240);
    for (unsigned slot = 0; slot < 4096; ++slot)
        assert(cq.buffer.cpu[size_t(slot) * 64 + 63] == 0xf1);
    assert(realmlx5_cq_observe(cq.buffer.cpu, 12) == 0);

    // Queue sizes outside 32..1024 are refused before anything is allocated.
    const unsigned with_cq = sim.buffers;
    assert(!hca.create_qp(qp, pd.id, cq, cq, Hca::kernel_uar, 11, 5) &&
           !hca.create_qp(qp, pd.id, cq, cq, Hca::kernel_uar, 5, 11));
    assert(!hca.create_qp(qp, pd.id, cq, cq, Hca::kernel_uar, 4, 5) &&
           !hca.create_qp(qp, pd.id, cq, cq, Hca::kernel_uar, 5, 4));
    assert(sim.buffers == with_cq && !qp.records);
    // 1024 receive entries (16 KiB), 1024 send WQEBBs (64 KiB), the record
    // after those twenty 4 KiB pages.
    assert(hca.create_qp(qp, pd.id, cq, cq, Hca::kernel_uar, 10, 10));
    const auto *q = sim.command.data() + 24;
    assert(cx5::get_bits(q, 232, 0x49, 4) == 10 && cx5::get_bits(q, 232, 0x51, 4) == 10);
    assert(qp.layout.sq_offset == 16384 && qp.layout.dbr_offset == 81920 && qp.layout.info_offset == 86016);
    assert(qp.layout.map_bytes == 98304 && qp.buffer.size == 98304);
    assert(cx5::get_bits(q, 232, 0x500, 64) == qp.buffer.dma + 81920 && sim.command.size() == 0x110 + 20 * 8);
    for (unsigned page = 0; page < 20; ++page)
        assert(cx5::read_be64(sim.command.data() + 0x110 + page * 8) == qp.buffer.dma + uint64_t(page) * 4096);
    assert(qp.records && qp.sends.capacity() == 1023 && qp.receives.capacity() == 1023);
    connect(hca, qp);

    // Five full rounds cross the 1024-slot queues, the 4096-entry CQ ring and
    // its owner phase; every completion returns the request posted for it.
    uint32_t posted = 0, completed = 0;
    for (unsigned round = 0; round < 5; ++round) {
        for (unsigned i = 0; i < 1023; ++i, ++posted)
            assert(hca.post(qp, 0x5000000000ull + posted, 0x08, 0x10000000, 7, 64, 0x20000000, 8));
        assert(!hca.post(qp, 1, 0x08, 0x10000000, 7, 64, 0x20000000, 8));
        assert(qp.sends.pending() == 1023 && cq.outstanding == 1023 && hca.mr_in_flight(7) && !hca.mr_in_flight(9));
        // The newest request sits at its masked slot and the record counts it.
        const auto *wqe = qp.buffer.cpu + qp.layout.sq_offset + ((posted - 1) & 1023) * 64;
        assert((cx5::read_be32(wqe) >> 8) == uint16_t(posted - 1) && (cx5::read_be32(wqe) & 0xff) == 0x08);
        assert(cx5::read_be32(qp.buffer.cpu + qp.layout.dbr_offset + 4) == posted);
        for (unsigned i = 0; i < 1023; ++i, ++completed) {
            if (i == 0) { // Several published entries are consumed in order.
                ring_completion(cq, qp, uint16_t(completed));
                ring_completion(cq, qp, uint16_t(completed + 1), 0, 1);
            } else if (i > 1)
                ring_completion(cq, qp, uint16_t(completed));
            cx5::Completion c{};
            cx5::WorkRecord work{};
            assert(hca.poll(cq, c, work) == cx5::CQResult::success && work.id == 0x5000000000ull + completed);
            assert(realmlx5_cq_consumer(cq.buffer.cpu, 12) == ((completed + 1) & 0xffffff));
        }
        cx5::Completion c{};
        cx5::WorkRecord work{};
        assert(hca.poll(cq, c, work) == cx5::CQResult::empty && !cq.outstanding && !qp.sends.pending());
    }
    assert(cq.consumer == 5115);
    // Receives: the same depth, entries of 16 bytes from offset 0.
    for (unsigned i = 0; i < 1023; ++i)
        assert(hca.receive(qp, 0x7000 + i, 0x10000000 + i * 64, 64, 7));
    assert(!hca.receive(qp, 1, 0x10000000, 64, 7) && qp.receives.pending() == 1023);
    assert(cx5::read_be64(qp.buffer.cpu + 1000 * 16 + 8) == 0x10000000 + 1000 * 64);
    assert(cx5::read_be32(qp.buffer.cpu + qp.layout.dbr_offset) == 1023);
    // A stale or duplicate counter in a deep queue still quarantines nothing
    // silently: an unknown counter is refused by the record table.
    cx5::WorkRecord stale{};
    assert(!qp.receives.complete(1023, stale) && !qp.sends.complete(5, stale));

    // A deep queue on a 31-entry CQ is bounded by the CQ's credits.
    assert(hca.create_cq(small) && small.capacity() == 31 && small.dbr_offset == 4096 && small.buffer.size == 16384);
    assert(hca.create_qp(narrow, pd.id, small, small, Hca::kernel_uar, 5, 8));
    assert(narrow.layout.sq_offset == 512 && narrow.layout.dbr_offset == 20480 && narrow.sends.capacity() == 255 &&
           narrow.receives.capacity() == 31);
    connect(hca, narrow);
    for (unsigned i = 0; i < 31; ++i)
        assert(hca.post(narrow, i, 0x08, 0x10000000, 7, 64, 0x20000000, 8));
    assert(!hca.post(narrow, 31, 0x08, 0x10000000, 7, 64, 0x20000000, 8) && small.outstanding == 31);

    // Reset purges this QP's published completions from a shared deep CQ,
    // returns its credits and clears the queues and the record only.
    assert(hca.post(qp, 9, 0x08, 0x10000000, 7, 64, 0x20000000, 8));
    ring_completion(cq, qp, uint16_t(posted));
    memset(qp.buffer.cpu + qp.layout.info_offset, 0x5a, 32);
    assert(hca.reset_qp(qp) && !cq.outstanding && !qp.sends.pending() && !qp.receives.pending());
    for (uint32_t i = 0; i < qp.layout.info_offset; ++i)
        assert(!qp.buffer.cpu[i]);
    for (unsigned i = 0; i < 32; ++i)
        assert(qp.buffer.cpu[qp.layout.info_offset + i] == 0x5a);
    assert(cq.consumer == 5116 && realmlx5_cq_observe(cq.buffer.cpu, 12) == 0);
    assert(hca.destroy_qp(narrow) && hca.destroy_qp(qp) && !qp.records);
    assert(hca.destroy_cq(small) && hca.destroy_cq(cq) && hca.dealloc_pd(pd) && hca.stop() && !sim.buffers);
    puts("PASS deep RDMA queues: 1023 requests each way, 4095-entry observed CQ, page lists, wraparound, CQ credits, "
         "reset");
}
void runtime_pages() {
    // Firmware asks for more pages while a command waits. The request is
    // read from the control event queue, the pages go out on the second
    // command slot, the held command then succeeds, and stop() takes every
    // page back and unmaps it.
    reset();
    {
        Hca hca;
        hca.user_queues_requested = true;
        assert(hca.start() && sim.control_eq);
        const size_t boot = sim.pages.size();
        const unsigned idle = sim.buffers;
        HardwareObject pd;
        assert(hca.alloc_pd(pd));
        sim.page_request_opcode = 0x400;
        sim.page_request_pages = 300; // more than the slot's own mailboxes hold
        HardwareCQ cq;
        assert(hca.create_cq(cq));
        // Answered whole, in one command: the card asks again for the rest of a request answered in part.
        assert(sim.pages.size() == boot + 300 && sim.side_commands == 1 && sim.buffers == idle + 2);
        assert(hca.runtime_pages == 300 && hca.page_requests == 1 && !hca.page_refusals);
        // The event queue's consumer was published once, through the Ethernet page.
        // A second request, and one to take pages back: it arrives while a
        // command waits, and the pages go back at once, on the second slot.
        sim.page_request_opcode = 0x500;
        sim.page_request_pages = 7;
        HardwareQP qp;
        assert(hca.create_qp(qp, pd.id, cq, cq));
        assert(sim.pages.size() == boot + 307 && hca.runtime_pages == 307 && hca.page_requests == 2);
        sim.page_request_opcode = 0x501;
        sim.page_request_pages = -5;
        {
            const unsigned side = sim.side_commands;
            assert(hca.destroy_qp(qp) && hca.page_return_requests == 1 && sim.side_commands == side + 1);
            assert(sim.pages.size() == boot + 302 && hca.pages_returned == 5 && hca.runtime_pages == 302 &&
                   !hca.page_return_refusals);
        }
        // All seven pages of the second request go back: its pool is unmapped.
        sim.page_request_opcode = 0x800;
        sim.page_request_pages = -2;
        {
            HardwareObject a, b;
            const unsigned mapped = sim.buffers;
            assert(hca.alloc_pd(a) && hca.alloc_pd(b));
            assert(sim.pages.size() == boot + 300 && hca.pages_returned == 7 && sim.buffers == mapped - 1);
            assert(hca.dealloc_pd(a) && hca.dealloc_pd(b));
        }
        // Firmware refuses to give any back: dropped, and nothing is hurt.
        sim.page_request_opcode = 0x800;
        sim.page_request_pages = -3;
        {
            HardwareObject a, b;
            sim.fail_opcode = 0x108;
            assert(hca.alloc_pd(a));
            sim.fail_opcode = 0;
            assert(hca.alloc_pd(b));
            assert(hca.page_return_refusals == 1 && sim.pages.size() == boot + 300 && !hca.transport.quarantined);
            assert(hca.dealloc_pd(a) && hca.dealloc_pd(b));
        }
        // Congestion settings: one field is changed, the rest stay, and what
        // the card refuses is reported.
        {
            uint8_t block[Hca::congestion_bytes];
            cx5::write_be32(sim.congestion[2] + 0x14, 4);
            cx5::write_be32(sim.congestion[1] + 0x1c, 1);
            cx5::write_be32(sim.congestion[1] + 0x24, 5);
            assert(hca.read_congestion(2, block) && cx5::read_be32(block + 0x14) == 4);
            assert(hca.set_congestion(2, 2, 0x14, 1000) && hca.read_congestion(2, block) &&
                   cx5::read_be32(block + 0x14) == 1000);
            assert(hca.set_congestion(1, 5, 0x1c, 5) && hca.read_congestion(1, block));
            assert(cx5::read_be32(block + 0x1c) == 5 && cx5::read_be32(block + 0x24) == 5 &&
                   cx5::read_be32(sim.congestion[2] + 0x14) == 1000);
            assert(!hca.set_congestion(2, 9, 0x14, 1) && !hca.transport.quarantined);
            assert(!hca.set_congestion(3, 2, 0x14, 1) && !hca.set_congestion(2, 2, 0x15, 1) &&
                   !hca.set_congestion(2, 32, 0x14, 1) && !hca.read_congestion(0, block));
        }
        // The queue wraps: 40 more requests cross its 32 entries.
        for (unsigned i = 0; i < 40; ++i) {
            sim.page_request_opcode = 0x800;
            sim.page_request_pages = 1;
            HardwareObject other;
            assert(hca.alloc_pd(other) && hca.dealloc_pd(other));
        }
        assert(hca.runtime_pages == 340 && sim.pages.size() == boot + 340 && !hca.transport.quarantined);
        assert(hca.destroy_cq(cq) && hca.dealloc_pd(pd));
        const bool stopped = hca.stop();
        if (!stopped || !sim.pages.empty())
            fprintf(stderr, "stop=%d pages=%zu q=%d res=%u\n", stopped, sim.pages.size(),
                    int(bool(hca.transport.quarantined)), unsigned(hca.transport.resources));
        assert(stopped && sim.pages.empty());
    }
    assert(!sim.buffers);
    // Memory cannot be had: firmware is told so and fails the command; the
    // device stays usable.
    reset();
    {
        Hca hca;
        hca.user_queues_requested = true;
        assert(hca.start());
        const size_t boot = sim.pages.size();
        sim.page_request_opcode = 0x800;
        sim.page_request_pages = 3;
        sim.fail_buffer_allocate_bytes = 3 * 4096;
        HardwareObject pd;
        assert(!hca.alloc_pd(pd) && !hca.transport.quarantined);
        assert(hca.page_refusals == 1 && sim.page_refusals == 1 && sim.pages.size() == boot);
        sim.fail_buffer_allocate_bytes = 0;
        assert(hca.alloc_pd(pd) && hca.dealloc_pd(pd) && hca.stop());
    }
    assert(!sim.buffers);
    // A lost page command quarantines, and nothing is unmapped.
    reset();
    {
        Hca hca;
        hca.user_queues_requested = true;
        assert(hca.start());
        const unsigned idle = sim.buffers;
        sim.page_request_opcode = 0x800;
        sim.page_request_pages = 2;
        sim.fail_side = true;
        HardwareObject pd;
        assert(!hca.alloc_pd(pd) && hca.transport.quarantined);
        assert(sim.buffers == idle + 1 && !hca.stop());
        sim.removed = true;
        (void)hca.stop();
    }
    // A command queue with one slot: the event queue stays silent, as before.
    reset();
    sim.single_slot = true;
    {
        Hca hca;
        hca.user_queues_requested = true;
        assert(hca.start() && !sim.control_eq && hca.stop());
    }
    assert(!sim.buffers);
}
void shared_receive_queue() {
    reset();
    Hca hca;
    assert(hca.start());
    HardwareObject pd;
    HardwareCQ cq, small;
    HardwareSRQ srq;
    HardwareQP a, b, c;
    assert(hca.alloc_pd(pd) && hca.create_cq(cq, UINT32_MAX, UINT32_MAX, 8) && hca.create_cq(small));
    // Userspace posts to it, so it needs the user-queue permission; sizes 5..12.
    assert(!hca.create_srq(srq, pd.id, 6));
    hca.user_queues = true;
    assert(!hca.create_srq(srq, pd.id, 4) && !hca.create_srq(srq, pd.id, 13));
    assert(hca.create_srq(srq, pd.id, 6) && srq.capacity() == 63 && srq.buffer.size == 16384);
    // CREATE_RMP: ready, linked list of 32-byte entries, one 4 KiB page, record after it.
    assert(((sim.command[0] << 8) | sim.command[1]) == 0x90c && sim.command.size() == 0x110 + 8);
    assert(cx5::get_bits(sim.command.data(), sim.command.size(), 0x108, 4) == 1 &&
           cx5::get_bits(sim.command.data(), sim.command.size(), 0x280, 4) == 0 &&
           cx5::get_bits(sim.command.data(), sim.command.size(), 0x2c8, 24) == pd.id &&
           cx5::get_bits(sim.command.data(), sim.command.size(), 0x300, 64) == srq.buffer.dma + 4096 &&
           cx5::get_bits(sim.command.data(), sim.command.size(), 0x38c, 4) == 5 &&
           cx5::get_bits(sim.command.data(), sim.command.size(), 0x39b, 5) == 6 &&
           cx5::read_be64(sim.command.data() + 0x110) == srq.buffer.dma);
    // Every entry links to the next and the last back to the first.
    assert(realmlx5_srq_next(srq.buffer.cpu, 0) == 1 && realmlx5_srq_next(srq.buffer.cpu, 62) == 63 &&
           realmlx5_srq_next(srq.buffer.cpu, 63) == 0);
    // A receive CQ must be able to hold back the whole shared queue.
    assert(!hca.create_qp(a, pd.id, cq, small, Hca::kernel_uar, 0, 5, &srq) && !small.reserved && !srq.references);
    assert(hca.create_qp(a, pd.id, cq, cq, Hca::kernel_uar, 0, 5, &srq) && cq.reserved == 63 && srq.references == 1);
    {
        const uint8_t *q = sim.command.data() + 24;
        assert(cx5::get_bits(q, 232, 0x49, 4) == 0 && cx5::get_bits(q, 232, 0x565, 3) == 1 &&
               cx5::get_bits(q, 232, 0x568, 24) == srq.object.id);
    }
    // A second queue pair on the same CQ and shared queue reserves nothing more.
    assert(hca.create_qp(b, pd.id, cq, cq, Hca::kernel_uar, 0, 5, &srq) && cq.reserved == 63 && srq.references == 2);
    assert(hca.create_qp(c, pd.id, cq, cq) && cq.reserved == 63);
    connect(hca, a);
    connect(hca, b);
    connect(hca, c);
    int ca = 0, cb = 0;
    a.client_context = &ca;
    b.client_context = &cb;
    // Its receives are not the kernel's to post, and the reserve counts against sends.
    assert(!hca.receive(a, 1, 0x10000000, 64, 7) && !hca.destroy_srq(srq));
    for (unsigned i = 0; i < 31; ++i)
        assert(hca.post(c, i, 0x08, 0x10000000, 7, 64, 0x20000000, 8));
    assert(cq.outstanding == 31);
    // A receive completion names the shared queue's entry; no kernel record
    // or credit is involved, and it reaches the right queue pair.
    ring_completion(cq, b, 37, 2);
    cx5::Completion done;
    cx5::WorkRecord work;
    void *context = nullptr;
    bool user = false;
    assert(hca.poll(cq, done, work, &context, &user) == cx5::CQResult::success && user && context == &cb &&
           work.id == 37 && cq.outstanding == 31);
    ring_completion(cq, a, 5, 14);
    assert(hca.poll(cq, done, work, &context, &user) == cx5::CQResult::error && user && context == &ca && work.id == 5);
    // Destroying the queue pairs returns the reserve with the last of them.
    sim.removed = false;
    for (unsigned i = 0; i < 31; ++i) {
        ring_completion(cq, c, uint16_t(i));
        assert(hca.poll(cq, done, work) == cx5::CQResult::success);
    }
    assert(hca.destroy_qp(a) && cq.reserved == 63 && srq.references == 1);
    assert(hca.destroy_qp(b) && cq.reserved == 0 && srq.references == 0);
    assert(hca.destroy_srq(srq) && !srq.buffer.memory && hca.destroy_qp(c));
    assert(hca.destroy_cq(cq) && hca.destroy_cq(small) && hca.dealloc_pd(pd) && hca.stop());
    assert(!sim.buffers);
    puts("PASS shared receive queue: pool command, linked entries, CQ reserve per queue, pass-through receive "
         "completions, guarded destroy");
}
void completion_event_queue() {
    // With a vector named, start creates an event queue for RDMA completion
    // queues, armed. A queue created on it can be armed; an event names it,
    // is delivered once, and the event queue is armed again.
    struct Seen {
        uint32_t cqn = 0;
        unsigned count = 0;
    };
    auto deliver = [](void *context, uint32_t cqn) {
        auto *seen = static_cast<Seen *>(context);
        seen->cqn = cqn;
        ++seen->count;
    };
    // On-demand paging: off unless asked for; when asked, the transports the
    // card leaves off are switched on from what it can do at most, faults are
    // asked for on the completion event queue, and one that arrives is
    // answered as failed while nothing is paged.
    reset();
    sim.paging = true;
    {
        const uint8_t most[5] = {0xf4, 0, 0x80, 0xb4, 0xb4}, now[5] = {0xf0, 0, 0x80, 0, 0};
        memcpy(sim.paging_most, most, 5);
        memcpy(sim.paging_now, now, 5);
        {
            Hca hca;
            hca.completion_vector = 2;
            assert(hca.start() && !hca.paging && !hca.paging_events && !sim.paging_sets);
            assert(!(sim.eq_events & (uint64_t(1) << 0x0c)) && hca.stop());
        }
        reset();
        sim.paging = true;
        memcpy(sim.paging_most, most, 5);
        memcpy(sim.paging_now, now, 5);
        Hca hca;
        hca.paging_requested = true;
        hca.user_queues_requested = true;
        hca.completion_vector = 2;
        assert(hca.start() && hca.paging && hca.paging_events && sim.paging_sets == 1);
        assert(sim.paging_now[0] == 0xf4 && sim.paging_now[1] == 0 && sim.paging_now[2] == 0x80 &&
               sim.paging_now[3] == 0xb4 && sim.paging_now[4] == 0xb4);
        assert(hca.paging_transports[4] == 0xb4 && (sim.eq_events & (uint64_t(1) << 0x0c)));
        // The key-update queue pair was made and tried: one key brought to
        // life with eight entries, emptied again, and destroyed.
        assert(hca.paging_umr && hca.umr_stage == 10 && hca.umr_posts == 2 && !hca.umr_failures && sim.umr_done == 2);
        {
            HardwareObject mr;
            uint32_t key = 0;
            assert(hca.create_paged_key(mr, 16, 14, key) && sim.paged_keys.at(key >> 8).free &&
                   sim.paged_keys.at(key >> 8).entries.size() == 16);
            uint64_t entries[16];
            for (unsigned i = 0; i < 16; ++i)
                entries[i] = 0x40000000u + i * 0x4000u + 3u;
            const Hca::PagedKey paged{key, 7, 1u | 2u | 4u, 0x7000000000ull, 16ull << 14, 14};
            assert(!hca.umr_write(paged, 0, entries, 12, true) &&
                   !hca.umr_write(paged, 4, entries, 8, true)); // eights only
            assert(hca.umr_write(paged, 8, entries + 8, 8, true));
            auto &made = sim.paged_keys.at(key >> 8);
            assert(!made.free && made.pd == 7 && made.address == 0x7000000000ull && made.length == (16ull << 14) &&
                   made.rights == 0x0f);
            assert(!made.entries[0] && made.entries[8] == entries[8] && made.entries[15] == entries[15]);
            assert(hca.umr_write(paged, 0, entries, 8, false) && made.entries[0] == entries[0] &&
                   made.entries[8] == entries[8]);
            // Six requests of three blocks have wrapped the sixteen-block queue.
            memset(entries, 0, sizeof(entries));
            for (unsigned turn = 0; turn < 6; ++turn)
                assert(hca.umr_write(paged, turn & 1 ? 8 : 0, entries, 8, false));
            assert(!made.entries[0] && !made.entries[15] && hca.umr_posts == 10 && !hca.umr_out_of_step);
            // A request the card fails ends the queue pair's use.
            sim.umr_fail_at = sim.umr_done + 1;
            assert(!hca.umr_write(paged, 0, entries, 8, false) && !hca.paging_umr && hca.umr_failures == 1 &&
                   (hca.umr_last_error >> 16) == 13);
            assert(!hca.umr_write(paged, 0, entries, 8, false) && hca.umr_posts == 11);
            assert(hca.deregister_mr(mr, key));
        }
        uint8_t *entry = hca.completion_event_entries();
        memset(entry, 0, 64);
        entry[1] = 0x0c;
        entry[3] = 1; // a remote access
        cx5::write_be32(entry + 32 + 4, 0x00abcdefu);
        cx5::write_be32(entry + 32 + 24, 0x03123456u);
        static unsigned told;
        told = 0;
        assert(hca.completion_drain(nullptr, nullptr, [](void *, uint8_t, uint32_t) { ++told; }) == 1 && !told &&
               hca.page_faults == 1);
        hca.service_events();
        assert(sim.fault_resumes == 1 && sim.fault_resume_words[0] == 0x83123456u &&
               sim.fault_resume_words[1] == 0x00123456u);
        assert(hca.page_fault_resumes == 1 && !hca.page_fault_refusals && hca.page_fault_last[0] == 1);
        hca.service_events();
        assert(sim.fault_resumes == 1 && hca.stop());
    }
    reset();
    {
        Hca hca;
        hca.user_queues_requested = true;
        hca.completion_vector = 2;
        assert(hca.start() && hca.completion_events && hca.completion_eqn());
        const uint8_t *page = reinterpret_cast<const uint8_t *>(sim.uar.words.data());
        const uint32_t eqn = hca.completion_eqn();
        bool vector = false;
        for (auto v : sim.eq_vectors)
            vector |= v == 2;
        assert(vector && cx5::read_be32(page + 0x40) == (eqn << 24));
        HardwareCQ plain;
        assert(hca.create_cq(plain) && !hca.arm_cq(plain, false));
        HardwareCQ cq;
        assert(hca.create_cq(cq, eqn, hca.completion_uar(), 5));
        assert(sim.cq_eqn[cq.object.id] == eqn && !hca.arm_cq(cq, false)); // not yet marked
        cq.events = true;
        cx5::write_be32(cq.buffer.cpu + cq.dbr_offset, 7); // the poller's consumer
        assert(hca.arm_cq(cq, false));
        assert(cx5::read_be32(cq.buffer.cpu + cq.dbr_offset + 4) == 7 && cx5::read_be32(page + 0x20) == 7 &&
               cx5::read_be32(page + 0x24) == cq.object.id);
        assert(hca.arm_cq(cq, true) && cx5::read_be32(page + 0x20) == (0x01000000u | 7u)); // solicited only
        Seen seen;
        assert(hca.completion_drain(deliver, &seen) == 0 && !seen.count);
        // 1100 events, one at a time, cross the queue's 1024 entries.
        uint8_t *entries = hca.completion_event_entries();
        for (uint32_t i = 0; i < 1100; ++i) {
            uint8_t *entry = entries + (i & 1023u) * 64;
            memset(entry, 0, 64);
            cx5::write_be32(entry + 56, cq.object.id);
            entry[63] = uint8_t((i >> 10) & 1);
            assert(hca.completion_drain(deliver, &seen) == 1 && seen.count == i + 1 && seen.cqn == cq.object.id);
            assert(cx5::read_be32(page + 0x40) == (((i + 1) & 0xffffffu) | (eqn << 24)));
        }
        // The queue asked for the object events too, and nothing else. One is
        // consumed like a completion and goes to the other callback with its
        // type and the object's number: the last word of the event's data,
        // or the first for a completion queue error.
        assert(hca.async_events && sim.eq_masks.back() == 0x1f00beull);
        struct Other {
            uint8_t type = 0;
            uint32_t number = 0;
            unsigned count = 0;
        };
        static Other noted;
        noted = Other{};
        auto note = [](void *, uint8_t type, uint32_t number) {
            noted.type = type;
            noted.number = number;
            ++noted.count;
        };
        {
            uint8_t *entry = entries + (1100u & 1023u) * 64;
            memset(entry, 0, 64);
            entry[1] = 0x13;
            entry[63] = 1;
            cx5::write_be32(entry + 56, 0x02000123u);
            assert(hca.completion_drain(deliver, &seen) == 1 && seen.count == 1100); // nobody to tell
            entry = entries + (1101u & 1023u) * 64;
            memset(entry, 0, 64);
            entry[1] = 0x11;
            entry[63] = 1;
            cx5::write_be32(entry + 56, 0x00000456u);
            assert(hca.completion_drain(deliver, &seen, note) == 1 && seen.count == 1100 && noted.count == 1 &&
                   noted.type == 0x11 && noted.number == 0x456);
            entry = entries + (1102u & 1023u) * 64;
            memset(entry, 0, 64);
            entry[1] = 0x04;
            entry[63] = 1;
            cx5::write_be32(entry + 32, 0x00000789u);
            cx5::write_be32(entry + 56, 0x00000111u);
            assert(hca.completion_drain(deliver, &seen, note) == 1 && noted.count == 2 && noted.type == 0x04 &&
                   noted.number == 0x789);
        }
        // Firmware's state for a queue pair, in the public numbering.
        {
            HardwareObject pd;
            HardwareQP qp;
            assert(hca.alloc_pd(pd) && hca.create_qp(qp, pd.id, plain, plain));
            uint8_t state = 9;
            assert(hca.query_qp_state(qp, state) && state == 3);
            sim.query_qp_state = 6;
            assert(hca.query_qp_state(qp, state) && state == 6);
            sim.query_qp_state = 4;
            assert(hca.query_qp_state(qp, state) && state == 5); // SQ error
            sim.query_qp_state = 5;
            assert(hca.query_qp_state(qp, state) && state == 4); // SQ drained
            sim.query_qp_state = 0xff;
            state = 9;
            assert(!hca.query_qp_state(qp, state) && state == 9 && !hca.transport.quarantined);
            sim.query_qp_state = 3;
            assert(hca.destroy_qp(qp) && hca.dealloc_pd(pd));
        }
        // The arming generation is the caller's: one more per event delivered.
        cq.arm_sn = 5;
        assert(hca.arm_cq(cq, false) && cx5::read_be32(page + 0x20) == (0x10000000u | 7u));
        assert(hca.destroy_cq(cq) && hca.destroy_cq(plain) && hca.stop());
    }
    assert(!sim.buffers);
    // No vector named, or firmware refuses the event queue: no events, and
    // everything else as before.
    reset();
    {
        Hca hca;
        assert(hca.start() && !hca.completion_events && hca.stop());
    }
    // Firmware that refuses the object events still gives completions.
    reset();
    sim.refuse_object_events = true;
    {
        Hca hca;
        hca.user_queues_requested = true;
        hca.completion_vector = 2;
        assert(hca.start() && hca.completion_events && !hca.async_events && sim.eq_masks.back() == 0 && hca.stop());
    }
    assert(!sim.buffers);
    // The port's link changes, only where they were asked for (the link
    // aggregation option): one more bit in the list, and the event goes to
    // the other callback with what happened, down (1) or active (4).
    // Without the request the list is the usual one, and such an entry is
    // one more event nobody asked for.
    reset();
    {
        Hca hca;
        hca.user_queues_requested = true;
        hca.completion_vector = 2;
        assert(hca.start() && hca.async_events && !hca.port_events && sim.eq_masks.back() == 0x1f00beull);
        struct Other {
            uint8_t type = 0;
            uint32_t number = 0;
            unsigned count = 0;
        };
        static Other noted;
        noted = Other{};
        auto note = [](void *, uint8_t type, uint32_t number) {
            noted.type = type;
            noted.number = number;
            ++noted.count;
        };
        uint8_t *entry = hca.completion_event_entries();
        memset(entry, 0, 64);
        entry[1] = 0x09;
        entry[3] = 1;
        entry[40] = 0x10;
        assert(hca.completion_drain(nullptr, nullptr, note) == 1 && noted.count == 1 && noted.type == 0x09 &&
               noted.number == 0);
        assert(hca.stop());
    }
    reset();
    {
        Hca hca;
        hca.user_queues_requested = true;
        hca.completion_vector = 2;
        hca.port_events_requested = true;
        assert(hca.start() && hca.async_events && hca.port_events && sim.eq_masks.back() == 0x1f02beull);
        struct Other {
            uint8_t type = 0;
            uint32_t number = 0;
            unsigned count = 0;
        };
        static Other noted;
        noted = Other{};
        auto note = [](void *, uint8_t type, uint32_t number) {
            noted.type = type;
            noted.number = number;
            ++noted.count;
        };
        uint8_t *entries = hca.completion_event_entries();
        uint8_t *entry = entries;
        memset(entry, 0, 64);
        entry[1] = 0x09;
        entry[3] = 1;
        entry[40] = 0x10;
        assert(hca.completion_drain(nullptr, nullptr, note) == 1 && noted.count == 1 && noted.type == Hca::port_event &&
               noted.number == Hca::port_event_down);
        entry = entries + 64;
        memset(entry, 0, 64);
        entry[1] = 0x09;
        entry[3] = 4;
        entry[40] = 0x10;
        assert(hca.completion_drain(nullptr, nullptr, note) == 1 && noted.count == 2 &&
               noted.number == Hca::port_event_active);
        // One naming another port is consumed and not passed on.
        entry = entries + 128;
        memset(entry, 0, 64);
        entry[1] = 0x09;
        entry[3] = 1;
        entry[40] = 0x20;
        assert(hca.completion_drain(nullptr, nullptr, note) == 1 && noted.count == 2);
        // A queue pair's event next to it is still the queue pair's.
        entry = entries + 192;
        memset(entry, 0, 64);
        entry[1] = 0x11;
        cx5::write_be32(entry + 56, 0x456u);
        assert(hca.completion_drain(nullptr, nullptr, note) == 1 && noted.count == 3 && noted.type == 0x11 &&
               noted.number == 0x456);
        assert(hca.completion_drain(nullptr, nullptr, note) == 0 && hca.stop() && !hca.port_events);
    }
    // Firmware that refuses the longer list gets the usual one; one that
    // refuses that too still gives completions.
    reset();
    sim.refuse_port_events = true;
    {
        Hca hca;
        hca.user_queues_requested = true;
        hca.completion_vector = 2;
        hca.port_events_requested = true;
        assert(hca.start() && hca.completion_events && hca.async_events && !hca.port_events &&
               sim.eq_masks.back() == 0x1f00beull && hca.stop());
    }
    reset();
    sim.refuse_object_events = true;
    {
        Hca hca;
        hca.user_queues_requested = true;
        hca.completion_vector = 2;
        hca.port_events_requested = true;
        assert(hca.start() && hca.completion_events && !hca.async_events && !hca.port_events &&
               sim.eq_masks.back() == 0 && hca.stop());
    }
    assert(!sim.buffers);
    reset();
    sim.fail_eq_create_at = 2;
    sim.fail_eq_create_also = 3;
    {
        Hca hca;
        hca.completion_vector = 2;
        assert(hca.start() && !hca.completion_events);
        HardwareCQ cq;
        assert(hca.create_cq(cq) && !hca.arm_cq(cq, false) && hca.destroy_cq(cq));
        Seen seen;
        assert(hca.completion_drain(deliver, &seen) == 0 && hca.stop());
    }
    assert(!sim.buffers);
}
void ring_receive_queue() {
    // Firmware that offers ring-shaped pools gets one, and the buffer says so.
    reset();
    sim.cyclic_receive_pool = true;
    {
        Hca hca;
        hca.user_queues_requested = true;
        assert(hca.start() && hca.user_queues && hca.cyclic_receive_pool);
        HardwareObject pd;
        assert(hca.alloc_pd(pd));
        HardwareSRQ srq;
        assert(hca.create_srq(srq, pd.id, 6));
        assert(cx5::get_bits(sim.command.data(), sim.command.size(), 0x280, 4) == 1);
        assert(srq.buffer.cpu[realmlx5_srq_form_offset(6)] == REALMLX5_SRQ_FORM_RING);
        assert(hca.destroy_srq(srq) && hca.dealloc_pd(pd) && hca.stop());
    }
    reset();
    sim.cyclic_receive_pool = true;
    {
        Hca hca;
        hca.user_queues_requested = true;
        hca.list_receive_pools = true;
        assert(hca.start());
        HardwareObject pd;
        assert(hca.alloc_pd(pd));
        HardwareSRQ srq;
        assert(hca.create_srq(srq, pd.id, 6));
        assert(cx5::get_bits(sim.command.data(), sim.command.size(), 0x280, 4) == 0);
        assert(srq.buffer.cpu[realmlx5_srq_form_offset(6)] == REALMLX5_SRQ_FORM_LIST);
        assert(hca.destroy_srq(srq) && hca.dealloc_pd(pd) && hca.stop());
    }
    // And where one queue's owner asks for it.
    reset();
    sim.cyclic_receive_pool = true;
    {
        Hca hca;
        hca.user_queues_requested = true;
        assert(hca.start());
        HardwareObject pd;
        assert(hca.alloc_pd(pd));
        HardwareSRQ srq;
        assert(hca.create_srq(srq, pd.id, 6, nullptr, nullptr, true));
        assert(cx5::get_bits(sim.command.data(), sim.command.size(), 0x280, 4) == 0);
        assert(srq.buffer.cpu[realmlx5_srq_form_offset(6)] == REALMLX5_SRQ_FORM_LIST);
        assert(hca.destroy_srq(srq) && hca.dealloc_pd(pd) && hca.stop());
    }
    assert(!sim.buffers);
}
void unsignaled_sends() {
    reset();
    Hca hca;
    assert(hca.start());
    HardwareObject pd;
    HardwareCQ cq;
    HardwareQP qp;
    assert(hca.alloc_pd(pd) && hca.create_cq(cq) && hca.create_qp(qp, pd.id, cq, cq, Hca::kernel_uar, 5, 6));
    connect(hca, qp);
    int context = 0;
    qp.client_context = &context;
    AppleSGE sge{0x10000000, 64, 7};
    AppleRDMAWR wr{{nullptr, 0, &sge, 1, 0, 0, 0}, 0x20000000, 8, 0};
    const AppleSendWR *bad = nullptr;
    AppleWC wc[4];
    auto post = [&](uint64_t id, bool signaled) {
        wr.base.id = id;
        wr.base.flags = signaled ? 2 : 0;
        return apple_post_send(hca, qp, false, &wr.base, &bad);
    };
    auto wqe = [&](uint32_t index) {
        return qp.buffer.cpu + qp.layout.sq_offset + (index & qp.layout.sq_mask) * 64;
    };
    // Seven unsignalled requests and one signalled: one completion, for the
    // last, releases all eight records, their credits and their keys.
    for (unsigned i = 0; i < 7; ++i) {
        assert(!post(100 + i, false));
        assert(wqe(i)[11] == 0);
    }
    assert(!post(107, true) && wqe(7)[11] == 8);
    assert(qp.sends.pending() == 8 && cq.outstanding == 8 && hca.mr_in_flight(7));
    assert(apple_poll_cq(hca, cq, 4, wc) == 0);
    ring_completion(cq, qp, 7);
    assert(apple_poll_cq(hca, cq, 4, wc) == 1 && wc[0].id == 107 && !wc[0].status && wc[0].opcode == 1 &&
           wc[0].qp == &context);
    assert(!qp.sends.pending() && !cq.outstanding && !hca.mr_in_flight(7) && apple_poll_cq(hca, cq, 4, wc) == 0);
    // An unsignalled request that fails completes itself: the ones before it
    // succeeded silently, the ones after it are flushed one by one.
    assert(!post(200, false) && !post(201, false) && !post(202, false) && !post(203, true));
    completion(cq, qp, 9, 13, 0x13);
    assert(apple_poll_cq(hca, cq, 4, wc) == 1 && wc[0].id == 201 && wc[0].status == 10 && wc[0].vendor == 0x13);
    assert(qp.sends.pending() == 2 && cq.outstanding == 2);
    completion(cq, qp, 10, 13, 0x05);
    completion(cq, qp, 11, 13, 0x05, 1);
    assert(apple_poll_cq(hca, cq, 4, wc) == 2 && wc[0].id == 202 && wc[0].status == 5 && wc[1].id == 203 &&
           wc[1].status == 5);
    assert(!qp.sends.pending() && !cq.outstanding);
    assert(hca.reset_qp(qp));
    connect(hca, qp);
    // Unsignalled requests never take the last completion credit: with 31
    // entries, 30 are accepted and the next must be signalled. Nothing is
    // stranded, and the signalled one releases them all.
    for (unsigned i = 0; i < 30; ++i)
        assert(!post(300 + i, false));
    assert(post(330, false) == -ENOMEM && bad == &wr.base && qp.sends.pending() == 30 && cq.outstanding == 30);
    assert(!post(331, true) && post(332, true) == -ENOMEM && cq.outstanding == 31);
    ring_completion(cq, qp, 30);
    assert(apple_poll_cq(hca, cq, 4, wc) == 1 && wc[0].id == 331 && !cq.outstanding && !qp.sends.pending());
    // The same reserve at the end of the send queue itself (63 requests) on a
    // completion queue that could take more.
    HardwareCQ wide;
    HardwareQP deep;
    assert(hca.create_cq(wide, UINT32_MAX, UINT32_MAX, 8) &&
           hca.create_qp(deep, pd.id, wide, wide, Hca::kernel_uar, 5, 6));
    connect(hca, deep);
    deep.client_context = &context;
    wr.base.flags = 0;
    unsigned accepted = 0;
    for (; accepted < 100; ++accepted) {
        wr.base.id = accepted;
        if (apple_post_send(hca, deep, false, &wr.base, &bad)) break;
    }
    assert(accepted == 62 && deep.sends.pending() == 62);
    wr.base.flags = 2;
    wr.base.id = 999;
    assert(!apple_post_send(hca, deep, false, &wr.base, &bad) && deep.sends.pending() == 63);
    ring_completion(wide, deep, 62);
    assert(apple_poll_cq(hca, wide, 4, wc) == 1 && wc[0].id == 999 && !deep.sends.pending() && !wide.outstanding);
    // A completion that skips a signalled request still waiting cannot have
    // come from this queue: nothing is released and the device is fenced.
    assert(!post(400, true) && !post(401, true));
    ring_completion(cq, qp, uint16_t(qp.producer - 1));
    assert(apple_poll_cq(hca, cq, 4, wc) == -EIO && hca.transport.quarantined && qp.sends.pending() == 2 &&
           cq.outstanding == 2);
    sim.removed = true;
    assert(hca.destroy_qp(deep) && hca.destroy_qp(qp) && hca.destroy_cq(wide) && hca.destroy_cq(cq));
    assert(hca.dealloc_pd(pd) && hca.stop());
    assert(!sim.buffers);
    puts("PASS unsignalled sends: one completion releases its predecessors, failures and flushes complete themselves, "
         "last slot and credit stay for a signalled request, a skipped signalled request fences the device");
}
void native_data_callbacks() {
    reset();
    Hca hca;
    assert(hca.start());
    HardwareObject pd;
    HardwareCQ cq;
    HardwareQP a, b;
    assert(hca.alloc_pd(pd) && hca.create_cq(cq));
    assert(hca.create_qp(a, pd.id, cq, cq) && hca.create_qp(b, pd.id, cq, cq));
    connect(hca, a);
    connect(hca, b);
    int native_a = 0, native_b = 0;
    a.client_context = &native_a;
    b.client_context = &native_b;
    AppleSGE sge{0x10000000, 64, 7};
    AppleRDMAWR write{{nullptr, 0x100000001, &sge, 1, 0, 2, 0}, 0x20000000, 8, 0};
    AppleRDMAWR read = write;
    read.base.id = 0x100000002;
    read.base.opcode = 4;
    const AppleSendWR *bad = nullptr;
    assert(!apple_post_send(hca, a, false, &write.base, &bad) && !bad);
    assert(!apple_post_send(hca, b, false, &read.base, &bad) && !bad);
    completion(cq, b, 0);
    completion(cq, a, 0, 0, 0, 1);
    AppleWC wc[4];
    memset(wc, 0xa5, sizeof(wc));
    assert(apple_poll_cq(hca, cq, 4, wc) == 2);
    assert(wc[0].id == read.base.id && wc[0].opcode == 2 && wc[0].bytes == 64 && wc[0].qp == &native_b);
    assert(wc[1].id == write.base.id && wc[1].opcode == 1 && wc[1].qp == &native_a);
    assert(!wc[0].status && !wc[1].status && wc[0].port == 1 && wc[1].port == 1);
    for (auto byte : wc[0].remaining)
        assert(!byte);
    for (auto byte : wc[1].remaining)
        assert(!byte);
    const auto *untouched = reinterpret_cast<const uint8_t *>(&wc[2]);
    for (size_t i = 0; i < 2 * sizeof(AppleWC); ++i)
        assert(untouched[i] == 0xa5);
    assert(!apple_poll_cq(hca, cq, 0, nullptr));
    assert(apple_poll_cq(hca, cq, 1, nullptr) == -EINVAL && apple_poll_cq(hca, cq, -1, wc) == -EINVAL);

    // Only the valid prefix is posted; bad_wr names the rejected inline WR.
    AppleSendWR invalid{nullptr, 4, &sge, 1, 2, 10, 0};
    AppleSendWR send{&invalid, 3, &sge, 1, 2, 2, 0};
    assert(apple_post_send(hca, a, false, &send, &bad) == -EOPNOTSUPP && bad == &invalid);
    assert(a.sends.pending() == 1);
    completion(cq, a, 1);
    assert(apple_poll_cq(hca, cq, 1, wc) == 1 && wc[0].id == 3 && wc[0].opcode == 0);
    // A queue pair created to signal everything signals a request that does not ask.
    send.next = nullptr;
    send.flags = 0;
    assert(!apple_post_send(hca, a, true, &send, &bad));
    assert(a.buffer.cpu[512 + 2 * 64 + 11] == 8);
    completion(cq, a, 2, 13, 0x13);
    assert(apple_poll_cq(hca, cq, 1, wc) == 1 && wc[0].status == 10 && wc[0].vendor == 0x13 && wc[0].id == 3);
    // Scatter lists: up to three entries for SEND and two for RDMA, every
    // entry checked; a WRITE with immediate carries the raw bits and fence.
    AppleSGE list[4] = {{0x10000000, 16, 7}, {0x10001000, 16, 7}, {0x10002000, 16, 9}, {0x10003000, 16, 7}};
    send.flags = 2;
    send.sge = list;
    send.sge_count = 4;
    assert(apple_post_send(hca, a, false, &send, &bad) == -EINVAL && !a.sends.pending());
    send.sge_count = 3;
    assert(!apple_post_send(hca, a, false, &send, &bad) && a.sends.pending() == 1 && a.sends.references(9));
    {
        const uint8_t *wqe = a.buffer.cpu + 512 + ((a.producer - 1) & 31) * 64;
        assert(wqe[3] == 0x0a && (cx5::read_be32(wqe + 4) & 0xff) == 4 && cx5::read_be32(wqe + 48) == 16 &&
               cx5::read_be32(wqe + 52) == 9);
    }
    completion(cq, a, uint16_t(a.producer - 1));
    assert(apple_poll_cq(hca, cq, 1, wc) == 1 && wc[0].id == 3 && wc[0].opcode == 0);
    assert(!a.sends.references(9));
    AppleRDMAWR write_imm = write;
    write_imm.base.opcode = 1;
    write_imm.base.flags = 2 | 1;
    write_imm.base.immediate = 0x11223344;
    write_imm.base.sge = list;
    write_imm.base.sge_count = 3;
    assert(apple_post_send(hca, a, false, &write_imm.base, &bad) == -EINVAL && !a.sends.pending());
    write_imm.base.sge_count = 2;
    assert(!apple_post_send(hca, a, false, &write_imm.base, &bad));
    {
        const uint8_t *wqe = a.buffer.cpu + 512 + ((a.producer - 1) & 31) * 64;
        uint32_t imm = 0;
        memcpy(&imm, wqe + 12, 4);
        assert(wqe[3] == 0x09 && wqe[11] == 0x88 && imm == 0x11223344 && (cx5::read_be32(wqe + 4) & 0xff) == 4);
        assert(cx5::read_be64(wqe + 16) == 0x20000000 && cx5::read_be32(wqe + 32) == 16 &&
               cx5::read_be32(wqe + 48) == 16);
    }
    completion(cq, a, uint16_t(a.producer - 1));
    assert(apple_poll_cq(hca, cq, 1, wc) == 1 && wc[0].opcode == 1 && wc[0].id == write.base.id);
    write_imm.base.flags = 2 | 4 | 8;
    write_imm.base.sge_count = 1;
    assert(apple_post_send(hca, a, false, &write_imm.base, &bad) == -EOPNOTSUPP); // Kernel posting never inlines.
    send.sge = &sge;
    send.sge_count = 1;
    write.remote = UINT64_MAX;
    assert(apple_post_send(hca, a, false, &write.base, &bad) == -EINVAL && !a.sends.pending());
    write.remote = 0x20000000;
    for (unsigned i = 0; i < 31; ++i)
        assert(!apple_post_send(hca, a, false, &write.base, &bad));
    assert(apple_post_send(hca, a, false, &write.base, &bad) == -ENOMEM && bad == &write.base);
    for (unsigned i = 0; i < 31; ++i) {
        completion(cq, a, uint16_t(i + 5));
        assert(apple_poll_cq(hca, cq, 1, wc) == 1); // Two extra posts precede these.
    }
    AppleRecvWR recv{nullptr, 0x200000001, &sge, 1};
    const AppleRecvWR *bad_recv = nullptr;
    assert(!apple_post_recv(hca, b, &recv, &bad_recv));
    completion(cq, b, 0, 2);
    cx5::write_be32(cq.buffer.cpu + (cq.consumer & 31) * 64 + 44, 32);
    assert(apple_poll_cq(hca, cq, 1, wc) == 1 && wc[0].id == recv.id && wc[0].opcode == 128 && wc[0].bytes == 32);
    assert(!apple_post_recv(hca, b, &recv, &bad_recv));
    completion(cq, b, 1, 2);
    cx5::write_be32(cq.buffer.cpu + (cq.consumer & 31) * 64 + 44, 65);
    assert(apple_poll_cq(hca, cq, 1, wc) == 1 && wc[0].status == 1 && !wc[0].bytes);
    // Receive formats: SEND with immediate (3) and WRITE with immediate (1)
    // report the raw immediate with wc flag 2; SEND with invalidate (4) is
    // still unsupported and never reported as plain success.
    assert(!apple_post_recv(hca, b, &recv, &bad_recv));
    completion(cq, b, 2, 3);
    { // A capability block is read as reported, by type; nothing else changes.
        uint8_t page[4096];
        assert(hca.capability_page(0, page) && hca.capability_page(1, page) && !hca.capability_page(0x80, page) &&
               !hca.capability_page(0, nullptr));
    }
    memcpy(cq.buffer.cpu + (cq.consumer & 31) * 64 + 36, "\x0a\x0b\x0c\x0d", 4);
    cx5::write_be32(cq.buffer.cpu + (cq.consumer & 31) * 64 + 44, 16);
    assert(apple_poll_cq(hca, cq, 1, wc) == 1 && wc[0].status == 0 && wc[0].opcode == 128 && wc[0].bytes == 16 &&
           wc[0].flags == 2);
    assert(!memcmp(&wc[0].immediate, "\x0a\x0b\x0c\x0d", 4));
    assert(!apple_post_recv(hca, b, &recv, &bad_recv));
    completion(cq, b, 3, 1);
    cx5::write_be32(cq.buffer.cpu + (cq.consumer & 31) * 64 + 44, 4096);
    assert(apple_poll_cq(hca, cq, 1, wc) == 1 && wc[0].status == 0 && wc[0].opcode == 129 && wc[0].bytes == 4096 &&
           wc[0].flags == 2);
    assert(!apple_post_recv(hca, b, &recv, &bad_recv));
    completion(cq, b, 4, 4);
    // Format 4, a SEND that released a window here: its key, in host order.
    cx5::write_be32(cq.buffer.cpu + (cq.consumer & 31) * 64 + 36, 0x123456a1);
    assert(apple_poll_cq(hca, cq, 1, wc) == 1 && wc[0].status == 0 && wc[0].opcode == 128 && wc[0].flags == 8 &&
           wc[0].immediate == 0x123456a1);
    // A receive with no buffer (no entry, or one of no length) names no
    // memory. It takes the immediate of a WRITE of any length and a SEND of
    // none; a SEND with bytes cannot have succeeded into it.
    AppleSGE none{0x10000000, 0, 7};
    AppleRecvWR bare{nullptr, 0x300000001, nullptr, 0}, hollow{nullptr, 0x300000002, &none, 1};
    assert(!apple_post_recv(hca, b, &bare, &bad_recv) && !b.receives.references(7));
    {
        const uint8_t *entry = b.buffer.cpu + (5 & b.layout.rq_mask) * 16;
        assert(cx5::read_be32(entry) == 0 && cx5::read_be32(entry + 4) == 0x100 && cx5::read_be64(entry + 8) == 0);
    }
    completion(cq, b, 5, 1);
    cx5::write_be32(cq.buffer.cpu + (cq.consumer & 31) * 64 + 44, 4096);
    assert(apple_poll_cq(hca, cq, 1, wc) == 1 && wc[0].id == bare.id && wc[0].status == 0 && wc[0].opcode == 129 &&
           wc[0].bytes == 4096 && wc[0].flags == 2);
    assert(!apple_post_recv(hca, b, &hollow, &bad_recv) && !b.receives.references(7));
    completion(cq, b, 6, 2);
    assert(apple_poll_cq(hca, cq, 1, wc) == 1 && wc[0].id == hollow.id && wc[0].status == 0 && wc[0].opcode == 128 &&
           !wc[0].bytes);
    assert(!apple_post_recv(hca, b, &bare, &bad_recv));
    completion(cq, b, 7, 2);
    cx5::write_be32(cq.buffer.cpu + (cq.consumer & 31) * 64 + 44, 8);
    assert(apple_poll_cq(hca, cq, 1, wc) == 1 && wc[0].status == 1);
    bare.sge_count = 2;
    assert(apple_post_recv(hca, b, &bare, &bad_recv) == -EINVAL);
    bare.sge_count = 1;
    assert(apple_post_recv(hca, b, &bare, &bad_recv) == -EINVAL); // One entry, but no list.
    // A request that carries nothing: one segment for a SEND; two for a
    // WRITE with immediate, which needs no remote key.
    AppleSendWR empty = send;
    empty.sge = nullptr;
    empty.sge_count = 0;
    empty.flags = 2;
    assert(!apple_post_send(hca, a, false, &empty, &bad) && a.sends.pending() == 1);
    {
        const uint8_t *wqe = a.buffer.cpu + 512 + ((a.producer - 1) & 31) * 64;
        assert(wqe[3] == 0x0a && (cx5::read_be32(wqe + 4) & 0xff) == 1 && wqe[11] == 8);
    }
    completion(cq, a, uint16_t(a.producer - 1));
    assert(apple_poll_cq(hca, cq, 1, wc) == 1 && wc[0].id == empty.id && wc[0].status == 0);
    AppleRDMAWR notice = write_imm;
    notice.base.flags = 2;
    notice.base.sge = &none;
    notice.base.sge_count = 1;
    notice.remote = 0;
    notice.rkey = 0;
    assert(!apple_post_send(hca, a, false, &notice.base, &bad));
    {
        const uint8_t *wqe = a.buffer.cpu + 512 + ((a.producer - 1) & 31) * 64;
        uint32_t imm = 0;
        memcpy(&imm, wqe + 12, 4);
        assert(wqe[3] == 0x09 && (cx5::read_be32(wqe + 4) & 0xff) == 2 && imm == 0x11223344 && !a.sends.references(7));
    }
    completion(cq, a, uint16_t(a.producer - 1));
    assert(apple_poll_cq(hca, cq, 1, wc) == 1 && wc[0].opcode == 1 && wc[0].status == 0);
    empty.sge_count = -1;
    assert(apple_post_send(hca, a, false, &empty, &bad) == -EINVAL);
    assert(hca.destroy_qp(a) && hca.destroy_qp(b) && hca.destroy_cq(cq) && hca.dealloc_pd(pd) && hca.stop());
    assert(!sim.buffers);
}
void detached_credit_recovery(bool separate) {
    reset();
    Hca hca;
    assert(hca.start());
    HardwareObject pd;
    HardwareCQ send, recv;
    HardwareQP a, b;
    assert(hca.alloc_pd(pd) && hca.create_cq(send));
    HardwareCQ *receive = &send;
    if (separate) {
        assert(hca.create_cq(recv));
        receive = &recv;
    }
    assert(hca.create_qp(a, pd.id, send, *receive) && hca.create_qp(b, pd.id, send, *receive));
    connect(hca, a);
    connect(hca, b);
    assert(hca.post(a, 1, 0x08, 0x10000000, 7, 64, 0x20000000, 8));
    assert(hca.post(b, 2, 0x08, 0x10000000, 7, 64, 0x20000000, 8));
    assert(hca.receive(a, 3, 0x10000000, 64, 7));
    assert(hca.receive(b, 4, 0x10000000, 64, 7));
    send.outstanding = 0;
    send.references = 0;
    receive->outstanding = 0;
    receive->references = 0;
    // Corruption while attached must quarantine without dropping work/storage.
    const auto buffers = sim.buffers;
    assert(!hca.reset_qp(a) && hca.transport.quarantined && a.sends.pending() == 1 && sim.buffers == buffers);
    sim.removed = true;
    const auto calls = sim.calls;
    assert(hca.destroy_qp(a));
    assert(send.references == (separate ? 1u : 2u) && send.outstanding == (separate ? 1u : 2u));
    assert(receive->references == (separate ? 1u : 2u) && receive->outstanding == (separate ? 1u : 2u));
    assert(b.sends.pending() == 1 && b.receives.pending() == 1);
    assert(hca.destroy_qp(b) && !send.outstanding && !send.references && !receive->outstanding && !receive->references);
    assert(hca.destroy_cq(send) && (!separate || hca.destroy_cq(recv)) && hca.dealloc_pd(pd) && hca.stop());
    assert(sim.calls == calls && !sim.buffers);
}
void tunnel_knobs() {
    // Relaxed-ordering keys: requested bits on every registration until the
    // firmware refuses once, then strict keys and a reported refusal; the
    // acknowledgement-request frequency follows the flag on every transition.
    reset();
    Hca hca;
    hca.relaxed_ordering_requested = true;
    assert(hca.start());
    HardwareObject pd, mr, mr2;
    uint32_t key = 0, key2 = 0;
    uint64_t pages[2] = {0x40000000, 0x40001000};
    assert(hca.alloc_pd(pd) && hca.register_mr(mr, pd.id, 0x12345000, 8192, pages, 2, 7, key));
    assert(sim.relaxed_keys == 1 && sim.strict_keys == 0 && hca.relaxed_ordering_keys == 1 &&
           !hca.relaxed_ordering_refused);
    sim.refuse_relaxed_ordering = true;
    assert(hca.register_mr(mr2, pd.id, 0x12345000, 8192, pages, 2, 7, key2));
    assert(sim.relaxed_keys == 1 && sim.strict_keys == 1 && hca.relaxed_ordering_refused &&
           hca.relaxed_ordering_keys == 1 && !hca.transport.quarantined);
    HardwareObject mr3;
    uint32_t key3 = 0;
    sim.refuse_relaxed_ordering = false;
    assert(hca.register_mr(mr3, pd.id, 0x12345000, 8192, pages, 2, 7, key3) && sim.strict_keys == 2 &&
           sim.relaxed_keys == 1);
    assert(hca.deregister_mr(mr, key) && hca.deregister_mr(mr2, key2) && hca.deregister_mr(mr3, key3));
    HardwareCQ cq;
    HardwareQP qp;
    assert(hca.create_cq(cq) && hca.create_qp(qp, pd.id, cq, cq));
    cx5::RCConnection c{qp.object.id, qp.pd, cq.object.id, 17, 0x123456, 0x654321, qp.buffer.dma + 4096, {}, {}};
    c.remote_gid[0] = 0xfe;
    c.remote_gid[1] = 0x80;
    c.remote_mac[0] = 2;
    assert(hca.transition(qp, 0x502, c) && cx5::get_bits(sim.command.data() + 24, 232, 0x380, 4) == 8);
    hca.ack_request_every_packet = true;
    // Read depths beyond what the device reported (16 each in the
    // simulation) are refused before any command; within it, programmed.
    assert(hca.log_read_responder_max == 4 && hca.log_read_requester_max == 4);
    {
        c.responder_resources = 17;
        assert(!hca.transition(qp, 0x503, c) && qp.state == 1);
        c.responder_resources = 16;
        c.initiator_depth = 17;
        assert(!hca.transition(qp, 0x503, c) && qp.state == 1);
        assert(cx5::read_be32(sim.command.data()) == 0x05020000u);
        c.initiator_depth = 5;
    }
    assert(hca.transition(qp, 0x503, c) && cx5::get_bits(sim.command.data() + 24, 232, 0x380, 4) == 0);
    assert(cx5::get_bits(sim.command.data() + 24, 232, 0x488, 3) == 4 &&
           cx5::get_bits(sim.command.data() + 24, 232, 0x388, 3) == 0);
    hca.ack_request_every_packet = false;
    assert(hca.transition(qp, 0x504, c) && cx5::get_bits(sim.command.data() + 24, 232, 0x380, 4) == 8);
    assert(cx5::get_bits(sim.command.data() + 24, 232, 0x388, 3) == 2 &&
           cx5::get_bits(sim.command.data() + 24, 232, 0x488, 3) == 0);
    char text[256];
    assert(hca.transport.configure_pcie(0, text, sizeof(text)) && strstr(text, "mrrs=512") &&
           hca.transport.max_read_request_applied() == 0);
    assert(!hca.transport.configure_pcie(192, text, sizeof(text)) &&
           !hca.transport.configure_pcie(8192, text, sizeof(text)));
    assert(hca.transport.configure_pcie(4096, text, sizeof(text)) && hca.transport.max_read_request_applied() == 4096 &&
           sim.mrrs_requested == 4096);
    // The payload size field: bits 7:5 of Device Control, nothing else touched, and a restore that keeps a later read request size.
    assert(cx5::payload_size_valid(256) && !cx5::payload_size_valid(192) && !cx5::payload_size_valid(64) &&
           !cx5::payload_size_valid(8192));
    assert(cx5::payload_supported(0x10008fe2) == 512 && cx5::payload_supported(0x18021) == 256 &&
           cx5::payload_supported(0x8020) == 128);
    assert(cx5::payload_set(0x2810) == 128 && cx5::payload_control(0x2810, 256) == 0x2830 &&
           cx5::payload_set(0x2830) == 256);
    assert(cx5::payload_control(0x2830, 128) == 0x2810 && cx5::payload_restored(0x5830, 0x2810) == 0x5810);
    assert(hca.destroy_qp(qp) && hca.destroy_cq(cq) && hca.dealloc_pd(pd) && hca.stop() && sim.objects.empty());
    reset();
    {
        Hca plain;
        assert(plain.start());
        HardwareObject pd2, m;
        uint32_t k = 0;
        assert(plain.alloc_pd(pd2) && plain.register_mr(m, pd2.id, 0x12345000, 8192, pages, 2, 7, k) &&
               sim.relaxed_keys == 0 && sim.strict_keys == 1);
        assert(plain.deregister_mr(m, k) && plain.dealloc_pd(pd2) && plain.stop());
    }
    puts("PASS tunnel knobs: relaxed-ordering keys with firmware-refusal fallback, per-packet ACK requests, PCIe probe "
         "and read-request size");
}
void user_queues() {
    // Negotiated 16 KiB UAR pages: SET_HCA_CAP before the init pages, then a
    // context UAR, a user-posted QP whose completions carry only the counter,
    // kernel posting refused, reset without kernel credit accounting.
    reset();
    Hca hca;
    hca.user_queues_requested = true;
    assert(hca.start() && hca.user_queues && sim.set_caps == 1 && sim.uar_page_log == 2);
    HardwareObject pd, uar;
    HardwareCQ cq;
    HardwareQP kernel_qp, user_qp;
    assert(hca.alloc_pd(pd) && hca.create_cq(cq));
    // ALLOC_UAR's firmware ID goes into EQ/CQ/QP contexts unchanged. Page
    // size changes the BAR byte offset, not the allocated resource identity.
    assert(cx5::get_bits(sim.command.data() + 16, 64, 0x68, 24) == 1);
    assert(hca.alloc_uar(uar) && uar.live && uar.id >= 1 && hca.uar_page_index(uar) == uar.id);
    assert(hca.uar_page_offset(uar) == uint64_t(uar.id) << 14);
    assert(hca.create_qp(kernel_qp, pd.id, cq, cq) && !kernel_qp.user_posted && !cq.user_mode);
    assert(hca.create_qp(user_qp, pd.id, cq, cq, hca.uar_page_index(uar)) && user_qp.user_posted && cq.user_mode);
    assert(cx5::get_bits(sim.command.data() + 24, 232, 0x68, 24) == uar.id);
    HardwareQP rejected;
    assert(!hca.create_qp(rejected, pd.id, cq, cq, 0x1000000) && !rejected.object.live);
    connect(hca, kernel_qp);
    connect(hca, user_qp);
    assert(!hca.post(user_qp, 1, 0x08, 0x1000, 7, 64, 0x2000, 8) && !hca.receive(user_qp, 2, 0x1000, 64, 7));
    assert(hca.post(kernel_qp, 3, 0x08, 0x1000, 7, 64, 0x2000, 8) && cq.outstanding == 1);
    cx5::Completion c;
    cx5::WorkRecord w;
    void *context = nullptr;
    bool user = false;
    completion(cq, user_qp, 5, 2);
    cx5::write_be32(cq.buffer.cpu + (cq.consumer & 31) * 64 + 44, 4000);
    assert(hca.poll(cq, c, w, &context, &user) == cx5::CQResult::success && user && w.id == 5 && w.length == 4000 &&
           cq.outstanding == 1);
    completion(cq, kernel_qp, 0);
    assert(hca.poll(cq, c, w, &context, &user) == cx5::CQResult::success && !user && w.id == 3 && cq.outstanding == 0);
    completion(cq, user_qp, 9);
    assert(hca.poll(cq, c, w, &context, &user) == cx5::CQResult::success && user && w.id == 9 && w.counter == 9);
    completion(cq, user_qp, 10, 13, 0x13);
    assert(hca.poll(cq, c, w, &context, &user) == cx5::CQResult::error && user && w.id == 10 && c.syndrome == 0x13);
    // Visible completions of a user-posted QP are purged on reset even though
    // the kernel never counted them.
    completion(cq, user_qp, 11);
    completion(cq, user_qp, 12, 0, 0, 1);
    completion(cq, kernel_qp, 1, 0, 0, 2);
    assert(hca.post(kernel_qp, 4, 0x08, 0x1000, 7, 64, 0x2000, 8));
    assert(hca.reset_qp(user_qp) && user_qp.state == 0);
    assert(hca.poll(cq, c, w, &context, &user) == cx5::CQResult::success && !user && w.id == 4);
    assert(hca.poll(cq, c, w) == cx5::CQResult::empty);
    assert(hca.destroy_qp(user_qp) && hca.destroy_qp(kernel_qp) && hca.destroy_cq(cq));
    assert(!hca.stop()); // The context UAR is still allocated.
    assert(hca.dealloc_uar(uar) && !uar.live && hca.dealloc_pd(pd));
    assert(hca.stop() && !sim.buffers && sim.objects.empty());
    // Firmware refusing 16 KiB pages keeps 4 KiB pages and only disables the feature.
    reset();
    sim.uar_pages_16k_supported = false;
    {
        Hca refused;
        refused.user_queues_requested = true;
        assert(refused.start() && !refused.user_queues && sim.set_caps == 1);
        HardwareObject none;
        assert(!refused.alloc_uar(none) && !none.live);
        HardwareObject pd2;
        HardwareCQ cq2;
        HardwareQP qp2;
        assert(refused.alloc_pd(pd2) && refused.create_cq(cq2) && !refused.create_qp(qp2, pd2.id, cq2, cq2, 4));
        assert(refused.destroy_cq(cq2) && refused.dealloc_pd(pd2) && refused.stop());
    }
    reset();
    {
        Hca plain;
        assert(plain.start() && !plain.user_queues && sim.set_caps == 0 && plain.stop());
    }
    reset();
    sim.uar_page_log = 2;
    {
        Hca already_16k;
        already_16k.user_queues_requested = true;
        assert(already_16k.start() && already_16k.user_queues && sim.set_caps == 0);
        assert(already_16k.stop() && !sim.buffers);
    }
    // Userspace BlueFlame needs the request, user queues and working kernel BlueFlame.
    reset();
    {
        Hca bf;
        bf.user_queues_requested = bf.user_blueflame_requested = true;
        assert(bf.start() && bf.user_queues && bf.blueflame_enabled && bf.user_blueflame && bf.stop());
    }
    reset();
    sim.bf_capable = false;
    {
        Hca nobf;
        nobf.user_queues_requested = nobf.user_blueflame_requested = true;
        assert(nobf.start() && nobf.user_queues && !nobf.blueflame_enabled && !nobf.user_blueflame && nobf.stop());
    }
    reset();
    sim.uar_pages_16k_supported = false;
    {
        Hca noqueues;
        noqueues.user_queues_requested = noqueues.user_blueflame_requested = true;
        assert(noqueues.start() && !noqueues.user_queues && noqueues.blueflame_enabled && !noqueues.user_blueflame &&
               noqueues.stop());
    }
    reset();
    {
        Hca unrequested;
        unrequested.user_blueflame_requested = true;
        assert(unrequested.start() && !unrequested.user_queues && !unrequested.user_blueflame && unrequested.stop());
    }
    puts("PASS user queues: 16 KiB UAR negotiation, context UAR, user-posted QP identity, kernel post refusal, reset "
         "purge");
}
void destroy_pending_qp(uint32_t initial_consumer, bool separate_receive_cq) {
    reset();
    Hca hca;
    assert(hca.start());
    HardwareObject pd;
    HardwareCQ cq, receive_cq;
    HardwareQP a, b;
    assert(hca.alloc_pd(pd) && hca.create_cq(cq));
    auto *rcq = &cq;
    if (separate_receive_cq) {
        assert(hca.create_cq(receive_cq));
        rcq = &receive_cq;
    }
    assert(hca.create_qp(a, pd.id, cq, *rcq) && hca.create_qp(b, pd.id, cq, *rcq));
    connect(hca, a);
    connect(hca, b);
    cq.consumer = initial_consumer;
    rcq->consumer = initial_consumer;
    int native_b = 0;
    b.client_context = &native_b;
    for (unsigned i = 0; i < 3; ++i) {
        assert(hca.post(a, i, 0x08, 0x10000000, 7, 64, 0x20000000, 8));
        assert(hca.post(b, 0x100000000ull + i, 0x08, 0x10000000, 9, 64, 0x20000000, 8));
    }
    assert(hca.receive(a, 4, 0x10000000, 64, 7));
    completion(cq, b, 0, 0, 0, 0);
    completion(cq, a, 0, 0, 0, 1);
    completion(cq, b, 1, 0, 0, 2);
    completion(cq, a, 1, 0, 0, 3);
    completion(cq, a, 2, 0, 0, 4);
    completion(cq, b, 2, 0, 0, 5);
    if (separate_receive_cq) completion(*rcq, a, 0, 2);
    // Failed RESET must preserve all work and DMA ownership for a retry.
    sim.fail_opcode = 0x50a;
    assert(!hca.destroy_qp(a) && hca.mr_in_flight(7) && cq.consumer == initial_consumer);
    sim.fail_opcode = 0;
    assert(hca.destroy_qp(a) && !hca.mr_in_flight(7) && hca.mr_in_flight(9));
    assert(cq.outstanding == 3 && cq.consumer == initial_consumer + 3);
    AppleWC wc[4];
    assert(apple_poll_cq(hca, cq, 4, wc) == 3);
    for (unsigned i = 0; i < 3; ++i)
        assert(wc[i].id == 0x100000000ull + i && wc[i].qp == &native_b && !wc[i].status);
    assert(!cq.outstanding && !rcq->outstanding);
    assert(hca.destroy_qp(b) && hca.destroy_cq(cq));
    if (separate_receive_cq) assert(hca.destroy_cq(receive_cq));
    assert(hca.dealloc_pd(pd) && hca.stop() && !sim.buffers);
}
// Firmware commands a process issues for itself: only listed opcodes pass,
// each carries its owner, creates are recorded and destroyed by the kernel,
// and closing the context removes what was left in an order firmware accepts.
void user_commands() {
    reset();
    Hca hca;
    assert(hca.attach_and_start(nullptr, nullptr));
    const size_t objects = sim.objects.size();
    const auto resources = hca.transport.resources;
    cx5::UserObject table[4]{};
    Hca::UserContext context;
    uint32_t handle = 7;
    uint8_t in[272]{}, out[64]{};
    auto command = [&](uint16_t opcode, size_t bytes = 16) {
        memset(in, 0, sizeof(in));
        cx5::write_be32(in, uint32_t(opcode) << 16);
        return bytes;
    };
    using R = Hca::UserResult;
    // Nothing without a context, and a context needs a table.
    assert(hca.user_command(context, in, command(0x800), out, 16, &handle) == R::refused &&
           !hca.user_context_open(context));
    context.objects = table;
    context.capacity = 4;
    assert(!hca.user_eqn());
    assert(hca.user_context_open(context) && context.uctx.id == 1 && sim.user_context_cap == 1 &&
           !hca.user_context_open(context));
    // The first process brings the shared event queue: one, under the shared
    // identity, asking for no events.
    assert(hca.user_eqn() && hca.user_eqn() != hca.completion_eqn() && sim.eq_uids.back() == 0xffff &&
           sim.eq_masks.back() == 0 && sim.eq_logs.back() == 6);
    // Refused before firmware sees them: unlisted opcodes, every destroy,
    // bad sizes, a create with nowhere to return the handle, a capability
    // query for another function.
    const size_t seen = sim.user_commands.size();
    for (uint16_t opcode :
         {uint16_t(0x801), uint16_t(0x401), uint16_t(0xa03), uint16_t(0xa06), uint16_t(0xa04), uint16_t(0x805),
          uint16_t(0x930), uint16_t(0x936), uint16_t(0x108), uint16_t(0x102), uint16_t(0xa08), uint16_t(0xa0a)})
        assert(hca.user_command(context, in, command(opcode), out, 16, &handle) == R::refused);
    assert(hca.user_command(context, in, 12, out, 16, &handle) == R::refused &&
           hca.user_command(context, in, 18, out, 16, &handle) == R::refused);
    command(0x800);
    assert(hca.user_command(context, in, 16, out, 8, &handle) == R::refused &&
           hca.user_command(context, in, 16, out, 16, nullptr) == R::refused);
    assert(hca.user_command(context, in, 8196, out, 16, &handle) == R::refused &&
           hca.user_command(context, nullptr, 16, out, 16, &handle) == R::refused);
    command(0x100);
    in[8] = 0x80;
    assert(hca.user_command(context, in, 16, out, 16, &handle) == R::refused);
    assert(sim.user_commands.size() == seen);
    // The owner is written over whatever the process put there.
    command(0x800);
    in[2] = 0xff;
    in[3] = 0xff;
    assert(hca.user_command(context, in, 16, out, 16, &handle) == R::ok && handle == 1 &&
           sim.user_commands.back() == std::make_pair(uint16_t(0x800), uint16_t(1)));
    assert(table[0].destroy == 0x801 && table[0].id == cx5::read_be32(out + 8) &&
           hca.transport.resources == resources + 3); // the context, the shared event queue, this
    uint32_t key = 0, general = 0, queue = 0;
    // Anything that holds a buffer must be whole, and comes out naming
    // registered memory whatever the process set: a key, and never one over
    // raw device addresses.
    assert(hca.user_command(context, in, command(0x200, 64), out, 16, &key) == R::refused);
    assert(hca.user_command(context, in, command(0x200, 272), out, 16, &key) == R::refused); // access mode 0
    command(0x200, 272);
    in[18] = 1;
    assert(hca.user_command(context, in, 272, out, 16, &key) == R::ok && key == 2 && (sim.user_last[12] & 0x40));
    { // An indirect key (KLMs 2, KSM 3) has no pages: it is not marked as
        // described by memory, whatever the process set. Other modes are.
        cx5::UserCommandRule rule;
        uint8_t indirect[272] = {0x02, 0x00};
        indirect[18] = 3;
        indirect[12] = 0xc0;
        assert(cx5::user_command_prepare(indirect, 272, 16, 7, rule) && rule.destroy == 0x202 && indirect[12] == 0x80 &&
               indirect[3] == 7);
        indirect[18] = 2;
        indirect[12] = 0;
        assert(cx5::user_command_prepare(indirect, 272, 16, 7, rule) && !(indirect[12] & 0x40));
        indirect[18] = 1;
        indirect[16] = 0x04; // mode 5: device memory
        assert(cx5::user_command_prepare(indirect, 272, 16, 7, rule) && (indirect[12] & 0x40));
    }
    command(0xa00);
    in[7] = 0x0d; // a general object keeps its type
    assert(hca.user_command(context, in, 16, out, 16, &general) == R::ok && table[2].destroy == 0xa03 &&
           table[2].type == 0x0d);
    assert(hca.user_command(context, in, command(0x908, 64), out, 16, &queue) == R::refused);
    assert(hca.user_command(context, in, command(0x908, 272), out, 16, &queue) == R::ok && queue == 4 &&
           (sim.user_last[116] & 0xc0) == 0xc0);
    // Fed from a pool: whatever the caller put where a buffer would be named is gone.
    {
        uint8_t pooled[272] = {};
        cx5::UserCommandRule rule;
        pooled[0] = 0x09;
        pooled[1] = 0x08;
        pooled[32] = 0x11;
        pooled[100] = 0x12;
        pooled[130] = 0x34;
        assert(cx5::user_command_prepare(pooled, 272, 16, 7, rule));
        bool clear = true;
        for (unsigned i = 80; i < 272; ++i)
            clear &= pooled[i] == 0;
        assert(clear && pooled[32] == 0x11 && pooled[3] == 7);
    }
    assert(hca.user_command(context, in, command(0x400, 272), out, 16, &handle) == R::full && !handle &&
           sim.user_objects.size() == 4);
    // A queue counter goes under the kernel's identity, and only the
    // channel that made one may read it. (Checked on the prepared command:
    // this context's table is full.)
    {
        uint8_t counter[32] = {};
        cx5::UserCommandRule rule;
        counter[0] = 0x07;
        counter[1] = 0x71;
        assert(cx5::user_command_prepare(counter, 16, 16, 7, rule) && counter[2] == 0xff && counter[3] == 0xff &&
               rule.destroy == 0x772);
        counter[1] = 0x73;
        counter[3] = 9;
        assert(!cx5::user_command_prepare(counter, 16, 48, 7, rule)); // too short to name a counter
        assert(cx5::user_command_prepare(counter, 32, 48, 7, rule) && !counter[2] && !counter[3]);
        cx5::UserObject made;
        made.destroy = 0x772;
        made.id = 5;
        uint8_t gone[cx5::user_destroy_bytes];
        assert(cx5::user_object_destroy_command(made, 7, gone) == 16 && gone[1] == 0x72 && gone[2] == 0xff &&
               gone[3] == 0xff && gone[11] == 5);
        // Steering commands: only with the capability, only this function's
        // receive and transmit tables, and never steering memory by hand.
        uint8_t flow[80] = {};
        flow[0] = 0x09;
        flow[1] = 0x30;
        flow[25] = 3;
        assert(!cx5::user_command_prepare(flow, 80, 16, 7, rule) && rule.kind == cx5::UserCommandKind::refused);
        assert(cx5::user_command_prepare(flow, 80, 16, 7, rule, true) && rule.destroy == 0x931 && flow[3] == 7);
        // Not at the top, where it could be the first table of the port; a
        // group or an entry has no level, and its byte there is not looked at.
        flow[25] = 0;
        assert(!cx5::user_command_prepare(flow, 80, 16, 7, rule, true) && rule.kind == cx5::UserCommandKind::refused);
        flow[16] = 1;
        assert(!cx5::user_command_prepare(flow, 80, 16, 7, rule, true));
        flow[16] = 0;
        flow[25] = 3;
        assert(!cx5::user_command_prepare(flow, 64, 16, 7, rule, true)); // too short for a table
        flow[16] = 2;
        assert(!cx5::user_command_prepare(flow, 80, 16, 7, rule, true));
        flow[16] = 1; // a switch's table
        flow[8] = 0x80;
        assert(!cx5::user_command_prepare(flow, 80, 16, 7, rule, true));
        flow[8] = 0; // another port's
        flow[11] = 1;
        assert(!cx5::user_command_prepare(flow, 80, 16, 7, rule, true));
        flow[11] = 0;
        flow[19] = 1;
        assert(!cx5::user_command_prepare(flow, 80, 16, 7, rule, true));
        flow[19] = 0;
        assert(cx5::user_command_prepare(flow, 80, 16, 7, rule, true));
        // What undoes a table, a group and an entry names more than a number.
        uint8_t reply[16] = {};
        reply[8] = 0xa5;
        reply[11] = 0x21; // address bits above the number
        cx5::UserObject table = cx5::user_object_created(rule, flow, reply);
        assert(table.destroy == 0x931 && table.id == 0x21 && table.aux == 0x01000000);
        assert(cx5::user_object_destroy_command(table, 7, gone) == 64 && gone[1] == 0x31 && gone[3] == 7 &&
               gone[16] == 1 && gone[23] == 0x21 && !gone[11]);
        // A hairpin queue has firmware's buffer: no record, no pages, and not
        // marked as standing on registered memory; any other buffer is refused.
        for (const uint16_t opcode : {uint16_t(0x908), uint16_t(0x904)}) {
            uint8_t queue[288];
            cx5::UserCommandRule made;
            memset(queue, 0xff, sizeof(queue));
            memset(queue, 0, 48);
            cx5::write_be32(queue, uint32_t(opcode) << 16);
            queue[32] = 0;
            queue[33] = 0x02;
            queue[34] = 0;
            assert(cx5::user_command_prepare(queue, sizeof(queue), 16, 7, made) &&
                   made.kind == cx5::UserCommandKind::create);
            assert(!(queue[116] & 0xc0) && !queue[96] && !queue[103] && !queue[272] && !queue[287] &&
                   queue[95] == 0xff && queue[104] == 0xff);
            queue[34] = 0x01;
            assert(!cx5::user_command_prepare(queue, sizeof(queue), 16, 7, made)); // a buffer in host memory
            queue[34] = 0;
            queue[33] = 0; // an ordinary queue again
            assert(cx5::user_command_prepare(queue, sizeof(queue), 16, 7, made) && (queue[116] & 0xc0) == 0xc0);
        }
        // A receive interface's reply has them as well, for such an identity.
        {
            const cx5::UserCommandRule tir = cx5::user_command_rule(0x900);
            uint8_t made[16] = {}, undo[64] = {};
            made[8] = 0x18;
            made[9] = 0x00;
            made[10] = 0x00;
            made[11] = 0x05;
            const cx5::UserObject object = cx5::user_object_created(tir, flow, made);
            assert(object.destroy == 0x902 && object.id == 5);
            assert(cx5::user_object_destroy_command(object, 7, undo) == 16 && undo[1] == 0x02 && !undo[8] &&
                   undo[11] == 5);
        }
        flow[1] = 0x33;
        flow[23] = 0x21;
        assert(cx5::user_command_prepare(flow, 80, 16, 7, rule, true) && rule.destroy == 0x934);
        reply[8] = 0;
        reply[11] = 0x44;
        cx5::UserObject group = cx5::user_object_created(rule, flow, reply);
        assert(group.id == 0x44 && group.aux == 0x01000021);
        assert(cx5::user_object_destroy_command(group, 7, gone) == 64 && gone[1] == 0x34 && gone[16] == 1 &&
               gone[23] == 0x21 && gone[27] == 0x44);
        flow[1] = 0x36;
        flow[35] = 9;
        assert(cx5::user_command_prepare(flow, 80, 16, 7, rule, true) && rule.kind == cx5::UserCommandKind::create);
        cx5::UserObject entry = cx5::user_object_created(rule, flow, reply);
        assert(entry.destroy == 0x938 && entry.id == 9 && entry.aux == 0x01000021);
        assert(cx5::user_object_destroy_command(entry, 7, gone) == 64 && gone[1] == 0x38 && gone[23] == 0x21 &&
               gone[35] == 9);
        flow[7] = 1;
        assert(cx5::user_command_prepare(flow, 80, 16, 7, rule, true) && rule.kind == cx5::UserCommandKind::modify);
        flow[7] = 0;
        uint32_t type = 0, number = 0;
        assert(cx5::user_command_names_table(flow, type, number) && type == 0x01000000 && number == 0x21);
        {
            // A change or a read names its object: the kernel holds a
            // channel to the objects it made, since the card does not.
            uint8_t named[16] = {};
            uint16_t kind = 0, object_type = 0;
            uint32_t id = 0;
            named[0] = 0x05, named[1] = 0x07, named[8] = 0xff, named[9] = 0x00, named[10] = 0x0e, named[11] = 0x65;
            assert(cx5::user_command_names_object(named, kind, id, object_type) && kind == 0x501 && id == 0x0e65);
            cx5::UserObject theirs;
            theirs.destroy = 0x501, theirs.id = 0x0e65;
            assert(cx5::user_object_named(theirs, kind, id, object_type));
            theirs.id = 0x0e66;
            assert(!cx5::user_object_named(theirs, kind, id, object_type));
            theirs.destroy = 0x401, theirs.id = 0x0e65; // a completion queue with the same number
            assert(!cx5::user_object_named(theirs, kind, id, object_type));
            named[0] = 0x04, named[1] = 0x03;
            assert(cx5::user_command_names_object(named, kind, id, object_type) && kind == 0x401);
            assert(cx5::user_object_named(theirs, kind, id, object_type));
            named[0] = 0x0a, named[1] = 0x02, named[6] = 0x00, named[7] = 0x47, named[8] = 0x01;
            assert(cx5::user_command_names_object(named, kind, id, object_type) && kind == 0xa03 &&
                   object_type == 0x47 && id == 0x01000e65);
            theirs.destroy = 0xa03, theirs.type = 0x47, theirs.id = 0x01000e65;
            assert(cx5::user_object_named(theirs, kind, id, object_type));
            theirs.type = 0x48;
            assert(!cx5::user_object_named(theirs, kind, id, object_type));
            named[0] = 0x01, named[1] = 0x00; // capabilities name nothing
            assert(!cx5::user_command_names_object(named, kind, id, object_type));
            for (const uint16_t op : {0x402, 0x502, 0x503, 0x504, 0x505, 0x506, 0x50a, 0x50b, 0x50c, 0x50e,
                                      0x901, 0x905, 0x907, 0x909, 0x90b, 0x90d, 0x90f, 0x915, 0x917, 0xa01}) {
                named[0] = uint8_t(op >> 8), named[1] = uint8_t(op);
                assert(cx5::user_command_names_object(named, kind, id, object_type));
            }
        }
        uint8_t other[80] = {};
        other[0] = 0x0a;
        other[1] = 0x00;
        other[7] = 0x08;
        assert(!cx5::user_command_prepare(other, 80, 16, 7, rule, true)); // steering memory is the kernel's to place
        other[7] = 0x0d;
        assert(cx5::user_command_prepare(other, 80, 16, 7, rule, true));
        // What header rewriting takes its values from on a card with
        // steering format 1 (a header modify argument, type 0x23), as a
        // range of 2^12 under one number: made, and undone by its type and
        // number. Not as an alias of another function's object, and no
        // command at all for another function.
        other[7] = 0x23;
        other[12] = 12;
        assert(cx5::user_command_prepare(other, 80, 16, 7, rule, true) && rule.kind == cx5::UserCommandKind::create &&
               rule.destroy == 0xa03 && other[3] == 7);
        {
            uint8_t reply[16] = {}, undo[cx5::user_destroy_bytes];
            cx5::write_be32(reply + 8, 0x1234000);
            const cx5::UserObject argument = cx5::user_object_created(rule, other, reply);
            assert(argument.destroy == 0xa03 && argument.type == 0x23 && argument.id == 0x1234000);
            assert(cx5::user_object_destroy_command(argument, 7, undo) == 16 && undo[0] == 0x0a && undo[1] == 0x03 &&
                   undo[3] == 7 && undo[7] == 0x23 && cx5::read_be32(undo + 8) == 0x1234000 && !undo[12]);
            assert(cx5::user_object_named(argument, 0xa03, 0x1234000, 0x23) &&
                   !cx5::user_object_named(argument, 0xa03, 0x1234001, 0x23) &&
                   !cx5::user_object_named(argument, 0xa03, 0x1234000, 0x24));
        }
        other[12] = 0x80 | 12;
        assert(!cx5::user_command_prepare(other, 80, 16, 7, rule, true) && rule.kind == cx5::UserCommandKind::refused);
        other[12] = 12;
        other[5] = 1;
        assert(!cx5::user_command_prepare(other, 80, 16, 7, rule, true));
        other[5] = 0;
        other[4] = 0x80;
        assert(!cx5::user_command_prepare(other, 80, 16, 7, rule, true));
        other[4] = 0;
        {
            uint8_t ask[16] = {0x01, 0x00}; // a capability query sent on to another function
            assert(cx5::user_command_prepare(ask, 16, 4112, 7, rule));
            ask[5] = 2;
            assert(!cx5::user_command_prepare(ask, 16, 4112, 7, rule));
        }
        other[12] = 0;
        other[0] = 0x09;
        other[1] = 0x40;
        other[7] = 0;
        other[12] = 2;
        assert(!cx5::user_command_prepare(other, 80, 16, 7, rule, true));
        other[12] = 1;
        assert(cx5::user_command_prepare(other, 80, 16, 7, rule, true) && rule.destroy == 0x941);
        other[0] = 0x0b;
        other[1] = 0x00;
        other[12] = 0;
        assert(!cx5::user_command_prepare(other, 32, 16, 7, rule) &&
               cx5::user_command_prepare(other, 32, 16, 7, rule, true));
        // A key the kernel made for the process goes under the kernel's identity.
        cx5::UserObject key;
        key.destroy = 0x202;
        key.id = 3;
        key.kernel = true;
        assert(cx5::user_object_destroy_command(key, 7, gone) == 16 && !gone[2] && !gone[3] && gone[11] == 3);
        command(0x773, 32);
        in[31] = 1;
        assert(hca.user_command(context, in, 32, out, 48, nullptr) == R::refused && !sim.queue_counter_reads);
        // A flow counter: one, or a block of 128 times the one bit given;
        // what it is made as is what the kernel remembers it as.
        {
            uint8_t make[32] = {}, made[16] = {};
            make[0] = 0x09;
            make[1] = 0x39;
            made[11] = 0x40;
            assert(cx5::user_flow_counters(make, 16) == 1 && !cx5::user_flow_counters(make, 12));
            assert(cx5::user_command_prepare(make, 16, 16, 7, rule) && rule.destroy == 0x93a);
            assert(cx5::user_object_created(rule, make, made).aux == 1 &&
                   cx5::user_object_created(rule, make, made).id == 0x40);
            make[15] = 1;
            assert(cx5::user_flow_counters(make, 16) == 128);
            make[15] = 4;
            assert(cx5::user_flow_counters(make, 16) == 512 && cx5::user_command_prepare(make, 16, 16, 7, rule));
            assert(cx5::user_object_created(rule, make, made).aux == 512);
            make[15] = 0x80;
            assert(cx5::user_flow_counters(make, 16) == 16384);
            make[15] = 5;
            assert(!cx5::user_flow_counters(make, 16) && !cx5::user_command_prepare(make, 16, 16, 7, rule));
            make[15] = 4;
            make[14] = 0x01;
            assert(!cx5::user_flow_counters(make, 16) && !cx5::user_command_prepare(make, 16, 16, 7, rule));
            make[14] = 0xe0;
            assert(cx5::user_flow_counters(make, 16) == 512); // bits that are not the size
            // Its query: 32 bytes; a key or an address only with the request to write there.
            uint8_t ask[32] = {};
            ask[0] = 0x09;
            ask[1] = 0x3b;
            cx5::UserFlowCounterQuery query;
            cx5::write_be32(ask + 24, 0x80000005);
            cx5::write_be32(ask + 28, 0x1234);
            assert(!cx5::user_flow_counter_query(ask, 28, query) && !cx5::user_command_prepare(ask, 28, 48, 7, rule));
            assert(cx5::user_flow_counter_query(ask, 32, query) && query.first == 0x1234 && query.count == 5 &&
                   !query.to_memory && !query.key);
            assert(cx5::user_command_prepare(ask, 32, 48, 7, rule) && rule.kind == cx5::UserCommandKind::query &&
                   ask[3] == 7);
            ask[15] = 1;
            assert(!cx5::user_flow_counter_query(ask, 32, query) && !cx5::user_command_prepare(ask, 32, 48, 7, rule));
            ask[15] = 0;
            ask[23] = 1;
            assert(!cx5::user_flow_counter_query(ask, 32, query));
            ask[23] = 0;
            ask[24] |= 0x40;
            cx5::write_be32(ask + 12, 0xabcdef12);
            ask[23] = 1;
            assert(cx5::user_flow_counter_query(ask, 32, query) && query.to_memory && query.key == 0xabcdef12 &&
                   query.count == 5);
        }
        // Link aggregation is read under the kernel's identity: 16 bytes, no more.
        {
            uint8_t lag[32] = {};
            lag[0] = 0x08;
            lag[1] = 0x42;
            assert(cx5::user_command_prepare(lag, 16, 16, 7, rule) && rule.kind == cx5::UserCommandKind::query &&
                   !lag[2] && !lag[3]);
            assert(!cx5::user_command_prepare(lag, 32, 16, 7, rule));
            for (const uint8_t other : {uint8_t(0x40), uint8_t(0x41), uint8_t(0x43), uint8_t(0x44), uint8_t(0x45)}) {
                lag[1] = other;
                assert(!cx5::user_command_prepare(lag, 16, 16, 7, rule, true));
            }
        }
    }
    // A query and a change of the channel's own object pass through with
    // the reply intact; one that names another number is refused before the
    // card hears of it.
    const uint32_t own_queue = table[queue - 1].id & 0xffffff;
    auto naming = [&](uint16_t opcode, size_t bytes, uint32_t number) {
        command(opcode, bytes);
        cx5::write_be32(in + 8, number);
        return bytes;
    };
    assert(hca.user_command(context, in, naming(0x90b, 16, own_queue), out, 64, &handle) == R::ok && out[16] == 0x5a &&
           !handle);
    assert(hca.user_command(context, in, naming(0x909, 64, own_queue), out, 16, nullptr) == R::ok);
    {
        const size_t sent = sim.user_commands.size();
        assert(hca.user_command(context, in, naming(0x90b, 16, own_queue + 1), out, 64, &handle) == R::refused);
        assert(hca.user_command(context, in, naming(0x909, 64, own_queue + 1), out, 16, nullptr) == R::refused);
        // The same number as another kind of object is not this queue.
        assert(hca.user_command(context, in, naming(0x507, 16, own_queue), out, 16, nullptr) == R::refused);
        assert(hca.user_command(context, in, naming(0x50b, 16, own_queue), out, 64, nullptr) == R::refused);
        assert(hca.user_command(context, in, naming(0x402, 16, own_queue), out, 64, nullptr) == R::refused);
        assert(sim.user_commands.size() == sent);
    }
    // The table is full: the next two stand on a slot lent for the purpose.
    const cx5::UserObject lent = table[2];
    table[2] = {};
    table[2].destroy = 0x401;
    table[2].id = 0x31;
    // Moderation of a completion queue, not a resize onto a new buffer.
    naming(0x403, 272, 0x31);
    in[7] = 1;
    assert(hca.user_command(context, in, 272, out, 16, nullptr) == R::refused);
    assert(hca.user_command(context, in, naming(0x403, 272, 0x31), out, 16, nullptr) == R::ok &&
           (sim.user_last[92] & 0x80));
    // Firmware's refusal comes back as its status and syndrome.
    table[2].destroy = 0x918;
    sim.user_refuse_opcode = 0x917;
    assert(hca.user_command(context, in, naming(0x917, 64, 0x31), out, 16, nullptr) == R::firmware && out[0] == 3 &&
           cx5::read_be32(out + 4) == 0x51a7e);
    assert((hca.last_refused >> 16) == 0x917);
    table[2] = lent;
    // Destroy by handle only, once; the slot is used again.
    assert(hca.user_object_destroy(context, queue) == R::ok && hca.user_object_destroy(context, queue) == R::unknown &&
           hca.user_object_destroy(context, 0) == R::unknown && hca.user_object_destroy(context, 9) == R::unknown);
    assert(sim.user_commands.back() == std::make_pair(uint16_t(0x90a), uint16_t(1)) && sim.user_objects.size() == 3);
    assert(hca.user_object_destroy(context, 1) == R::firmware && table[0].destroy); // the domain still has a key
    assert(hca.user_command(context, in, command(0x400, 272), out, 16, &queue) == R::ok && queue == 4 &&
           (sim.user_last[16] & 0x02) && (sim.user_last[92] & 0x80));
    // A second process is a second owner and cannot destroy the first's.
    cx5::UserObject other_table[2]{};
    Hca::UserContext other;
    other.objects = other_table;
    other.capacity = 2;
    assert(hca.user_context_open(other) && other.uctx.id == 2 && hca.user_object_destroy(other, 1) == R::unknown);
    assert(hca.user_command(other, in, command(0x800), out, 16, &handle) == R::ok && handle == 1 &&
           sim.user_commands.back().second == 2);
    // A doorbell page about to be mapped into its process: only a page, only
    // its owner's, and from then on it goes with the process, not before.
    {
        uint32_t page = 0;
        uint64_t offset = 0;
        assert(hca.user_command(other, in, command(0x802), out, 16, &page) == R::ok && page == 2);
        assert(!hca.user_doorbell_hold(other, 1, offset) && !hca.user_doorbell_hold(other, 3, offset) &&
               !hca.user_doorbell_hold(context, 1, offset) && !offset);
        // (Where doorbell pages are 4 KiB, none can be mapped alone.)
        if (hca.user_queues) {
            assert(hca.user_doorbell_hold(other, page, offset) && offset && !(offset & 16383));
            assert(hca.user_object_destroy(other, page) == R::refused && other_table[1].destroy == 0x803);
        } else
            assert(!hca.user_doorbell_hold(other, page, offset) && !offset);
    }
    // The device may not stop under them.
    assert(!hca.stop());
    // Closing removes the rest. Make the domain the newest so that the first
    // pass is refused and a second is needed.
    assert(hca.user_object_destroy(context, key) == R::ok);
    command(0x200, 272);
    in[18] = 1;
    assert(hca.user_command(context, in, 272, out, 16, &key) == R::ok);
    table[0].order = context.next_order + 1;
    assert(hca.user_context_close(context) && !context.uctx.live && !context.live && hca.user_context_close(context));
    assert(sim.user_objects.size() == 2 && sim.user_contexts.size() == 1); // the other's domain and doorbell page
    assert(hca.user_command(context, in, command(0x800), out, 16, &handle) == R::refused);
    assert(hca.user_context_close(other) && sim.user_objects.empty() && sim.user_contexts.empty());
    // Only the shared event queue stays, for the next process.
    assert(sim.objects.size() == objects + 1 && hca.transport.resources == resources + 1 && hca.user_eqn());
    assert(hca.stop() && !sim.buffers);
}
// The way out for a process that steers what it sends: one first transmit
// table while there is an entry, one entry per send queue, room for 256,
// and nothing kept when the device is gone.
void transmit_rules() {
    reset();
    Hca hca;
    assert(hca.attach_and_start(nullptr, nullptr));
    const auto resources = hca.transport.resources;
    static cx5::UserObject table[300];
    memset(table, 0, sizeof(table));
    Hca::UserContext context;
    context.objects = table;
    context.capacity = 300;
    uint8_t in[272]{}, out[16]{};
    uint32_t handle = 0, counter = 0, block = 0, number = 9;
    uint16_t index = 9, other = 0;
    auto command = [&](uint16_t opcode, size_t bytes) {
        memset(in, 0, sizeof(in));
        cx5::write_be32(in, uint32_t(opcode) << 16);
        return bytes;
    };
    using R = Hca::UserResult;
    hca.user_steering_allowed = true;
    assert(hca.user_context_open(context) && hca.user_context_steer(context));
    command(0x930, 80);
    in[16] = 1;
    in[25] = 1;
    assert(hca.user_command(context, in, 80, out, 16, &handle) == R::ok);
    const uint32_t to = cx5::read_be32(out + 8) & 0xffffff;
    uint32_t sqn[257]{};
    for (unsigned i = 0; i < 257; ++i) {
        assert(hca.user_command(context, in, command(0x904, 272), out, 16, &handle) == R::ok);
        sqn[i] = cx5::read_be32(out + 8) & 0xffffff;
    }
    const auto before = hca.transport.resources;
    assert(!hca.transmit_rule_add(0, to, index) && !index && !hca.transmit_rule_add(sqn[0], 0, index) &&
           !hca.transmit_rule_add(0x1000000, to, index) && !hca.transmit_rule_add(sqn[0], 0x1000000, index) &&
           !sim.tx_table);
    assert(hca.transmit_rule_remove(0) && hca.transmit_rule_remove(7) && hca.transmit_rule_remove(4000) &&
           !sim.tx_table);
    assert(hca.transmit_rule_add(sqn[0], to, index) && index == 1 && hca.transmit_rules() == 1 &&
           sim.tx_root == sim.tx_table && hca.transport.resources == before + 2 &&
           sim.tx_ftes.at(0) == std::make_pair(sqn[0], to));
    assert(!hca.transmit_rule_add(sqn[0], to, other) && !other &&
           sim.tx_ftes.size() == 1); // one way out per send queue
    assert(!hca.stop());             // not under a table
    for (unsigned i = 1; i < 256; ++i)
        assert(hca.transmit_rule_add(sqn[i], to, other) && other == i + 1);
    assert(!hca.transmit_rule_add(sqn[256], to, other) && !other && sim.tx_ftes.size() == 256 &&
           sim.tx_root_calls == 1); // full
    // A freed place is used again; the table stays while one entry does.
    assert(hca.transmit_rule_remove(100) && !sim.tx_ftes.count(99) && hca.transmit_rule_remove(100) &&
           hca.transmit_rules() == 255);
    assert(hca.transmit_rule_add(sqn[256], to, other) && other == 100 && sim.tx_ftes.at(99).first == sqn[256]);
    for (unsigned i = 2; i <= 256; ++i)
        assert(hca.transmit_rule_remove(uint16_t(i)));
    assert(hca.transmit_rules() == 1 && sim.tx_table && sim.tx_group);
    // The last entry: group and table go with it, in that order, and the
    // port has no transmit table again.
    sim.tx_refuse_opcode = 0x934;
    assert(!hca.transmit_rule_remove(index) && !hca.transmit_rules() && sim.tx_ftes.empty() && sim.tx_group &&
           sim.tx_table);
    sim.tx_refuse_opcode = 0;
    assert(hca.transmit_rule_remove(index) && !sim.tx_table && !sim.tx_group && !sim.tx_root &&
           hca.transport.resources == before);
    // A flow counter by offset: inside its object or not at all.
    assert(hca.user_object_destroy(context, 5) == R::ok && hca.user_object_destroy(context, 6) == R::ok);
    assert(hca.user_command(context, in, command(0x939, 16), out, 16, &counter) == R::ok);
    const uint32_t single = cx5::read_be32(out + 8);
    command(0x939, 16);
    in[15] = 2;
    assert(hca.user_command(context, in, 16, out, 16, &block) == R::ok);
    const uint32_t base = cx5::read_be32(out + 8);
    assert(hca.user_flow_counter(context, counter, 0, number) && number == single &&
           !hca.user_flow_counter(context, counter, 1, number) && !number);
    assert(hca.user_flow_counter(context, block, 0, number) && number == base &&
           hca.user_flow_counter(context, block, 255, number) && number == base + 255);
    assert(!hca.user_flow_counter(context, block, 256, number) &&
           !hca.user_flow_counter(context, block, 0xffffffff, number) &&
           !hca.user_flow_counter(context, 1, 0, number) && !hca.user_flow_counter(context, 0, 0, number) &&
           !hca.user_flow_counter(context, 301, 0, number) && !number);
    table[block - 1].id = 0xffffff80; // a block that would run past the last number
    assert(hca.user_flow_counter(context, block, 0x7f, number) && number == 0xffffffff &&
           !hca.user_flow_counter(context, block, 0x80, number));
    table[block - 1].id = base;
    // A device that is gone: nothing is asked of it and nothing is kept.
    assert(hca.transmit_rule_add(sqn[0], to, index) && hca.transmit_rule_add(sqn[1], to, other) &&
           hca.transport.resources > before);
    const auto calls = sim.calls;
    sim.removed = true;
    assert(hca.transmit_rule_remove(index) && hca.transmit_rules() == 1 && hca.transmit_rule_remove(other) &&
           !hca.transmit_rules());
    assert(sim.calls == calls && hca.user_context_close(context) && hca.transport.resources <= resources + 1);
    assert(hca.stop());
    puts("PASS transmit steering entries: one first transmit table while an entry exists, one entry per send queue, "
         "256 of them, refusals retried, counter blocks by offset, nothing kept after removal");
}
void ethernet_queue_lifecycle() {
    reset();
    Hca hca;
    assert(hca.attach_and_start(nullptr, nullptr));
    const size_t objects = sim.objects.size(), buffers = sim.buffers;
    Hca::EthernetQueues queues;
    for (int cycle = 0; cycle < 10; ++cycle) {
        assert(hca.ethernet_create(queues) && queues.live);
        // PD, dedicated event queue, three CQs, TD, TIS, two RQs, TIR, SQ.
        assert(queues.eq_live[0] && sim.objects.size() == objects + 11);
        // RSS slice 2: the pair carries two distinct, nonzero RQs and three
        // distinct CQs, and both receive queues reach ready.
        assert(queues.rx[0].rq.id && queues.rx[1].rq.id && queues.rx[0].rq.id != queues.rx[1].rq.id);
        assert(queues.rx[0].cq.object.id && queues.rx[1].cq.object.id && queues.tx[0].cq.object.id &&
               queues.rx[0].cq.object.id != queues.rx[1].cq.object.id &&
               queues.rx[0].cq.object.id != queues.tx[0].cq.object.id &&
               queues.rx[1].cq.object.id != queues.tx[0].cq.object.id);
        assert(queues.rx[0].state == 1 && queues.rx[1].state == 1);
        assert(sim.last_queue_current == 0 && sim.last_queue_next == 1);
        assert(hca.ethernet_destroy(queues) && !queues.live);
        assert(sim.last_queue_current == 1 && sim.last_queue_next == 0);
        assert(sim.objects.size() == objects && sim.buffers == buffers);
    }
    // G3b receive: a valid frame is accepted, a damaged one is not, and the
    // pool/MKey are released on stop.
    assert(hca.ethernet_create(queues) && queues.live);
    assert(hca.ethernet_rx_start(queues, 1, 1, 60));
    const uint8_t peer[6] = {0x02, 0, 0, 0, 0, 2};
    auto *frame = queues.rx[0].pool.cpu;
    assert(cx5::build_ethernet_test_frame(frame, 65536, hca.mac, peer, 1, 1, 60));
    uint8_t *cqe = queues.rx[0].cq.buffer.cpu;
    memset(cqe, 0, 64);
    cqe[0x2C] = 0;
    cqe[0x2D] = 0;
    cqe[0x2E] = 0;
    cqe[0x2F] = 60;
    cqe[0x3C] = 0;
    cqe[0x3D] = 0;
    cqe[0x3F] = uint8_t((2 << 4) | 0);
    assert(hca.ethernet_rx_poll(queues, 1, 1, 60));
    assert(queues.rx[0].accepted == 1 && queues.rx[0].malformed == 0);
    uint8_t *frame2 = queues.rx[0].pool.cpu + 65536;
    assert(cx5::build_ethernet_test_frame(frame2, 65536, hca.mac, peer, 1, 2, 60));
    frame2[40] ^= 0xff;
    uint8_t *second = queues.rx[0].cq.buffer.cpu + 64;
    memset(second, 0, 64);
    second[0x2C] = 0;
    second[0x2D] = 0;
    second[0x2E] = 0;
    second[0x2F] = 60;
    second[0x3C] = 0;
    second[0x3D] = 1;
    second[0x3F] = uint8_t((2 << 4) | 0);
    assert(hca.ethernet_rx_poll(queues, 1, 2, 60));
    assert(queues.rx[0].accepted == 1 && queues.rx[0].malformed == 1);
    // Third completion: the tail WQE posted after the first completion must
    // carry a valid entry and its own buffer.
    uint8_t *frame3 = queues.rx[0].pool.cpu + 2 * 65536;
    assert(cx5::build_ethernet_test_frame(frame3, 65536, hca.mac, peer, 1, 2, 60));
    uint8_t *third = queues.rx[0].cq.buffer.cpu + 128;
    memset(third, 0, 64);
    third[0x2C] = 0;
    third[0x2D] = 0;
    third[0x2E] = 0;
    third[0x2F] = 60;
    third[0x3C] = 0;
    third[0x3D] = 2;
    third[0x3F] = uint8_t((2 << 4) | 0);
    assert(hca.ethernet_rx_poll(queues, 1, 2, 60));
    assert(queues.rx[0].accepted == 2 && queues.rx[0].malformed == 1);
    // Complete the 32-slot ring in order: from completion 16 onward the
    // consumed entry is a tail-posted replacement, and slot 0 wraps.
    for (uint32_t index = 3; index < 64; ++index) {
        uint8_t *wire = queues.rx[0].pool.cpu + uint64_t(index % 32) * 65536;
        assert(cx5::build_ethernet_test_frame(wire, 65536, hca.mac, peer, 1, index, 60));
        uint8_t *entry = queues.rx[0].cq.buffer.cpu + (index % 32) * 64;
        memset(entry, 0, 64);
        entry[0x2C] = 0;
        entry[0x2D] = 0;
        entry[0x2E] = 0;
        entry[0x2F] = 60;
        entry[0x3C] = uint8_t(index >> 8);
        entry[0x3D] = uint8_t(index);
        entry[0x3F] = uint8_t((2 << 4) | ((index >> 5) & 1));
        assert(hca.ethernet_rx_poll(queues, 1, index, 60));
    }
    assert(queues.rx[0].accepted == 63 && queues.rx[0].malformed == 1);
    assert(hca.ethernet_rx_stop(queues));
    assert(hca.ethernet_destroy(queues) && !queues.live);
    // G3b transmit: four WQEs posted, four completions consumed, buffer and
    // MKey released with the queues.
    assert(hca.ethernet_create(queues) && queues.live);
    const uint8_t tx_peer[6] = {0x02, 0, 0, 0, 0, 0x22};
    assert(hca.ethernet_tx_start(queues, 60, 9, 1, 4, tx_peer));
    assert(queues.tx[0].sent == 0);
    assert(hca.ethernet_tx_pump(queues));
    assert(queues.tx[0].sent == 1 && queues.tx[0].completed == 0);
    for (uint32_t index = 0; index < 4; ++index) {
        uint8_t *entry = queues.tx[0].cq.buffer.cpu + index * 64;
        memset(entry, 0, 64);
        entry[0x3C] = 0;
        entry[0x3D] = uint8_t(index);
        entry[0x3F] = uint8_t((0 << 4) | 0); // REQ, owner phase 0
        assert(hca.ethernet_tx_poll(queues));
        assert(queues.tx[0].completed == index + 1);
        assert(hca.ethernet_tx_pump(queues));
    }
    assert(queues.tx[0].sent == 4 && queues.tx[0].completed == 4);
    assert(hca.ethernet_tx_stop(queues));
    assert(hca.ethernet_destroy(queues) && !queues.live);
    assert(sim.objects.size() == objects && sim.buffers == buffers);
    // G3a: steering installs and removes without leaking objects.
    assert(hca.ethernet_create(queues) && queues.live);
    const size_t before_steer = sim.objects.size();
    Hca::EthernetSteering steering;
    assert(hca.ethernet_steer(steering, queues, cx5::EthernetSteeringScope::diagnostic) && steering.live &&
           steering.entry_set);
    assert(sim.objects.size() == before_steer + 2 && sim.fte_set && sim.fte_tirn == queues.tir.id);
    assert(hca.ethernet_unsteer(steering) && !steering.live && !sim.fte_set);
    // Under an aggregate the demux table names the port's table: it goes
    // before that table does and is made again with the next one.
    assert(hca.ethernet_steer(steering, queues, cx5::EthernetSteeringScope::diagnostic));
    assert(hca.lag_create(1, 2) && sim.lag_vport && sim.lag_demux && sim.lag_demux_first &&
           sim.lag_demux_next == sim.port_table && hca.receive_root_id == sim.port_table);
    assert(hca.ethernet_unsteer(steering) && !sim.lag_demux && !hca.lag_demux.live && hca.lag_demux_again &&
           sim.lag_vport && !hca.receive_root_id && !hca.receive_root_live && !sim.port_table);
    assert(hca.ethernet_steer(steering, queues, cx5::EthernetSteeringScope::diagnostic) && sim.lag_demux &&
           sim.lag_demux_first && sim.lag_demux_next == sim.port_table && hca.lag_demux.live && !hca.lag_demux_again &&
           hca.lag_demux_remade == 1 && hca.receive_root_id == sim.port_table);
    {
        const unsigned others = sim.lag_other_roots;
        assert(hca.lag_destroy() && !sim.lag_active && !sim.lag_demux && sim.root_table == sim.port_table);
        // Another table was first for a moment and is gone; the port's own is first.
        assert(sim.lag_other_roots == others + 1 && !sim.lag_other && !sim.lag_other_first && hca.lag_root_again == 1 &&
               hca.lag_root_at_destroy == sim.port_table);
    }
    // Firmware's table 0 is a table: the driver's record of one does not
    // rest on the id. (The fake numbers from 1, hardware from 0.)
    {
        const uint32_t real = hca.receive_root_id;
        const unsigned roots = sim.root_calls;
        assert(hca.receive_root_live && real);
        hca.receive_root_gone(real + 1);
        assert(hca.receive_root_live);
        hca.receive_root_live = false;
        hca.receive_root_gone(0);
        assert(!hca.receive_root_live && sim.root_calls == roots);
        hca.receive_root_id = real;
        hca.receive_root_live = true;
    }
    sim.lag_commands.clear();
    assert(hca.ethernet_unsteer(steering) && !steering.live && !sim.fte_set);
    assert(sim.objects.size() == before_steer);
    // A refused delete or group destroy retains ownership for a retry.
    assert(hca.ethernet_steer(steering, queues, cx5::EthernetSteeringScope::diagnostic));
    sim.fail_opcode = 0x938;
    assert(!hca.ethernet_unsteer(steering) && steering.live);
    sim.fail_opcode = 0;
    assert(hca.ethernet_unsteer(steering));
    assert(hca.ethernet_steer(steering, queues, cx5::EthernetSteeringScope::diagnostic));
    sim.fail_opcode = 0x934;
    // The entry deletion succeeded, so steering is no longer active even
    // though the group/table remain owned.
    assert(!hca.ethernet_unsteer(steering) && !steering.live && steering.owned);
    sim.fail_opcode = 0;
    assert(hca.ethernet_unsteer(steering));
    // Group destroyed, table refused: the retry must not resend the group.
    assert(hca.ethernet_steer(steering, queues, cx5::EthernetSteeringScope::diagnostic));
    sim.fail_opcode = 0x931;
    assert(!hca.ethernet_unsteer(steering) && !steering.live && steering.owned);
    sim.fail_opcode = 0;
    assert(hca.ethernet_unsteer(steering));
    assert(sim.objects.size() == before_steer && !sim.fte_set);
    // Refusal at each steering step unwinds and retains nothing.
    for (const uint16_t opcode : {0x930u, 0x933u, 0x936u}) {
        sim.fail_opcode = opcode;
        Hca::EthernetSteering failed;
        assert(!hca.ethernet_steer(failed, queues, cx5::EthernetSteeringScope::diagnostic) && !failed.live);
        sim.fail_opcode = 0;
        assert(sim.objects.size() == before_steer && !sim.fte_set);
    }
    assert(hca.ethernet_destroy(queues) && !queues.live);
    assert(sim.objects.size() == objects && sim.buffers == buffers);
    // A valid TIS number of zero must still encode the list size and survive
    // create/destroy.
    sim.eth_tis_id_zero = true;
    assert(hca.ethernet_create(queues) && queues.live && queues.tis.id == 0);
    assert(hca.ethernet_destroy(queues) && !queues.live);
    sim.eth_tis_id_zero = false;
    assert(sim.objects.size() == objects && sim.buffers == buffers);
    // A refused destroy retains ownership and can be retried exactly once.
    assert(hca.ethernet_create(queues) && queues.live);
    sim.fail_opcode = 0x906; // destroy SQ
    assert(!hca.ethernet_destroy(queues) && queues.live);
    sim.fail_opcode = 0;
    assert(hca.ethernet_destroy(queues) && !queues.live);
    assert(sim.objects.size() == objects && sim.buffers == buffers);
    // A refused reset leaves the queue ready; retry must not release it early.
    assert(hca.ethernet_create(queues) && queues.live);
    sim.fail_opcode = 0x905;
    assert(!hca.ethernet_destroy(queues) && queues.live);
    sim.fail_opcode = 0;
    assert(hca.ethernet_destroy(queues) && !queues.live);
    assert(sim.objects.size() == objects && sim.buffers == buffers);
    // A refusal at each create point must not leak an object or a buffer.
    for (const uint16_t opcode : {0x800u, 0x400u, 0x816u, 0x912u, 0x908u, 0x909u, 0x900u, 0x904u, 0x905u}) {
        sim.fail_opcode = opcode;
        assert(!hca.ethernet_create(queues) && !queues.live);
        sim.fail_opcode = 0;
        assert(sim.objects.size() == objects && sim.buffers == buffers);
    }
    assert(hca.stop() && !sim.buffers);
}

struct WireSource {
    uint8_t bytes[cx5::ethernet_frame_limit]{};
    uint32_t length = 0;
    unsigned reads = 0;
    static size_t read(void *context, uint64_t offset, uint8_t *destination, size_t length) {
        auto *source = static_cast<WireSource *>(context);
        ++source->reads;
        if (!destination || offset > source->length || length > source->length - size_t(offset)) return 0;
        memcpy(destination, source->bytes + offset, length);
        return length;
    }
    cx5::EthernetFrameSource source() { return {this, read, length}; }
};

void ethernet_completion(HardwareCQ &cq, uint32_t consumer, uint32_t bytes, uint16_t counter, uint8_t opcode,
                         unsigned log_entries = 5) {
    auto *entry = cq.buffer.cpu + (consumer & ((1u << log_entries) - 1)) * 64;
    memset(entry, 0, 64);
    cx5::write_be32(entry + 0x2C, bytes);
    entry[0x3C] = uint8_t(counter >> 8);
    entry[0x3D] = uint8_t(counter);
    entry[0x3F] = uint8_t((opcode << 4) | ((consumer >> log_entries) & 1));
}

// The completion counter a posted WQE produces: its start block. A NOP pad at
// the end of the ring makes this differ from the completion count, so tests
// read the driver's own expectation instead of assuming they are equal.
uint16_t tx_wqe_counter(const Hca::EthernetQueues &queues) {
    return queues.tx[0].posted_start[queues.tx[0].posted_tail & Hca::TxQueue::posted_mask];
}

void build_ip_frame(uint8_t *wire, uint16_t bytes, const uint8_t destination[6], const uint8_t source[6],
                    uint16_t ethertype) {
    memset(wire, 0, bytes);
    memcpy(wire, destination, 6);
    memcpy(wire + 6, source, 6);
    wire[12] = uint8_t(ethertype >> 8);
    wire[13] = uint8_t(ethertype);
    for (uint16_t index = 14; index < bytes; ++index)
        wire[index] = uint8_t(index * 7 + 3);
}

__attribute__((noinline)) void ethernet_msix_queues() {
    // With 16 KiB UAR pages a dedicated uncached Ethernet UAR exists, so the
    // event queue can carry a vector and the CQs can be armed. With 4 KiB
    // pages the page cannot be guaranteed disjoint and arming must fail.
    reset();
    Hca hca;
    hca.user_queues_requested = true;
    assert(hca.attach_and_start(nullptr, nullptr));
    assert(hca.user_queues && hca.has_ethernet_uar());
    Hca::EthernetQueues queues;
    const size_t before = sim.objects.size();
    assert(hca.ethernet_create(queues, 0) && queues.live && queues.eq_live[0]);
    assert(queues.eq_vector[0] == 0);
    assert(sim.objects.size() == before + 11);
    // Arming publishes both consumer/arm records and the CQ doorbell, then
    // arms the event queue.
    const unsigned doorbells = sim.doorbells;
    assert(hca.ethernet_cq_arm(queues, true, true));
    assert(sim.doorbells >= doorbells + 3);
    bool rx = false, tx = false;
    assert(hca.ethernet_eq_drain(queues, 0, rx, tx) == 0 && !rx && !tx);
    // A completion EQE names the RX CQ at byte 56 and flips the owner bit.
    auto *eqe = queues.eq_buffer[0].cpu;
    memset(eqe, 0, 64);
    cx5::write_be32(eqe + 56, queues.rx[0].cq.object.id);
    eqe[1] = 0;  // completion event
    eqe[63] = 0; // owner == phase(0) is valid
    assert(hca.ethernet_eq_drain(queues, 0, rx, tx) == 1 && rx && !tx);
    assert(queues.rx[0].cq.arm_sn == 1 && queues.tx[0].cq.arm_sn == 0);
    assert(queues.eq_consumer[0] == 1);
    // The next pass expects owner 1: the same entry is ignored until the
    // hardware writes the new phase.
    eqe[63] = 0;
    assert(hca.ethernet_eq_drain(queues, 0, rx, tx) == 0 && !rx && !tx);
    assert(hca.ethernet_destroy(queues) && !queues.live && !queues.eq_live[0]);
    assert(sim.objects.size() == before);
    assert(hca.stop() && !sim.buffers);

    reset();
    Hca small;
    assert(small.attach_and_start(nullptr, nullptr));
    assert(!small.has_ethernet_uar()); // 4 KiB pages: no disjoint notification page
    Hca::EthernetQueues narrow;
    assert(small.ethernet_create(narrow, 0) && narrow.eq_live[0]);
    assert(!small.ethernet_cq_arm(narrow, true, true));
    assert(small.ethernet_destroy(narrow) && small.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS Ethernet MSI-X queues: dedicated UAR with 16 KiB pages, vector in the EQ context, arm and drain, and a "
         "refused arm without a disjoint page");
}

// Attacks the MSI-X drain/arm state machine through the fake transport:
// event mix in one drain, spurious and non-completion EQEs (type at byte 1,
// completion CQN at byte 56, owner at byte 63, exactly mlx5_eqe), arm
// generation rules, consumer records and CQ recreation.
namespace {
struct MsixRig {
    Hca hca;
    const uint8_t *bar;
    MsixRig(bool user_queues) {
        reset();
        hca.user_queues_requested = user_queues;
        assert(hca.attach_and_start(nullptr, nullptr));
        bar = reinterpret_cast<const uint8_t *>(sim.uar.words.data());
    }
    uint32_t reg(uint64_t off) const { return cx5::read_be32(bar + off); }
    uint32_t reg2(uint64_t off) const { // the second Ethernet UAR window
        return cx5::read_be32(reinterpret_cast<const uint8_t *>(sim.uar2.words.data()) + off);
    }
    static void inject(Hca::EthernetQueues &q, unsigned index, uint8_t type, uint32_t cqn, uint8_t owner) {
        auto *e = q.eq_buffer[0].cpu + uint64_t(index) * 64;
        memset(e, 0, 64);
        cx5::write_be32(e + 56, cqn);
        e[1] = type;
        e[63] = owner;
    }
    // Same EQE, into a chosen event queue's buffer.
    static void inject_eq(Hca::EthernetQueues &q, unsigned eq, unsigned index, uint8_t type, uint32_t cqn,
                          uint8_t owner) {
        auto *e = q.eq_buffer[eq].cpu + uint64_t(index) * 64;
        memset(e, 0, 64);
        cx5::write_be32(e + 56, cqn);
        e[1] = type;
        e[63] = owner;
    }
    static uint32_t dbr(const HardwareCQ &c) { return cx5::read_be32(c.buffer.cpu + cx5::ethernet_queue_page_bytes); }
    static uint32_t arm_word(const HardwareCQ &c) {
        return cx5::read_be32(c.buffer.cpu + cx5::ethernet_queue_page_bytes + 4);
    }
};
} // namespace
__attribute__((noinline)) void ethernet_msix_drain_arm() {
    MsixRig rig(true);
    Hca &hca = rig.hca;
    assert(hca.has_ethernet_uar());
    Hca::EthernetQueues q;
    assert(hca.ethernet_create(q, 5) && q.eq_live[0] && q.eq_vector[0] == 5);
    bool rx = false, tx = false;

    // One drain reports TX first, then RX: both ready flags and both arm
    // generations move, and the drain ends with a CI-only EQ doorbell.
    rig.inject(q, 0, 0, q.tx[0].cq.object.id, 0);
    rig.inject(q, 1, 0, q.rx[0].cq.object.id, 0);
    assert(hca.ethernet_eq_drain(q, 0, rx, tx) == 2 && rx && tx);
    assert(q.eq_consumer[0] == 2 && q.tx[0].cq.arm_sn == 1 && q.rx[0].cq.arm_sn == 1);
    assert(rig.reg(0x48) == (2u | (q.eq[0].id << 24)) && rig.reg(0x40) == 0); // never arm bit during drain

    // A completion naming an unknown CQ is consumed without ready flags or
    // generations; so is a non-completion event (0x0c page fault) that
    // happens to carry the RX CQ number at byte 56.
    rig.inject(q, 2, 0, 0xabcdefu, 0);
    rx = tx = true;
    assert(hca.ethernet_eq_drain(q, 0, rx, tx) == 1 && !rx && !tx);
    assert(q.eq_consumer[0] == 3 && q.rx[0].cq.arm_sn == 1 && q.tx[0].cq.arm_sn == 1);
    rig.inject(q, 3, 0x0c, q.rx[0].cq.object.id, 0);
    assert(hca.ethernet_eq_drain(q, 0, rx, tx) == 1 && !rx && !tx);
    assert(q.eq_consumer[0] == 4 && q.rx[0].cq.arm_sn == 1 && q.tx[0].cq.arm_sn == 1);

    // Consumer records carry the real RX/TX consumers, not zero, the arm
    // words carry the generation from the first drain (sn 1), the 64-bit arm
    // doorbell carries {arm word, CQN} and the EQ arm goes last. Arming
    // twice without a completion keeps the generation.
    q.rx[0].consumer = 5;
    q.tx[0].consumer = 9;
    assert(hca.ethernet_cq_arm(q, true, true));
    assert(rig.dbr(q.rx[0].cq) == 5 && rig.arm_word(q.rx[0].cq) == (0x10000000u | 5u));
    assert(rig.dbr(q.tx[0].cq) == 9 && rig.arm_word(q.tx[0].cq) == (0x10000000u | 9u));
    assert(rig.reg(0x20) == (0x10000000u | 9u) && rig.reg(0x24) == q.tx[0].cq.object.id); // last store: TX
    assert(rig.reg(0x40) == (4u | (q.eq[0].id << 24)));                                   // EQ armed after CQs
    assert(hca.ethernet_cq_arm(q, true, true));
    assert(rig.arm_word(q.rx[0].cq) == (0x10000000u | 5u) && rig.arm_word(q.tx[0].cq) == (0x10000000u | 9u));

    // A completion bumps only the named CQ's generation; the next arm for RX
    // alone carries sn 2 and costs exactly two doorbells (CQ then EQ).
    rig.inject(q, 4, 0, q.rx[0].cq.object.id, 0);
    assert(hca.ethernet_eq_drain(q, 0, rx, tx) == 1 && rx && !tx);
    assert(q.rx[0].cq.arm_sn == 2 && q.tx[0].cq.arm_sn == 1);
    const unsigned db = sim.doorbells, db2 = sim.eth2_writes;
    assert(hca.ethernet_cq_arm(q, true, false));
    // Both receive CQs are armed, each with its own generation and consumer;
    // queue 1 has seen no completion and no traffic, so its word is zero on
    // its own page. Page 0's last store is RX 0's, generation 2.
    assert(rig.arm_word(q.rx[0].cq) == (0x20000000u | 5u) && rig.arm_word(q.rx[1].cq) == 0 &&
           rig.reg(0x20) == (0x20000000u | 5u) && rig.reg(0x24) == q.rx[0].cq.object.id && rig.reg2(0x20) == 0 &&
           rig.reg2(0x24) == q.rx[1].cq.object.id && rig.arm_word(q.tx[0].cq) == (0x10000000u | 9u));
    // The second receive queue rings through its own page, so the three
    // window writes now split across both logs.
    assert(rig.reg(0x40) == (5u | (q.eq[0].id << 24)) && sim.doorbells + sim.eth2_writes == db + db2 + 3);

    // CQ recreation resets consumer and arm generation: a rebuilt CQ is a
    // fresh event context and a stale sn must not carry over.
    assert(q.rx[0].cq.arm_sn == 2);
    assert(hca.destroy_cq(q.rx[0].cq) && hca.create_cq(q.rx[0].cq, q.eq[0].id));
    assert(q.rx[0].cq.arm_sn == 0 && q.rx[0].cq.consumer == 0);
    assert(hca.ethernet_destroy(q) && !q.live && !q.eq_live[0]);
    assert(hca.stop() && !sim.buffers);
    puts("PASS Ethernet MSI-X drain/arm: one-drain TX+RX, unknown CQ and non-completion filtering, consumer records, "
         "generation rules, CQ recreate");
}

// Owner-phase rollover past 32 entries plus draining after the event queue
// is destroyed: entries start owner 1 so an untouched EQ drains empty under
// phase 0; three full passes each consume exactly 32 and flip the expected
// owner with every wrap; after destroy nothing is read or rung.
__attribute__((noinline)) void ethernet_msix_rollover() {
    MsixRig rig(true);
    Hca &hca = rig.hca;
    Hca::EthernetQueues q;
    assert(hca.ethernet_create(q, 6) && q.eq_live[0]);
    bool rx = true, tx = true;
    assert(hca.ethernet_eq_drain(q, 0, rx, tx) == 0 && !rx && !tx);
    for (int pass = 0; pass < 3; ++pass) {
        for (unsigned i = 0; i < 32; ++i)
            rig.inject(q, i, 0, q.rx[0].cq.object.id, uint8_t(pass & 1));
        assert(hca.ethernet_eq_drain(q, 0, rx, tx) == 32 && rx && !tx);
        assert(q.eq_consumer[0] == 32u * (pass + 1) && q.rx[0].cq.arm_sn == 32u * (pass + 1));
        assert(rig.reg(0x48) == ((32u * (pass + 1)) | (q.eq[0].id << 24)));
        if (pass == 0) { // stale entries must not re-raise against the new phase
            rx = true;
            assert(hca.ethernet_eq_drain(q, 0, rx, tx) == 0 && !rx);
        }
    }
    const auto buffers = sim.buffers;
    const unsigned db = sim.doorbells;
    assert(hca.ethernet_eq_destroy(q, 0) && !q.eq_live[0] && !q.eq_buffer[0].cpu);
    rx = tx = true;
    assert(hca.ethernet_eq_drain(q, 0, rx, tx) == 0 && !rx && !tx);
    assert(sim.buffers == buffers - 1 && sim.doorbells == db);
    assert(hca.ethernet_destroy(q) && !q.live);
    assert(hca.stop() && !sim.buffers);
    puts("PASS Ethernet MSI-X rollover: empty untouched EQ, three 32-entry phase passes, stale rejection, silent drain "
         "after EQ destroy");
}

// 4 KiB pages: no dedicated UAR, so the arm must fail before touching any
// doorbell and leave nothing armed; the polled fallback still drains events.
__attribute__((noinline)) void ethernet_msix_polled_fallback() {
    MsixRig rig(false);
    Hca &hca = rig.hca;
    assert(!hca.has_ethernet_uar());
    Hca::EthernetQueues q;
    assert(hca.ethernet_create(q, 0) && q.eq_live[0]);
    const unsigned db = sim.doorbells;
    bool rx = true, tx = true;
    assert(!hca.ethernet_cq_arm(q, true, true));
    assert(sim.doorbells == db && !q.rx[0].cq.arm_sn && !q.tx[0].cq.arm_sn);
    assert(cx5::read_be32(rig.bar + 0x20) == 0 && cx5::read_be32(rig.bar + 0x24) == 0 &&
           cx5::read_be32(rig.bar + 0x40) == 0 && cx5::read_be32(rig.bar + 0x48) == 0);
    rig.inject(q, 0, 0, q.rx[0].cq.object.id, 0);
    assert(hca.ethernet_eq_drain(q, 0, rx, tx) == 1 && rx && !tx);
    assert(hca.ethernet_destroy(q) && hca.stop() && !sim.buffers);
    puts("PASS Ethernet MSI-X polled fallback: refused arm writes no CQ or EQ doorbell and arms nothing, drain still "
         "works");
}

// SDET: stop that happens while EQEs are still pending, then a drain and a
// restart. The destroy of a pending generation must be firmware-only (no
// doorbell rung against the event queue being destroyed, the CI left exactly
// where the last drain published it), a drain after destroy consumes nothing,
// and the recreated generation starts from consumer 0 with fresh arm
// generations against a brand-new CQN/EQN.
__attribute__((noinline)) void ethernet_msix_destroy_with_pending_eqe() {
    MsixRig rig(true);
    Hca &hca = rig.hca;
    Hca::EthernetQueues q;
    assert(hca.ethernet_create(q, 3) && q.eq_live[0]);
    assert(hca.ethernet_cq_arm(q, true, true));
    rig.inject(q, 0, 0, q.rx[0].cq.object.id, 0);
    rig.inject(q, 1, 0, q.tx[0].cq.object.id, 0);
    rig.inject(q, 2, 0, q.rx[0].cq.object.id, 0);
    bool rx = false, tx = false;
    assert(hca.ethernet_eq_drain(q, 0, rx, tx) == 3 && rx && tx);
    const uint32_t old_eq = q.eq[0].id, old_rx_cqn = q.rx[0].cq.object.id;
    assert(q.eq_consumer[0] == 3 && q.rx[0].cq.arm_sn == 2 && q.tx[0].cq.arm_sn == 1);
    const unsigned db = sim.doorbells, calls = sim.calls;
    const uint32_t ci_before = rig.reg(0x48), arm_before = rig.reg(0x40);
    assert(ci_before == (3u | (old_eq << 24)));
    // A third EQE arrives and stays pending when the stop disposes of the
    // whole generation.
    rig.inject(q, 3, 0, q.rx[0].cq.object.id, 0);
    assert(hca.ethernet_destroy(q) && !q.eq_live[0] && !q.eq_buffer[0].cpu);
    assert(sim.doorbells == db && sim.calls > calls); // no UAR store during disposal
    assert(rig.reg(0x48) == ci_before && rig.reg(0x40) == arm_before);
    rx = tx = true;
    assert(hca.ethernet_eq_drain(q, 0, rx, tx) == 0 && !rx && !tx); // drain after destroy is silent
    assert(sim.doorbells == db);
    // Restart: a fresh generation on the same vector.
    Hca::EthernetQueues fresh;
    assert(hca.ethernet_create(fresh, 3) && fresh.eq_live[0]);
    assert(fresh.eq[0].id != old_eq && fresh.rx[0].cq.object.id != old_rx_cqn);
    assert(fresh.eq_consumer[0] == 0 && fresh.rx[0].cq.arm_sn == 0 && fresh.tx[0].cq.arm_sn == 0);
    rx = tx = true;
    // The recycled ring must yield nothing: no stale EQE is consumed.
    assert(hca.ethernet_eq_drain(fresh, 0, rx, tx) == 0 && !rx && !tx);
    assert(fresh.eq_consumer[0] == 0 && sim.doorbells == db);
    assert(rig.reg(0x48) == ci_before && rig.reg(0x40) == arm_before); // nothing rung yet
    // The first arm of the new generation carries consumer 0 and the new EQ.
    assert(hca.ethernet_cq_arm(fresh, true, true));
    assert(rig.reg(0x40) == (fresh.eq[0].id << 24));
    rig.inject(fresh, 0, 0, fresh.rx[0].cq.object.id, 0);
    rx = tx = false;
    assert(hca.ethernet_eq_drain(fresh, 0, rx, tx) == 1 && rx && !tx);
    assert(fresh.rx[0].cq.arm_sn == 1 && fresh.tx[0].cq.arm_sn == 0);
    assert(rig.reg(0x48) == (1u | (fresh.eq[0].id << 24)));
    assert(hca.ethernet_destroy(fresh) && hca.stop() && !sim.buffers);
    puts("PASS Ethernet MSI-X stop with pending EQE: disposal rings no doorbell, drain after destroy is silent, "
         "restart is consumer 0 with fresh generations and ids");
}

// SDET: repeated create/destroy generations (12) with arming in between, on
// one reused EthernetQueues struct. Every generation must return object
// counts and buffers to baseline, and a recreated generation on the reused
// struct must start from EQ consumer 0 with zeroed arm generations.
__attribute__((noinline)) void ethernet_msix_repeated_generations() {
    MsixRig rig(true);
    Hca &hca = rig.hca;
    const size_t objects = sim.objects.size();
    const unsigned buffers = sim.buffers;
    Hca::EthernetQueues q;
    for (unsigned gen = 0; gen < 12; ++gen) {
        assert(hca.ethernet_create(q, 4) && q.eq_live[0]);
        assert(q.eq_consumer[0] == 0 && q.rx[0].cq.arm_sn == 0 && q.tx[0].cq.arm_sn == 0);
        assert(hca.ethernet_cq_arm(q, true, true));
        rig.inject(q, 0, 0, q.rx[0].cq.object.id, 0);
        rig.inject(q, 1, 0, q.tx[0].cq.object.id, 0);
        bool rx = false, tx = false;
        assert(hca.ethernet_eq_drain(q, 0, rx, tx) == 2 && rx && tx);
        assert(q.eq_consumer[0] == 2 && q.rx[0].cq.arm_sn == 1 && q.tx[0].cq.arm_sn == 1);
        assert(hca.ethernet_cq_arm(q, true, true)); // re-arm with the bumped sn
        assert(rig.arm_word(q.rx[0].cq) == (0x10000000u | q.rx[0].consumer) &&
               rig.arm_word(q.tx[0].cq) == (0x10000000u | q.tx[0].consumer));
        assert(hca.ethernet_destroy(q) && !q.eq_live[0] && !q.eq_buffer[0].cpu);
        assert(sim.objects.size() == objects && sim.buffers == buffers);
    }
    assert(hca.stop() && !sim.buffers);
    puts("PASS Ethernet MSI-X repeated generations: 12 create/arm/drain/destroy cycles leak no objects or buffers and "
         "reset consumer and arm generations on reuse");
}

// SDET: arm failure mid-life. With the 16 KiB page the Ethernet doorbell path
// can still go away at runtime (transport quarantined: ready() false, the
// same state a failed Ethernet-UAR configuration leaves behind). The arm must
// return false with no doorbell at all, the drain must keep working, and a
// later successful arm must still arm with the generations the drains earned.
__attribute__((noinline)) void ethernet_msix_arm_doorbell_failure_midlife() {
    MsixRig rig(true);
    Hca &hca = rig.hca;
    Hca::EthernetQueues q;
    assert(hca.ethernet_create(q, 2) && q.eq_live[0]);
    assert(hca.ethernet_cq_arm(q, true, true));
    hca.transport.quarantined = true; // doorbell path unavailable mid-life
    const unsigned db = sim.doorbells;
    const uint32_t r40 = rig.reg(0x40), r48 = rig.reg(0x48), r20 = rig.reg(0x20);
    assert(!hca.ethernet_cq_arm(q, true, true));
    assert(sim.doorbells == db && rig.reg(0x40) == r40 && rig.reg(0x48) == r48 && rig.reg(0x20) == r20);
    // Drain still consumes and reports events while the doorbell path is down.
    rig.inject(q, 0, 0, q.rx[0].cq.object.id, 0);
    bool rx = false, tx = false;
    assert(hca.ethernet_eq_drain(q, 0, rx, tx) == 1 && rx && !tx);
    assert(q.eq_consumer[0] == 1 && q.rx[0].cq.arm_sn == 1);
    assert(sim.doorbells == db); // the failed CI store rang nothing partially
    // Observation: the refused arm already wrote the in-memory arm record
    // (the doorbell is what arms the hardware, so this is noted, not asserted).
    fprintf(stderr, "note: refused mid-life arm left arm record 0x%08x in CQ memory\n", rig.arm_word(q.rx[0].cq));
    hca.transport.quarantined = false;
    const unsigned db2 = sim.doorbells, db3 = sim.eth2_writes;
    assert(hca.ethernet_cq_arm(q, true, true));               // a later successful arm works
    assert(sim.doorbells + sim.eth2_writes == db2 + db3 + 4); // RX CQs (one per page), TX CQ, EQ
    assert(rig.arm_word(q.rx[0].cq) == (0x10000000u | q.rx[0].consumer) &&
           rig.arm_word(q.tx[0].cq) == ((q.tx[0].cq.arm_sn & 3u) << 28 | q.tx[0].consumer));
    // The last CQ store is the TX arm (armed second) with its own word.
    assert(rig.reg(0x20) == ((q.tx[0].cq.arm_sn & 3u) << 28 | q.tx[0].consumer) &&
           rig.reg(0x24) == q.tx[0].cq.object.id);
    assert(rig.reg(0x40) == (1u | (q.eq[0].id << 24))); // EQ armed at the drained consumer
    assert(hca.ethernet_destroy(q) && hca.stop() && !sim.buffers);

    // 4 KiB variant: the arm is permanently refused; it must still write no
    // UAR register, the drain must work, and the arm must never partially
    // arm the event queue.
    {
        MsixRig small(false);
        Hca &narrow = small.hca;
        assert(!narrow.has_ethernet_uar());
        Hca::EthernetQueues q4;
        assert(narrow.ethernet_create(q4, 1) && q4.eq_live[0]);
        const unsigned db4 = sim.doorbells;
        assert(!narrow.ethernet_cq_arm(q4, true, true));
        assert(sim.doorbells == db4);
        for (const uint64_t off : {uint64_t(0x20), uint64_t(0x24), uint64_t(0x40), uint64_t(0x48)})
            assert(cx5::read_be32(small.bar + off) == 0);
        assert(q4.rx[0].cq.arm_sn == 0 && q4.tx[0].cq.arm_sn == 0);
        bool rx4 = true, tx4 = true;
        assert(narrow.ethernet_eq_drain(q4, 0, rx4, tx4) == 0 && !rx4 && !tx4);
        assert(narrow.ethernet_destroy(q4) && narrow.stop() && !sim.buffers);
    }
    puts("PASS Ethernet MSI-X mid-life arm failure: refused arm rings no doorbell (quarantine and 4 KiB), drain keeps "
         "working, later arm carries the earned generation");
}

// SDET: arm-drain-arm without an intervening completion must not move
// arm_sn and must produce byte-identical arm words, and a mixed TX+RX pass
// with both CQ consumers at nonzero values must arm both with those
// consumers (not zero) at the generations that pass earned.
__attribute__((noinline)) void ethernet_msix_arm_identity_and_consumers() {
    MsixRig rig(true);
    Hca &hca = rig.hca;
    Hca::EthernetQueues q;
    assert(hca.ethernet_create(q, 9) && q.eq_live[0]);
    q.rx[0].consumer = 0x112233;
    q.tx[0].consumer = 0x445566;
    assert(hca.ethernet_cq_arm(q, true, true));
    uint8_t rx_record[8], tx_record[8];
    memcpy(rx_record, q.rx[0].cq.buffer.cpu + cx5::ethernet_queue_page_bytes, 8);
    memcpy(tx_record, q.tx[0].cq.buffer.cpu + cx5::ethernet_queue_page_bytes, 8);
    const uint32_t d0 = rig.reg(0x20), d4 = rig.reg(0x24), a40 = rig.reg(0x40);
    assert(d0 == (0x445566u) && d4 == q.tx[0].cq.object.id); // last CQ store: TX word
    bool rx = true, tx = true;
    const unsigned db = sim.doorbells;
    assert(hca.ethernet_eq_drain(q, 0, rx, tx) == 0 && !rx && !tx); // empty drain between arms
    assert(sim.doorbells == db);                                    // and it rang nothing
    const unsigned db2 = sim.doorbells, db3 = sim.eth2_writes;
    assert(hca.ethernet_cq_arm(q, true, true));
    assert(memcmp(rx_record, q.rx[0].cq.buffer.cpu + cx5::ethernet_queue_page_bytes, 8) == 0 &&
           memcmp(tx_record, q.tx[0].cq.buffer.cpu + cx5::ethernet_queue_page_bytes, 8) == 0);
    assert(rig.arm_word(q.rx[0].cq) == 0x112233u && rig.arm_word(q.tx[0].cq) == 0x445566u);
    assert(rig.reg(0x20) == d0 && rig.reg(0x24) == d4 && rig.reg(0x40) == a40);
    assert(q.rx[0].cq.arm_sn == 0 && q.tx[0].cq.arm_sn == 0);
    assert(sim.doorbells + sim.eth2_writes == db2 + db3 + 4); // exactly RX CQ, RX CQ, TX CQ, EQ again
    // Mixed pass: TX first then RX, both consumers nonzero. Arming after the
    // pass must use the real consumers with sn 1, never zero.
    rig.inject(q, 0, 0, q.tx[0].cq.object.id, 0);
    rig.inject(q, 1, 0, q.rx[0].cq.object.id, 0);
    rx = tx = false;
    assert(hca.ethernet_eq_drain(q, 0, rx, tx) == 2 && rx && tx);
    assert(q.rx[0].cq.arm_sn == 1 && q.tx[0].cq.arm_sn == 1);
    assert(hca.ethernet_cq_arm(q, true, true));
    assert(rig.dbr(q.rx[0].cq) == 0x112233u && rig.dbr(q.tx[0].cq) == 0x445566u);
    assert(rig.arm_word(q.rx[0].cq) == (0x10000000u | 0x112233u) &&
           rig.arm_word(q.tx[0].cq) == (0x10000000u | 0x445566u));
    assert(rig.reg(0x20) == (0x10000000u | 0x445566u) && rig.reg(0x24) == q.tx[0].cq.object.id);
    assert(rig.reg(0x40) == (2u | (q.eq[0].id << 24)));
    // And identity again with a nonzero sn: arm, empty drain, arm.
    memcpy(rx_record, q.rx[0].cq.buffer.cpu + cx5::ethernet_queue_page_bytes, 8);
    rx = tx = true;
    assert(hca.ethernet_eq_drain(q, 0, rx, tx) == 0 && !rx && !tx);
    assert(hca.ethernet_cq_arm(q, true, true));
    assert(memcmp(rx_record, q.rx[0].cq.buffer.cpu + cx5::ethernet_queue_page_bytes, 8) == 0);
    assert(q.rx[0].cq.arm_sn == 1 && q.tx[0].cq.arm_sn == 1);
    assert(hca.ethernet_destroy(q) && hca.stop() && !sim.buffers);
    puts("PASS Ethernet MSI-X arm identity: arm-drain-arm is byte-identical and sn-stable, mixed pass arms both CQs at "
         "their nonzero consumers");
}

// One vector (vector1 = 0xff): the pair keeps a single event queue with all
// three CQs on it, and completion events for either receive queue or the
// transmit queue are consumed from that one buffer.
__attribute__((noinline)) void ethernet_eq_single_vector() {
    MsixRig rig(true);
    Hca &hca = rig.hca;
    assert(hca.has_ethernet_uar());
    const size_t objects = sim.objects.size(), buffers = sim.buffers;
    const size_t eqs = sim.eq_vectors.size(); // the rig's RDMA EQ counts too
    Hca::EthernetQueues q;
    assert(hca.ethernet_create(q, 7) && q.eq_live[0] && !q.eq_live[1] && q.eq_vector[0] == 7 && q.eq_vector[1] == 0xff);
    assert(sim.objects.size() == objects + 11 && sim.buffers == buffers + 7); // EQ, TX CQ, 2 RX CQs, pages
    assert(sim.eq_vectors.size() == eqs + 1 && sim.eq_vectors[eqs] == 7);
    assert(sim.cq_eqn.at(q.tx[0].cq.object.id) == q.eq[0].id && sim.cq_eqn.at(q.rx[0].cq.object.id) == q.eq[0].id &&
           sim.cq_eqn.at(q.rx[1].cq.object.id) == q.eq[0].id);
    bool rx = false, tx = false;
    rig.inject_eq(q, 0, 0, 0, q.rx[1].cq.object.id, 0); // RX1 event on the shared EQ
    assert(hca.ethernet_eq_drain(q, 0, rx, tx) == 1 && rx && !tx);
    assert(q.eq_consumer[0] == 1 && q.rx[1].cq.arm_sn == 1 && q.rx[0].cq.arm_sn == 0);
    rig.inject_eq(q, 0, 1, 0, q.rx[0].cq.object.id, 0); // RX0 event likewise
    assert(hca.ethernet_eq_drain(q, 0, rx, tx) == 1 && rx && !tx);
    assert(q.rx[0].cq.arm_sn == 1 && q.rx[1].cq.arm_sn == 1);
    rig.inject_eq(q, 0, 2, 0, q.tx[0].cq.object.id, 0); // and a transmit event
    assert(hca.ethernet_eq_drain(q, 0, rx, tx) == 1 && !rx && tx);
    assert(q.tx[0].cq.arm_sn == 1);
    assert(hca.ethernet_eq_drain(q, 1, rx, tx) == 0 && !rx && !tx); // absent EQ 1 is silent
    assert(hca.ethernet_destroy(q) && !q.eq_live[0] && !q.eq_buffer[0].cpu);
    assert(sim.objects.size() == objects && sim.buffers == buffers);
    assert(hca.stop() && !sim.buffers);
    puts("PASS one-vector EQ: a single queue with all three CQs, events for both "
         "RX queues and the TX queue consumed from EQ 0");
}

// The platform grants a second vector but the number is not a valid MSI-X
// source: the second EQ is refused, the pair still comes up, and RX 1's CQ
// is built on EQ 0 instead.
__attribute__((noinline)) void ethernet_eq_second_refused() {
    MsixRig rig(true);
    Hca &hca = rig.hca;
    const size_t objects = sim.objects.size();
    const size_t eqs = sim.eq_vectors.size();
    Hca::EthernetQueues q;
    assert(hca.ethernet_create(q, 2, 64) && q.eq_live[0] && !q.eq_live[1]);
    assert(sim.objects.size() == objects + 11); // the one-EQ shape
    assert(sim.eq_vectors.size() == eqs + 1 && sim.eq_vectors[eqs] == 2);
    assert(sim.cq_eqn.at(q.rx[1].cq.object.id) == q.eq[0].id);
    assert(hca.ethernet_destroy(q) && hca.stop() && !sim.buffers);
    puts("PASS refused second vector: pair continues on one EQ with both RX CQs on it");
}

// Arming with two event queues: every CQ doorbell goes first, then each live
// EQ's CI with that queue's own consumer and id, so the last word on the arm
// register is EQ 1's. A refused arm writes nothing: the later EQ never sees
// a doorbell.
__attribute__((noinline)) void ethernet_eq_arm_both_vectors() {
    MsixRig rig(true);
    Hca &hca = rig.hca;
    const size_t eqs = sim.eq_vectors.size();
    Hca::EthernetQueues q;
    assert(hca.ethernet_create(q, 0, 1) && q.eq_live[0] && q.eq_live[1]);
    assert(sim.eq_vectors.size() == eqs + 2 && sim.eq_vectors[eqs] == 0 && sim.eq_vectors[eqs + 1] == 1);
    assert(sim.cq_eqn.at(q.tx[0].cq.object.id) == q.eq[0].id && sim.cq_eqn.at(q.rx[0].cq.object.id) == q.eq[0].id &&
           sim.cq_eqn.at(q.rx[1].cq.object.id) == q.eq[1].id);
    bool rx = false, tx = false;
    for (unsigned i = 0; i < 2; ++i)
        rig.inject_eq(q, 0, i, 0, q.rx[0].cq.object.id, 0);
    for (unsigned i = 0; i < 3; ++i)
        rig.inject_eq(q, 1, i, 0, q.rx[1].cq.object.id, 0);
    assert(hca.ethernet_eq_drain(q, 0, rx, tx) == 2 && rx);
    assert(hca.ethernet_eq_drain(q, 1, rx, tx) == 3 && rx);
    assert(q.eq_consumer[0] == 2 && q.eq_consumer[1] == 3);
    assert(hca.ethernet_cq_arm(q, true, true));
    // The last EQ CI written is EQ 1's, carrying EQ 1's consumer and id; EQ 0
    // was armed first with its own consumer.
    assert(rig.reg(0x40) == (3u | (q.eq[1].id << 24)));
    const uint32_t armed = rig.reg(0x40);
    sim.removed = true; // doorbells start failing
    assert(!hca.ethernet_cq_arm(q, true, true));
    sim.removed = false;
    assert(rig.reg(0x40) == armed && q.eq_consumer[1] == 3); // nothing reached either EQ
    assert(hca.ethernet_destroy(q) && !q.eq_live[0] && !q.eq_live[1] && !q.eq_buffer[0].cpu && !q.eq_buffer[1].cpu &&
           hca.stop() && !sim.buffers);
    puts("PASS two-EQ arm: CQs first, then each EQ CI with its own consumer and id, "
         "and a refused arm leaves both EQs unarmed");
}

// Two vectors: RX 1's CQ reports to EQ 1, TX and RX 0 to EQ 0; an event on
// its owning queue wakes exactly that queue; and destruction unwinds both
// event queues back to the baseline.
__attribute__((noinline)) void ethernet_eq_pair_unwind() {
    MsixRig rig(true);
    Hca &hca = rig.hca;
    const size_t objects = sim.objects.size(), buffers = sim.buffers;
    Hca::EthernetQueues q;
    assert(hca.ethernet_create(q, 4, 5) && q.eq_live[0] && q.eq_live[1] && q.eq_vector[0] == 4 && q.eq_vector[1] == 5);
    assert(sim.objects.size() == objects + 12 && sim.buffers == buffers + 8); // + EQ 1 and its buffer
    bool rx = false, tx = false;
    rig.inject_eq(q, 1, 0, 0, q.rx[1].cq.object.id, 0);
    assert(hca.ethernet_eq_drain(q, 1, rx, tx) == 1 && rx && !tx);
    assert(q.rx[1].cq.arm_sn == 1);
    assert(hca.ethernet_destroy(q) && !q.eq_live[0] && !q.eq_live[1] && !q.eq_buffer[0].cpu && !q.eq_buffer[1].cpu &&
           q.eq_vector[0] == 0xff && q.eq_vector[1] == 0xff);
    assert(sim.objects.size() == objects && sim.buffers == buffers);
    assert(hca.stop() && !sim.buffers);
    puts("PASS two-vector EQ destroy: both event queues and their buffers unwind "
         "to the object and buffer baseline");
}

// Two vectors, event routing contract: RX 1's completion events arrive on
// EQ 1. The final assertion is the contract that drain must ignore a CQ that
// does not report to the drained queue; the driver matches CQ numbers against
// every queue regardless of which EQ delivered the event.
__attribute__((noinline)) void ethernet_eq_two_vector_routing() {
    MsixRig rig(true);
    Hca &hca = rig.hca;
    Hca::EthernetQueues q;
    assert(hca.ethernet_create(q, 2, 3) && q.eq_live[0] && q.eq_live[1]);
    bool rx = false, tx = false;
    rig.inject_eq(q, 1, 0, 0, q.rx[1].cq.object.id, 0);
    assert(hca.ethernet_eq_drain(q, 1, rx, tx) == 1 && rx && !tx);
    assert(q.eq_consumer[1] == 1 && q.rx[1].cq.arm_sn == 1 && q.rx[0].cq.arm_sn == 0);
    assert(hca.ethernet_eq_drain(q, 0, rx, tx) == 0 && !rx && !tx); // the event was EQ 1's
    // The same number reaching the wrong event queue must be discarded: RX 1
    // reports to EQ 1, so EQ 0 may not re-arm or wake it.
    rig.inject_eq(q, 0, 0, 0, q.rx[1].cq.object.id, 0);
    assert(hca.ethernet_eq_drain(q, 0, rx, tx) == 1 && !rx && !tx);
    assert(q.rx[1].cq.arm_sn == 1 && !q.rx[0].cq.arm_sn);
    assert(hca.ethernet_destroy(q) && hca.stop() && !sim.buffers);
    puts("PASS two-vector routing: RX 1 wakes on EQ 1 and an RX 1 event on EQ 0 "
         "is discarded");
}

void ethernet_ip_data_path() {
    reset();
    Hca hca;
    assert(hca.attach_and_start(nullptr, nullptr));
    assert(hca.configure_ethernet_mtu(9000));
    const size_t objects = sim.objects.size(), buffers = sim.buffers;
    Hca::EthernetQueues queues;
    assert(hca.ethernet_create(queues) && queues.live);
    auto has = [&](const uint8_t mac[6], uint16_t ethertype) {
        for (const auto &entry : sim.ftes)
            if (entry.second.ethertype == ethertype && !memcmp(entry.second.mac, mac, 6)) return true;
        return false;
    };
    const uint8_t broadcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    const uint8_t all_nodes[6] = {0x33, 0x33, 0, 0, 0, 1};
    uint8_t solicited[6]{};
    cx5::ethernet_solicited_node_mac(hca.mac + 3, solicited);

    // Stage isolation: rx-test installs exactly the G3 diagnostic rule.
    Hca::EthernetSteering diagnostic;
    assert(hca.ethernet_steer(diagnostic, queues, cx5::EthernetSteeringScope::diagnostic));
    assert(diagnostic.entry_count == 1 && sim.ftes.size() == 1);
    assert(sim.ftes.begin()->second.ethertype == cx5::ethernet_steering_ethertype);
    assert(sim.ftes.begin()->second.tirn == queues.tir.id);
    assert(hca.ethernet_unsteer(diagnostic) && sim.ftes.empty());

    // IPv4-first gate: ARP/IPv4 for the port and broadcast plus the diagnostic
    // type. No IPv6 rule exists yet, and a 33:33 join is deferred.
    Hca::EthernetSteering ipv4;
    assert(hca.ethernet_steer(ipv4, queues, cx5::EthernetSteeringScope::ipv4));
    assert(ipv4.entry_count == 5);
    assert(has(hca.mac, cx5::ethernet_arp_ethertype));
    assert(has(hca.mac, cx5::ethernet_ipv4_ethertype));
    assert(has(broadcast, cx5::ethernet_arp_ethertype));
    assert(has(broadcast, cx5::ethernet_ipv4_ethertype));
    assert(has(hca.mac, cx5::ethernet_steering_ethertype));
    for (const auto &entry : sim.ftes)
        assert(entry.second.ethertype != cx5::ethernet_ipv6_ethertype);
    const uint8_t group[6] = {0x33, 0x33, 0, 0, 0, 0x02};
    assert(hca.ethernet_multicast_add(ipv4, group) && ipv4.entry_count == 5);
    assert(!has(group, cx5::ethernet_ipv6_ethertype));
    assert(hca.ethernet_unsteer(ipv4));

    // A device that refuses the port's table two levels down gets it at
    // the top as before; the port works, and a rule ahead of it is refused
    // with nothing made. The same where naming it the first is refused.
    for (int pass = 0; pass < 2; ++pass) {
        Hca::EthernetSteering top;
        const uint32_t before = hca.transport.resources;
        // (No table has been named the first yet on a device that refuses the name.)
        const bool named = hca.root_named;
        if (pass) {
            sim.refuse_root = true;
            hca.root_named = false;
        } else
            sim.refuse_low_table = true;
        assert(hca.ethernet_steer(top, queues, cx5::EthernetSteeringScope::ipv4) && top.live && top.table_level == 0 &&
               sim.port_level == 0 && !hca.transport.quarantined);
        sim.refuse_root = false;
        sim.refuse_low_table = false;
        uint8_t m[64] = {}, v[64] = {};
        uint16_t at = 0;
        m[6] = m[7] = 0xff;
        v[6] = 0x08;
        assert(!hca.ethernet_match_add(top, m, v, 0x77, at, true) && !at && !top.ahead && !sim.ahead_table);
        assert(hca.ethernet_match_add(top, m, v, 0x77, at) && at &&
               hca.ethernet_match_remove(top, at)); // the match table still works
        assert(hca.ethernet_unsteer(top) && hca.transport.resources == before);
        hca.root_named = named;
    }

    // Full scope: the ordinary protocol set plus the IPv6 defaults.
    Hca::EthernetSteering steering;
    assert(hca.ethernet_steer(steering, queues, cx5::EthernetSteeringScope::ipv6));
    assert(steering.live && steering.entry_set && steering.entry_count == 9);
    assert(steering.tir == queues.tir.id);
    assert(sim.flow_table_log == cx5::ethernet_flow_table_log_size);
    assert(sim.flow_group_first == 0 && sim.flow_group_last == cx5::ethernet_flow_entry_limit - 1);
    assert(sim.flow_group_ethertype_mask == 0xffff);
    for (const uint16_t type :
         {cx5::ethernet_arp_ethertype, cx5::ethernet_ipv4_ethertype, cx5::ethernet_ipv6_ethertype}) {
        assert(has(hca.mac, type));
        assert(has(broadcast, type));
    }
    assert(has(hca.mac, cx5::ethernet_steering_ethertype));
    assert(has(all_nodes, cx5::ethernet_ipv6_ethertype));
    assert(has(solicited, cx5::ethernet_ipv6_ethertype));
    // Every entry names one EtherType and the queues' TIR; no wildcard, no L4.
    for (const auto &entry : sim.ftes) {
        assert(entry.second.tirn == queues.tir.id);
        assert(entry.second.ethertype != 0);
    }
    // IPv6 membership: 33:33 joins as IPv6, duplicates are idempotent, and a
    // leave removes exactly one forwarding entry.
    assert(hca.ethernet_multicast_add(steering, group) && steering.entry_count == 10);
    assert(has(group, cx5::ethernet_ipv6_ethertype));
    assert(hca.ethernet_multicast_add(steering, group) && steering.entry_count == 10);
    assert(!hca.ethernet_multicast_add(steering, hca.mac)); // unicast is not a group
    assert(hca.ethernet_multicast_remove(steering, group) && steering.entry_count == 9);
    // A process's rule: a destination and type nothing has yet, forwarded to
    // the process's own receive interface; never over one of the port's.
    {
        const uint8_t theirs[6] = {0x01, 0x00, 0x5e, 0x01, 0x02, 0x03};
        assert(!hca.ethernet_process_rule_add(steering, hca.mac, cx5::ethernet_ipv4_ethertype, 0x77));
        // Rate limits: the kernel's entries of the device's table, under the
        // shared identity; a zero rate is refused, a refusal takes nothing.
        {
            using R = Hca::UserResult;
            uint8_t rate[48] = {};
            uint16_t first = 0, second = 0, third = 9;
            sim.rate_table = 2;
            assert(hca.rate_add(rate, first) == R::refused && !first);
            cx5::write_be32(rate, 1000);
            sim.refuse_rate = true;
            assert(hca.rate_add(rate, first) == R::firmware && !first && sim.rates.empty());
            sim.refuse_rate = false;
            assert(hca.rate_add(rate, first) == R::ok && first == 1 && sim.rates.at(1) == 1000);
            cx5::write_be32(rate, 2000);
            assert(hca.rate_add(rate, second) == R::ok && second == 2 && sim.rates.at(2) == 2000);
            assert(hca.rate_add(rate, third) == R::full && !third && sim.qos_queries == 1);
            assert(hca.rate_remove(first) && !sim.rates.count(1) && hca.rate_remove(first) && hca.rate_remove(0) &&
                   hca.rate_remove(99));
            assert(hca.rate_add(rate, third) == R::ok && third == 1);
            assert(hca.rate_remove(third) && hca.rate_remove(second) && sim.rates.empty());
        }
        // Without a type: every frame to that address the typed rules left,
        // once per address; and one rule for whatever nothing took.
        {
            const uint8_t nobody[6] = {};
            const size_t before = sim.ftes.size();
            // A refused group is a refused rule and nothing more.
            sim.refuse_process_groups = true;
            assert(!hca.ethernet_process_rule_add(steering, theirs, 0, 0x77) && !steering.group_wide.live &&
                   !hca.transport.quarantined);
            sim.refuse_process_groups = false;
            assert(sim.process_groups == 1);
            assert(hca.ethernet_process_rule_add(steering, theirs, 0, 0x77) && steering.entry_count == 9);
            assert(sim.ftes.size() == before + 1 && sim.ftes.at(32).tirn == 0x77 && sim.ftes.at(32).ethertype == 0);
            assert(!hca.ethernet_process_rule_add(steering, theirs, 0, 0x78));
            assert(hca.ethernet_process_rule_add(steering, hca.mac, 0, 0x79) && sim.ftes.at(33).tirn == 0x79);
            assert(hca.ethernet_process_rule_add(steering, nobody, 0, 0x7a) && sim.ftes.at(48).tirn == 0x7a);
            assert(!hca.ethernet_process_rule_add(steering, nobody, 0, 0x7b));
            assert(hca.ethernet_process_rule_remove(steering, theirs, 0) && !sim.ftes.count(32));
            assert(hca.ethernet_process_rule_remove(steering, theirs, 0));
            assert(hca.ethernet_process_rule_remove(steering, hca.mac, 0) &&
                   hca.ethernet_process_rule_remove(steering, nobody, 0));
            assert(sim.ftes.size() == before && steering.entry_count == 9);
            assert(sim.process_groups == 3 && steering.group_wide.live && steering.group_rest.live);
        }
        // The match table: made on first use; one group per mask, the mask
        // with more bits earlier; a value outside its mask is refused; an
        // address-only rule or the catch-all can send frames there.
        {
            uint8_t mask[64] = {}, value[64] = {}, wider[64] = {}, wide_value[64] = {};
            uint16_t a = 0, b = 0, c = 0, d = 0;
            const uint8_t nobody[6] = {};
            mask[6] = mask[7] = 0xff;
            value[6] = 0x08; // ethertype
            memcpy(wider, mask, 64);
            wider[16] = 0xff;
            wider[30] = wider[31] = 0xff; // and protocol, UDP destination port
            memcpy(wide_value, value, 64);
            wide_value[16] = 17;
            wide_value[30] = 0x12;
            wide_value[31] = 0x34;
            value[0] = 1;
            assert(!hca.ethernet_match_add(steering, mask, value, 0x77, a) && !a && !steering.match_table.live);
            value[0] = 0;
            sim.refuse_match_table = true;
            assert(!hca.ethernet_match_add(steering, mask, value, 0x77, a) && !hca.transport.quarantined);
            sim.refuse_match_table = false;
            assert(hca.ethernet_match_add(steering, mask, value, 0x77, a) && a && sim.match_table &&
                   sim.match_groups.size() == 1);
            assert(hca.ethernet_match_add(steering, wider, wide_value, 0x78, b) && b && b < a &&
                   sim.match_groups.size() == 2);
            value[7] = 0x06;
            assert(hca.ethernet_match_add(steering, mask, value, 0x79, c) && c == a + 1 &&
                   sim.match_groups.size() == 2);
            assert(sim.match_ftes.size() == 3 && sim.match_ftes.at(b - 1u).tirn == 0x78 &&
                   sim.match_ftes.at(b - 1u).value[31] == 0x34);
            // Frames get there through the processes' entries of the port's table.
            assert(!hca.ethernet_process_rule_add(steering, theirs, cx5::ethernet_ipv4_ethertype, Hca::to_match_table));
            assert(hca.ethernet_process_rule_add(steering, theirs, 0, Hca::to_match_table) &&
                   sim.fte_tables.at(32) == sim.match_table);
            assert(hca.ethernet_process_rule_add(steering, nobody, 0, Hca::to_match_table) &&
                   sim.fte_tables.at(48) == sim.match_table);
            assert(hca.ethernet_process_rule_remove(steering, theirs, 0) &&
                   hca.ethernet_process_rule_remove(steering, nobody, 0) && sim.fte_tables.empty());
            assert(hca.ethernet_match_remove(steering, a) && hca.ethernet_match_remove(steering, a) &&
                   hca.ethernet_match_remove(steering, 0) && hca.ethernet_match_remove(steering, 5000) &&
                   sim.match_ftes.size() == 2);
            assert(hca.ethernet_match_add(steering, mask, value, 0x7a, d) && d == a); // the freed place is used again
            // On to a flow table instead of a receive interface; never with a drop.
            {
                cx5::MatchAction jump;
                jump.to_table = true;
                uint16_t e = 0;
                value[7] = 0x11;
                assert(hca.ethernet_match_add(steering, mask, value, 0x123, e, false, jump) && e &&
                       sim.match_ftes.at(e - 1u).to_table && sim.match_ftes.at(e - 1u).tirn == 0x123 &&
                       !sim.match_ftes.at(d - 1u).to_table);
                assert(hca.ethernet_match_remove(steering, e));
                jump.drop = true;
                assert(!hca.ethernet_match_add(steering, mask, value, 0x123, e, false, jump) && !e);
                value[7] = 0x06;
            }
            assert(hca.ethernet_match_remove(steering, b) && hca.ethernet_match_remove(steering, c) &&
                   hca.ethernet_match_remove(steering, d));
            assert(sim.match_ftes.empty());
            // A rule can also mark what it delivers, count it, or drop it.
            {
                uint16_t g = 0, h = 0, k = 0;
                cx5::MatchAction act;
                act.tagged = true;
                act.tag = 0xabcdef;
                act.counted = true;
                act.counter = 0x1234;
                assert(hca.ethernet_match_add(steering, mask, value, 0x7b, g, false, act) && g);
                {
                    const auto &fte = sim.match_ftes.at(g - 1u);
                    assert(fte.action == 12 && fte.tirn == 0x7b && fte.tag == 0xabcdef && fte.counted &&
                           fte.counter == 0x1234);
                }
                cx5::MatchAction drop;
                drop.drop = true;
                drop.counted = true;
                drop.counter = 0x77;
                value[7] = 0x11;
                assert(hca.ethernet_match_add(steering, mask, value, 0xffffffff, h, false, drop) && h);
                {
                    const auto &fte = sim.match_ftes.at(h - 1u);
                    assert(fte.action == 10 && !fte.tirn && !fte.tag && fte.counter == 0x77);
                }
                cx5::MatchAction plain_drop;
                plain_drop.drop = true;
                value[7] = 0x2f;
                assert(hca.ethernet_match_add(steering, mask, value, 0, k, false, plain_drop) && k);
                assert(sim.match_ftes.at(k - 1u).action == 2 && !sim.match_ftes.at(k - 1u).counted);
                cx5::MatchAction wide;
                wide.tagged = true;
                wide.tag = 0x1000000;
                uint16_t none = 9;
                value[7] = 0x3a;
                assert(!hca.ethernet_match_add(steering, mask, value, 0x7c, none, false, wide) && !none);
                value[7] = 0x06;
                assert(hca.ethernet_match_remove(steering, g) && hca.ethernet_match_remove(steering, h) &&
                       hca.ethernet_match_remove(steering, k));
                assert(sim.match_ftes.empty());
            }
            // Whatever the order they come in, the mask with more bits is
            // met first: the six masks a DPDK port in promiscuous mode
            // asks for, in its order, then as many again in the reverse order.
            for (int pass = 0; pass < 2; ++pass) {
                const unsigned counts[6] = {12, 4, 0, 60, 52, 48};
                uint16_t at[6] = {};
                for (int n = 0; n < 6; ++n) {
                    const int k = pass ? 5 - n : n;
                    uint8_t m[64] = {}, v[64] = {};
                    for (unsigned bit = 0; bit < counts[k]; ++bit)
                        m[(pass ? 20 : 8) + bit / 8] |= uint8_t(0x80u >> (bit % 8));
                    assert(hca.ethernet_match_add(steering, m, v, 0x80 + unsigned(k), at[k]) && at[k]);
                }
                for (int i = 0; i < 6; ++i)
                    for (int j = 0; j < 6; ++j)
                        if (counts[i] > counts[j]) assert(at[i] < at[j]);
                for (int k = 0; k < 6; ++k)
                    assert(hca.ethernet_match_remove(steering, at[k]));
                assert(sim.match_ftes.empty());
            }
            // Rules ahead of the port's own, as on Linux: the port's table
            // is two levels down and the first by name; a table between
            // takes the rules, sends the rest on to the port's table and is
            // the first one while it holds a rule. The port's own rules are
            // not touched, and a refusal leaves the port's table first.
            {
                const uint32_t before = hca.transport.resources;
                const size_t port_rules = sim.ftes.size();
                uint16_t e = 0, f = 0;
                assert(steering.table_level == 3 && sim.port_level == 3 && sim.root_table == sim.port_table &&
                       hca.root_named);
                sim.refuse_ahead_table = true;
                assert(!hca.ethernet_match_add(steering, wider, wide_value, 0x90, e, true) && !e && !steering.ahead &&
                       !sim.ahead_table && hca.transport.resources == before && !hca.transport.quarantined &&
                       sim.root_table == sim.port_table);
                sim.refuse_ahead_table = false;
                sim.refuse_root = true;
                assert(!hca.ethernet_match_add(steering, wider, wide_value, 0x90, e, true) && !e && !steering.ahead &&
                       sim.root_table == sim.port_table && sim.ahead_ftes.empty() && !hca.transport.quarantined);
                sim.refuse_root = false;
                assert(hca.ethernet_match_add(steering, wider, wide_value, 0x90, e, true) &&
                       (e & cx5::ethernet_match_ahead) && steering.ahead && sim.ahead_table && sim.ahead_miss &&
                       sim.root_table == sim.ahead_table && sim.ahead_ftes.size() == 1);
                assert(sim.ftes.size() == port_rules && sim.match_ftes.empty());
                assert(hca.ethernet_match_add(steering, mask, value, 0x91, f, true) &&
                       (f & cx5::ethernet_match_ahead) && f > e && sim.ahead_groups.size() == 2 &&
                       steering.ahead_rules == 2);
                assert(!hca.ethernet_claim(steering) && !steering.claimed &&
                       sim.root_table == sim.ahead_table); // not both
                assert(hca.ethernet_match_remove(steering, e) && steering.ahead && sim.root_table == sim.ahead_table);
                assert(hca.ethernet_match_remove(steering, f) && !steering.ahead && sim.root_table == sim.port_table &&
                       sim.ahead_ftes.empty());
                assert(hca.ethernet_match_remove(steering, f) && sim.root_table == sim.port_table); // nothing to do
                assert(hca.ethernet_match_add(steering, mask, value, 0x91, f, true) &&
                       sim.root_table == sim.ahead_table); // the table is used again
                assert(hca.ethernet_match_remove(steering, f) && sim.root_table == sim.port_table &&
                       sim.ftes.size() == port_rules);
            }
            // An aggregate with CREATE_VPORT_LAG has the demux table first,
            // and the port's first table is its next: named so when the
            // table ahead takes the first place and when it gives it back.
            // Without the demux table there is no CREATE_VPORT_LAG either.
            {
                uint16_t e = 0;
                const unsigned roots = sim.root_calls;
                assert(hca.receive_root_id == sim.port_table);
                sim.refuse_lag_demux = true;
                assert(hca.lag_create(1, 2) && sim.lag_active && !sim.lag_vport && !hca.lag_vport && !sim.lag_demux &&
                       !hca.lag_demux.live && hca.lag_demux_status == 3 && hca.lag_demux_syndrome == 0xde &&
                       sim.root_table == sim.port_table);
                assert(hca.lag_destroy() && !sim.lag_active);
                sim.refuse_lag_demux = false;
                sim.refuse_lag_demux_root = true;
                assert(hca.lag_create(1, 2) && !sim.lag_vport && !sim.lag_demux && !hca.lag_demux.live &&
                       hca.lag_demux_status == 3);
                assert(hca.lag_destroy());
                sim.refuse_lag_demux_root = false;
                assert(hca.lag_create(1, 2) && sim.lag_vport && hca.lag_vport && sim.lag_demux && hca.lag_demux.live &&
                       sim.lag_demux_first && sim.lag_demux_next == sim.port_table && !hca.lag_demux_status);
                // Rules ahead under the aggregate: their table is first itself, so
                // that both ports' frames meet it, and what it leaves goes to
                // the demux table, whose next stays the port's own.
                assert(hca.ethernet_match_add(steering, wider, wide_value, 0x90, e, true) && steering.ahead &&
                       !steering.ahead_under && sim.root_table == sim.ahead_table && !sim.lag_demux_first &&
                       sim.ahead_miss_to == sim.lag_demux && sim.lag_demux_next == sim.port_table &&
                       !sim.lag_demux_modifies && hca.receive_root_id == sim.port_table && sim.ahead_over_roots == 1);
                assert(hca.ethernet_match_remove(steering, e) && !steering.ahead &&
                       sim.lag_demux_next == sim.port_table && sim.lag_demux_first && sim.root_table == sim.port_table);
                // The aggregate ends with the table ahead idle: its entry onward
                // is to the port's table before the demux table goes.
                assert(hca.lag_destroy() && !sim.lag_active && !sim.lag_vport && !sim.lag_demux &&
                       !sim.lag_demux_first && !hca.lag_demux.live && sim.root_table == sim.port_table &&
                       hca.receive_root_id == sim.port_table && sim.ahead_miss_to == sim.port_table);
                // An aggregate comes and goes while rules ahead are in use: the
                // table ahead stays first throughout and only its entry onward moves.
                assert(hca.ethernet_match_add(steering, wider, wide_value, 0x90, e, true) &&
                       sim.root_table == sim.ahead_table && sim.ahead_miss_to == sim.port_table);
                {
                    const unsigned moved = sim.ahead_miss_moved;
                    assert(hca.lag_create(1, 2) && sim.lag_demux && !sim.lag_demux_first &&
                           sim.root_table == sim.ahead_table && sim.ahead_miss_to == sim.lag_demux &&
                           sim.lag_demux_next == sim.port_table && sim.ahead_miss_moved == moved + 1);
                    assert(hca.lag_destroy() && !sim.lag_demux && sim.root_table == sim.ahead_table &&
                           sim.ahead_miss_to == sim.port_table && sim.ahead_miss_moved == moved + 2 &&
                           hca.lag_root_again == 1);
                }
                assert(hca.ethernet_match_remove(steering, e) && !steering.ahead && sim.root_table == sim.port_table);
                // The whole port under an aggregate: the claim's table is first
                // itself, for both ports' frames, and its entry 0 leaves the
                // aggregate's own frames to the demux table and so the system.
                assert(hca.lag_create(1, 2) && sim.lag_demux_first);
                assert(hca.ethernet_claim(steering) && steering.claimed && steering.claim_over &&
                       sim.root_table == sim.claim_table && !sim.lag_demux_first && sim.claim_lacp && sim.claim_entry &&
                       sim.lag_demux_next == sim.port_table && hca.receive_root_id == sim.port_table);
                assert(hca.ethernet_release(steering) && !steering.claimed && !sim.claim_table && !sim.claim_lacp &&
                       !sim.claim_lacp_group && sim.lag_demux_first && sim.root_table == sim.port_table);
                assert(hca.lag_destroy() && !sim.lag_demux && sim.root_table == sim.port_table);
                // An aggregate comes and goes under a claim: the claim stays
                // first and only the entry for the aggregate's frames does.
                assert(hca.ethernet_claim(steering) && sim.root_table == sim.claim_table && !sim.claim_lacp &&
                       !sim.claim_lacp_group);
                {
                    const unsigned sets = sim.claim_lacp_sets;
                    assert(hca.lag_create(1, 2) && sim.lag_demux && !sim.lag_demux_first &&
                           sim.root_table == sim.claim_table && sim.claim_lacp && sim.claim_lacp_sets == sets + 1 &&
                           sim.lag_demux_next == sim.port_table);
                    assert(hca.lag_destroy() && !sim.lag_demux && !sim.claim_lacp &&
                           sim.root_table == sim.claim_table && hca.lag_root_again == 1);
                }
                assert(hca.ethernet_release(steering) && !sim.claim_table && !sim.claim_lacp_group &&
                       sim.root_table == sim.port_table);
                // A claimant that takes the aggregate's frames as well: no entry for them.
                steering.claim_lacp_user = true;
                sim.claim_no_lacp = true;
                assert(hca.lag_create(1, 2) && hca.ethernet_claim(steering) && sim.root_table == sim.claim_table &&
                       !sim.claim_lacp && !sim.claim_lacp_group && sim.lag_demux);
                assert(hca.ethernet_release(steering) && hca.lag_destroy() && sim.root_table == sim.port_table);
                steering.claim_lacp_user = false;
                sim.claim_no_lacp = false;
                sim.root_calls = roots;
                sim.lag_commands.clear();
            }
            // The whole port: a one-entry table to the match table becomes
            // the first one, and the port's own table is the first again
            // before the other goes. A refusal leaves nothing behind.
            {
                const uint32_t before = hca.transport.resources;
                const size_t port_rules = sim.ftes.size();
                const unsigned roots = sim.root_calls;
                sim.refuse_root = true;
                assert(!hca.ethernet_claim(steering) && !steering.claimed && !sim.claim_table && !sim.claim_entry &&
                       hca.transport.resources == before && !hca.transport.quarantined);
                sim.refuse_root = false;
                assert(hca.ethernet_claim(steering) && steering.claimed && sim.claim_table &&
                       sim.root_table == sim.claim_table && hca.root_named);
                assert(hca.ethernet_claim(steering) && sim.root_calls == roots + 1); // already
                assert(sim.ftes.size() == port_rules);                               // the port's rules untouched
                assert(hca.ethernet_release(steering) && !steering.claimed && !sim.claim_table && !sim.claim_group &&
                       sim.root_table == sim.port_table && sim.root_calls == roots + 2 &&
                       hca.transport.resources == before);
                assert(hca.ethernet_release(steering) && sim.root_calls == roots + 2); // nothing to do
                // Where the device will have no second table there, the
                // match table itself is the first one.
                sim.refuse_claim_table = true;
                assert(hca.ethernet_claim(steering) && steering.claimed && steering.claim_way == 2 &&
                       !sim.claim_table && sim.root_table == sim.match_table && hca.transport.resources == before &&
                       !hca.transport.quarantined);
                assert(hca.ethernet_release(steering) && !steering.claimed && sim.root_table == sim.port_table);
                sim.refuse_claim_table = false;
                // Claimed again and left so: the teardown must release first.
                assert(hca.ethernet_claim(steering) && sim.root_table == sim.claim_table && steering.claim_way == 1);
                // And while a process holds the whole port, no rule goes ahead of the port's.
                uint16_t none = 0;
                assert(!hca.ethernet_match_add(steering, wider, wide_value, 0x92, none, true) && !none &&
                       !steering.ahead && sim.root_table == sim.claim_table);
            }
            // One rule and one way in are left for the table's teardown to remove.
            assert(hca.ethernet_match_add(steering, mask, value, 0x7a, d) &&
                   hca.ethernet_process_rule_add(steering, nobody, 0, Hca::to_match_table));
        }
        assert(hca.ethernet_process_rule_add(steering, theirs, cx5::ethernet_ipv4_ethertype, 0x77) &&
               steering.entry_count == 10);
        assert(has(theirs, cx5::ethernet_ipv4_ethertype));
        bool forwarded = false;
        for (const auto &entry : sim.ftes)
            if (entry.second.tirn == 0x77) forwarded = true;
        assert(forwarded);
        assert(!hca.ethernet_process_rule_add(steering, theirs, cx5::ethernet_ipv4_ethertype, 0x78)); // taken
        // The stack leaving the same group does not take the process's rule.
        assert(hca.ethernet_multicast_remove(steering, theirs) && steering.entry_count == 10);
        assert(hca.ethernet_process_rule_remove(steering, theirs, cx5::ethernet_ipv4_ethertype) &&
               steering.entry_count == 9);
        assert(!has(theirs, cx5::ethernet_ipv4_ethertype));
        // Gone already is gone; and the port's own rules are not a process's to remove.
        assert(hca.ethernet_process_rule_remove(steering, theirs, cx5::ethernet_ipv4_ethertype) &&
               steering.entry_count == 9);
        assert(hca.ethernet_process_rule_remove(steering, hca.mac, cx5::ethernet_ipv4_ethertype) &&
               steering.entry_count == 9 && has(hca.mac, cx5::ethernet_ipv4_ethertype));
        // A rule left in place goes with the table.
        assert(hca.ethernet_process_rule_add(steering, theirs, cx5::ethernet_ipv4_ethertype, 0x77) &&
               steering.entry_count == 10);
        assert(hca.ethernet_process_rule_remove(steering, theirs, cx5::ethernet_ipv4_ethertype));
    }
    assert(!has(group, cx5::ethernet_ipv6_ethertype));
    assert(hca.ethernet_multicast_remove(steering, group)); // leave is idempotent
    // Mandatory groups are preserved even when the stack leaves them.
    assert(hca.ethernet_multicast_remove(steering, all_nodes) && steering.entry_count == 9);
    assert(has(all_nodes, cx5::ethernet_ipv6_ethertype));

    assert(hca.ethernet_ip_start(queues, 9000) && queues.rx_live && queues.tx[0].live);
    assert(queues.mode == Hca::EthernetQueues::Mode::ip);
    assert(queues.rx[0].producer == 16 && queues.rx[0].consumer == 0);
    // One ip generation per created queue pair: a second start over the same
    // SQ/CQ is refused rather than resetting counters under stale CQEs.
    assert(!hca.ethernet_ip_start(queues, 9000));

    // Ordinary transmit: the complete L2 frame is copied into the 16 KiB
    // buffer, the first 14 bytes are inlined and the rest is one data segment.
    WireSource source;
    source.length = 60;
    build_ip_frame(source.bytes, 60, broadcast, hca.mac, cx5::ethernet_ipv4_ethertype);
    uint16_t bytes = 0;
    assert(hca.ethernet_ip_tx_enqueue(queues, source.source(), bytes) == Hca::EthernetTxResult::ok && bytes == 60 &&
           queues.tx[0].ring.count() == 1);
    assert(hca.ethernet_ip_tx_service(queues));
    assert(queues.tx[0].sent == 1 && queues.tx[0].completed == 0 && !queues.tx[0].ring.count());
    {
        const auto *wqe = queues.tx[0].sq_page.cpu;
        assert(wqe[30] == source.bytes[0] && wqe[31] == source.bytes[1]);
        assert(!memcmp(wqe + 32, source.bytes + 2, 12));
        assert(cx5::read_be32(wqe + 48) == 60 - cx5::ethernet_l2_header_bytes);
        assert(cx5::read_be32(wqe + 52) == queues.tx[0].key);
        assert(cx5::read_be64(wqe + 56) == queues.tx[0].pool.dma + cx5::ethernet_l2_header_bytes);
        assert(!memcmp(queues.tx[0].pool.cpu, source.bytes, 60));
        assert(cx5::read_be32(queues.tx[0].sq_page.cpu + Hca::TxQueue::sq_bytes + cx5::ethernet_send_doorbell_offset) ==
               1);
    }
    // Saturation is ENOBUFS, not unbounded growth, while one frame is
    // outstanding.
    for (uint32_t index = 0; index < cx5::ethernet_tx_queue_slots; ++index) {
        source.bytes[59] = uint8_t(index);
        assert(hca.ethernet_ip_tx_enqueue(queues, source.source(), bytes) == Hca::EthernetTxResult::ok);
    }
    assert(hca.ethernet_ip_tx_enqueue(queues, source.source(), bytes) == Hca::EthernetTxResult::full && !bytes);
    assert(queues.tx[0].ring.count() == cx5::ethernet_tx_queue_slots);
    // Completion-driven pump with a pipeline: one completion frees a slot and
    // the pump fills up to tx_slots, so the first completion posts eight.
    const uint32_t slots = Hca::EthernetQueues::tx_slots;
    ethernet_completion(queues.tx[0].cq, queues.tx[0].consumer, 0, tx_wqe_counter(queues),
                        uint8_t(cx5::ethernet_cqe_req), Hca::TxQueue::cq_log);
    assert(hca.ethernet_ip_tx_service(queues));
    assert(queues.tx[0].completed == 1 && queues.tx[0].sent == 1 + slots && queues.tx[0].done_packets == 1 &&
           queues.tx[0].done_bytes == 60);
    // Steady state: one completion frees one slot, which is refilled from the
    // FIFO until the FIFO drains; then completions retire the rest.
    for (unsigned guard = 0; guard < 128 && queues.tx[0].completed < queues.tx[0].sent; ++guard) {
        ethernet_completion(queues.tx[0].cq, queues.tx[0].consumer, 0, tx_wqe_counter(queues),
                            uint8_t(cx5::ethernet_cqe_req), Hca::TxQueue::cq_log);
        assert(hca.ethernet_ip_tx_service(queues));
    }
    const uint32_t total = 1 + cx5::ethernet_tx_queue_slots;
    assert(queues.tx[0].sent == total && queues.tx[0].completed == total && !queues.tx[0].ring.count() &&
           !queues.tx[0].errors);
    assert(queues.tx[0].done_packets == total && queues.tx[0].done_bytes == total * 60);
    // An error completion is a fault: it never retires the frame, never
    // confirms bytes and stops posting; the queue pair must be recreated.
    source.bytes[59] = 0xee;
    assert(hca.ethernet_ip_tx_enqueue(queues, source.source(), bytes) == Hca::EthernetTxResult::ok);
    assert(hca.ethernet_ip_tx_service(queues) && queues.tx[0].sent == total + 1);
    ethernet_completion(queues.tx[0].cq, queues.tx[0].consumer, 0, tx_wqe_counter(queues), uint8_t(13),
                        Hca::TxQueue::cq_log);
    assert(!hca.ethernet_ip_tx_service(queues));
    assert(!queues.tx[0].live && queues.tx[0].fault && queues.tx[0].errors == 1 && queues.tx[0].completed == total &&
           queues.tx[0].done_packets == total);
    assert(hca.ethernet_ip_tx_enqueue(queues, source.source(), bytes) == Hca::EthernetTxResult::unavailable);

    // Restart the engine cleanly after the injected SQ fault.
    assert(hca.ethernet_ip_stop(queues) && queues.mode == Hca::EthernetQueues::Mode::off);
    assert(hca.ethernet_unsteer(steering) && !steering.live);
    assert(hca.ethernet_destroy(queues) && !queues.live);
    assert(sim.objects.size() == objects && sim.buffers == buffers && !hca.ethernet_pools_kept());
    // Asked to, the pools of stopped queues are kept and the next queues
    // take them instead of allocating; what is left once queues run is
    // released, and so is everything at a trim.
    {
        hca.ethernet_pool_keep = true;
        const uint32_t reused = hca.ethernet_pool_reused;
        assert(hca.ethernet_create(queues) && hca.ethernet_ip_start(queues, 9000));
        assert(hca.ethernet_pool_reused == reused && !hca.ethernet_pools_kept());
        const size_t running = sim.buffers;
        assert(hca.ethernet_ip_stop(queues) && hca.ethernet_destroy(queues) && !queues.live);
        const uint64_t kept = hca.ethernet_pools_kept();
        assert(kept > 0 && sim.buffers > buffers && sim.buffers < running);
        const size_t kept_buffers = sim.buffers - buffers;
        assert(hca.ethernet_create(queues) && hca.ethernet_ip_start(queues, 1500));
        assert(hca.ethernet_pool_reused == reused + kept_buffers && !hca.ethernet_pools_kept());
        assert(sim.buffers == running);
        assert(hca.ethernet_ip_stop(queues) && hca.ethernet_destroy(queues));
        assert(hca.ethernet_pools_kept() == kept);
        hca.ethernet_pools_trim();
        assert(!hca.ethernet_pools_kept() && sim.objects.size() == objects && sim.buffers == buffers);
        hca.ethernet_pool_keep = false;
    }
    // Start again for the receive checks (a fresh generation).
    assert(hca.ethernet_create(queues) && hca.ethernet_steer(steering, queues, cx5::EthernetSteeringScope::ipv6));
    assert(hca.ethernet_ip_start(queues, 9000));
    // Frame-length classification: a runt below the L2 header and anything
    // above the jumbo maximum are EMSGSIZE.
    WireSource invalid;
    invalid.length = 13;
    assert(hca.ethernet_ip_tx_enqueue(queues, invalid.source(), bytes) == Hca::EthernetTxResult::invalid);
    invalid.length = 9015;
    assert(hca.ethernet_ip_tx_enqueue(queues, invalid.source(), bytes) == Hca::EthernetTxResult::invalid);
    invalid.length = 16385;
    assert(hca.ethernet_ip_tx_enqueue(queues, invalid.source(), bytes) == Hca::EthernetTxResult::invalid);
    Hca::EthernetQueues offline;
    assert(hca.ethernet_ip_tx_enqueue(offline, source.source(), bytes) == Hca::EthernetTxResult::unavailable);

    uint8_t received[cx5::ethernet_frame_limit]{};
    auto inject = [&](const uint8_t *wire, uint16_t length, uint8_t opcode = 2) {
        const uint32_t slot = queues.rx[0].harvest % 32;
        uint8_t *destination = queues.rx[0].pool.cpu + uint64_t(slot) * 65536;
        if (length) memcpy(destination, wire, length);
        ethernet_completion(queues.rx[0].cq, queues.rx[0].consumer, length, uint16_t(queues.rx[0].harvest), opcode);
        return hca.ethernet_ip_rx_poll(queues);
    };
    uint8_t frame[9014]{};
    build_ip_frame(frame, 60, hca.mac, broadcast, cx5::ethernet_arp_ethertype);
    assert(inject(frame, 60) && queues.rx[0].accepted == 1 && queues.rx[0].queued == 1);
    assert(queues.rx_ring.count() == 1);
    assert(!hca.ethernet_ip_rx_take(queues, received, 59, bytes));
    assert(hca.ethernet_ip_rx_take(queues, received, sizeof received, bytes) && bytes == 60 &&
           !memcmp(received, frame, 60));
    // Broadcast and solicited-node multicast are admitted; an unrelated
    // unicast, a runt and a zero-length completion are malformed but consumed
    // (they still replenish their buffer).
    build_ip_frame(frame, 60, broadcast, broadcast, cx5::ethernet_arp_ethertype);
    assert(inject(frame, 60) && queues.rx[0].accepted == 2);
    build_ip_frame(frame, 60, solicited, hca.mac, cx5::ethernet_arp_ethertype);
    assert(inject(frame, 60) && queues.rx[0].accepted == 3);
    const uint8_t other[6] = {0x02, 0, 0, 0, 0, 0x99};
    build_ip_frame(frame, 60, other, broadcast, cx5::ethernet_ipv4_ethertype);
    assert(inject(frame, 60) && queues.rx[0].malformed == 1);
    build_ip_frame(frame, 59, hca.mac, broadcast, cx5::ethernet_arp_ethertype);
    assert(inject(frame, 59) && queues.rx[0].malformed == 2);
    assert(inject(frame, 0) && queues.rx[0].malformed == 3);
    // Jumbo: 9014 bytes is the maximum accepted frame for a 9000-byte MTU.
    build_ip_frame(frame, 9014, hca.mac, broadcast, cx5::ethernet_ipv6_ethertype);
    assert(inject(frame, 9014) && queues.rx[0].accepted == 4);
    assert(hca.ethernet_ip_rx_take(queues, received, sizeof received, bytes) && bytes == 60);
    assert(hca.ethernet_ip_rx_take(queues, received, sizeof received, bytes) && bytes == 60);
    assert(hca.ethernet_ip_rx_take(queues, received, sizeof received, bytes) && bytes == 9014 &&
           !memcmp(received, frame, 9014));
    assert(!hca.ethernet_ip_rx_take(queues, received, sizeof received, bytes));
    // Queue the full 64-slot ring. The next admitted frame is NOT consumed:
    // the poll pass is bounded by the ring's free space and only reports
    // that work remains, so nothing drops and nothing is replenished until
    // a take frees a slot; then the pending completion is consumed and
    // delivered in order.
    for (uint32_t index = 0; index < cx5::ethernet_rx_ready_slots; ++index) {
        build_ip_frame(frame, 60, hca.mac, broadcast, cx5::ethernet_arp_ethertype);
        frame[59] = uint8_t(index);
        assert(inject(frame, 60));
    }
    assert(queues.rx_ring.count() == cx5::ethernet_rx_ready_slots);
    const uint32_t pending_consumer = queues.rx[0].consumer, pending_producer = queues.rx[0].producer;
    build_ip_frame(frame, 60, hca.mac, broadcast, cx5::ethernet_arp_ethertype);
    frame[59] = 0xee;
    assert(inject(frame, 60)); // reports: work remains
    assert(queues.rx[0].consumer == pending_consumer && queues.rx[0].producer == pending_producer &&
           queues.rx[0].dropped == 0 && queues.rx_ring.count() == cx5::ethernet_rx_ready_slots);
    // One take frees one slot; the next poll consumes exactly the pending
    // completion (budget is the free space) and the ring is full again.
    assert(hca.ethernet_ip_rx_take(queues, received, sizeof received, bytes));
    assert(bytes == 60 && received[59] == 0);
    assert(hca.ethernet_ip_rx_poll(queues) && queues.rx[0].consumer == pending_consumer + 1 &&
           queues.rx[0].producer == pending_producer + 1 && queues.rx[0].producer - queues.rx[0].harvest == 16 &&
           queues.rx[0].dropped == 0 && queues.rx_ring.count() == cx5::ethernet_rx_ready_slots);
    for (uint32_t index = 1; index < cx5::ethernet_rx_ready_slots; ++index) {
        assert(hca.ethernet_ip_rx_take(queues, received, sizeof received, bytes));
        assert(bytes == 60 && received[59] == uint8_t(index));
    }
    assert(hca.ethernet_ip_rx_take(queues, received, sizeof received, bytes) && bytes == 60 &&
           received[59] == 0xee); // pending frame, in order
    assert(!hca.ethernet_ip_rx_take(queues, received, sizeof received, bytes));
    assert(queues.rx[0].accepted == 4 + cx5::ethernet_rx_ready_slots + 1 &&
           queues.rx[0].queued == 4 + cx5::ethernet_rx_ready_slots + 1 && queues.rx[0].dropped == 0 &&
           queues.rx[0].malformed == 3);

    // One ip generation per created queue pair: after a stop the same queues
    // cannot be started again (stale CQEs); only a fresh create can.
    assert(hca.ethernet_ip_stop(queues) && queues.mode == Hca::EthernetQueues::Mode::off);
    assert(!hca.ethernet_ip_start(queues, 9000));
    assert(hca.ethernet_unsteer(steering) && !steering.live && sim.ftes.empty());
    assert(hca.ethernet_destroy(queues) && !queues.live);
    assert(sim.objects.size() == objects && sim.buffers == buffers);

    // The port MTU bounds ordinary transmit even below the 9014-byte storage.
    assert(hca.ethernet_create(queues));
    assert(hca.ethernet_ip_start(queues, 1500));
    WireSource mtu;
    mtu.length = 1514;
    build_ip_frame(mtu.bytes, 1514, hca.mac, broadcast, cx5::ethernet_ipv4_ethertype);
    assert(hca.ethernet_ip_tx_enqueue(queues, mtu.source(), bytes) == Hca::EthernetTxResult::ok);
    assert(hca.ethernet_ip_tx_service(queues));
    ethernet_completion(queues.tx[0].cq, queues.tx[0].consumer, 0, tx_wqe_counter(queues),
                        uint8_t(cx5::ethernet_cqe_req), Hca::TxQueue::cq_log);
    assert(hca.ethernet_ip_tx_service(queues) && queues.tx[0].done_packets == 1);
    mtu.length = 1515;
    build_ip_frame(mtu.bytes, 1515, hca.mac, broadcast, cx5::ethernet_ipv4_ethertype);
    assert(hca.ethernet_ip_tx_enqueue(queues, mtu.source(), bytes) == Hca::EthernetTxResult::invalid);
    assert(hca.ethernet_ip_stop(queues));
    assert(hca.ethernet_destroy(queues) && sim.buffers == buffers);

    // A failed TX allocation after the receive pool was armed must be unwound
    // by queue destruction, which resets the RQ before releasing the MKey.
    assert(hca.ethernet_create(queues));
    sim.fail_buffer_allocate_bytes = Hca::EthernetQueues::tx_slots * Hca::EthernetQueues::tx_stride;
    // The receive pools are that size too at this MTU: let them through.
    sim.fail_buffer_allocate_after = queues.rx_count;
    assert(!hca.ethernet_ip_start(queues, 9000));
    sim.fail_buffer_allocate_bytes = 0;
    assert(!sim.fail_buffer_allocate_after);
    sim.fail_buffer_allocate_after = 0;
    assert(queues.mode == Hca::EthernetQueues::Mode::off && queues.rx[0].mr.live);
    assert(hca.ethernet_destroy(queues) && sim.buffers == buffers);

    // A timed-out SQ destroy leaves the MKeys and pools under a live queue:
    // nothing may be released, and the device is quarantined.
    assert(hca.ethernet_create(queues) && hca.ethernet_steer(steering, queues, cx5::EthernetSteeringScope::ipv6));
    assert(hca.ethernet_ip_start(queues, 9000));
    assert(hca.ethernet_ip_stop(queues));
    assert(hca.ethernet_unsteer(steering));
    sim.fail_opcode = 0x906;
    sim.timeout = true;
    const size_t retained = sim.buffers;
    assert(!hca.ethernet_destroy(queues) && hca.transport.quarantined);
    assert(sim.buffers == retained && retained > buffers);
    sim.fail_opcode = 0;
    sim.timeout = false;
    sim.removed = true;
    assert(hca.ethernet_destroy(queues) && !queues.live);
    assert(hca.stop() && !sim.buffers);
    puts("PASS G4a data path: stage-scoped steering, confirmed completion stats, 64-slot receive, drops, MTU, "
         "generation guard and unwind");
}

// ---- transmit-side scaling ----

// Builders that give ethernet_flow_hash a complete 5-tuple, so a test can
// pick flows by the queue their hash selects. The declared lengths cover the
// frame exactly, which the hash's truncation checks require.
void tss_tcp4(uint8_t *wire, uint16_t bytes, const uint8_t peer[6], const uint8_t mac[6], const uint8_t s[4],
              const uint8_t d[4], uint16_t sport, uint16_t dport, uint16_t frag = 0) {
    build_ip_frame(wire, bytes, peer, mac, cx5::ethernet_ipv4_ethertype);
    uint8_t *ip = wire + 14;
    ip[0] = 0x45;
    ip[2] = uint8_t((bytes - 14) >> 8);
    ip[3] = uint8_t(bytes - 14);
    ip[6] = uint8_t(frag >> 8);
    ip[7] = uint8_t(frag);
    ip[8] = 64;
    ip[9] = 6;
    memcpy(ip + 12, s, 4);
    memcpy(ip + 16, d, 4);
    ip[20] = uint8_t(sport >> 8);
    ip[21] = uint8_t(sport);
    ip[22] = uint8_t(dport >> 8);
    ip[23] = uint8_t(dport);
    ip[33] = 0x10; // ACK
}

// One pass through the driver's ip transmit loop for whichever queue
// ethernet_ip_tx_ready picks: stage the head into that queue's DMA slot,
// post and retire. The picked queue is reported so the test can assert the
// scheduler's choice without consuming the pick twice.
bool tss_tx_pass(Hca &hca, Hca::EthernetQueues &q, unsigned *picked = nullptr) {
    uint16_t n = 0;
    const uint8_t *frame = hca.ethernet_ip_tx_ready(q, n);
    if (!frame) return false;
    if (picked) *picked = q.tx_active;
    memcpy(hca.ethernet_ip_tx_buffer(q), frame, n);
    if (!hca.ethernet_ip_tx_post(q, n)) return false;
    hca.ethernet_ip_tx_retire(q);
    return true;
}

void ethernet_tss_send_scaling() {
    reset();
    Hca hca;
    hca.user_queues_requested = true; // 16 KiB pages: the second UAR page
    assert(hca.attach_and_start(nullptr, nullptr));
    assert(hca.configure_ethernet_mtu(9000));
    constexpr unsigned slots = Hca::EthernetQueues::tx_slots;
    Hca::EthernetQueues q;
    assert(hca.ethernet_create(q, 0xff, 0xff, false, true) && q.live && q.tss);
    // Only the scaled queue names the second doorbell page, and its CQ
    // context carries that page while queue 0 keeps the shared one.
    assert(q.tx[1].uar2 && !q.tx[0].uar2);
    assert(sim.cq_uar[q.tx[1].cq.object.id] == sim.cq_uar[q.rx[1].cq.object.id] &&
           sim.cq_uar[q.tx[0].cq.object.id] == sim.cq_uar[q.rx[0].cq.object.id]);
    assert(sim.cq_uar[q.tx[1].cq.object.id] == sim.cq_uar[q.tx[0].cq.object.id] + 1);
    assert(hca.ethernet_ip_start(q, 9000));
    assert(q.tx[0].live && q.tx[1].live && q.tx[0].pool.cpu && q.tx[1].pool.cpu);
    assert(hca.ethernet_ip_tx_credit(q) == slots);

    const uint8_t peer[6] = {0x02, 0, 0, 0, 0, 0x99};
    const uint8_t a4[4] = {10, 0, 0, 1}, b4[4] = {10, 0, 0, 2};
    uint8_t wire[60];
    uint16_t q0port = 0, q1port = 0;
    for (uint16_t p = 40000; p < 42000; ++p) { // flows, one per queue
        tss_tcp4(wire, 60, peer, hca.mac, a4, b4, p, 443);
        const uint32_t h = cx5::ethernet_flow_hash(wire, 60, 60);
        if (!h) continue;
        if (h % 2 == 0 && !q0port) q0port = p;
        if (h % 2 == 1 && !q1port) q1port = p;
        if (q0port && q1port) break;
    }
    assert(q0port && q1port);

    auto stage = [&](unsigned queue, const uint8_t *frame) {
        WireSource src;
        memcpy(src.bytes, frame, 60);
        src.length = 60;
        uint16_t n = 0;
        assert(q.tx[queue].ring.push(src.source(), n) == cx5::EthernetTxQueue::Result::ok && n == 60);
    };
    auto complete = [](Hca::TxQueue &t, uint32_t index) {
        ethernet_completion(t.cq, t.consumer + index, 60,
                            t.posted_start[(t.posted_tail + index) & Hca::TxQueue::posted_mask], cx5::ethernet_cqe_req,
                            Hca::TxQueue::cq_log);
    };

    // ready() scans round-robin from tx_rr: with both rings full it serves
    // queue 0 then queue 1, so a busy queue 0 cannot starve queue 1. The
    // doorbells land on separate pages: queue 0 through the shared Ethernet
    // window, the scaled queue through the second one.
    tss_tcp4(wire, 60, peer, hca.mac, a4, b4, q0port, 443);
    stage(0, wire);
    tss_tcp4(wire, 60, peer, hca.mac, a4, b4, q1port, 443);
    stage(1, wire);
    uint16_t n = 0;
    const unsigned page0 = sim.doorbells, page1 = sim.eth2_writes;
    unsigned picked = 9;
    assert(tss_tx_pass(hca, q, &picked) && picked == 0 && q.tx[0].sent == 1 && q.tx[0].posted_head == 1);
    assert(sim.doorbells == page0 + 1 && sim.eth2_writes == page1);
    assert(tss_tx_pass(hca, q, &picked) && picked == 1 && q.tx[1].sent == 1 && q.tx[1].posted_head == 1);
    assert(sim.eth2_writes == page1 + 1 && sim.doorbells == page0 + 1);
    assert(hca.ethernet_ip_tx_credit(q) == slots - 1); // tightest live queue

    // Completions are polled per queue: queue 1's CQ returning its frame
    // leaves queue 0's counters untouched, and vice versa.
    complete(q.tx[1], 0);
    assert(hca.ethernet_tx_poll(q));
    assert(q.tx[1].completed == 1 && q.tx[1].done_packets == 1 && q.tx[1].done_bytes == 60 && q.tx[0].completed == 0 &&
           q.tx[1].errors == 0);
    complete(q.tx[0], 0);
    assert(hca.ethernet_tx_poll(q));
    assert(q.tx[0].completed == 1 && q.tx[0].done_packets == 1);

    // A faulted queue refuses service: ready() skips it, its staged frame
    // stays on its own ring (no migration), and queue 0 keeps sending.
    q.tx[1].fault = true;
    tss_tcp4(wire, 60, peer, hca.mac, a4, b4, q1port, 443);
    stage(1, wire);
    assert(!hca.ethernet_ip_tx_ready(q, n));
    tss_tcp4(wire, 60, peer, hca.mac, a4, b4, q0port, 443);
    stage(0, wire);
    assert(tss_tx_pass(hca, q, &picked) && picked == 0 && q.tx[0].sent == 2);
    assert(q.tx[1].ring.count() == 1 && q.tx[1].sent == 1);
    q.tx[1].fault = false;
    assert(tss_tx_pass(hca, q) && q.tx[1].sent == 2); // the held frame drains

    // Ring capacity is also per queue: filling queue 0's window leaves queue 1
    // usable, and credit reports the tightest live queue.
    tss_tcp4(wire, 60, peer, hca.mac, a4, b4, q0port, 443);
    const unsigned sent_q0 = q.tx[0].sent + (slots - (q.tx[0].posted_head - q.tx[0].posted_tail));
    while (q.tx[0].posted_head - q.tx[0].posted_tail < slots) {
        stage(0, wire);
        assert(tss_tx_pass(hca, q, &picked) && picked == 0);
    }
    assert(q.tx[0].sent == sent_q0);
    assert(hca.ethernet_ip_tx_credit(q) == 0);
    tss_tcp4(wire, 60, peer, hca.mac, a4, b4, q1port, 443);
    stage(1, wire);
    assert(tss_tx_pass(hca, q, &picked) && picked == 1 && // full queue 0 skipped
           q.tx[1].sent == 3);

    // One poll drains both CQs; per-queue counters land per queue. Queue 0's
    // first completion already landed above, so its remaining window starts
    // at consumer 1; queue 1 holds consumers 1 and 2.
    for (uint32_t i = 0; i + 1 < sent_q0; ++i)
        complete(q.tx[0], i);
    complete(q.tx[1], 0);
    complete(q.tx[1], 1);
    assert(hca.ethernet_tx_poll(q));
    assert(q.tx[0].completed == sent_q0 && q.tx[0].done_packets == sent_q0 && q.tx[0].done_bytes == sent_q0 * 60ull &&
           q.tx[0].errors == 0);
    assert(q.tx[1].completed == 3 && q.tx[1].done_packets == 3 && q.tx[1].done_bytes == 180 && q.tx[1].errors == 0);
    assert(q.tx_done_packets() == sent_q0 + 3);
    assert(hca.ethernet_ip_tx_credit(q) == slots); // both windows free
    assert(hca.ethernet_ip_stop(q) && hca.ethernet_destroy(q) && !q.live);

    // With tss false only queue 0 exists and the scan never touches ring 1.
    Hca::EthernetQueues one;
    assert(hca.ethernet_create(one, 0xff, 0xff, false, false) && one.live && !one.tss);
    assert(!one.tx[1].uar2);
    assert(hca.ethernet_ip_start(one, 9000));
    assert(one.tx[0].live && !one.tx[1].live);
    tss_tcp4(wire, 60, peer, hca.mac, a4, b4, q1port, 443);
    { // a frame parked on the unused ring stays there: ready scans queue 0 only
        WireSource src;
        memcpy(src.bytes, wire, 60);
        src.length = 60;
        uint16_t m = 0;
        assert(one.tx[1].ring.push(src.source(), m) == cx5::EthernetTxQueue::Result::ok);
    }
    assert(!hca.ethernet_ip_tx_ready(one, n));
    one.tx[1].ring.clear();
    {
        WireSource src;
        memcpy(src.bytes, wire, 60);
        src.length = 60;
        uint16_t m = 0;
        assert(one.tx[0].ring.push(src.source(), m) == cx5::EthernetTxQueue::Result::ok);
    }
    assert(tss_tx_pass(hca, one, &picked) && picked == 0 && one.tx[0].sent == 1);
    assert(hca.ethernet_ip_tx_credit(one) == slots - 1);
    assert(hca.ethernet_ip_stop(one) && hca.ethernet_destroy(one) && !one.live);
    assert(hca.stop() && sim.objects.empty() && !sim.buffers);
    puts("PASS Ethernet TSS send scaling: round-robin ready, per-queue doorbell page, post/retire/credit, completion "
         "and fault isolation, single-queue baseline (fake transport)");
}

__attribute__((noinline)) void ethernet_ip_faults() {
    // RX: INVALID/overrun opcode, an error CQE and a counter mismatch each
    // stop delivery without consuming the CQE or reusing the buffer.
    for (unsigned kind = 0; kind < 3; ++kind) {
        reset();
        Hca hca;
        assert(hca.attach_and_start(nullptr, nullptr));
        assert(hca.configure_ethernet_mtu(9000));
        Hca::EthernetQueues queues;
        assert(hca.ethernet_create(queues));
        Hca::EthernetSteering steering;
        assert(hca.ethernet_steer(steering, queues, cx5::EthernetSteeringScope::ipv6));
        assert(hca.ethernet_ip_start(queues, 9000));
        uint8_t frame[60]{};
        build_ip_frame(frame, 60, hca.mac, hca.mac, cx5::ethernet_ipv4_ethertype);
        memcpy(queues.rx[0].pool.cpu, frame, 60);
        if (kind == 0)
            ethernet_completion(queues.rx[0].cq, 0, 60, 0, 15); // INVALID/overrun
        else if (kind == 1)
            ethernet_completion(queues.rx[0].cq, 0, 60, 0, 13); // REQ_ERR
        else
            ethernet_completion(queues.rx[0].cq, 0, 60, 7, 2); // wrong counter
        const uint32_t consumer = queues.rx[0].consumer, harvest = queues.rx[0].harvest;
        const uint32_t producer = queues.rx[0].producer;
        (void)hca.ethernet_ip_rx_poll(queues);
        assert(queues.rx_faulted() && queues.rx[0].malformed == 1 && !queues.rx_ring.count());
        assert(queues.rx[0].consumer == consumer && queues.rx[0].harvest == harvest &&
               queues.rx[0].producer == producer);
        assert(!hca.ethernet_ip_rx_poll(queues)); // delivery stays stopped
        assert(hca.ethernet_ip_stop(queues));
        assert(hca.ethernet_unsteer(steering));
        assert(hca.ethernet_destroy(queues));
        assert(hca.stop() && !sim.buffers);
    }
    // TX: a counter mismatch and an error CQE fault without confirming.
    for (unsigned kind = 0; kind < 2; ++kind) {
        reset();
        Hca hca;
        assert(hca.attach_and_start(nullptr, nullptr));
        assert(hca.configure_ethernet_mtu(1500));
        Hca::EthernetQueues queues;
        assert(hca.ethernet_create(queues));
        assert(hca.ethernet_ip_start(queues, 1500));
        WireSource source;
        source.length = 60;
        uint16_t bytes = 0;
        assert(hca.ethernet_ip_tx_enqueue(queues, source.source(), bytes) == Hca::EthernetTxResult::ok);
        assert(hca.ethernet_ip_tx_service(queues) && queues.tx[0].sent == 1);
        if (kind == 0)
            ethernet_completion(queues.tx[0].cq, queues.tx[0].consumer, 0, uint16_t(queues.tx[0].consumer + 1),
                                uint8_t(cx5::ethernet_cqe_req), Hca::TxQueue::cq_log);
        else
            ethernet_completion(queues.tx[0].cq, queues.tx[0].consumer, 0, tx_wqe_counter(queues), uint8_t(12),
                                Hca::TxQueue::cq_log);
        assert(!hca.ethernet_ip_tx_service(queues));
        assert(queues.tx[0].fault && !queues.tx[0].live && queues.tx[0].completed == 0 &&
               queues.tx[0].done_packets == 0 && queues.tx[0].errors == 1);
        assert(hca.ethernet_ip_stop(queues));
        assert(hca.ethernet_destroy(queues));
        assert(hca.stop() && !sim.buffers);
    }
    puts("PASS G4a completion faults: INVALID/error/counter mismatch stop RX and TX without reuse or confirmation");
}

// Rate-relevant bounds of the receive path (MSI-X throughput hunt): one
// poll consumes at most 32 CQEs, so N staged completions are consumed by
// ceil(N/32) polls including across the CQ phase wrap; two full 32-frame
// jumbo waves exactly fill the 64-slot ring; a ring full mid-burst still
// consumes and replenishes every completion and counts the surplus, never
// losing ring capacity or FIFO order; one drain-arm-recheck pass services a
// completion that arrives in the poll-to-arm window; the EQ drain bound
// equals the 32-entry ring, so a drain never leaves behind an event that the
// ring could have held. The 16-receive RQ credit
// keeps at most 16 RX completions outstanding between polls, so these bounds
// cannot strand RX traffic by themselves: a throughput cap must come from a
// service or re-arm that never ran, not from the poll or ring sizes.
__attribute__((noinline)) void ethernet_ip_rx_rate_limits() {
    MsixRig rig(true);
    Hca &hca = rig.hca;
    assert(hca.has_ethernet_uar());
    Hca::EthernetQueues q;
    assert(hca.ethernet_create(q, 0) && q.eq_live[0]);
    assert(hca.ethernet_ip_start(q, 9000));
    assert(q.rx[0].producer == 16); // the RQ credit bound (ethernet_rx_credits)
    uint8_t frame[cx5::ethernet_frame_limit]{};
    uint8_t out[cx5::ethernet_frame_limit]{};
    uint16_t bytes = 0;
    const uint8_t peer[6] = {0x02, 0, 0, 0, 0, 0x01};
    // Stage n receive completions without polling, exactly as firmware
    // places them: matching owner phase, WQE counter and buffer slot.
    auto stage = [&](uint16_t length, unsigned n) {
        for (unsigned i = 0; i < n; ++i) {
            const uint32_t c = q.rx[0].consumer + i, h = q.rx[0].harvest + i;
            build_ip_frame(frame, length, hca.mac, peer, cx5::ethernet_ipv4_ethertype);
            frame[14] = uint8_t(h);
            frame[15] = uint8_t(h >> 8); // identity tag
            memcpy(q.rx[0].pool.cpu + uint64_t(h % 32) * 65536, frame, length);
            ethernet_completion(q.rx[0].cq, c, length, uint16_t(h), 2);
        }
    };
    auto drain_ring = [&]() {
        unsigned n = 0;
        while (hca.ethernet_ip_rx_take(q, out, sizeof out, bytes))
            ++n;
        return n;
    };
    // 1) One poll consumes at most 32 CQEs: a full 32-deep CQ wave is
    //    consumed by one poll (the bound with no early stop), and the next
    //    8-frame wave across the phase wrap needs exactly one more poll -
    //    40 completions, ceil(40/32)=2 polls, all 40 reach the ring.
    //    Every consumed CQE replenished its buffer: credits stay at 16 and
    //    the RQ doorbell tracks the producer.
    stage(60, 32);
    assert(hca.ethernet_ip_rx_poll(q));
    assert(q.rx[0].consumer == 32 && q.rx_ring.count() == 32 && !q.rx[0].dropped);
    stage(60, 8);
    assert(hca.ethernet_ip_rx_poll(q));
    assert(q.rx[0].consumer == 40 && q.rx_ring.count() == 40 && !q.rx[0].dropped);
    assert(q.rx[0].producer == 16 + 40 && q.rx[0].harvest == 40 && q.rx[0].producer - q.rx[0].harvest == 16);
    assert(cx5::read_be32(q.rx[0].rq_page.cpu + cx5::ethernet_queue_page_bytes) == q.rx[0].producer);
    assert(drain_ring() == 40);
    // 2) Jumbo: 32 x 9014 fit one poll wave, and two full waves exactly
    //    fill the 64-slot ring with no drop.
    stage(9014, 32);
    assert(hca.ethernet_ip_rx_poll(q) && q.rx_ring.count() == 32 && !q.rx[0].dropped);
    stage(9014, 32);
    assert(hca.ethernet_ip_rx_poll(q) && q.rx_ring.count() == cx5::ethernet_rx_ready_slots && !q.rx[0].dropped);
    // 3) Ring full mid-burst with delivery stopped: the poll consumes
    //    nothing - no CQE, no buffer, no credit, no drop - and only reports
    //    that work remains. Each freed slot releases exactly one pending
    //    completion, all 64 jumbo frames stay deliverable in order, and
    //    once space allows, one poll still consumes a full 32-wave.
    const uint32_t consumer = q.rx[0].consumer, producer = q.rx[0].producer;
    stage(60, 32);
    assert(hca.ethernet_ip_rx_poll(q));
    assert(q.rx[0].consumer == consumer && q.rx[0].harvest == consumer && q.rx[0].producer == producer &&
           q.rx[0].dropped == 0 && q.rx[0].accepted == 104 && q.rx_ring.count() == cx5::ethernet_rx_ready_slots);
    assert(hca.ethernet_ip_rx_take(q, out, sizeof out, bytes) && bytes == 9014 && out[14] == 40 &&
           out[15] == 0); // one slot freed
    assert(hca.ethernet_ip_rx_poll(q) && q.rx[0].consumer == consumer + 1 && q.rx[0].producer == producer + 1 &&
           q.rx[0].producer - q.rx[0].harvest == 16 && q.rx[0].dropped == 0 &&
           q.rx_ring.count() == cx5::ethernet_rx_ready_slots);
    for (unsigned index = 41; index < 40 + cx5::ethernet_rx_ready_slots; ++index) {
        assert(hca.ethernet_ip_rx_take(q, out, sizeof out, bytes) && bytes == 9014);
        assert(out[14] == uint8_t(index) && out[15] == uint8_t(index >> 8));
    }
    assert(hca.ethernet_ip_rx_take(q, out, sizeof out, bytes) && bytes == 60 &&
           out[14] == uint8_t(consumer + 0)); // the pending 60-byte frame
    // Space allows again: the 32-frame per-pass budget still holds - the
    // remaining 31 pending completions all fit and are consumed at once.
    assert(hca.ethernet_ip_rx_poll(q) && q.rx[0].consumer == consumer + 32 && q.rx[0].producer == producer + 32 &&
           q.rx[0].producer - q.rx[0].harvest == 16 && q.rx[0].dropped == 0 && q.rx_ring.count() == 31);
    assert(cx5::read_be32(q.rx[0].rq_page.cpu + cx5::ethernet_queue_page_bytes) == q.rx[0].producer);
    assert(drain_ring() == 31);
    // 4) Poll-to-arm window: a completion and its event arriving after the
    //    last poll are serviced by one pass of the drain-arm-recheck loop;
    //    the drain runs before the arm, so the arm generation advances first.
    assert(hca.ethernet_cq_arm(q, true, true));
    stage(60, 1);
    rig.inject(q, q.eq_consumer[0] & 31, 0, q.rx[0].cq.object.id, uint8_t((q.eq_consumer[0] >> 5) & 1));
    {
        bool rx = false, tx = false;
        unsigned passes = 0;
        for (unsigned pass = 0; pass < 2; ++pass) {
            const unsigned events = hca.ethernet_eq_drain(q, 0, rx, tx);
            assert(hca.ethernet_cq_arm(q, true, true));
            const bool more = hca.ethernet_ip_rx_poll(q);
            if (pass == 0) assert(events == 1 && rx && more && q.rx_ring.count() == 1);
            ++passes;
            if (!more) break;
        }
        assert(passes == 2 && q.rx[0].dropped == 0 && q.rx[0].malformed == 0);
        assert(hca.ethernet_ip_rx_take(q, out, sizeof out, bytes) && bytes == 60);
    }
    // 5) The EQ drain bound (32) equals the whole ring: one drain consumes
    //    a full wave in each phase, so no event the ring can hold is left
    //    unserviced by the bound itself - a 33rd event cannot exist while
    //    an earlier one is unconsumed.
    bool rx = false, tx = false;
    const uint32_t first = q.eq_consumer[0];
    for (unsigned wave = 0; wave < 2; ++wave) {
        for (unsigned i = 0; i < 32; ++i) {
            const uint32_t g = first + wave * 32 + i;
            rig.inject(q, g & 31, 0, q.rx[0].cq.object.id, uint8_t((g >> 5) & 1));
        }
        assert(hca.ethernet_eq_drain(q, 0, rx, tx) == 32 && rx);
        assert(q.eq_consumer[0] == first + 32 * (wave + 1));
    }
    assert(hca.ethernet_eq_drain(q, 0, rx, tx) == 0 && !rx && !tx);
    assert(hca.ethernet_ip_stop(q));
    assert(hca.ethernet_destroy(q) && !q.live);
    assert(hca.stop() && !sim.buffers);
    puts("PASS IP RX rate bounds: 32-CQE poll cap and ceil(N/32), jumbo waves fill the ring, ring-full drops without "
         "replenish loss, one-recheck arm window, 32-event drain cap, 16-credit bound");
}

// Stage 4a receive checksum reporting. A receive completion may positively
// report that the hardware validated both the IP header and the TCP/UDP
// checksum; the driver turns that into a per-frame claim that rides the
// staging ring to the provider. Anything the hardware did not positively
// validate must stay a `none`: the stack verifies the frame itself. A zero
// completion carries none; a synthetic completion with the ok bits set and
// an IPv4/IPv6 header type carries the matching claim; a tunnelled,
// fragmented, errored or non-receive completion never does.
__attribute__((noinline)) void ethernet_ip_rx_checksum_claims() {
    reset();
    Hca hca;
    assert(hca.attach_and_start(nullptr, nullptr));
    Hca::EthernetQueues q;
    assert(hca.ethernet_create(q, 0) && q.eq_live[0]);
    assert(hca.ethernet_ip_start(q, 9000));
    uint8_t frame[cx5::ethernet_frame_limit]{};
    uint8_t out[cx5::ethernet_frame_limit]{};
    uint16_t bytes = 0;
    const uint8_t peer[6] = {0x02, 0, 0, 0, 0, 0x01};
    build_ip_frame(frame, 60, hca.mac, peer, cx5::ethernet_ipv4_ethertype);
    // Stage one receive completion and poll it through the driver. `types`
    // and `ok` sit where firmware writes them (bytes 29 and 28); byte 0 bit
    // 0 marks a tunnelled packet; opcodes other than the receive completion
    // decode as sends, errors or INVALID refusals.
    auto inject = [&](uint8_t ok, uint8_t types, uint8_t byte0 = 0, uint8_t opcode = 2) {
        const uint32_t slot = q.rx[0].harvest % 32;
        memcpy(q.rx[0].pool.cpu + uint64_t(slot) * 65536, frame, 60);
        auto *entry = q.rx[0].cq.buffer.cpu + (q.rx[0].consumer & 31) * 64;
        memset(entry, 0, 64);
        entry[0] = byte0;
        entry[28] = ok;
        entry[29] = types;
        cx5::write_be32(entry + 0x2C, 60);
        entry[0x3C] = uint8_t(q.rx[0].harvest >> 8);
        entry[0x3D] = uint8_t(q.rx[0].harvest);
        entry[0x3F] = uint8_t((opcode << 4) | ((q.rx[0].consumer >> 5) & 1));
        return hca.ethernet_ip_rx_poll(q);
    };
    cx5::EthernetRxChecksum claim = cx5::EthernetRxChecksum::ipv6; // dirty first
    // The plain path (the default, no out-parameter) still never fabricates.
    assert(inject(0, 0) && hca.ethernet_ip_rx_take(q, out, sizeof out, bytes) && bytes == 60);
    // A zero completion validates nothing: `none`, on both take forms.
    assert(inject(0, 0) && hca.ethernet_ip_rx_take(q, out, sizeof out, bytes, &claim) && bytes == 60 &&
           claim == cx5::EthernetRxChecksum::none);
    // Both ok bits, IPv4 header, TCP: an ipv4 claim, and the frame arrives.
    assert(inject(0x06, 0x18) && hca.ethernet_ip_rx_take(q, out, sizeof out, bytes, &claim) && bytes == 60 &&
           !memcmp(out, frame, 60) && claim == cx5::EthernetRxChecksum::ipv4);
    // Both ok bits, IPv6 header, UDP: an ipv6 claim.
    assert(inject(0x06, 0x14) && hca.ethernet_ip_rx_take(q, out, sizeof out, bytes, &claim) &&
           claim == cx5::EthernetRxChecksum::ipv6);
    // Every refusal branch of the policy, end to end: missing L3_OK or
    // L4_OK, unknown L4 type 0, unknown L3 type 0, the fragment flag and the
    // tunnelled flag all yield `none` even with the rest valid.
    assert(inject(0x04, 0x18) && hca.ethernet_ip_rx_take(q, out, sizeof out, bytes, &claim) &&
           claim == cx5::EthernetRxChecksum::none);
    assert(inject(0x02, 0x18) && hca.ethernet_ip_rx_take(q, out, sizeof out, bytes, &claim) &&
           claim == cx5::EthernetRxChecksum::none);
    assert(inject(0x06, 0x08) && hca.ethernet_ip_rx_take(q, out, sizeof out, bytes, &claim) &&
           claim == cx5::EthernetRxChecksum::none);
    assert(inject(0x06, 0x20) && hca.ethernet_ip_rx_take(q, out, sizeof out, bytes, &claim) &&
           claim == cx5::EthernetRxChecksum::none);
    assert(inject(0x06, 0x98) && hca.ethernet_ip_rx_take(q, out, sizeof out, bytes, &claim) &&
           claim == cx5::EthernetRxChecksum::none);
    assert(inject(0x06, 0x18, 1) && hca.ethernet_ip_rx_take(q, out, sizeof out, bytes, &claim) &&
           claim == cx5::EthernetRxChecksum::none);
    // (The kernel hard-stops the queue on an error or non-receive completion,
    // so those policy branches live in the pure decode group.)
    // And the claims interleave with plain frames without leaking.
    assert(inject(0x06, 0x18) && hca.ethernet_ip_rx_take(q, out, sizeof out, bytes, &claim) &&
           claim == cx5::EthernetRxChecksum::ipv4);
    assert(inject(0, 0) && hca.ethernet_ip_rx_take(q, out, sizeof out, bytes, &claim) &&
           claim == cx5::EthernetRxChecksum::none);
    assert(hca.ethernet_ip_stop(q));
    assert(hca.ethernet_destroy(q) && !q.live);
    assert(hca.stop() && !sim.buffers);
    puts("PASS IP RX checksum claims: none by default, ipv4/ipv6 only on a fully "
         "validated ordinary receive, every refusal branch stays none");
}

// ---- Stage 5 slice 2: two receive queues per pair ----

// One ip pair with the receive stage opened, as the slice-2 groups need it.
// inject(queue, len, ok, types, opcode, tag) stages a frame and its
// completion at that queue's own consumer slot with its own WQE counter and
// owner bit. Like the pre-refactor tests, every queue a poll will consume
// carries a CQE first: zeroed firmware memory is not a real owner bit.
struct RxPair {
    Hca hca;
    Hca::EthernetQueues q;
    uint8_t frame[cx5::ethernet_frame_limit]{};
    void open() {
        reset();
        assert(hca.attach_and_start(nullptr, nullptr));
        assert(hca.ethernet_create(q, 0));
        assert(hca.ethernet_ip_start(q, 9000));
        const uint8_t peer[6] = {0x02, 0, 0, 0, 0, 0x01};
        build_ip_frame(frame, 60, hca.mac, peer, cx5::ethernet_ipv4_ethertype);
    }
    void inject(unsigned queue, uint8_t len = 60, uint8_t ok = 0, uint8_t types = 0, uint8_t opcode = 2,
                uint8_t tag = 0) {
        auto &rx = q.rx[queue];
        uint8_t *slot = rx.pool.cpu + uint64_t(rx.harvest % 32) * 65536;
        memcpy(slot, frame, len);
        slot[11] = tag; // distinguishes queue and frame
        auto *entry = rx.cq.buffer.cpu + (rx.consumer & 31) * 64;
        memset(entry, 0, 64);
        entry[28] = ok;
        entry[29] = types;
        cx5::write_be32(entry + 0x2C, len);
        entry[0x3C] = uint8_t(rx.harvest >> 8);
        entry[0x3D] = uint8_t(rx.harvest);
        entry[0x3F] = uint8_t((opcode << 4) | ((rx.consumer >> 5) & 1));
    }
};

// Delivery isolation: one completion on each queue's CQ, harvested by the
// same poll pass, arrive on the shared staging ring in queue order; the
// accepted/bytes charge is per queue and the aggregates are the sum.
__attribute__((noinline)) void ethernet_ip_rx_two_queue_delivery() {
    RxPair p;
    p.open();
    Hca &hca = p.hca;
    auto &q = p.q;
    p.inject(0, 60, 0, 0, 2, 0x10);
    p.inject(1, 60, 0, 0, 2, 0x11);
    assert(hca.ethernet_ip_rx_poll(q)); // one pass covers both CQs
    uint8_t out[cx5::ethernet_frame_limit]{};
    uint16_t bytes = 0;
    assert(hca.ethernet_ip_rx_take(q, out, sizeof out, bytes) && bytes == 60 && out[11] == 0x10); // queue 0 first
    assert(hca.ethernet_ip_rx_take(q, out, sizeof out, bytes) && bytes == 60 && out[11] == 0x11); // then queue 1
    assert(!hca.ethernet_ip_rx_take(q, out, sizeof out, bytes));
    assert(q.rx[0].accepted == 1 && q.rx[1].accepted == 1);
    assert(q.rx[0].bytes == 60 && q.rx[1].bytes == 60);
    assert(q.rx[0].completions == 1 && q.rx[1].completions == 1);
    assert(q.rx_accepted() == q.rx[0].accepted + q.rx[1].accepted && q.rx_queued() == q.rx[0].queued + q.rx[1].queued);
    assert(hca.ethernet_ip_stop(q) && hca.ethernet_destroy(q) && !q.live);
    assert(hca.stop() && !sim.buffers);
    puts("PASS two-queue delivery: one poll pass drains both CQs into one ring "
         "in queue order, charges stay per queue, aggregates are the sum");
}

// Two queues share one ring's free space: a full ring consumes nothing on
// either queue; each freed slot is handed out in poll order, queue 1 only
// after queue 0's pending work (and the ring's space) allows, and a pass
// never stages more frames than the ring can hold.
__attribute__((noinline)) void ethernet_ip_rx_two_queue_ring_budget() {
    RxPair p;
    p.open();
    Hca &hca = p.hca;
    auto &q = p.q;
    uint8_t out[cx5::ethernet_frame_limit]{};
    uint16_t bytes = 0;
    for (unsigned i = 0; i < cx5::ethernet_rx_ready_slots; ++i) {
        p.inject(0, 60, 0, 0, 2, 0xb0);
        assert(hca.ethernet_ip_rx_poll(q));
    }
    assert(q.rx_ring.count() == cx5::ethernet_rx_ready_slots);
    p.inject(0, 60, 0, 0, 2, 0xb5);     // pending on a full ring
    assert(hca.ethernet_ip_rx_poll(q)); // reports: work remains
    p.inject(1, 60, 0, 0, 2, 0xb1);     // pending on a full ring
    assert(hca.ethernet_ip_rx_poll(q)); // again: nothing consumed
    assert(q.rx[0].consumer == cx5::ethernet_rx_ready_slots && q.rx[1].consumer == 0 && q.rx[0].dropped == 0 &&
           q.rx[1].dropped == 0);
    // One freed slot: exactly one of the two backlogged queues gets its
    // turn, one CQE and one staged frame - which one is the scheduler's
    // rotation, not a fixed cross-queue choice.
    assert(hca.ethernet_ip_rx_take(q, out, sizeof out, bytes) && out[11] == 0xb0);
    assert(hca.ethernet_ip_rx_poll(q));
    const bool first_was_q1 = q.rx[1].consumer == 1;
    assert((first_was_q1 && q.rx[0].consumer == cx5::ethernet_rx_ready_slots) ||
           (!first_was_q1 && q.rx[0].consumer == cx5::ethernet_rx_ready_slots + 1 &&
            q.rx[1].consumer == 0)); // one unit, one queue
    assert(q.rx_ring.count() == cx5::ethernet_rx_ready_slots && !q.rx[0].dropped && !q.rx[1].dropped);
    // The second freed slot turns to the other queue: two narrow drains
    // grant one turn to each backlogged RQ, in either order.
    assert(hca.ethernet_ip_rx_take(q, out, sizeof out, bytes) && out[11] == 0xb0);
    assert(hca.ethernet_ip_rx_poll(q));
    assert(q.rx[1].consumer == 1 && q.rx[1].accepted == 1 && q.rx[0].consumer == cx5::ethernet_rx_ready_slots + 1 &&
           q.rx[0].accepted == cx5::ethernet_rx_ready_slots + 1 && !q.rx[0].dropped && !q.rx[1].dropped);
    // FIFO survives it all: 62 tagged queue-0 frames, then the two
    // specials in the order they were staged - verify against which
    // queue progressed first, never against a fixed choice.
    for (unsigned i = 0; i < cx5::ethernet_rx_ready_slots - 2; ++i)
        assert(hca.ethernet_ip_rx_take(q, out, sizeof out, bytes) && out[11] == 0xb0);
    const uint8_t first_tag = first_was_q1 ? 0xb1 : 0xb5, second_tag = first_was_q1 ? 0xb5 : 0xb1;
    assert(hca.ethernet_ip_rx_take(q, out, sizeof out, bytes) && out[11] == first_tag);
    assert(hca.ethernet_ip_rx_take(q, out, sizeof out, bytes) && out[11] == second_tag);
    assert(!hca.ethernet_ip_rx_take(q, out, sizeof out, bytes));
    assert(hca.ethernet_ip_stop(q) && hca.ethernet_destroy(q) && !q.live);
    assert(hca.stop() && !sim.buffers);
    puts("PASS two-queue ring budget: a full ring consumes nothing, each "
         "freed slot grants exactly one backlogged RQ one turn (two narrow "
         "drains, one turn each, either order), FIFO follows progression "
         "intact (fake transport)");
}

// Counter attribution: every completion rides a poll pass that serves both
// queues, yet a malformed length, a checksum claim and a fragment on queue 1
// move only queue 1's counters, and queue 0's ipv6 claim only queue 0's.
__attribute__((noinline)) void ethernet_ip_rx_per_queue_counters() {
    RxPair p;
    p.open();
    Hca &hca = p.hca;
    auto &q = p.q;
    p.inject(0, 60, 0, 0, 2, 0x30);
    p.inject(1, 59); // below the wire minimum
    assert(hca.ethernet_ip_rx_poll(q));
    p.inject(0, 60, 0x06, 0x14); // queue 0: ipv6 claim
    p.inject(1, 60, 0x06, 0x18); // queue 1: ipv4 claim
    assert(hca.ethernet_ip_rx_poll(q));
    p.inject(0, 60, 0, 0, 2, 0x31);
    p.inject(1, 60, 0x06, 0x98); // queue 1: fragment, never claimed
    assert(hca.ethernet_ip_rx_poll(q));
    assert(q.rx[1].malformed == 1 && q.rx[0].malformed == 0);
    assert(q.rx[1].csum_ipv4 == 1 && q.rx[0].csum_ipv4 == 0);
    assert(q.rx[0].csum_ipv6 == 1 && q.rx[1].csum_ipv6 == 0);
    assert(q.rx[1].frag_seen == 1 && q.rx[0].frag_seen == 0);
    assert(q.rx[1].frag_claimed == 0 && q.rx[0].frag_claimed == 0);
    assert(q.rx[0].accepted == 3 && q.rx[1].accepted == 2);
    assert(q.rx[0].bytes == 180 && q.rx[1].bytes == 120);
    assert(!q.rx[0].fault && !q.rx[1].fault && !q.rx_faulted());
    assert(q.rx_malformed() == 1 && q.rx_csum_ipv4() == 1 && q.rx_csum_ipv6() == 1 && q.rx_frag_seen() == 1 &&
           q.rx_frag_claimed() == 0);
    assert(hca.ethernet_ip_stop(q) && hca.ethernet_destroy(q) && !q.live);
    assert(hca.stop() && !sim.buffers);
    puts("PASS counter attribution: malformed, checksum and fragment counters "
         "stay on the queue that completed the frame");
}

// Fault isolation: an INVALID completion on queue 1 stops that queue only.
// The faulted queue never consumes again; queue 0 keeps delivering after the
// fault; teardown completes with both queues' resources released.
__attribute__((noinline)) void ethernet_ip_rx_fault_isolation() {
    RxPair p;
    p.open();
    Hca &hca = p.hca;
    auto &q = p.q;
    // INVALID (opcode 15) CQE at queue 1's slot 0, owner matching consumer 0.
    auto *entry = q.rx[1].cq.buffer.cpu;
    memset(entry, 0, 64);
    entry[0x3F] = uint8_t((15u << 4) | 0);
    p.inject(0, 60, 0, 0, 2, 0x20);
    assert(hca.ethernet_ip_rx_poll(q));
    assert(q.rx[1].fault && q.rx[1].malformed == 1 && q.rx[1].completions == 0 && q.rx[1].consumer == 0);
    assert(!q.rx[0].fault && q.rx[0].accepted == 1 && q.rx_faulted());
    // The faulted queue is skipped from then on: a good frame staged there
    // is neither accepted nor counted, while queue 0 still delivers.
    p.inject(1, 60, 0, 0, 2, 0x21);
    p.inject(0, 60, 0, 0, 2, 0x22);
    assert(hca.ethernet_ip_rx_poll(q));
    assert(q.rx[1].accepted == 0 && q.rx[1].completions == 0 && q.rx[1].consumer == 0);
    assert(q.rx[0].accepted == 2);
    uint8_t out[cx5::ethernet_frame_limit]{};
    uint16_t bytes = 0;
    assert(hca.ethernet_ip_rx_take(q, out, sizeof out, bytes) && bytes == 60 && out[11] == 0x20);
    assert(hca.ethernet_ip_rx_take(q, out, sizeof out, bytes) && bytes == 60 && out[11] == 0x22);
    assert(hca.ethernet_ip_stop(q) && hca.ethernet_destroy(q) && !q.live);
    assert(!q.rx[0].pool.cpu && !q.rx[1].pool.cpu);
    assert(hca.stop() && !sim.buffers);
    puts("PASS fault isolation: an INVALID CQE stops only its own queue, the "
         "other keeps serving, teardown releases both queues");
}

// The diagnostic verifier opens queue 0 only: queue 1's pool, MKey, counters
// and consumer stay untouched throughout, and teardown is clean.
__attribute__((noinline)) void ethernet_rx_diagnostic_queue0_only() {
    reset();
    Hca hca;
    assert(hca.attach_and_start(nullptr, nullptr));
    Hca::EthernetQueues q;
    assert(hca.ethernet_create(q));
    assert(hca.ethernet_rx_start(q, 1, 1, 60));
    assert(q.rx[0].pool.cpu && q.rx[0].consumer == 0);
    assert(!q.rx[1].pool.cpu && !q.rx[1].mr.live && q.rx[1].consumer == 0 && q.rx[1].producer == 0 && !q.rx[1].fault);
    const uint8_t peer[6] = {0x02, 0, 0, 0, 0, 2};
    assert(cx5::build_ethernet_test_frame(q.rx[0].pool.cpu, 65536, hca.mac, peer, 1, 1, 60));
    uint8_t *cqe = q.rx[0].cq.buffer.cpu;
    memset(cqe, 0, 64);
    cx5::write_be32(cqe + 0x2C, 60);
    cqe[0x3F] = uint8_t((2u << 4) | 0);
    assert(hca.ethernet_rx_poll(q, 1, 1, 60) && q.rx[0].accepted == 1);
    assert(q.rx[1].accepted == 0 && q.rx[1].completions == 0 && q.rx[1].consumer == 0 && !q.rx[1].pool.cpu);
    assert(hca.ethernet_rx_stop(q) && hca.ethernet_destroy(q) && !q.live);
    assert(!q.rx[0].pool.cpu && !q.rx[1].pool.cpu);
    assert(hca.stop() && !sim.buffers);
    puts("PASS diagnostic mode uses queue 0 only: queue 1 stays unarmed and "
         "silent, teardown is clean");
}

// ip_start arms both queues: sixteen posted receives, consumer and harvest at
// zero, pools and MKeys live, both RQs ready; after mixed traffic every
// aggregate is still the per-queue sum across the stop.
__attribute__((noinline)) void ethernet_ip_rx_start_arms_both() {
    RxPair p;
    p.open();
    Hca &hca = p.hca;
    auto &q = p.q;
    for (unsigned i = 0; i < q.rx_count; ++i) { // storage holds up to 32 now:
        const auto &rx = q.rx[i];               // walk only the active queues
        assert(rx.producer == 16 && rx.consumer == 0 && rx.harvest == 0);
        assert(rx.pool.cpu && rx.mr.live && rx.rq.live && rx.state == 1 && !rx.fault && rx.accepted == 0 &&
               rx.bytes == 0);
    }
    p.inject(0, 60, 0x06, 0x18);
    p.inject(1, 59);
    assert(hca.ethernet_ip_rx_poll(q));
    assert(q.rx_accepted() == q.rx[0].accepted + q.rx[1].accepted);
    assert(q.rx_malformed() == q.rx[0].malformed + q.rx[1].malformed);
    assert(q.rx_csum_ipv4() == q.rx[0].csum_ipv4 + q.rx[1].csum_ipv4);
    assert(q.rx_queued() == q.rx[0].queued + q.rx[1].queued);
    assert(hca.ethernet_ip_stop(q));
    assert(q.rx_accepted() == q.rx[0].accepted + q.rx[1].accepted &&
           q.rx_malformed() == q.rx[0].malformed + q.rx[1].malformed);
    assert(hca.ethernet_destroy(q) && !q.live);
    assert(hca.stop() && !sim.buffers);
    puts("PASS ip_start arms both queues: 16 credits each, both at consumer 0, "
         "aggregates are per-queue sums across stop");
}

// Discard attribution at ip_stop: staged frames are charged to the queue
// that delivered them, never to one fixed queue. Two frames are staged (one
// per queue), neither is ever taken, and stop drops exactly one per queue.
// The fall-through is proven on the ring itself: a queue tag beyond the
// queue count lands on entry 0, not out of bounds.
__attribute__((noinline)) void ethernet_ip_rx_stop_drops_per_queue() {
    RxPair p;
    p.open();
    Hca &hca = p.hca;
    auto &q = p.q;
    p.inject(0, 60, 0, 0, 2, 0x40);
    p.inject(1, 60, 0, 0, 2, 0x41);
    assert(hca.ethernet_ip_rx_poll(q));
    assert(q.rx_ring.count() == 2 && q.rx[0].accepted == 1 && q.rx[1].accepted == 1 && q.rx[0].dropped == 0 &&
           q.rx[1].dropped == 0);
    assert(hca.ethernet_ip_stop(q));
    assert(q.rx[0].dropped == 1 && q.rx[1].dropped == 1 && q.rx_dropped() == 2);
    assert(q.rx_ring.count() == 0);
    uint8_t out[cx5::ethernet_frame_limit]{};
    uint16_t bytes = 0;
    assert(!hca.ethernet_ip_rx_take(q, out, sizeof out, bytes)); // nothing was taken
    // A second stop charges nothing: discard emptied the ring.
    assert(hca.ethernet_ip_stop(q) && q.rx[0].dropped == 1 && q.rx[1].dropped == 1);
    // The out-of-range fall-through, on the ring directly: tag 7 of 2 queues
    // charges entry 0, a tagged queue charges its own entry.
    cx5::EthernetRxRing ring;
    uint8_t frame[64]{};
    assert(ring.push(frame, 60, cx5::EthernetRxChecksum::none, 7));
    assert(ring.push(frame, 60, cx5::EthernetRxChecksum::none, 1));
    uint32_t dropped[2] = {0, 0};
    ring.discard(dropped, 2);
    assert(dropped[0] == 1 && dropped[1] == 1 && ring.count() == 0);
    assert(hca.ethernet_destroy(q) && !q.live);
    assert(hca.stop() && !sim.buffers);
    puts("PASS stop drops per queue: one staged frame per queue drops exactly "
         "one per queue, and an over-range tag charges entry 0");
}

// ---- Malformed-frame classification on the ordinary receive path ----

// Stage a completion whose length may exceed the 64 KiB receive buffer.
// Only min(len, buffer) bytes are copied into the slot; the driver must
// classify on the completion alone and never touch the frame data.
struct LongStager {
    RxPair &p;
    static uint8_t *pattern() {
        static uint8_t big[65536];
        return big;
    }
    explicit LongStager(RxPair &pair) : p(pair) {
        const uint8_t peer[6] = {0x02, 0, 0, 0, 0, 0x01};
        build_ip_frame(pattern(), 60, p.hca.mac, peer, cx5::ethernet_ipv4_ethertype);
        for (unsigned i = 60; i < 65536; ++i)
            pattern()[i] = uint8_t(i * 31u + 7u);
    }
    void stage(unsigned queue, uint32_t len, uint8_t tag) {
        auto &rx = p.q.rx[queue];
        uint8_t *slot = rx.pool.cpu + uint64_t(rx.harvest % 32) * 65536;
        const uint32_t n = len > 65536u ? 65536u : len;
        memcpy(slot, pattern(), n);
        slot[11] = tag;
        auto *entry = rx.cq.buffer.cpu + (rx.consumer & 31) * 64;
        memset(entry, 0, 64);
        cx5::write_be32(entry + 0x2C, len);
        entry[0x3C] = uint8_t(rx.harvest >> 8);
        entry[0x3D] = uint8_t(rx.harvest);
        entry[0x3F] = uint8_t((2u << 4) | ((rx.consumer >> 5) & 1));
    }
};

// Rewrite the staged frame's destination to another unicast address.
void readdress(RxPair &p, unsigned queue, uint8_t last) {
    auto &rx = p.q.rx[queue];
    uint8_t *slot = rx.pool.cpu + uint64_t(rx.harvest % 32) * 65536;
    slot[5] = last; // keeps byte 0: unicast, not ours
}
void set_destination(RxPair &p, unsigned queue, const uint8_t mac[6]) {
    auto &rx = p.q.rx[queue];
    memcpy(rx.pool.cpu + uint64_t(rx.harvest % 32) * 65536, mac, 6);
}

// Short: one 59-byte completion is `short` and nothing else, is not pushed
// to the staging ring, and moves no other counter on either queue.
__attribute__((noinline)) void ethernet_rx_malformed_short() {
    RxPair p;
    p.open();
    Hca &hca = p.hca;
    auto &q = p.q;
    p.inject(0, 59, 0, 0, 2, 0x50);
    p.inject(1, 60, 0, 0, 2, 0x51); // queue 1's completion for this pass
    assert(hca.ethernet_ip_rx_poll(q));
    assert(q.rx[0].malformed_short == 1 && q.rx[0].malformed == 1);
    assert(q.rx[0].malformed_long == 0 && q.rx[0].malformed_foreign == 0);
    assert(q.rx[0].accepted == 0 && q.rx[0].queued == 0 && q.rx[0].bytes == 0);
    assert(q.rx[1].malformed == 0 && q.rx[1].accepted == 1);
    assert(q.rx_ring.count() == 1); // the short frame was not staged
    uint8_t out[cx5::ethernet_frame_limit]{};
    uint16_t bytes = 0;
    assert(hca.ethernet_ip_rx_take(q, out, sizeof out, bytes) && bytes == 60 &&
           out[11] == 0x51); // only queue 1's valid frame
    assert(hca.ethernet_ip_stop(q) && hca.ethernet_destroy(q) && !q.live);
    assert(hca.stop() && !sim.buffers);
    puts("PASS malformed short: 59 bytes charges only short+malformed and is "
         "never staged");
}

// Long: above the MTU bound but inside the buffer, and above the buffer,
// both charge only `long` — even when the staged destination is foreign,
// because classification never reads the frame.
__attribute__((noinline)) void ethernet_rx_malformed_long() {
    RxPair p;
    p.open();
    LongStager stage(p);
    Hca &hca = p.hca;
    auto &q = p.q;
    stage.stage(1, 9100, 0x60); // > ip_max_frame(9000), fits buffer
    p.inject(0, 60, 0, 0, 2, 0x61);
    assert(hca.ethernet_ip_rx_poll(q));
    assert(q.rx[1].malformed_long == 1 && q.rx[1].malformed == 1 && q.rx[1].malformed_short == 0 &&
           q.rx[1].malformed_foreign == 0);
    stage.stage(1, 70000, 0x62); // beyond the 64 KiB buffer
    p.inject(0, 60, 0, 0, 2, 0x63);
    assert(hca.ethernet_ip_rx_poll(q));
    assert(q.rx[1].malformed_long == 2 && q.rx[1].malformed == 2 && q.rx[1].accepted == 0 && q.rx[1].queued == 0);
    assert(q.rx[0].malformed == 0 && q.rx[0].accepted == 2);
    assert(q.rx_ring.count() == 2); // neither long frame was staged
    uint8_t out[cx5::ethernet_frame_limit]{};
    uint16_t bytes = 0;
    assert(hca.ethernet_ip_rx_take(q, out, sizeof out, bytes) && out[11] == 0x61);
    assert(hca.ethernet_ip_rx_take(q, out, sizeof out, bytes) && out[11] == 0x63);
    assert(hca.ethernet_ip_stop(q) && hca.ethernet_destroy(q) && !q.live);
    assert(hca.stop() && !sim.buffers);
    puts("PASS malformed long: over-MTU and over-buffer charge only long, read "
         "no frame bytes, stage nothing");
}

// Foreign: a different unicast destination is the only foreign case;
// broadcast, IPv6 multicast and this port's own address are all admitted.
__attribute__((noinline)) void ethernet_rx_malformed_foreign() {
    RxPair p;
    p.open();
    Hca &hca = p.hca;
    auto &q = p.q;
    uint8_t out[cx5::ethernet_frame_limit]{};
    uint16_t bytes = 0;
    // Foreign unicast: charged foreign, admitted by nothing, not staged.
    p.inject(0, 60, 0, 0, 2, 0x70);
    readdress(p, 0, uint8_t(hca.mac[5] ^ 0x55));
    p.inject(1, 60, 0, 0, 2, 0x71);
    assert(hca.ethernet_ip_rx_poll(q));
    assert(q.rx[0].malformed_foreign == 1 && q.rx[0].malformed == 1 && q.rx[0].malformed_short == 0 &&
           q.rx[0].malformed_long == 0 && q.rx[0].accepted == 0);
    assert(q.rx_ring.count() == 1);
    assert(hca.ethernet_ip_rx_take(q, out, sizeof out, bytes) && out[11] == 0x71);
    // Broadcast, IPv6 multicast and the port's own MAC: all admitted, none
    // charged foreign.
    const uint8_t bcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    const uint8_t v6mc[6] = {0x33, 0x33, 0xff, 0, 0, 1};
    p.inject(0, 60, 0, 0, 2, 0x72);
    set_destination(p, 0, bcast);
    p.inject(1, 60, 0, 0, 2, 0x73);
    assert(hca.ethernet_ip_rx_poll(q));
    p.inject(0, 60, 0, 0, 2, 0x74);
    set_destination(p, 0, v6mc);
    p.inject(1, 60, 0, 0, 2, 0x75);
    assert(hca.ethernet_ip_rx_poll(q));
    p.inject(0, 60, 0, 0, 2, 0x76); // destination is already hca.mac
    p.inject(1, 60, 0, 0, 2, 0x77);
    assert(hca.ethernet_ip_rx_poll(q));
    // IPv4 multicast joins the admitted families: no foreign charge.
    const uint8_t v4mc[6] = {0x01, 0x00, 0x5e, 0x01, 0x02, 0x03};
    p.inject(0, 60, 0, 0, 2, 0x78);
    set_destination(p, 0, v4mc);
    p.inject(1, 60, 0, 0, 2, 0x79);
    assert(hca.ethernet_ip_rx_poll(q));
    assert(q.rx[0].malformed_foreign == 1 && q.rx[0].malformed == 1 && q.rx[0].accepted == 4 && q.rx[0].queued == 4);
    assert(q.rx[1].accepted == 5 && q.rx[1].malformed == 0);
    assert(q.rx_ring.count() == 8); // four admitted on q0 plus four on q1
    assert(hca.ethernet_ip_stop(q) && hca.ethernet_destroy(q) && !q.live);
    assert(hca.stop() && !sim.buffers);
    puts("PASS malformed foreign: only a foreign unicast is charged; broadcast, "
         "IPv6 and IPv4 multicast and own MAC are admitted");
}

// Isolation: the same three charges on queue 1 leave every queue-0 counter
// at zero, and only admitted frames move accepted/queued on either queue.
__attribute__((noinline)) void ethernet_rx_malformed_queue_isolation() {
    RxPair p;
    p.open();
    LongStager stage(p);
    Hca &hca = p.hca;
    auto &q = p.q;
    p.inject(0, 60, 0, 0, 2, 0x80);
    p.inject(1, 59, 0, 0, 2, 0x81);
    assert(hca.ethernet_ip_rx_poll(q));
    stage.stage(1, 9100, 0x82);
    p.inject(0, 60, 0, 0, 2, 0x83);
    assert(hca.ethernet_ip_rx_poll(q));
    p.inject(1, 60, 0, 0, 2, 0x84);
    readdress(p, 1, uint8_t(hca.mac[5] ^ 0x5a));
    p.inject(0, 60, 0, 0, 2, 0x85);
    assert(hca.ethernet_ip_rx_poll(q));
    assert(q.rx[1].malformed_short == 1 && q.rx[1].malformed_long == 1 && q.rx[1].malformed_foreign == 1 &&
           q.rx[1].malformed == 3);
    assert(q.rx[1].accepted == 0 && q.rx[1].queued == 0 && q.rx[1].bytes == 0);
    assert(q.rx[0].malformed == 0 && q.rx[0].malformed_short == 0 && q.rx[0].malformed_long == 0 &&
           q.rx[0].malformed_foreign == 0);
    assert(q.rx[0].accepted == 3 && q.rx[0].queued == 3 && q.rx[0].bytes == 180);
    assert(q.rx_malformed() == 3 && q.rx_accepted() == 3);
    assert(q.rx_ring.count() == 3);
    assert(hca.ethernet_ip_stop(q) && hca.ethernet_destroy(q) && !q.live);
    assert(hca.stop() && !sim.buffers);
    puts("PASS malformed isolation: three charges on queue 1, queue 0 stays "
         "clean, counters move only for admitted frames");
}

// Reset: a freshly created and started pair sees none of the previous
// pair's classification counts.
__attribute__((noinline)) void ethernet_rx_malformed_reset() {
    RxPair p;
    p.open();
    Hca &hca = p.hca;
    auto &q = p.q;
    p.inject(0, 59);
    p.inject(1, 60, 0, 0, 2, 0x90);
    assert(hca.ethernet_ip_rx_poll(q));
    p.inject(1, 60, 0, 0, 2, 0x91);
    readdress(p, 1, uint8_t(hca.mac[5] ^ 0x33));
    p.inject(0, 60); // foreign on queue 1
    assert(hca.ethernet_ip_rx_poll(q));
    assert(q.rx[0].malformed_short == 1 && q.rx[1].malformed_foreign == 1);
    assert(hca.ethernet_ip_stop(q) && hca.ethernet_destroy(q) && !q.live);
    assert(hca.stop() && !sim.buffers);
    // The old pair keeps its counts; a fresh create+ip_start starts clean.
    assert(q.rx[0].malformed_short == 1 && q.rx[1].malformed_foreign == 1);
    RxPair fresh;
    fresh.open();
    for (const auto &rx : fresh.q.rx)
        assert(rx.malformed_short == 0 && rx.malformed_long == 0 && rx.malformed_foreign == 0 && rx.malformed == 0);
    assert(fresh.hca.ethernet_ip_stop(fresh.q) && fresh.hca.ethernet_destroy(fresh.q) && !fresh.q.live);
    assert(fresh.hca.stop() && !sim.buffers);
    puts("PASS malformed reset: create and ip_start zero all three "
         "classification counters on both queues");
}

// ---- Ethernet UAR doorbell partition ----

// With two Ethernet UAR pages the pair is split: RX 1's CQ is created on the
// second page and armed through it, while RX 0 and TX stay on the first. The
// two fake windows record stores separately, and each arm word carries that
// queue's own consumer and generation.
__attribute__((noinline)) void ethernet_uar_partition_two_pages() {
    MsixRig rig(true);
    Hca &hca = rig.hca;
    assert(hca.has_ethernet_uar() && hca.ethernet_uar_partitioned());
    assert(sim.eth_uar2_configs == 1 && sim.eth_uar2_offset >= 16384 && sim.eth_uar2_offset != sim.eth_uar0_offset);
    const uint32_t page0 = sim.eth_uar0_offset >> 14, page1 = sim.eth_uar2_offset >> 14;
    Hca::EthernetQueues q;
    assert(hca.ethernet_create(q, 0, 1) && !q.rx[0].uar2 && q.rx[1].uar2);
    assert(sim.cq_uar.at(q.tx[0].cq.object.id) == page0 && sim.cq_uar.at(q.rx[0].cq.object.id) == page0 &&
           sim.cq_uar.at(q.rx[1].cq.object.id) == page1);
    q.rx[0].consumer = 5;
    q.rx[1].consumer = 6;
    q.tx[0].consumer = 7;
    sim.uar.words[0x20 / 8] = ~0ull;
    sim.uar2.words[0x20 / 8] = ~0ull; // poison arm slots
    assert(hca.ethernet_cq_arm(q, true, false));
    assert(rig.reg(0x20) == 5u && rig.reg(0x24) == q.rx[0].cq.object.id);   // RX 0: page 0
    assert(rig.reg2(0x20) == 6u && rig.reg2(0x24) == q.rx[1].cq.object.id); // RX 1: page 1
    // A completion on each receive queue lifts its generation by one.
    bool rx = false, tx = false;
    rig.inject_eq(q, 0, 0, 0, q.rx[0].cq.object.id, 0);
    rig.inject_eq(q, 1, 0, 0, q.rx[1].cq.object.id, 0);
    assert(hca.ethernet_eq_drain(q, 0, rx, tx) == 1 && rx);
    assert(hca.ethernet_eq_drain(q, 1, rx, tx) == 1 && rx);
    sim.uar.words[0x20 / 8] = ~0ull;
    sim.uar2.words[0x20 / 8] = ~0ull;
    assert(hca.ethernet_cq_arm(q, true, true));
    // TX lands last on page 0, generation 0 (it saw no completion); RX 1
    // carries generation 1 on page 1; the arm records in CQ memory match.
    assert(rig.reg(0x20) == 7u && rig.reg(0x24) == q.tx[0].cq.object.id);
    assert(rig.reg2(0x20) == ((1u << 28) | 6u) && rig.reg2(0x24) == q.rx[1].cq.object.id);
    assert(rig.arm_word(q.rx[0].cq) == (1u << 28 | 5u) && rig.arm_word(q.rx[1].cq) == (1u << 28 | 6u) &&
           rig.arm_word(q.tx[0].cq) == 7u);
    assert(hca.ethernet_destroy(q) && hca.stop() && !sim.buffers);
    assert(hca.transport.resources == 0);
    puts("PASS UAR partition: RX 1 arms through page 1 with its own consumer and "
         "generation, RX 0 and TX through page 0");
}

// The firmware refuses the second UAR allocation: no partition, RX 1's CQ is
// created on the first page and every arm goes through it.
__attribute__((noinline)) void ethernet_uar_partition_refused() {
    reset();
    Hca hca;
    hca.user_queues_requested = true;
    sim.fail_uar_allocation = 3; // kernel UAR, first Ethernet UAR, then this
    assert(hca.attach_and_start(nullptr, nullptr));
    sim.fail_uar_allocation = 0;
    assert(hca.has_ethernet_uar() && !hca.ethernet_uar_partitioned());
    assert(sim.eth_uar2_configs == 0);
    Hca::EthernetQueues q;
    assert(hca.ethernet_create(q, 0, 1) && !q.rx[0].uar2 && !q.rx[1].uar2);
    assert(sim.cq_uar.at(q.rx[1].cq.object.id) == sim.eth_uar0_offset >> 14);
    const auto *bar = reinterpret_cast<const uint8_t *>(sim.uar.words.data());
    q.rx[1].consumer = 2;
    sim.uar.words[0x20 / 8] = ~0ull;
    assert(hca.ethernet_cq_arm(q, true, false));
    assert(cx5::read_be32(bar + 0x20) == 2u && cx5::read_be32(bar + 0x24) == q.rx[1].cq.object.id);
    assert(sim.uar2.words[0x20 / 8] == 0); // second page untouched
    assert(hca.ethernet_destroy(q) && hca.stop() && !sim.buffers);
    assert(hca.transport.resources == 0);
    puts("PASS UAR partition refused: allocation refusal keeps RX 1 on page 0 "
         "and every arm on page 0");
}

// Stop releases both pages with the resources counter back to zero, and a
// second page that was allocated but could not be mapped is deallocated
// during start: the start/stop cycle holds nothing behind it.
// The dangerous path: the second page was allocated, its mapping was refused,
// and the compensating DEALLOC_UAR was refused too. Startup must abort with
// the page still owned and never handed to a queue; a later stop() releases
// exactly that page. Quarantine aborts the same decision even when the page
// never became live. The final block pins the failed-startup contract and is
// deliberately red until ethernet_uar_partitioned() reports mappedness rather
// than ownership and the half-started pair refuses queue creation.
__attribute__((noinline)) void ethernet_uar_partition_release_refused() {
    reset();
    Hca hca;
    hca.user_queues_requested = true;
    sim.fail_eth_uar2 = true;
    sim.fail_next_dealloc_uar = true;
    assert(!hca.attach_and_start(nullptr, nullptr) && hca.startup_error != 0);
    sim.fail_eth_uar2 = false;
    sim.fail_next_dealloc_uar = false;
    // The refused page stays owned: kernel UAR, first Ethernet UAR, and it.
    assert(hca.transport.resources == 3 && sim.objects.size() == 3);
    // stop() counts the live-but-unmapped page in its owned tally and frees it.
    assert(hca.stop() && hca.transport.resources == 0 && sim.objects.empty() && !sim.buffers);
    // Quarantine with no live page at all: the second allocation times out.
    reset();
    Hca hca2;
    hca2.user_queues_requested = true;
    sim.fail_uar_allocation = 3;
    sim.timeout = true;
    assert(!hca2.attach_and_start(nullptr, nullptr));
    assert(!hca2.ethernet_uar_partitioned());
    sim.timeout = false;
    sim.removed = true;
    assert(hca2.stop() && hca2.transport.resources == 0 && !sim.buffers);
    sim.removed = false;
    // The contract, deliberately last so every group above reports: a page
    // that was never mapped must not report as a partition, and no queue may
    // be built on a pair whose startup aborted.
    reset();
    Hca failed;
    failed.user_queues_requested = true;
    sim.fail_eth_uar2 = true;
    sim.fail_next_dealloc_uar = true;
    assert(!failed.attach_and_start(nullptr, nullptr));
    sim.fail_eth_uar2 = false;
    sim.fail_next_dealloc_uar = false;
    assert(!failed.ethernet_uar_partitioned());
    Hca::EthernetQueues q;
    assert(!failed.ethernet_create(q, 0, 1) && !q.owned);
    assert(failed.stop() && !sim.buffers);
    puts("PASS refused second-UAR release: startup aborts owning the page, stop "
         "frees it, quarantine aborts with or without a live page");
}
__attribute__((noinline)) void ethernet_uar_partition_release() {
    {
        MsixRig rig(true);
        Hca &hca = rig.hca;
        assert(hca.ethernet_uar_partitioned() && hca.transport.resources > 0);
        assert(hca.stop() && hca.transport.resources == 0 && sim.objects.empty());
    }
    reset();
    Hca hca;
    hca.user_queues_requested = true;
    sim.fail_eth_uar2 = true; // allocation wins, mapping fails
    assert(hca.attach_and_start(nullptr, nullptr));
    sim.fail_eth_uar2 = false;
    assert(!hca.ethernet_uar_partitioned() && hca.has_ethernet_uar());
    assert(sim.eth_uar2_configs == 0);
    // A leaked second-UAR object would trip the stop() resources gate.
    assert(hca.stop() && hca.transport.resources == 0 && sim.objects.empty());
    puts("PASS UAR partition release: stop frees both pages, a refused mapping "
         "is deallocated at start, resources return to zero");
}

// ---- Stage 5 slice 3: RSS activation ----

// The capability word reports the indirect-table size limit at its own bit,
// distinct from the RQT-count field.
__attribute__((noinline)) void ethernet_caps_rqt_size() {
    reset();
    Hca hca;
    assert(hca.attach_and_start(nullptr, nullptr));
    Hca::EthernetCaps caps;
    assert(hca.query_ethernet_caps(caps) && caps.valid && caps.log_max_rqt_size == 1);
    sim.eth_log_max_rqt_size = 0;
    Hca::EthernetCaps none;
    assert(hca.query_ethernet_caps(none) && none.log_max_rqt_size == 0);
    sim.eth_log_max_rqt_size = 5;
    Hca::EthernetCaps big;
    assert(hca.query_ethernet_caps(big) && big.log_max_rqt_size == 5);
    assert(hca.stop() && !sim.buffers);
    puts("PASS caps: log_max_rqt_size round-trips 0, 1 and 5 from the caps word");
}

// RSS creation and steering: the pair owns an RQT over both RQs, an indirect
// Toeplitz TIR and a direct fallback; steering installs the IPv4-TCP group
// over 0..7 first and the MAC group over 8..31, one TCP entry forwards to
// the indirect TIR and every MAC rule to the fallback; unsteer removes both
// groups; the rss=false pair keeps exactly the old single-group, one-TIR
// shape. Both pairs unwind to the object baseline.
__attribute__((noinline)) void ethernet_rss_activation() {
    reset();
    Hca hca;
    assert(hca.attach_and_start(nullptr, nullptr));
    const size_t objects = sim.objects.size(), buffers = sim.buffers;
    // rss=false: the rollback path, unchanged.
    Hca::EthernetQueues direct;
    assert(hca.ethernet_create(direct) && !direct.rss);
    assert(direct.fail_reason == 0 && direct.failed_rqt == 0);
    assert(direct.tir.live && !direct.rqt.live && !direct.tir_fallback.live);
    assert(sim.objects.size() == objects + 11);
    Hca::EthernetSteering st_direct;
    assert(hca.ethernet_steer(st_direct, direct, cx5::EthernetSteeringScope::ipv4));
    assert(!st_direct.group_l4.live && st_direct.group.live);
    assert(sim.flow_groups.size() == 1 && !sim.flow_groups[0].ip_proto && sim.flow_groups[0].first == 0 &&
           sim.flow_groups[0].last == cx5::ethernet_flow_entry_limit - 1);
    assert(sim.flow_group_first == 0 && sim.flow_group_last == cx5::ethernet_flow_entry_limit - 1);
    bool all_direct = true;
    for (const auto &fte : sim.ftes)
        if (fte.second.tirn != direct.tir.id) all_direct = false;
    assert(all_direct && sim.ftes.size() == st_direct.entry_count);
    const uint32_t direct_entries = st_direct.entry_count;
    assert(hca.ethernet_unsteer(st_direct) && !st_direct.owned);
    assert(sim.objects.size() == objects + 11); // table and group destroyed
    assert(hca.ethernet_destroy(direct) && !direct.live);
    assert(sim.objects.size() == objects && sim.buffers == buffers);

    // rss=true: RQT + indirect TIR + direct fallback.
    Hca::EthernetQueues pair;
    assert(hca.ethernet_create(pair, 0xff, 0xff, true) && pair.rss);
    assert(pair.fail_reason == 0 && pair.failed_rqt == 0);
    assert(pair.rqt.live && pair.rqt.id && pair.tir.live && pair.tir_fallback.live &&
           pair.tir.id != pair.tir_fallback.id);
    assert(sim.objects.size() == objects + 16); // + RQT + fallback + 3 spread TIRs
    Hca::EthernetSteering st;
    assert(hca.ethernet_steer(st, pair, cx5::EthernetSteeringScope::ipv4));
    assert(st.group_l4.live && st.group.live && st.owned);
    const size_t groups0 = 1; // the direct pair logged one
    assert(sim.flow_groups.size() == groups0 + 2);
    assert(sim.flow_groups[groups0].ip_proto && sim.flow_groups[groups0].first == 0 &&
           sim.flow_groups[groups0].last == cx5::ethernet_l4_entry_last);
    assert(!sim.flow_groups[groups0 + 1].ip_proto &&
           sim.flow_groups[groups0 + 1].first == cx5::ethernet_mac_entry_first &&
           sim.flow_groups[groups0 + 1].last == cx5::ethernet_flow_entry_limit - 1);
    // The IPv4 TCP and UDP rules own indices 0 and 1, each with its own
    // indirect TIR; every MAC rule sits at index 8..31 and forwards to the
    // fallback.
    auto l4_rule = [&](uint16_t index, uint16_t type, uint8_t protocol, uint32_t tirn) {
        return sim.ftes.count(index) && sim.ftes.at(index).ethertype == type &&
               sim.ftes.at(index).ip_protocol == protocol && sim.ftes.at(index).tirn == tirn &&
               !memcmp(sim.ftes.at(index).mac, hca.mac, 6);
    };
    assert(l4_rule(0, cx5::ethernet_ipv4_ethertype, 6, pair.tir.id));
    assert(l4_rule(1, cx5::ethernet_ipv4_ethertype, 17, pair.tir_spread[1].id));
    bool mac_ok = true;
    unsigned l4 = 0;
    for (const auto &fte : sim.ftes) {
        if (fte.first <= 1) {
            ++l4;
            continue;
        }
        if (fte.second.ip_protocol) mac_ok = false;
        if (fte.first < cx5::ethernet_mac_entry_first || fte.second.tirn != pair.tir_fallback.id) mac_ok = false;
    }
    assert(l4 == 2 && mac_ok && sim.ftes.size() == st.entry_count && st.entry_count == direct_entries + 2);
    // A later multicast join is a MAC rule: fallback TIR, high index.
    const uint8_t group[6] = {0x01, 0x00, 0x5e, 0, 0, 9};
    const uint32_t before_join = st.entry_count;
    assert(hca.ethernet_multicast_add(st, group) && st.entry_count == before_join + 1);
    bool joined = false;
    for (const auto &fte : sim.ftes)
        if (fte.second.tirn == pair.tir_fallback.id && fte.second.mac[5] == 9) joined = true;
    assert(joined);
    // Unsteer destroys both groups and the table.
    const size_t steered = sim.objects.size();
    assert(hca.ethernet_unsteer(st) && !st.owned && sim.ftes.empty());
    assert(sim.objects.size() == steered - 3);
    // The full scope adds the IPv6 pair; ICMPv6 and multicast stay on the
    // fallback, and the L4 range still has room for four more rules.
    assert(hca.ethernet_steer(st, pair, cx5::EthernetSteeringScope::ipv6));
    assert(l4_rule(0, cx5::ethernet_ipv4_ethertype, 6, pair.tir.id));
    assert(l4_rule(1, cx5::ethernet_ipv4_ethertype, 17, pair.tir_spread[1].id));
    assert(l4_rule(2, cx5::ethernet_ipv6_ethertype, 6, pair.tir_spread[0].id));
    assert(l4_rule(3, cx5::ethernet_ipv6_ethertype, 17, pair.tir_spread[2].id));
    for (const auto &fte : sim.ftes)
        assert(fte.first < 4 || (fte.first >= cx5::ethernet_mac_entry_first &&
                                 fte.second.tirn == pair.tir_fallback.id && !fte.second.ip_protocol));
    const uint8_t group6[6] = {0x33, 0x33, 0, 0, 0, 9};
    assert(hca.ethernet_multicast_add(st, group6) && hca.ethernet_multicast_remove(st, group6));
    assert(sim.ftes.count(2) && sim.ftes.count(3)); // a leave keeps the L4 rules
    assert(hca.ethernet_unsteer(st) && sim.ftes.empty());
    // Teardown: RQT and every TIR go before the queues; everything unwinds.
    assert(hca.ethernet_destroy(pair) && !pair.live);
    assert(sim.objects.size() == objects && sim.buffers == buffers);
    assert(hca.stop() && !sim.buffers);
    puts("PASS RSS activation: RQT + four indirect TIRs + fallback, unfragmented "
         "TCP and UDP rules for both IP versions in the L4 group 0..7, MAC group 8..31 to the fallback, both unwind "
         "clean");
}

// Capability fallback: an explicit rss request must not build the scaling
// machinery on firmware whose RQT size limit cannot describe two queues.
// log_max_rqt_size is log2 entries: 0 cannot, 1 (two entries) can.
__attribute__((noinline)) void ethernet_rss_caps_fallback() {
    reset();
    Hca hca;
    assert(hca.attach_and_start(nullptr, nullptr));
    const size_t objects = sim.objects.size(), buffers = sim.buffers;
    sim.eth_log_max_rqt_size = 0;
    Hca::EthernetQueues q;
    assert(hca.ethernet_create(q, 0xff, 0xff, true));
    assert(!q.rss && q.tir.live && !q.rqt.live && !q.tir_fallback.live);
    assert(q.fail_reason == 0 && q.failed_rqt == 0); // fallback is not a failure
    assert(sim.objects.size() == objects + 11);
    Hca::EthernetSteering st;
    assert(hca.ethernet_steer(st, q, cx5::EthernetSteeringScope::ipv4));
    assert(!st.group_l4.live && sim.flow_group_first == 0 && sim.flow_group_last == cx5::ethernet_flow_entry_limit - 1);
    assert(hca.ethernet_unsteer(st) && hca.ethernet_destroy(q) && !q.live);
    assert(sim.objects.size() == objects && sim.buffers == buffers);
    // The boundary: one bit of table size is enough for the two-entry RQT.
    sim.eth_log_max_rqt_size = 1;
    Hca::EthernetQueues pair;
    assert(hca.ethernet_create(pair, 0xff, 0xff, true) && pair.rss);
    assert(pair.fail_reason == 0 && pair.failed_rqt == 0);
    assert(pair.rqt.live && pair.tir_fallback.live && sim.objects.size() == objects + 16);
    assert(hca.ethernet_destroy(pair) && !pair.live);
    assert(sim.objects.size() == objects && sim.buffers == buffers);
    assert(hca.stop() && !sim.buffers);
    puts("PASS RSS capability fallback: rss=true with log_max_rqt_size 0 stays "
         "direct, 1 activates");
}

// The hash configuration the driver asks firmware for: Toeplitz over an
// unfragmented IPv4 TCP selector, and the fixed key that keeps a flow on
// its queue across restarts. The fallback TIR must stay direct to queue 0.
__attribute__((noinline)) void ethernet_rss_hash_config() {
    reset();
    Hca hca;
    assert(hca.attach_and_start(nullptr, nullptr));
    Hca::EthernetQueues pair;
    assert(hca.ethernet_create(pair, 0xff, 0xff, true) && pair.rss);
    assert(pair.fail_reason == 0 && pair.failed_rqt == 0);
    assert(sim.tir_indirect_disp == 1 && sim.tir_hash_fn == 2);
    // One hashing TIR per header pair, all on the same table: IPv4 TCP, then
    // (after the direct fallback) IPv6 TCP, IPv4 UDP and IPv6 UDP.
    assert(sim.tir_creates.size() == 5 && sim.tir_creates[1].disp == 0);
    const unsigned want[5][2] = {{0, 0}, {9, 9}, {1, 0}, {0, 1}, {1, 1}};
    for (unsigned i : {0u, 2u, 3u, 4u}) {
        const auto &t = sim.tir_creates[i];
        assert(t.disp == 1 && t.target == pair.rqt.id && t.selected == 0x0f);
        assert(t.l3 == want[i][0] && t.l4 == want[i][1]);
    }
    assert(sim.tir_creates[2].id == pair.tir_spread[0].id && sim.tir_creates[3].id == pair.tir_spread[1].id &&
           sim.tir_creates[4].id == pair.tir_spread[2].id);
    assert(sim.tir_symmetric == 0);
    assert(sim.tir_indirect_table == pair.rqt.id);
    static const uint8_t key[40] = {0x6d, 0x5a, 0x56, 0xda, 0x25, 0x5b, 0x0e, 0xc2, 0x41, 0x67, 0x25, 0x3d, 0x43, 0xa3,
                                    0x8f, 0xb0, 0xd0, 0xca, 0x2b, 0xcb, 0xae, 0x7b, 0x30, 0xb4, 0x77, 0xcb, 0x2d, 0xae,
                                    0x3d, 0x0e, 0x4f, 0x4f, 0x3d, 0x3d, 0x0f, 0x3f, 0x3f, 0x3f, 0x3f, 0x3f};
    assert(!memcmp(sim.tir_key.data(), key, sizeof key));
    // The fallback is the only direct TIR created, naming queue 0.
    assert(sim.tir_direct_inline == pair.rx[0].rq.id);
    assert(hca.ethernet_destroy(pair) && !pair.live);
    assert(hca.stop() && !sim.buffers);
    puts("PASS RSS hash configuration: Toeplitz, selector 0x0f for TCP and UDP over IPv4 and IPv6, the "
         "fixed 40-byte key, and a direct fallback to queue 0");
}

// The failure diagnostic: the first RSS step firmware refuses is recorded as
// the reason, and the RQT id is captured from the live object before the
// unwind clears it. A refused CREATE_RQT leaves no id behind; a refused
// CREATE_TIR happens after the RQT exists, so the reason names it.
__attribute__((noinline)) void ethernet_rss_fail_reasons() {
    reset();
    Hca hca;
    assert(hca.attach_and_start(nullptr, nullptr));
    const size_t objects = sim.objects.size(), buffers = sim.buffers;
    sim.fail_opcode = 0x916; // refuse CREATE_RQT
    Hca::EthernetQueues no_rqt;
    assert(!hca.ethernet_create(no_rqt, 0xff, 0xff, true) && !no_rqt.live);
    assert(no_rqt.fail_reason == 2 && no_rqt.failed_rqt == 0 && no_rqt.last_error.opcode == 0x916);
    sim.fail_opcode = 0;
    assert(sim.objects.size() == objects && sim.buffers == buffers);
    // A refused spread TIR fails the whole pair and leaves nothing behind.
    for (unsigned nth = 3; nth <= 5; ++nth) {
        sim.tir_create_count = 0;
        sim.create_tir_fails_at = nth;
        Hca::EthernetQueues partial;
        assert(!hca.ethernet_create(partial, 0xff, 0xff, true) && !partial.live && !partial.owned);
        assert(partial.fail_reason == 12 && partial.failed_rqt && partial.last_error.opcode == 0x900);
        for (const auto &tir : partial.tir_spread)
            assert(!tir.live);
        assert(!hca.transport.quarantined);
        assert(sim.objects.size() == objects && sim.buffers == buffers);
    }
    sim.create_tir_fails_at = 0;
    sim.fail_opcode = 0x900; // refuse the indirect TIR
    Hca::EthernetQueues no_tir;
    assert(!hca.ethernet_create(no_tir, 0xff, 0xff, true) && !no_tir.live);
    assert(no_tir.fail_reason == 5 && no_tir.failed_rqt && no_tir.last_error.opcode == 0x900);
    sim.fail_opcode = 0;
    assert(sim.objects.size() == objects && sim.buffers == buffers);
    // The direct pair never enters the RQT block: reason and id stay zero.
    Hca::EthernetQueues direct;
    assert(hca.ethernet_create(direct, 0xff, 0xff, false) && !direct.rss && direct.fail_reason == 0 &&
           direct.failed_rqt == 0);
    assert(hca.ethernet_destroy(direct) && !direct.live);
    assert(sim.objects.size() == objects && sim.buffers == buffers);
    assert(hca.stop() && !sim.buffers);
    puts("PASS RSS failure reasons: RQT refusal records reason 2 with no id, "
         "TIR refusal records reason 5 with the live RQT id, clean create stays 0");
}

// The transmit pipeline over one queue's pool: fill the window and
// refuse a ninth post, per-slot confirmed lengths across completion mapping
// (including slot reuse), duplicate/stale CQEs, an error CQE mid-batch, slot
// payload isolation under later posts, stop with a full window and restart
// at zero, the pool MKey page list, and one MSI-X event refilling several
// slots.
__attribute__((noinline)) void ethernet_tx_pipeline() {
    constexpr uint32_t slots = Hca::EthernetQueues::tx_slots, stride = Hca::EthernetQueues::tx_stride;
    static_assert(slots == Hca::TxQueue::slots && stride == 65536, "pipeline geometry");
    constexpr uint32_t more = 4, frames = slots + more;
    struct Pipe {
        Hca hca;
        Hca::EthernetQueues q;
        WireSource src;
        uint16_t lens[Hca::TxQueue::slots + 4];
        uint16_t bytes = 0;
        const uint8_t broadcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
        void open() {
            for (unsigned i = 0; i < Hca::TxQueue::slots + 4; ++i)
                lens[i] = uint16_t(64 + 8 * i); // all distinct
            assert(hca.attach_and_start(nullptr, nullptr));
            assert(hca.configure_ethernet_mtu(9000));
            assert(hca.ethernet_create(q) && q.live);
            assert(hca.ethernet_ip_start(q, 9000));
        }
        void stage(uint32_t i, uint8_t tag) {
            build_ip_frame(src.bytes, lens[i], broadcast, hca.mac, cx5::ethernet_ipv4_ethertype);
            memset(src.bytes + 14, tag, lens[i] - 14);
            src.length = lens[i];
            assert(hca.ethernet_ip_tx_enqueue(q, src.source(), bytes) == Hca::EthernetTxResult::ok && bytes == lens[i]);
        }
        bool post_one() {
            uint16_t n = 0;
            const uint8_t *frame = hca.ethernet_ip_tx_ready(q, n);
            if (!frame) return false;
            memcpy(hca.ethernet_ip_tx_buffer(q), frame, n);
            if (!hca.ethernet_ip_tx_post(q, n)) return false;
            hca.ethernet_ip_tx_retire(q);
            return true;
        }
        uint32_t pump() {
            uint32_t posted = 0;
            while (post_one())
                ++posted;
            return posted;
        }
        void complete(uint32_t count, uint8_t opcode = uint8_t(cx5::ethernet_cqe_req)) {
            for (uint32_t i = 0; i < count; ++i)
                ethernet_completion(q.tx[0].cq, q.tx[0].completed + i, 0, uint16_t(q.tx[0].completed + i), opcode,
                                    Hca::TxQueue::cq_log);
            assert(hca.ethernet_ip_tx_complete(q));
        }
        uint64_t wqe_dma(uint32_t index) const {
            return cx5::read_be64(q.tx[0].sq_page.cpu +
                                  uint64_t(index & (Hca::TxQueue::sq_blocks - 1)) * cx5::ethernet_wqe_bytes + 56);
        }
        uint8_t *slot(uint32_t s) { return q.tx[0].pool.cpu + uint64_t(s) * Hca::EthernetQueues::tx_stride; }
        void close() {
            assert(hca.ethernet_ip_stop(q) && hca.ethernet_destroy(q));
            assert(hca.stop() && !sim.buffers);
        }
    };

    // The last CREATE_MKEY of ip_start is the transmit pool: one key over
    // exactly 128 KiB, every 4 KiB page listed, starting at the pool base.
    {
        // ~1 MiB per rig (the queue struct embeds its rings): keep it off the
        // shared stack frame of this function.
        reset();
        std::unique_ptr<Pipe> rig_owner(new Pipe);
        Pipe &rig = *rig_owner;
        rig.open();
        assert(sim.mkey_start == rig.q.tx[0].pool.dma);
        assert(sim.mkey_length == uint64_t(slots) * stride);
        assert(sim.mkey_pages.size() == slots * stride / 4096);
        for (size_t page = 0; page < sim.mkey_pages.size(); ++page)
            assert(sim.mkey_pages[page] == rig.q.tx[0].pool.dma + uint64_t(page) * 4096);
        assert(rig.hca.ethernet_ip_tx_credit(rig.q) == slots); // fresh window
        rig.close();
    }

    // Fill the window, refuse a ninth post, complete three, refill three.
    {
        // ~1 MiB per rig (the queue struct embeds its rings): keep it off the
        // shared stack frame of this function.
        reset();
        std::unique_ptr<Pipe> rig_owner(new Pipe);
        Pipe &rig = *rig_owner;
        rig.open();
        // The staging ring holds one window: stage it, post it, stage more.
        for (uint32_t frame = 0; frame < slots; ++frame)
            rig.stage(frame, uint8_t(0xa0 + frame));
        uint32_t posted = 0;
        while (rig.post_one())
            ++posted;
        for (uint32_t frame = slots; frame < frames; ++frame)
            rig.stage(frame, uint8_t(0xa0 + frame));
        assert(posted == slots && rig.q.tx[0].sent == slots && rig.q.tx[0].completed == 0);
        assert(rig.hca.ethernet_ip_tx_credit(rig.q) == 0);
        uint16_t probe = 99;
        assert(!rig.hca.ethernet_ip_tx_ready(rig.q, probe) && !probe);
        assert(!rig.hca.ethernet_ip_tx_post(rig.q, 60)); // one more post is refused
        assert(rig.q.tx[0].sent == slots && !rig.q.tx[0].errors && rig.q.tx[0].live &&
               rig.q.tx[0].ring.count() == more); // refusal changes nothing
        rig.complete(3);
        assert(rig.q.tx[0].completed == 3 && rig.q.tx[0].done_packets == 3 &&
               rig.q.tx[0].done_bytes == uint32_t(rig.lens[0] + rig.lens[1] + rig.lens[2]));
        assert(rig.hca.ethernet_ip_tx_credit(rig.q) == 3);
        assert(rig.pump() == 3); // refill exactly three
        assert(rig.q.tx[0].sent == slots + 3 && rig.q.tx[0].ring.count() == 1 &&
               rig.hca.ethernet_ip_tx_credit(rig.q) == 0);
        for (unsigned guard = 0; guard < 16 && (rig.q.tx[0].completed < rig.q.tx[0].sent || rig.q.tx[0].ring.count());
             ++guard) {
            if (rig.q.tx[0].completed < rig.q.tx[0].sent) rig.complete(rig.q.tx[0].sent - rig.q.tx[0].completed);
            rig.pump();
        }
        uint32_t total = 0;
        for (unsigned i = 0; i < frames; ++i)
            total += rig.lens[i];
        assert(rig.q.tx[0].sent == frames && rig.q.tx[0].completed == frames && !rig.q.tx[0].errors &&
               rig.q.tx[0].done_packets == frames && rig.q.tx[0].done_bytes == total);
        rig.close();
    }

    // Completion mapping through slot reuse: every confirmed total is the
    // exact prefix sum, so a byte credited from the wrong slot is detectable;
    // then a CQE that skips ahead faults without confirming.
    {
        // ~1 MiB per rig (the queue struct embeds its rings): keep it off the
        // shared stack frame of this function.
        reset();
        std::unique_ptr<Pipe> rig_owner(new Pipe);
        Pipe &rig = *rig_owner;
        rig.open();
        for (uint32_t frame = 0; frame < slots; ++frame)
            rig.stage(frame, uint8_t(frame));
        for (uint32_t i = 0; i < slots; ++i)
            assert(rig.post_one());
        for (uint32_t frame = slots; frame < slots + 2; ++frame)
            rig.stage(frame, uint8_t(frame));
        rig.complete(2);
        uint32_t done = uint32_t(rig.lens[0] + rig.lens[1]);
        assert(rig.q.tx[0].done_bytes == done);
        assert(rig.pump() == 2); // the two frames past the window reuse slots 0,1
        assert(rig.q.tx[0].sent == slots + 2 &&
               rig.wqe_dma(slots) == rig.q.tx[0].pool.dma + cx5::ethernet_l2_header_bytes &&
               rig.wqe_dma(slots + 1) == rig.q.tx[0].pool.dma + stride + cx5::ethernet_l2_header_bytes);
        for (uint32_t c = 2; c < slots + 2; ++c) { // non-contiguous slot order across reuse
            rig.complete(1);
            done += rig.lens[c];
            assert(rig.q.tx[0].done_bytes == done && rig.q.tx[0].done_packets == c + 1);
        }
        assert(!rig.q.tx[0].errors);
        rig.stage(0, 0x77);
        assert(rig.post_one()); // one more outstanding
        ethernet_completion(rig.q.tx[0].cq, rig.q.tx[0].consumer, 0, uint16_t(rig.q.tx[0].consumer + 2),
                            uint8_t(cx5::ethernet_cqe_req), Hca::TxQueue::cq_log);
        assert(!rig.hca.ethernet_ip_tx_service(rig.q)); // a skip-ahead CQE faults
        assert(rig.q.tx[0].fault && !rig.q.tx[0].live && rig.q.tx[0].errors == 1 &&
               rig.q.tx[0].completed == slots + 2 && rig.q.tx[0].done_packets == slots + 2 &&
               rig.q.tx[0].done_bytes == done);
        rig.close();
    }

    // A duplicate or stale CQE landing after its slot was reused: it names a
    // retired counter, so nothing retires, nothing confirms and the window
    // freezes with the reused slot's payload intact.
    for (unsigned kind = 0; kind < 2; ++kind) {
        // ~1 MiB per rig (the queue struct embeds its rings): keep it off the
        // shared stack frame of this function.
        reset();
        std::unique_ptr<Pipe> rig_owner(new Pipe);
        Pipe &rig = *rig_owner;
        rig.open();
        for (uint32_t frame = 0; frame < slots; ++frame)
            rig.stage(frame, 0x50);
        for (uint32_t i = 0; i < slots; ++i)
            assert(rig.post_one());
        rig.complete(slots); // the whole window retires; slots are all free
        rig.stage(slots, 0x50);
        assert(rig.q.tx[0].done_packets == slots && rig.post_one()); // slot 0 reused
        const uint32_t frozen = rig.q.tx[0].done_bytes;
        ethernet_completion(rig.q.tx[0].cq, rig.q.tx[0].consumer, 0, uint16_t(kind ? 0 : slots - 1),
                            uint8_t(cx5::ethernet_cqe_req), Hca::TxQueue::cq_log);
        assert(!rig.hca.ethernet_ip_tx_service(rig.q));
        assert(rig.q.tx[0].fault && !rig.q.tx[0].live && rig.q.tx[0].errors == 1 && rig.q.tx[0].completed == slots &&
               rig.q.tx[0].done_packets == slots &&
               rig.q.tx[0].done_bytes == frozen); // the reused slot's bytes never double
        rig.close();
    }

    // An error CQE mid-batch: the earlier successes in the same poll retire
    // with their own slot lengths, the error faults the queue and confirms
    // nothing for the outstanding remainder, ever.
    {
        // ~1 MiB per rig (the queue struct embeds its rings): keep it off the
        // shared stack frame of this function.
        reset();
        std::unique_ptr<Pipe> rig_owner(new Pipe);
        Pipe &rig = *rig_owner;
        rig.open();
        for (uint32_t frame = 0; frame < slots; ++frame)
            rig.stage(frame, 0x30);
        for (uint32_t i = 0; i < slots; ++i)
            assert(rig.post_one());
        for (uint32_t i = 0; i < 3; ++i)
            ethernet_completion(rig.q.tx[0].cq, i, 0, uint16_t(i), uint8_t(cx5::ethernet_cqe_req),
                                Hca::TxQueue::cq_log);
        ethernet_completion(rig.q.tx[0].cq, 3, 0, 3, uint8_t(13), Hca::TxQueue::cq_log); // REQ_ERR at the fourth
        assert(!rig.hca.ethernet_ip_tx_service(rig.q));
        const uint32_t prefix = uint32_t(rig.lens[0] + rig.lens[1] + rig.lens[2]);
        assert(rig.q.tx[0].completed == 3 && rig.q.tx[0].done_packets == 3 && rig.q.tx[0].done_bytes == prefix);
        assert(rig.q.tx[0].fault && !rig.q.tx[0].live && rig.q.tx[0].errors == 1);
        assert(!rig.hca.ethernet_ip_tx_service(rig.q)); // and stays frozen
        assert(rig.q.tx[0].completed == 3 && rig.q.tx[0].done_packets == 3 && rig.q.tx[0].done_bytes == prefix &&
               rig.q.tx[0].errors == 1);
        rig.close();
    }

    // Slot payload isolation: refilling the three completed slots must not
    // touch the payloads the firmware still owns, and earlier WQE addresses
    // must not move.
    {
        // ~1 MiB per rig (the queue struct embeds its rings): keep it off the
        // shared stack frame of this function.
        reset();
        std::unique_ptr<Pipe> rig_owner(new Pipe);
        Pipe &rig = *rig_owner;
        rig.open();
        std::vector<std::vector<uint8_t>> first;
        for (uint32_t frame = 0; frame < slots; ++frame) {
            rig.stage(frame, uint8_t(0x41 + frame));
            first.emplace_back(rig.src.bytes, rig.src.bytes + rig.lens[frame]);
        }
        for (uint32_t i = 0; i < slots; ++i)
            assert(rig.post_one());
        rig.complete(3);
        for (uint32_t frame = slots; frame < slots + 3; ++frame)
            rig.stage(frame, 0x60);
        assert(rig.pump() == 3);
        assert(rig.q.tx[0].sent == slots + 3);
        for (uint32_t s = 3; s < slots; ++s) // still outstanding: byte-identical payload
            assert(!memcmp(rig.slot(s), first[s].data(), first[s].size()));
        for (uint32_t s = 0; s < 3; ++s) { // refilled slots carry only the new frame
            assert(rig.slot(s)[14] == uint8_t(0x60) && rig.slot(s)[rig.lens[slots + s] - 1] == uint8_t(0x60));
            assert(rig.wqe_dma(slots + s) ==
                   rig.q.tx[0].pool.dma + uint64_t(s) * stride + cx5::ethernet_l2_header_bytes);
        }
        assert(rig.wqe_dma(3) ==
               rig.q.tx[0].pool.dma + 3 * uint64_t(stride) + cx5::ethernet_l2_header_bytes); // WQE 3 unmoved
        for (unsigned guard = 0; guard < 8 && rig.q.tx[0].completed < rig.q.tx[0].sent; ++guard) {
            for (uint32_t c = rig.q.tx[0].consumer; c < rig.q.tx[0].sent; ++c)
                ethernet_completion(rig.q.tx[0].cq, c, 0, uint16_t(c), uint8_t(cx5::ethernet_cqe_req),
                                    Hca::TxQueue::cq_log);
            assert(rig.hca.ethernet_ip_tx_service(rig.q));
        }
        uint32_t total = 0;
        for (unsigned i = 0; i < slots + 3; ++i)
            total += rig.lens[i];
        assert(rig.q.tx[0].completed == slots + 3 && rig.q.tx[0].done_packets == slots + 3 &&
               rig.q.tx[0].done_bytes == total); // each slot counted exactly once
        rig.close();
    }

    // Stop with the whole window outstanding, recreate on the same struct,
    // restart at zero: stale slot lengths from the dead generation can never
    // enter the confirmed totals.
    {
        // ~1 MiB per rig (the queue struct embeds its rings): keep it off the
        // shared stack frame of this function.
        reset();
        std::unique_ptr<Pipe> rig_owner(new Pipe);
        Pipe &rig = *rig_owner;
        rig.open();
        for (uint32_t frame = 0; frame < slots; ++frame)
            rig.stage(frame, 0x20);
        for (uint32_t i = 0; i < slots; ++i)
            assert(rig.post_one());
        assert(rig.q.tx[0].sent == slots && rig.q.tx[0].completed == 0 && rig.hca.ethernet_ip_tx_credit(rig.q) == 0);
        assert(rig.hca.ethernet_ip_stop(rig.q) && rig.hca.ethernet_destroy(rig.q));
        assert(rig.hca.ethernet_create(rig.q) && rig.hca.ethernet_ip_start(rig.q, 9000));
        assert(!rig.q.tx[0].sent && !rig.q.tx[0].completed && !rig.q.tx[0].producer && !rig.q.tx[0].consumer &&
               !rig.q.tx[0].done_packets && !rig.q.tx[0].done_bytes && !rig.q.tx[0].errors &&
               !rig.q.tx[0].ring.count() && rig.hca.ethernet_ip_tx_credit(rig.q) == slots);
        rig.stage(0, 0x11);
        assert(rig.post_one()); // the first post of the new life is slot 0
        assert(rig.wqe_dma(0) == rig.q.tx[0].pool.dma + cx5::ethernet_l2_header_bytes &&
               cx5::read_be32(rig.q.tx[0].sq_page.cpu + Hca::TxQueue::sq_bytes + cx5::ethernet_send_doorbell_offset) ==
                   1);
        rig.complete(1);
        assert(rig.q.tx[0].completed == 1 && rig.q.tx[0].done_packets == 1 &&
               rig.q.tx[0].done_bytes == rig.lens[0]); // its own bytes, not stale ones
        rig.close();
    }

    // One MSI-X event names the send CQ once; the single service pass that
    // follows retires three frames and refills three slots.
    {
        MsixRig rig(true);
        Hca &hca = rig.hca;
        assert(hca.configure_ethernet_mtu(9000));
        Hca::EthernetQueues q;
        assert(hca.ethernet_create(q, 0) && q.eq_live[0] && q.eq_vector[0] == 0);
        assert(hca.ethernet_ip_start(q, 9000));
        WireSource src;
        const uint8_t broadcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
        build_ip_frame(src.bytes, 60, broadcast, hca.mac, cx5::ethernet_ipv4_ethertype);
        src.length = 60;
        uint16_t bytes = 0;
        for (unsigned frame = 0; frame < slots; ++frame)
            assert(hca.ethernet_ip_tx_enqueue(q, src.source(), bytes) == Hca::EthernetTxResult::ok);
        assert(hca.ethernet_ip_tx_service(q)); // first pass fills the window
        for (unsigned frame = slots; frame < frames; ++frame)
            assert(hca.ethernet_ip_tx_enqueue(q, src.source(), bytes) == Hca::EthernetTxResult::ok);
        assert(q.tx[0].sent == slots && q.tx[0].ring.count() == more);
        for (uint32_t i = 0; i < 3; ++i)
            ethernet_completion(q.tx[0].cq, i, 0, uint16_t(i), uint8_t(cx5::ethernet_cqe_req), Hca::TxQueue::cq_log);
        rig.inject(q, 0, 0, q.tx[0].cq.object.id, 0); // exactly one completion event
        bool rx = false, tx = false;
        assert(hca.ethernet_eq_drain(q, 0, rx, tx) == 1 && tx && !rx);
        assert(hca.ethernet_ip_tx_service(q)); // one event refilled three slots
        assert(q.tx[0].completed == 3 && q.tx[0].sent == slots + 3 && q.tx[0].ring.count() == more - 3 &&
               q.tx[0].done_packets == 3);
        for (unsigned guard = 0; guard < 8 && (q.tx[0].completed < q.tx[0].sent || q.tx[0].ring.count()); ++guard) {
            for (uint32_t c = q.tx[0].consumer; c < q.tx[0].sent; ++c)
                ethernet_completion(q.tx[0].cq, c, 0, uint16_t(c), uint8_t(cx5::ethernet_cqe_req),
                                    Hca::TxQueue::cq_log);
            assert(hca.ethernet_ip_tx_service(q));
        }
        assert(q.tx[0].completed == frames && q.tx[0].done_packets == frames && q.tx[0].done_bytes == 60 * frames);
        assert(hca.ethernet_ip_stop(q) && hca.ethernet_destroy(q));
        assert(hca.stop() && !sim.buffers);
    }
    puts("PASS transmit pipeline of a full window: window, per-slot confirmations, stale/error CQEs, payload "
         "isolation, zero "
         "restart, pool page list, one-event refill");
}

void blueflame_shared_stress() {
    // Deterministic interleaving of the three users of one UAR: RC post,
    // ordinary Ethernet output, and a stage-off transition. The provider lock
    // is what serializes them in the kernel; this test models that contract.
    reset();
    Hca hca;
    assert(hca.start() && hca.blueflame_enabled);
    HardwareObject pd;
    HardwareCQ cq;
    HardwareQP qp;
    assert(hca.alloc_pd(pd) && hca.create_cq(cq) && hca.create_qp(qp, pd.id, cq, cq));
    connect(hca, qp);
    Hca::EthernetQueues queues;
    assert(hca.ethernet_create(queues));
    assert(hca.ethernet_ip_start(queues, 1500));
    WireSource source;
    source.length = 60;
    for (unsigned index = 0; index < 60; ++index)
        source.bytes[index] = uint8_t(index);
    uint16_t bytes = 0;
    for (unsigned iteration = 0; iteration < 100; ++iteration) {
        // RC post under the shared UAR.
        assert(hca.post(qp, 0x1000 + iteration, 0x08, 0x10000000, 7, 64, 0x20000000, 8));
        completion(cq, qp, uint16_t(iteration));
        cx5::Completion c;
        cx5::WorkRecord work;
        assert(hca.poll(cq, c, work) == cx5::CQResult::success && work.id == 0x1000 + iteration);
        // Ordinary output(): stage one frame, pump it, then confirm it.
        source.bytes[59] = uint8_t(iteration);
        assert(hca.ethernet_ip_tx_enqueue(queues, source.source(), bytes) == Hca::EthernetTxResult::ok);
        assert(hca.ethernet_ip_tx_service(queues));
        ethernet_completion(queues.tx[0].cq, queues.tx[0].consumer, 0, tx_wqe_counter(queues),
                            uint8_t(cx5::ethernet_cqe_req), Hca::TxQueue::cq_log);
        assert(hca.ethernet_ip_tx_service(queues));
    }
    assert(queues.tx[0].done_packets == 100 && hca.blueflame_posts == 200);
    // Stage off: Ethernet admission closes, RC keeps posting on the same UAR.
    assert(hca.ethernet_ip_stop(queues));
    assert(hca.ethernet_ip_tx_enqueue(queues, source.source(), bytes) == Hca::EthernetTxResult::unavailable);
    assert(hca.post(qp, 0x2000, 0x08, 0x10000000, 7, 64, 0x20000000, 8));
    completion(cq, qp, 100);
    cx5::Completion c;
    cx5::WorkRecord work;
    assert(hca.poll(cq, c, work) == cx5::CQResult::success && work.id == 0x2000);
    assert(hca.blueflame_posts == 201);
    assert(hca.ethernet_destroy(queues) && hca.destroy_qp(qp) && hca.destroy_cq(cq) && hca.dealloc_pd(pd) &&
           hca.stop() && !sim.buffers);
    puts("PASS shared BlueFlame stress: RC post, ordinary output and stage-off interleave on one UAR counter");
}

__attribute__((noinline)) void ethernet_partial_unsteer() {
    reset();
    Hca hca;
    assert(hca.attach_and_start(nullptr, nullptr));
    Hca::EthernetQueues queues;
    assert(hca.ethernet_create(queues));
    const size_t objects = sim.objects.size();
    Hca::EthernetSteering steering;
    assert(hca.ethernet_steer(steering, queues, cx5::EthernetSteeringScope::ipv6));
    assert(steering.entry_count == 9 && sim.ftes.size() == 9);
    // The very first deletion is refused: nothing was removed, so the active
    // status stays and ownership is retained for a retry.
    sim.fail_opcode = 0x938;
    assert(!hca.ethernet_unsteer(steering));
    assert(steering.live && steering.owned && steering.entry_count == 9);
    sim.fail_opcode = 0;
    // Partial removal: three rules go, the fourth is refused. The advertised
    // active set is cleared immediately, ownership and the remaining rules are
    // retained, and no TIR/RQ may be destroyed yet.
    sim.fte_delete_calls = 0;
    sim.fail_fte_delete_after = 3;
    assert(!hca.ethernet_unsteer(steering));
    assert(!steering.live && steering.owned && steering.entry_count == 6);
    assert(sim.ftes.size() == 6);
    sim.fail_fte_delete_after = 0;
    assert(hca.ethernet_unsteer(steering) && !steering.owned && !steering.live);
    assert(sim.ftes.empty() && sim.objects.size() == objects);
    assert(hca.ethernet_destroy(queues) && hca.stop() && !sim.buffers);
    puts("PASS partial steering removal: active status clears at the first deletion, ownership and rules retain");
}

__attribute__((noinline)) void ethernet_capability_probe() {
    reset();
    Hca hca;
    assert(hca.attach_and_start(nullptr, nullptr));
    const size_t objects = sim.objects.size(), buffers = sim.buffers;
    Hca::EthernetCaps caps;
    assert(hca.query_ethernet_caps(caps) && caps.valid);
    assert(caps.nic_flow_table && caps.vport_group_manager);
    assert(caps.log_max_rq == sim.eth_log_max_rq && caps.log_max_sq == sim.eth_log_max_sq);
    assert(caps.log_max_tir == sim.eth_log_max_tir && caps.log_max_tis == sim.eth_log_max_tis);
    assert(caps.log_max_wq_sz == sim.eth_log_max_wq_sz);
    // A probe allocates nothing; it only reads the capability block.
    assert(sim.objects.size() == objects && sim.buffers == buffers);
    assert(hca.stop() && !sim.buffers);
    // A missing capability is reported honestly; the query still succeeds and
    // the caller refuses the stages that need it.
    reset();
    sim.eth_nic_flow_table = false;
    sim.eth_log_max_rq = 0;
    Hca limited;
    assert(limited.attach_and_start(nullptr, nullptr));
    Hca::EthernetCaps small;
    assert(limited.query_ethernet_caps(small) && small.valid && !small.nic_flow_table);
    assert(small.log_max_rq == 0);
    assert(limited.stop() && !sim.buffers);
}
} // namespace
// ---------------------------------------------------------------------------
// Stage 2 TX checksum offload gate. The WQE contract (cs-flags byte wqe[20],
// L3 = 0x40, L4 = 0x80, both = 0xc0, no other byte moved; unrequested frames
// byte-identical to the golden path) is documented in
// tests/unit/test_ethernet_queue.cpp. These tests drive the real HCA path:
// enqueue with a frame source, FIFO, ready, post (which takes the head
// slot's request), and the WQE in the SQ page.
int tx_csum_failures;
#define TX_CHECK(cond)                                                                                                 \
    do {                                                                                                               \
        if (!(cond)) {                                                                                                 \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                                            \
            ++tx_csum_failures;                                                                                        \
        }                                                                                                              \
    } while (0)

struct CsumSpec {
    bool ipv6 = false;
    uint8_t protocol = 6;
    uint16_t frag = 0;
    uint16_t ethertype = 0;
    uint16_t payload = 8;
};
uint16_t csum_frame(uint8_t *wire, const CsumSpec &spec) {
    const uint16_t l3 = spec.ipv6 ? 40 : 20;
    const uint16_t l4 = spec.protocol == 6 ? 20 : 8;
    const uint16_t total = uint16_t(cx5::ethernet_l2_header_bytes + l3 + l4 + spec.payload);
    memset(wire, 0, total);
    wire[0] = 0x02;
    wire[6] = 0x02;
    wire[11] = 2;
    wire[12] = spec.ethertype ? uint8_t(spec.ethertype >> 8) : uint8_t(spec.ipv6 ? 0x86 : 0x08);
    wire[13] = spec.ethertype ? uint8_t(spec.ethertype) : uint8_t(spec.ipv6 ? 0xdd : 0x00);
    auto *ip = wire + cx5::ethernet_l2_header_bytes;
    if (!spec.ipv6) {
        ip[0] = 0x45;
        ip[2] = uint8_t((l3 + l4 + spec.payload) >> 8);
        ip[3] = uint8_t(l3 + l4 + spec.payload);
        ip[6] = uint8_t(spec.frag >> 8);
        ip[7] = uint8_t(spec.frag);
        ip[8] = 64;
        ip[9] = spec.protocol;
        ip[12] = 10;
        ip[15] = 1;
        ip[16] = 192;
        ip[19] = 2;
    } else {
        ip[0] = 0x60;
        ip[4] = uint8_t((l4 + spec.payload) >> 8);
        ip[5] = uint8_t(l4 + spec.payload);
        ip[6] = spec.protocol;
        ip[7] = 64;
        ip[8] = 0xfe;
        ip[9] = 0x80;
        ip[23] = 1;
        ip[24] = 0x20;
        ip[25] = 1;
        ip[39] = 2;
    }
    auto *l4p = ip + l3;
    l4p[0] = 0;
    l4p[1] = 0x35;
    l4p[2] = 0x1f;
    l4p[3] = 0x90;
    if (spec.protocol == 6) {
        l4p[7] = 1;
        l4p[12] = 0x50;
        l4p[13] = 0x02;
        l4p[14] = 0xff;
        l4p[15] = 0xff;
    } else if (spec.protocol == 17) {
        l4p[4] = uint8_t((l4 + spec.payload) >> 8);
        l4p[5] = uint8_t(l4 + spec.payload);
    }
    memset(l4p + l4, 0x5a, spec.payload);
    return total;
}

// The exact golden WQE (the unrequested path), built byte by byte.
void csum_golden(uint8_t out[64], uint32_t sqn, uint16_t index, uint32_t lkey, uint64_t dma, const uint8_t *frame,
                 uint16_t bytes) {
    memset(out, 0, 64);
    const uint32_t w0 = (uint32_t(index) << 8) | 0x0a, w1 = (sqn << 8) | 4;
    out[0] = uint8_t(w0 >> 24);
    out[1] = uint8_t(w0 >> 16);
    out[2] = uint8_t(w0 >> 8);
    out[3] = uint8_t(w0);
    out[4] = uint8_t(w1 >> 24);
    out[5] = uint8_t(w1 >> 16);
    out[6] = uint8_t(w1 >> 8);
    out[7] = uint8_t(w1);
    out[11] = 0x08;
    out[28] = uint8_t(cx5::ethernet_inline_size >> 8);
    out[29] = uint8_t(cx5::ethernet_inline_size);
    out[30] = frame[0];
    out[31] = frame[1];
    memcpy(out + 32, frame + 2, 12);
    const uint32_t length = uint32_t(bytes) - cx5::ethernet_l2_header_bytes;
    out[48] = uint8_t(length >> 24);
    out[49] = uint8_t(length >> 16);
    out[50] = uint8_t(length >> 8);
    out[51] = uint8_t(length);
    out[52] = uint8_t(lkey >> 24);
    out[53] = uint8_t(lkey >> 16);
    out[54] = uint8_t(lkey >> 8);
    out[55] = uint8_t(lkey);
    for (unsigned i = 0; i < 8; ++i)
        out[56 + i] = uint8_t(dma >> (56 - 8 * i));
}

__attribute__((noinline)) void ethernet_ip_tx_csum() {
    constexpr uint8_t wqe_l3 = 0x40, wqe_l4 = 0x80; // public completion bits
    struct Rig {
        Hca hca;
        Hca::EthernetQueues q;
        WireSource src;
        uint16_t bytes = 0;
        void open() {
            reset();
            // These rigs name a frame's slot by its place in the posted
            // ring; the reuse of the first slots by an idle queue has its
            // own test.
            hca.ethernet_tx_slot_reuse = false;
            assert(hca.attach_and_start(nullptr, nullptr));
            assert(hca.configure_ethernet_mtu(9000));
            assert(hca.ethernet_create(q) && q.live);
            assert(hca.ethernet_ip_start(q, 9000));
        }
        void close() {
            assert(hca.ethernet_ip_stop(q) && hca.ethernet_destroy(q));
            assert(hca.stop() && !sim.buffers);
        }
        // The request as the stack hands it over: named family and protocol
        // for an L4 completion; the geometry is re-derived from the frame.
        Hca::EthernetTxResult stage(uint16_t flags, uint8_t family = 0, uint8_t protocol = 0, uint16_t mss = 0) {
            auto s = src.source();
            s.metadata.flags = flags;
            s.metadata.family = family;
            s.metadata.protocol = protocol;
            s.metadata.mss = mss;
            return hca.ethernet_ip_tx_enqueue(q, s, bytes);
        }
        uint8_t *wqe(uint32_t index) {
            return q.tx[0].sq_page.cpu + uint64_t(index & (Hca::TxQueue::sq_blocks - 1)) * cx5::ethernet_wqe_bytes;
        }
        uint32_t doorbell() const {
            return cx5::read_be32(q.tx[0].sq_page.cpu + Hca::TxQueue::sq_bytes + cx5::ethernet_send_doorbell_offset);
        }
        bool slot_zero(uint32_t index) const {
            const auto *w =
                q.tx[0].sq_page.cpu + uint64_t(index & (Hca::TxQueue::sq_blocks - 1)) * cx5::ethernet_wqe_bytes;
            for (unsigned i = 0; i < 64; ++i)
                if (w[i]) return false;
            return true;
        }
        // The pump order the provider uses: expose the head, copy it out,
        // post it, release the slot. Returns false when the post is refused.
        bool post_one(uint8_t *copy) {
            const uint8_t *frame = hca.ethernet_ip_tx_ready(q, bytes);
            if (!frame) return false;
            memcpy(copy, frame, bytes);
            memcpy(hca.ethernet_ip_tx_buffer(q), frame, bytes);
            if (!hca.ethernet_ip_tx_post(q, bytes)) return false;
            hca.ethernet_ip_tx_retire(q);
            return true;
        }
        void complete(uint32_t count) {
            for (uint32_t i = 0; i < count; ++i)
                ethernet_completion(q.tx[0].cq, q.tx[0].completed + i, 0, uint16_t(q.tx[0].completed + i),
                                    uint8_t(cx5::ethernet_cqe_req), Hca::TxQueue::cq_log);
            assert(hca.ethernet_ip_tx_complete(q));
        }
        uint64_t slot_dma(uint32_t producer) const {
            return q.tx[0].pool.dma +
                   uint64_t(producer % Hca::EthernetQueues::tx_slots) * Hca::EthernetQueues::tx_stride +
                   cx5::ethernet_l2_header_bytes;
        }
    };
    // The queue struct embeds its rings: keep rigs off the stack.
    std::unique_ptr<Rig> owner(new Rig);
    Rig &rig = *owner;
    static uint8_t wire[cx5::ethernet_frame_limit], golden[64];

    // Gate 1: byte identity of the unrequested path through the whole flow.
    rig.open();
    {
        CsumSpec spec;
        const uint16_t n = csum_frame(rig.src.bytes, spec);
        rig.src.length = n;
        TX_CHECK(rig.stage(0) == Hca::EthernetTxResult::ok && rig.bytes == n);
        TX_CHECK(rig.post_one(wire));
        csum_golden(golden, rig.q.tx[0].sq.id, 0, rig.q.tx[0].key, rig.q.tx[0].pool.dma + 14, wire, n);
        TX_CHECK(!memcmp(rig.wqe(0), golden, 64));                              // the exact 64 bytes
        TX_CHECK(cx5::read_be32(rig.wqe(0) + 48) == uint32_t(n) - 14);          // data length
        TX_CHECK(cx5::read_be64(rig.wqe(0) + 56) == rig.q.tx[0].pool.dma + 14); // and address
        TX_CHECK(rig.doorbell() == 1);
        rig.complete(1);
        TX_CHECK(rig.q.tx[0].completed == 1 && rig.q.tx[0].done_packets == 1);
    }

    // Gate 2: each protocol combination posts the completion bits and
    // nothing else; a plain frame right after shows no stale request.
    {
        struct Case {
            CsumSpec spec;
            uint16_t flags;
            uint8_t family;
            uint8_t protocol;
            uint8_t bits;
        };
        const Case cases[] = {
            {{false, 6, 0, 0, 8},
             uint16_t(cx5::ethernet_tx_csum_l3 | cx5::ethernet_tx_csum_l4),
             4,
             6,
             uint8_t(wqe_l3 | wqe_l4)},
            {{false, 17, 0, 0, 8},
             uint16_t(cx5::ethernet_tx_csum_l3 | cx5::ethernet_tx_csum_l4),
             4,
             17,
             uint8_t(wqe_l3 | wqe_l4)},
            {{true, 6, 0, 0, 8}, cx5::ethernet_tx_csum_l4, 6, 6, wqe_l4},
            {{true, 17, 0, 0, 8}, cx5::ethernet_tx_csum_l4, 6, 17, wqe_l4},
        };
        for (const Case &c : cases) {
            const uint16_t n = csum_frame(rig.src.bytes, c.spec);
            rig.src.length = n;
            TX_CHECK(rig.stage(c.flags, c.family, c.protocol) == Hca::EthernetTxResult::ok);
            const uint32_t p = rig.q.tx[0].producer;
            TX_CHECK(rig.post_one(wire));
            TX_CHECK(rig.wqe(p)[20] == c.bits); // exactly these bits
            // Short frames are padded to the 60-byte Ethernet minimum; the
            // request bits and geometry must survive the padding unchanged.
            csum_golden(golden, rig.q.tx[0].sq.id, uint16_t(p), rig.q.tx[0].key, rig.slot_dma(p), wire, rig.bytes);
            golden[20] = c.bits;
            TX_CHECK(!memcmp(rig.wqe(p), golden, 64)); // nothing else moved
        }
        // Staleness at the driver level: the next ordinary frame is golden.
        CsumSpec plain;
        const uint16_t n = csum_frame(rig.src.bytes, plain);
        rig.src.length = n;
        TX_CHECK(rig.stage(0) == Hca::EthernetTxResult::ok);
        const uint32_t p = rig.q.tx[0].producer;
        TX_CHECK(rig.post_one(wire) && rig.wqe(p)[20] == 0);
        csum_golden(golden, rig.q.tx[0].sq.id, uint16_t(p), rig.q.tx[0].key, rig.slot_dma(p), wire, n);
        for (unsigned i = 0; i < 64; ++i)
            if (rig.wqe(p)[i] != golden[i])
                fprintf(stderr, "debug plain wqe[%u]=%02x golden=%02x p=%u producer=%u\n", i, rig.wqe(p)[i], golden[i],
                        p, rig.q.tx[0].producer);
        TX_CHECK(!memcmp(rig.wqe(p), golden, 64));
        rig.complete(5);
        TX_CHECK(rig.q.tx[0].done_packets == 6); // one from gate 1, five here
    }
    rig.close();

    // Gate 3: a request the frame cannot describe is refused at admission
    // (enqueue), the FIFO stays empty, nothing is posted, the queue does not
    // fault, and the next ordinary frame sends. Each scenario on fresh queues.
    struct Bad {
        CsumSpec spec;
        uint16_t flags;
        uint8_t family;
        uint8_t protocol;
        uint16_t mss;
    };
    const Bad bads[] = {
        {{false, 6, 0, cx5::ethernet_arp_ethertype, 8}, cx5::ethernet_tx_csum_l4, 4, 6, 0}, // ARP
        {{false, 6, 0, cx5::ethernet_steering_ethertype, 8}, cx5::ethernet_tx_csum_l4, 4, 6, 0},
        {{false, 6, 0x2000, 0, 8}, cx5::ethernet_tx_csum_l4, 4, 6, 0},                       // fragment + L4
        {{true, 43, 0, 0, 8}, cx5::ethernet_tx_csum_l4, 6, 6, 0},                            // v6 extension
        {{true, 6, 0, 0, 8}, cx5::ethernet_tx_csum_l3 | cx5::ethernet_tx_csum_l4, 6, 6, 0},  // v6 L3
        {{false, 6, 0, 0, 8}, cx5::ethernet_tx_csum_l4, 0, 0, 0},                            // unnamed L4
        {{false, 6, 0, 0, 8}, cx5::ethernet_tx_csum_l4, 4, 17, 0},                           // protocol mismatch
        {{false, 6, 0, 0, 8}, cx5::ethernet_tx_csum_l4, 6, 6, 0},                            // family mismatch
        {{false, 6, 0, 0, 8}, 0, 0, 0, 1400},                                                // MSS without LSO
        {{false, 6, 0, 0, 8}, cx5::ethernet_tx_lso | cx5::ethernet_tx_csum_l4, 4, 17, 1400}, // LSO named UDP
        {{false, 6, 0, 0, 8}, 0x8000, 0, 0, 0},                                              // unknown flag bit
    };
    for (const Bad &bad : bads) {
        std::unique_ptr<Rig> guard(new Rig);
        Rig &r = *guard;
        r.open();
        const uint16_t n = csum_frame(r.src.bytes, bad.spec);
        r.src.length = n;
        const uint32_t before = r.q.tx[0].producer, db = r.doorbell();
        TX_CHECK(r.stage(bad.flags, bad.family, bad.protocol, bad.mss) ==
                 Hca::EthernetTxResult::invalid); // refused at admission
        TX_CHECK(!r.q.tx[0].ring.count() && !r.q.tx[0].ring.reserved());
        TX_CHECK(r.q.tx[0].producer == before && r.doorbell() == db && r.slot_zero(before));
        TX_CHECK(!r.q.tx[0].fault); // a refused request is not a queue fault
        TX_CHECK(r.q.tx[0].live);
        // The data path keeps running with the next ordinary frame.
        CsumSpec plain;
        r.src.length = csum_frame(r.src.bytes, plain);
        TX_CHECK(r.stage(0) == Hca::EthernetTxResult::ok);
        const uint32_t p = r.q.tx[0].producer;
        TX_CHECK(r.post_one(wire));
        csum_golden(golden, r.q.tx[0].sq.id, uint16_t(p), r.q.tx[0].key, r.slot_dma(p), wire, r.bytes);
        TX_CHECK(!memcmp(r.wqe(p), golden, 64) && r.wqe(p)[20] == 0);
        r.complete(1);
        r.close();
    }

    // Last-resort invariant for the two-phase path: publish (under the queue
    // lock) stores what the caller gives it, so a caller that skips the
    // prepare() the public paths perform can put an undescribed request in
    // front of post(). The WQE must then stay unwritten and unposted: the
    // frame may be lost, a half-checksummed frame may never leave. (post()
    // additionally quarantines the queue as a driver-programming guard; the
    // gate pins the wire-state invariant, not the recovery policy.)
    {
        std::unique_ptr<Rig> guard(new Rig);
        Rig &r = *guard;
        r.open();
        CsumSpec arp;
        arp.ethertype = cx5::ethernet_arp_ethertype;
        const uint16_t n = csum_frame(r.src.bytes, arp);
        r.src.length = n;
        const uint32_t before = r.q.tx[0].producer, db = r.doorbell();
        uint32_t index = 0;
        assert(r.q.tx[0].ring.reserve(index));
        memcpy(r.q.tx[0].ring.slot(index), r.src.bytes, n);
        cx5::EthernetTxMetadata bogus;
        bogus.flags = cx5::ethernet_tx_csum_l3 | cx5::ethernet_tx_csum_l4;
        bogus.family = 4;
        bogus.protocol = 6;
        assert(r.q.tx[0].ring.publish(index, n, bogus)); // bypasses admission checks
        TX_CHECK(!r.post_one(wire));                     // refused before the doorbell
        TX_CHECK(r.q.tx[0].producer == before && r.doorbell() == db && r.slot_zero(before));
        TX_CHECK(r.q.tx[0].ring.count() == 1); // the frame stays, never posted
        r.close();
    }
    puts(tx_csum_failures ? "FAIL TX checksum offload gate (see lines above)"
                          : "PASS TX checksum offload gate: golden identity, per-protocol bits, "
                            "unsupported requests refused without a post or a fault");
}

// ---------------------------------------------------------------------------
// Stage 3, mixed SEND and LSO posts. A segmentation request that describes
// more than one segment becomes a single LSO work element: opcode 0x0e, the
// whole L2-L4 header inline, one payload segment, and ceil(payload/mss)
// segments accounted in tx_lso_segments. A valid request whose whole payload
// fits one MSS is not segmentation: it posts as an ordinary SEND with the
// checksum completion kept and the LSO request stripped (tx_lso_fallback).
// A malformed segmentation request is refused at admission, so the post path
// - and the tx_lso_refused counter - is never reached. LSO work elements can
// span send-queue blocks; a tail that would cross the ring end is padded
// with NOPs first, which tx_sq_nop_blocks accumulates. The completion
// counter is the work element's start block, not the completion count.
__attribute__((noinline)) void ethernet_ip_tx_lso() {
    struct Rig {
        Hca hca;
        Hca::EthernetQueues q;
        WireSource src;
        uint16_t bytes = 0;
        void open() {
            reset();
            // These rigs name a frame's slot by its place in the posted
            // ring; the reuse of the first slots by an idle queue has its
            // own test.
            hca.ethernet_tx_slot_reuse = false;
            assert(hca.attach_and_start(nullptr, nullptr));
            assert(hca.configure_ethernet_mtu(9000));
            assert(hca.ethernet_create(q) && q.live);
            assert(hca.ethernet_ip_start(q, 9000));
        }
        void close() {
            assert(hca.ethernet_ip_stop(q) && hca.ethernet_destroy(q));
            assert(hca.stop() && !sim.buffers);
        }
        Hca::EthernetTxResult stage(const cx5::EthernetTxMetadata &want) {
            auto s = src.source();
            s.metadata = want;
            return hca.ethernet_ip_tx_enqueue(q, s, bytes);
        }
        Hca::EthernetTxResult stage(uint16_t flags, uint8_t family = 0, uint8_t protocol = 0, uint16_t mss = 0) {
            cx5::EthernetTxMetadata m;
            m.flags = flags;
            m.family = family;
            m.protocol = protocol;
            m.mss = mss;
            return stage(m);
        }
        uint8_t *wqe(uint32_t index) {
            return q.tx[0].sq_page.cpu + uint64_t(index & (Hca::TxQueue::sq_blocks - 1)) * cx5::ethernet_wqe_bytes;
        }
        uint32_t doorbell() const {
            return cx5::read_be32(q.tx[0].sq_page.cpu + Hca::TxQueue::sq_bytes + cx5::ethernet_send_doorbell_offset);
        }
        bool slot_zero(uint32_t index) const {
            const auto *w =
                q.tx[0].sq_page.cpu + uint64_t(index & (Hca::TxQueue::sq_blocks - 1)) * cx5::ethernet_wqe_bytes;
            for (unsigned i = 0; i < 64; ++i)
                if (w[i]) return false;
            return true;
        }
        bool post_one(uint8_t *copy) {
            const uint8_t *frame = hca.ethernet_ip_tx_ready(q, bytes);
            if (!frame) return false;
            memcpy(copy, frame, bytes);
            memcpy(hca.ethernet_ip_tx_buffer(q), frame, bytes);
            if (!hca.ethernet_ip_tx_post(q, bytes)) return false;
            hca.ethernet_ip_tx_retire(q);
            return true;
        }
        // The DMA base the next post reads from: the pool slot follows the
        // posted ring, not the block position a NOP pad moves.
        uint64_t next_dma() const {
            return q.tx[0].pool.dma +
                   uint64_t(q.tx[0].posted_head % Hca::EthernetQueues::tx_slots) * Hca::EthernetQueues::tx_stride;
        }
        void complete(uint32_t count) {
            // A completion names the start block of its work element, which
            // a NOP pad makes different from the completion's own count.
            for (uint32_t i = 0; i < count; ++i)
                ethernet_completion(
                    q.tx[0].cq, q.tx[0].completed + i, 0,
                    uint16_t(q.tx[0].posted_start[(q.tx[0].posted_tail + i) & Hca::TxQueue::posted_mask]),
                    uint8_t(cx5::ethernet_cqe_req), Hca::TxQueue::cq_log);
            assert(hca.ethernet_ip_tx_complete(q));
        }
    };
    std::unique_ptr<Rig> owner(new Rig);
    Rig &rig = *owner;
    static uint8_t wire[cx5::ethernet_frame_limit], golden[64];
    const uint16_t lso = cx5::ethernet_tx_lso, l4 = cx5::ethernet_tx_csum_l4;

    rig.open();
    CsumSpec big;
    big.payload = 8138; // 8192-byte TCP/IPv4 frame
    rig.src.length = csum_frame(rig.src.bytes, big);
    const uint32_t producer = rig.q.tx[0].producer, sent = rig.q.tx[0].sent;
    const uint32_t db = rig.doorbell(), mmio = sim.doorbells;
    const uint32_t posted = rig.q.tx[0].lso_posted, fallback = rig.q.tx[0].lso_fallback;
    const uint32_t refused = rig.q.tx[0].lso_refused, segments = rig.q.tx[0].lso_segments;
    // Every shape missing a half of the request is refused at admission,
    // before the post path, so tx_lso_refused (which counts only encoder
    // refusals at post) stays at zero. Segmentation without the L4
    // completion is one of them: its segments would leave with an unfinished
    // checksum.
    TX_CHECK(rig.stage(lso, 4, 6, 1460) == Hca::EthernetTxResult::invalid);             // no L4 completion
    TX_CHECK(rig.stage(uint16_t(l4 | lso), 4, 6, 0) == Hca::EthernetTxResult::invalid); // mss 0
    TX_CHECK(rig.stage(l4, 4, 6, 1460) == Hca::EthernetTxResult::invalid);              // no flag
    cx5::EthernetTxMetadata broken;
    broken.flags = uint16_t(l4 | lso);
    broken.family = 4;
    broken.protocol = 6;
    broken.mss = 1460;
    broken.invalid = true;
    TX_CHECK(rig.stage(broken) == Hca::EthernetTxResult::invalid);
    // LSO named on a UDP frame: refused at the frame description, same result.
    CsumSpec udp;
    udp.protocol = 17;
    udp.payload = 8138;
    rig.src.length = csum_frame(rig.src.bytes, udp);
    TX_CHECK(rig.stage(uint16_t(l4 | lso), 4, 17, 1460) == Hca::EthernetTxResult::invalid);
    // Nothing above was posted: every shape was refused at admission and
    // consumed nothing: no FIFO slot, no producer move,
    // no WQE,
    // no doorbell record, no MMIO store, no offload posted, no fault, and no
    // post-path bookkeeping of any kind.
    TX_CHECK(!rig.q.tx[0].ring.count() && !rig.q.tx[0].ring.reserved());
    TX_CHECK(rig.q.tx[0].producer == producer && rig.q.tx[0].sent == sent);
    TX_CHECK(rig.doorbell() == db && rig.slot_zero(producer) && sim.doorbells == mmio);
    TX_CHECK(rig.q.tx[0].offload_posted == 0 && rig.q.tx[0].errors == 0);
    TX_CHECK(rig.q.tx[0].lso_posted == posted && rig.q.tx[0].lso_fallback == fallback);
    TX_CHECK(rig.q.tx[0].lso_refused == refused && rig.q.tx[0].lso_segments == segments);
    TX_CHECK(rig.q.tx[0].sq_nop_blocks == 0 && !rig.q.tx[0].fault && rig.q.tx[0].live);

    // Mixed batch on one queue: the request with a payload that fits one MSS
    // falls back to an ordinary SEND, an ordinary frame is untouched, and the
    // segmentation request becomes a two-block LSO work element - in FIFO
    // order, each with its own accounting.
    CsumSpec small; // 62-byte TCP frame
    rig.src.length = csum_frame(rig.src.bytes, small);
    TX_CHECK(rig.stage(uint16_t(l4 | lso), 4, 6, 1460) == Hca::EthernetTxResult::ok && rig.bytes == 62);
    TX_CHECK(rig.stage(0) == Hca::EthernetTxResult::ok);
    rig.src.length = csum_frame(rig.src.bytes, big);
    TX_CHECK(rig.stage(uint16_t(l4 | lso), 4, 6, 1460) == Hca::EthernetTxResult::ok && rig.bytes == 8192);
    TX_CHECK(rig.q.tx[0].ring.count() == 3 && rig.q.tx[0].ring.reserved() == 3);
    { // 1. Fallback: ordinary SEND, golden bytes, checksum bits kept.
        const uint32_t p = rig.q.tx[0].producer;
        const uint64_t base = rig.next_dma();
        TX_CHECK(rig.post_one(wire) && rig.bytes == 62);
        csum_golden(golden, rig.q.tx[0].sq.id, uint16_t(p), rig.q.tx[0].key, base + 14, wire, 62);
        golden[20] = 0x80; // the L4 completion survives the fallback
        TX_CHECK(!memcmp(rig.wqe(p), golden, 64) && rig.wqe(p)[3] == 0x0a);
        TX_CHECK(rig.q.tx[0].lso_fallback == fallback + 1);
        TX_CHECK(rig.q.tx[0].lso_posted == posted); // not a segmentation
        TX_CHECK(rig.q.tx[0].offload_posted == 1);  // its request counted
    }
    { // 2. The ordinary frame between the two requests: exactly golden.
        const uint32_t p = rig.q.tx[0].producer;
        const uint64_t base = rig.next_dma();
        TX_CHECK(rig.post_one(wire) && rig.wqe(p)[20] == 0);
        csum_golden(golden, rig.q.tx[0].sq.id, uint16_t(p), rig.q.tx[0].key, base + 14, wire, 62);
        TX_CHECK(!memcmp(rig.wqe(p), golden, 64));
        TX_CHECK(rig.q.tx[0].lso_fallback == fallback + 1 && rig.q.tx[0].offload_posted == 1);
    }
    { // 3. Segmentation: one work element, opcode 0x0e, header inline, one
        // payload segment, spanning two 64-byte blocks.
        const uint32_t p = rig.q.tx[0].producer;
        const uint64_t base = rig.next_dma();
        TX_CHECK(rig.post_one(wire) && rig.bytes == 8192);
        static uint8_t lso_golden[2 * 64];
        memset(lso_golden, 0, sizeof lso_golden);
        const uint16_t header = 54, ds = 7; // 14+20+20, DS=3+ceil((54-2)/16)
        const uint32_t w0 = (uint32_t(p) << 8) | 0x0e, w1 = (rig.q.tx[0].sq.id << 8) | ds;
        for (unsigned i = 0; i < 4; ++i)
            lso_golden[i] = uint8_t(w0 >> (24 - 8 * i));
        for (unsigned i = 0; i < 4; ++i)
            lso_golden[4 + i] = uint8_t(w1 >> (24 - 8 * i));
        lso_golden[11] = 0x08; // completion requested
        lso_golden[20] = 0x80; // the kept L4 completion
        lso_golden[22] = uint8_t(1460 >> 8);
        lso_golden[23] = uint8_t(1460); // mss
        lso_golden[28] = uint8_t(header >> 8);
        lso_golden[29] = uint8_t(header);
        memcpy(lso_golden + 30, wire, header); // L2-L4 inline
        const uint32_t data = (ds - 1) * 16;   // payload segment at DS-1
        const uint32_t payload = 8192 - header, dma = uint32_t(base + header);
        lso_golden[data + 0] = uint8_t(payload >> 24);
        lso_golden[data + 1] = uint8_t(payload >> 16);
        lso_golden[data + 2] = uint8_t(payload >> 8);
        lso_golden[data + 3] = uint8_t(payload);
        const uint32_t key = rig.q.tx[0].key;
        lso_golden[data + 4] = uint8_t(key >> 24);
        lso_golden[data + 5] = uint8_t(key >> 16);
        lso_golden[data + 6] = uint8_t(key >> 8);
        lso_golden[data + 7] = uint8_t(key);
        for (unsigned i = 0; i < 8; ++i)
            lso_golden[data + 8 + i] = uint8_t((base + header) >> (56 - 8 * i));
        (void)dma;
        TX_CHECK(!memcmp(rig.wqe(p), lso_golden, sizeof lso_golden));
        TX_CHECK(rig.wqe(p)[3] == 0x0e && ((rig.wqe(p)[22] << 8) | rig.wqe(p)[23]) == 1460);
        TX_CHECK(rig.q.tx[0].lso_posted == posted + 1);     // segmented exactly once
        TX_CHECK(rig.q.tx[0].lso_fallback == fallback + 1); // the fallback stayed one
        TX_CHECK(rig.q.tx[0].lso_segments == segments + 6); // ceil(8138/1460) == 6
        TX_CHECK(rig.q.tx[0].lso_refused == refused);       // nothing was refused
        TX_CHECK(rig.q.tx[0].sq_nop_blocks == 0);           // the tail had room
        TX_CHECK(rig.q.tx[0].producer == p + 2);            // two blocks consumed
        TX_CHECK(rig.doorbell() == db + 4 && sim.doorbells == mmio + 3);
        TX_CHECK(rig.q.tx[0].offload_posted == 2); // fallback + segmentation
    }
    rig.complete(3); // counters name the posted starts: 0, 1 and 2
    TX_CHECK(rig.q.tx[0].completed == 3 && rig.q.tx[0].done_packets == 3 && !rig.q.tx[0].errors);
    TX_CHECK(rig.q.tx[0].producer == 4 && !rig.q.tx[0].fault && rig.q.tx[0].live);
    rig.close();

    // Ring wrap with a multi-block work element: at the last block a two-block LSO
    // would cross the end, so one NOP pads the tail first, the LSO starts at
    // block 0, its completion names block 0, and the pad counts once.
    std::unique_ptr<Rig> wrap(new Rig);
    Rig &w = *wrap;
    w.open();
    CsumSpec plain;
    constexpr uint32_t last = Hca::TxQueue::sq_blocks - 1;
    for (uint32_t at = 0; at < last; ++at) { // one-block posts to reach the last block
        w.src.length = csum_frame(w.src.bytes, plain);
        TX_CHECK(w.stage(0) == Hca::EthernetTxResult::ok);
        TX_CHECK(w.post_one(wire));
        w.complete(1);
    }
    TX_CHECK(w.q.tx[0].producer == last && w.q.tx[0].sq_nop_blocks == 0);
    w.src.length = csum_frame(w.src.bytes, big);
    TX_CHECK(w.stage(uint16_t(l4 | lso), 4, 6, 1460) == Hca::EthernetTxResult::ok);
    {
        const uint64_t base = w.next_dma();
        const uint32_t db2 = w.doorbell(), mmio2 = sim.doorbells;
        TX_CHECK(w.post_one(wire));
        // The pad: one block, DS=1, NOP opcode, at the old tail.
        TX_CHECK(w.wqe(last)[3] == cx5::ethernet_sq_opcode_nop && w.wqe(last)[2] == uint8_t(last));
        TX_CHECK(cx5::read_be32(w.wqe(last) + 4) == ((w.q.tx[0].sq.id << 8) | 1u));
        // The LSO work element now starts at block 0.
        TX_CHECK(w.wqe(0)[3] == 0x0e && ((w.wqe(0)[22] << 8) | w.wqe(0)[23]) == 1460);
        TX_CHECK(((w.wqe(0)[28] << 8) | w.wqe(0)[29]) == 54);
        TX_CHECK(!memcmp(w.wqe(0) + 30, wire, 54));
        const uint32_t data = 6 * 16;
        const uint32_t payload = 8192 - 54;
        TX_CHECK(cx5::read_be32(w.wqe(0) + data) == payload);
        TX_CHECK(cx5::read_be64(w.wqe(0) + data + 8) == base + 54);
        TX_CHECK(w.q.tx[0].sq_nop_blocks == 1);
        // The counter advanced by the padding block and the two-block WQE,
        // so the next element lives at block 2.
        TX_CHECK(w.q.tx[0].producer == last + 3 && (w.q.tx[0].producer & last) == 2);
        TX_CHECK(w.doorbell() == db2 + 3 && sim.doorbells == mmio2 + 2); // pad ring + element
        TX_CHECK(w.q.tx[0].lso_posted == 1 && w.q.tx[0].lso_segments == 6 && w.q.tx[0].lso_fallback == 0 &&
                 w.q.tx[0].lso_refused == 0);
    }
    w.complete(1); // the completion names the start block 0, not the count
    TX_CHECK(w.q.tx[0].completed == last + 1 && w.q.tx[0].done_packets == last + 1 && w.q.tx[0].errors == 0);
    TX_CHECK(!w.q.tx[0].fault && w.q.tx[0].live);
    w.close();
    puts(tx_csum_failures ? "FAIL TX mixed SEND/LSO gate (see lines above)"
                          : "PASS TX mixed SEND/LSO gate: fallback keeps the checksum and posts a SEND, segmentation "
                            "posts one two-block element, malformed requests never reach the post path, pads count and "
                            "completions name start blocks");
}

// The mandatory mixed traffic test over the live ip path: a segmented request
// posts a real LSO work element (fields, inline header, data segment, DBR);
// a SEND/LSO mix drives the block position to the last so a padding NOP is required;
// completions then arrive late and out of order against a full DMA window
// without aliasing a buffer; a single-MSS request falls back to an ordinary
// SEND; a segmentation request on a UDP frame is refused at admission.
__attribute__((noinline)) void ethernet_ip_tx_lso_mixed() {
    constexpr uint16_t l3 = cx5::ethernet_tx_csum_l3, l4 = cx5::ethernet_tx_csum_l4, lso = cx5::ethernet_tx_lso;
    struct Mixed {
        Hca hca;
        Hca::EthernetQueues q;
        WireSource src;
        uint16_t bytes = 0;
        void open() {
            reset();
            // These rigs name a frame's slot by its place in the posted
            // ring; the reuse of the first slots by an idle queue has its
            // own test.
            hca.ethernet_tx_slot_reuse = false;
            assert(hca.attach_and_start(nullptr, nullptr));
            assert(hca.configure_ethernet_mtu(9000));
            assert(hca.ethernet_create(q) && q.live);
            assert(hca.ethernet_ip_start(q, 9000));
        }
        void close() {
            assert(hca.ethernet_ip_stop(q) && hca.ethernet_destroy(q));
            assert(hca.stop() && !sim.buffers);
        }
        Hca::EthernetTxResult stage(const cx5::EthernetTxMetadata &want) {
            auto s = src.source();
            s.metadata = want;
            return hca.ethernet_ip_tx_enqueue(q, s, bytes);
        }
        uint8_t *wqe(uint32_t block) {
            return q.tx[0].sq_page.cpu + uint64_t(block & (Hca::TxQueue::sq_blocks - 1)) * cx5::ethernet_wqe_bytes;
        }
        static uint16_t w_index(const uint8_t *w) { // doorbell index, BE bytes 1..2
            return uint16_t((uint16_t(w[1]) << 8) | w[2]);
        }
        uint32_t doorbell() const {
            return cx5::read_be32(q.tx[0].sq_page.cpu + Hca::TxQueue::sq_bytes + cx5::ethernet_send_doorbell_offset);
        }
    };
    std::unique_ptr<Mixed> owner(new Mixed);
    Mixed &rig = *owner;
    auto report = [&](const char *name, int base_at) {
        printf("%s TX LSO mixed: %s\n", tx_csum_failures == base_at ? "PASS" : "FAIL", name);
    };
    // A valid IPv4 TCP frame: IP total = 20+20+payload, data offset 5, every
    // payload byte the tag. Header is 54 bytes.
    auto tcp = [&](uint8_t *wire, uint16_t payload, uint8_t tag) {
        CsumSpec spec;
        spec.payload = payload;
        const uint16_t n = csum_frame(wire, spec);
        memset(wire + 54, tag, payload);
        return n;
    };
    const uint64_t stride = Hca::EthernetQueues::tx_stride;
    cx5::EthernetTxMetadata want;
    want.flags = uint16_t(l3 | l4 | lso);
    want.family = 4;
    want.protocol = 6;
    want.mss = 1460;
    uint64_t done = 0; // confirmed byte total

    rig.open();
    const int total_base = tx_csum_failures;
    int base = tx_csum_failures;

    // ---- 1. One segmented request posts one LSO work element --------------
    rig.src.length = tcp(rig.src.bytes, 8158, 0x71); // 8212-byte frame
    TX_CHECK(rig.src.length == 8212u);
    TX_CHECK(rig.stage(want) == Hca::EthernetTxResult::ok && rig.bytes == 8212);
    done += rig.bytes;
    TX_CHECK(rig.hca.ethernet_ip_tx_service(rig.q) && rig.q.tx[0].sent == 1u);
    {
        auto *w = rig.wqe(0);
        TX_CHECK(w[3] == 0x0e && rig.w_index(w) == 0);    // opcode, index = start block
        TX_CHECK((w[7] & 0x3f) == 7);                     // DS = 3+ceil((54-2)/16)
        TX_CHECK(w[11] == 0x08);                          // completion requested
        TX_CHECK(w[20] == uint8_t(0xc0));                 // L3 and L4 in one request
        TX_CHECK(uint16_t((w[22] << 8) | w[23]) == 1460); // mss at +22
        TX_CHECK(uint16_t((w[28] << 8) | w[29]) == 54);   // inline_hdr.sz at +28
        TX_CHECK(!memcmp(w + 30, rig.src.bytes, 54));     // the whole header inline
        TX_CHECK(cx5::read_be32(w + 96) == 8158u);        // data segment at (DS-1)*16
        TX_CHECK(cx5::read_be32(w + 100) == rig.q.tx[0].key);
        TX_CHECK(cx5::read_be64(w + 104) == rig.q.tx[0].pool.dma + 54); // slot base + 54
        TX_CHECK(rig.doorbell() == 2u && rig.q.tx[0].producer == 2u);   // DBR advanced 2 blocks
        TX_CHECK(tx_wqe_counter(rig.q) == 0);                           // completion counter = block 0
        TX_CHECK(rig.q.tx[0].lso_segments == 6u && rig.q.tx[0].lso_posted == 1u);
        TX_CHECK(rig.q.tx[0].lso_fallback == 0u && rig.q.tx[0].lso_refused == 0u && rig.q.tx[0].sq_nop_blocks == 0u);
        ethernet_completion(rig.q.tx[0].cq, rig.q.tx[0].consumer, 0, tx_wqe_counter(rig.q),
                            uint8_t(cx5::ethernet_cqe_req), Hca::TxQueue::cq_log);
        TX_CHECK(rig.hca.ethernet_ip_tx_service(rig.q) && rig.q.tx[0].completed == 1u &&
                 rig.q.tx[0].done_packets == 1u && rig.q.tx[0].done_bytes == done && !rig.q.tx[0].fault);
    }
    report("single LSO WQE: opcode DS mss inline header data segment DBR", base);

    // ---- 2. Mixed run drives the position to the last block: pad a NOP -----------------
    base = tx_csum_failures;
    constexpr uint32_t last = Hca::TxQueue::sq_blocks - 1, W = Hca::TxQueue::slots;
    uint32_t block = rig.q.tx[0].producer, dbr = rig.doorbell(), posts = 0;
    const uint32_t mmio = sim.doorbells;
    auto ordinary = [&](uint16_t payload, uint8_t tag) {
        rig.src.length = tcp(rig.src.bytes, payload, tag);
        cx5::EthernetTxMetadata none;
        assert(rig.stage(none) == Hca::EthernetTxResult::ok);
        const uint16_t n = rig.bytes;
        assert(rig.hca.ethernet_ip_tx_service(rig.q));
        auto *w = rig.wqe(block);
        TX_CHECK(w[3] == 0x0a && rig.w_index(w) == tx_wqe_counter(rig.q) && (w[7] & 0x3f) == 4);
        TX_CHECK(tx_wqe_counter(rig.q) == rig.w_index(rig.wqe(block))); // counter = its start block
        ethernet_completion(rig.q.tx[0].cq, rig.q.tx[0].consumer, 0, tx_wqe_counter(rig.q),
                            uint8_t(cx5::ethernet_cqe_req), Hca::TxQueue::cq_log);
        assert(rig.hca.ethernet_ip_tx_service(rig.q));
        done += n;
        block = (block + 1) & last;
        ++dbr;
        ++posts;
        TX_CHECK(rig.doorbell() == dbr && rig.q.tx[0].completed == rig.q.tx[0].sent);
    };
    auto segmented = [&](uint16_t payload, uint8_t tag) {
        rig.src.length = tcp(rig.src.bytes, payload, tag);
        assert(rig.stage(want) == Hca::EthernetTxResult::ok);
        const uint16_t n = rig.bytes;
        assert(block + 2 <= Hca::TxQueue::sq_blocks);
        assert(rig.hca.ethernet_ip_tx_service(rig.q));
        auto *w = rig.wqe(block);
        TX_CHECK(w[3] == 0x0e && rig.w_index(w) == uint16_t(block) && (w[7] & 0x3f) == 7);
        TX_CHECK(tx_wqe_counter(rig.q) == rig.w_index(rig.wqe(block)));
        ethernet_completion(rig.q.tx[0].cq, rig.q.tx[0].consumer, 0, tx_wqe_counter(rig.q),
                            uint8_t(cx5::ethernet_cqe_req), Hca::TxQueue::cq_log);
        assert(rig.hca.ethernet_ip_tx_service(rig.q));
        done += n;
        block = (block + 2) & last;
        dbr += 2;
        ++posts;
        TX_CHECK(rig.doorbell() == dbr && rig.q.tx[0].completed == rig.q.tx[0].sent);
    };
    const unsigned triples = (last - block) / 4; // four blocks a triple
    for (unsigned round = 0; round < triples; ++round) {
        ordinary(uint16_t(8 + 4 * round), uint8_t(0x30 + round));
        ordinary(uint16_t(20 + 4 * round), uint8_t(0x50 + round));
        segmented(8158, uint8_t(0x70 + round));
    }
    while (block < last)
        ordinary(44, 0x6e); // up to the last block
    TX_CHECK(block == last && rig.q.tx[0].producer == last);
    rig.src.length = tcp(rig.src.bytes, 8158, 0x7f); // two blocks will not fit
    assert(rig.stage(want) == Hca::EthernetTxResult::ok);
    const uint16_t tail_bytes = rig.bytes;
    TX_CHECK(rig.hca.ethernet_ip_tx_service(rig.q));
    {
        auto *n = rig.wqe(last); // the tail is NOP-padded
        TX_CHECK(n[3] == cx5::ethernet_sq_opcode_nop && rig.w_index(n) == last);
        TX_CHECK((n[7] & 0x3f) == 1 && cx5::read_be32(n + 4) == uint32_t((rig.q.tx[0].sq.id << 8) | 1));
        TX_CHECK(rig.q.tx[0].sq_nop_blocks == 1u);
        auto *w = rig.wqe(0); // the LSO landed at block 0
        // The index hardware reports is the monotonic counter: the blocks
        // before it and the padding block put this work element at the
        // counter one past the ring, block 0.
        TX_CHECK(w[3] == 0x0e && rig.w_index(w) == last + 1 && (w[7] & 0x3f) == 7 &&
                 !memcmp(w + 30, rig.src.bytes, 54));
        TX_CHECK(tx_wqe_counter(rig.q) == last + 1);
        ethernet_completion(rig.q.tx[0].cq, rig.q.tx[0].consumer, 0, tx_wqe_counter(rig.q),
                            uint8_t(cx5::ethernet_cqe_req), Hca::TxQueue::cq_log);
        TX_CHECK(rig.hca.ethernet_ip_tx_service(rig.q));
    }
    done += tail_bytes;
    dbr += 3;
    ++posts;
    block = 2;
    TX_CHECK(rig.doorbell() == dbr && sim.doorbells == mmio + posts + 1); // +1: the NOP rings
    const uint32_t S = rig.q.tx[0].sent;                                  // every send so far, all completed
    const uint32_t segments = 6u * (triples + 2);
    TX_CHECK(S == posts + 1 && rig.q.tx[0].completed == S && rig.q.tx[0].errors == 0u);
    TX_CHECK(rig.q.tx[0].lso_segments == segments && rig.q.tx[0].sq_nop_blocks == 1u && rig.q.tx[0].lso_fallback == 0u);
    TX_CHECK(rig.q.tx[0].done_bytes == done && !rig.q.tx[0].fault);
    report("mix to the last block: NOP padding, LSO at block 0, counters equal start blocks", base);

    // ---- 3. Full window, distinct tags, late out-of-order completions ------
    base = tx_csum_failures;
    struct Kind {
        uint16_t payload;
        bool big;
        uint8_t tag;
    };
    Kind kinds[W] = {
        {8158, true, 0xc0}, {48, false, 0xc1},  {5000, true, 0xc2}, {96, false, 0xc3},
        {144, false, 0xc4}, {192, false, 0xc5}, {240, false, 0xc6}, {288, false, 0xc7},
    };
    for (unsigned i = 8; i < W; ++i) // the rest of the window: small, each its own tag
        kinds[i] = Kind{uint16_t(48 * i), false, uint8_t(0xc0 + i)};
    uint32_t start[W], ctr[W];
    uint16_t flen[W];
    std::vector<std::vector<uint8_t>> gold;
    uint32_t at = block, cat = rig.q.tx[0].producer; // block position and counter
    for (unsigned i = 0; i < W; ++i) {
        const uint16_t n = tcp(rig.src.bytes, kinds[i].payload, kinds[i].tag);
        rig.src.length = n;
        gold.emplace_back(rig.src.bytes, rig.src.bytes + n);
        start[i] = at;
        ctr[i] = cat;
        flen[i] = n;
        at = (at + (kinds[i].big ? 2u : 1u)) & last;
        cat += kinds[i].big ? 2u : 1u;
        const cx5::EthernetTxMetadata meta = kinds[i].big ? want : cx5::EthernetTxMetadata{};
        TX_CHECK(rig.stage(meta) == Hca::EthernetTxResult::ok);
    }
    TX_CHECK(rig.q.tx[0].sent == S && rig.hca.ethernet_ip_tx_service(rig.q));
    TX_CHECK(rig.q.tx[0].sent == S + W && rig.q.tx[0].completed == S && !rig.q.tx[0].ring.count() &&
             rig.hca.ethernet_ip_tx_credit(rig.q) == 0u); // the window is exactly full
    const uint32_t tail0 = rig.q.tx[0].posted_tail;       // DMA window of these
    for (unsigned i = 0; i < W; ++i) {
        const uint32_t slot = rig.q.tx[0].slot_of(tail0 + i);
        const uint8_t *p = rig.q.tx[0].pool.cpu + uint64_t(slot) * stride;
        TX_CHECK(p[54] == kinds[i].tag && !memcmp(p, gold[i].data(), flen[i])); // aliased?
        auto *w = rig.wqe(start[i]);
        TX_CHECK(rig.w_index(w) == uint16_t(ctr[i]));
        if (kinds[i].big)
            TX_CHECK(w[3] == 0x0e && (w[7] & 0x3f) == 7 && cx5::read_be32(w + 96) == uint32_t(kinds[i].payload) &&
                     cx5::read_be64(w + 104) == rig.q.tx[0].pool.dma + uint64_t(slot) * stride + 54);
        else
            TX_CHECK(w[3] == 0x0a && (w[7] & 0x3f) == 4 &&
                     cx5::read_be64(w + 56) == rig.q.tx[0].pool.dma + uint64_t(slot) * stride + 14);
    }
    for (unsigned i = 0; i < W; ++i)
        for (unsigned j = i + 1; j < W; ++j) // tags are distinct
            TX_CHECK(rig.q.tx[0].pool.cpu[uint64_t(rig.q.tx[0].slot_of(tail0 + i)) * stride + 54] !=
                     rig.q.tx[0].pool.cpu[uint64_t(rig.q.tx[0].slot_of(tail0 + j)) * stride + 54]);
    dbr += W + 2; // two of them take two blocks
    block += W + 2;
    TX_CHECK(rig.doorbell() == dbr && (rig.q.tx[0].producer & last) == block);
    // Completions arrive late and in a mixed order with holes: a poll must
    // consume nothing until the ring head arrives, then only the contiguous run.
    const uint32_t cqbase = rig.q.tx[0].consumer;
    for (uint32_t j = 0; j < W; ++j) { // nothing has arrived: every entry is a hole
        auto *e = rig.q.tx[0].cq.buffer.cpu + ((cqbase + j) & ((1u << Hca::TxQueue::cq_log) - 1)) * 64;
        memset(e, 0, 64);
        e[63] = uint8_t((((cqbase + j) >> Hca::TxQueue::cq_log) & 1) ^ 1);
    }
    TX_CHECK(tx_wqe_counter(rig.q) == uint16_t(ctr[0]));
    auto arrive = [&](uint32_t j) {
        ethernet_completion(rig.q.tx[0].cq, cqbase + j, 0, uint16_t(ctr[j]), uint8_t(cx5::ethernet_cqe_req),
                            Hca::TxQueue::cq_log); // the work-element counter
    };
    arrive(5);
    arrive(1);
    arrive(7);
    arrive(3);
    TX_CHECK(rig.hca.ethernet_ip_tx_service(rig.q) && rig.q.tx[0].completed == S && rig.q.tx[0].done_packets == S &&
             rig.q.tx[0].errors == 0u);
    arrive(2);
    arrive(6);
    TX_CHECK(rig.hca.ethernet_ip_tx_service(rig.q) && rig.q.tx[0].completed == S);
    arrive(0); // the head arrives
    TX_CHECK(rig.hca.ethernet_ip_tx_service(rig.q) && rig.q.tx[0].completed == S + 4 &&
             rig.q.tx[0].done_packets == S + 4); // consumed 0..3, stopped at the hole
    TX_CHECK(tx_wqe_counter(rig.q) == uint16_t(ctr[4]));
    for (unsigned i = 0; i < 4; ++i)
        done += flen[i];
    TX_CHECK(rig.q.tx[0].done_bytes == done);
    arrive(4);
    TX_CHECK(rig.hca.ethernet_ip_tx_service(rig.q) && rig.q.tx[0].completed == S + 8 &&
             rig.q.tx[0].done_packets == S + 8); // up to the next that has not arrived
    for (uint32_t j = 8; j < W; ++j)
        arrive(j);
    TX_CHECK(rig.hca.ethernet_ip_tx_service(rig.q) && rig.q.tx[0].completed == S + W);
    for (unsigned i = 4; i < W; ++i)
        done += flen[i];
    TX_CHECK(rig.q.tx[0].done_bytes == done && rig.q.tx[0].errors == 0u && !rig.q.tx[0].fault && rig.q.tx[0].live &&
             rig.hca.ethernet_ip_tx_credit(rig.q) == W);
    report("full mixed window: no DMA aliasing, late out-of-order CQEs, exact totals", base);

    // ---- 4. Payload equal to one MSS: an ordinary SEND, never an MSS -------
    base = tx_csum_failures;
    rig.src.length = tcp(rig.src.bytes, 1460, 0x8a);
    TX_CHECK(rig.stage(want) == Hca::EthernetTxResult::ok && rig.bytes == 1514);
    const uint16_t fb_bytes = rig.bytes;
    TX_CHECK(rig.hca.ethernet_ip_tx_service(rig.q) && rig.q.tx[0].sent == S + W + 1);
    {
        auto *w = rig.wqe(block);
        TX_CHECK(w[3] == 0x0a && rig.w_index(w) == tx_wqe_counter(rig.q) && (w[7] & 0x3f) == 4);
        TX_CHECK(w[20] == uint8_t(0xc0));   // the checksum bits are kept
        TX_CHECK(w[22] == 0 && w[23] == 0); // and no MSS is carried
        TX_CHECK(uint16_t((w[28] << 8) | w[29]) == cx5::ethernet_inline_size);
        TX_CHECK(cx5::read_be32(w + 48) == uint32_t(fb_bytes) - 14u);
        TX_CHECK(cx5::read_be64(w + 56) ==
                 rig.q.tx[0].pool.dma + uint64_t(rig.q.tx[0].slot_of(tail0 + W)) * stride + 14);
        TX_CHECK(tx_wqe_counter(rig.q) == rig.w_index(rig.wqe(block)));
        TX_CHECK(rig.q.tx[0].lso_fallback == 1u && rig.q.tx[0].lso_segments == segments + 10);
        ethernet_completion(rig.q.tx[0].cq, rig.q.tx[0].consumer, 0, tx_wqe_counter(rig.q),
                            uint8_t(cx5::ethernet_cqe_req), Hca::TxQueue::cq_log);
        TX_CHECK(rig.hca.ethernet_ip_tx_service(rig.q) && rig.q.tx[0].completed == S + W + 1);
    }
    done += fb_bytes;
    ++dbr;
    ++block;
    TX_CHECK(rig.doorbell() == dbr && (rig.q.tx[0].producer & last) == block && rig.q.tx[0].done_packets == S + W + 1 &&
             rig.q.tx[0].done_bytes == done);
    report("single-MSS request falls back: ordinary SEND, fallback counted, no MSS", base);

    // ---- 5. A segmentation request on UDP is refused at admission ----------
    base = tx_csum_failures;
    {
        CsumSpec udp;
        udp.protocol = 17;
        udp.payload = 500;
        rig.src.length = csum_frame(rig.src.bytes, udp);
        cx5::EthernetTxMetadata on_udp;
        on_udp.flags = uint16_t(l3 | l4 | lso);
        on_udp.family = 4;
        on_udp.protocol = 17;
        on_udp.mss = 1460;
        TX_CHECK(rig.stage(on_udp) == Hca::EthernetTxResult::invalid && !rig.bytes);
        TX_CHECK(!rig.q.tx[0].ring.count() && !rig.q.tx[0].ring.reserved());
        TX_CHECK(rig.q.tx[0].sent == S + W + 1 && (rig.q.tx[0].producer & last) == block && rig.doorbell() == dbr);
        TX_CHECK(rig.q.tx[0].lso_refused == 0u); // refusals after admission never ran
        TX_CHECK(!rig.q.tx[0].fault && rig.q.tx[0].live);
    }
    report("UDP segmentation request refused at admission, nothing posted", base);

    rig.close();
    puts(tx_csum_failures == total_base ? "PASS TX LSO mixed traffic: LSO WQE, NOP padding, window ordering, fallback "
                                          "and refusal (five lines above)"
                                        : "FAIL TX LSO mixed traffic (see lines above)");
}

// Scaled pair against the single-queue pair: what one extra send queue
// costs, and where the firmware gets told about it. The contract says TX CQ1
// reports to EQ1 when the platform granted a second vector; the create path
// builds the two TX CQs before it creates EQ1, so this pins the defect.
void ethernet_tss_create_destroy() {
    auto measure = [](bool tss, size_t &objects, size_t &buffers, unsigned &mkeys) {
        reset();
        Hca hca;
        assert(hca.attach_and_start(nullptr, nullptr));
        assert(hca.configure_ethernet_mtu(9000));
        Hca::EthernetQueues q;
        assert(hca.ethernet_create(q, 2, 3, false, tss));
        assert(hca.ethernet_ip_start(q, 9000));
        objects = sim.objects.size();
        buffers = sim.buffers;
        mkeys = sim.mkey_creates;
        assert(hca.ethernet_ip_stop(q));
        assert(hca.ethernet_destroy(q));
        assert(hca.stop() && sim.objects.empty() && !sim.buffers);
    };
    size_t o1 = 0, b1 = 0, o2 = 0, b2 = 0;
    unsigned m1 = 0, m2 = 0;
    measure(false, o1, b1, m1);
    measure(true, o2, b2, m2);
    assert(o2 == o1 + 3); // TX CQ1, SQ1 and its pool MKey
    assert(m2 == m1 + 1); // one more pool MKey
    assert(b2 == b1 + 3); // CQ ring, WQE page and pool

    reset();
    Hca hca;
    hca.user_queues_requested = true; // the second doorbell page needs 16 KiB UAR
    assert(hca.attach_and_start(nullptr, nullptr));
    assert(hca.configure_ethernet_mtu(9000));
    Hca::EthernetQueues q;
    const size_t eqs = sim.eq_vectors.size();
    assert(hca.ethernet_create(q, 2, 3, false, true) && q.eq_live[0] && q.eq_live[1]);
    assert(sim.eq_vectors.size() == eqs + 2);
    assert(sim.eq_vectors[eqs] == 2 && sim.eq_vectors[eqs + 1] == 3);
    assert(sim.cq_eqn[q.tx[0].cq.object.id] == q.eq[0].id);
    assert(sim.cq_eqn[q.rx[0].cq.object.id] == q.eq[0].id);
    assert(sim.cq_eqn[q.rx[1].cq.object.id] == q.eq[1].id);
    // TX CQ1 was created before EQ1 existed and inherited EQ0. It must name
    // the second vector's queue like RX CQ1 does.
    assert(sim.cq_eqn[q.tx[1].cq.object.id] == q.eq[1].id);
    assert(q.tx[1].uar2 && !q.tx[0].uar2);
    assert(hca.ethernet_ip_start(q, 9000));
    assert(q.tx[1].live && q.tx[1].mr.live && q.tx[1].pool.cpu && q.tx[1].key);
    assert(hca.ethernet_ip_stop(q));
    assert(hca.ethernet_destroy(q) && !q.live);
    assert(hca.stop() && sim.objects.empty() && !sim.buffers);
}

// Large-receive offload enablement. The probe reads a second QUERY_HCA_CAP
// (op_mod 3, Ethernet offloads) for the per-protocol bits, minimum MSS and
// the four timer periods; a refused offload query leaves the general caps
// intact and every LRO bit off. In this experimental build merging is wired
// only to one complete five-tuple selector: without all four fields, or
// without capability, minimum MSS and a timer the 16-bit TIR field can
// carry, there is no merging TIR at all — and the ordinary TCP TIR never
// carries merge fields under any outcome.
void ethernet_lro_create() {
    { // Capability probe: the offload block decodes as configured.
        reset();
        sim.eth_lro_cap = true;
        sim.eth_lro_psh = true;
        sim.eth_lro_timestamp = true;
        sim.eth_lro_min_mss = 536;
        sim.eth_lro_timers[0] = 700;
        sim.eth_lro_timers[1] = 1;
        sim.eth_lro_timers[2] = 300;
        sim.eth_lro_timers[3] = 0x80000001u;
        Hca hca;
        assert(hca.attach_and_start(nullptr, nullptr));
        Hca::EthernetCaps caps;
        assert(hca.query_ethernet_caps(caps));
        assert(caps.lro_cap && caps.lro_psh_flag && caps.lro_timestamp);
        assert(caps.lro_min_mss == 536);
        assert(caps.lro_timer_periods[0] == 700 && caps.lro_timer_periods[1] == 1);
        assert(caps.lro_timer_periods[2] == 300);
        assert(caps.lro_timer_periods[3] == 0x80000001u); // high bit survives
        // A refused offload query is honest: the probe still answers, the
        // general block still decodes, and no LRO bit is claimed.
        sim.fail_eth_caps = true;
        Hca::EthernetCaps off;
        assert(hca.query_ethernet_caps(off) && off.valid);
        assert(off.nic_flow_table && !off.lro_cap && !off.lro_psh_flag && !off.lro_timestamp && off.lro_min_mss == 0);
        assert(off.lro_timer_periods[0] == 0 && off.lro_timer_periods[3] == 0);
        sim.fail_eth_caps = false;
        assert(hca.query_ethernet_caps(caps) && caps.lro_cap); // probe again
        assert(hca.stop());
    }
    // Boot with the given offload caps and create queues with the given
    // request; a merge TIR with `want` as its timeout exists exactly when
    // negotiation succeeds. `fail` refuses the offload query itself.
    const cx5::EthernetLroFlow flow{0x0a000001, 0x14000002, 30000, 44321};
    auto gated = [](bool cap, unsigned mss, uint32_t t0, uint32_t t1, uint32_t t2, uint32_t t3, bool rss, bool lro,
                    cx5::EthernetLroFlow selector, uint16_t want, bool fail = false, bool deliver = true,
                    bool general = false) {
        reset();
        sim.eth_lro_cap = cap;
        sim.eth_lro_min_mss = mss;
        sim.eth_lro_timers[0] = t0;
        sim.eth_lro_timers[1] = t1;
        sim.eth_lro_timers[2] = t2;
        sim.eth_lro_timers[3] = t3;
        sim.fail_eth_caps = fail;
        Hca hca;
        assert(hca.attach_and_start(nullptr, nullptr));
        assert(hca.configure_ethernet_mtu(9000));
        Hca::EthernetQueues q;
        assert(hca.ethernet_create(q, 2, 3, rss, false, lro, selector, deliver, general));
        assert(q.rss == rss);
        assert(q.lro == (want != 0));
        assert(q.lro_general == (want != 0 && general));
        assert(q.lro_experimental == (want != 0 && !general));
        if (q.lro && !general) {
            assert(q.lro_flow.complete() && q.lro_flow.local_ipv4 == selector.local_ipv4 &&
                   q.lro_flow.peer_ipv4 == selector.peer_ipv4 && q.lro_flow.local_port == selector.local_port &&
                   q.lro_flow.peer_port == selector.peer_port);
        } else if (q.lro) {
            assert(!q.lro_flow.complete()); // general mode names no flow
        }
        assert(q.lro_timeout == want);
        assert(q.lro_max_payload == uint8_t((65536 - 256) >> 8));
        // The merge TIR belongs to the five-tuple mode; general mode has none.
        assert(q.tir_merge.live == (want != 0 && !general));
        // Merge fields are state of the named RQs. General mode labels the
        // indirect TIR, and the direct fallback that later re-points RQ0 must
        // carry the identical mask, timeout and payload (delivery off
        // negotiates nothing, so both stay zero). Five-tuple mode keeps the
        // ordinary pair clean and merges on a direct TIR naming RQ1.
        if (rss) {
            // Five-tuple mode narrows the table to queue 0 and hashes nothing
            // else; every other layout adds the three spread TIRs, which must
            // repeat the first one's merge fields exactly.
            const bool dedicated = want && !general;
            assert(sim.tir_creates.size() == (dedicated ? 3u : 5u));
            for (const auto &tir : q.tir_spread)
                assert(tir.live == !dedicated);
            for (unsigned i = 2; !dedicated && i < 5; ++i)
                assert(sim.tir_creates[i].disp == 1 && sim.tir_creates[i].lro_merge == sim.tir_creates[0].lro_merge &&
                       sim.tir_creates[i].lro_timeout == sim.tir_creates[0].lro_timeout &&
                       sim.tir_creates[i].lro_payload == sim.tir_creates[0].lro_payload);
            assert(sim.tir_creates[0].disp == 1);
            assert(sim.tir_creates[1].disp == 0); // direct fallback
            if (want && general)
                assert(sim.tir_creates[0].lro_merge == 1 && sim.tir_creates[0].lro_timeout == want &&
                       sim.tir_creates[0].lro_payload == 255);
            else
                assert(sim.tir_creates[0].lro_merge == 0 && sim.tir_creates[0].lro_timeout == 0 &&
                       sim.tir_creates[0].lro_payload == 0);
            if (general)
                assert(sim.tir_creates[1].lro_merge == sim.tir_creates[0].lro_merge &&
                       sim.tir_creates[1].lro_timeout == sim.tir_creates[0].lro_timeout &&
                       sim.tir_creates[1].lro_payload == sim.tir_creates[0].lro_payload);
            else {
                assert(sim.tir_creates[1].lro_merge == 0 && sim.tir_creates[1].lro_timeout == 0 &&
                       sim.tir_creates[1].lro_payload == 0);
                if (want)
                    assert(sim.tir_creates[2].disp == 0 && sim.tir_creates[2].target == q.rx[1].rq.id &&
                           sim.tir_creates[2].lro_merge == 1 && sim.tir_creates[2].lro_timeout == want &&
                           sim.tir_creates[2].lro_payload == 255);
            }
        } else {
            assert(sim.tir_creates.size() == 1 && sim.tir_creates[0].disp == 0);
            assert(sim.tir_creates[0].lro_merge == 0 && sim.tir_creates[0].lro_timeout == 0 &&
                   sim.tir_creates[0].lro_payload == 0); // no LRO without rss
        }
        assert(hca.ethernet_ip_start(q, 9000) && hca.ethernet_ip_stop(q));
        assert(hca.ethernet_destroy(q));
        assert(hca.stop());
    };
    gated(true, 536, 700, 1, 300, 0x80000001u, true, true, flow, 1);       // smallest period wins
    gated(true, 536, 0x10000, 300, 0, 0x80000000u, true, true, flow, 300); // >16 bits unusable
    gated(false, 536, 700, 1, 300, 0x80000001u, true, true, flow, 0);      // no lro_cap
    gated(true, 0, 700, 1, 300, 0, true, true, flow, 0);                   // no minimum MSS
    gated(true, 536, 0, 0, 0, 0, true, true, flow, 0);                     // no usable timer
    gated(true, 536, 700, 1, 300, 0, true, false, flow, 0);                // not requested
    gated(true, 536, 700, 1, 300, 0, false, true, flow, 0);                // no rss, direct TIR only
    gated(true, 536, 700, 1, 300, 0, true, true, flow, 0, true);           // offload query refused
    // An incomplete selector keeps merging entirely off; there is
    // deliberately no broad path, so a zero port or address with full caps
    // still leaves the pair RSS-only with no merging TIR anywhere.
    {
        cx5::EthernetLroFlow zero_port = flow;
        zero_port.peer_port = 0;
        gated(true, 536, 700, 1, 300, 0, true, true, zero_port, 0);
    }
    {
        cx5::EthernetLroFlow zero_ip = flow;
        zero_ip.peer_ipv4 = 0;
        gated(true, 536, 700, 1, 300, 0, true, true, zero_ip, 0);
    }
    // Merging additionally requires the delivery KPI (mbuf LRO accessors).
    // With lro_delivery false — the shipped default — the same complete
    // selector and full capabilities leave the pair RSS-only: no merge TIR,
    // no merge fields on the ordinary indirect TIR, and lro stays off.
    gated(true, 536, 700, 1, 300, 0, true, true, flow, 0, false, false);
    gated(true, 536, 700, 1, 300, 0, false, true, flow, 0, false, false); // no rss either
    // General mode merges all unfragmented IPv4 TCP on the ordinary indirect
    // TIR: an empty selector is enough, and a full one does not make it the
    // five-tuple mode. The same capability, timer, rss and delivery gates
    // apply; without general an empty selector stays off.
    gated(true, 536, 0x10000, 300, 0, 0x80000000u, true, true, cx5::EthernetLroFlow{}, 300, false, true, true);
    gated(true, 536, 0x10000, 300, 0, 0x80000000u, true, true, flow, 300, false, true, true);
    gated(true, 536, 700, 1, 300, 0, true, true, cx5::EthernetLroFlow{}, 0, false, false,
          true); // general with delivery off: no LRO, fallback mirrors zero
    gated(true, 536, 700, 1, 300, 0, true, true, cx5::EthernetLroFlow{}, 0);
    gated(false, 536, 700, 1, 300, 0, true, true, cx5::EthernetLroFlow{}, 0, false, true);
    gated(true, 536, 0, 0, 0, 0, true, true, cx5::EthernetLroFlow{}, 0, false, true);
    gated(true, 536, 700, 1, 300, 0, true, true, cx5::EthernetLroFlow{}, 0, false, false, true);
    gated(true, 536, 700, 1, 300, 0, false, true, cx5::EthernetLroFlow{}, 0, false, true);
    puts("PASS Ethernet LRO enablement: separate offload caps decode, refused "
         "query, incomplete selectors and a missing delivery KPI stay off, "
         "smallest usable timer; general mode mirrors the negotiated fields "
         "onto the direct fallback (identical mask, timeout and payload, zero "
         "with delivery off) and five-tuple mode merges on a direct TIR "
         "naming the second receive queue");
}

// Object discipline for the isolated merge TIR. The destroy path keys on
// object ownership, not on a numeric id: a firmware id of 0 for the merge
// TIR must still behave as a live object and be destroyed exactly once, in
// order (ordinary TIR, merge TIR, fallback, then the RQT). A refused merge
// TIR creation unwinds everything created before it and leaves no merge TIR
// behind. (Property plumbing and teardown clearing live in the IOService
// layer; that path is not reachable in this offline harness.)
void ethernet_lro_experimental_objects() {
    const cx5::EthernetLroFlow flow{0x0a000001, 0x14000002, 30000, 44321};
    auto at = [](uint16_t op, uint32_t id) {
        for (size_t i = 0; i < sim.destroy_log.size(); ++i)
            if (sim.destroy_log[i].op == op && sim.destroy_log[i].id == id) return (long)i;
        return -1L;
    };
    auto count = [](uint16_t op, uint32_t id) {
        unsigned n = 0;
        for (const auto &d : sim.destroy_log)
            if (d.op == op && d.id == id) ++n;
        return n;
    };
    { // Firmware hands back object id 0 for the merge TIR.
        reset();
        sim.eth_lro_cap = true;
        sim.eth_lro_min_mss = 536;
        sim.eth_lro_timers[0] = 300;
        sim.force_tir_id_zero_at = 3;
        Hca hca;
        assert(hca.attach_and_start(nullptr, nullptr));
        assert(hca.configure_ethernet_mtu(9000));
        Hca::EthernetQueues q;
        assert(hca.ethernet_create(q, 2, 3, true, false, true, flow, true));
        assert(q.lro && q.tir_merge.live && q.tir_merge.id == 0);
        assert(sim.tir_creates.size() == 3 && sim.tir_creates[2].lro_merge == 1);
        const uint32_t ordinary = q.tir.id, fallback = q.tir_fallback.id, rqt = q.rqt.id;
        assert(hca.ethernet_destroy(q));
        const long one = at(0x902, ordinary), two = at(0x902, 0u), three = at(0x902, fallback), four = at(0x918, rqt);
        assert(one >= 0 && two == one + 1 && three == two + 1 && four > three);
        assert(count(0x902, 0u) == 1); // destroyed exactly once
        assert(!q.tir_merge.live && !q.live && !q.owned);
        // Queue-scoped objects are gone (each destroyed exactly once above);
        // device-level objects stay live until the Hca itself stops.
        assert(sim.objects.count(ordinary) == 0 && sim.objects.count(0) == 0 && sim.objects.count(fallback) == 0 &&
               sim.objects.count(rqt) == 0);
        assert(hca.stop());
        assert(sim.objects.empty());
    }
    { // The merge TIR creation is refused: unwind with nothing retained.
        reset();
        sim.eth_lro_cap = true;
        sim.eth_lro_min_mss = 536;
        sim.eth_lro_timers[0] = 300;
        sim.create_tir_fails_at = 3;
        Hca hca;
        assert(hca.attach_and_start(nullptr, nullptr));
        assert(hca.configure_ethernet_mtu(9000));
        Hca::EthernetQueues q;
        assert(!hca.ethernet_create(q, 2, 3, true, false, true, flow, true));
        assert(!q.live && !q.owned);
        assert(!q.tir_merge.live && !q.tir.live && !q.tir_fallback.live && !q.rqt.live);
        // The refused attempt burned no ids, so the three objects it created
        // (RQT, indirect TIR, fallback TIR) are exactly the highest three ids.
        // Every one must be gone; only device-level objects may remain, and
        // they leave with stop().
        const uint32_t first = sim.next_id - 3;
        for (uint32_t id = first; id < sim.next_id; ++id)
            assert(sim.objects.count(id) == 0);
        assert(sim.ftes.empty());
        assert(sim.tir_creates.size() == 3 && sim.tir_creates[2].lro_merge == 1);
        assert(hca.stop());
        assert(sim.objects.empty());
    }
    puts("PASS Ethernet LRO objects: merge TIR destroyed once in order (both "
         "TIRs before the RQT) even with firmware id 0, and a refused merge "
         "create unwinds everything with no merge TIR left live");
}

// Steering for the isolated flow. The port group is created first so it
// outranks the TCP group, which in turn outranks the MAC group; the single
// port rule lands at index 0 and forwards to the merge TIR with the exact
// five-tuple, while the TCP rule sits at index 4 on the ordinary TIR and
// every other destination stays on the direct fallback. Unsteer destroys
// the port group first.
void ethernet_lro_experimental_steering() {
    const cx5::EthernetLroFlow flow{0x0a000001, 0x14000002, 30000, 44321};
    auto at = [](uint16_t op, uint32_t id) {
        for (size_t i = 0; i < sim.destroy_log.size(); ++i)
            if (sim.destroy_log[i].op == op && sim.destroy_log[i].id == id) return (long)i;
        return -1L;
    };
    { // Diagnostic scope: all three groups exist, no port rule yet.
        reset();
        sim.eth_lro_cap = true;
        sim.eth_lro_min_mss = 536;
        sim.eth_lro_timers[0] = 300;
        Hca hca;
        assert(hca.attach_and_start(nullptr, nullptr));
        assert(hca.configure_ethernet_mtu(9000));
        Hca::EthernetQueues q;
        Hca::EthernetSteering st;
        assert(hca.ethernet_create(q, 2, 3, true, false, true, flow, true) && q.lro_experimental);
        assert(hca.ethernet_steer(st, q, cx5::EthernetSteeringScope::diagnostic));
        assert(sim.flow_groups.size() == 3);
        assert(sim.flow_groups[0].first == 0 && sim.flow_groups[0].last == 3 &&
               sim.flow_groups[0].ip_proto); // port group first
        assert(sim.flow_groups[1].first == 4 && sim.flow_groups[1].last == 7 &&
               sim.flow_groups[1].ip_proto); // TCP group moved up
        assert(sim.flow_groups[2].first == 8 && sim.flow_groups[2].last == 31 &&
               !sim.flow_groups[2].ip_proto);                // MAC group last
        assert(sim.ftes.size() == 1 && st.entry_count == 1); // only the G3 rule
        assert(sim.ftes.count(0) == 0 && sim.ftes.count(4) == 0);
        assert(st.group_port.live);
        const uint32_t port_group = st.group_port.id, tcp_group = st.group_l4.id, mac_group = st.group.id;
        assert(hca.ethernet_unsteer(st) && !st.owned);
        const long p = at(0x934, port_group), t = at(0x934, tcp_group), m = at(0x934, mac_group);
        assert(p >= 0 && p < t && t < m); // port group destroyed first
        assert(hca.ethernet_destroy(q) && hca.stop());
    }
    { // Data scope: the port rule enters the merge TIR, the TCP rule the
        // ordinary one, everything else the fallback; the five-tuple in the
        // entry is the flow's, so no other tuple can hit this rule.
        reset();
        sim.eth_lro_cap = true;
        sim.eth_lro_min_mss = 536;
        sim.eth_lro_timers[0] = 300;
        Hca hca;
        assert(hca.attach_and_start(nullptr, nullptr));
        assert(hca.configure_ethernet_mtu(9000));
        Hca::EthernetQueues q;
        Hca::EthernetSteering st;
        assert(hca.ethernet_create(q, 2, 3, true, false, true, flow, true) && q.lro_experimental);
        assert(hca.ethernet_steer(st, q, cx5::EthernetSteeringScope::ipv4));
        assert(sim.ftes.count(0) == 1);
        const auto &port = sim.ftes.at(0);
        assert(port.tirn == q.tir_merge.id && port.ethertype == cx5::ethernet_ipv4_ethertype);
        assert(!memcmp(port.mac, hca.mac, 6));
        assert(port.src_ipv4 == flow.peer_ipv4 && port.dst_ipv4 == flow.local_ipv4 && port.sport == flow.peer_port &&
               port.dport == flow.local_port);
        assert(sim.ftes.count(4) == 1);
        assert(sim.ftes.at(4).tirn == q.tir.id); // the ordinary TIR
        assert(sim.ftes.at(4).src_ipv4 == 0 && sim.ftes.at(4).sport == 0);
        assert(sim.ftes.count(1) == 0 && sim.ftes.count(2) == 0 && sim.ftes.count(3) == 0 &&
               sim.ftes.count(5) == 0);                          // one rule each
        auto mac_rule = [&](const uint8_t *mac, uint16_t type) { // fallback-range scan
            for (uint16_t s = 0; s < st.entry_count; ++s)
                if (st.entries[s].index >= cx5::ethernet_mac_entry_first && !memcmp(st.entries[s].mac, mac, 6) &&
                    st.entries[s].ethertype == type)
                    return st.entries[s].index;
            return uint16_t(0xffff);
        };
        const int arp = mac_rule(hca.mac, cx5::ethernet_arp_ethertype);
        assert(arp >= 8 && sim.ftes.at(uint16_t(arp)).tirn == q.tir_fallback.id);
        const int v4 = mac_rule(hca.mac, cx5::ethernet_ipv4_ethertype);
        assert(v4 >= 8 && sim.ftes.at(uint16_t(v4)).tirn == q.tir_fallback.id);
        const uint8_t broadcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
        const int bcast = mac_rule(broadcast, cx5::ethernet_arp_ethertype);
        assert(bcast >= 8 && sim.ftes.at(uint16_t(bcast)).tirn == q.tir_fallback.id);
        assert(hca.ethernet_unsteer(st) && !st.owned);
        assert(hca.ethernet_destroy(q) && hca.stop());
    }
    { // Same request with the delivery KPI missing (lro_delivery false):
        // steering cannot distinguish it from the ordinary layout — no port
        // group, the TCP group owns 0..7, and its rule at index 0 forwards
        // to the ordinary TIR. Merging was never negotiated, so nothing in
        // the table points at a merge TIR.
        reset();
        sim.eth_lro_cap = true;
        sim.eth_lro_min_mss = 536;
        sim.eth_lro_timers[0] = 300;
        Hca hca;
        assert(hca.attach_and_start(nullptr, nullptr));
        assert(hca.configure_ethernet_mtu(9000));
        Hca::EthernetQueues q;
        Hca::EthernetSteering st;
        assert(hca.ethernet_create(q, 2, 3, true, false, true, flow, false));
        assert(!q.lro && !q.lro_experimental && !q.tir_merge.live);
        assert(hca.ethernet_steer(st, q, cx5::EthernetSteeringScope::ipv4));
        assert(sim.flow_groups.size() == 2); // no port group at all
        assert(sim.flow_groups[0].first == 0 && sim.flow_groups[0].last == 7 &&
               sim.flow_groups[0].ip_proto); // TCP group back at 0..7
        assert(sim.flow_groups[1].first == 8 && sim.flow_groups[1].last == 31 && !sim.flow_groups[1].ip_proto);
        assert(!st.group_port.live);
        assert(sim.ftes.count(0) == 1 && sim.ftes.at(0).tirn == q.tir.id &&
               sim.ftes.at(0).src_ipv4 == 0); // ordinary rule, no tuple
        assert(sim.ftes.count(1) == 1 && sim.ftes.at(1).ip_protocol == 17 &&
               sim.ftes.at(1).tirn == q.tir_spread[1].id); // IPv4 UDP
        for (uint16_t idx : {2u, 3u, 4u})
            assert(sim.ftes.count(idx) == 0);
        assert(hca.ethernet_unsteer(st) && !st.owned);
        assert(hca.ethernet_destroy(q) && hca.stop());
    }
    puts("PASS Ethernet LRO steering: port group outranks the moved TCP group, "
         "index 0 forwards the exact five-tuple to the merge TIR, index 4 to "
         "the ordinary TIR, all else stays on the fallback, unsteer first "
         "destroys the port group; without delivery the ordinary layout "
         "(TCP group 0..7, no port group) is what gets installed");
}

namespace {
// Replay over the commands the fake transport recorded: merge attributes
// are state of the RQs a TIR names, and the last TIR pointing at a queue
// sets its fields (upstream mlx5 ab0394fe2c25, 26ab7b384525, 4cce2ccf08fb).
struct MergeState {
    unsigned merge = 0, timeout = 0, payload = 0, setters = 0;
};
bool tir_names(const Simulation::TirRecord &t, uint32_t rq) {
    if (t.disp == 0) return t.target == rq; // direct inline RQN
    for (const auto &r : sim.rqt_creates)
        if (r.id == t.target) // zero is a legal id
            for (unsigned i = 0; i < r.count; ++i)
                if (r.target[i] == rq) return true;
    return false;
}
MergeState merge_state(uint32_t rq) {
    MergeState m;
    for (const auto &t : sim.tir_creates) {
        if (!tir_names(t, rq)) continue;
        m.merge = t.lro_merge;
        m.timeout = t.lro_timeout;
        m.payload = t.lro_payload;
        ++m.setters;
    }
    return m;
}
unsigned merge_pointers(uint32_t rq, bool merged) {
    unsigned n = 0;
    for (const auto &t : sim.tir_creates)
        if ((t.lro_merge != 0) == merged && tir_names(t, rq)) ++n;
    return n;
}
const Simulation::TirRecord *tir_by_id(uint32_t id) {
    for (const auto &t : sim.tir_creates)
        if (t.id == id) return &t;
    return nullptr;
}
} // namespace

// General IPv4 points at RQ0 repeatedly - the indirect merging TIR over both
// queues, the direct fallback, then the three other hashing TIRs - so each
// later CREATE_TIR must carry the identical negotiated mask, timeout and
// payload: the last pointer wins, and otherwise a queue would leave the merge
// path. Ordinary RSS and direct
// layouts must stay exactly as before.
void ethernet_lro_rq_merge_state() {
    struct LroRig {
        Hca hca;
        std::unique_ptr<Hca::EthernetQueues> q; // megabytes: heap
        LroRig(bool rss, bool lro, bool delivery, bool general, bool rqt_zero = false) {
            reset();
            q = std::make_unique<Hca::EthernetQueues>();
            sim.eth_lro_cap = true;
            sim.eth_lro_min_mss = 536;
            sim.eth_lro_timers[0] = 300;
            sim.force_rqt_id_zero = rqt_zero;
            assert(hca.attach_and_start(nullptr, nullptr));
            assert(hca.configure_ethernet_mtu(9000));
            assert(hca.ethernet_create(*q, 2, 3, rss, false, lro, cx5::EthernetLroFlow{}, delivery, general));
            assert(hca.ethernet_ip_start(*q, 9000));
        }
        ~LroRig() {
            assert(hca.ethernet_ip_stop(*q));
            assert(hca.ethernet_destroy(*q));
            assert(hca.stop());
        }
    };
    { // Delivery on: both queues end merged with the negotiated triple and
        // RQ0's final writer, the fallback, carries 1/300/255 exactly.
        LroRig rig(true, true, true, true);
        const uint32_t rq0 = rig.q->rx[0].rq.id, rq1 = rig.q->rx[1].rq.id;
        assert(rig.q->lro && rig.q->lro_general && !rig.q->tir_merge.live);
        assert(sim.rqt_creates.size() == 1 && sim.rqt_creates[0].count == 2 && sim.rqt_creates[0].target[0] == rq0 &&
               sim.rqt_creates[0].target[1] == rq1);
        assert(sim.tir_creates.size() == 5);
        const MergeState m0 = merge_state(rq0), m1 = merge_state(rq1);
        assert(m1.setters == 4 && m1.merge == 1 && m1.timeout == 300 && m1.payload == 255);
        assert(m0.setters == 5 && m0.merge == 1 && m0.timeout == 300 && m0.payload == 255);
        const Simulation::TirRecord *fb = tir_by_id(rig.q->tir_fallback.id);
        assert(fb && fb == &sim.tir_creates[1] && fb->disp == 0 && fb->target == rq0);
        assert(fb->lro_merge == 1 && fb->lro_timeout == 300 && fb->lro_payload == 255);
    }
    { // Delivery off negotiates nothing: both TIRs carry the same zeros.
        LroRig rig(true, true, false, true);
        assert(!rig.q->lro && !rig.q->lro_general);
        assert(sim.tir_creates.size() == 5);
        const Simulation::TirRecord &indirect = sim.tir_creates[0];
        const Simulation::TirRecord *fb = tir_by_id(rig.q->tir_fallback.id);
        assert(fb && fb->disp == 0 && fb->target == rig.q->rx[0].rq.id && !indirect.lro_merge);
        assert(fb->lro_merge == indirect.lro_merge && fb->lro_timeout == indirect.lro_timeout &&
               fb->lro_payload == indirect.lro_payload);
        assert(merge_state(rig.q->rx[0].rq.id).setters == 5 && merge_state(rig.q->rx[0].rq.id).merge == 0);
    }
    { // Ordinary RSS without any merge request: unchanged two-entry table,
        // nothing labelled.
        LroRig rig(true, false, false, false);
        const uint32_t rq0 = rig.q->rx[0].rq.id, rq1 = rig.q->rx[1].rq.id;
        assert(sim.rqt_creates.size() == 1 && sim.rqt_creates[0].count == 2 && sim.rqt_creates[0].target[0] == rq0 &&
               sim.rqt_creates[0].target[1] == rq1);
        for (const auto &t : sim.tir_creates)
            assert(t.lro_merge == 0 && t.lro_timeout == 0 && t.lro_payload == 0);
        const MergeState m0 = merge_state(rq0), m1 = merge_state(rq1);
        assert(m0.setters == 5 && m0.merge == 0 && m1.setters == 4 && m1.merge == 0);
    }
    { // A direct pair names RQ0 once, leaves RQ1 unpointed, sends no table.
        LroRig rig(false, false, false, false);
        assert(sim.rqt_creates.empty() && sim.tir_creates.size() == 1);
        assert(merge_state(rig.q->rx[0].rq.id).setters == 1);
        assert(merge_state(rig.q->rx[1].rq.id).setters == 0);
    }
    { // A table numbered 0 still resolves destinations by number.
        LroRig rig(true, false, false, false, true);
        assert(sim.rqt_creates[0].id == 0 && sim.tir_creates[0].disp != 0 && sim.tir_creates[0].target == 0);
        assert(merge_state(rig.q->rx[0].rq.id).setters == 5 && merge_state(rig.q->rx[1].rq.id).setters == 4);
    }
}

// The five-tuple experiment must physically isolate its merge TIR - direct
// on RQ1, all ordinary table destinations on RQ0, fallback direct RQ0 - so
// no queue is ever claimed by both a merging and a non-merging TIR and
// hardware never has to arbitrate a conflict it cannot isolate.
void ethernet_lro_dedicated_isolation() {
    const cx5::EthernetLroFlow flow{0x0a000001, 0x14000002, 30000, 44321};
    auto setup = [&](bool rss, Hca &hca, Hca::EthernetQueues &q, unsigned zero_at = 0) {
        reset();
        sim.eth_lro_cap = true;
        sim.eth_lro_min_mss = 536;
        sim.eth_lro_timers[0] = 300;
        sim.force_tir_id_zero_at = zero_at;
        assert(hca.attach_and_start(nullptr, nullptr));
        assert(hca.configure_ethernet_mtu(9000));
        assert(hca.ethernet_create(q, 2, 3, rss, false, true, flow, true));
    };
    { // Negotiated dedicated layout: three TIRs, merge direct on RQ1.
        Hca hca;
        Hca::EthernetQueues q;
        setup(true, hca, q);
        assert(q.lro && q.lro_experimental && !q.lro_general && q.tir_merge.live);
        assert(hca.ethernet_ip_start(q, 9000));
        const uint32_t rq0 = q.rx[0].rq.id, rq1 = q.rx[1].rq.id;
        assert(sim.rqt_creates.size() == 1);
        const auto &rqt = sim.rqt_creates[0];
        assert((rqt.count == 1 || rqt.count == 2) && rqt.target[0] == rq0 && (rqt.count == 1 || rqt.target[1] == rq0));
        assert(sim.tir_creates.size() == 3);
        assert(sim.tir_creates[0].disp != 0 && sim.tir_creates[0].target == rqt.id &&
               sim.tir_creates[0].lro_merge == 0);
        assert(sim.tir_creates[1].disp == 0 && sim.tir_creates[1].target == rq0 && sim.tir_creates[1].lro_merge == 0);
        assert(sim.tir_creates[2].disp == 0 && sim.tir_creates[2].target == rq1 && sim.tir_creates[2].lro_merge == 1 &&
               sim.tir_creates[2].lro_timeout == 300 && sim.tir_creates[2].lro_payload == 255);
        const MergeState m1 = merge_state(rq1), m0 = merge_state(rq0);
        assert(m1.setters == 1 && m1.merge == 1 && m1.timeout == 300 && m1.payload == 255);
        assert(m0.setters == 2 && m0.merge == 0 && m0.timeout == 0 && m0.payload == 0);
        assert(merge_pointers(rq0, true) == 0 && merge_pointers(rq0, false) == 2 && merge_pointers(rq1, true) == 1 &&
               merge_pointers(rq1, false) == 0);
        assert(hca.ethernet_ip_stop(q) && hca.ethernet_destroy(q) && hca.stop());
    }
    { // A merge TIR numbered 0 keeps its destination and its routing.
        Hca hca;
        Hca::EthernetQueues q;
        Hca::EthernetSteering st;
        setup(true, hca, q, 3);
        assert(q.lro_experimental && q.tir_merge.id == 0);
        assert(hca.ethernet_steer(st, q, cx5::EthernetSteeringScope::ipv4));
        assert(sim.ftes.count(0) == 1 && sim.ftes.at(0).tirn == 0);
        assert(sim.tir_creates[2].disp == 0 && sim.tir_creates[2].id == 0 &&
               sim.tir_creates[2].target == q.rx[1].rq.id);
        assert(merge_state(q.rx[1].rq.id).setters == 1 && merge_state(q.rx[1].rq.id).merge == 1);
        assert(merge_pointers(q.rx[0].rq.id, true) == 0 && merge_pointers(q.rx[1].rq.id, false) == 0);
        assert(hca.ethernet_unsteer(st) && hca.ethernet_destroy(q) && hca.stop());
    }
    { // Without receive scaling there is no second queue to isolate onto:
        // the five-tuple request is refused outright.
        Hca hca;
        Hca::EthernetQueues q;
        setup(false, hca, q);
        assert(!q.lro && !q.lro_experimental && !q.tir_merge.live);
        assert(sim.rqt_creates.empty() && sim.tir_creates.size() == 1 && sim.tir_creates[0].lro_merge == 0);
        assert(hca.ethernet_ip_start(q, 9000) && hca.ethernet_ip_stop(q));
        assert(hca.ethernet_destroy(q) && hca.stop());
    }
    puts("PASS Ethernet LRO dedicated isolation: merge TIR direct on RQ1, all "
         "ordinary table destinations on RQ0, fallback direct RQ0, no queue "
         "shared by merging and non-merging TIRs, zero-numbered merge TIR "
         "still routed, and no merge without scaling");
}

// Shared software-LRO test machinery: exact IPv4/TCP checksums, the
// merge-eligible frame, the success-path queue rig, and staging that
// follows the buffer each WQE names (bounded by the mapping's recorded
// size) so both the merge and the depth tests drive the geometry the
// driver actually posted.
struct LroFrame { // one merge-eligible IPv4 TCP data frame
    uint32_t seq = 100000, ack = 90000;
    uint16_t pay = 60, win = 65535;
    uint32_t tsval = 0x11223344, tsecr = 0x55667788;
    uint8_t ttl = 64, tos = 0, flags = 0x10, src_tag = 0x09;
    bool ts = false, df = true, reserved = false;
};
unsigned lro_fold(unsigned a) {
    while (a >> 16)
        a = (a & 0xffff) + (a >> 16);
    return a & 0xffff;
}
unsigned lro_add(unsigned a, const uint8_t *p, size_t n) { // one's-complement sum
    size_t i = 0;
    for (; i + 1 < n; i += 2)
        a += (unsigned(p[i]) << 8) | p[i + 1];
    if (i < n) a += unsigned(p[i]) << 8; // odd tail left-pads
    return a;
}
void lro_seal(uint8_t *ip) { // write both checksums
    uint8_t *tcp = ip + 20;
    const uint16_t tlen = uint16_t(((ip[2] << 8) | ip[3]) - 20);
    ip[10] = ip[11] = 0;
    const uint16_t s = uint16_t(~lro_fold(lro_add(0, ip, 20)) & 0xffff);
    ip[10] = uint8_t(s >> 8);
    ip[11] = uint8_t(s);
    tcp[16] = tcp[17] = 0;
    uint8_t ph[12];
    memcpy(ph, ip + 12, 8);
    ph[8] = 0;
    ph[9] = 6;
    ph[10] = uint8_t(tlen >> 8);
    ph[11] = uint8_t(tlen);
    uint16_t t = uint16_t(~lro_fold(lro_add(lro_add(0, ph, 12), tcp, tlen)) & 0xffff);
    tcp[16] = uint8_t(t >> 8);
    tcp[17] = uint8_t(t);
}
bool lro_sums_ok(const uint8_t *ip) { // both fields reverified
    const uint8_t *tcp = ip + 20;
    const uint16_t tlen = uint16_t(((ip[2] << 8) | ip[3]) - 20);
    if (lro_fold(lro_add(0, ip, 20)) != 0xffff) return false;
    uint8_t ph[12];
    memcpy(ph, ip + 12, 8);
    ph[8] = 0;
    ph[9] = 6;
    ph[10] = uint8_t(tlen >> 8);
    ph[11] = uint8_t(tlen);
    return lro_fold(lro_add(lro_add(0, ph, 12), tcp, tlen)) == 0xffff;
}
// Build one frame; ports at +0..3 stay constant, seq +4, ack +8. The
// timestamp option is exactly {1,1,8,10,tsval,tsecr}. Frames under the
// 60-byte minimum are padded to wire size with 0xAA.
uint16_t lro_build(uint8_t *w, const uint8_t mac[6], const LroFrame &f) {
    const uint16_t th = f.ts ? 32 : 20, total = uint16_t(20 + th + f.pay), l2 = uint16_t(14 + total);
    memset(w, 0, l2);
    memcpy(w, mac, 6);
    w[6] = 0x02;
    w[11] = f.src_tag;
    w[12] = 0x08;
    uint8_t *ip = w + 14, *tcp = ip + 20;
    ip[0] = 0x45;
    ip[1] = f.tos;
    ip[2] = uint8_t(total >> 8);
    ip[3] = uint8_t(total);
    ip[6] = uint8_t((f.df ? 0x40 : 0) | (f.reserved ? 0x80 : 0));
    ip[8] = f.ttl;
    ip[9] = 6;
    ip[12] = 10;
    ip[15] = 1;
    ip[16] = 10;
    ip[19] = 2;
    tcp[0] = 0x9C;
    tcp[1] = 0x40;
    tcp[2] = 0x01;
    tcp[3] = 0xBB; // 40000 -> 443
    cx5::write_be32(tcp + 4, f.seq);
    cx5::write_be32(tcp + 8, f.ack);
    tcp[12] = uint8_t((th / 4) << 4);
    tcp[13] = f.flags;
    tcp[14] = uint8_t(f.win >> 8);
    tcp[15] = uint8_t(f.win);
    if (f.ts) {
        tcp[20] = 1;
        tcp[21] = 1;
        tcp[22] = 8;
        tcp[23] = 10;
        cx5::write_be32(tcp + 24, f.tsval);
        cx5::write_be32(tcp + 28, f.tsecr);
    }
    for (uint16_t i = 0; i < f.pay; ++i)
        tcp[th + i] = uint8_t(f.seq + i);
    lro_seal(ip);
    if (l2 < 60) {
        memset(w + l2, 0xAA, uint16_t(60 - l2));
        return uint16_t(60);
    }
    return l2;
}
// Stage like firmware places completions: into the buffer the WQE for this
// harvest actually names (read from the WQE ring, so a 16 KiB-aligned MKey
// subrange is followed and never assumed), verified to fit the mapping's
// recorded size, then owner phase and 16-bit counter on a log-6 ring, then
// the L3/L4 verdict bytes the merge path reads.
void stage_lro_frame(Hca::EthernetQueues &q, unsigned qi, unsigned i, const uint8_t *w, uint16_t len, uint8_t ok = 0x06,
                     uint8_t type = 0x48, uint8_t nseg = 0, unsigned log = 6) {
    auto &rx = q.rx[qi];
    const uint32_t h = rx.harvest + i, c = rx.consumer + i;
    const uint64_t dma = cx5::read_be64(rx.rq_page.cpu + (h % size_t(1u << log)) * cx5::ethernet_rx_stride + 8);
    assert(dma >= rx.pool.dma);
    const uint64_t off = dma - rx.pool.dma;
    assert(off < rx.pool.size && uint64_t(len) <= rx.pool.size - off);
    memcpy(rx.pool.cpu + off, w, len);
    ethernet_completion(rx.cq, c, len, uint16_t(h), 2, log);
    auto *e = rx.cq.buffer.cpu + (c & (size_t(1u << log) - 1)) * 64;
    e[28] = ok;
    e[29] = type;
    e[32] = nseg;
}
// What the fake device reports for completion compression in an LroRig.
bool rig_cqe_cap = false;
// Whether it also reports the enhanced layout, and what the administrator
// asked of the receive CQs (the driver's default is the basic layout).
bool rig_cqe_enhanced = false;
uint8_t rig_cqe_request = cx5::ethernet_cqe_request_basic;
struct LroRig {
    Hca hca;
    std::unique_ptr<Hca::EthernetQueues> q; // megabytes: heap
    bool created;
    LroRig(bool rss, bool lro, bool delivery, bool general, bool software, const cx5::EthernetLroFlow &flow = {},
           unsigned rqt_size = 1, bool cap = true, unsigned mss = 536, unsigned timer0 = 300, bool expect = true,
           bool misalign = false, unsigned rx_count = 0, unsigned tx_count = 0, unsigned rx_workers = 1) {
        reset();
        q = std::make_unique<Hca::EthernetQueues>();
        sim.eth_lro_cap = cap;
        sim.eth_lro_min_mss = mss;
        sim.eth_lro_timers[0] = timer0;
        sim.eth_log_max_rqt_size = rqt_size;
        sim.eth_cqe_compression = rig_cqe_cap;
        sim.eth_cqe_compression_enhanced = rig_cqe_enhanced;
        hca.ethernet_cqe_request = rig_cqe_request;
        sim.eth_cqe_compression_timeout = 11;
        sim.eth_cqe_compression_max = 64;
        assert(hca.attach_and_start(nullptr, nullptr));
        assert(hca.configure_ethernet_mtu(9000));
        const size_t objs = sim.objects.size(); // attach's own objects
        const unsigned bufs = sim.buffers;      // attach's own mappings
        created = hca.ethernet_create(*q, 2, 3, rss, false, lro, flow, delivery, general, software, rx_count, tx_count,
                                      rx_workers);
        assert(created == expect);
        // A refused create unwinds everything it created before returning:
        // it owns no queue, names no object and maps no buffer beyond
        // what attach_and_start already held.
        if (!created) assert(!q->owned && !q->live && sim.objects.size() == objs && sim.buffers == bufs);
        // Drive the next mappings (the receive pools are created at
        // ip start) to 4 KiB-only alignment, so a key must find its
        // own 16 KiB-aligned subrange inside them.
        if (created && misalign) sim.next_dma = ((sim.next_dma + 16383) & ~uint64_t(16383)) + 4096;
        if (created) assert(hca.ethernet_ip_start(*q, 9000));
    }
    ~LroRig() {
        if (created) {
            assert(hca.ethernet_ip_stop(*q));
            assert(hca.ethernet_destroy(*q));
        }
        assert(hca.stop());
        assert(!sim.buffers); // nothing mapped past teardown
    }
};

// Software LRO (lab general mode): hardware merge fields stay off every TIR
// and one poll pass coalesces eligible frames inside one RQ. Pinned here:
// admission refusals with full cleanup, exact aggregates and pass-throughs,
// one-field mismatch rows, RQ/poll/ring boundaries, jumbo and payload caps,
// accounting, and strict eligibility (padded frames, reserved bit, DF
// equality, UDP-labelled completions).
// The card's own merging on the software-LRO queue set, switched while the
// set runs (RealMLX5EthLroHardware). Pinned here: the TIR commands, one
// aggregate rebuilt from its completion, stream order against a pending
// software run, separate accounting, and refusals.
void ethernet_lro_hw_merge() {
    using Frame = LroFrame;
    using Rig = LroRig;
    static uint8_t wire[cx5::ethernet_rx_frame_limit], out[cx5::ethernet_rx_frame_limit];
    uint8_t w0[9100], w1[9100];
    uint16_t obytes = 0;
    uint8_t oseg = 0;
    cx5::EthernetRxChecksum oclaim;
    auto take = [&](Hca &h, Hca::EthernetQueues &q) {
        obytes = 0;
        oseg = 0;
        oclaim = cx5::EthernetRxChecksum::none;
        return h.ethernet_ip_rx_take(q, out, sizeof out, obytes, &oclaim, &oseg);
    };
    // The device writes the first segment whole and appends only the payload
    // of each later one; the first segment's header fields stay as received.
    auto aggregate = [&](const uint8_t mac[6], const Frame &first, unsigned segments) {
        const uint16_t l0 = lro_build(wire, mac, first);
        const uint16_t th = first.ts ? 32 : 20;
        assert(l0 == uint16_t(14 + 20 + th + first.pay));
        const uint32_t total = uint32_t(first.pay) * segments;
        assert(14u + 20u + th + total <= cx5::ethernet_rx_frame_limit);
        for (uint32_t i = first.pay; i < total; ++i)
            wire[14 + 20 + th + i] = uint8_t(first.seq + i);
        return uint16_t(14 + 20 + th + total);
    };
    // Aggregate completion words: PSH bit 6, close reason bits 5:4 and the
    // timestamp-valid bit 7 of byte 4, then minimum TTL, window and ACK.
    auto stage_hw = [&](Hca::EthernetQueues &q, unsigned qi, unsigned i, uint16_t len, uint8_t nseg, bool psh,
                        uint8_t reason, uint8_t ttl, uint16_t win, uint32_t ack, uint8_t ok = 0x06,
                        bool ts_valid = false) {
        stage_lro_frame(q, qi, i, wire, len, ok, 0x48, nseg, 9);
        auto &rx = q.rx[qi];
        const uint32_t c = rx.consumer + i;
        auto *e = rx.cq.buffer.cpu + (c & 511u) * 64;
        e[4] = uint8_t((ts_valid ? 0x80 : 0) | (psh ? 0x40 : 0) | ((reason & 3) << 4));
        e[5] = ttl;
        e[6] = uint8_t(win >> 8);
        e[7] = uint8_t(win);
        cx5::write_be32(e + 8, ack);
    };
    auto verify = [&](const Frame &first, unsigned segments, bool psh, uint8_t ttl, uint16_t win, uint32_t ack) {
        const uint16_t th = first.ts ? 32 : 20;
        const uint32_t total = uint32_t(first.pay) * segments;
        const uint8_t *ip = out + 14, *tcp = ip + 20;
        assert(obytes == uint16_t(14 + 20 + th + total) && oseg == segments && oclaim == cx5::EthernetRxChecksum::ipv4);
        assert(uint32_t((ip[2] << 8) | ip[3]) == 20u + th + total && ip[8] == ttl);
        assert(cx5::read_be32(tcp + 4) == first.seq && cx5::read_be32(tcp + 8) == ack);
        assert(uint16_t((tcp[14] << 8) | tcp[15]) == win);
        assert((tcp[13] & 0x18) == uint8_t(0x10 | (psh ? 0x08 : 0)));
        assert(lro_sums_ok(ip));
        for (uint32_t i = 0; i < total; ++i)
            assert(out[14 + 20 + th + i] == uint8_t(first.seq + i));
    };
    { // A set starts without merging. Turned on, every TIR is given the
        // same merge fields; turned off, every one loses them; asked for
        // what it already has, nothing is sent.
        Rig rig(true, true, true, true, true);
        Hca &hca = rig.hca;
        auto &q = *rig.q;
        assert(q.lro && q.lro_general && q.lro_software && !q.lro_hw_merge && q.lro_timeout == 300);
        const size_t tirs = sim.tir_creates.size();
        for (const auto &t : sim.tir_creates)
            assert(t.lro_merge == 0);
        assert(hca.ethernet_lro_merge(q, false) && sim.tir_modifies.empty());
        assert(hca.ethernet_lro_merge(q, true) && q.lro_hw_merge && sim.tir_modifies.size() == tirs);
        for (const auto &t : sim.tir_modifies)
            assert(t.lro_merge == 1 && t.lro_timeout == 300 && t.lro_payload == 255);
        assert(hca.ethernet_lro_merge(q, true) && sim.tir_modifies.size() == tirs);
        assert(hca.ethernet_lro_merge(q, false) && !q.lro_hw_merge && sim.tir_modifies.size() == 2 * tirs);
        for (size_t i = tirs; i < 2 * tirs; ++i)
            assert(sim.tir_modifies[i].lro_merge == 0 && sim.tir_modifies[i].lro_timeout == 0);
        // A refusal part of the way: the TIRs already changed are put back.
        sim.tir_modifies.clear();
        sim.fail_tir_modify = 3;
        assert(!hca.ethernet_lro_merge(q, true) && !q.lro_hw_merge && sim.tir_modifies.size() == 4);
        assert(sim.tir_modifies[2].lro_merge == 0 && sim.tir_modifies[3].lro_merge == 0);
    }
    { // Not on a set that merges in hardware only, which has its own fields.
        Rig rig(true, true, true, true, false);
        assert(rig.q->lro_general && !rig.q->lro_software && !rig.hca.ethernet_lro_merge(*rig.q, true));
    }
    { // One three-segment aggregate: one completion, one output, headers
        // taken from the completion, software counters untouched.
        Rig rig(true, true, true, true, true);
        Hca &hca = rig.hca;
        auto &q = *rig.q;
        assert(hca.ethernet_lro_merge(q, true));
        Frame f;
        f.seq = 0x10203040;
        f.pay = 1400;
        f.ttl = 64;
        f.ts = true;
        const uint16_t len = aggregate(hca.mac, f, 3);
        stage_hw(q, 0, 0, len, 3, true, 1, 61, 4321, 0x01020304, 0x06, true);
        assert(hca.ethernet_ip_rx_poll(q));
        const auto &rx = q.rx[0];
        assert(rx.accepted == 1 && rx.queued == 1 && rx.completions == 1 && rx.csum_ipv4 == 1 && rx.malformed == 0 &&
               rx.dropped == 0 && rx.bytes == len);
        assert(rx.lro_aggregates == 0 && rx.lro_segments == 0 && rx.lro_rejected == 0);
        assert(rx.hw_lro.aggregates == 1 && rx.hw_lro.segments == 3 && rx.hw_lro.psh == 1 && rx.hw_lro.bytes == len &&
               rx.hw_lro.abort[1] == 1 && rx.hw_lro.timestamp_valid == 1 && rx.hw_lro.rejected == 0);
        assert(rx.producer - rx.harvest == rx.geometry.credits);
        assert(take(hca, q));
        verify(f, 3, true, 61, 4321, 0x01020304);
        assert(!take(hca, q));
    }
    { // Largest aggregate the payload limit allows fits slot and ring.
        Rig rig(true, true, true, true, true);
        Hca &hca = rig.hca;
        auto &q = *rig.q;
        assert(hca.ethernet_lro_merge(q, true));
        Frame f;
        f.seq = 0xFFFFF000u;
        f.pay = 1450;
        const uint16_t len = aggregate(hca.mac, f, 45); // 65,250 payload
        stage_hw(q, 1, 0, len, 45, false, 0, 64, 100, 7);
        assert(hca.ethernet_ip_rx_poll(q));
        assert(q.rx[1].hw_lro.aggregates == 1 && q.rx[1].hw_lro.segments == 45 && q.rx[1].hw_lro.abort[0] == 1 &&
               q.rx[1].hw_lro.psh == 0);
        assert(take(hca, q));
        verify(f, 45, false, 64, 100, 7);
    }
    { // Stream order: a pending software run is sealed before the device
        // aggregate, and a later singleton follows it.
        Rig rig(true, true, true, true, true);
        Hca &hca = rig.hca;
        auto &q = *rig.q;
        assert(hca.ethernet_lro_merge(q, true));
        Frame a;
        a.seq = 1000;
        a.pay = 100;
        Frame b = a;
        b.seq = a.seq + 100;
        const uint16_t la = lro_build(w0, hca.mac, a), lb = lro_build(w1, hca.mac, b);
        stage_lro_frame(q, 0, 0, w0, la, 0x06, 0x48, 0, 9);
        stage_lro_frame(q, 0, 1, w1, lb, 0x06, 0x48, 0, 9);
        Frame h;
        h.seq = 1200;
        h.pay = 1400;
        const uint16_t lh = aggregate(hca.mac, h, 2);
        stage_hw(q, 0, 2, lh, 2, false, 2, 64, 65535, 90000);
        Frame t;
        t.seq = 4000;
        t.pay = 100;
        t.flags = 0x18;
        const uint16_t lt = lro_build(w0, hca.mac, t);
        stage_lro_frame(q, 0, 3, w0, lt, 0x06, 0x48, 0, 9);
        assert(hca.ethernet_ip_rx_poll(q));
        const auto &rx = q.rx[0];
        assert(rx.accepted == 4 && rx.completions == 4 && rx.queued == 3 && rx.lro_aggregates == 1 &&
               rx.lro_segments == 2 && rx.hw_lro.aggregates == 1 && rx.hw_lro.segments == 2 && rx.hw_lro.abort[2] == 1);
        // The software identity still holds with hardware units excluded.
        assert(rx.queued == rx.accepted - (rx.lro_segments - rx.lro_aggregates));
        assert(take(hca, q) && oseg == 2 && cx5::read_be32(out + 14 + 20 + 4) == 1000);
        assert(take(hca, q));
        verify(h, 2, false, 64, 65535, 90000);
        assert(take(hca, q) && oseg == 0 && cx5::read_be32(out + 14 + 20 + 4) == 4000);
        assert(!take(hca, q));
    }
    { // Refusals: no checksum verdict and a foreign destination. Each is
        // consumed, counted and not queued, and the queue keeps serving.
        Rig rig(true, true, true, true, true);
        Hca &hca = rig.hca;
        auto &q = *rig.q;
        assert(hca.ethernet_lro_merge(q, true));
        Frame f;
        f.seq = 5000;
        f.pay = 1400;
        uint16_t len = aggregate(hca.mac, f, 2);
        stage_hw(q, 0, 0, len, 2, false, 1, 64, 1, 1, 0x00);
        assert(hca.ethernet_ip_rx_poll(q));
        uint8_t other[6];
        memcpy(other, hca.mac, 6);
        other[5] ^= 0x10;
        len = aggregate(other, f, 2);
        stage_hw(q, 0, 0, len, 2, false, 1, 64, 1, 1);
        assert(hca.ethernet_ip_rx_poll(q));
        const auto &rx = q.rx[0];
        assert(rx.hw_lro.rejected == 2 && rx.lro_rejected == 2 && rx.malformed == 2 && rx.queued == 0 &&
               rx.accepted == 0 && rx.completions == 2 && !rx.fault);
        assert(!take(hca, q));
        len = aggregate(hca.mac, f, 2);
        stage_hw(q, 0, 0, len, 2, true, 1, 64, 1, 1);
        assert(hca.ethernet_ip_rx_poll(q));
        assert(rx.hw_lro.aggregates == 1 && take(hca, q));
        assert(rx.producer - rx.harvest == rx.geometry.credits);
    }
    { // Turned off again, an aggregate already on its way is still taken.
        Rig rig(true, true, true, true, true);
        Hca &hca = rig.hca;
        auto &q = *rig.q;
        assert(hca.ethernet_lro_merge(q, true) && hca.ethernet_lro_merge(q, false));
        Frame f;
        f.seq = 7000;
        f.pay = 1400;
        const uint16_t len = aggregate(hca.mac, f, 2);
        stage_hw(q, 0, 0, len, 2, false, 1, 64, 1, 1);
        assert(hca.ethernet_ip_rx_poll(q) && q.rx[0].hw_lro.aggregates == 1 && q.rx[0].lro_rejected == 0);
        assert(take(hca, q));
    }
    puts("PASS Ethernet LRO hardware merge on the software set: turned on and off "
         "while it runs with identical TIR merge fields, completion-rebuilt aggregates "
         "up to 45 segments, order against a software run, separate accounting and refusals");
}

void ethernet_lro_software_merge() {
    using Frame = LroFrame;
    auto sums_ok = [](const uint8_t *ip) {
        return lro_sums_ok(ip);
    };
    auto build = [&](uint8_t *w, const uint8_t mac[6], const Frame &f) {
        return lro_build(w, mac, f);
    };
    using Rig = LroRig;

    struct Count {
        uint32_t accepted, queued, completions, malformed, rejected, agg, segs, csum, dropped, seals;
        uint64_t bytes, lro_bytes;
    };
    auto snap = [&](const Hca::EthernetQueues &q, unsigned qi) {
        const auto &rx = q.rx[qi];
        return Count{rx.accepted,       rx.queued,       rx.completions, rx.malformed, rx.lro_rejected,
                     rx.lro_aggregates, rx.lro_segments, rx.csum_ipv4,   rx.dropped,   rx.lro_seal_failures,
                     rx.bytes,          rx.lro_bytes};
    };
    auto minus = [&](const Count &a, const Count &b) {
        return Count{a.accepted - b.accepted,   a.queued - b.queued,     a.completions - b.completions,
                     a.malformed - b.malformed, a.rejected - b.rejected, a.agg - b.agg,
                     a.segs - b.segs,           a.csum - b.csum,         a.dropped - b.dropped,
                     a.seals - b.seals,         a.bytes - b.bytes,       a.lro_bytes - b.lro_bytes};
    };
    auto stage = [&](Hca::EthernetQueues &q, unsigned qi, unsigned i, const uint8_t *w, uint16_t len, uint8_t ok = 0x06,
                     uint8_t type = 0x48, uint8_t nseg = 0) {
        stage_lro_frame(q, qi, i, w, len, ok, type, nseg, 9); // WQE-derived, log 9
    };
    uint8_t out[cx5::ethernet_rx_frame_limit];
    uint16_t obytes = 0;
    uint8_t oseg = 0;
    cx5::EthernetRxChecksum oclaim;
    auto take = [&](Hca &h, Hca::EthernetQueues &q) {
        obytes = 0;
        oseg = 0;
        oclaim = cx5::EthernetRxChecksum::none;
        return h.ethernet_ip_rx_take(q, out, sizeof out, obytes, &oclaim, &oseg);
    };
    struct Span {
        uint32_t seq;
        uint16_t pay;
    };
    // Aggregate: one header pair from the first segment, spans concatenated
    // with the offset advancing past each, checksums valid, no other PSH.
    auto verify_merge = [&](const uint8_t *o, uint16_t bytes, const Span *sp, unsigned n, const Frame &first,
                            bool psh) {
        const uint8_t *ip = o + 14, *tcp = ip + 20;
        const uint16_t th = first.ts ? 32 : 20;
        uint16_t total = 0;
        for (unsigned i = 0; i < n; ++i)
            total += sp[i].pay;
        assert(bytes == uint16_t(14 + 20 + th + total) && ((ip[2] << 8) | ip[3]) == uint16_t(20 + th + total));
        assert(ip[8] == first.ttl && ip[1] == first.tos && ip[9] == 6 && ip[12] == 10 && ip[19] == 2);
        assert(tcp[0] == 0x9C && tcp[1] == 0x40 && tcp[2] == 0x01 && tcp[3] == 0xBB);
        assert(cx5::read_be32(tcp + 4) == first.seq && cx5::read_be32(tcp + 8) == first.ack);
        assert((tcp[13] & 0x18) == uint8_t(0x10 | (psh ? 0x08 : 0)));
        assert(((tcp[14] << 8) | tcp[15]) == first.win);
        assert(sums_ok(ip));
        if (first.ts) {
            const uint8_t opt[12] = {1, 1, 8, 10, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};
            assert(!memcmp(tcp + 20, opt, 12));
        }
        uint32_t off = 14u + 20u + th;
        for (unsigned i = 0; i < n; ++i) {
            for (uint16_t j = 0; j < sp[i].pay; ++j)
                assert(o[off + j] == uint8_t(sp[i].seq + j));
            off += sp[i].pay;
        }
        assert(off == uint32_t(bytes));
    };
    uint8_t w0[9100], w1[9100], w2[9100], r0[9100], r1[9100];
    { // Success: negotiated general software mode carries the triple, zero
        // merge fields on every TIR, and the ordinary two-entry table.
        Rig rig(true, true, true, true, true);
        assert(rig.q->lro && rig.q->lro_general && !rig.q->lro_experimental && rig.q->lro_software &&
               rig.q->lro_timeout == 300 && rig.q->lro_max_payload == 255 && !rig.q->tir_merge.live);
        assert(sim.rqt_creates.size() == 1 && sim.rqt_creates[0].count == 2 &&
               sim.rqt_creates[0].target[0] == rig.q->rx[0].rq.id &&
               sim.rqt_creates[0].target[1] == rig.q->rx[1].rq.id);
        assert(sim.tir_creates.size() == 5);
        for (const auto &t : sim.tir_creates)
            assert(t.lro_merge == 0 && t.lro_timeout == 0 && t.lro_payload == 0);
    }
    { // An explicit software request refuses without degrading: no LRO.
        Rig a(true, false, true, true, true, {}, 1, true, 536, 300, false);
        assert(!a.created && a.q->fail_reason == 0);
    }
    {
        Rig b(true, true, false, true, true, {}, 1, true, 536, 300, false);
        assert(!b.created);
    }
    {
        Rig c(false, true, true, true, true, {}, 1, true, 536, 300, false);
        assert(!c.created);
    }
    { // A five-tuple without general is refused outright.
        const cx5::EthernetLroFlow flow{0x0a000001, 0x14000002, 30000, 44321};
        Rig d(true, true, true, false, true, flow, 1, true, 536, 300, false);
        assert(!d.created);
    }
    { // General mode absent on an otherwise clean request: refused for
        // that reason alone, with the empty tuple.
        Rig k(true, true, true, false, true, {}, 1, true, 536, 300, false);
        assert(!k.created && k.q->fail_reason == 0);
    }
    { // ...and a nonempty tuple is refused even with general=true.
        const cx5::EthernetLroFlow flow{0x0a000001, 0x14000002, 30000, 44321};
        Rig e(true, true, true, true, true, flow, 1, true, 536, 300, false);
        assert(!e.created && e.q->fail_reason == 0);
    }
    { // "Software" means no tuple at all: a partially filled selector is
        // not complete, yet it still names a flow, so it must be refused as
        // cleanly as a complete one.
        const cx5::EthernetLroFlow partial{0, 0, 9100, 0};
        assert(!partial.complete());
        Rig j(true, true, true, true, true, partial, 1, true, 536, 300, false);
        assert(!j.created && j.q->fail_reason == 0);
    }
    { // Refused RSS capability (a table that cannot hold two entries)
        // fails the request outright, reason 10, nothing left mapped.
        Rig f(true, true, true, true, true, {}, 0, true, 536, 300, false);
        assert(f.q->fail_reason == 10);
    }
    { // Failed negotiation unwinds instead of leaving a pair that ignored
        // the request: missing LRO cap, missing minimum MSS, no usable
        // timer - each reason 11 with full cleanup.
        Rig g(true, true, true, true, true, {}, 1, false, 536, 300, false);
        assert(g.q->fail_reason == 11);
    }
    {
        Rig h(true, true, true, true, true, {}, 1, true, 0, 300, false);
        assert(h.q->fail_reason == 11);
    }
    {
        Rig i(true, true, true, true, true, {}, 1, true, 536, 0, false);
        assert(i.q->fail_reason == 11);
    }
    { // Two contiguous ACK-data frames fold into one aggregate: exact
        // bytes, one header, valid sums, and every input and output charged.
        Rig rig(true, true, true, true, true);
        Hca &hca = rig.hca;
        auto &q = *rig.q;
        Frame f0;
        f0.seq = 0x0A0B0C0D;
        Frame f1 = f0;
        f1.seq = f0.seq + f0.pay;
        const uint16_t l0 = build(w0, hca.mac, f0), l1 = build(w1, hca.mac, f1);
        assert(l0 == 114 && l1 == 114);
        const Count c0 = snap(q, 0);
        stage(q, 0, 0, w0, l0);
        stage(q, 0, 1, w1, l1);
        assert(hca.ethernet_ip_rx_poll(q));
        const Count d = minus(snap(q, 0), c0);
        assert(d.accepted == 2 && d.queued == 1 && d.completions == 2 && d.bytes == uint64_t(l0) + l1 &&
               d.lro_bytes == 174 && d.agg == 1 && d.segs == 2 && d.csum == 1 && d.malformed == 0 && d.rejected == 0 &&
               d.dropped == 0 && d.seals == 0);
        assert(q.rx[0].lro_last_bytes == 174 && q.rx[0].lro_last_segments == 2 && q.rx[0].lro_last_psh == 0 &&
               q.rx[0].lro_last_seq == f0.seq);
        assert(q.rx[0].producer - q.rx[0].harvest == 464);
        const Span sp[]{Span{f0.seq, 60}, Span{f1.seq, 60}};
        assert(take(hca, q) && obytes == 174 && oseg == 2 && oclaim == cx5::EthernetRxChecksum::ipv4);
        verify_merge(out, obytes, sp, 2, f0, false);
        assert(!take(hca, q));
    }
    { // Contiguity is modular: a run crossing the 32-bit sequence wrap
        // still merges.
        Rig rig(true, true, true, true, true);
        Hca &hca = rig.hca;
        auto &q = *rig.q;
        Frame f0;
        f0.seq = 0xFFFFFFC0u;
        Frame f1 = f0;
        f1.seq = f0.seq + f0.pay;
        const uint16_t l0 = build(w0, hca.mac, f0), l1 = build(w1, hca.mac, f1);
        stage(q, 0, 0, w0, l0);
        stage(q, 0, 1, w1, l1);
        assert(hca.ethernet_ip_rx_poll(q));
        const Span sp[]{Span{f0.seq, 60}, Span{f1.seq, 60}};
        assert(take(hca, q) && obytes == 174 && oseg == 2);
        verify_merge(out, obytes, sp, 2, f0, false);
        assert(!take(hca, q));
    }
    { // Buffer reuse: sixteen same-size data frames cross the 32-bit
        // sequence boundary and seal when the pass ends. The aggregate and 33
        // following singletons then sit untaken in the ready ring while a
        // full flight of 464 outstanding CQEs -
        // harvest 49..512 - wraps past slot 511 back onto slot 0, the very
        // slot the aggregate's accumulator lived in, physically reusing it.
        // The waiting aggregate still matches its input byte for byte, the
        // recorded last-aggregate fields do not move, and the rest drains
        // out through the 64-slot delivery ring in batches: every frame
        // accounted for, nothing dropped.
        Rig rig(true, true, true, true, true);
        Hca &hca = rig.hca;
        auto &q = *rig.q;
        Frame f0;
        f0.seq = uint32_t(0) - 600; // wrap 600 bytes in
        for (unsigned i = 0; i < 16; ++i) {
            Frame f = f0;
            f.seq = uint32_t(f0.seq + uint32_t(i) * 60);
            const uint16_t l = build(w0, hca.mac, f);
            stage(q, 0, i, w0, l);
        }
        const Count c0 = snap(q, 0);
        assert(hca.ethernet_ip_rx_poll(q)); // 16 frames, one pass
        const Count d = minus(snap(q, 0), c0);
        assert(d.accepted == 16 && d.queued == 1 && d.completions == 16 && d.agg == 1 && d.segs == 16 &&
               d.lro_bytes == 1014 && d.bytes == uint64_t(16) * 114 && d.seals == 0);
        assert(q.rx[0].producer - q.rx[0].harvest == 464); // window unchanged
        Span sp16[16];
        for (unsigned i = 0; i < 16; ++i)
            sp16[i] = Span{f0.seq + uint32_t(i) * 60, 60};
        assert(q.rx[0].lro_last_bytes == 1014 && q.rx[0].lro_last_seq == f0.seq && q.rx[0].lro_last_segments == 16 &&
               q.rx[0].lro_last_psh == 0);
        const uint16_t lb = q.rx[0].lro_last_bytes, lsg = q.rx[0].lro_last_segments;
        const uint32_t ls = q.rx[0].lro_last_seq;
        Frame pure;
        pure.ts = true;
        pure.pay = 0; // pure ACKs pass by
        const uint16_t la = build(w1, hca.mac, pure);
        assert(la == 66);
        for (unsigned i = 0; i < 33; ++i)
            stage(q, 0, i, w1, la);         // 33 singletons wait too
        assert(hca.ethernet_ip_rx_poll(q)); // 32 in one budget,
        hca.ethernet_ip_rx_poll(q);         // then the last
        assert(q.rx[0].queued == 34 && q.rx[0].consumer == 49);
        for (unsigned i = 0; i < 464; ++i)
            stage(q, 0, i, w1, la);                        // harvest 49..512: slot 0
        assert(q.rx[0].producer - q.rx[0].harvest == 464); // window exactly full
        unsigned taken = 0, spins = 0;                     // drain in ring-sized
        while (taken < 498) {                              // batches
            assert(++spins < 40);                          // bounded: 32 per pass
            hca.ethernet_ip_rx_poll(q);
            while (taken < 498 && take(hca, q)) {
                if (taken == 0) { // the waiting aggregate
                    assert(obytes == 1014 && oseg == 16 && oclaim == cx5::EthernetRxChecksum::ipv4);
                    verify_merge(out, obytes, sp16, 16, f0, false);            // byte-exact
                } else {                                                       // singletons, then every
                    assert(build(r0, hca.mac, pure) == la &&                   // ACK behind
                           obytes == la && oseg == 0 && !memcmp(out, r0, la)); // it
                }
                ++taken;
            }
        }
        assert(!hca.ethernet_ip_rx_poll(q)); // nothing left to serve
        assert(!take(hca, q));
        assert(q.rx[0].accepted == 513 && q.rx[0].queued == 498 && q.rx[0].completions == 513 &&
               q.rx[0].lro_aggregates == 1 && q.rx[0].lro_segments == 16 && q.rx[0].lro_bytes == 1014 &&
               q.rx[0].lro_last_bytes == lb && q.rx[0].lro_last_seq == ls && q.rx[0].lro_last_segments == lsg &&
               q.rx[0].dropped == 0 && q.rx[0].producer - q.rx[0].harvest == 464 && q.rx[0].lro_seal_failures == 0);
    }
    { // One pass over 32 contiguous eligible data frames stays below the
        // 48-segment cap and yields one aggregate, sealed by the push on its
        // last frame. The cap itself is pinned by ethernet_lro_gap48.
        Rig rig(true, true, true, true, true);
        Hca &hca = rig.hca;
        auto &q = *rig.q;
        Frame f0;
        f0.seq = 0x0A0B0C0D;
        for (unsigned i = 0; i < 32; ++i) {
            Frame f = f0;
            f.seq = uint32_t(f0.seq + uint32_t(i) * 60);
            if (i == 31) f.flags = 0x18; // only the last pushes
            const uint16_t l = build(w0, hca.mac, f);
            stage(q, 0, i, w0, l);
        }
        const Count c0 = snap(q, 0);
        assert(hca.ethernet_ip_rx_poll(q)); // one pass serves 32
        const Count d = minus(snap(q, 0), c0);
        assert(d.accepted == 32 && d.completions == 32 && d.queued == 1 && d.agg == 1 && d.segs == 32 &&
               d.lro_bytes == 1974 && d.bytes == uint64_t(32) * 114 && d.csum == 1 && d.malformed == 0 &&
               d.rejected == 0 && d.dropped == 0 && d.seals == 0);
        assert(q.rx[0].lro_last_bytes == 1974 && q.rx[0].lro_last_segments == 32 && q.rx[0].lro_last_psh == 1 &&
               q.rx[0].lro_last_seq == f0.seq);
        Span sp[32];
        for (unsigned i = 0; i < 32; ++i)
            sp[i] = Span{uint32_t(f0.seq + uint32_t(i) * 60), 60};
        assert(take(hca, q) && obytes == 1974 && oseg == 32 && oclaim == cx5::EthernetRxChecksum::ipv4);
        verify_merge(out, obytes, sp, 32, f0, true); // PSH from the last
        assert(!take(hca, q));
    }
    { // Matching canonical timestamps merge; a shorter pushed tail joins
        // the run and seals it, PSH carried onto the aggregate.
        Rig rig(true, true, true, true, true);
        Hca &hca = rig.hca;
        auto &q = *rig.q;
        Frame f0;
        f0.seq = 0x0A0B0C0D;
        f0.ts = true;
        Frame f1 = f0;
        f1.seq = f0.seq + 60;
        Frame f2 = f0;
        f2.seq = f0.seq + 120;
        f2.pay = 40;
        f2.flags = 0x18;
        const uint16_t a = build(w0, hca.mac, f0), b = build(w1, hca.mac, f1), c = build(w2, hca.mac, f2);
        assert(a == 126 && b == 126 && c == 106);
        stage(q, 0, 0, w0, a);
        stage(q, 0, 1, w1, b);
        stage(q, 0, 2, w2, c);
        assert(hca.ethernet_ip_rx_poll(q));
        const Span sp[]{Span{f0.seq, 60}, Span{f1.seq, 60}, Span{f2.seq, 40}};
        assert(take(hca, q) && obytes == 226 && oseg == 3);
        verify_merge(out, obytes, sp, 3, f0, true);
        assert(!take(hca, q));
        assert(q.rx[0].lro_bytes == 226 && q.rx[0].lro_last_psh == 1);
    }
    { // Pushes never open a run: P,P delivers two byte-identical frames.
        Rig rig(true, true, true, true, true);
        Hca &hca = rig.hca;
        auto &q = *rig.q;
        Frame f0;
        f0.seq = 0x0A0B0C0D;
        f0.flags = 0x18;
        Frame f1 = f0;
        f1.seq += 60;
        const uint16_t l0 = build(w0, hca.mac, f0), l1 = build(w1, hca.mac, f1);
        const Count c0 = snap(q, 0);
        stage(q, 0, 0, w0, l0);
        stage(q, 0, 1, w1, l1);
        assert(hca.ethernet_ip_rx_poll(q));
        const Count d = minus(snap(q, 0), c0);
        assert(d.accepted == 2 && d.queued == 2 && d.agg == 0 && d.segs == 0 && d.lro_bytes == 0 &&
               d.bytes == uint64_t(l0) + l1 && d.csum == 2);
        assert(build(r0, hca.mac, f0) == l0 && build(r1, hca.mac, f1) == l1);
        assert(take(hca, q) && obytes == l0 && oseg == 0 && !memcmp(out, r0, l0) &&
               oclaim == cx5::EthernetRxChecksum::ipv4);
        assert(take(hca, q) && obytes == l1 && oseg == 0 && !memcmp(out, r1, l1));
        assert(!take(hca, q));
    }
    { // ACK,P,ACK,P yields exactly two aggregates sealed at their pushes.
        Rig rig(true, true, true, true, true);
        Hca &hca = rig.hca;
        auto &q = *rig.q;
        Frame a0;
        a0.seq = 0x0A0B0C0D;
        Frame a1 = a0;
        a1.seq += 60;
        a1.flags = 0x18;
        Frame b0 = a1;
        b0.seq += 60;
        b0.flags = 0x10;
        Frame b1 = b0;
        b1.seq += 60;
        b1.flags = 0x18;
        const uint16_t a = build(w0, hca.mac, a0), b = build(w1, hca.mac, a1), c = build(w2, hca.mac, b0);
        stage(q, 0, 0, w0, a);
        stage(q, 0, 1, w1, b);
        stage(q, 0, 2, w2, c);
        uint8_t v3[9100];
        const uint16_t d3 = build(v3, hca.mac, b1);
        stage(q, 0, 3, v3, d3);
        assert(hca.ethernet_ip_rx_poll(q));
        assert(q.rx[0].accepted == 4 && q.rx[0].queued == 2 && q.rx[0].lro_aggregates == 2 &&
               q.rx[0].lro_segments == 4 && q.rx[0].lro_bytes == 348);
        const Span sp1[]{Span{a0.seq, 60}, Span{a1.seq, 60}}, sp2[]{Span{b0.seq, 60}, Span{b1.seq, 60}};
        assert(take(hca, q) && obytes == 174 && oseg == 2);
        verify_merge(out, obytes, sp1, 2, a0, true);
        assert(take(hca, q) && obytes == 174 && oseg == 2);
        verify_merge(out, obytes, sp2, 2, b0, true);
        assert(!take(hca, q));
    }
    { // Not-eligible frames flush the pending run and pass through:
        // FIN, RST and a pure ACK (66 bytes: no padding lies).
        Rig rig(true, true, true, true, true);
        Hca &hca = rig.hca;
        auto &q = *rig.q;
        Frame a0;
        a0.seq = 0x0A0B0C0D;
        Frame a1 = a0;
        a1.seq += 60;
        Frame fin;
        fin.ts = true;
        fin.pay = 0;
        fin.flags = 0x11; // 66 B, ACK+FIN
        Frame b0 = a1;
        b0.seq += 60; // new run
        Frame rst;
        rst.ts = true;
        rst.pay = 0;
        rst.flags = 0x14; // ACK+RST
        Frame pure;
        pure.ts = true;
        pure.pay = 0;
        pure.flags = 0x10; // pure ACK 66 B
        const uint16_t l0 = build(w0, hca.mac, a0), l1 = build(w1, hca.mac, a1), lf = build(w2, hca.mac, fin),
                       l2 = build(r0, hca.mac, b0), lr = build(r1, hca.mac, rst);
        uint8_t v5[9100];
        const uint16_t l5 = build(v5, hca.mac, pure);
        assert(lf == 66 && l5 == 66);
        stage(q, 0, 0, w0, l0);
        stage(q, 0, 1, w1, l1);
        stage(q, 0, 2, w2, lf);
        stage(q, 0, 3, r0, l2);
        stage(q, 0, 4, r1, lr);
        stage(q, 0, 5, v5, l5);
        assert(hca.ethernet_ip_rx_poll(q));
        assert(q.rx[0].accepted == 6 && q.rx[0].queued == 5 && q.rx[0].lro_aggregates == 1 &&
               q.rx[0].lro_segments == 2);
        const Span sp[]{Span{a0.seq, 60}, Span{a1.seq, 60}};
        assert(take(hca, q) && obytes == 174 && oseg == 2);
        verify_merge(out, obytes, sp, 2, a0, false);
        assert(build(r0, hca.mac, fin) == lf && take(hca, q) && obytes == lf && oseg == 0 && !memcmp(out, r0, lf));
        assert(build(r0, hca.mac, b0) == l2 && take(hca, q) && obytes == l2 && oseg == 0 && !memcmp(out, r0, l2));
        assert(build(r0, hca.mac, rst) == lr && take(hca, q) && obytes == lr && oseg == 0 && !memcmp(out, r0, lr));
        assert(build(r0, hca.mac, pure) == l5 && take(hca, q) && obytes == l5 && oseg == 0 && !memcmp(out, r0, l5));
        assert(!take(hca, q));
    }
    { // One condition changes per row and the merge dies: the run seals
        // and both frames deliver byte-identically with their own claims.
        // A fresh rig per row so the accumulator and every counter start
        // clean (only one live queue set exists at a time).
        auto row = [&](const char *name, bool ts, uint8_t ok, uint8_t ok2, int field) {
            (void)name;
            Rig rig2(true, true, true, true, true);
            Hca &h = rig2.hca;
            auto &qq = *rig2.q;
            Frame f0;
            f0.seq = 0x0A0B0C0D;
            f0.ts = ts;
            Frame f1 = f0;
            f1.seq = f0.seq + f0.pay;
            switch (field) {
            case 0: f1.seq = f0.seq + f0.pay + 1; break; // one byte of gap
            case 1: f1.ack = f0.ack + 1; break;
            case 2: f1.win = uint16_t(f0.win - 1); break;
            case 3: f1.ttl = 63; break;
            case 4: f1.tos = 0x03; break; // ECN: not-ECT -> CE
            case 5: f1.src_tag = 0x0A; break;
            case 7: f1.tsval = f0.tsval + 1; break;
            case 8: f1.tsecr = f0.tsecr + 1; break;
            default: break; // row 9: bad L4 verdict
            }
            const uint16_t a = build(w0, h.mac, f0), b = build(w1, h.mac, f1);
            const Count c0 = snap(qq, 0);
            stage(qq, 0, 0, w0, a, ok);
            stage(qq, 0, 1, w1, b, ok2);
            assert(h.ethernet_ip_rx_poll(qq));
            const Count dm = minus(snap(qq, 0), c0);
            assert(dm.accepted == 2 && dm.queued == 2 && dm.completions == 2 && dm.agg == 0 && dm.segs == 0 &&
                   dm.lro_bytes == 0 && dm.seals == 0 && dm.bytes == uint64_t(a) + b &&
                   dm.csum == uint32_t((ok == 0x06 ? 1u : 0u) + (ok2 == 0x06 ? 1u : 0u)));
            assert(build(r0, h.mac, f0) == a && build(r1, h.mac, f1) == b);
            assert(take(h, qq) && obytes == a && oseg == 0 && !memcmp(out, r0, a) &&
                   oclaim == (ok == 0x06 ? cx5::EthernetRxChecksum::ipv4 : cx5::EthernetRxChecksum::none));
            assert(take(h, qq) && obytes == b && oseg == 0 && !memcmp(out, r1, b) &&
                   oclaim == (ok2 == 0x06 ? cx5::EthernetRxChecksum::ipv4 : cx5::EthernetRxChecksum::none));
            assert(!take(h, qq));
        };
        row("seq gap", false, 0x06, 0x06, 0);
        row("ack", false, 0x06, 0x06, 1);
        row("window", false, 0x06, 0x06, 2);
        row("ttl", false, 0x06, 0x06, 3);
        row("ECN CE", false, 0x06, 0x06, 4);
        row("L2 src", false, 0x06, 0x06, 5);
        row("tsval", true, 0x06, 0x06, 7);
        row("tsecr", true, 0x06, 0x06, 8);
        row("bad L4", false, 0x06, 0x02, 9); // only the second frame lost L4
    }
    { // A run that would continue across queues or polls must not: two
        // contiguous frames on different RQs stay singletons...
        Rig rig(true, true, true, true, true);
        Hca &hca = rig.hca;
        auto &q = *rig.q;
        Frame f0;
        f0.seq = 0x0A0B0C0D;
        Frame f1 = f0;
        f1.seq = f0.seq + f0.pay;
        const uint16_t l0 = build(w0, hca.mac, f0), l1 = build(w1, hca.mac, f1);
        const Count a0 = snap(q, 0), a1 = snap(q, 1);
        stage(q, 0, 0, w0, l0);
        stage(q, 1, 0, w1, l1);
        assert(hca.ethernet_ip_rx_poll(q)); // one call serves both
        assert(minus(snap(q, 0), a0).agg == 0 && minus(snap(q, 1), a1).agg == 0);
        assert(q.rx[0].queued == 1 && q.rx[1].queued == 1);
        assert(build(r0, hca.mac, f0) == l0 && build(r1, hca.mac, f1) == l1);
        assert(take(hca, q) && obytes == l0 && !memcmp(out, r0, l0));
        assert(take(hca, q) && obytes == l1 && !memcmp(out, r1, l1));
        assert(!take(hca, q));
        // ...and a run split by a poll seal inside the first pass: the
        // first aggregate sits untaken in the ring while the second poll
        // starts a fresh accumulator for the continuation.
        Frame g0;
        g0.seq = 0x20202020;
        Frame g1 = g0;
        g1.seq += 60;
        Frame g2 = g1;
        g2.seq += 60;
        const uint16_t m0 = build(w0, hca.mac, g0), m1 = build(w1, hca.mac, g1), m2 = build(w2, hca.mac, g2);
        stage(q, 0, 0, w0, m0);
        stage(q, 0, 1, w1, m1);
        assert(hca.ethernet_ip_rx_poll(q));
        stage(q, 0, 0, w2, m2); // harvest already moved
        assert(hca.ethernet_ip_rx_poll(q));
        const Span sp[]{Span{g0.seq, 60}, Span{g1.seq, 60}};
        assert(take(hca, q) && obytes == 174 && oseg == 2);
        verify_merge(out, obytes, sp, 2, g0, false);
        assert(build(r0, hca.mac, g2) == m2 && take(hca, q) && obytes == m2 && oseg == 0 && !memcmp(out, r0, m2));
        assert(!take(hca, q));
        assert(q.rx[0].lro_aggregates == 1 && q.rx[0].lro_bytes == 174);
    }
    { // Payload cap: eight 8924-byte jumbo segments (L2 8978, under the
        // 9014 limit) seal at seven - the eighth would pass 65280 - and the
        // eighth starts and finishes alone.
        Rig rig(true, true, true, true, true);
        Hca &hca = rig.hca;
        auto &q = *rig.q;
        Frame f0;
        f0.seq = 0x0A0B0C0D;
        f0.pay = 8924;
        uint8_t wire8[9100];
        uint16_t len8 = 0;
        for (unsigned i = 0; i < 8; ++i) {
            Frame f = f0;
            f.seq = f0.seq + uint32_t(i) * f0.pay;
            len8 = build(wire8, hca.mac, f);
            assert(len8 == 8978);
            stage(q, 0, i, wire8, len8);
        }
        const Count c0 = snap(q, 0);
        assert(hca.ethernet_ip_rx_poll(q)); // 8 CQEs, one budget
        const Count d = minus(snap(q, 0), c0);
        assert(d.accepted == 8 && d.queued == 2 && d.agg == 1 && d.segs == 7 && d.bytes == uint64_t(8) * 8978 &&
               d.lro_bytes == 62522 && d.seals == 0);
        assert(q.rx[0].lro_last_bytes == 62522 && q.rx[0].lro_last_segments == 7);
        Span sp7[7];
        for (unsigned i = 0; i < 7; ++i)
            sp7[i] = Span{f0.seq + uint32_t(i) * 8924, 8924};
        assert(take(hca, q) && obytes == 62522 && oseg == 7);
        verify_merge(out, obytes, sp7, 7, f0, false);
        Frame last = f0;
        last.seq = f0.seq + uint32_t(7) * 8924;
        assert(build(r0, hca.mac, last) == len8 && take(hca, q) && obytes == len8 && oseg == 0 &&
               !memcmp(out, r0, len8));
        assert(!take(hca, q));
    }
    { // Poll budget follows ring space: 32 completions per pass with the
        // 464-frame credit window, the 64-slot delivery ring fills, a full
        // ring consumes nothing, and one delivered frame reopens service.
        // No drops and no seal failures.
        Rig rig(true, true, true, true, true);
        Hca &hca = rig.hca;
        auto &q = *rig.q;
        Frame p;
        p.flags = 0x18; // pushes never merge
        uint8_t wireP[9100];
        const uint16_t lenP = build(wireP, hca.mac, p);
        for (unsigned i = 0; i < 48; ++i)
            stage(q, 0, i, wireP, lenP);
        assert(hca.ethernet_ip_rx_poll(q)); // budget: 32 per pass
        assert(q.rx[0].consumer == 32 && q.rx[0].queued == 32);
        // CQEs 32..47 are still pending; stage past them into the
        // remaining posted slots, never over a pending completion.
        for (unsigned i = 16; i < 32; ++i)
            stage(q, 0, i, wireP, lenP);    // harvest 48..63
        assert(hca.ethernet_ip_rx_poll(q)); // consumes 32..63: 64 queued, full
        assert(q.rx_ring.count() == 64 && q.rx[0].queued == 64 && !q.rx[0].dropped);
        stage(q, 0, 0, wireP, lenP);
        assert(hca.ethernet_ip_rx_poll(q)); // full: says "more to do"
        assert(q.rx[0].consumer == 64 && q.rx[0].completions == 64 && q.rx[0].queued == 64);
        uint16_t junk = 0;
        uint8_t junkseg = 0;
        assert(hca.ethernet_ip_rx_take(q, out, sizeof out, junk, &oclaim, &junkseg));
        assert(hca.ethernet_ip_rx_poll(q)); // space: serves again
        assert(q.rx[0].consumer == 65 && q.rx[0].completions == 65 && q.rx[0].queued == 65 &&
               q.rx[0].lro_rejected == 0 && q.rx[0].dropped == 0 && q.rx[0].lro_seal_failures == 0);
    }
    { // A multi-segment completion is an unexpected object in this mode:
        // reject it, keep the pass going, and merge the frames behind it.
        Rig rig(true, true, true, true, true);
        Hca &hca = rig.hca;
        auto &q = *rig.q;
        Frame f0;
        f0.seq = 0x0A0B0C0D;
        Frame f1 = f0;
        f1.seq = f0.seq + f0.pay;
        const uint16_t l0 = build(w0, hca.mac, f0), l1 = build(w1, hca.mac, f1);
        stage(q, 0, 0, w0, l0, 0x06, 0x48, 3); // firmware says: 3 segs
        stage(q, 0, 1, w0, l0);                // a real run follows
        stage(q, 0, 2, w1, l1);
        const Count c0 = snap(q, 0);
        assert(hca.ethernet_ip_rx_poll(q));
        const Count d = minus(snap(q, 0), c0);
        assert(d.accepted == 2 && d.queued == 1 && d.completions == 3 && d.rejected == 1 && d.malformed == 1 &&
               d.bytes == uint64_t(l0) + l1 && d.agg == 1 && d.segs == 2 && d.seals == 0);
        const Span sp[]{Span{f0.seq, 60}, Span{f1.seq, 60}};
        assert(take(hca, q) && obytes == 174 && oseg == 2);
        verify_merge(out, obytes, sp, 2, f0, false);
        assert(!take(hca, q));
    }
    { // Padded tiny payload (1 byte declared below the 60-byte minimum):
        // the padding is part of the frame, so a contiguous pair passes
        // through as two ordinary singletons, padding and all.
        Rig rig(true, true, true, true, true);
        Hca &hca = rig.hca;
        auto &q = *rig.q;
        Frame f0;
        f0.seq = 0x0A0B0C0D;
        f0.pay = 1;
        Frame f1 = f0;
        f1.seq = f0.seq + 1;
        const uint16_t l0 = build(w0, hca.mac, f0), l1 = build(w1, hca.mac, f1);
        assert(l0 == 60 && l1 == 60);
        stage(q, 0, 0, w0, l0);
        stage(q, 0, 1, w1, l1);
        assert(hca.ethernet_ip_rx_poll(q));
        assert(q.rx[0].lro_aggregates == 0 && q.rx[0].lro_segments == 0 && q.rx[0].lro_bytes == 0 &&
               q.rx[0].queued == 2);
        assert(build(r0, hca.mac, f0) == l0 && build(r1, hca.mac, f1) == l1);
        assert(take(hca, q) && obytes == 60 && oseg == 0 && !memcmp(out, r0, 60) &&
               oclaim == cx5::EthernetRxChecksum::ipv4);
        assert(take(hca, q) && obytes == 60 && oseg == 0 && !memcmp(out, r1, 60));
        assert(!take(hca, q));
    }
    { // The reserved bit must be zero: two otherwise mergeable frames both
        // carrying it (checksums repaired) stay byte-identical singletons.
        Rig rig(true, true, true, true, true);
        Hca &hca = rig.hca;
        auto &q = *rig.q;
        Frame f0;
        f0.seq = 0x0A0B0C0D;
        f0.reserved = true;
        Frame f1 = f0;
        f1.seq = f0.seq + f0.pay;
        const uint16_t l0 = build(w0, hca.mac, f0), l1 = build(w1, hca.mac, f1);
        assert(w0[14 + 6] == 0xC0 && w1[14 + 6] == 0xC0); // DF still set, plus reserved
        stage(q, 0, 0, w0, l0);
        stage(q, 0, 1, w1, l1);
        assert(hca.ethernet_ip_rx_poll(q));
        assert(q.rx[0].lro_aggregates == 0 && q.rx[0].queued == 2 && q.rx[0].lro_bytes == 0);
        assert(build(r0, hca.mac, f0) == l0 && build(r1, hca.mac, f1) == l1);
        assert(take(hca, q) && obytes == l0 && oseg == 0 && !memcmp(out, r0, l0) &&
               oclaim == cx5::EthernetRxChecksum::ipv4);
        assert(take(hca, q) && obytes == l1 && oseg == 0 && !memcmp(out, r1, l1));
        assert(!take(hca, q));
    }
    { // Differing DF must not merge: one header cannot certify two flags.
        Rig rig(true, true, true, true, true);
        Hca &hca = rig.hca;
        auto &q = *rig.q;
        Frame f0;
        f0.seq = 0x0A0B0C0D;
        Frame f1 = f0;
        f1.seq = f0.seq + f0.pay;
        f1.df = false;
        const uint16_t l0 = build(w0, hca.mac, f0), l1 = build(w1, hca.mac, f1);
        stage(q, 0, 0, w0, l0);
        stage(q, 0, 1, w1, l1);
        assert(hca.ethernet_ip_rx_poll(q));
        assert(q.rx[0].lro_aggregates == 0 && q.rx[0].queued == 2);
        assert(build(r0, hca.mac, f0) == l0 && build(r1, hca.mac, f1) == l1);
        assert(take(hca, q) && obytes == l0 && !memcmp(out, r0, l0));
        assert(take(hca, q) && obytes == l1 && out[14 + 6] == 0 && !memcmp(out, r1, l1));
        assert(!take(hca, q));
    }
    { // A UDP-labelled CQE over IPv4 TCP bytes may never merge, and its
        // frames may not carry a checksum claim this label did not earn.
        Rig rig(true, true, true, true, true);
        Hca &hca = rig.hca;
        auto &q = *rig.q;
        Frame f0;
        f0.seq = 0x0A0B0C0D;
        Frame f1 = f0;
        f1.seq = f0.seq + f0.pay;
        const uint16_t l0 = build(w0, hca.mac, f0), l1 = build(w1, hca.mac, f1);
        const Count c0 = snap(q, 0);
        stage(q, 0, 0, w0, l0, 0x06, 0x28);
        stage(q, 0, 1, w1, l1, 0x06, 0x28); // l4=UDP
        assert(hca.ethernet_ip_rx_poll(q));
        const Count d = minus(snap(q, 0), c0);
        assert(d.accepted == 2 && d.queued == 2 && d.agg == 0 && d.segs == 0 && d.lro_bytes == 0 && d.csum == 0);
        assert(build(r0, hca.mac, f0) == l0 && build(r1, hca.mac, f1) == l1);
        assert(take(hca, q) && obytes == l0 && !memcmp(out, r0, l0) && oclaim == cx5::EthernetRxChecksum::none);
        assert(take(hca, q) && obytes == l1 && !memcmp(out, r1, l1) && oclaim == cx5::EthernetRxChecksum::none);
        assert(!take(hca, q));
    }
    puts("PASS Ethernet LRO software merge: admission refusals with cleanup "
         "(no LRO, no delivery, no RSS argument or capability, tuple, failed "
         "negotiation), exact aggregates (wrap, timestamps, pushed ends, "
         "16 segments surviving a full 464-CQE flight over the untaken "
         "aggregate, 7+1 jumbo), mismatch/gap/reserved/"
         "DF/padding/UDP rows pass through with their own claims, RQ poll and "
         "ring boundaries, bad-L4 and multi-segment refusals, counters and "
         "last-aggregate fields exact, zero seal failures");
}

// The 32-CQE per-RQ bound is ONE cumulative public-poll budget, not a
// per-visit budget: with a single active deep RQ and the whole 64-slot
// ring free, the first pass consumes exactly 32, the next takes the rest,
// and a full ring consumes nothing while reporting more work.
__attribute__((noinline)) void ethernet_ip_rx_single_active_32_bound() {
    LroRig rig(true, true, true, true, true);
    Hca &hca = rig.hca;
    auto &q = *rig.q;
    assert(q.rx_count == 2);
    uint8_t w[cx5::ethernet_frame_limit];
    uint8_t out[cx5::ethernet_rx_frame_limit];
    uint16_t bytes = 0;
    LroFrame p;
    p.flags = 0x18; // pushes never merge
    for (unsigned i = 0; i < 64; ++i) {
        p.seq = 0x5E00 + i; // only queue 0 active
        const uint16_t l = lro_build(w, hca.mac, p);
        stage_lro_frame(q, 0, i, w, l, 0x06, 0x48, 0, 9);
    }
    assert(hca.ethernet_ip_rx_poll(q)); // one pass: exactly 32
    assert(q.rx[0].consumer == 32 && q.rx[0].completions == 32);
    assert(q.rx_ring.count() == 32 && !q.rx[1].consumer);
    assert(!q.rx[0].malformed && !q.rx[0].dropped);
    assert(hca.ethernet_ip_rx_poll(q)); // the remaining 32
    assert(q.rx[0].consumer == 64 && q.rx[0].completions == 64);
    assert(q.rx_ring.count() == 64);
    assert(hca.ethernet_ip_rx_poll(q)); // full ring: no-op
    assert(q.rx[0].consumer == 64 && q.rx[0].completions == 64 && q.rx_ring.count() == 64);
    unsigned n = 0; // exact, in order
    while (hca.ethernet_ip_rx_take(q, out, sizeof out, bytes)) {
        LroFrame f = p;
        f.seq = 0x5E00 + n;
        const uint16_t l = lro_build(w, hca.mac, f);
        assert(bytes == l && !memcmp(out, w, l));
        ++n;
    }
    assert(n == 64);
    puts("PASS single-active deep poll: one public pass consumes exactly "
         "32 CQEs with the whole ring free and one active queue, the next "
         "pass the rest, a full ring a no-op, 64 frames delivered exact "
         "and in order (fake transport)");
}

// The bound counts every consumed CQE, malformed included, and is shared
// fairly: two deep RQs backlogged with nothing-but-short completions each
// advance exactly 32 in one pass, stage nothing, and finish on the next.
__attribute__((noinline)) void ethernet_ip_rx_malformed_depth_budget() {
    LroRig rig(true, true, true, true, true);
    Hca &hca = rig.hca;
    auto &q = *rig.q;
    assert(q.rx_count == 2);
    uint8_t w[cx5::ethernet_frame_limit];
    LroFrame p;
    p.flags = 0x18;
    assert(lro_build(w, hca.mac, p) >= cx5::ethernet_min_wire_frame);
    for (unsigned qi = 0; qi < 2; ++qi)
        for (unsigned i = 0; i < 64; ++i)                       // CQE claims 32 bytes:
            stage_lro_frame(q, qi, i, w, 32, 0x06, 0x48, 0, 9); // short, malformed
    assert(hca.ethernet_ip_rx_poll(q));                         // 32 per RQ, none staged
    assert(q.rx[0].consumer == 32 && q.rx[1].consumer == 32);
    assert(q.rx[0].completions == 32 && q.rx[1].completions == 32);
    assert(q.rx[0].malformed == 32 && q.rx[1].malformed == 32 && q.rx[0].malformed_short == 32 &&
           q.rx[1].malformed_short == 32);
    assert(!q.rx_ring.count() && !q.rx[0].accepted && !q.rx[1].accepted);
    assert(hca.ethernet_ip_rx_poll(q)); // the rest, same bound
    assert(q.rx[0].consumer == 64 && q.rx[1].consumer == 64 && q.rx[0].malformed == 64 && q.rx[1].malformed == 64);
    assert(!q.rx_ring.count() && !q.rx[0].dropped && !q.rx[1].dropped && !q.rx[0].accepted && !q.rx[1].accepted);
    puts("PASS malformed depth budget: a public poll consumes at most 32 "
         "CQEs per RQ even when nothing stages, split evenly between two "
         "backlogged deep queues, with zero accepted units and zero drops "
         "(fake transport)");
}

// Experimental software geometry at log 9: 512-slot RQ and CQ rings with a
// 464-WQE window (48 slots deliberately unposted, a completion never sharing
// the slot of an armed WQE), a 32 MiB receive pool with 64 KiB alignment
// allowance keyed as 512 64 KiB pages, an eight-page CQ with its doorbell
// record behind the ring and no observer word inside it, and a two-page RQ
// with its doorbell record at +8192. Full bursts, the ring wrap, buffer
// reuse, queue isolation and 16-bit counter rollover ride the same 32-entry
// poll budget as the 48-entry layout, with a 48-segment software cap.

void ethernet_software_depth() {
    auto key_of = [&](uint64_t pool_dma) -> const Simulation::MkeyRecord * {
        const Simulation::MkeyRecord *rec = nullptr;
        for (const auto &r : sim.mkey_log)
            if (r.start >= pool_dma && r.start - pool_dma < 65536) {
                assert(!rec);
                rec = &r;
            }
        return rec;
    };
    auto wqe_at = [](const Hca::EthernetQueues &qq, unsigned qi, uint32_t slot) -> const uint8_t * {
        return qq.rx[qi].rq_page.cpu + size_t(slot) * cx5::ethernet_rx_stride;
    };
    uint8_t out[cx5::ethernet_rx_frame_limit];
    uint16_t obytes = 0;
    uint8_t oseg = 0;
    cx5::EthernetRxChecksum oclaim;
    auto take = [&](Hca &h, Hca::EthernetQueues &qq) {
        obytes = 0;
        oseg = 0;
        oclaim = cx5::EthernetRxChecksum::none;
        return h.ethernet_ip_rx_take(qq, out, sizeof out, obytes, &oclaim, &oseg);
    };
    constexpr uint32_t slots = 512, window = 464;   // log 9, 48 slots spare
    constexpr uint32_t rq_db = 8192, cq_db = 32768; // doorbells behind rings
    constexpr uint64_t page = 65536;                // MKey page size

    { // The RDMA/verbs CQ path stays log 5 while the software pair grows.
        reset();
        Hca hca;
        assert(hca.start());
        HardwareObject pd;
        HardwareCQ cq;
        assert(hca.alloc_pd(pd) && hca.create_cq(cq));
        assert(!sim.cq_logs.empty() && sim.cq_logs.back() == 5);
        assert(hca.destroy_cq(cq) && hca.dealloc_pd(pd) && hca.stop() && !sim.buffers);
    }

    uint8_t w[256];
    LroFrame push;
    push.flags = 0x18; // pushes never merge
    {                  // One live queue set at a time: this rig closes before the next.
        LroRig rig(true, true, true, true, true, {}, 1, true, 536, 300, true, true);
        Hca &hca = rig.hca;
        auto &q = *rig.q;
        { // Command level, both queues: RQ log 9, RX CQ log 9, TX CQ log 5.
            // The RQ ring is 8 KiB (512 slots x 16 B): two consecutive 4 KiB PAS
            // and its doorbell record directly behind the ring at +8192. The RX
            // CQ ring is 32 KiB (512 slots x 64 B): eight consecutive 4 KiB PAS
            // starting at the ring, its doorbell record at +32768, and no
            // observer magic at +8192 - inside a ring that deep the stamped
            // dword would corrupt slot 128. Shallow CQs keep it at +8192.
            assert(sim.rq_logs.size() == 2 && sim.rq_logs[0] == 9 && sim.rq_logs[1] == 9);
            assert(sim.cq_logs.size() == 3 && sim.cq_logs[0] == Hca::TxQueue::cq_log && // TX keeps its own
                   sim.cq_logs[1] == 9 && sim.cq_logs[2] == 9);                         // RX CQs are 9
            assert(sim.rq_wq.size() == 2 && sim.cq_pas.size() == 3);
            for (unsigned rq = 0; rq < 2; ++rq) {
                const auto &wq = sim.rq_wq[rq];
                assert(wq.pas.size() == 2 && wq.pas[0] == q.rx[rq].rq_page.dma && wq.pas[1] == wq.pas[0] + 4096);
                assert(wq.dbr == wq.pas[0] + rq_db);
            }
            for (unsigned c = 1; c <= 2; ++c) { // the two RX CQs
                const auto &pas = sim.cq_pas[c].pas;
                assert(pas.size() == 8 && pas.front() == q.rx[c - 1].cq.buffer.dma);
                for (size_t pg = 1; pg < 8; ++pg)
                    assert(pas[pg] == pas[pg - 1] + 4096);
                assert(sim.cq_pas[c].dbr == q.rx[c - 1].cq.buffer.dma + cq_db); // command
            } // doorbell, too
            assert(sim.cq_pas[0].pas.size() == 1 && // TX: one page
                   sim.cq_pas[0].pas.front() == q.tx[0].cq.buffer.dma);
            assert(sim.cq_pas[0].dbr == q.tx[0].cq.buffer.dma + 4096); // shallow record
            for (unsigned qi = 0; qi < 2; ++qi) {
                const uint8_t *ring = q.rx[qi].cq.buffer.cpu;
                uint32_t magic = 0;
                memcpy(&magic, ring + 8192, 4);
                assert(magic != 0x4d434401u); // 0x4d434401: REALMLX5_CQ_LIVE_MAGIC
                memcpy(&magic, ring + 4096, 4);
                assert(magic == 0); // nothing inside the ring yet
            }
            uint32_t magic = 0;
            memcpy(&magic, q.tx[0].cq.buffer.cpu + 8192, 4);
            assert(magic == 0x4d434401u); // shallow CQs keep the observer
            // One 32 MiB key per receive pool: pgsz 16, 512 pages 64 KiB apart,
            // starting at the mapping's first 64 KiB boundary (the allocation
            // carries one alignment allowance) and ending inside the mapping.
            assert(sim.mkey_log.size() == 3);
            for (unsigned qi = 0; qi < 2; ++qi) {
                auto &rx = q.rx[qi];
                assert(rx.pool.dma % 16384 == 4096);          // alignment as driven
                assert(rx.pool.size == (32ull << 20) + page); // slice plus allowance
                const Simulation::MkeyRecord *rec = key_of(rx.pool.dma);
                assert(rec);
                assert(rec->log_page == 16 && rec->start == ((rx.pool.dma + page - 1) & ~(page - 1)));
                assert(rec->start % page == 0 && rec->length == (32ull << 20));
                assert(rec->start + rec->length <= rx.pool.dma + rx.pool.size);
                assert(rec->pages.size() == 512 && rec->pages.front() == rec->start);
                for (size_t pg = 0; pg < 512; ++pg)
                    assert(rec->pages[pg] == rec->start + uint64_t(pg) * page);
                assert(cx5::read_be32(rx.rq_page.cpu + rq_db) == window); // RQ doorbell
                for (uint32_t slot = 0; slot < slots; ++slot)             // owner bytes, all 512
                    assert(rx.cq.buffer.cpu[size_t(slot) * 64 + 63] == 0xf1);
                for (uint32_t slot = 0; slot < window; ++slot) { // exactly the window
                    const uint8_t *e = wqe_at(q, qi, slot);
                    assert(cx5::read_be32(e) == uint32_t(65536 | cx5::ethernet_rx_start_padding));
                    assert(cx5::read_be32(e + 4) == rx.key);
                    assert(cx5::read_be64(e + 8) == rec->start + uint64_t(slot) * page);
                }
                for (uint32_t slot = window; slot < slots; ++slot) { // all 48 spare slots
                    const uint8_t *nx = wqe_at(q, qi, slot);         // were never posted
                    assert(cx5::read_be32(nx) == 0 && cx5::read_be32(nx + 4) == 0 && cx5::read_be64(nx + 8) == 0);
                }
                assert(rx.producer == window && rx.producer - rx.harvest == window);
            }
            {
                const auto &t = q.tx[0]; // TX key: ordinary 4 KiB
                const Simulation::MkeyRecord *rec = key_of(t.pool.dma);
                assert(rec && rec->log_page == 12 && rec->length && rec->length % 4096 == 0 &&
                       rec->start == t.pool.dma);
                assert(rec->pages.size() == rec->length / 4096 && rec->pages.front() == rec->start);
                for (size_t pg = 1; pg < rec->pages.size(); ++pg)
                    assert(rec->pages[pg] == rec->start + uint64_t(pg) * 4096);
            }
        }
        const uint64_t base0 = key_of(q.rx[0].pool.dma)->start, base1 = key_of(q.rx[1].pool.dma)->start;
        { // 464 pushes in one burst on queue 0: the unchanged 32-entry budget
            // and 64-slot delivery ring pair up - two polls, then the ring is
            // emptied - and the window stays full throughout. Every staged buffer
            // is the slot's own 64 KiB region, named by the WQE the completion
            // points at.
            uint64_t staged[slots];
            for (unsigned i = 0; i < window; ++i) {
                LroFrame f = push;
                f.seq = 0x0A0B0C0D + uint32_t(i) * 1440;
                const uint16_t l = lro_build(w, hca.mac, f);
                staged[i] = cx5::read_be64(wqe_at(q, 0, i) + 8);
                stage_lro_frame(q, 0, i, w, l, 0x06, 0x48, 0, 9);
            }
            for (unsigned i = 0; i < window; ++i)
                for (unsigned j = i + 1; j < window; ++j)
                    assert(staged[i] != staged[j]);
            assert(q.rx[0].producer - q.rx[0].harvest == window); // the window, full
            unsigned polls = 0;
            for (unsigned done = 0; done < window; done += 64) {
                for (unsigned k = 0; k < (done + 32 < window ? 2u : 1u); ++k) { // budget: 32, delivery: 64
                    assert(hca.ethernet_ip_rx_poll(q));
                    ++polls;
                    const uint32_t upto = polls < 15 ? 32u * polls : window;
                    assert(q.rx[0].consumer == upto && q.rx[0].completions == upto && q.rx[0].accepted == upto &&
                           q.rx[0].queued == upto && q.rx[0].producer == window + upto &&
                           q.rx[0].producer - q.rx[0].harvest == window);
                }
                const unsigned n = done + 64 < window ? 64 : window - done;
                for (unsigned i = done; i < done + n; ++i) {
                    LroFrame f = push;
                    f.seq = 0x0A0B0C0D + uint32_t(i) * 1440;
                    const uint16_t l = lro_build(w, hca.mac, f);
                    assert(take(hca, q) && obytes == l && oseg == 0 && !memcmp(out, w, l) &&
                           oclaim == cx5::EthernetRxChecksum::ipv4);
                }
            }
            assert(!hca.ethernet_ip_rx_poll(q)); // burst drained
            assert(cx5::read_be32(q.rx[0].cq.buffer.cpu + cq_db) == 464);
            for (uint32_t slot = 0; slot < slots; ++slot) { // ring fully reposted
                const uint8_t *e = wqe_at(q, 0, slot);
                assert(cx5::read_be64(e + 8) == base0 + uint64_t(slot) * page);
                assert(cx5::read_be32(e + 4) == q.rx[0].key);
                assert(q.rx[0].cq.buffer.cpu[size_t(slot) * 64 + 63] ==
                       (slot < 464 ? 0x20 : 0xf1)); // staged through 463, driver-owned
            } // phase on 464..511: intact to 511
            assert(q.rx[0].csum_ipv4 == 464 && q.rx[0].lro_aggregates == 0 && q.rx[0].lro_bytes == 0 &&
                   q.rx[0].lro_seal_failures == 0);
        }
        { // Second full burst: completions 464..927 wrap the 512-slot ring -
            // the owner phase flips back at the slot-0 boundary - and frames 48
            // onward reuse wave one's buffers while staying byte-exact.
            for (unsigned i = 0; i < window; ++i) {
                LroFrame f = push;
                f.seq = 0x1A2B3C4D + uint32_t(i) * 1440;
                const uint16_t l = lro_build(w, hca.mac, f);
                stage_lro_frame(q, 0, i, w, l, 0x06, 0x48, 0, 9);
                assert(cx5::read_be64(wqe_at(q, 0, (window + i) % slots) + 8) ==
                       base0 + uint64_t((window + i) % slots) * page);
            }
            assert(cx5::read_be64(wqe_at(q, 0, 0) + 8) == base0); // slot 0 reused
            unsigned polls = 0;
            for (unsigned done = 0; done < window; done += 64) {
                for (unsigned k = 0; k < (done + 32 < window ? 2u : 1u); ++k) {
                    assert(hca.ethernet_ip_rx_poll(q));
                    ++polls;
                    const uint32_t upto = window + (polls < 15 ? 32u * polls : window);
                    assert(q.rx[0].consumer == upto && q.rx[0].accepted == upto && q.rx[0].queued == upto &&
                           q.rx[0].producer == window + upto && q.rx[0].producer - q.rx[0].harvest == window);
                }
                const unsigned n = done + 64 < window ? 64 : window - done;
                for (unsigned i = done; i < done + n; ++i) {
                    LroFrame f = push;
                    f.seq = 0x1A2B3C4D + uint32_t(i) * 1440;
                    const uint16_t l = lro_build(w, hca.mac, f);
                    assert(take(hca, q) && obytes == l && oseg == 0 && !memcmp(out, w, l) &&
                           oclaim == cx5::EthernetRxChecksum::ipv4);
                }
            }
            assert(!hca.ethernet_ip_rx_poll(q));
            assert(q.rx[0].consumer == 928);
            assert(cx5::read_be32(q.rx[0].cq.buffer.cpu + cq_db) == 928);
            for (uint32_t slot = 0; slot < slots; ++slot) // every phase in place
                assert(q.rx[0].cq.buffer.cpu[size_t(slot) * 64 + 63] ==
                       (slot < 416 ? 0x21 : 0x20)); // 0..415 second pass, 416..511 first
            assert(q.rx[0].csum_ipv4 == 928 && q.rx[0].lro_seal_failures == 0);
        }
        { // The same burst on queue 1: geometry and window per queue.
            for (unsigned i = 0; i < window; ++i) {
                LroFrame f = push;
                f.seq = 0x30300000 + uint32_t(i) * 1440;
                const uint16_t l = lro_build(w, hca.mac, f);
                stage_lro_frame(q, 1, i, w, l, 0x06, 0x48, 0, 9);
            }
            unsigned polls = 0;
            for (unsigned done = 0; done < window; done += 64) {
                for (unsigned k = 0; k < (done + 32 < window ? 2u : 1u); ++k) {
                    assert(hca.ethernet_ip_rx_poll(q));
                    ++polls;
                    const uint32_t upto = polls < 15 ? 32u * polls : window;
                    assert(q.rx[1].consumer == upto && q.rx[0].consumer == 928); // isolated
                }
                const unsigned n = done + 64 < window ? 64 : window - done;
                for (unsigned i = done; i < done + n; ++i) {
                    LroFrame f = push;
                    f.seq = 0x30300000 + uint32_t(i) * 1440;
                    const uint16_t l = lro_build(w, hca.mac, f);
                    assert(take(hca, q) && obytes == l && oseg == 0 && !memcmp(out, w, l));
                }
            }
            assert(!hca.ethernet_ip_rx_poll(q));
            assert(q.rx[1].accepted == 464 && q.rx[1].queued == 464 && q.rx[1].producer - q.rx[1].harvest == window);
            assert(cx5::read_be32(q.rx[1].cq.buffer.cpu + cq_db) == 464);
            assert(cx5::read_be32(q.rx[0].cq.buffer.cpu + cq_db) == 928);
            for (uint32_t slot = 0; slot < slots; ++slot)
                assert(cx5::read_be64(wqe_at(q, 1, slot) + 8) == base1 + uint64_t(slot) * page);
            assert(q.rx[1].csum_ipv4 == 464 && q.rx[1].lro_seal_failures == 0);
        }
    }
    { // 16-bit rollover: start the harvest at 65530 so the completion
        // counters run 0xFFFA..0xFFFF,0x0000.. across the boundary. Ring
        // slots 464..511 are posted first (as the 464-window would have),
        // then 22 pushes are staged and served in one pass; frames past the
        // wrap stay byte-exact, both doorbells move 32-bit, the window stays
        // 464 and the wrap lands at ring slot 16, nowhere near a doorbell.
        LroRig rig2(true, true, true, true, true, {}, 1, true, 536, 300, true, true);
        Hca &h2 = rig2.hca;
        auto &q2 = *rig2.q;
        auto &rx = q2.rx[0];
        const uint64_t b2 = cx5::read_be64(wqe_at(q2, 0, 0) + 8);
        for (uint32_t slot = 464; slot < 512; ++slot)
            cx5::encode_receive_wqe(rx.rq_page.cpu + size_t(slot) * cx5::ethernet_rx_stride, rx.key,
                                    b2 + uint64_t(slot) * page, 65536);
        rx.consumer = 65530;
        rx.harvest = 65530;
        rx.producer = 65530 + window;
        for (unsigned i = 0; i < 22; ++i) {
            LroFrame f = push;
            f.seq = 0x5A5A0000 + uint32_t(i) * 1440;
            const uint16_t l = lro_build(w, h2.mac, f);
            stage_lro_frame(q2, 0, i, w, l, 0x06, 0x48, 0, 9);
        }
        assert(h2.ethernet_ip_rx_poll(q2)); // all 22, one pass
        assert(!rx.fault && rx.malformed == 0 && rx.sequence_errors == 0);
        assert(rx.consumer == 65552 && rx.harvest == 65552 && rx.producer == 66016 && rx.accepted == 22 &&
               rx.queued == 22 && rx.producer - rx.harvest == window);
        assert(cx5::read_be32(rx.cq.buffer.cpu + cq_db) == 65552);
        assert(cx5::read_be32(rx.rq_page.cpu + rq_db) == 66016);
        for (unsigned i = 0; i < 22; ++i) { // both sides of 0xFFFF
            LroFrame f = push;
            f.seq = 0x5A5A0000 + uint32_t(i) * 1440;
            const uint16_t l = lro_build(w, h2.mac, f);
            assert(take(h2, q2) && obytes == l && oseg == 0 && !memcmp(out, w, l) &&
                   oclaim == cx5::EthernetRxChecksum::ipv4);
        }
        assert(!take(h2, q2));
    }
    puts("PASS software LRO receive geometry: RX CQ and RQ log 9 on both "
         "queues while TX, RDMA and non-software CQs stay log 5, a two-page "
         "RQ ring with its doorbell record at +8192 and an eight-page CQ ring "
         "with its record at +32768 and no observer word inside the ring, one "
         "32 MiB pgsz-16 key per pool listed as 512 64 KiB pages inside the "
         "mapping even when the mapping itself is only 4 KiB-aligned, exactly "
         "the 464-WQE window posted with 48 slots unposted, a 464-frame burst "
         "per queue in fifteen 32-budget polls with byte-exact pushes and "
         "checksums, a second burst wrapping the ring, flipping the owner "
         "phase and reusing every buffer, and a 16-bit completion-counter "
         "rollover delivered intact");
}

// A timed-out deep CREATE_CQ keeps its ring mapped: releasing DMA the
// firmware may still reach would be worse, so teardown happens later,
// possibly only after a device removal, without any confirmation. The
// observer policy must therefore be decided WITH the allocation, before
// the command, and survive a dirty reuse: this queue first lived as a
// shallow, observable CQ (live word written, observer flag set), so a
// stale flag on the retained ring would make the later cleanup write
// into CQE 128. Pinned: after the timed-out log-9 create the fields read
// deep-and-unobserved (not the shallow leftovers), a refusal against the
// still-live buffer resets nothing, quarantine blocks teardown and stop,
// the detached destroy frees the driver's reference without touching a
// single descriptor byte (canary on CQE 128 read through a reference the
// harness holds past the destroy), and a shallow CQ still publishes the
// real live magic while it lives.
void ethernet_cq_observer_quarantine() {
    reset();
    Hca hca;
    assert(hca.start());
    const unsigned bufs = sim.buffers;
    HardwareCQ deep;
    uint32_t live = 0;
    assert(hca.create_cq(deep, UINT32_MAX, UINT32_MAX, 6)); // dirty predecessor:
    memcpy(&live, deep.buffer.cpu + realmlx5_cq_live_offset(5), sizeof live);
    assert(deep.observer && deep.dbr_offset == 4096 &&   // fully observed at
           live == REALMLX5_CQ_LIVE_MAGIC);              // +8192 while live
    assert(hca.destroy_cq(deep) && sim.buffers == bufs); // cleanly gone
    sim.fail_opcode = 0x400;
    sim.timeout = true;
    assert(!hca.create_cq(deep, UINT32_MAX, UINT32_MAX, 9, false)); // same cq, as
                                                                    // Ethernet asks: times out
    assert(sim.fail_opcode_attempts == 1);                          // command issued
    assert(!deep.object.live && deep.buffer.memory &&               // ring retained
           sim.buffers == bufs + 1);
    assert(!deep.observer && deep.log_entries == 9 && // policy committed
           deep.dbr_offset == 32768);                 // with the buffer:
                                                      // neither shallow value stuck
    uint8_t *ring = deep.buffer.cpu;                  // nor did anything
    live = 0;
    memcpy(&live, ring + realmlx5_cq_live_offset(5), sizeof live);
    assert(live == 0);                                               // observer-shape
    for (uint32_t slot = 0; slot < 512; ++slot)                      // enter the ring
        assert(ring[size_t(slot) * 64 + 63] == 0xf1);                // stamps intact
    const uint8_t canary[4] = {0xDE, 0xAD, 0xBE, 0xEF};              // now soil CQE 128:
    memcpy((uint8_t *)ring + realmlx5_cq_live_offset(5), canary, 4); // live-word offset
    ring[size_t(128) * 64 + 63] = 0x5A;                              // and its own stamp
    assert(!hca.create_cq(deep, UINT32_MAX, UINT32_MAX, 6) &&        // a refusal against
           deep.buffer.memory && sim.buffers == bufs + 1 &&          // the retained
           deep.log_entries == 9 && deep.dbr_offset == 32768 &&      // buffer resets no
           !deep.observer);                                          // field of it
    assert(!hca.destroy_cq(deep) && deep.buffer.memory);             // quarantined: no
    assert(!hca.stop());                                             // teardown, no stop
    IOBufferMemoryDescriptor *held = deep.buffer.memory;
    held->retain(); // pin the ring past
    sim.fail_opcode = 0;
    sim.timeout = false;
    sim.removed = true;
    assert(hca.destroy_cq(deep) && !deep.buffer.memory); // detached destroy:
    assert(sim.buffers == bufs + 1);                     // driver's ref only
    assert(!memcmp(held->bytes + realmlx5_cq_live_offset(5), canary, 4) &&
           held->bytes[size_t(128) * 64 + 63] == 0x5A); // cleanup never
    for (uint32_t slot = 0; slot < 512; ++slot)         // touched the ring:
        if (slot != 128) assert(held->bytes[size_t(slot) * 64 + 63] == 0xf1);
    assert(hca.stop());   // stop around a held
    held->release();      // buffer, then our
    assert(!sim.buffers); // ref was the last
    {                     // Positive control: a shallow CQ is observable while it lives, so
        // the deep rule did not disable the word for rings that own it.
        reset();
        Hca h2;
        assert(h2.start());
        HardwareCQ shallow;
        assert(h2.create_cq(shallow, UINT32_MAX, UINT32_MAX, 6));
        live = 0;
        memcpy(&live, shallow.buffer.cpu + realmlx5_cq_live_offset(5), sizeof live);
        assert(shallow.observer && shallow.dbr_offset == 4096 && live == REALMLX5_CQ_LIVE_MAGIC); // the real constant
        assert(h2.destroy_cq(shallow) && h2.stop() && !sim.buffers);
    }
    puts("PASS deep-CQ observer quarantine: a dirty reused CQ commits the "
         "deep policy with the allocation (log 9, record at +32768, "
         "unobserved) before CREATE_CQ; the timed-out create retains ring "
         "and fields, quarantine blocks teardown, a refusal resets nothing, "
         "the detached destroy frees only its own reference and never "
         "touches the canaried CQE 128, and a shallow CQ still publishes "
         "REALMLX5_CQ_LIVE_MAGIC while it lives");
}

// General-mode object and steering layout: the merge fields ride the
// ordinary indirect TIR and its direct fallback identically, so there is
// no merge TIR to create, destroy, or steer to. The table keeps the shipped
// two-group layout and the TCP rule forwards to the same TIR that merges.
void ethernet_lro_general_steering() {
    reset();
    sim.eth_lro_cap = true;
    sim.eth_lro_min_mss = 536;
    sim.eth_lro_timers[0] = 300;
    Hca hca;
    assert(hca.attach_and_start(nullptr, nullptr));
    assert(hca.configure_ethernet_mtu(9000));
    Hca::EthernetQueues q;
    Hca::EthernetSteering st;
    assert(hca.ethernet_create(q, 2, 3, true, false, true, cx5::EthernetLroFlow{}, true, true));
    assert(q.lro && q.lro_general && !q.lro_experimental && !q.tir_merge.live);
    assert(sim.tir_creates.size() == 5 && sim.tir_creates[0].lro_merge == 1 && sim.tir_creates[0].lro_timeout == 300 &&
           sim.tir_creates[0].lro_payload == 255 && sim.tir_creates[1].lro_merge == 1 &&
           sim.tir_creates[1].lro_timeout == 300 && sim.tir_creates[1].lro_payload == 255); // the fallback mirrors RQ0
    assert(hca.ethernet_steer(st, q, cx5::EthernetSteeringScope::ipv4));
    assert(sim.flow_groups.size() == 2); // no port group exists
    assert(sim.flow_groups[0].first == 0 && sim.flow_groups[0].last == 7 && sim.flow_groups[0].ip_proto);
    assert(sim.flow_groups[1].first == 8 && sim.flow_groups[1].last == 31 && !sim.flow_groups[1].ip_proto);
    assert(!st.group_port.live && st.tir_merge == 0);
    assert(sim.ftes.count(0) == 1);          // TCP rule back at 0
    assert(sim.ftes.at(0).tirn == q.tir.id); // the merging TIR
    assert(sim.ftes.at(0).src_ipv4 == 0 && sim.ftes.at(0).sport == 0);
    assert(sim.ftes.count(4) == 0);
    assert(hca.ethernet_unsteer(st) && !st.owned);
    const uint32_t ordinary = q.tir.id, fallback = q.tir_fallback.id, rqt = q.rqt.id;
    assert(hca.ethernet_destroy(q));
    long at_tir = -1, at_fb = -1, at_rqt = -1;
    for (size_t i = 0; i < sim.destroy_log.size(); ++i) {
        if (sim.destroy_log[i].op == 0x902 && sim.destroy_log[i].id == ordinary) at_tir = long(i);
        if (sim.destroy_log[i].op == 0x902 && sim.destroy_log[i].id == fallback) at_fb = long(i);
        if (sim.destroy_log[i].op == 0x918 && sim.destroy_log[i].id == rqt) at_rqt = long(i);
    }
    assert(at_tir >= 0 && at_tir < at_fb && at_fb < at_rqt); // every TIR before the table
    assert(hca.stop());
    puts("PASS Ethernet LRO general steering: two groups with the TCP rule at "
         "index 0 on the merging ordinary TIR, no port group and no merge TIR "
         "ever created, destroy order unchanged");
}

// 64 KiB receive geometry: a 32-entry RQ (log 5) matching replenishment,
// one 65,536-byte segment in every posted entry, 65,536-byte stride between
// buffers, and 512 MKey pages for the 2 MiB pool.
void ethernet_rx_geometry() {
    reset();
    Hca hca;
    assert(hca.attach_and_start(nullptr, nullptr));
    assert(hca.configure_ethernet_mtu(9000));
    Hca::EthernetQueues q;
    const size_t cqs = sim.cq_logs.size(), cp0 = sim.cq_pas.size();
    assert(hca.ethernet_create(q, 2, 3, true, false, false));
    assert(sim.rq_logs.size() == 2);
    // TX and both non-software RX CQs stay log 5; only a software receive
    // pair grows (see ethernet_software_depth).
    assert(sim.cq_logs.size() == cqs + 3);
    assert(sim.cq_logs[cqs] == Hca::TxQueue::cq_log); // the send queue's, made first
    for (size_t c = cqs + 1; c < cqs + 3; ++c)
        assert(sim.cq_logs[c] == 5);
    assert(sim.cq_pas.size() == cp0 + 3);                             // every shallow CQ
    assert(sim.cq_pas[cp0].dbr == q.tx[0].cq.buffer.dma + 4096 &&     // commands name
           sim.cq_pas[cp0 + 1].dbr == q.rx[0].cq.buffer.dma + 4096 && // their own record
           sim.cq_pas[cp0 + 2].dbr == q.rx[1].cq.buffer.dma + 4096);  // page, +4096
    assert(sim.rq_logs[0] == 5 && sim.rq_logs[1] == 5);               // 32 WQEs per RQ
    const size_t pages_before = sim.mkey_pages.size();
    assert(hca.ethernet_rx_start(q, 1, 1, 60));
    assert(sim.mkey_pages.size() - pages_before == 512); // 2 MiB / 4 KiB
    assert(sim.mkey_log.back().log_page == 12);          // ordinary pgsz stays 12
    auto &rx = q.rx[0];
    assert(rx.producer == 16); // credits, not depth
    for (uint32_t slot = 0; slot < 16; ++slot) {
        const uint8_t *wqe = rx.rq_page.cpu + size_t(slot) * cx5::ethernet_rx_stride;
        assert(cx5::read_be32(wqe) == uint32_t(65536 | cx5::ethernet_rx_start_padding));
        assert(cx5::read_be32(wqe + 4) == rx.key);
        assert(cx5::read_be64(wqe + 8) == rx.pool.dma + uint64_t(slot) * 65536);
    }
    assert(cx5::read_be32(rx.rq_page.cpu + size_t(16) * cx5::ethernet_rx_stride) == 0);
    assert(rx.pool.dma && (rx.pool.dma & 0xfff) == 0);
    assert(hca.ethernet_rx_stop(q));
    assert(hca.ethernet_destroy(q) && hca.stop());
    puts("PASS RX geometry: RQ log 5 with 16 credits posted, 65,536-byte "
         "receive segments at 64 KiB stride, 512-page pgsz-12 MKey, TX and "
         "both RX CQs log 5");
}

static void rqt_check(const Simulation::RqtRecord &rec, const Hca::EthernetQueues &q, unsigned rx, unsigned count) {
    assert(rec.count == count && rec.all.size() == count && count >= rx && rx >= 1);
    for (unsigned i = 0; i < count; ++i)
        assert(rec.all[i] == q.rx[i % rx].rq.id); // exactly the i%rx cycle of
    for (unsigned i = 0; i < rx; ++i)
        for (unsigned j = i + 1; j < rx; ++j)
            assert(rec.all[i] != rec.all[j]); // real RQ ids, all distinct
}

// Explicit queue counts. ethernet_create's rx_count/tx_count trail
// lro_software; 0 keeps the old two-RQ fallback with tx following tss.
// Active counts (q.rx_count, q.tx_count) run 1..32, non-powers included,
// and q.rqt_entries names the table size the driver actually sent. The
// device ceilings log_max_rq and the RQT capacity refuse oversized demand,
// LRO modes are admitted by mode (direct 1, general software and hardware
// LRO any count the table holds, a dedicated five-tuple exactly 2), counts
// beyond one demand RSS/TSS, and a refusal - even by the firmware at a
// mid-list index - retains nothing. Ordinary 32/16-depth geometry
// everywhere: depth belongs to software LRO, not to the queue count.
void ethernet_queue_counts() {
    // Every LroRig resets the global simulation, so these admission cases
    // run before any long-lived attached Hca exists, one rig at a time.
    {
        LroRig sw3(true, true, true, true, true, {}, 3, true, 536, 300, true, false, 3, 0);
        assert(sw3.q->rx_count == 3 && sw3.q->rqt_entries == 8); // general software
        rqt_check(sim.rqt_creates.back(), *sw3.q, 3, 8);         // LRO: three fits,
    } // i%3 over eight
    {
        LroRig hw3(true, true, true, true, false, {}, 3, true, 536, 300, true, false, 3, 0);
        assert(hw3.q->rx_count == 3 && hw3.q->rqt_entries == 8 && // general hardware
               sim.tir_creates.back().lro_merge == 1);            // LRO too
        rqt_check(sim.rqt_creates.back(), *hw3.q, 3, 8);
    }
    {
        LroRig rig(true, true, true, true, true, {}, 3, true, 536, 300, true, false, 4, 0);
        assert(rig.q->rx_count == 4 && rig.q->rqt_entries == 4); // exact power of
        rqt_check(sim.rqt_creates.back(), *rig.q, 4, 4);         // two wins
    }
    {
        LroRig rig(true, true, true, true, false, {}, 2, true, 536, 300, true, false, 4, 0);
        assert(rig.q->rx_count == 4 && sim.tir_creates.back().lro_merge == 1);
        rqt_check(sim.rqt_creates.back(), *rig.q, 4, 4); // hardware LRO 4
    }
    {
        cx5::EthernetLroFlow f{}; // dedicated tuple:
        f.local_ipv4 = 0x0A010001u;
        f.peer_ipv4 = 0x0A020002u; // exactly two
        f.local_port = 40000;
        f.peer_port = 443; // receive queues
        LroRig rig(true, true, true, false, false, f, 2, true, 536, 300, true, false, 2, 1);
        assert(rig.q->rx_count == 2 && rig.q->tx_count == 1);
    }
    {
        cx5::EthernetLroFlow f{};
        f.local_ipv4 = 0x0A010001u;
        f.peer_ipv4 = 0x0A020002u;
        f.local_port = 40000;
        f.peer_port = 443;
        LroRig rig(true, true, true, false, false, f, 2, true, 536, 300, false, false, 4, 0);
    } // ...four is refused for a dedicated tuple, fully unwound
    {
        cx5::EthernetLroFlow f{};
        f.local_ipv4 = 0x0A010001u;
        f.peer_ipv4 = 0x0A020002u;
        f.local_port = 40000;
        f.peer_port = 443;
        LroRig rig(true, true, true, false, false, f, 2, true, 536, 300, false, false, 3, 0);
    } // ...and so is three: the dedicated flow is exactly two, not "at most"
    {
        LroRig no_rss(false, true, true, true, true, {}, 1, true, 536, 300, false, false, 2, 0);
    } // more than one RQ demands RSS - refused and unwound

    { // Old call shapes keep the sentinel: two RQ objects even direct,
        // TX following tss.
        reset();
        Hca hca;
        assert(hca.attach_and_start(nullptr, nullptr));
        assert(hca.configure_ethernet_mtu(9000));
        const size_t objs = sim.objects.size();
        const unsigned bufs = sim.buffers;
        {
            std::unique_ptr<Hca::EthernetQueues> qs = std::make_unique<Hca::EthernetQueues>();
            Hca::EthernetQueues &q = *qs; // heap: 32-entry lanes

            assert(hca.ethernet_create(q, 2, 3) && q.rx_count == 2 && q.tx_count == 1);
            assert(sim.rq_logs.size() == 2 && sim.rq_logs[0] == 5 && sim.rq_logs[1] == 5);
            assert(sim.rqt_creates.empty()); // direct, as before
            assert(hca.ethernet_destroy(q));
            assert(sim.objects.size() == objs && sim.buffers == bufs);
        }
        {
            std::unique_ptr<Hca::EthernetQueues> qs = std::make_unique<Hca::EthernetQueues>();
            Hca::EthernetQueues &q = *qs; // the same with RSS

            assert(hca.ethernet_create(q, 2, 3, true) && q.rx_count == 2 && q.tx_count == 1);
            assert(sim.rqt_creates.size() == 1);
            rqt_check(sim.rqt_creates[0], q, 2, 2);
            assert(q.rqt_entries == 2);
            assert(hca.ethernet_destroy(q) && hca.stop() && !sim.buffers);
        }
    }
    reset();
    Hca hca;
    hca.user_queues_requested = true;
    assert(hca.attach_and_start(nullptr, nullptr));
    assert(hca.configure_ethernet_mtu(9000));
    const size_t objs = sim.objects.size();
    const unsigned bufs = sim.buffers;
    auto refuse = [&](unsigned rx, unsigned tx, bool rss, bool tss) {
        std::unique_ptr<Hca::EthernetQueues> qs = std::make_unique<Hca::EthernetQueues>();
        Hca::EthernetQueues &q = *qs; // heap: 32-entry lanes

        assert(!hca.ethernet_create(q, 2, 3, rss, tss, false, {}, false, false, false, rx, tx));
        assert(!q.owned && !q.live && !q.rx_count && !q.tx_count && !q.rqt_entries);
        assert(sim.objects.size() == objs && sim.buffers == bufs); // nothing kept
    };
    auto live_only = [&](Hca::EthernetQueues &q) {
        for (unsigned i = 0; i < q.rx_count; ++i)
            assert(q.rx[i].rq.live && q.rx[i].cq.object.live);
        for (unsigned i = 0; i < q.tx_count; ++i)
            assert(q.tx_at(i).sq.live && q.tx_at(i).cq.object.live);
        if (q.rx_count < 32) assert(!q.rx[q.rx_count].rq.live); // only the active queues
        if (q.tx_count < 2)                                     // are live (the tx pair
            assert(!q.tx[q.tx_count].sq.live);                  // stays inline-probeable)
    };
    {
        std::unique_ptr<Hca::EthernetQueues> qs = std::make_unique<Hca::EthernetQueues>();
        Hca::EthernetQueues &q = *qs; // direct: one RQ, no LRO

        const size_t e = sim.eq_logs.size();
        assert(hca.ethernet_create(q, 0xff, 0xff, false, false, false, {}, false, false, false, 1, 1));
        assert(q.rx_count == 1 && q.tx_count == 1 && !q.rss && !q.tss);
        live_only(q);
        assert(sim.rq_logs.size() == 1 && sim.rq_logs[0] == 5 && sim.rqt_creates.empty() &&
               q.rqt_entries == 0);          // no table
        assert(sim.eq_logs.size() == e + 1); // one event queue, as ever
        assert(hca.ethernet_destroy(q) && sim.objects.size() == objs && sim.buffers == bufs);
    }
    {
        std::unique_ptr<Hca::EthernetQueues> qs = std::make_unique<Hca::EthernetQueues>();
        Hca::EthernetQueues &q = *qs; // 2/2 via the new API

        const size_t rt0 = sim.rqt_creates.size();
        assert(hca.ethernet_create(q, 2, 3, true, true, false, {}, false, false, false, 2, 2));
        assert(q.rx_count == 2 && q.tx_count == 2);
        live_only(q);
        assert(sim.rqt_creates.size() == rt0 + 1);
        rqt_check(sim.rqt_creates[rt0], q, 2, 2);
        assert(q.rqt_entries == 2);
        assert(hca.ethernet_destroy(q) && sim.objects.size() == objs && sim.buffers == bufs);
    }
    {
        std::unique_ptr<Hca::EthernetQueues> qs = std::make_unique<Hca::EthernetQueues>();
        Hca::EthernetQueues &q = *qs; // 4/1: exact table of 4

        sim.eth_log_max_rqt_size = 2; // capacity four
        assert(hca.ethernet_create(q, 2, 3, true, false, false, {}, false, false, false, 4, 1));
        assert(q.rx_count == 4 && q.tx_count == 1);
        live_only(q);
        rqt_check(sim.rqt_creates.back(), q, 4, 4);
        assert(q.rqt_entries == 4);
        assert(hca.ethernet_destroy(q) && sim.objects.size() == objs);
        sim.eth_log_max_rqt_size = 1;
    }
    {
        std::unique_ptr<Hca::EthernetQueues> qs = std::make_unique<Hca::EthernetQueues>();
        Hca::EthernetQueues &q = *qs; // 1/4: four TX lanes

        const size_t rt0 = sim.rqt_creates.size();
        assert(hca.ethernet_create(q, 0xff, 0xff, false, true, false, {}, false, false, false, 1, 4));
        assert(q.rx_count == 1 && q.tx_count == 4 && q.tss);
        live_only(q);
        assert(sim.rqt_creates.size() == rt0); // single RQ stays direct
        assert(hca.ethernet_ip_start(q, 9000));
        for (unsigned i = 0; i < 4; ++i)
            assert(q.tx_at(i).live && q.tx_at(i).uar2 == (i % 2 == 1)); // parity pages
        const uint8_t peer[6] = {0x02, 0, 0, 0, 0, 0x99};
        const uint8_t a4[4] = {10, 0, 0, 1}, b4[4] = {10, 0, 0, 2};
        uint8_t wire[60];
        for (unsigned lane = 0; lane < 4; ++lane) { // one flow per ring
            tss_tcp4(wire, 60, peer, hca.mac, a4, b4, uint16_t(40000 + lane), 443);
            WireSource src;
            memcpy(src.bytes, wire, 60);
            src.length = 60;
            uint16_t n = 0;
            assert(q.tx_at(lane).ring.push(src.source(), n) == cx5::EthernetTxQueue::Result::ok && n == 60);
        }
        for (unsigned lane = 0; lane < 4; ++lane) { // scheduler visits 0..3
            unsigned picked = 9;                    // high lanes count too
            const unsigned p0 = sim.doorbells, p1 = sim.eth2_writes;
            assert(tss_tx_pass(hca, q, &picked) && picked == lane);
            const bool second = lane % 2 == 1;
            assert((second ? sim.eth2_writes - p1 : sim.doorbells - p0) == 1 &&
                   (second ? sim.doorbells - p0 : sim.eth2_writes - p1) == 0);
            assert(q.tx_at(lane).sent == 1);
        }
        assert(hca.ethernet_ip_stop(q) && hca.ethernet_destroy(q) && sim.objects.size() == objs && sim.buffers == bufs);
    }
    {
        std::unique_ptr<Hca::EthernetQueues> qs = std::make_unique<Hca::EthernetQueues>();
        Hca::EthernetQueues &q = *qs; // 4/4: two shared EQs

        sim.eth_log_max_rqt_size = 2; // capacity four
        const size_t eq0 = sim.eq_logs.size();
        assert(hca.ethernet_create(q, 2, 3, true, true, false, {}, false, false, false, 4, 4));
        assert(q.rx_count == 4 && q.tx_count == 4);
        live_only(q);
        rqt_check(sim.rqt_creates.back(), q, 4, 4);
        assert(q.rqt_entries == 4);
        assert(sim.eq_logs.size() == eq0 + 2); // the pair both vectors
        for (unsigned e = eq0; e < eq0 + 2; ++e)
            assert(sim.eq_logs[e] == 5);      // request
        assert(q.eq_live[0] && q.eq_live[1]); // a legacy 32-entry each
        const uint32_t ea = q.eq[0].id, eb = q.eq[1].id;
        assert(ea != eb);
        assert(sim.cq_eqn[q.rx[0].cq.object.id] != sim.cq_eqn[q.rx[1].cq.object.id]); // both EQs carry traffic
        for (unsigned i = 0; i < 4; ++i) {
            assert(q.rx[i].uar2 == (i % 2 == 1) && q.tx_at(i).uar2 == (i % 2 == 1));
            const uint32_t er = sim.cq_eqn[q.rx[i].cq.object.id];
            const uint32_t et = sim.cq_eqn[q.tx_at(i).cq.object.id];
            assert((er == ea || er == eb) && (et == ea || et == eb));
            if (i >= 2) { // parity shares an EQ
                assert(er == sim.cq_eqn[q.rx[i - 2].cq.object.id]);
                assert(et == sim.cq_eqn[q.tx_at(i - 2).cq.object.id]);
            }
        }
        assert(hca.ethernet_destroy(q) && sim.objects.size() == objs && sim.buffers == bufs);
        sim.eth_log_max_rqt_size = 1;
    }
    { // a late EQ refusal falls back instead of failing: with the second
        // CREATE_EQ refused, a 2/2 layout still builds on the one event
        // queue, routing every CQ - odd lanes included - to the survivor
        const size_t e = sim.eq_logs.size();
        const unsigned att0 = sim.eq_attempts; // attach's EQ already
        sim.fail_eq_create_at = att0 + 2;      // refused: queue's 2nd EQ
        std::unique_ptr<Hca::EthernetQueues> qs = std::make_unique<Hca::EthernetQueues>();
        Hca::EthernetQueues &q = *qs; // heap: 32-entry lanes

        assert(hca.ethernet_create(q, 2, 3, true, true, false, {}, false, false, false, 2, 2));
        sim.fail_eq_create_at = 0;
        assert(sim.eq_attempts == att0 + 2); // both halves attempted
        assert(q.rx_count == 2 && q.tx_count == 2 && q.eq_live[0] && !q.eq_live[1]);
        assert(sim.eq_logs.size() == e + 1 && sim.eq_logs[e] == 5); // legacy 32
        live_only(q);
        rqt_check(sim.rqt_creates.back(), q, 2, 2);
        for (unsigned i = 0; i < 2; ++i) {
            assert(sim.cq_eqn[q.rx[i].cq.object.id] == q.eq[0].id);
            assert(sim.cq_eqn[q.tx_at(i).cq.object.id] == q.eq[0].id);
        }
        assert(hca.ethernet_destroy(q) && sim.objects.size() == objs && sim.buffers == bufs);
    }
    { // non-power-of-two: the table size is the largest power of two
        // inside the REDUCED capacity: refused at capacity two, eight
        // entries cycling i%3 at capacity eight, 3/5 fitting log 4
        // inside the reduced capacity. 3/5 fits log 4.
        sim.eth_log_max_rqt_size = 1; // capacity two
        refuse(3, 1, true, false);    // no power fits three
        sim.eth_log_max_rqt_size = 3;
        std::unique_ptr<Hca::EthernetQueues> qs = std::make_unique<Hca::EthernetQueues>();
        Hca::EthernetQueues &q = *qs; // heap: 32-entry lanes

        assert(hca.ethernet_create(q, 2, 3, true, true, false, {}, false, false, false, 3, 5));
        assert(q.rx_count == 3 && q.tx_count == 5);
        live_only(q);
        rqt_check(sim.rqt_creates.back(), q, 3, 8);
        assert(q.rqt_entries == 8); // the filled table size
        assert(sim.rq_logs.size() >= 3);
        assert(hca.ethernet_destroy(q) && sim.objects.size() == objs && sim.buffers == bufs);
    }
    {                               // counts beyond one demand their own scaling argument
        refuse(2, 1, false, false); // two RQs, RSS off
        refuse(1, 2, false, false); // two SQs, TSS off
        refuse(2, 2, true, false);  // TSS-less TX demand
    }
    { // device ceilings: an RQ beyond the count cap and a table too
        // small both refuse the request - explicitly, before any object
        // exists. The caps are reduced below 20 first; defaults (32/256)
        // admit it.
        sim.eth_log_max_rq = 4;       // count cap sixteen
        refuse(20, 1, true, false);   // twenty exceed it
        sim.eth_log_max_rq = 5;       // count cap thirty-two
        sim.eth_log_max_rqt_size = 4; // table capacity 16
        refuse(20, 1, true, false);   // still below 20
        sim.eth_log_max_rqt_size = 5; // capacity 32: admitted
        {
            std::unique_ptr<Hca::EthernetQueues> qs = std::make_unique<Hca::EthernetQueues>();
            Hca::EthernetQueues &q = *qs; // 20/30, ordinary depth

            assert(hca.ethernet_create(q, 2, 3, true, true, false, {}, false, false, false, 20, 30));
            assert(q.rx_count == 20 && q.tx_count == 30);
            live_only(q);
            rqt_check(sim.rqt_creates.back(), q, 20, 32); // largest power of two
            assert(q.rqt_entries == 32);                  // inside capacity 32
            assert(hca.ethernet_destroy(q) && sim.objects.size() == objs && sim.buffers == bufs);
        }
        {                                 // table raised to its
            sim.eth_log_max_rqt_size = 8; // ceiling: 256 entries
            std::unique_ptr<Hca::EthernetQueues> qs = std::make_unique<Hca::EthernetQueues>();
            Hca::EthernetQueues &q = *qs; // cycles 20 ids through

            assert(
                hca.ethernet_create(q, 2, 3, true, false, false, {}, false, false, false, 20, 1)); // every last entry
            assert(q.rx_count == 20);
            live_only(q);
            rqt_check(sim.rqt_creates.back(), q, 20, 256);
            assert(q.rqt_entries == 256);                                   // the largest power at
            assert(hca.ethernet_destroy(q) && sim.objects.size() == objs && // 256
                   sim.buffers == bufs);
        }
    }
    {                               // the storage ceiling refuses on each side, on its own
        refuse(33, 1, true, true);  // 33 RQs exceed storage
        refuse(2, 33, true, true);  // 33 SQs do too
        refuse(1, 33, false, true); // TX alone, RSS off
    }
    {
        std::unique_ptr<Hca::EthernetQueues> qs = std::make_unique<Hca::EthernetQueues>();
        Hca::EthernetQueues &q = *qs; // shrink recreates one

        // instance: 4/4 down to
        sim.eth_log_max_rqt_size = 2;                                                           // capacity four for 4/4
        assert(hca.ethernet_create(q, 2, 3, true, true, false, {}, false, false, false, 2, 2)); // 2/2, same object
        assert(q.rx_count == 2 && q.tx_count == 2);
        live_only(q);
        rqt_check(sim.rqt_creates.back(), q, 2, 2);
        assert(hca.ethernet_destroy(q) && sim.objects.size() == objs && sim.buffers == bufs);
        {
            assert(hca.ethernet_create(q, 2, 3, true, true, false, {}, false, false, false, 4, 4)); // grow back
            assert(q.rx_count == 4 && q.tx_count == 4);
            live_only(q);
            rqt_check(sim.rqt_creates.back(), q, 4, 4);
            assert(q.rqt_entries == 4);
            assert(hca.ethernet_destroy(q) && sim.objects.size() == objs && sim.buffers == bufs);
        }
        {
            const size_t rq0 = sim.rq_logs.size();
            assert(hca.ethernet_create(q, 2, 3, true, true, false, {}, false, false, false, 2,
                                       2)); // shrink to two: two RQs,
            assert(q.rx_count == 2 && q.tx_count == 2);
            live_only(q);
            assert(sim.rq_logs.size() == rq0 + 2 && sim.rq_logs[rq0] == 5);
            rqt_check(sim.rqt_creates.back(), q, 2, 2);
            assert(q.rqt_entries == 2);
            assert(hca.ethernet_destroy(q) && sim.objects.size() == objs && sim.buffers == bufs);
        }
        sim.eth_log_max_rqt_size = 1;
    }
    { // a firmware refusal at a mid-list index unwinds every earlier
        // object, and the same request succeeds once firmware recovers
        sim.eth_log_max_rqt_size = 2; // capacity four
        struct Hit {
            uint16_t op;
            unsigned nth;
            const char *what;
        } hits[]{
            {0x908, 3, "the third of four CREATE_RQs"},
            {0x400, 3, "the third of five CREATE_CQs"}, // TX CQ then RX CQs
            {0x904, 3, "the third of four CREATE_SQs"},
        };
        for (const auto &h : hits) {
            sim.fail_opcode = h.op;
            sim.fail_nth = h.nth;
            sim.fail_opcode_attempts = 0;
            refuse(4, 4, true, true);                  // unwinds completely
            assert(sim.fail_opcode_attempts == h.nth); // reached mid-list
            sim.fail_opcode = 0;
            sim.fail_nth = 0;
            std::unique_ptr<Hca::EthernetQueues> qs = std::make_unique<Hca::EthernetQueues>();
            Hca::EthernetQueues &q = *qs; // retry succeeds

            assert(hca.ethernet_create(q, 2, 3, true, true, false, {}, false, false, false, 4, 4));
            assert(q.rx_count == 4 && q.tx_count == 4);
            live_only(q);
            rqt_check(sim.rqt_creates.back(), q, 4, 4);
            assert(hca.ethernet_destroy(q) && sim.objects.size() == objs && sim.buffers == bufs);
        }
    }
    { // High-index firmware refusals on a full 32+32 layout: the 32nd
        // CREATE_RQ, the 64th CREATE_CQ and the 32nd CREATE_SQ each unwind
        // every earlier object AND the thirty individually allocated extra
        // transmit lanes (their rings are extra buffers on the ledger) to
        // baseline, and the same request then succeeds. refuse() pins the
        // full unwind: ownership cleared, counts zeroed, ledger identical.
        sim.eth_log_max_rq = 5;
        sim.eth_log_max_sq = 5;       // full 32-lane device
        sim.eth_log_max_rqt_size = 5; // 32-entry table
        struct Big {
            uint16_t op;
            unsigned nth;
            const char *what;
        } big[]{{0x908, 32, "the 32nd of thirty-two CREATE_RQs"},
                {0x400, 64, "the 64th of sixty-four CREATE_CQs"},
                {0x904, 32, "the 32nd of thirty-two CREATE_SQs"}};
        for (const auto &b : big) {
            sim.fail_opcode = b.op;
            sim.fail_opcode_attempts = 0;
            sim.fail_nth = b.nth;
            refuse(32, 32, true, true);                // refusal unwinds all
            assert(sim.fail_opcode_attempts == b.nth); // reached that index
            sim.fail_opcode = 0;
            sim.fail_nth = 0;
            std::unique_ptr<Hca::EthernetQueues> qs = std::make_unique<Hca::EthernetQueues>();
            Hca::EthernetQueues &q = *qs; // heap: 32-entry lanes
            assert(hca.ethernet_create(q, 2, 3, true, true, false, {}, false, false, false, 32, 32)); // retry works
            assert(q.rx_count == 32 && q.tx_count == 32);
            live_only(q);
            assert(hca.ethernet_destroy(q) && sim.objects.size() == objs && sim.buffers == bufs);
        }
        sim.eth_log_max_rq = 4;
        sim.eth_log_max_rqt_size = 1;
    }
    assert(hca.stop() && !sim.buffers);
    puts("PASS Ethernet queue counts: sentinel keeps the two-RQ fallback, "
         "1..32 explicit counts with q.rx_count/q.tx_count active and only "
         "those queues live, q.rqt_entries, exact power-of-two RQTs and the "
         "i%rx cycle proved against the real RQ ids for 3-in-8, 20-in-32 and "
         "20-in-256, general software and hardware LRO admitting 3 and 4 "
         "while the dedicated tuple stays exactly 2, RSS/TSS demand, refusal "
         "at 33 and at the log_max_rq and table ceilings, four TX lanes "
         "served 0..3 with per-lane counters and parity doorbell pages, "
         "parity-shared log-5 EQs per vector pair, firmware refusal at a "
         "mid-list RQ/CQ/SQ index unwinding to baseline with retry, high-"
         "index 32nd-RQ 64th-CQ and 32nd-SQ refusals unwinding the full "
         "32+32 layout with its thirty extra TX lanes, and 2-4-2 recreate "
         "on one q instance");
}

// One shared event queue for a 32+32 layout: with the second EQ refused,
// every CQ names the one high-vector EQ, whose ring holds 64 entries where
// legacy layouts stay at 32. All 64 CQs arm, one completion event per CQ
// drains in order, and the sixty-fifth wraps back to slot 0 with the owner
// phase flipped, naming a high-index CQ.
void ethernet_msix_fanin64() {
    reset();
    Hca hca;
    hca.user_queues_requested = true;
    assert(hca.attach_and_start(nullptr, nullptr));
    assert(hca.configure_ethernet_mtu(9000));
    sim.eth_log_max_rq = 5;
    sim.eth_log_max_sq = 5;       // 32 RQs, 32 SQs and
    sim.eth_log_max_rqt_size = 5; // a 32-entry table, this case
    const size_t eq_base = sim.eq_logs.size();
    const unsigned att0 = sim.eq_attempts; // attach already made one
    sim.fail_eq_create_at = att0 + 2;      // the queue's 2nd EQ fails
    std::unique_ptr<Hca::EthernetQueues> qs = std::make_unique<Hca::EthernetQueues>();
    Hca::EthernetQueues &q = *qs; // heap: 32-entry lanes

    assert(hca.ethernet_create(q, 63, 62, true, true, false, {}, false, false, false, 32, 32));
    assert(q.rx_count == 32 && q.tx_count == 32);
    assert(q.eq_live[0] && !q.eq_live[1]);                                // one shared event queue
    assert(q.eq_vector[0] == 63);                                         // fan-in on the high one
    assert(sim.eq_logs.size() == eq_base + 1 && sim.eq_logs.back() == 6); // 64 entries
    assert(sim.eq_attempts == att0 + 2);                                  // both halves attempted
    for (unsigned i = 0; i < 64; ++i)                                     // large layouts get the
        assert(q.eq_buffer[0].cpu[size_t(i) * 64 + 63] == 1);             // big ring
    rqt_check(sim.rqt_creates.back(), q, 32, 32);
    assert(q.rqt_entries == 32);
    uint32_t cqn[64];
    for (unsigned i = 0; i < 32; ++i) {
        cqn[i] = q.rx[i].cq.object.id;
        cqn[32 + i] = q.tx_at(i).cq.object.id;
        assert(q.rx[i].rq.live && q.tx_at(i).sq.live);
        assert(sim.cq_eqn[cqn[i]] == q.eq[0].id &&     // every CQ reports to the
               sim.cq_eqn[cqn[32 + i]] == q.eq[0].id); // one shared EQ
    }
    assert(hca.ethernet_cq_arm(q, true, true));       // arm all 64 CQs
    for (unsigned i = 0; i < 32; ++i) {               // arming writes the arm
        assert(q.rx[i].cq.arm_sn == 0 &&              // word; the generation is
               q.tx_at(i).cq.arm_sn == 0);            // bumped by events, not
        assert(cx5::read_be32(q.rx[i].cq.buffer.cpu + // arms
                              cx5::ethernet_queue_page_bytes) == q.rx[i].consumer);
    }
    uint8_t *eqb = q.eq_buffer[0].cpu;
    for (unsigned j = 0; j < 64; ++j) {    // one event per CQ
        uint8_t *e = eqb + size_t(j) * 64; // first pass: owner 0
        memset(e, 0, 64);
        cx5::write_be32(e + 56, cqn[j]);
        e[1] = 0;
        e[63] = 0;
    }
    bool rxev = true, txev = true;                              // every event is
    const unsigned d = hca.ethernet_eq_drain(q, 0, rxev, txev); // staged: ONE
    assert(d == 64 && rxev && txev);                            // call takes all 64
    for (unsigned i = 0; i < 32; ++i) {                         // and attributes each
        assert(q.rx[i].cq.arm_sn == 1 &&                        // completion to its own
               q.rx[i].interrupts == 1);                        // CQ: arm generation
        assert(q.tx_at(i).cq.arm_sn == 1);                      // plus RX interrupts
    }
    assert(q.eq_consumer[0] == 64); // 32 RX + 32 TX events
    bool rxev2 = false, txev2 = false;
    unsigned total = 0, spins = 0;
    for (;;) {                  // a driver still capping its
        assert(++spins <= 200); // walk keeps taking the rest
        rxev2 = false;
        txev2 = false; // of the ring
        const unsigned n = hca.ethernet_eq_drain(q, 0, rxev2, txev2);
        if (!n) break;
        assert(total + n <= 64 && (rxev2 || txev2));
        total += n;
    }
    assert(total == 0 && q.eq_consumer[0] == 64); // nothing left to take
    uint8_t *e0 = eqb;                            // the sixty-fifth lands
    memset(e0, 0, 64);
    cx5::write_be32(e0 + 56, cqn[31]); // back on slot 0, phase
    e0[1] = 0;
    e0[63] = 1; // flipped, high-index CQ
    rxev2 = false;
    txev2 = false;
    assert(hca.ethernet_eq_drain(q, 0, rxev2, txev2) == 1 && rxev2 && !txev2);
    assert(q.eq_consumer[0] == 65 &&  // wrapped event counts
           q.rx[31].cq.arm_sn == 2 && // once more on ITS
           q.rx[31].interrupts == 2); // queue only
    for (unsigned i = 0; i < 32; ++i)
        if (i != 31) assert(q.rx[i].cq.arm_sn == 1 && q.rx[i].interrupts == 1);
    rxev2 = false;
    txev2 = false;
    assert(hca.ethernet_eq_drain(q, 0, rxev2, txev2) == 0 && !rxev2 && !txev2); // stale slots stay dead
    // original teardown follows: the queue is healthy (the second EQ was
    // refused, not timed out), so destroy and stop stay green here

    assert(hca.ethernet_destroy(q) && hca.stop() && !sim.buffers);
    puts("PASS Ethernet one-EQ fan-in: 32+32 queues with the second EQ "
         "refused share one high-vector 64-entry event queue (legacy sizes "
         "stay at 32), every CQ names it and arms through it, all 64 "
         "completion events drain in ONE call with both flags set and "
         "exactly one arm/interrupt bump per CQ, the sixty-fifth wraps "
         "slot 0 with the flipped owner phase on a high-index CQN, and "
         "stale slots stay dead (fake transport)");
}

// Fair four-queue pressure on the deep software geometry: 464 pushes land
// on each of four software LRO RQs at once. A poll serves at most 32 CQEs
// per RQ while four queues want 32 each, so the 64-slot delivery ring
// cannot satisfy everyone in one pass - rotation must move every queue
// within four passes, no queue may starve, and every frame must arrive
// byte-exact in its own queue's order. The spilling ring drops nothing and
// the deferred tail drains clean.
void ethernet_software_deep4_pressure() {
    LroRig rig(true, true, true, true, true, {}, 3, true, 536, 300, true, false, 4, 0);
    Hca &hca = rig.hca;
    auto &q = *rig.q;
    assert(q.rx_count == 4 && q.tx_count == 1);
    assert(sim.rq_logs.size() == 4);
    for (unsigned i = 0; i < 4; ++i)
        assert(sim.rq_logs[i] == 9);
    unsigned n9 = 0, n5 = 0;
    for (unsigned c : sim.cq_logs) {
        if (c == 9) ++n9;
        if (c == Hca::TxQueue::cq_log) ++n5;
    }
    assert(sim.cq_logs.size() == 5 && n9 == 4 && n5 == 1); // four deep CQs, the send queue's own
    rqt_check(sim.rqt_creates.back(), *rig.q, 4, 4);       // exact under capacity 8
    assert(q.rqt_entries == 4);
    for (unsigned qi = 0; qi < 4; ++qi) {
        auto &rx = q.rx[qi];
        assert(rx.producer == 464 && rx.producer - rx.harvest == 464);
        assert(rx.pool.size == (32ull << 20) + 65536); // deep geometry per queue
        assert(cx5::read_be32(rx.rq_page.cpu + 8192) == 464);
        for (uint32_t s = 0; s < 512; ++s)
            assert(rx.cq.buffer.cpu[size_t(s) * 64 + 63] == 0xf1);
    }
    uint8_t w[256], out[cx5::ethernet_rx_frame_limit];
    uint16_t obytes = 0;
    uint8_t oseg = 0;
    cx5::EthernetRxChecksum oclaim;
    LroFrame push;
    push.flags = 0x18; // pushes never merge
    for (unsigned qi = 0; qi < 4; ++qi)
        for (unsigned i = 0; i < 464; ++i) {
            LroFrame f = push;
            f.seq = (qi << 24) + i * 1000; // seq names the queue
            const uint16_t l = lro_build(w, hca.mac, f);
            stage_lro_frame(q, qi, i, w, l, 0x06, 0x48, 0, 9);
        }
    unsigned next_i[4] = {0, 0, 0, 0}, taken = 0, idle[4] = {0, 0, 0, 0}, passes = 0;
    auto take_one = [&]() -> bool { // one exact delivery
        obytes = 0;
        oseg = 0;
        oclaim = cx5::EthernetRxChecksum::none;
        if (!hca.ethernet_ip_rx_take(q, out, sizeof out, obytes, &oclaim, &oseg)) return false;
        const uint32_t seq = cx5::read_be32(out + 38);
        const unsigned qi = seq >> 24;
        assert(qi < 4);
        assert((seq & 0xffffffu) == next_i[qi] * 1000u && oseg == 0); // exact seq
        LroFrame f = push;
        f.seq = seq; // and byte-exact bytes
        const uint16_t l = lro_build(w, hca.mac, f);
        assert(obytes == l && !memcmp(out, w, l) && oclaim == cx5::EthernetRxChecksum::ipv4);
        ++next_i[qi];
        ++taken;
        return true;
    };
    const unsigned pressure_until = 1856u - 204u; // a tail stays with the
    while (taken < pressure_until) {              // untouched full drain
        assert(++passes < 800);                   // bounded: no livelock
        uint32_t before[4];
        for (unsigned qi = 0; qi < 4; ++qi)
            before[qi] = q.rx[qi].consumer;
        hca.ethernet_ip_rx_poll(q);
        bool adv[4];
        unsigned advanced = 0;
        for (unsigned qi = 0; qi < 4; ++qi) {
            assert(q.rx[qi].consumer >= before[qi] && q.rx[qi].consumer - before[qi] <= 32); // budget: 32 per RQ
            adv[qi] = q.rx[qi].consumer > before[qi];
            if (adv[qi]) {
                idle[qi] = 0;
                ++advanced;
            }
        }
        if (advanced)                                    // fairness: between two
            for (unsigned qi = 0; qi < 4; ++qi)          // turns of a backlogged
                if (!adv[qi] && q.rx[qi].consumer < 464) // RQ at most three
                    assert(++idle[qi] <= 3);             // turns may be taken
        if (q.rx_ring.count() == cx5::ethernet_rx_ready_slots) {
            uint32_t held[4];
            for (unsigned qi = 0; qi < 4; ++qi)
                held[qi] = q.rx[qi].consumer;
            hca.ethernet_ip_rx_poll(q);                // full-ring recheck:
            assert(q.rx_ring.count() ==                // backpressure is a
                   cx5::ethernet_rx_ready_slots);      // no-op: nothing is
            for (unsigned qi = 0; qi < 4; ++qi)        // staged twice and
                assert(q.rx[qi].consumer == held[qi]); // nothing moves
        }
        for (unsigned t = 0; t < 17 && taken < pressure_until; ++t)
            if (!take_one()) break; // 17 of the 64 slots
    }
    while (taken < 1856) {       // the original drain
        assert(++passes < 1600); // whole ring, no cap
        hca.ethernet_ip_rx_poll(q);
        while (take_one()) {}
    }
    assert(!hca.ethernet_ip_rx_poll(q)); // recheck: nothing left
    for (unsigned qi = 0; qi < 4; ++qi) {
        assert(q.rx[qi].accepted == 464 && q.rx[qi].queued == 464 && q.rx[qi].dropped == 0); // the spill lost nothing
        assert(q.rx[qi].producer - q.rx[qi].harvest == 464);
        assert(q.rx[qi].csum_ipv4 == 464 && q.rx[qi].lro_seal_failures == 0 && q.rx[qi].malformed == 0 &&
               q.rx[qi].sequence_errors == 0);
        for (uint32_t s = 0; s < 512; ++s)
            assert(q.rx[qi].cq.buffer.cpu[size_t(s) * 64 + 63] == (s < 464 ? 0x20 : 0xf1));
    }
    puts("PASS software LRO four-queue pressure: 464 frames staged on all "
         "four deep RQs at once, every backlogged queue taking its turn "
         "within four productive passes and never beyond its 32-entry "
         "budget while only 17 of the 64 ring slots are taken per poll, a "
         "full ring verified as a no-op recheck, 1,856 byte-exact "
         "deliveries with exact sequence values in per-queue order with "
         "zero drops, the whole ring also drained directly at the end, and "
         "the deferred tail clean at a 464 window on every queue");
}

// TX flow-hash gates on ethernet_ip_tx_enqueue. The driver copies only the
// first 128 bytes for hashing, so ethernet_flow_hash must be told the REAL
// frame length: with the prefix alone a jumbo frame's declared IPv4 total
// length (9000) looks larger than the bytes present and the hash refuses
// the tuple, silently dumping every large flow onto SQ 0. Pins: a full
// 9014-byte IPv4/TCP frame (total length 9000) lands on the exact high SQ
// the full-length hash selects, never on SQ 0 by accident of truncation.
// A frame source's read must return EXACTLY the requested count (see
// driver/common/cx5_ethernet_frame.hpp:87), so a deliberately short prefix - 54
// bytes with the tuple intact or 34 without the ports - is a contract
// violation, not a smaller flow: both must fail closed (invalid, zero
// bytes, nothing enqueued anywhere). Only a full exact read of a frame
// that genuinely carries no tuple - ARP here - may take the documented
// SQ 0 fallback.
struct CappedSource {
    uint8_t bytes[9014]{};
    size_t cap = ~size_t(0); // bytes the FIRST read may see
    unsigned reads = 0;
    static size_t read(void *context, uint64_t offset, uint8_t *dst, size_t len) {
        auto *s = static_cast<CappedSource *>(context);
        ++s->reads;
        const size_t avail = s->length_;
        if (offset > avail) return 0;
        if (s->reads == 1 && len > s->cap) len = s->cap > offset ? s->cap - offset : 0;
        if (len > avail - size_t(offset)) return 0;
        memcpy(dst, s->bytes + offset, len);
        return len;
    }
    uint32_t length_ = 9014;
    cx5::EthernetFrameSource source() { return {this, read, length_}; }
};

__attribute__((noinline)) void ethernet_tx_flow_hash_gates() {
    reset();
    Hca hca;
    assert(hca.attach_and_start(nullptr, nullptr));
    const size_t objs = sim.objects.size(), bufs = sim.buffers;
    std::unique_ptr<Hca::EthernetQueues> qs = std::make_unique<Hca::EthernetQueues>();
    Hca::EthernetQueues &q = *qs; // four TX lanes: a high SQ exists
    assert(hca.ethernet_create(q, 2, 3, true, true, false, {}, false, false, false, 2, 4));
    assert(q.tx_count == 4);
    assert(hca.ethernet_ip_start(q, 9000)); // MTU admits 9014-byte frames
    static CappedSource f;                  // one 9014-byte IPv4/TCP frame
    f.cap = ~size_t(0);
    f.reads = 0;
    memset(f.bytes, 0, sizeof f.bytes);
    const uint8_t dmac[6] = {0x02, 0, 0, 0, 0, 1}, smac[6] = {0x02, 0, 0, 0, 0, 2};
    memcpy(f.bytes, dmac, 6);
    memcpy(f.bytes + 6, smac, 6);
    f.bytes[12] = 0x08;
    f.bytes[13] = 0x00; // IPv4
    uint8_t *l3 = f.bytes + 14;
    l3[0] = 0x45; // v4, twenty-byte header
    l3[2] = uint8_t(9000 >> 8);
    l3[3] = uint8_t(9000); // declared total length 9000
    l3[9] = 6;             // TCP
    l3[12] = 10;
    l3[16] = 2; // 10.0.0.x -> 10.0.0.y
    uint8_t *tcp = l3 + 20;
    tcp[0] = 0x12;
    tcp[1] = 0x34;
    tcp[2] = 0x00;
    tcp[3] = 80; // ports at byte 34
    for (size_t i = 54; i < 9014; ++i)
        f.bytes[i] = uint8_t(i * 31 + 7); // 8960 payload
    assert(14 + 9000 == 9014);            // frame exactly MTU plus L2
    uint8_t prefix[128];
    memcpy(prefix, f.bytes, 128);
    // Contract of the hash itself (green): the total length IS the third
    // argument. Withheld - the v1 call form - the declared jumbo length
    // exceeds the 128-byte view and there is no tuple; with it, 54 bytes
    // of prefix are enough because the tuple ends at byte 38.
    assert(cx5::ethernet_flow_hash(prefix, 128, 0) == 0);
    const uint32_t full = cx5::ethernet_flow_hash(prefix, 128, 9014);
    assert(full && cx5::ethernet_flow_hash(prefix, 54, 9014) == full);
    assert(cx5::ethernet_flow_hash(prefix, 34, 9014) == 0); // no ports: no tuple
    unsigned lane = unsigned(full % 4);
    assert(lane != 0); // chosen tuple hashes to a
                       // high SQ, so landing on 0 is
                       // indistinguishable from collapse
    // Gate 1: the full jumbo frame rides its hash-selected lane, not SQ 0.
    uint16_t nbytes = 0;
    assert(hca.ethernet_ip_tx_enqueue(q, f.source(), nbytes) == Hca::EthernetTxResult::ok && nbytes == 9014);
    for (unsigned i = 0; i < 4; ++i)
        assert(q.tx_at(i).ring.count() == (i == lane ? 1u : 0u));
    // Gates 2 and 3: contract-violating short reads fail closed even with
    // a complete tuple inside the visible prefix - never a silent enqueue.
    CappedSource g;
    g.cap = 54;
    memcpy(g.bytes, f.bytes, sizeof g.bytes);
    assert(hca.ethernet_ip_tx_enqueue(q, g.source(), nbytes) == Hca::EthernetTxResult::invalid && !nbytes);
    assert(g.reads >= 1);                                         // the read was attempted
    for (unsigned i = 0; i < 4; ++i)                              // nothing enqueued anywhere:
        assert(q.tx_at(i).ring.count() == (i == lane ? 1u : 0u)); // still just gate 1
    CappedSource h;
    h.cap = 34;
    memcpy(h.bytes, f.bytes, sizeof h.bytes);
    assert(hca.ethernet_ip_tx_enqueue(q, h.source(), nbytes) == Hca::EthernetTxResult::invalid && !nbytes);
    for (unsigned i = 0; i < 4; ++i)
        assert(q.tx_at(i).ring.count() == (i == lane ? 1u : 0u));
    // Gate 4: a genuine no-tuple frame with a full exact read is the only
    // legal route to SQ 0: the documented fallback, and accepted there.
    {
        WireSource arp;
        arp.length = 60;
        arp.bytes[0] = 0xff;
        arp.bytes[11] = 0xff;
        memcpy(arp.bytes + 6, smac, 6);
        arp.bytes[12] = 0x08;
        arp.bytes[13] = 0x06; // ARP: no IP tuple at all
        assert(cx5::ethernet_flow_hash(arp.bytes, uint16_t(arp.length)) == 0);
        assert(hca.ethernet_ip_tx_enqueue(q, arp.source(), nbytes) == Hca::EthernetTxResult::ok && nbytes == 60);
        assert(q.tx_at(0).ring.count() == 1);
        for (unsigned i = 1; i < 4; ++i)
            assert(q.tx_at(i).ring.count() == (i == lane ? 1u : 0u));
    }
    // Drain each frame with its own completion - post, stamp, retire - so
    // every WQE counter is the driver's own last-posted start block.
    auto complete_one = [&](unsigned i) {
        auto &t = q.tx_at(i);
        assert(hca.ethernet_ip_tx_service(q)); // post the ring frame
        ethernet_completion(t.cq, t.consumer, 0, t.posted_start[t.posted_tail & Hca::TxQueue::posted_mask],
                            uint8_t(cx5::ethernet_cqe_req), Hca::TxQueue::cq_log);
        assert(hca.ethernet_ip_tx_service(q)); // retire it
    };
    complete_one(lane); // gate 1's jumbo
    complete_one(0);    // gate 4's fallback
    for (unsigned i = 0; i < 4; ++i) {
        if (i == lane || i == 0) {
            assert(q.tx_at(i).sent == 1 && q.tx_at(i).completed == 1);
        } else
            assert(q.tx_at(i).sent == 0 && q.tx_at(i).completed == 0);
        assert(!q.tx_at(i).ring.count());
    }
    hca.ethernet_ip_tx_service(q);            // one more round must
    for (unsigned i = 0; i < 4; ++i)          // change nothing: no
        assert(q.tx_at(i).ring.count() == 0); // ring, sent or done
    assert(hca.ethernet_ip_stop(q));          // withdraw ip mode
    assert(hca.ethernet_destroy(q) && sim.objects.size() == objs && sim.buffers == bufs);
    assert(hca.stop() && !sim.buffers);
    puts("PASS TX flow-hash gates: a 9014-byte frame (IPv4 length 9000) "
         "hashes with its true total length and rides the selected high SQ; "
         "contract-violating 54- and 34-byte short reads fail closed with "
         "zero bytes and nothing enqueued even when the tuple is intact; "
         "only an ARP frame with a full exact read takes the SQ 0 fallback "
         "(fake transport)");
}

// A timeout on either queue event queue is a retain decision: DMA the
// firmware may still reach must not be freed on the spot, and only a
// DETACHED teardown may take it back. Pinned for both the queue's FIRST
// and SECOND CREATE_EQ (armed after attach through fail_opcode=0x301 and
// its attempt index): no early release, the object never goes live, the
// ring stays exactly one retained buffer, and the detached destroy must
// reclaim it completely before stop can call the ledger clean.
void ethernet_eq_timeout_pressure() {
    reset();
    Hca hca;
    hca.user_queues_requested = true;
    assert(hca.attach_and_start(nullptr, nullptr));
    assert(hca.configure_ethernet_mtu(9000));
    const unsigned bufs = sim.buffers;
    { // The queue's own first CREATE_EQ times out: nothing else is built.
        std::unique_ptr<Hca::EthernetQueues> qs = std::make_unique<Hca::EthernetQueues>();
        Hca::EthernetQueues &q = *qs; // heap: 32-entry lanes
        sim.fail_opcode = 0x301;
        sim.fail_opcode_attempts = 0;
        sim.fail_nth = 1;
        sim.timeout = true;
        assert(!hca.ethernet_create(q, 2, 3, true, true, false, {}, false, false, false, 2, 2));
        assert(sim.fail_opcode_attempts == 1); // exactly that command
        assert(!q.eq_live[0] && !q.eq_live[1] && !q.live && q.owned);
        assert(sim.buffers == bufs + 1); // retained, NOT freed
        sim.fail_opcode = 0;
        sim.fail_nth = 0;
        sim.timeout = false;
        sim.removed = true;              // device gone: the only
        assert(hca.ethernet_destroy(q)); // legal reclaim point
        assert(sim.buffers == bufs);     // detached frees fully
        assert(hca.stop() && !sim.buffers);
    }
    { // The queue's SECOND CREATE_EQ times out: the first stays live.
        reset();
        Hca h2;
        h2.user_queues_requested = true;
        assert(h2.attach_and_start(nullptr, nullptr));
        assert(h2.configure_ethernet_mtu(9000));
        const unsigned b2 = sim.buffers;
        std::unique_ptr<Hca::EthernetQueues> qs = std::make_unique<Hca::EthernetQueues>();
        Hca::EthernetQueues &q = *qs; // heap: 32-entry lanes
        sim.fail_opcode = 0x301;
        sim.fail_opcode_attempts = 0;
        sim.fail_nth = 2;
        sim.timeout = true;
        assert(!h2.ethernet_create(q, 2, 3, true, true, false, {}, false, false, false, 2, 2));
        assert(sim.fail_opcode_attempts == 2); // EQ0 served, EQ1 timed
        assert(q.eq_live[0] && !q.eq_live[1] && !q.live && q.owned);
        assert(sim.buffers == b2 + 2); // EQ0 live, EQ1 retained
        sim.fail_opcode = 0;
        sim.fail_nth = 0;
        sim.timeout = false;
        sim.removed = true;
        assert(h2.ethernet_destroy(q));
        assert(sim.buffers == b2); // BOTH rings accounted
        assert(h2.stop() && !sim.buffers);
    }
    puts("PASS event-queue timeout pressure: a timed-out queue CREATE_EQ - "
         "first or second - retains its DMA with no early release, keeps "
         "the queue owned and not live, and the detached destroy accounts "
         "for the retained ring before stop zeroes the ledger "
         "(fake transport)");
}

// Aggregate delivery. A completion reporting three merged segments is
// reconstructed before it is staged: the frame on the ring carries the
// rewritten length, TTL, ACK, window and PSH with its segment count, and the
// queue's merge counters move. A 12 KiB aggregate is admitted even though
// the MTU caps ordinary frames at 9014, and a reconstruction refusal (a
// tunnelled or timestamped aggregate) is counted as rejected and malformed
// with the ring left untouched.
void ethernet_lro_delivery() {
    // Aggregation must be negotiated at creation with a complete five-tuple
    // selector: the poll guard rejects a merged completion on a pair that
    // never asked for it, and one whose full 32-bit length cannot fit a
    // posted buffer, both before any reconstruction; and the experimental
    // reconstruction demands that the frame's own five-tuple matches the
    // selector it was configured with.
    reset();
    Hca hca;
    sim.eth_lro_cap = true;
    sim.eth_lro_min_mss = 536;
    sim.eth_lro_timers[0] = 300;
    const cx5::EthernetLroFlow flow{0x0a000001, 0x14000002, 30000, 44321};
    assert(hca.attach_and_start(nullptr, nullptr));
    assert(hca.configure_ethernet_mtu(9000));
    Hca::EthernetQueues queues;
    Hca::EthernetSteering steering;
    assert(hca.ethernet_create(queues, 2, 3, true, false, true, flow, true) && queues.lro);
    assert(hca.ethernet_steer(steering, queues, cx5::EthernetSteeringScope::ipv4));
    assert(hca.ethernet_ip_start(queues, 9000));
    uint8_t wire[cx5::ethernet_rx_frame_limit];
    // One header pair from segment one plus the concatenated payload, with
    // the stale merge values a completion would hand over.
    auto build_aggregate = [&](const uint8_t *mac, uint16_t payload, bool timestamp) {
        const uint16_t ihl = uint16_t(timestamp ? 24 : 20), tcphl = uint16_t(timestamp ? 24 : 20);
        const uint16_t len = uint16_t(14 + ihl + tcphl + payload);
        memset(wire, 0, len);
        memcpy(wire, mac, 6);
        wire[12] = 0x08;
        uint8_t *ip = wire + 14;
        ip[0] = uint8_t(0x40 | (ihl / 4));
        ip[2] = 0x99;
        ip[3] = 0x99;
        ip[8] = 64;
        ip[9] = 6;
        ip[10] = 0xaa;
        ip[11] = 0xbb;
        ip[12] = 20;
        ip[15] = 2;
        ip[16] = 10;
        ip[19] = 1; // the peer sends to us
        uint8_t *tcp = ip + ihl;
        tcp[0] = 0xAD;
        tcp[1] = 0x21; // the peer's port
        tcp[2] = 0x75;
        tcp[3] = 0x30; // and ours
        tcp[12] = uint8_t((tcphl / 4) << 4);
        tcp[13] = 0x10; // data offset, ACK
        tcp[16] = 0x55;
        tcp[17] = 0x17; // segment one's sum
        if (timestamp) {
            tcp[20] = 8;
            tcp[21] = 4;
        } // relaxed in this build
        for (uint16_t i = 0; i < payload; ++i)
            tcp[tcphl + i] = uint8_t(i + 1);
        return len;
    };
    auto inject_lro = [&](Hca &h, Hca::EthernetQueues &q, uint16_t stored, uint32_t reported, bool tunnelled) {
        const uint32_t slot = q.rx[0].harvest % 32;
        memcpy(q.rx[0].pool.cpu + uint64_t(slot) * 65536, wire, stored);
        ethernet_completion(q.rx[0].cq, q.rx[0].consumer, reported, uint16_t(q.rx[0].harvest), 2);
        auto *entry = q.rx[0].cq.buffer.cpu + (q.rx[0].consumer & 31) * 64;
        entry[32] = 3;   // three merged segments
        entry[4] = 0x40; // last segment PSH
        entry[5] = 9;    // minimum TTL
        entry[6] = 0x12;
        entry[7] = 0x34; // window
        entry[8] = 0x01;
        entry[9] = 0x23;
        entry[10] = 0x45;
        entry[11] = 0x67; // ACK
        entry[28] = 0x06;
        entry[29] = 0x48; // L3+L4 ok, IPv4, TCP ACK with data
        if (tunnelled) entry[0] = 0x01;
        return h.ethernet_ip_rx_poll(q);
    };
    uint8_t got[cx5::ethernet_rx_frame_limit];
    uint16_t bytes = 0;
    uint8_t segments = 0;
    cx5::EthernetRxChecksum claim = cx5::EthernetRxChecksum::none;
    // A reconstructed two-segment aggregate arrives labelled, rewritten and
    // claimed; the counters report one aggregate of three segments.
    const uint16_t len = build_aggregate(hca.mac, 2920, false);
    assert(inject_lro(hca, queues, len, len, false));
    assert(queues.rx[0].accepted == 1 && queues.rx[0].queued == 1 && queues.rx[0].lro_aggregates == 1 &&
           queues.rx[0].lro_segments == 3 && queues.rx[0].lro_bytes == len && queues.rx[0].malformed == 0);
    assert(hca.ethernet_ip_rx_take(queues, got, sizeof got, bytes, &claim, &segments));
    assert(bytes == len && segments == 3 && claim == cx5::EthernetRxChecksum::ipv4);
    const uint8_t *ip = got + 14;
    assert(((ip[2] << 8) | ip[3]) == len - 14); // aggregate length
    assert(ip[8] == 9);                         // min_ttl applied
    unsigned acc = 0;
    for (unsigned i = 0; i < 20; i += 2)
        acc += unsigned((ip[i] << 8) | ip[i + 1]);
    while (acc >> 16)
        acc = (acc & 0xffff) + (acc >> 16);
    assert(acc == 0xffff); // header checksum
    const uint8_t *tcp = ip + 20;
    assert(tcp[8] == 0x01 && tcp[9] == 0x23 && tcp[10] == 0x45 && tcp[11] == 0x67);
    assert(tcp[14] == 0x12 && tcp[15] == 0x34); // window
    assert((tcp[13] & 0x18) == 0x18);           // ACK and PSH
    assert(got[len - 1] == uint8_t(2920));      // payload intact
    // Past the MTU, up to the posted buffer: still delivered.
    const uint16_t big = build_aggregate(hca.mac, 12000, false);
    assert(big == 12054 && big > 9014);
    assert(inject_lro(hca, queues, big, big, false));
    assert(queues.rx[0].accepted == 2 && queues.rx[0].lro_aggregates == 2 && queues.rx[0].lro_segments == 6 &&
           queues.rx[0].lro_bytes == len + big);
    assert(hca.ethernet_ip_rx_take(queues, got, sizeof got, bytes, &claim, &segments));
    assert(bytes == big && segments == 3 && got[big - 1] == uint8_t(12000));
    // This build accepts a timestamped aggregate for the selected flow and
    // keeps the option bytes; everything else about the header is rebuilt.
    const uint16_t ts = build_aggregate(hca.mac, 2920, true);
    assert(inject_lro(hca, queues, ts, ts, false));
    assert(queues.rx[0].accepted == 3 && queues.rx[0].lro_aggregates == 3 && queues.rx[0].lro_rejected == 0 &&
           queues.rx[0].malformed == 0);
    assert(hca.ethernet_ip_rx_take(queues, got, sizeof got, bytes, &claim, &segments));
    assert(bytes == ts && segments == 3);
    assert(got[14 + 24 + 20] == 8 && got[14 + 24 + 21] == 4);       // option survived
    assert(got[14 + 24 + 8] == 0x01 && got[14 + 24 + 11] == 0x67);  // ACK rebuilt
    assert(got[14 + 24 + 14] == 0x12 && got[14 + 24 + 15] == 0x34); // window rebuilt
    // Refused reconstructions consume the completion but stage nothing: a
    // foreign source address (the exact tuple is the proof) and a tunnelled
    // frame.
    build_aggregate(hca.mac, 2920, false);
    wire[14 + 12] = 11; // not 10.0.0.1
    assert(inject_lro(hca, queues, len, len, false));
    assert(queues.rx[0].accepted == 3 && queues.rx[0].lro_rejected == 1 && queues.rx[0].malformed == 1);
    assert(inject_lro(hca, queues, len, len, true)); // tunnelled
    assert(queues.rx[0].accepted == 3 && queues.rx[0].lro_rejected == 2 && queues.rx[0].malformed == 2);
    // The length guard precedes reconstruction and reads the full 32-bit
    // completion count: one byte past a posted buffer is rejected whole,
    // not delivered truncated.
    const uint16_t full = build_aggregate(hca.mac, 65481, false);
    assert(full == uint16_t(cx5::ethernet_rx_frame_limit));
    assert(inject_lro(hca, queues, full, uint32_t(cx5::ethernet_rx_frame_limit) + 1, false));
    assert(queues.rx[0].accepted == 3 && queues.rx[0].lro_rejected == 3 && queues.rx[0].malformed == 3 &&
           queues.rx_ring.count() == 0);
    assert(!hca.ethernet_ip_rx_take(queues, got, sizeof got, bytes));
    assert(hca.ethernet_ip_stop(queues));
    assert(hca.ethernet_unsteer(steering));
    assert(hca.ethernet_destroy(queues) && hca.stop());
    // The same completion on a pair created without aggregation is refused
    // by the guard itself — the caps are present, the request was not.
    reset();
    sim.eth_lro_cap = true;
    sim.eth_lro_min_mss = 536;
    sim.eth_lro_timers[0] = 300;
    Hca plain;
    assert(plain.attach_and_start(nullptr, nullptr));
    assert(plain.configure_ethernet_mtu(9000));
    Hca::EthernetQueues bare;
    Hca::EthernetSteering steer;
    assert(plain.ethernet_create(bare, 2, 3, true, false, false) && !bare.lro);
    assert(plain.ethernet_steer(steer, bare, cx5::EthernetSteeringScope::ipv4));
    assert(plain.ethernet_ip_start(bare, 9000));
    const uint16_t off = build_aggregate(plain.mac, 2920, false);
    assert(inject_lro(plain, bare, off, off, false));
    assert(bare.rx[0].accepted == 0 && bare.rx[0].lro_aggregates == 0 && bare.rx[0].lro_segments == 0 &&
           bare.rx[0].lro_rejected == 1 && bare.rx[0].malformed == 1 && bare.rx_ring.count() == 0);
    uint16_t spare = 0;
    assert(!plain.ethernet_ip_rx_take(bare, got, sizeof got, spare));
    assert(plain.ethernet_ip_stop(bare));
    assert(plain.ethernet_unsteer(steer));
    assert(plain.ethernet_destroy(bare) && plain.stop());
    puts("PASS Ethernet LRO delivery: reconstruct at poll only for a negotiated "
         "complete tuple, labelled ring entry, buffer-sized ceiling on the "
         "full 32-bit count, timestamps accepted and preserved for the flow, "
         "foreign tuples refused, counters exact, nothing staged on refusal");
}

// General IPv4-TCP LRO end to end across the real 16-bit CQE WQE counter.
// Both RSS queues run a live ip lifecycle and each walks 3 x 65,536 + 16
// completions, so the stamped uint16_t counter wraps 0xffff->0 three times
// per queue and 16 further completions flow at counter 0x0000..0x000F after
// the third rollover. The 32-entry CQ phase and 32-buffer slot reuse wrap at
// their own unrelated periods; the queues advance at unequal batch sizes so
// their slot, phase and counter states are independent. Only 16 WQEs are
// posted per RQ (ethernet_rx_credits), so every batch is <=16 and every
// injected CQE is asserted against the driver's own producer window. Real
// two-segment aggregates carry PSH immediately before and after every wrap
// on both queues, negative-PSH aggregates sit mid-cycle, and one jumbo per
// queue (7 segments, each within the 9,000-byte MTU) lands near capacity.
void ethernet_lro_general_wrap() {
    reset();
    sim.eth_lro_cap = true;
    sim.eth_lro_min_mss = 536;
    sim.eth_lro_timers[0] = 300;
    Hca hca;
    assert(hca.attach_and_start(nullptr, nullptr));
    assert(hca.configure_ethernet_mtu(9000));
    Hca::EthernetQueues q;
    Hca::EthernetSteering st;
    assert(hca.ethernet_create(q, 2, 3, true, false, true, cx5::EthernetLroFlow{}, true, true));
    assert(q.lro && q.lro_general && !q.tir_merge.live);
    assert(hca.ethernet_steer(st, q, cx5::EthernetSteeringScope::ipv4));
    assert(hca.ethernet_ip_start(q, 9000));

    const uint8_t peer[6] = {0x02, 0, 0, 0, 0, 2};
    constexpr uint32_t total = 3u * 65536u + 16u; // three wraps plus 0x0000..F
    constexpr unsigned credits = 16;              // ethernet_rx_credits
    uint8_t wire[65536];
    uint8_t got[cx5::ethernet_rx_frame_limit];

    struct Agg {
        uint32_t payload;
        uint8_t segs;
        bool psh;
    };
    struct Item {
        uint32_t abs;
        uint32_t payload;
        uint8_t segs;
        bool psh;
    };
    // Aggregate schedule, keyed by absolute completion index per queue.
    // Before/after each wrap (65,536-period) on both queues, PSH set.
    const Item q0_items[] = {
        {65536u - 4u, 1460, 2, true},  {65536u + 2u, 1460, 2, true},
        {131072u - 4u, 1460, 2, true}, {131072u + 2u, 1460, 2, true},
        {196608u - 4u, 1460, 2, true}, {196608u + 2u, 1460, 2, true},
        {32768u, 1460, 2, false},      {163840u, 1460, 2, false},
        {98304u, 62468u, 7, true}, // 7 x 8,924: 8,964 <= 9,000 MTU
    };
    const Item q1_items[] = {
        {65536u - 3u, 1460, 2, true},  {65536u + 3u, 1460, 2, true},
        {131072u - 3u, 1460, 2, true}, {131072u + 3u, 1460, 2, true},
        {196608u - 3u, 1460, 2, true}, {196608u + 3u, 1460, 2, true},
        {32775u, 1460, 2, false},      {98311u, 1460, 2, false},
        {163847u, 59150u, 7, true}, // 7 x 8,450: within the MTU
    };
    auto schedule = [&](unsigned queue, uint32_t abs) -> Agg {
        const Item *items = queue ? q1_items : q0_items;
        const size_t n = sizeof(q0_items) / sizeof(Item); // both rows hold 9 items
        static_assert(sizeof(q0_items) == sizeof(q1_items), "equal schedules");
        for (size_t i = 0; i < n; ++i)
            if (items[i].abs == abs) return Agg{items[i].payload, items[i].segs, items[i].psh};
        return Agg{0, 0, false};
    };
    auto fill_pattern = [&](uint8_t *p, uint32_t n) {
        for (uint32_t i = 0; i < n; ++i)
            p[i] = uint8_t(i * 31u + 7u);
    };
    auto build_aggregate = [&](uint32_t abs, const Agg &a, uint32_t &len) {
        memset(wire, 0, 54 + a.payload);
        memcpy(wire, hca.mac, 6);
        wire[12] = 0x08;
        uint8_t *ip = wire + 14;
        ip[0] = 0x45;
        ip[8] = 64;
        ip[9] = 6;
        ip[12] = 20;
        ip[15] = 2;
        ip[16] = 10;
        ip[19] = 1; // the peer sends to us
        uint8_t *tcp = ip + 20;
        tcp[0] = 0xAD;
        tcp[1] = 0x21;
        tcp[2] = 0x75;
        tcp[3] = 0x30;
        tcp[4] = uint8_t(abs >> 24);
        tcp[5] = uint8_t(abs >> 16); // first seq: wire
        tcp[6] = uint8_t(abs >> 8);
        tcp[7] = uint8_t(abs);
        tcp[12] = 0x50;
        tcp[13] = 0x10;
        fill_pattern(tcp + 20, a.payload);
        len = 54 + a.payload;
    };
    auto stage = [&](unsigned queue, uint32_t index, const Agg &a, uint32_t stored, uint32_t reported) {
        auto &rx = q.rx[queue];
        // The injected completion must fall inside the driver's posted WQE
        // window: consumer + [0, credits). This keeps the fake legal against
        // the 16 credits the driver actually posts and replenishes.
        assert(index >= rx.consumer && index - rx.consumer < credits && rx.producer - rx.consumer == credits &&
               index < rx.producer);
        memcpy(rx.pool.cpu + uint64_t(index % 32) * 65536, wire, stored);
        ethernet_completion(rx.cq, index, reported, uint16_t(index), 2);
        if (!a.segs) return;
        auto *entry = rx.cq.buffer.cpu + (index & 31) * 64;
        entry[32] = a.segs;
        entry[4] = a.psh ? 0x40 : 0x00; // last-segment PSH
        entry[5] = 9;                   // minimum TTL
        entry[6] = 0x12;
        entry[7] = 0x34;
        entry[8] = uint8_t(index >> 24);
        entry[9] = uint8_t(index >> 16);
        entry[10] = uint8_t(index >> 8);
        entry[11] = uint8_t(index); // ACK=wire
        entry[28] = 0x06;
        entry[29] = 0x48; // L3+L4 ok, IPv4 TCP data
    };

    auto fold = [&](unsigned acc) {
        while (acc >> 16)
            acc = (acc & 0xffff) + (acc >> 16);
        return acc & 0xffff;
    };
    auto verify_aggregate = [&](const uint8_t *f, uint32_t len, const Agg &a, uint32_t index) {
        const uint8_t *ip = f + 14;
        unsigned s = 0;
        for (unsigned i = 0; i < 20; i += 2)
            s += (ip[i] << 8) | ip[i + 1];
        assert(fold(s) == 0xffff);                          // v4 header verifies
        assert(ip[8] == 9);                                 // min TTL applied
        assert(uint32_t((ip[2] << 8) | ip[3]) == len - 14); // aggregate total length
        const uint8_t *tcp = ip + 20;
        assert(tcp[4] == uint8_t(index >> 24) && tcp[5] == uint8_t(index >> 16) && tcp[6] == uint8_t(index >> 8) &&
               tcp[7] == uint8_t(index));
        assert((tcp[13] & 0x10) && ((tcp[13] & 0x08) == (a.psh ? 0x08 : 0x00)));
        assert(tcp[14] == 0x12 && tcp[15] == 0x34);                                // window rebuilt
        assert(tcp[8] == uint8_t(index >> 24) && tcp[9] == uint8_t(index >> 16) && // ACK
               tcp[10] == uint8_t(index >> 8) && tcp[11] == uint8_t(index));
        const uint32_t tcp_len = len - 34;
        s = (ip[12] << 8 | ip[13]) + (ip[14] << 8 | ip[15]) + (ip[16] << 8 | ip[17]) + (ip[18] << 8 | ip[19]) + 6 +
            tcp_len;                              // pseudo-header
        for (uint32_t i = 0; i < tcp_len; i += 2) // TCP checksum verifies
            s += (tcp[i] << 8) | (i + 1 < tcp_len ? tcp[i + 1] : 0);
        assert(fold(s) == 0xffff);
        for (uint32_t i = 0; i < a.payload; ++i) // whole payload intact
            assert(tcp[20 + i] == uint8_t(i * 31u + 7u));
    };

    struct Expect {
        unsigned queue;
        uint32_t wire;
        uint32_t len;
        Agg agg;
    };
    Expect expect[64];
    uint32_t c[2] = {0, 0};
    const unsigned batch[2] = {12, 16}; // unequal, both <= credits
    unsigned nexp = 0;
    uint32_t agg_count[2] = {0, 0}, agg_segs[2] = {0, 0}, agg_bytes[2] = {0, 0};
    uint32_t bytes_total[2] = {0, 0};
    while (c[0] < total || c[1] < total) {
        for (unsigned queue = 0; queue < 2; ++queue) {
            assert(q.rx[queue].consumer == c[queue]); // fully drained already
            for (unsigned k = 0; k < batch[queue] && c[queue] < total; ++k) {
                const uint32_t index = c[queue]++;
                const Agg a = schedule(queue, index);
                uint32_t stored = 0, reported = 0;
                if (a.segs) {
                    build_aggregate(index, a, stored);
                    reported = stored;
                    ++agg_count[queue];
                    agg_segs[queue] += a.segs;
                    agg_bytes[queue] += reported;
                } else {
                    build_ip_frame(wire, 60, hca.mac, peer, cx5::ethernet_ipv4_ethertype);
                    wire[54] = uint8_t(0x30 + queue); // queue identity tag
                    wire[55] = uint8_t(index);
                    wire[56] = uint8_t(index >> 8);
                    wire[57] = uint8_t(index >> 16);
                    wire[58] = uint8_t(index >> 24);
                    stored = reported = 60;
                }
                stage(queue, index, a, stored, reported);
                bytes_total[queue] += reported;
                expect[nexp++] = {queue, index, reported, a};
            }
        }
        assert(hca.ethernet_ip_rx_poll(q));
        assert(!q.rx[0].fault && !q.rx[1].fault);
        assert(q.rx[0].sequence_errors == 0 && q.rx[1].sequence_errors == 0 && q.rx[0].malformed == 0 &&
               q.rx[1].malformed == 0 && q.rx[0].lro_rejected == 0 && q.rx[1].lro_rejected == 0);
        uint16_t bytes = 0;
        uint8_t segments = 0;
        cx5::EthernetRxChecksum claim = cx5::EthernetRxChecksum::none;
        for (unsigned i = 0; i < nexp; ++i) {
            const Expect &e = expect[i];
            assert(hca.ethernet_ip_rx_take(q, got, sizeof got, bytes, &claim, &segments));
            assert(bytes == uint16_t(e.len) && segments == e.agg.segs);
            if (e.agg.segs) {
                assert(claim == cx5::EthernetRxChecksum::ipv4);
                verify_aggregate(got, e.len, e.agg, e.wire);
            } else {
                assert(claim == cx5::EthernetRxChecksum::none);
                assert(got[54] == uint8_t(0x30 + e.queue) && // queue
                       (uint32_t(got[55]) | uint32_t(got[56]) << 8 | uint32_t(got[57]) << 16 |
                        uint32_t(got[58]) << 24) == e.wire);
            }
        }
        assert(!hca.ethernet_ip_rx_take(q, got, sizeof got, bytes)); // drained
        nexp = 0;
    }
    // Counters: every completion consumed and delivered on its own queue,
    // with the aggregate books summing exactly. No faults across three
    // 16-bit rollovers per queue and the 16 completions that follow the last.
    for (unsigned queue = 0; queue < 2; ++queue) {
        auto &rx = q.rx[queue];
        assert(rx.completions == total && rx.accepted == total && rx.queued == total);
        assert(rx.dropped == 0 && rx.malformed == 0 && !rx.fault && rx.sequence_errors == 0 && rx.lro_rejected == 0);
        assert(rx.bytes == bytes_total[queue]);
        assert(rx.lro_aggregates == agg_count[queue] && rx.lro_segments == agg_segs[queue] &&
               rx.lro_bytes == agg_bytes[queue]);
        assert(rx.csum_ipv4 == agg_count[queue] && rx.csum_ipv6 == 0);
    }
    // The last merge on each queue is the after-third-wrap marker: its PSH,
    // two segments and first-sequence bookkeeping survived the rollover.
    assert(q.rx[0].lro_last_bytes == uint16_t(1460 + 54) && q.rx[0].lro_last_segments == 2 &&
           q.rx[0].lro_last_psh == 1);
    assert(q.rx[0].lro_last_seq == 196608u + 2u); // marker after wrap 3
    assert(q.rx[1].lro_last_seq == 196608u + 3u);

    // Release sanity: stop discards an empty ring (no phantom drops) and the
    // books stay readable; the ip generation is one-shot per created queue
    // pair, so a second start is refused rather than silently resetting
    // counters over stale completions, and polling after stop is inert.
    assert(hca.ethernet_ip_stop(q));
    assert(q.rx[0].dropped == 0 && q.rx[1].dropped == 0 && q.rx[0].accepted == total && q.rx[1].accepted == total);
    assert(!hca.ethernet_ip_start(q, 9000)); // same generation refused
    assert(!q.rx_live);
    assert(!hca.ethernet_ip_rx_poll(q));

    assert(hca.ethernet_unsteer(st));
    assert(hca.ethernet_ip_stop(q)); // idempotent after stop
    assert(hca.ethernet_destroy(q) && hca.stop());
    puts("PASS Ethernet LRO general wrap: two live RSS queues each walked "
         "196,624 completions (3 x 65,536 + 16) through three 16-bit counter "
         "rollovers inside the 16-credit posted window, PSH markers before "
         "and after every wrap on both queues with negative-PSH aggregates, "
         "7-segment jumbos within the MTU delivered with independently "
         "recomputed v4/TCP checksums and full payload integrity, counters "
         "exact, second start refused");
}

// RX worker shards on the counts layout. Worker-count refusals (explicit
// zero, over the maximum, above the RQ count, and without an RQT) all
// unwind to the object/buffer baseline; serial and shard APIs refuse each
// other's generations in both directions. Worker w owns RQs i%w into its
// own ring: every successful take names the delivering RQ and every
// refusal leaves the preloaded origin untouched, frames stay FIFO per RQ,
// a full ring consumes nothing until a take returns space, the *consumed
// delta is true across the 32-bit completions wrap, stop charges discards
// to the delivering RQ of each shard ring, and one instance recreates at
// a new worker count (fake transport).
__attribute__((noinline)) void ethernet_rx_workers_shards() {
    reset();
    Hca hca;
    assert(hca.attach_and_start(nullptr, nullptr));
    sim.eth_log_max_rqt_size = 2;           // four-entry RQTs fit
    const size_t objs = sim.objects.size(); // attach's own objects
    const unsigned bufs = sim.buffers;      // attach's own mappings
    uint8_t frame[cx5::ethernet_frame_limit]{};
    const uint8_t peer[6] = {0x02, 0, 0, 0, 0, 0x77};
    build_ip_frame(frame, 60, hca.mac, peer, cx5::ethernet_ipv4_ethertype);
    // Stager with local credit: several completions per RQ before the next
    // poll, so CQE slots, wqe counters and ownership bits keep advancing
    // while rx.consumer itself only moves inside the poll.
    unsigned pend[8]{};
    auto stage = [&](Hca::EthernetQueues &qq, unsigned qi, uint8_t tag) {
        auto &rx = qq.rx[qi];
        const unsigned n = pend[qi]++;
        assert(pend[qi] <= rx.producer - rx.harvest); // never past a posted WQE
        uint8_t *slot = rx.pool.cpu + uint64_t((rx.harvest + n) % 32) * 65536;
        memcpy(slot, frame, 60);
        slot[11] = tag; // identifies the frame
        const uint32_t con = rx.consumer + n;
        auto *entry = rx.cq.buffer.cpu + (con & 31) * 64;
        memset(entry, 0, 64);
        cx5::write_be32(entry + 0x2C, 60);
        entry[0x3C] = uint8_t((rx.harvest + n) >> 8);
        entry[0x3D] = uint8_t(rx.harvest + n);
        entry[0x3F] = uint8_t((2u << 4) | ((con >> 5) & 1u));
    };
    auto drained = [&] {
        for (unsigned i = 0; i < 8; ++i)
            pend[i] = 0;
    };
    uint8_t out[1024];
    auto take_at = [&](Hca::EthernetQueues &qq, unsigned worker, uint8_t &tag, uint8_t &org) {
        uint16_t bytes = 0;
        org = 0xC5; // preload, ring overwrites
        if (!hca.ethernet_ip_rx_take_shard(qq, worker, out, sizeof out, bytes, nullptr, nullptr, &org)) return false;
        assert(bytes == 60 && org < qq.rx_count && out[12] == 0x08 && out[13] == 0x00);
        tag = out[11];
        return true;
    };
    { // Wrong worker counts refuse outright, zero included and never
        // normalized, and nothing survives the refusal.
        auto qs = std::make_unique<Hca::EthernetQueues>();
        Hca::EthernetQueues &q = *qs;
        assert(
            !hca.ethernet_create(q, 2, 3, true, true, false, {}, false, false, false, 4, 2, 0)); // explicit 0 refused
        assert(!q.owned && q.rx_workers <= 1);
        assert(
            !hca.ethernet_create(q, 2, 3, true, true, false, {}, false, false, false, 4, 2, 17)); // above the maximum
        assert(!q.owned);
        assert(!hca.ethernet_create(q, 2, 3, true, true, false, {}, false, false, false, 32, 2,
                                    17)); // over the maximum even
        assert(!q.owned);                 // inside a 32-RQ layout
        assert(!hca.ethernet_create(q, 2, 3, true, false, false, {}, false, false, false, 2, 1,
                                    3)); // > effective RQ count
        assert(!q.owned);
        assert(
            !hca.ethernet_create(q, 2, 3, true, true, false, {}, false, false, false, 8, 1, 9)); // within the maximum
        assert(!q.owned); // but above the RQ count
        // Hardware with no indirect table at all: on the legacy fallback
        // layout the worker guard precedes any helper ring allocation.
        sim.eth_log_max_rqt_size = 0;
        const bool no_rqt = hca.ethernet_create(q, 2, 3, true, false, false, {}, false, false, false, 0, 0, 2);
        sim.eth_log_max_rqt_size = 2;
        assert(!no_rqt && !q.owned);
        assert(sim.objects.size() == objs && sim.buffers == bufs);
    }

    // ---- two-worker rig: 4 RQs; workers 0 and 1 own {0,2} and {1,3} ----
    auto qs = std::make_unique<Hca::EthernetQueues>();
    Hca::EthernetQueues &q = *qs;
    assert(hca.ethernet_create(q, 2, 3, true, true, false, {}, false, false, false, 4, 2, 2));
    assert(q.rx_count == 4 && q.tx_count == 2 && q.rx_workers == 2 && q.rqt_entries == 4);
    assert(hca.ethernet_ip_start(q, 9000));
    { // API mixups refuse in both directions, and a refused take never
        // touches the preloaded origin.
        stage(q, 1, 0x11);                   // real work waits on RQ1
        assert(!hca.ethernet_ip_rx_poll(q)); // serial poll: refused
        uint16_t bytes = 9;
        uint8_t origin = 0xC7;
        assert(!hca.ethernet_ip_rx_take(q, out, sizeof out, bytes, nullptr, nullptr, &origin));
        assert(bytes == 0 && origin == 0xC7);
        uint32_t c = 7;
        assert(!hca.ethernet_ip_rx_poll_shard(q, 0, 1, &c) && c == 0); // 1: mismatch
        assert(!hca.ethernet_ip_rx_poll_shard(q, 0, 3, &c) && c == 0); // wrong count
        assert(!hca.ethernet_ip_rx_poll_shard(q, 0, 4, &c) && c == 0); // > workers
        assert(!hca.ethernet_ip_rx_poll_shard(q, 2, 2, &c) && c == 0); // worker over range
        assert(!hca.ethernet_ip_rx_poll_shard(q, 0, 0, &c) && c == 0); // workers 0
        assert(!hca.ethernet_ip_rx_take_shard(q, 2, out, sizeof out, bytes, nullptr, nullptr, &origin));
        assert(bytes == 0 && origin == 0xC7);
        assert(hca.ethernet_ip_rx_poll_shard(q, 1, 2, &c) && c == 1); // the owner
        uint8_t tag = 0, org = 0;
        assert(!take_at(q, 0, tag, org));                           // worker 0: nothing
        assert(take_at(q, 1, tag, org) && tag == 0x11 && org == 1); // origin RQ1
        assert(!take_at(q, 1, tag, org));
        drained();
    }
    { // Modulo ownership: one frame per RQ lands on exactly its worker,
        // and the origin names the RQ that delivered it.
        stage(q, 0, 0x90);
        stage(q, 1, 0x91);
        stage(q, 2, 0x92);
        stage(q, 3, 0x93);
        uint32_t c0 = 0, c1 = 0;
        assert(hca.ethernet_ip_rx_poll_shard(q, 0, 2, &c0) && c0 == 2);
        assert(hca.ethernet_ip_rx_poll_shard(q, 1, 2, &c1) && c1 == 2);
        uint8_t a = 0, b = 0, oa = 0, ob = 0, p = 0, porg = 0;
        assert(take_at(q, 0, a, oa) && take_at(q, 0, b, ob));
        assert(((a == 0x90 && oa == 0 && b == 0x92 && ob == 2) ||
                (a == 0x92 && oa == 2 && b == 0x90 && ob == 0))); // {0,2} -> worker 0
        assert(!take_at(q, 0, p, porg) && porg == 0xC5);          // empty: origin kept
        assert(take_at(q, 1, a, oa) && take_at(q, 1, b, ob));
        assert(((a == 0x91 && oa == 1 && b == 0x93 && ob == 3) ||
                (a == 0x93 && oa == 3 && b == 0x91 && ob == 1))); // {1,3} -> worker 1
        assert(!take_at(q, 1, p, porg) && porg == 0xC5);
        drained();
    }
    { // A too-small take reports the truth: false, zero bytes, origin
        // untouched, frame still queued. And the serial API cannot steal it.
        stage(q, 2, 0x96);
        uint32_t c = 0;
        assert(hca.ethernet_ip_rx_poll_shard(q, 0, 2, &c) && c == 1);
        uint16_t bytes = 9;
        uint8_t origin = 0xEE, tag = 0;
        assert(!hca.ethernet_ip_rx_take_shard(q, 0, out, 59, bytes, nullptr, nullptr, &origin));
        assert(bytes == 0 && origin == 0xEE); // preloaded value kept
        assert(!hca.ethernet_ip_rx_take(q, out, sizeof out, bytes, nullptr, nullptr, &origin));
        assert(bytes == 0 && origin == 0xEE); // wrong mode, still kept
        assert(take_at(q, 0, tag, origin) && tag == 0x96 && origin == 2);
        drained();
    }
    { // *consumed is already true on the poll that crosses the 32-bit
        // completions wrap, and the origins survive it with the frames.
        q.rx[0].completions = 0xFFFFFFFFu;
        q.rx[2].completions = 0xFFFFFFFFu;
        stage(q, 0, 0xA0);
        stage(q, 2, 0xC0);
        uint32_t c = 0;
        assert(hca.ethernet_ip_rx_poll_shard(q, 0, 2, &c) && c == 2); // delta across
        assert(q.rx[0].completions == 0 && q.rx[2].completions == 0); // the wrap
        drained();
        stage(q, 0, 0xA1);
        stage(q, 0, 0xA2);
        assert(hca.ethernet_ip_rx_poll_shard(q, 0, 2, &c) && c == 2);
        assert(q.rx[0].completions == 2);
        unsigned next_a = 0xA0, got_c = 0;
        uint8_t tag = 0, org = 0;
        while (take_at(q, 0, tag, org)) {
            if (tag == 0xC0) {
                assert(org == 2);
                ++got_c;
            } else {
                assert(tag == uint8_t(next_a) && org == 0);
                ++next_a;
            }
        }
        assert(next_a == 0xA3 && got_c == 1); // A0,A1,A2 in order
        drained();
    }
    { // Per-RQ FIFO order inside one worker's ring, with matching origins
        // across both of its RQs.
        for (unsigned i = 0; i < 8; ++i) {
            stage(q, 0, uint8_t(0xB0 + i));
            stage(q, 2, uint8_t(0xD0 + i));
        }
        uint32_t c = 0;
        assert(hca.ethernet_ip_rx_poll_shard(q, 0, 2, &c) && c == 16);
        unsigned k0 = 0, k2 = 0;
        uint8_t tag = 0, org = 0;
        while (take_at(q, 0, tag, org)) {
            if (tag >= 0xB0 && tag < 0xC0) {
                assert(tag == uint8_t(0xB0 + k0) && org == 0);
                ++k0;
            } else if (tag >= 0xD0 && tag < 0xE0) {
                assert(tag == uint8_t(0xD0 + k2) && org == 2);
                ++k2;
            } else
                assert(!"foreign frame in worker 0 ring");
        }
        assert(k0 == 8 && k2 == 8); // order per RQ
        drained();
    }
    { // Independent backpressure, inside the posted credits: the ordinary
        // geometry posts 16 of its 32 slots, so worker 0's ring fills to 64
        // in two waves of 16 per RQ. The full ring reports work and consumes
        // nothing, and a valid completion staged behind it waits until a
        // take returns space; worker 1 keeps serving throughout.
        const uint32_t d0 = q.rx[0].consumer, d2 = q.rx[2].consumer;
        for (unsigned wave = 0; wave < 2; ++wave) {
            for (unsigned i = 0; i < 16; ++i) {
                stage(q, 0, uint8_t(wave * 16 + i));
                stage(q, 2, uint8_t(0x40 + wave * 16 + i));
            }
            uint32_t c = 0;
            assert(hca.ethernet_ip_rx_poll_shard(q, 0, 2, &c) && c == 32);
            drained();
        }
        assert(q.rx[0].consumer == d0 + 32 && q.rx[2].consumer == d2 + 32);
        stage(q, 0, 0x60); // waits behind the full ring
        uint32_t c = 0;
        assert(hca.ethernet_ip_rx_poll_shard(q, 0, 2, &c) && c == 0); // full: no-op
        assert(q.rx[0].consumer == d0 + 32 && q.rx[2].consumer == d2 + 32);
        stage(q, 1, 0x51);
        stage(q, 3, 0x53);
        stage(q, 1, 0x52);
        assert(hca.ethernet_ip_rx_poll_shard(q, 1, 2, &c) && c == 3); // w1 unaffected
        pend[1] = pend[3] = 0;                                        // worker 1's stage consumed
        unsigned g1 = 0, g2 = 0, g3 = 0;
        uint8_t tag = 0, org = 0;
        while (take_at(q, 1, tag, org)) {
            if (tag == 0x51) {
                assert(org == 1 && !g2);
                ++g1;
            } // RQ1 order
            else if (tag == 0x52) {
                assert(org == 1 && g1);
                ++g2;
            } else {
                assert(tag == 0x53 && org == 3);
                ++g3;
            }
        }
        assert(g1 == 1 && g2 == 1 && g3 == 1);
        assert(!take_at(q, 1, tag, org));
        unsigned k0 = 0, k2 = 0;
        while (k0 + k2 < 2 && take_at(q, 0, tag, org)) { // open two slots of space
            if (tag < 0x40) {
                assert(tag == uint8_t(k0) && org == 0);
                ++k0;
            } else {
                assert(tag == uint8_t(0x40 + k2) && org == 2);
                ++k2;
            }
        }
        assert(hca.ethernet_ip_rx_poll_shard(q, 0, 2, &c) && c == 1); // space: now
        drained();                                                    // consumed
        unsigned total = k0 + k2;
        while (take_at(q, 0, tag, org)) {
            if (org == 0) {
                if (tag == 0x60)
                    assert(k0 == 32); // the delayed frame lands
                else
                    assert(tag == uint8_t(k0)); // last among origin 0
                ++k0;
            } else {
                assert(tag == uint8_t(0x40 + k2) && org == 2);
                ++k2;
            }
            ++total;
        }
        assert(k0 == 33 && k2 == 32 && total == 65);                   // every tag, every origin: the
                                                                       // full 64 plus the delayed one
        assert(!hca.ethernet_ip_rx_poll_shard(q, 0, 2, &c) && c == 0); // nothing left
        stage(q, 0, 0x61);
        assert(hca.ethernet_ip_rx_poll_shard(q, 0, 2, &c) && c == 1); // service back
        assert(take_at(q, 0, tag, org) && tag == 0x61 && org == 0);
        drained();
    }
    { // Stop discards charge the right RQs across both shard rings, and
        // the closed engine refuses every take form.
        const uint32_t p0 = q.rx[0].dropped, p1 = q.rx[1].dropped, p2 = q.rx[2].dropped, p3 = q.rx[3].dropped;
        stage(q, 0, 0x71);
        stage(q, 2, 0x72);
        stage(q, 1, 0x73);
        uint32_t c = 0;
        assert(hca.ethernet_ip_rx_poll_shard(q, 0, 2, &c) && c == 2);
        assert(hca.ethernet_ip_rx_poll_shard(q, 1, 2, &c) && c == 1);
        assert(hca.ethernet_ip_stop(q));
        assert(q.rx[0].dropped == p0 + 1 && q.rx[2].dropped == p2 + 1 && q.rx[1].dropped == p1 + 1 &&
               q.rx[3].dropped == p3);
        assert(!hca.ethernet_ip_rx_poll_shard(q, 0, 2, &c) && c == 0); // engine off
        uint16_t bytes = 9;
        uint8_t origin = 0xEE;
        assert(!hca.ethernet_ip_rx_take_shard(q, 0, out, sizeof out, bytes, nullptr, nullptr, &origin));
        assert(bytes == 0 && origin == 0xEE);
        assert(hca.ethernet_ip_stop(q)); // idempotent
        drained();
    }
    { // Reuse: stop closes the generation (ip_start is once per create),
        // so a fresh create on the SAME instance restarts both shards clean.
        assert(hca.ethernet_destroy(q));
        assert(hca.ethernet_create(q, 2, 3, true, true, false, {}, false, false, false, 4, 2, 2));
        assert(hca.ethernet_ip_start(q, 9000));
        uint32_t idle = 0;
        assert(!hca.ethernet_ip_rx_poll_shard(q, 0, 2, &idle) && idle == 0);
        assert(!hca.ethernet_ip_rx_poll_shard(q, 1, 2, &idle) && idle == 0);
        stage(q, 3, 0x83);
        assert(hca.ethernet_ip_rx_poll_shard(q, 1, 2)); // default args
        uint8_t tag = 0, org = 0;
        assert(take_at(q, 1, tag, org) && tag == 0x83 && org == 3);
        assert(!take_at(q, 0, tag, org) && org == 0xC5); // worker 0 empty, kept
        assert(hca.ethernet_ip_stop(q));
        drained();
    }
    assert(hca.ethernet_destroy(q));
    assert(!q.owned && !q.live && q.rx_workers == 0); // rings freed at destroy
    assert(sim.objects.size() == objs && sim.buffers == bufs);

    // ---- single-worker rig: shard APIs refuse; serial APIs serve ----
    auto qs1 = std::make_unique<Hca::EthernetQueues>();
    Hca::EthernetQueues &w = *qs1;
    assert(hca.ethernet_create(w, 2, 3, true, true, false, {}, false, false, false, 4, 2));
    assert(w.rx_workers == 1); // the default
    assert(hca.ethernet_ip_start(w, 9000));
    stage(w, 2, 0x22);
    uint32_t c = 7;
    assert(!hca.ethernet_ip_rx_poll_shard(w, 0, 1, &c) && c == 0); // 1-worker shard
    assert(!hca.ethernet_ip_rx_poll_shard(w, 0, 2, &c) && c == 0); // workers>live
    uint16_t bytes = 9;
    uint8_t origin = 0xCB;
    assert(!hca.ethernet_ip_rx_take_shard(w, 0, out, sizeof out, bytes, nullptr, nullptr, &origin));
    assert(bytes == 0 && origin == 0xCB); // shard API: wrong mode
    assert(hca.ethernet_ip_rx_poll(w));   // serial serves all RQs
    uint16_t wb = 0;
    origin = 0xC5;
    assert(hca.ethernet_ip_rx_take(w, out, sizeof out, wb, nullptr, nullptr, &origin));
    assert(wb == 60 && out[11] == 0x22 && origin == 2); // serial origin: RQ2
    origin = 0xEE;
    assert(!hca.ethernet_ip_rx_take(w, out, sizeof out, wb, nullptr, nullptr, &origin) && wb == 0 &&
           origin == 0xEE); // empty: origin kept
    drained();
    assert(hca.ethernet_ip_stop(w) && hca.ethernet_destroy(w));
    assert(sim.objects.size() == objs && sim.buffers == bufs);

    // ---- recreate the SAME destroyed instance at three workers ----
    assert(hca.ethernet_create(q, 2, 3, true, true, false, {}, false, false, false, 4, 2, 3));
    assert(q.rx_workers == 3);
    assert(hca.ethernet_ip_start(q, 9000));
    { // i%3: worker 0 owns {0,3}; the others own one RQ each.
        stage(q, 0, 0xE1);
        uint32_t c = 0;
        assert(hca.ethernet_ip_rx_poll_shard(q, 0, 3, &c) && c == 1); // RQ0 -> worker 0
        uint8_t tag = 0, org = 0;
        assert(take_at(q, 0, tag, org) && tag == 0xE1 && org == 0);
        stage(q, 3, 0xE3);
        assert(hca.ethernet_ip_rx_poll_shard(q, 0, 3, &c) && c == 1); // RQ3 -> worker 0
        assert(take_at(q, 0, tag, org) && tag == 0xE3 && org == 3);
        assert(!hca.ethernet_ip_rx_poll_shard(q, 1, 3, &c) && c == 0); // worker 1 idle
        assert(!hca.ethernet_ip_rx_poll_shard(q, 3, 3, &c) && c == 0); // worker over range
        assert(!hca.ethernet_ip_rx_poll_shard(q, 0, 2, &c) && c == 0); // stale count
        assert(!hca.ethernet_ip_rx_poll(q));                           // 3 != 1
        drained();
    }
    assert(hca.ethernet_ip_stop(q) && hca.ethernet_destroy(q));
    assert(!q.owned && q.rx_workers == 0);
    assert(hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS RX worker shards: worker-count refusals unwind to baseline, "
         "serial and shard APIs refuse each other's generations both ways, "
         "every take names its origin queue and every refusal keeps the "
         "preloaded one, full rings consume nothing until space returns, "
         "the consumed delta is true across the 32-bit wrap, stop charges "
         "discards to the delivering RQ, and one instance recreates at new "
         "worker counts (fake transport)");
}

// At both maxima, 16 workers own 32 receive queues two each. Worker 4 owns
// {4,20} and worker 15 owns {15,31}; polls consume only their own shards
// and takes return only their own origins, so helper rings stay isolated.
// A refused create command with the whole layout in flight must unwind
// every allocated helper ring and queue footprint to baseline. The same
// instance then shrinks 16 -> 5 -> 1: five workers over eight RQs is a
// valid request now, and one worker still serves serially. (fake transport)
__attribute__((noinline)) void ethernet_rx_workers_wide() {
    reset();
    Hca hca;
    assert(hca.attach_and_start(nullptr, nullptr));
    sim.eth_log_max_rqt_size = 5;           // 32-entry RQTs fit
    sim.eth_log_max_rq = 5;                 // 32 receive queues
    const size_t objs = sim.objects.size(); // attach's own objects
    const unsigned bufs = sim.buffers;      // attach's own mappings
    uint8_t frame[cx5::ethernet_frame_limit]{};
    const uint8_t peer[6] = {0x02, 0, 0, 0, 0, 0x66};
    build_ip_frame(frame, 60, hca.mac, peer, cx5::ethernet_ipv4_ethertype);
    unsigned pend[32]{};
    auto stage = [&](Hca::EthernetQueues &qq, unsigned qi, uint8_t tag) {
        auto &rx = qq.rx[qi];
        const unsigned n = pend[qi]++;
        assert(pend[qi] <= rx.producer - rx.harvest); // never past a posted WQE
        uint8_t *slot = rx.pool.cpu + uint64_t((rx.harvest + n) % 32) * 65536;
        memcpy(slot, frame, 60);
        slot[11] = tag;
        const uint32_t con = rx.consumer + n;
        auto *entry = rx.cq.buffer.cpu + (con & 31) * 64;
        memset(entry, 0, 64);
        cx5::write_be32(entry + 0x2C, 60);
        entry[0x3C] = uint8_t((rx.harvest + n) >> 8);
        entry[0x3D] = uint8_t(rx.harvest + n);
        entry[0x3F] = uint8_t((2u << 4) | ((con >> 5) & 1u));
    };
    auto drained = [&] {
        for (unsigned i = 0; i < 32; ++i)
            pend[i] = 0;
    };
    uint8_t out[1024];
    auto take_at = [&](Hca::EthernetQueues &qq, unsigned worker, uint8_t &tag, uint8_t &org) {
        uint16_t bytes = 0;
        org = 0xC5; // preload, ring overwrites
        if (!hca.ethernet_ip_rx_take_shard(qq, worker, out, sizeof out, bytes, nullptr, nullptr, &org)) return false;
        assert(bytes == 60 && org < qq.rx_count && out[12] == 0x08 && out[13] == 0x00);
        tag = out[11];
        return true;
    };

    auto qs = std::make_unique<Hca::EthernetQueues>();
    Hca::EthernetQueues &q = *qs; // heap: rings inside
    assert(hca.ethernet_create(q, 2, 3, true, false, false, {}, false, false, false, 32, 1, 16));
    assert(q.rx_count == 32 && q.rx_workers == 16 && q.rqt_entries == 32);
    assert(hca.ethernet_ip_start(q, 9000));
    { // Exact modulo mapping at the high workers, and helper isolation:
        // a shard poll consumes only its own queues, a shard take returns
        // only its own origins, and idle shards report nothing.
        stage(q, 4, 0x44);
        stage(q, 20, 0xD4); // worker 4 owns {4,20}
        stage(q, 15, 0x4F);
        stage(q, 31, 0xDF); // worker 15 owns {15,31}
        stage(q, 0, 0x40);
        stage(q, 16, 0xD0); // worker 0 owns {0,16}
        uint32_t c = 0;
        assert(hca.ethernet_ip_rx_poll_shard(q, 4, 16, &c) && c == 2);
        assert(hca.ethernet_ip_rx_poll_shard(q, 15, 16, &c) && c == 2);
        assert(hca.ethernet_ip_rx_poll_shard(q, 0, 16, &c) && c == 2);
        assert(!hca.ethernet_ip_rx_poll_shard(q, 1, 16, &c) && c == 0); // no work here
        uint8_t a = 0, b = 0, oa = 0, ob = 0, p = 0, porg = 0;
        assert(take_at(q, 4, a, oa) && take_at(q, 4, b, ob));
        assert(((a == 0x44 && oa == 4 && b == 0xD4 && ob == 20) || (a == 0xD4 && oa == 20 && b == 0x44 && ob == 4)));
        assert(!take_at(q, 4, p, porg) && porg == 0xC5); // drained, origin kept
        assert(take_at(q, 15, a, oa) && take_at(q, 15, b, ob));
        assert(((a == 0x4F && oa == 15 && b == 0xDF && ob == 31) ||
                (a == 0xDF && oa == 31 && b == 0x4F && ob == 15))); // origin reaches 31
        assert(!take_at(q, 15, p, porg) && porg == 0xC5);
        assert(take_at(q, 0, a, oa) && take_at(q, 0, b, ob));
        assert(((a == 0x40 && oa == 0 && b == 0xD0 && ob == 16) || (a == 0xD0 && oa == 16 && b == 0x40 && ob == 0)));
        assert(!take_at(q, 0, p, porg) && porg == 0xC5);
        assert(!take_at(q, 1, p, porg) && porg == 0xC5); // idle shard, origin kept
        assert(!take_at(q, 2, p, porg) && porg == 0xC5);
        assert(!hca.ethernet_ip_rx_poll_shard(q, 16, 16, &c) && c == 0); // worker over
        assert(!hca.ethernet_ip_rx_poll_shard(q, 15, 8, &c) && c == 0);  // stale count
        assert(!hca.ethernet_ip_rx_poll(q));                             // 16 != 1
        uint16_t bytes = 9;
        assert(!hca.ethernet_ip_rx_take(q, out, sizeof out, bytes)); // serial off
        drained();
    }
    assert(hca.ethernet_ip_stop(q) && hca.ethernet_destroy(q));
    assert(!q.owned && q.rx_workers == 0);
    assert(sim.objects.size() == objs && sim.buffers == bufs); // 15 helper rings
                                                               // and 32 pools gone

    { // Partial allocation cleanup: the create commands run after every
        // helper ring is allocated; a refused create command unwinds all of
        // it back to the pre-attempt baseline.
        sim.create_tir_fails_at = sim.tir_create_count + 1; // this attempt's TIR
        assert(!hca.ethernet_create(q, 2, 3, true, false, false, {}, false, false, false, 32, 1, 16));
        sim.create_tir_fails_at = 0;
        assert(!q.owned && q.rx_workers == 0);
        assert(sim.objects.size() == objs && sim.buffers == bufs);
    }

    { // Shrink and restart on the same instance: five workers over eight
        // RQs (valid now) and then the plain single-worker layout.
        assert(hca.ethernet_create(q, 2, 3, true, false, false, {}, false, false, false, 8, 1, 5));
        assert(q.rx_count == 8 && q.rx_workers == 5);
        assert(hca.ethernet_ip_start(q, 9000));
        stage(q, 4, 0x54); // worker 4 owns {4}
        stage(q, 5, 0x50); // worker 0 owns {0,5}
        uint32_t c = 0;
        assert(hca.ethernet_ip_rx_poll_shard(q, 4, 5, &c) && c == 1);
        assert(hca.ethernet_ip_rx_poll_shard(q, 0, 5, &c) && c == 1);
        uint8_t tag = 0, org = 0;
        assert(take_at(q, 4, tag, org) && tag == 0x54 && org == 4);
        assert(take_at(q, 0, tag, org) && tag == 0x50 && org == 5);
        assert(!hca.ethernet_ip_rx_poll_shard(q, 4, 6, &c) && c == 0); // stale count
        drained();
        assert(hca.ethernet_ip_stop(q) && hca.ethernet_destroy(q));
        assert(sim.objects.size() == objs && sim.buffers == bufs);
        assert(hca.ethernet_create(q, 2, 3, true, false, false, {}, false, false, false, 4, 1));
        assert(q.rx_workers == 1);
        assert(hca.ethernet_ip_start(q, 9000));
        stage(q, 3, 0x63);
        assert(hca.ethernet_ip_rx_poll(q)); // serial serves all four
        uint16_t wb = 0;
        uint8_t org2 = 0xC5;
        assert(hca.ethernet_ip_rx_take(q, out, sizeof out, wb, nullptr, nullptr, &org2));
        assert(wb == 60 && out[11] == 0x63 && org2 == 3); // serial origin: RQ3
        assert(hca.ethernet_ip_stop(q) && hca.ethernet_destroy(q));
    }
    assert(hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS RX worker wide layouts: 16 workers own 32 queues two each "
         "with exact modulo ownership through origin 31, idle shards stay "
         "empty, 17 and above-RQ counts refuse, a refused create unwinds "
         "every helper ring to baseline, and one instance shrinks 16 "
         "through 5 to 1 worker (fake transport)");
}

// Borrowed-head delivery through the shard peek/retire API. An idle peek
// zeroes a preloaded view while every guard keeps it untouched. A peek
// borrows the ring head exactly: payload, claim, segment count and origin,
// including a rebuilt aggregate and the 65535-byte ceiling, while a 65536
// completion is refused before staging. Peek, take and retire interleave
// losslessly in per-queue order across a full-ring wrap; a head left for
// retry is charged exactly once by stop. Sixteen workers re-peek the same
// head until it is retired, worker 15 included. The single-worker
// generation keeps the ring's own public methods as the serial path. (fake
// transport)
__attribute__((noinline)) void ethernet_rx_view_shards() {
    reset();
    sim.eth_lro_cap = true;
    sim.eth_lro_min_mss = 536;
    sim.eth_lro_timers[0] = 300;
    sim.eth_log_max_rqt_size = 2; // four-entry RQTs fit
    Hca hca;
    assert(hca.attach_and_start(nullptr, nullptr));
    assert(hca.configure_ethernet_mtu(9000));
    const size_t objs = sim.objects.size(); // attach's own objects
    const unsigned bufs = sim.buffers;      // attach's own mappings
    uint8_t frame[cx5::ethernet_frame_limit]{};
    const uint8_t peer[6] = {0x02, 0, 0, 0, 0, 0x66};
    build_ip_frame(frame, 60, hca.mac, peer, cx5::ethernet_ipv4_ethertype);
    auto wire = std::make_unique<uint8_t[]>(65536); // aggregate staging
    auto out = std::make_unique<uint8_t[]>(65536);  // large takes
    unsigned pend[32]{};
    auto stage = [&](Hca::EthernetQueues &qq, unsigned qi, uint8_t tag, uint8_t ok = 0, uint8_t type = 0) {
        auto &rx = qq.rx[qi];
        const unsigned n = pend[qi]++;
        assert(pend[qi] <= rx.producer - rx.harvest); // never past a posted WQE
        uint8_t *slot = rx.pool.cpu + uint64_t((rx.harvest + n) % 32) * 65536;
        memcpy(slot, frame, 60);
        slot[11] = tag;
        const uint32_t con = rx.consumer + n;
        auto *entry = rx.cq.buffer.cpu + (con & 31) * 64;
        memset(entry, 0, 64);
        cx5::write_be32(entry + 0x2C, 60);
        entry[0x3C] = uint8_t((rx.harvest + n) >> 8);
        entry[0x3D] = uint8_t(rx.harvest + n);
        entry[28] = ok;
        entry[29] = type;
        entry[0x3F] = uint8_t((2u << 4) | ((con >> 5) & 1u));
    };
    // One header pair plus the concatenated payload, the shape a merged
    // completion describes; stored bytes and the reported length vary.
    auto build_agg = [&](uint32_t payload) {
        const uint32_t len = 54u + payload;
        memset(wire.get(), 0, len);
        memcpy(wire.get(), hca.mac, 6);
        wire[12] = 0x08;
        uint8_t *ip = wire.get() + 14, *tcp = ip + 20;
        ip[0] = 0x45;
        ip[2] = 0x99;
        ip[3] = 0x99;
        ip[8] = 64;
        ip[9] = 6;
        ip[12] = 20;
        ip[15] = 2;
        ip[16] = 10;
        ip[19] = 1;
        tcp[0] = 0xAD;
        tcp[1] = 0x21;
        tcp[2] = 0x75;
        tcp[3] = 0x30;
        tcp[12] = 0x50;
        tcp[13] = 0x10;
        for (uint32_t i = 0; i < payload; ++i)
            tcp[20 + i] = uint8_t(i + 1);
        return len;
    };
    auto stage_agg = [&](Hca::EthernetQueues &qq, unsigned qi, uint32_t stored, uint32_t reported) {
        auto &rx = qq.rx[qi];
        assert(pend[qi] <= rx.producer - rx.harvest);
        ++pend[qi];
        memcpy(rx.pool.cpu + uint64_t(rx.harvest % 32) * 65536, wire.get(), stored);
        const uint32_t con = rx.consumer;
        auto *entry = rx.cq.buffer.cpu + (con & 31) * 64;
        memset(entry, 0, 64);
        cx5::write_be32(entry + 0x2C, reported);
        entry[0x3C] = uint8_t(rx.harvest >> 8);
        entry[0x3D] = uint8_t(rx.harvest);
        entry[32] = 3;
        entry[4] = 0x40;
        entry[5] = 9; // three segments, PSH
        entry[6] = 0x12;
        entry[7] = 0x34;                         // window
        cx5::write_be32(entry + 8, 0x01234567u); // last ACK
        entry[28] = 0x06;
        entry[29] = 0x48; // L3+L4 ok, IPv4 TCP
        entry[0x3F] = uint8_t((2u << 4) | ((con >> 5) & 1u));
    };
    auto drained = [&] {
        for (unsigned i = 0; i < 32; ++i)
            pend[i] = 0;
    };
    uint8_t probe_store[8]{};
    auto dirty = [&](cx5::EthernetRxRing::View &v) {
        v.data = probe_store;
        v.bytes = 7;
        v.checksum = cx5::EthernetRxChecksum::ipv4;
        v.segments = 9;
        v.queue = 77;
    };
    auto zeroed = [&](const cx5::EthernetRxRing::View &v) {
        return !v.data && !v.bytes && v.checksum == cx5::EthernetRxChecksum::none && !v.segments && !v.queue;
    };

    auto qs = std::make_unique<Hca::EthernetQueues>();
    Hca::EthernetQueues &q = *qs;                                                            // heap: the ring is huge
    assert(hca.ethernet_create(q, 2, 3, true, false, true, {}, true, true, false, 4, 1, 2)); // LRO general, 2 workers
    assert(q.lro && q.lro_general && q.rx_workers == 2 && q.rqt_entries == 4);
    { // Guards before the queues are live refuse and zero the caller's
        // view, and retire does nothing.
        cx5::EthernetRxRing::View v;
        dirty(v);
        assert(!hca.ethernet_ip_rx_peek_shard(q, 1, v) && zeroed(v));
        hca.ethernet_ip_rx_retire_shard(q, 1);
    }
    assert(hca.ethernet_ip_start(q, 9000));
    { // An idle shard and an out-of-range worker both zero the preloaded
        // view: every refused peek clears it before returning.
        cx5::EthernetRxRing::View v;
        dirty(v);
        assert(!hca.ethernet_ip_rx_peek_shard(q, 0, v) && zeroed(v));
        dirty(v);
        assert(!hca.ethernet_ip_rx_peek_shard(q, 2, v) && zeroed(v));
    }
    uint32_t c = 0;
    { // Peek borrows the head with its claim and origin; take agrees with
        // the borrow; retire consumes the head and idles the shard.
        stage(q, 1, 0x11);             // worker 1, claim none
        stage(q, 3, 0x33, 0x06, 0x48); // worker 1, IPv4 claim
        assert(hca.ethernet_ip_rx_poll_shard(q, 1, 2, &c) && c == 2);
        cx5::EthernetRxRing::View v;
        assert(hca.ethernet_ip_rx_peek_shard(q, 1, v) && v.bytes == 60 && !v.segments);
        const uint8_t head = v.data[11];
        assert((head == 0x11 && v.queue == 1 && v.checksum == cx5::EthernetRxChecksum::none) ||
               (head == 0x33 && v.queue == 3 && v.checksum == cx5::EthernetRxChecksum::ipv4));
        assert(hca.ethernet_ip_rx_peek_shard(q, 1, v) && v.data[11] == head);
        uint16_t bytes = 0;
        cx5::EthernetRxChecksum claim;
        uint8_t seg = 0, org = 0;
        assert(hca.ethernet_ip_rx_take_shard(q, 1, out.get(), 4096, bytes, &claim, &seg, &org) && bytes == 60 && !seg &&
               org == v.queue && out[11] == head && claim == v.checksum);
        uint8_t expect[60];
        memcpy(expect, frame, 60);
        expect[11] = head;
        assert(!memcmp(out.get(), expect, 60)); // exact borrowed payload
        assert(hca.ethernet_ip_rx_peek_shard(q, 1, v) && v.bytes == 60);
        assert((head == 0x11 && v.queue == 3 && v.data[11] == 0x33 && v.checksum == cx5::EthernetRxChecksum::ipv4) ||
               (head == 0x33 && v.queue == 1 && v.data[11] == 0x11 && v.checksum == cx5::EthernetRxChecksum::none));
        hca.ethernet_ip_rx_retire_shard(q, 1);
        dirty(v);
        assert(!hca.ethernet_ip_rx_peek_shard(q, 1, v) && zeroed(v));
        pend[1] = 0;
        pend[3] = 0;
    }
    { // An aggregate peeks with rebuilt headers, segments, claim and
        // origin; the borrowed head reflects the reconstruction, not the wire.
        build_agg(2920);
        stage_agg(q, 0, 2974, 2974);
        assert(hca.ethernet_ip_rx_poll_shard(q, 0, 2, &c) && c == 1);
        cx5::EthernetRxRing::View v;
        assert(hca.ethernet_ip_rx_peek_shard(q, 0, v) && v.bytes == 2974 && v.segments == 3 && v.queue == 0 &&
               v.checksum == cx5::EthernetRxChecksum::ipv4);
        assert(v.data[14 + 8] == 9 && v.data[16] == 0x0B && v.data[17] == 0x90);
        assert(v.data[14 + 20 + 8] == 0x01 && v.data[14 + 20 + 11] == 0x67);
        assert((v.data[14 + 20 + 13] & 0x18) == 0x18); // ACK and PSH
        assert(v.data[v.bytes - 1] == uint8_t(2920));  // payload intact
        uint16_t bytes = 0;
        cx5::EthernetRxChecksum claim;
        uint8_t seg = 0, org = 0;
        assert(hca.ethernet_ip_rx_take_shard(q, 0, out.get(), 65536, bytes, &claim, &seg, &org) && bytes == 2974 &&
               seg == 3 && org == 0 && claim == cx5::EthernetRxChecksum::ipv4);
        pend[0] = 0;
        // The uint16 ceiling: exactly 65535 delivered, 65536 refused with
        // the completion consumed but nothing staged.
        build_agg(65481);
        stage_agg(q, 0, 65535, 65535);
        assert(hca.ethernet_ip_rx_poll_shard(q, 0, 2, &c) && c == 1);
        assert(hca.ethernet_ip_rx_peek_shard(q, 0, v) && v.bytes == 65535 && v.segments == 3 && v.queue == 0 &&
               v.data[65534] == uint8_t(65481));
        assert(hca.ethernet_ip_rx_take_shard(q, 0, out.get(), 65536, bytes, &claim, &seg, &org) && bytes == 65535 &&
               seg == 3 && org == 0);
        pend[0] = 0;
        const unsigned q0 = q.rx[0].queued, r0 = q.rx[0].lro_rejected, m0 = q.rx[0].malformed;
        stage_agg(q, 0, 65535, 65536); // longer than any buffer
        assert(hca.ethernet_ip_rx_poll_shard(q, 0, 2, &c));
        assert(q.rx[0].queued == q0 && q.rx[0].lro_rejected == r0 + 1 && q.rx[0].malformed == m0 + 1);
        assert(!hca.ethernet_ip_rx_peek_shard(q, 0, v)); // ring untouched
        pend[0] = 0;
    }
    { // Full ring, wrap and backpressure with peek/take/retire interleaved:
        // eighty 60-byte frames on RQ 1, harvested sixteen per wave. RQ 1
        // was already sampled once above, so the consumer check compares
        // the delta over this block's own baseline.
        const unsigned r1c = q.rx[1].consumer;
        for (unsigned wave = 0; wave < 4; ++wave) {
            for (unsigned k = 0; k < 16; ++k)
                stage(q, 1, uint8_t(wave * 16 + k));
            assert(hca.ethernet_ip_rx_poll_shard(q, 1, 2, &c) && c == 16);
            pend[1] -= c;
        }
        assert(hca.ethernet_ip_rx_poll_shard(q, 1, 2, &c) && c == 0); // ring full
        for (unsigned k = 0; k < 16; ++k)
            stage(q, 1, uint8_t(64 + k)); // credit left
        cx5::EthernetRxRing::View v;
        assert(hca.ethernet_ip_rx_peek_shard(q, 1, v) && v.data[11] == 0x00 && v.queue == 1);
        assert(hca.ethernet_ip_rx_poll_shard(q, 1, 2, &c) && c == 0); // still full
        assert(hca.ethernet_ip_rx_peek_shard(q, 1, v) && v.data[11] == 0x00);
        unsigned next = 0;
        auto consume = [&](unsigned n) {
            for (unsigned k = 0; k < n; ++k, ++next) {
                uint16_t bytes = 0;
                uint8_t org = 0;
                if (k & 1) {
                    assert(hca.ethernet_ip_rx_peek_shard(q, 1, v) && v.data[11] == uint8_t(next) && v.queue == 1 &&
                           v.bytes == 60);
                    hca.ethernet_ip_rx_retire_shard(q, 1);
                } else {
                    assert(hca.ethernet_ip_rx_take_shard(q, 1, out.get(), 4096, bytes, nullptr, nullptr, &org) &&
                           bytes == 60 && out[11] == uint8_t(next) && org == 1);
                }
            }
        };
        consume(4); // space for four
        assert(hca.ethernet_ip_rx_poll_shard(q, 1, 2, &c) && c == 4);
        pend[1] -= c;
        consume(60);                                                   // the rest of the ring
        assert(hca.ethernet_ip_rx_poll_shard(q, 1, 2, &c) && c == 12); // past wrap
        pend[1] -= c;
        consume(12);
        assert(!hca.ethernet_ip_rx_poll_shard(q, 1, 2, &c) && c == 0); // backlog done
        consume(4);                                                    // the wrapped tail
        assert(next == 80 && q.rx[1].consumer - r1c == 80 && q.rx[1].dropped == 0 && q.rx[1].malformed == 0);
        cx5::EthernetRxRing::View v2;
        dirty(v2);
        assert(!hca.ethernet_ip_rx_peek_shard(q, 1, v2) && zeroed(v2));
        hca.ethernet_ip_rx_retire_shard(q, 2); // stale worker: no-op
        pend[1] = 0;
    }
    { // A head left unretired for retry is charged once by stop, like any
        // other staged frame, and the guards return after ip_stop.
        stage(q, 3, 0xB1);
        stage(q, 3, 0xB2);
        assert(hca.ethernet_ip_rx_poll_shard(q, 1, 2, &c) && c == 2);
        cx5::EthernetRxRing::View v;
        assert(hca.ethernet_ip_rx_peek_shard(q, 1, v) && v.data[11] == 0xB1 && v.queue == 3); // retry head, not retired
        dirty(v);
        assert(hca.ethernet_ip_stop(q));
        assert(q.rx[3].dropped == 2 && q.rx[1].dropped == 0 && q.rx[0].dropped == 0);
        assert(!hca.ethernet_ip_rx_peek_shard(q, 1, v) && zeroed(v));
        pend[3] = 0;
    }
    assert(hca.ethernet_destroy(q));
    assert(!q.owned && q.rx_workers == 0);
    assert(sim.objects.size() == objs && sim.buffers == bufs);
    { // Restart as one worker: the shard view guards refuse and the
        // ring's own public methods carry the serial path.
        assert(hca.ethernet_create(q, 2, 3, true, false, false, {}, false, false, false, 4, 1));
        assert(q.rx_workers == 1);
        cx5::EthernetRxRing::View v;
        dirty(v);
        assert(!hca.ethernet_ip_rx_peek_shard(q, 0, v) && zeroed(v));
        assert(!hca.ethernet_ip_rx_peek_shard(q, 1, v) && zeroed(v));
        assert(hca.ethernet_ip_start(q, 9000));
        stage(q, 2, 0xC2);
        assert(hca.ethernet_ip_rx_poll(q));
        assert(q.rx_ring.peek(v) && v.bytes == 60 && v.data[11] == 0xC2 && v.queue == 2 && !v.segments &&
               v.checksum == cx5::EthernetRxChecksum::none);
        q.rx_ring.retire();
        assert(!q.rx_ring.peek(v)); // idle zeroes the view
        assert(zeroed(v) && q.rx_ring.count() == 0);
        assert(hca.ethernet_ip_stop(q) && hca.ethernet_destroy(q));
        assert(sim.objects.size() == objs && sim.buffers == bufs);
        drained();
    }
    assert(hca.stop() && !sim.buffers && sim.objects.empty());

    { // Sixteen workers: a peeked head survives a repeat poll untouched
        // and worker 15 retries it until each frame is taken or retired
        // exactly once, in per-queue order.
        reset();
        sim.eth_log_max_rqt_size = 5; // 32-entry RQTs fit
        sim.eth_log_max_rq = 5;       // 32 receive queues
        Hca hca2;
        assert(hca2.attach_and_start(nullptr, nullptr));
        const size_t objs2 = sim.objects.size();
        const unsigned bufs2 = sim.buffers;
        auto ws = std::make_unique<Hca::EthernetQueues>();
        Hca::EthernetQueues &w = *ws;
        assert(hca2.ethernet_create(w, 2, 3, true, false, false, {}, false, false, false, 32, 1, 16));
        assert(hca2.ethernet_ip_start(w, 9000));
        stage(w, 15, 0x5F);
        stage(w, 15, 0x6F);
        stage(w, 31, 0x7F);
        stage(w, 31, 0x8F);
        uint32_t c2 = 0;
        assert(hca2.ethernet_ip_rx_poll_shard(w, 15, 16, &c2) && c2 == 4);
        // Cross-queue ring order is not pinned, so the checks are: every
        // head is a live frame of this shard, a queue's own frames leave in
        // order, and the four taken-or-retired tags are exact once each.
        auto slot = [&](uint8_t t) {
            return t == 0x5F ? 0u : t == 0x6F ? 1u : t == 0x7F ? 2u : 3u;
        };
        bool consumed[4]{};
        auto tagged = [&](uint8_t t) { // no unknown tags pass
            return t == 0x5F || t == 0x6F || t == 0x7F || t == 0x8F;
        };
        auto eligible = [&](uint8_t t) {
            return tagged(t) && !consumed[slot(t)] && (t != 0x6F || consumed[0]) && (t != 0x8F || consumed[2]);
        };
        uint8_t seen[4]{};
        unsigned ns = 0;
        cx5::EthernetRxRing::View v;
        assert(hca2.ethernet_ip_rx_peek_shard(w, 15, v) && eligible(v.data[11]) && v.bytes == 60 && !v.segments &&
               (v.queue == 15 || v.queue == 31) &&         // only the two origins
               ((v.data[11] <= 0x6F) == (v.queue == 15))); // family by origin
        const uint8_t first = v.data[11], first_org = v.queue;
        assert(hca2.ethernet_ip_rx_peek_shard(w, 15, v) && v.data[11] == first);
        assert(!hca2.ethernet_ip_rx_poll_shard(w, 15, 16, &c2) && c2 == 0);
        assert(hca2.ethernet_ip_rx_peek_shard(w, 15, v) && v.data[11] == first);
        auto consume = [&](bool via_retire) { // one head, exactly once
            assert(hca2.ethernet_ip_rx_peek_shard(w, 15, v) && eligible(v.data[11]) &&
                   (v.queue == 15 || v.queue == 31) && // only the two origins
                   ((v.data[11] <= 0x6F) == (v.queue == 15)));
            const uint8_t t = v.data[11], org = v.queue;
            if (via_retire) {
                hca2.ethernet_ip_rx_retire_shard(w, 15);
            } else {
                uint16_t bytes = 0;
                uint8_t org2 = 0;
                assert(hca2.ethernet_ip_rx_take_shard(w, 15, out.get(), 4096, bytes, nullptr, nullptr, &org2) &&
                       bytes == 60 && org2 == org && out[11] == t);
            }
            consumed[slot(t)] = true;
            seen[ns++] = t;
        };
        consume(false); // the retried head, taken
        assert(first_org == (first <= 0x6F ? 15 : 31));
        consume(true);
        consume(false);
        consume(true);
        assert(ns == 4);
        unsigned all = 0;
        for (unsigned i = 0; i < 4; ++i) {
            for (unsigned j = 0; j < i; ++j)
                assert(seen[i] != seen[j]);
            all |= 1u << slot(seen[i]);
        }
        assert(all == 0xFu); // lossless over 4 peeks
        dirty(v);
        assert(!hca2.ethernet_ip_rx_peek_shard(w, 16, v) && zeroed(v));
        assert(!hca2.ethernet_ip_rx_peek_shard(w, 15, v) && zeroed(v));
        assert(hca2.ethernet_ip_stop(w) && hca2.ethernet_destroy(w));
        assert(sim.objects.size() == objs2 && sim.buffers == bufs2);
        assert(hca2.stop() && !sim.buffers && sim.objects.empty());
        drained();
    }
    puts("PASS RX shard peek/retire: every refused peek zeroes the view, "
         "the borrowed head matches take through aggregates and the "
         "65535 ceiling with a 65536 refusal staged as nothing, peek/take/"
         "retire interleave losslessly across a full-ring wrap, an unretired "
         "head is charged once by stop, worker 15 retries the same head "
         "until it is consumed, and the serial generation keeps the ring's "
         "own peek/retire (fake transport)");
}

// Completion compression. Pinned here: which CQs ask for it and
// with which fields, expansion of a block into per-packet completions (one
// array, several arrays, across the poll budget, across the ring end), the
// owner bytes left behind, software merging through a block, and refusals.
void ethernet_cqe_compression() {
    using Frame = LroFrame;
    using Rig = LroRig;
    static uint8_t out[cx5::ethernet_rx_frame_limit];
    uint8_t w[9100];
    uint16_t obytes = 0;
    uint8_t oseg = 0;
    cx5::EthernetRxChecksum oclaim;
    auto take = [&](Hca &h, Hca::EthernetQueues &q) {
        obytes = 0;
        oseg = 0;
        oclaim = cx5::EthernetRxChecksum::none;
        return h.ethernet_ip_rx_take(q, out, sizeof out, obytes, &oclaim, &oseg);
    };
    // Packet k of a block: its frame goes to the buffer of receive k, and its
    // length to mini-entry k. The title is written last, as the device does.
    // Mini-entry k lives in the slot after the title for k<8 and in slot
    // title+(k&~7) after that.
    auto stage_block = [&](Hca &hca, Hca::EthernetQueues &q, unsigned qi, unsigned n, const Frame &first,
                           bool contiguous, uint32_t count_field, uint16_t *lens = nullptr) {
        auto &rx = q.rx[qi];
        const uint32_t c = rx.consumer, h = rx.harvest;
        for (unsigned k = 0; k < n; ++k) {
            Frame f = first;
            f.seq = contiguous ? first.seq + k * first.pay : first.seq + k * 100000u;
            if (!contiguous) {
                f.pay = uint16_t(first.pay + k);
                f.flags = 0x18;
            }
            const uint16_t len = lro_build(w, hca.mac, f);
            if (lens) lens[k] = len;
            const uint64_t dma = cx5::read_be64(rx.rq_page.cpu + ((h + k) & 511u) * cx5::ethernet_rx_stride + 8);
            memcpy(rx.pool.cpu + (dma - rx.pool.dma), w, len);
            const uint32_t slot = k < 8 ? c + 1 : c + (k & ~7u);
            auto *m = rx.cq.buffer.cpu + (slot & 511u) * 64 + (k & 7u) * 8;
            m[0] = 0xab;
            m[1] = 0xcd;
            m[2] = m[3] = 0;
            cx5::write_be32(m + 4, len);
        }
        ethernet_completion(rx.cq, c, count_field, uint16_t(h), 2, 9);
        auto *e = rx.cq.buffer.cpu + (c & 511u) * 64;
        e[28] = 0x06;
        e[29] = 0x48;
        e[63] |= 0x0c;
    };
    auto owner = [&](Hca::EthernetQueues &q, unsigned qi, uint32_t c) {
        return q.rx[qi].cq.buffer.cpu[(c & 511u) * 64 + 63];
    };
    rig_cqe_cap = true;
    { // Only the deep receive CQs ask, with checksum minis, basic layout.
        Rig rig(true, true, true, true, true);
        auto &q = *rig.q;
        assert(q.cqe_compress && q.cqe_compress_timeout == 11 && q.cqe_compress_max == 64);
        unsigned on = 0;
        assert(sim.cq_logs.size() == sim.cq_compress.size());
        for (size_t i = 0; i < sim.cq_logs.size(); ++i) {
            const auto &c = sim.cq_compress[i];
            if (sim.cq_logs[i] == 9) {
                assert(c.enable == 1 && c.format == 1 && c.layout == 0);
                ++on;
            } else
                assert(c.enable == 0 && c.format == 0 && c.layout == 0);
        }
        assert(on == q.rx_count && on >= 2);
    }
    { // Hardware general mode keeps its shallow CQs uncompressed.
        Rig rig(true, true, true, true, false);
        assert(!rig.q->cqe_compress);
        for (const auto &c : sim.cq_compress)
            assert(c.enable == 0);
    }
    { // Three packets, one array: three completions, lengths from the minis,
        // verdict from the title, consumed slots left INVALID in this lap's
        // phase, receives replenished.
        Rig rig(true, true, true, true, true);
        Hca &hca = rig.hca;
        auto &q = *rig.q;
        Frame f;
        f.seq = 7000;
        f.pay = 300;
        uint16_t lens[3];
        stage_block(hca, q, 0, 3, f, false, 3, lens);
        assert(hca.ethernet_ip_rx_poll(q));
        const auto &rx = q.rx[0];
        assert(rx.consumer == 3 && rx.harvest == 3 && rx.completions == 3 && rx.accepted == 3 && rx.queued == 3 &&
               rx.csum_ipv4 == 3 && rx.malformed == 0 && !rx.fault);
        assert(rx.cqe_blocks == 1 && rx.cqe_block_packets == 3 && rx.cqe_block_refused == 0 && rx.cqe_block.left == 0);
        assert(rx.producer - rx.harvest == 464);
        for (uint32_t c = 0; c < 3; ++c)
            assert(owner(q, 0, c) == 0xf0);
        for (unsigned k = 0; k < 3; ++k) {
            assert(take(hca, q) && obytes == lens[k] && oseg == 0 && oclaim == cx5::EthernetRxChecksum::ipv4);
            assert(cx5::read_be32(out + 14 + 20 + 4) == 7000u + k * 100000u);
        }
        assert(!take(hca, q));
        assert(!hca.ethernet_ip_rx_poll(q) || q.rx[0].completions == 3);
    }
    { // Twenty packets use three arrays (slots +1, +8, +16); an ordinary
        // completion before and after keeps its place in the stream.
        Rig rig(true, true, true, true, true);
        Hca &hca = rig.hca;
        auto &q = *rig.q;
        Frame a;
        a.seq = 10;
        a.pay = 64;
        a.flags = 0x18;
        uint16_t la = lro_build(w, hca.mac, a);
        stage_lro_frame(q, 0, 0, w, la, 0x06, 0x48, 0, 9);
        assert(hca.ethernet_ip_rx_poll(q));
        Frame f;
        f.seq = 500000;
        f.pay = 200;
        uint16_t lens[20];
        stage_block(hca, q, 0, 20, f, false, 20, lens);
        while (q.rx[0].completions < 21)
            assert(hca.ethernet_ip_rx_poll(q));
        Frame z;
        z.seq = 99;
        z.pay = 64;
        z.flags = 0x18;
        const uint16_t lz = lro_build(w, hca.mac, z);
        stage_lro_frame(q, 0, 0, w, lz, 0x06, 0x48, 0, 9);
        assert(hca.ethernet_ip_rx_poll(q));
        const auto &rx = q.rx[0];
        assert(rx.consumer == 22 && rx.harvest == 22 && rx.accepted == 22 && rx.queued == 22 && rx.cqe_blocks == 1 &&
               rx.cqe_block_packets == 20 && !rx.fault);
        assert(take(hca, q) && obytes == la && cx5::read_be32(out + 14 + 20 + 4) == 10);
        for (unsigned k = 0; k < 20; ++k) {
            assert(take(hca, q) && obytes == lens[k]);
            assert(cx5::read_be32(out + 14 + 20 + 4) == 500000u + k * 100000u);
        }
        assert(take(hca, q) && obytes == lz && cx5::read_be32(out + 14 + 20 + 4) == 99);
        assert(!take(hca, q));
    }
    { // In-order segments inside one block still merge in software.
        Rig rig(true, true, true, true, true);
        Hca &hca = rig.hca;
        auto &q = *rig.q;
        Frame f;
        f.seq = 4000;
        f.pay = 1448;
        stage_block(hca, q, 1, 6, f, true, 6);
        assert(hca.ethernet_ip_rx_poll(q));
        const auto &rx = q.rx[1];
        assert(rx.completions == 6 && rx.accepted == 6 && rx.cqe_block_packets == 6);
        assert(rx.lro_aggregates == 1 && rx.lro_segments == 6 && rx.queued == 1);
        assert(take(hca, q) && oseg == 6 && obytes == uint16_t(14 + 20 + 20 + 6 * 1448) &&
               cx5::read_be32(out + 14 + 20 + 4) == 4000);
        assert(!take(hca, q));
    }
    { // A block larger than one pass is finished by later passes, with no
        // completion lost or repeated.
        Rig rig(true, true, true, true, true);
        Hca &hca = rig.hca;
        auto &q = *rig.q;
        Frame f;
        f.seq = 1;
        f.pay = 100;
        uint16_t lens[64];
        stage_block(hca, q, 0, 64, f, false, 64, lens);
        unsigned got = 0, passes = 0;
        while (got < 64) {
            assert(hca.ethernet_ip_rx_poll(q));
            ++passes;
            while (take(hca, q)) {
                assert(obytes == lens[got] && cx5::read_be32(out + 14 + 20 + 4) == 1u + got * 100000u);
                ++got;
            }
            assert(passes <= 64);
        }
        const auto &rx = q.rx[0];
        assert(passes >= 2 && rx.consumer == 64 && rx.harvest == 64 && rx.cqe_blocks == 1 &&
               rx.cqe_block_packets == 64 && rx.cqe_block.left == 0 && !rx.fault);
        assert(rx.producer - rx.harvest == 464);
    }
    { // Ring end: a block that wraps, then a full lap later the slots it
        // skipped are not mistaken for completions, and real ones are read.
        Rig rig(true, true, true, true, true);
        Hca &hca = rig.hca;
        auto &q = *rig.q;
        Frame p;
        p.pay = 64;
        p.flags = 0x18;
        for (unsigned i = 0; i < 508; ++i) {
            p.seq = i * 1000u;
            const uint16_t l = lro_build(w, hca.mac, p);
            stage_lro_frame(q, 0, 0, w, l, 0x06, 0x48, 0, 9);
            assert(hca.ethernet_ip_rx_poll(q));
            assert(take(hca, q));
        }
        Frame f;
        f.seq = 900000;
        f.pay = 120;
        uint16_t lens[12];
        stage_block(hca, q, 0, 12, f, false, 12, lens); // slots 508..511, 0..7
        unsigned got = 0;
        while (got < 12) {
            assert(hca.ethernet_ip_rx_poll(q));
            while (take(hca, q)) {
                assert(obytes == lens[got]);
                ++got;
            }
        }
        const auto &rx = q.rx[0];
        assert(rx.consumer == 520 && rx.harvest == 520 && !rx.fault);
        for (uint32_t c = 508; c < 512; ++c)
            assert(owner(q, 0, c) == 0xf0);
        for (uint32_t c = 512; c < 520; ++c)
            assert(owner(q, 0, c) == 0xf1);
        // Lap 1 continues with ordinary completions up to the old block.
        for (unsigned i = 0; i < 500; ++i) {
            p.seq = i * 1000u;
            const uint16_t l = lro_build(w, hca.mac, p);
            stage_lro_frame(q, 0, 0, w, l, 0x06, 0x48, 0, 9);
            assert(hca.ethernet_ip_rx_poll(q));
            assert(take(hca, q));
        }
        assert(rx.consumer == 1020);
        // Slots 508..511 were skipped by the device in lap 0 and are due in
        // lap 1 now: nothing there until it writes them.
        const uint32_t before = rx.completions;
        hca.ethernet_ip_rx_poll(q);
        assert(rx.completions == before && !rx.fault && !take(hca, q));
        stage_block(hca, q, 0, 5, f, false, 5, lens); // 1020..1023, 1024
        got = 0;
        while (got < 5) {
            assert(hca.ethernet_ip_rx_poll(q));
            while (take(hca, q)) {
                assert(obytes == lens[got]);
                ++got;
            }
        }
        assert(rx.consumer == 1025 && rx.cqe_blocks == 2 && rx.cqe_block_packets == 17 && !rx.fault);
        hca.ethernet_ip_rx_poll(q);
        assert(rx.consumer == 1025 && !rx.fault);
    }
    { // Refused titles fault the queue: a count of one, and a count above
        // the receives outstanding. Nothing is delivered from either.
        for (uint32_t bad : {1u, 497u, 0u}) {
            Rig rig(true, true, true, true, true);
            Hca &hca = rig.hca;
            auto &q = *rig.q;
            Frame f;
            f.seq = 1;
            f.pay = 100;
            stage_block(hca, q, 0, 2, f, false, bad);
            hca.ethernet_ip_rx_poll(q);
            const auto &rx = q.rx[0];
            assert(rx.fault && rx.cqe_block_refused == 1 && rx.cqe_blocks == 0 && rx.consumer == 0 &&
                   rx.accepted == 0 && !take(hca, q));
        }
    }
    rig_cqe_cap = false;
    { // Without the capability nothing asks for compression, and a title
        // on such a queue is a fault, not a packet.
        Rig rig(true, true, true, true, true);
        Hca &hca = rig.hca;
        auto &q = *rig.q;
        assert(!q.cqe_compress);
        for (const auto &c : sim.cq_compress)
            assert(c.enable == 0 && c.format == 0);
        Frame f;
        f.seq = 1;
        f.pay = 100;
        stage_block(hca, q, 0, 2, f, false, 2);
        hca.ethernet_ip_rx_poll(q);
        assert(q.rx[0].fault && q.rx[0].cqe_block_refused == 1 && !take(hca, q));
    }
    puts("PASS Ethernet completion compression: only deep receive CQs ask "
         "(checksum minis, basic layout), blocks of 3, 20 and 64 expand in "
         "order across arrays, passes and the ring end, consumed slots stay "
         "unowned for the next lap, software merging runs through a block, "
         "bad counts and unrequested titles fault");
}

// The completion compression switch and the enhanced layout. Pinned here:
// what each request creates against each capability, the validity byte that
// replaces the owner bit, arrays after a title and after another array, the
// ring end, a pass budget that ends inside an array, an error completion
// among arrays, the slots an array covers, and refusals.
void ethernet_cqe_compression_switch() {
    using Frame = LroFrame;
    using Rig = LroRig;
    static uint8_t out[cx5::ethernet_rx_frame_limit];
    uint8_t w[9100];
    uint16_t obytes = 0;
    uint8_t oseg = 0;
    cx5::EthernetRxChecksum oclaim;
    auto take = [&](Hca &h, Hca::EthernetQueues &q) {
        obytes = 0;
        oseg = 0;
        oclaim = cx5::EthernetRxChecksum::none;
        return h.ethernet_ip_rx_take(q, out, sizeof out, obytes, &oclaim, &oseg);
    };
    auto slot_at = [&](Hca::EthernetQueues &q, unsigned qi, uint32_t c) {
        return q.rx[qi].cq.buffer.cpu + (c & 511u) * 64;
    };
    // An ordinary completion as an enhanced CQ carries it: the validity byte
    // is the lap, and the owner bit is deliberately the wrong phase, since
    // nothing may read it.
    auto stage_plain = [&](Hca &hca, Hca::EthernetQueues &q, unsigned qi, const Frame &f, uint16_t *len = nullptr) {
        const uint32_t c = q.rx[qi].consumer;
        const uint16_t l = lro_build(w, hca.mac, f);
        if (len) *len = l;
        stage_lro_frame(q, qi, 0, w, l, 0x06, 0x48, 0, 9);
        auto *e = slot_at(q, qi, c);
        e[62] = uint8_t(c >> 9);
        e[63] ^= 1;
    };
    // A mini array of n packets at the consumer: frame k in the buffer of
    // receive k, its length in mini-entry k, the count less one in the
    // opcode bits. The slots after it are left as they were.
    auto stage_array = [&](Hca &hca, Hca::EthernetQueues &q, unsigned qi, unsigned n, const Frame &first,
                           bool contiguous, uint16_t *lens = nullptr, unsigned count_field = 0) {
        auto &rx = q.rx[qi];
        const uint32_t c = rx.consumer, h = rx.harvest;
        auto *e = slot_at(q, qi, c);
        memset(e, 0, 64);
        for (unsigned k = 0; k < n && k < 7; ++k) {
            Frame f = first;
            f.seq = contiguous ? first.seq + k * first.pay : first.seq + k * 100000u;
            if (!contiguous) {
                f.pay = uint16_t(first.pay + k);
                f.flags = 0x18;
            }
            const uint16_t len = lro_build(w, hca.mac, f);
            if (lens) lens[k] = len;
            const uint64_t dma = cx5::read_be64(rx.rq_page.cpu + ((h + k) & 511u) * cx5::ethernet_rx_stride + 8);
            memcpy(rx.pool.cpu + (dma - rx.pool.dma), w, len);
            e[k * 8] = 0xab;
            e[k * 8 + 1] = 0xcd;
            cx5::write_be32(e + k * 8 + 4, len);
        }
        e[62] = uint8_t(c >> 9);
        e[63] = uint8_t((((count_field ? count_field : n) - 1) << 4) | 0x0c);
    };
    struct Asked {
        uint8_t request;
        bool cap, enhanced;
        unsigned enable, layout;
    };
    // Request against capability: nothing without the capability or when
    // asked for none; the enhanced layout only when asked for the device's
    // own choice on a device that reports it; the format is always checksum.
    for (const Asked &a : {Asked{0, true, true, 0, 0}, Asked{1, true, true, 1, 1}, Asked{1, true, false, 1, 0},
                           Asked{2, true, true, 1, 0}, Asked{2, true, false, 1, 0}, Asked{1, false, true, 0, 0},
                           Asked{2, false, false, 0, 0}}) {
        rig_cqe_cap = a.cap;
        rig_cqe_enhanced = a.enhanced;
        rig_cqe_request = a.request;
        Rig rig(true, true, true, true, true);
        auto &q = *rig.q;
        assert(q.cqe_compress == (a.enable != 0) && q.cqe_cap == a.cap && q.cqe_cap_enhanced == (a.cap && a.enhanced));
        assert(unsigned(q.cqe_layout) == (a.enable ? a.layout + 1 : 0));
        unsigned deep = 0;
        for (size_t i = 0; i < sim.cq_logs.size(); ++i) {
            const auto &c = sim.cq_compress[i];
            if (sim.cq_logs[i] == 9) {
                assert(c.enable == a.enable && c.format == a.enable && c.layout == a.layout);
                ++deep;
            } else
                assert(c.enable == 0 && c.format == 0 && c.layout == 0);
        }
        assert(deep == q.rx_count);
        // Only an enhanced CQ starts with the validity byte that no early
        // lap has; every CQ starts unowned.
        for (unsigned i = 0; i < 512; ++i)
            assert(slot_at(q, 0, i)[63] == 0xf1 && slot_at(q, 0, i)[62] == (a.layout ? 0xff : 0x00));
    }
    { // Asked for none: ordinary completions as ever, and a title is a fault.
        rig_cqe_cap = true;
        rig_cqe_enhanced = false;
        rig_cqe_request = cx5::ethernet_cqe_request_off;
        Rig rig(true, true, true, true, true);
        Hca &hca = rig.hca;
        auto &q = *rig.q;
        Frame a;
        a.pay = 64;
        a.flags = 0x18;
        const uint16_t la = lro_build(w, hca.mac, a);
        stage_lro_frame(q, 0, 0, w, la, 0x06, 0x48, 0, 9);
        assert(hca.ethernet_ip_rx_poll(q) && take(hca, q) && obytes == la && q.rx[0].cqe_blocks == 0);
        auto *e = slot_at(q, 0, q.rx[0].consumer);
        ethernet_completion(q.rx[0].cq, q.rx[0].consumer, 2, uint16_t(q.rx[0].harvest), 2, 9);
        e[63] |= 0x0c;
        hca.ethernet_ip_rx_poll(q);
        assert(q.rx[0].fault && q.rx[0].cqe_block_refused == 1 && q.rx[0].consumer == 1 && !take(hca, q));
    }
    rig_cqe_cap = rig_cqe_enhanced = true;
    rig_cqe_request = cx5::ethernet_cqe_request_device;
    { // A title, an array of seven, an array of three with no title between
        // them, then an ordinary completion: eleven packets in order, the
        // verdict from the title, the title itself delivered once.
        Rig rig(true, true, true, true, true);
        Hca &hca = rig.hca;
        auto &q = *rig.q;
        const auto &rx = q.rx[0];
        // Nothing is ready on a new CQ, whatever its owner bits say.
        for (unsigned i = 0; i < 512; ++i)
            slot_at(q, 0, i)[63] = 0x20;
        hca.ethernet_ip_rx_poll(q);
        assert(rx.consumer == 0 && rx.completions == 0 && !rx.fault);
        Frame t;
        t.seq = 10;
        t.pay = 64;
        t.flags = 0x18;
        uint16_t lt = 0, lens[7], more[3], lz = 0;
        stage_plain(hca, q, 0, t, &lt);
        assert(hca.ethernet_ip_rx_poll(q) && rx.consumer == 1 && rx.cqe_block.title_behind);
        Frame f;
        f.seq = 500000;
        f.pay = 200;
        stage_array(hca, q, 0, 7, f, false, lens);
        while (rx.completions < 8)
            assert(hca.ethernet_ip_rx_poll(q));
        assert(rx.consumer == 8 && rx.harvest == 8 && rx.cqe_blocks == 1 && rx.cqe_block_packets == 7 &&
               rx.cqe_block.left == 0 && !rx.cqe_block.title_behind && !rx.fault);
        // The device wrote slot 1 only; the six it skipped carry this lap's
        // validity byte now, and no owner byte was touched.
        for (uint32_t c = 1; c < 8; ++c)
            assert(slot_at(q, 0, c)[62] == 0 && (c == 1 || slot_at(q, 0, c)[63] == 0x20));
        hca.ethernet_ip_rx_poll(q);
        assert(rx.consumer == 8 && !rx.fault); // slot 8 still has 0xff
        Frame g;
        g.seq = 9000000;
        g.pay = 300;
        stage_array(hca, q, 0, 3, g, false, more);
        while (rx.completions < 11)
            assert(hca.ethernet_ip_rx_poll(q));
        Frame z;
        z.seq = 99;
        z.pay = 64;
        z.flags = 0x18;
        stage_plain(hca, q, 0, z, &lz);
        assert(hca.ethernet_ip_rx_poll(q));
        assert(rx.consumer == 12 && rx.harvest == 12 && rx.accepted == 12 && rx.queued == 12 && rx.csum_ipv4 == 12 &&
               rx.cqe_blocks == 2 && rx.cqe_block_packets == 10 && rx.cqe_block_refused == 0 && rx.malformed == 0 &&
               rx.cqe_block.title_behind && !rx.fault);
        assert(rx.producer - rx.harvest == 464);
        assert(take(hca, q) && obytes == lt && cx5::read_be32(out + 14 + 20 + 4) == 10);
        for (unsigned k = 0; k < 7; ++k)
            assert(take(hca, q) && obytes == lens[k] && oclaim == cx5::EthernetRxChecksum::ipv4 &&
                   cx5::read_be32(out + 14 + 20 + 4) == 500000u + k * 100000u);
        for (unsigned k = 0; k < 3; ++k)
            assert(take(hca, q) && obytes == more[k] && cx5::read_be32(out + 14 + 20 + 4) == 9000000u + k * 100000u);
        assert(take(hca, q) && obytes == lz && cx5::read_be32(out + 14 + 20 + 4) == 99);
        assert(!take(hca, q));
    }
    { // In-order segments in an array merge in software with their title.
        Rig rig(true, true, true, true, true);
        Hca &hca = rig.hca;
        auto &q = *rig.q;
        Frame f;
        f.seq = 4000;
        f.pay = 1448;
        stage_plain(hca, q, 1, f);
        assert(hca.ethernet_ip_rx_poll(q));
        Frame n = f;
        n.seq = 4000 + 1448;
        stage_array(hca, q, 1, 5, n, true);
        while (q.rx[1].completions < 6)
            assert(hca.ethernet_ip_rx_poll(q));
        const auto &rx = q.rx[1];
        assert(rx.accepted == 6 && rx.cqe_block_packets == 5 && rx.lro_segments >= 5 && !rx.fault);
        unsigned bytes = 0, frames = 0;
        while (take(hca, q)) {
            bytes += obytes - (14 + 20 + 20);
            ++frames;
        }
        assert(bytes == 6 * 1448 && frames <= 2);
    }
    { // The pass budget ends inside an array: the rest comes in later
        // passes, nothing lost or repeated. Queue 0 alone gets the whole
        // ring's space, so a small budget is forced through the policy cap.
        Rig rig(true, true, true, true, true);
        Hca &hca = rig.hca;
        auto &q = *rig.q;
        const auto &rx = q.rx[0];
        q.rx_poll_policy.budget_cap = 3;
        Frame t;
        t.seq = 10;
        t.pay = 64;
        t.flags = 0x18;
        stage_plain(hca, q, 0, t);
        Frame f;
        f.seq = 500000;
        f.pay = 200;
        uint16_t lens[7];
        assert(hca.ethernet_ip_rx_poll(q) && take(hca, q));
        stage_array(hca, q, 0, 7, f, false, lens);
        assert(hca.ethernet_ip_rx_poll(q));
        assert(rx.completions == 4 && rx.consumer == 4 && rx.cqe_block.left == 4 && rx.cqe_blocks == 1);
        // The device may already have written the slot after the array.
        Frame z;
        z.seq = 99;
        z.pay = 64;
        z.flags = 0x18;
        uint16_t lz = lro_build(w, hca.mac, z);
        {
            const uint64_t dma = cx5::read_be64(q.rx[0].rq_page.cpu + (8u & 511u) * cx5::ethernet_rx_stride + 8);
            memcpy(q.rx[0].pool.cpu + (dma - q.rx[0].pool.dma), w, lz);
            ethernet_completion(q.rx[0].cq, 8, lz, 8, 2, 9);
            auto *e = slot_at(q, 0, 8);
            e[28] = 0x06;
            e[29] = 0x48;
        }
        unsigned got = 0, passes = 1;
        while (got < 8) {
            while (take(hca, q)) {
                if (got < 7)
                    assert(obytes == lens[got] && cx5::read_be32(out + 14 + 20 + 4) == 500000u + got * 100000u);
                else
                    assert(obytes == lz && cx5::read_be32(out + 14 + 20 + 4) == 99);
                ++got;
            }
            if (got < 8) {
                assert(hca.ethernet_ip_rx_poll(q));
                ++passes;
            }
            assert(passes < 16);
        }
        assert(passes >= 3 && rx.consumer == 9 && rx.harvest == 9 && rx.cqe_blocks == 1 && rx.cqe_block_packets == 7 &&
               rx.cqe_block.left == 0 && rx.cqe_block.title_behind && !rx.fault);
    }
    { // Ring end and laps. An array that covers slots 509..511 and 0..2,
        // then a lap later the slots it covered are not taken for
        // completions until the device writes them, in the next lap's
        // validity byte.
        Rig rig(true, true, true, true, true);
        Hca &hca = rig.hca;
        auto &q = *rig.q;
        const auto &rx = q.rx[0];
        Frame p;
        p.pay = 64;
        p.flags = 0x18;
        for (unsigned i = 0; i < 509; ++i) {
            p.seq = i * 1000u;
            stage_plain(hca, q, 0, p);
            assert(hca.ethernet_ip_rx_poll(q));
            assert(take(hca, q));
        }
        Frame f;
        f.seq = 900000;
        f.pay = 120;
        uint16_t lens[7];
        stage_array(hca, q, 0, 6, f, false, lens); // 509, 510, 511, 512, 513, 514
        unsigned got = 0;
        while (got < 6) {
            assert(hca.ethernet_ip_rx_poll(q));
            while (take(hca, q)) {
                assert(obytes == lens[got] && cx5::read_be32(out + 14 + 20 + 4) == 900000u + got * 100000u);
                ++got;
            }
        }
        assert(rx.consumer == 515 && rx.harvest == 515 && rx.cqe_block_packets == 6 && !rx.fault);
        for (uint32_t c = 509; c < 512; ++c)
            assert(slot_at(q, 0, c)[62] == 0);
        for (uint32_t c = 512; c < 515; ++c)
            assert(slot_at(q, 0, c)[62] == 1);
        // Slot 3 holds lap 0's completion: not lap 1's.
        hca.ethernet_ip_rx_poll(q);
        assert(rx.consumer == 515 && !rx.fault && !take(hca, q));
        for (unsigned i = 0; i < 506; ++i) { // 515..1020
            p.seq = i * 1000u;
            stage_plain(hca, q, 0, p);
            assert(hca.ethernet_ip_rx_poll(q));
            assert(take(hca, q));
        }
        assert(rx.consumer == 1021);
        // 1021..1023 were covered by the array in lap 0 and hold lap 0's
        // byte; lap 1 has nothing there yet.
        hca.ethernet_ip_rx_poll(q);
        assert(rx.consumer == 1021 && !rx.fault && !take(hca, q));
        stage_array(hca, q, 0, 5, f, false, lens); // 1021..1023, 1024, 1025
        got = 0;
        while (got < 5) {
            assert(hca.ethernet_ip_rx_poll(q));
            while (take(hca, q)) {
                assert(obytes == lens[got]);
                ++got;
            }
        }
        assert(rx.consumer == 1026 && rx.cqe_blocks == 2 && rx.cqe_block_packets == 11 && !rx.fault);
        assert(slot_at(q, 0, 1023)[62] == 1 && slot_at(q, 0, 1024)[62] == 2 && slot_at(q, 0, 1025)[62] == 2);
        hca.ethernet_ip_rx_poll(q);
        assert(rx.consumer == 1026 && !rx.fault);
    }
    { // An error completion after an array faults the queue where it
        // stands: the array's packets are delivered, nothing after them.
        Rig rig(true, true, true, true, true);
        Hca &hca = rig.hca;
        auto &q = *rig.q;
        const auto &rx = q.rx[0];
        Frame t;
        t.seq = 10;
        t.pay = 64;
        t.flags = 0x18;
        stage_plain(hca, q, 0, t);
        assert(hca.ethernet_ip_rx_poll(q) && take(hca, q));
        Frame f;
        f.seq = 500000;
        f.pay = 200;
        uint16_t lens[7];
        stage_array(hca, q, 0, 4, f, false, lens);
        // Slot 5: a responder error completion (opcode 14) for receive 5.
        ethernet_completion(q.rx[0].cq, 5, 0, 5, 14, 9);
        while (!rx.fault)
            hca.ethernet_ip_rx_poll(q);
        assert(rx.consumer == 5 && rx.harvest == 5 && rx.cqe_block_packets == 4 && rx.malformed == 1 &&
               rx.cqe_block_refused == 0);
        for (unsigned k = 0; k < 4; ++k)
            assert(take(hca, q) && obytes == lens[k]);
        assert(!take(hca, q));
        // An array after the error is not read either.
        stage_array(hca, q, 0, 2, f, false);
        assert(!hca.ethernet_ip_rx_poll(q) && rx.consumer == 5 && rx.cqe_blocks == 1);
    }
    { // Refusals fault the queue: an array before any title, one of eight
        // entries, and one of more packets than receives are outstanding.
        for (unsigned bad = 0; bad < 3; ++bad) {
            Rig rig(true, true, true, true, true);
            Hca &hca = rig.hca;
            auto &q = *rig.q;
            auto &rx = q.rx[0];
            Frame t;
            t.seq = 10;
            t.pay = 64;
            t.flags = 0x18;
            Frame f;
            f.seq = 1;
            f.pay = 100;
            uint32_t expect = 0;
            if (bad) {
                stage_plain(hca, q, 0, t);
                assert(hca.ethernet_ip_rx_poll(q) && take(hca, q));
                expect = 1;
            }
            if (bad == 2) rx.producer = rx.harvest + 3; // as if three receives were posted
            stage_array(hca, q, 0, bad == 1 ? 7 : 4, f, false, nullptr, bad == 1 ? 8 : 0);
            hca.ethernet_ip_rx_poll(q);
            assert(rx.fault && rx.cqe_block_refused == 1 && rx.cqe_blocks == 0 && rx.consumer == expect &&
                   rx.accepted == expect && !take(hca, q));
        }
    }
    { // Asked for the basic layout on the same device: titles and owner
        // bits, as on a device without the enhanced layout.
        rig_cqe_request = cx5::ethernet_cqe_request_basic;
        Rig rig(true, true, true, true, true);
        auto &q = *rig.q;
        assert(q.cqe_layout == cx5::EthernetCqeLayout::basic && q.cqe_cap_enhanced);
    }
    rig_cqe_cap = rig_cqe_enhanced = false;
    rig_cqe_request = cx5::ethernet_cqe_request_basic;
    puts("PASS Ethernet completion compression switch: none, the device's layout or basic by request and "
         "capability; enhanced layout reads the validity byte, expands arrays after a title and after an array, "
         "across the pass budget and the ring end, stamps the slots an array covers, faults on an error "
         "completion, an untitled array, eight entries and more packets than receives");
}

// IPv6 TCP in the software merge: exact aggregates, one-field mismatch rows,
// ineligible frames, jumbo limits, and random IPv4 and IPv6 streams on one
// queue whose delivered bytes must equal what was sent.
struct Lro6Frame {
    uint32_t seq = 100000, ack = 90000, tsval = 0x11223344, tsecr = 0x55667788, label = 0xabcde;
    uint16_t pay = 60, win = 65535, sport = 40000, dport = 443;
    uint8_t hop = 64, traffic = 0, flags = 0x10, next = 6, src_last = 1, dst_last = 2, src_first = 0xfe;
    bool ts = false;
};
bool lro6_sums_ok(const uint8_t *ip) {
    const uint16_t tlen = uint16_t((ip[4] << 8) | ip[5]);
    uint8_t ph[4] = {0, 6, uint8_t(tlen >> 8), uint8_t(tlen)};
    return lro_fold(lro_add(lro_add(lro_add(0, ip + 8, 32), ph, 4), ip + 40, tlen)) == 0xffff;
}
uint16_t lro6_build(uint8_t *w, const uint8_t mac[6], const Lro6Frame &f) {
    const uint16_t th = f.ts ? 32 : 20, tlen = uint16_t(th + f.pay), l2 = uint16_t(54 + tlen);
    memset(w, 0, l2);
    memcpy(w, mac, 6);
    w[6] = 0x02;
    w[11] = 0x09;
    w[12] = 0x86;
    w[13] = 0xdd;
    uint8_t *ip = w + 14, *tcp = ip + 40;
    cx5::write_be32(ip, 0x60000000u | (uint32_t(f.traffic) << 20) | f.label);
    ip[4] = uint8_t(tlen >> 8);
    ip[5] = uint8_t(tlen);
    ip[6] = f.next;
    ip[7] = f.hop;
    ip[8] = f.src_first;
    ip[9] = 0x80;
    ip[23] = f.src_last;
    ip[24] = 0xfe;
    ip[25] = 0x80;
    ip[39] = f.dst_last;
    tcp[0] = uint8_t(f.sport >> 8);
    tcp[1] = uint8_t(f.sport);
    tcp[2] = uint8_t(f.dport >> 8);
    tcp[3] = uint8_t(f.dport);
    cx5::write_be32(tcp + 4, f.seq);
    cx5::write_be32(tcp + 8, f.ack);
    tcp[12] = uint8_t((th / 4) << 4);
    tcp[13] = f.flags;
    tcp[14] = uint8_t(f.win >> 8);
    tcp[15] = uint8_t(f.win);
    if (f.ts) {
        tcp[20] = 1;
        tcp[21] = 1;
        tcp[22] = 8;
        tcp[23] = 10;
        cx5::write_be32(tcp + 24, f.tsval);
        cx5::write_be32(tcp + 28, f.tsecr);
    }
    for (uint16_t i = 0; i < f.pay; ++i)
        tcp[th + i] = uint8_t(f.seq + i);
    uint8_t ph[4] = {0, 6, uint8_t(tlen >> 8), uint8_t(tlen)};
    const uint16_t t = uint16_t(~lro_fold(lro_add(lro_add(lro_add(0, ip + 8, 32), ph, 4), tcp, tlen)) & 0xffff);
    tcp[16] = uint8_t(t >> 8);
    tcp[17] = uint8_t(t);
    return l2;
}
void ethernet_lro_software_ipv6() {
    using Frame = Lro6Frame;
    using Rig = LroRig;
    constexpr uint8_t tcp6 = 0x44, udp6 = 0x24; // CQE header types
    const auto v4 = cx5::EthernetRxChecksum::ipv4, v6 = cx5::EthernetRxChecksum::ipv6;
    static uint8_t out[cx5::ethernet_rx_frame_limit], w[9100], r[9100];
    uint16_t obytes = 0;
    uint8_t oseg = 0;
    cx5::EthernetRxChecksum oclaim;
    auto stage = [&](Hca::EthernetQueues &q, unsigned i, const uint8_t *f, uint16_t len, uint8_t type = 0x44,
                     uint8_t ok = 0x06) {
        stage_lro_frame(q, 0, i, f, len, ok, type, 0, 9);
    };
    auto take = [&](Rig &rig) {
        obytes = 0;
        oseg = 0;
        oclaim = cx5::EthernetRxChecksum::none;
        return rig.hca.ethernet_ip_rx_take(*rig.q, out, sizeof out, obytes, &oclaim, &oseg);
    };
    // One aggregate built from `n` frames starting at `first`: every header
    // byte the merge may not change is the first frame's.
    auto check = [&](Rig &rig, const Frame &first, unsigned segs, uint32_t payload, bool psh) {
        const uint16_t th = first.ts ? 32 : 20;
        assert(oseg == segs && oclaim == v6 && obytes == 54u + th + payload);
        lro6_build(r, rig.hca.mac, first);
        const uint8_t *ip = out + 14, *tcp = ip + 40;
        assert(!memcmp(out, r, 18) && !memcmp(out + 20, r + 20, 34)); // all but the length
        assert(uint32_t((ip[4] << 8) | ip[5]) == th + payload && lro6_sums_ok(ip));
        assert(!memcmp(tcp, r + 54, 12) && tcp[12] == r[54 + 12] && !memcmp(tcp + 14, r + 54 + 14, 2) &&
               !memcmp(tcp + 18, r + 54 + 18, th - 18u));
        assert(tcp[13] == (psh ? 0x18 : 0x10));
        for (uint32_t i = 0; i < payload; ++i)
            assert(tcp[th + i] == uint8_t(first.seq + i));
    };
    { // Plain pair, a sequence wrap, then timestamps with a short pushed tail.
        Rig rig(true, true, true, true, true);
        auto &q = *rig.q;
        for (uint32_t seq : {0x0A0B0C0Du, 0xFFFFFFC0u}) {
            Frame a;
            a.seq = seq;
            a.traffic = 0xb9;
            Frame b = a;
            b.seq += 60;
            stage(q, 0, w, lro6_build(w, rig.hca.mac, a));
            stage(q, 1, w, lro6_build(w, rig.hca.mac, b));
            assert(rig.hca.ethernet_ip_rx_poll(q) && take(rig));
            check(rig, a, 2, 120, false);
            assert(!take(rig));
        }
        Frame a;
        a.ts = true;
        a.pay = 1428;
        Frame b = a;
        b.seq += 1428;
        Frame c = b;
        c.seq += 1428;
        c.pay = 39;
        c.flags = 0x18; // odd length
        unsigned i = 0;
        for (const Frame &f : {a, b, c})
            stage(q, i++, w, lro6_build(w, rig.hca.mac, f));
        assert(rig.hca.ethernet_ip_rx_poll(q) && take(rig));
        check(rig, a, 3, 2895, true);
        assert(!take(rig));
        const auto &rx = q.rx[0];
        assert(rx.accepted == 7 && rx.queued == 3 && rx.lro_aggregates == 3 && rx.lro_segments == 7 &&
               rx.csum_ipv6 == 3 && !rx.csum_ipv4 && !rx.malformed && !rx.lro_rejected && !rx.dropped);
    }
    { // One changed condition per row: nothing merges, and both frames are
        // delivered byte for byte in order.
        struct Row {
            void (*change)(Frame &);
            uint8_t type, ok;
        };
        const Row rows[] = {{[](Frame &f) { f.traffic = 1; }, tcp6, 6},
                            {[](Frame &f) { f.label ^= 1; }, tcp6, 6},
                            {[](Frame &f) { f.label ^= 0x80000; }, tcp6, 6},
                            {[](Frame &f) { f.hop = 63; }, tcp6, 6},
                            {[](Frame &f) { f.src_first = 0xfd; }, tcp6, 6},
                            {[](Frame &f) { f.src_last = 9; }, tcp6, 6},
                            {[](Frame &f) { f.dst_last = 9; }, tcp6, 6},
                            {[](Frame &f) { f.sport++; }, tcp6, 6},
                            {[](Frame &f) { f.dport++; }, tcp6, 6},
                            {[](Frame &f) { f.ack++; }, tcp6, 6},
                            {[](Frame &f) { f.win--; }, tcp6, 6},
                            {[](Frame &f) { f.seq++; }, tcp6, 6},
                            {[](Frame &f) { f.seq -= 60; }, tcp6, 6},
                            {[](Frame &f) { f.pay = 61; }, tcp6, 6},
                            {[](Frame &f) { f.ts = true; }, tcp6, 6},
                            {[](Frame &f) { f.next = 44; }, tcp6, 6},
                            {[](Frame &f) { f.next = 0; }, tcp6, 6},
                            {[](Frame &f) { f.flags = 0x11; }, tcp6, 6},
                            {[](Frame &f) { f.flags = 0x14; }, tcp6, 6},
                            {[](Frame &f) { f.flags = 0x12; }, tcp6, 6},
                            {[](Frame &f) { f.flags = 0x30; }, tcp6, 6},
                            {[](Frame &f) { f.flags = 0x50; }, tcp6, 6},
                            {[](Frame &f) { f.flags = 0x90; }, tcp6, 6},
                            {[](Frame &f) { f.flags = 0x00; }, tcp6, 6},
                            {[](Frame &f) { f.pay = 0; }, tcp6, 6},
                            {[](Frame &) {}, udp6, 6},
                            {[](Frame &) {}, 0x48, 6}, // UDP, IPv4 label
                            {[](Frame &) {}, tcp6, 2},
                            {[](Frame &) {}, tcp6, 4},                  // L4 or L3 not ok
                            {[](Frame &) {}, uint8_t(tcp6 | 0x80), 6}}; // hardware fragment
        unsigned count = 0;
        for (const Row &row : rows) {
            Rig rig(true, true, true, true, true);
            auto &q = *rig.q;
            Frame a, b = a;
            b.seq += 60;
            row.change(b);
            const uint16_t la = lro6_build(w, rig.hca.mac, a);
            stage(q, 0, w, la);
            const uint16_t lb = lro6_build(w, rig.hca.mac, b);
            stage(q, 1, w, lb, row.type, row.ok);
            assert(rig.hca.ethernet_ip_rx_poll(q));
            lro6_build(r, rig.hca.mac, a);
            assert(take(rig) && obytes == la && !oseg && oclaim == v6 && !memcmp(out, r, la));
            lro6_build(r, rig.hca.mac, b);
            assert(take(rig) && obytes == lb && !oseg && !memcmp(out, r, lb));
            assert(!take(rig) && !q.rx[0].lro_aggregates);
            ++count;
        }
        assert(count == 30);
    }
    { // Timestamps must match too; a payload length past the received bytes
        // is ineligible; bytes after the declared length never enter a merge.
        Rig rig(true, true, true, true, true);
        auto &q = *rig.q;
        Frame a;
        a.ts = true;
        Frame b = a;
        b.seq += 60;
        b.tsval++;
        stage(q, 0, w, lro6_build(w, rig.hca.mac, a));
        stage(q, 1, w, lro6_build(w, rig.hca.mac, b));
        assert(rig.hca.ethernet_ip_rx_poll(q) && take(rig) && !oseg && take(rig) && !oseg && !take(rig));
        Frame c, d = c;
        d.seq += 60;
        const uint16_t lc = lro6_build(w, rig.hca.mac, c);
        stage(q, 0, w, lc);
        const uint16_t ld = lro6_build(w, rig.hca.mac, d);
        stage(q, 1, w, uint16_t(ld - 1));
        assert(rig.hca.ethernet_ip_rx_poll(q) && take(rig) && !oseg && obytes == lc);
        assert(take(rig) && !oseg && obytes == ld - 1 && !take(rig));
        lro6_build(w, rig.hca.mac, c);
        memset(w + lc, 0xEE, 4);
        stage(q, 0, w, uint16_t(lc + 4));
        lro6_build(w, rig.hca.mac, d);
        memset(w + ld, 0xEE, 4);
        stage(q, 1, w, uint16_t(ld + 4));
        assert(rig.hca.ethernet_ip_rx_poll(q) && take(rig));
        check(rig, c, 2, 120, false);
        assert(!take(rig));
    }
    { // Jumbo: 8,928-byte segments stop at seven, below 65,280 bytes.
        Rig rig(true, true, true, true, true);
        auto &q = *rig.q;
        Frame a;
        a.ts = true;
        a.pay = 8928;
        for (unsigned i = 0; i < 9; ++i) {
            Frame f = a;
            f.seq += i * 8928u;
            const uint16_t l = lro6_build(w, rig.hca.mac, f);
            assert(l == 9014);
            stage(q, i, w, l);
        }
        assert(rig.hca.ethernet_ip_rx_poll(q) && take(rig));
        check(rig, a, 7, 7 * 8928, false);
        Frame rest = a;
        rest.seq += 7 * 8928u;
        assert(take(rig));
        check(rig, rest, 2, 2 * 8928, false);
        assert(!take(rig));
    }
    { // Random IPv4 and IPv6 streams interleaved on one queue. Whatever is
        // merged, each stream's payload arrives complete, once and in order.
        Rig rig(true, true, true, true, true);
        auto &q = *rig.q;
        uint32_t rng = 0x12345678;
        auto next = [&](uint32_t n) {
            rng ^= rng << 13;
            rng ^= rng >> 17;
            rng ^= rng << 5;
            return rng % n;
        };
        uint32_t sent[2] = {0xFFFF0000u, 0xFFFE0000u}, got[2] = {sent[0], sent[1]};
        unsigned frames = 0, merged[2] = {0, 0}, family = 0;
        for (unsigned burst = 0; burst < 400; ++burst) {
            const unsigned n = 1 + next(32);
            uint16_t size = uint16_t(40 + next(3000));
            for (unsigned i = 0; i < n; ++i) {
                if (!next(6)) family = next(2);
                if (!next(5)) size = uint16_t(40 + next(3000));
                const uint8_t flags = next(9) ? 0x10 : 0x18;
                uint16_t len;
                if (family) {
                    Frame f;
                    f.seq = sent[1];
                    f.pay = size;
                    f.ts = true;
                    f.flags = flags;
                    len = lro6_build(w, rig.hca.mac, f);
                    stage(q, i, w, len, tcp6);
                } else {
                    LroFrame f;
                    f.seq = sent[0];
                    f.pay = size;
                    f.ts = true;
                    f.flags = flags;
                    len = lro_build(w, rig.hca.mac, f);
                    stage(q, i, w, len, 0x48);
                }
                sent[family] += size;
                ++frames;
            }
            assert(rig.hca.ethernet_ip_rx_poll(q));
            while (take(rig)) {
                const unsigned six = out[12] == 0x86;
                const uint8_t *ip = out + 14, *tcp = ip + (six ? 40 : 20);
                assert(oclaim == (six ? v6 : v4) && (six ? lro6_sums_ok(ip) : lro_sums_ok(ip)));
                assert(cx5::read_be32(tcp + 4) == got[six]);
                const uint8_t *end = out + obytes;
                for (const uint8_t *p = tcp + 32; p < end; ++p)
                    assert(*p == uint8_t(got[six]++));
                if (oseg) ++merged[six];
            }
            assert(got[0] == sent[0] && got[1] == sent[1]);
        }
        const auto &rx = q.rx[0];
        assert(rx.accepted == frames && merged[0] > 100 && merged[1] > 100 && !rx.dropped && !rx.malformed &&
               !rx.lro_seal_failures);
    }
    puts("PASS software LRO over IPv6: exact aggregates, 30 refusal rows, "
         "timestamp, truncation and trailing-byte cases, the jumbo limit, and "
         "random mixed IPv4/IPv6 streams delivered byte-exact");
}

// 48-segment merge: a deep software-LRO queue posts 464 of its 512
// receives, so a harvested buffer stays untouched for 48 completions and one
// aggregate may hold 48 segments. Pinned here: the geometry, a full 64 KiB
// aggregate of 1448-byte segments, the segment and payload limits, and that
// no aggregate is overwritten by a reposted buffer across many ring laps.
void ethernet_lro_gap48() {
    using Frame = LroFrame;
    using Rig = LroRig;
    static uint8_t out[cx5::ethernet_rx_frame_limit];
    uint8_t w[9100];
    uint16_t obytes = 0;
    uint8_t oseg = 0;
    cx5::EthernetRxChecksum oclaim;
    // Two workers, one queue each: worker w polls and takes queue w.
    unsigned lane = 0;
    auto take = [&](Hca &h, Hca::EthernetQueues &q) {
        obytes = 0;
        oseg = 0;
        oclaim = cx5::EthernetRxChecksum::none;
        return h.ethernet_ip_rx_take_shard(q, lane, out, sizeof out, obytes, &oclaim, &oseg);
    };
    // One in-order run of n segments on queue qi, staged ahead of the poll.
    auto stage_run = [&](Hca &hca, Hca::EthernetQueues &q, unsigned qi, unsigned n, uint32_t seq, uint16_t pay,
                         bool psh_last) {
        for (unsigned k = 0; k < n; ++k) {
            Frame f;
            f.seq = seq + k * pay;
            f.pay = pay;
            if (psh_last && k + 1 == n) f.flags = 0x18;
            const uint16_t l = lro_build(w, hca.mac, f);
            stage_lro_frame(q, qi, k, w, l, 0x06, 0x48, 0, 9);
        }
    };
    auto check = [&](uint32_t seq, unsigned segs, uint16_t pay) {
        const uint32_t total = uint32_t(pay) * segs;
        assert(oseg == (segs > 1 ? segs : 0) && obytes == uint16_t(14 + 20 + 20 + total) &&
               oclaim == cx5::EthernetRxChecksum::ipv4);
        assert(cx5::read_be32(out + 14 + 20 + 4) == seq && lro_sums_ok(out + 14));
        for (uint32_t i = 0; i < total; ++i)
            assert(out[14 + 20 + 20 + i] == uint8_t(seq + i));
    };
    auto drain = [&](Hca &hca, Hca::EthernetQueues &q, unsigned qi, uint32_t until) {
        unsigned passes = 0;
        lane = qi;
        while (q.rx[qi].completions < until) {
            assert(hca.ethernet_ip_rx_poll_shard(q, qi, 2, nullptr));
            assert(++passes < 64);
        }
    };
    // The managed MTU-1500 generation polls up to 64 completions a pass; the
    // default 32 would end every aggregate at 32 segments.
    auto cap64 = [](Hca::EthernetQueues &q) {
        q.rx_poll_policy = cx5::rx_poll_1500_policy();
    };
    { // With the default 32-completion pass a 45-segment burst is two
        // aggregates: the pass boundary seals the first.
        Rig rig(true, true, true, true, true, {}, 1, true, 536, 300, true, false, 0, 0, 2);
        Hca &hca = rig.hca;
        auto &q = *rig.q;
        stage_run(hca, q, 0, 45, 5000, 1448, true);
        drain(hca, q, 0, 45);
        assert(take(hca, q));
        check(5000, 32, 1448);
        assert(take(hca, q));
        check(5000 + 32 * 1448, 13, 1448);
        assert(!take(hca, q));
    }
    { // Geometry: 464 posted, 48 spare, same ring.
        Rig rig(true, true, true, true, true, {}, 1, true, 536, 300, true, false, 0, 0, 2);
        auto &q = *rig.q;
        assert(q.rx[0].geometry.slots() == 512 && q.rx[0].geometry.credits == 464);
        assert(q.rx[0].producer - q.rx[0].harvest == 464);
    }
    { // A 45-segment burst ending in PSH is one 65,160-byte aggregate.
        Rig rig(true, true, true, true, true, {}, 1, true, 536, 300, true, false, 0, 0, 2);
        Hca &hca = rig.hca;
        auto &q = *rig.q;
        cap64(q);
        stage_run(hca, q, 0, 45, 0x10000000, 1448, true);
        drain(hca, q, 0, 45);
        const auto &rx = q.rx[0];
        assert(rx.accepted == 45 && rx.lro_aggregates == 1 && rx.lro_segments == 45 && rx.queued == 1);
        assert(take(hca, q));
        check(0x10000000, 45, 1448);
        assert(!take(hca, q) && rx.producer - rx.harvest == 464);
    }
    { // Small segments stop at 48, the spare-slot count; the 49th starts
        // the next aggregate.
        Rig rig(true, true, true, true, true, {}, 1, true, 536, 300, true, false, 0, 0, 2);
        Hca &hca = rig.hca;
        auto &q = *rig.q;
        cap64(q);
        stage_run(hca, q, 0, 50, 7000, 100, true);
        drain(hca, q, 0, 50);
        assert(take(hca, q));
        check(7000, 48, 100);
        assert(take(hca, q));
        check(7000 + 48 * 100, 2, 100);
        assert(!take(hca, q));
    }
    { // 1448-byte segments stop at 45 on the 65,280-byte payload limit,
        // below the segment limit.
        Rig rig(true, true, true, true, true, {}, 1, true, 536, 300, true, false, 0, 0, 2);
        Hca &hca = rig.hca;
        auto &q = *rig.q;
        cap64(q);
        stage_run(hca, q, 1, 47, 90000, 1448, true);
        drain(hca, q, 1, 47);
        assert(take(hca, q));
        check(90000, 45, 1448);
        assert(take(hca, q));
        check(90000 + 45 * 1448, 2, 1448);
        assert(!take(hca, q));
    }
    { // Many laps of full aggregates: every byte of every aggregate is
        // intact, so no posted buffer was reused under an open aggregate.
        Rig rig(true, true, true, true, true, {}, 1, true, 536, 300, true, false, 0, 0, 2);
        Hca &hca = rig.hca;
        auto &q = *rig.q;
        cap64(q);
        uint32_t seq = 0x7fff0000u, done = 0;
        for (unsigned burst = 0; burst < 60; ++burst) { // 2,700 receives
            stage_run(hca, q, 0, 45, seq, 1448, true);
            done += 45;
            drain(hca, q, 0, done);
            assert(take(hca, q));
            check(seq, 45, 1448);
            assert(!take(hca, q));
            seq += 45 * 1448;
        }
        const auto &rx = q.rx[0];
        assert(rx.harvest == 2700 && rx.producer - rx.harvest == 464 && !rx.fault && rx.lro_aggregates == 60 &&
               rx.lro_segments == 2700 && rx.dropped == 0);
    }
    puts("PASS software LRO 48-segment merge: 464 posted receives, a 45-segment "
         "65,160-byte aggregate, the 48-segment and payload limits, and 60 full "
         "aggregates across five ring laps byte-exact");
}

// The address the system gives the port (a bond gives its members one): the
// port's own rules move to it at their indexes and nothing else moves, a
// refused write puts every rule back, and the software filter and the GID
// follow set_address. The card's own address stays what firmware reported.
__attribute__((noinline)) void ethernet_port_address() {
    reset();
    Hca hca;
    assert(hca.attach_and_start(nullptr, nullptr) && hca.configure_ethernet_mtu(9000));
    Hca::EthernetQueues queues;
    Hca::EthernetSteering steering;
    assert(hca.ethernet_create(queues) && queues.live);
    for (const auto port : sim.tis_lag_ports)
        assert(port == 0); // no queue is told a port unless asked
    assert(!sim.tis_lag_ports.empty());
    uint8_t own[6];
    memcpy(own, hca.mac, 6);
    assert(!memcmp(own, hca.permanent_mac, 6));
    const uint8_t bond[6] = {0x02, 0xaa, 0xbb, 0x01, 0x02, 0x03}, group[6] = {0x01, 0, 0x5e, 1, 2, 3}, nobody[6] = {};
    // No table yet: nothing to move.
    assert(hca.ethernet_readdress(steering, bond) && sim.ftes.empty());
    assert(hca.ethernet_steer(steering, queues, cx5::EthernetSteeringScope::ipv6));
    const auto before = sim.ftes;
    unsigned ours = 0;
    for (const auto &entry : before)
        ours += !memcmp(entry.second.mac, own, 6);
    assert(ours >= 4); // 0x88b5, ARP, IPv4, IPv6 at least
    assert(!hca.ethernet_readdress(steering, group) && !hca.ethernet_readdress(steering, nobody) &&
           !hca.ethernet_readdress(steering, nullptr) && sim.ftes.size() == before.size());
    assert(hca.ethernet_readdress(steering, own)); // the one it has
    auto moved = [&](const uint8_t from[6], const uint8_t to[6]) {
        if (sim.ftes.size() != before.size()) return false;
        for (const auto &entry : before) {
            const auto &now = sim.ftes.at(entry.first);
            if (now.tirn != entry.second.tirn || now.ethertype != entry.second.ethertype ||
                now.ip_protocol != entry.second.ip_protocol)
                return false;
            const bool mine = !memcmp(entry.second.mac, from, 6);
            if (memcmp(now.mac, mine ? to : entry.second.mac, 6)) return false;
        }
        return true;
    };
    assert(moved(own, own));
    // A process's rule for the address is the process's: refused, nothing moved.
    assert(hca.ethernet_process_rule_add(steering, bond, 0, 0x77) && !hca.ethernet_readdress(steering, bond));
    assert(hca.ethernet_process_rule_remove(steering, bond, 0) && moved(own, own));
    assert(hca.ethernet_process_rule_add(steering, bond, cx5::ethernet_ipv4_ethertype, 0x77) &&
           !hca.ethernet_readdress(steering, bond));
    assert(hca.ethernet_process_rule_remove(steering, bond, cx5::ethernet_ipv4_ethertype) && moved(own, own));
    // The second write refused: the first rule goes back, the second is
    // written for the old address again, the failure is the one reported.
    sim.fail_opcode = 0x936;
    sim.fail_nth = 2;
    sim.fail_opcode_attempts = 0;
    assert(!hca.ethernet_readdress(steering, bond) && steering.last_error.firmware_status == 1 &&
           !hca.transport.quarantined);
    sim.fail_opcode = 0;
    sim.fail_nth = 0;
    assert(moved(own, own) && steering.entry_count == 9 && steering.live);
    // Moved; the address in use is set_address's to change, after the rules.
    assert(hca.ethernet_readdress(steering, bond) && moved(own, bond) && !memcmp(hca.mac, own, 6));
    uint8_t first_gid[16];
    memcpy(first_gid, hca.gid, 16);
    assert(!hca.set_address(group) && !hca.set_address(nobody) && !memcmp(hca.mac, own, 6));
    assert(hca.set_address(bond) && !memcmp(hca.mac, bond, 6) && !memcmp(hca.permanent_mac, own, 6));
    assert(hca.gid[0] == 0xfe && hca.gid[1] == 0x80 && hca.gid[8] == (bond[0] ^ 2) && hca.gid[9] == bond[1] &&
           hca.gid[10] == bond[2] && hca.gid[11] == 0xff && hca.gid[12] == 0xfe && !memcmp(hca.gid + 13, bond + 3, 3) &&
           memcmp(hca.gid, first_gid, 16));
    // The solicited-node group the table always has is the card's own.
    uint8_t solicited[6]{};
    cx5::ethernet_solicited_node_mac(own + 3, solicited);
    bool found = false;
    for (const auto &entry : sim.ftes)
        found |= !memcmp(entry.second.mac, solicited, 6) && entry.second.ethertype == cx5::ethernet_ipv6_ethertype;
    assert(found);
    // A table made now is made for the address in use, the group as before.
    assert(hca.ethernet_unsteer(steering) && sim.ftes.empty());
    assert(hca.ethernet_steer(steering, queues, cx5::EthernetSteeringScope::ipv6) && moved(own, bond));
    // The address list of the vport: one unicast address, as firmware has it.
    assert(hca.vport_address_list(bond) && sim.address_lists.size() == 1 &&
           !memcmp(sim.address_lists[0].data(), bond, 6));
    // The port was told at start not to return its own frames; and one that
    // comes back all the same is known by its source.
    assert(hca.local_loopback_off && sim.local_loopback_writes == 1);
    {
        uint8_t frame[14] = {1, 0x80, 0xc2, 0, 0, 2, 2, 0, 0, 0, 0, 9, 0x88, 0x09};
        const uint8_t a[6] = {2, 0, 0, 0, 0, 9}, b[6] = {2, 0, 0, 0, 0, 7};
        assert(cx5::ethernet_own_source(frame, a, b) && cx5::ethernet_own_source(frame, b, a) &&
               !cx5::ethernet_own_source(frame, b, b));
        frame[0] = 0xff;
        assert(!cx5::ethernet_own_source(frame, a, b));
    }
    sim.refuse_address_list = true;
    assert(!hca.vport_address_list(own) && sim.address_lists.size() == 1 && !hca.transport.quarantined);
    sim.refuse_address_list = false;
    // RoCE entry 0 carries the address in use.
    assert(hca.source_gid(true) && !memcmp(sim.roce_address_writes.back().mac, bond, 6) &&
           !memcmp(sim.roce_address_writes.back().address, hca.gid, 16));
    assert(hca.source_gid(false));
    // And back to the card's own.
    assert(hca.ethernet_readdress(steering, own) && hca.set_address(own) && moved(own, own) &&
           !memcmp(hca.gid, first_gid, 16));
    assert(hca.ethernet_unsteer(steering) && hca.ethernet_destroy(queues) && hca.stop() && !sim.buffers &&
           sim.objects.empty());
    puts("PASS port address: own rules move at their indexes, a process's rule or a refused write leaves the table as "
         "it was, "
         "filter, GID and RoCE entry follow, the card's own address and its solicited group stay");
}

// Promiscuous receive for the system: the one entry for what nothing else
// took, to the port's own queues; a process that has the entry keeps it;
// the software filter lets foreign unicast through only meanwhile. And the
// slow-protocols group, which a bond member joins for LACP.
__attribute__((noinline)) void ethernet_promiscuous_receive() {
    {
        reset();
        Hca hca;
        assert(hca.attach_and_start(nullptr, nullptr) && hca.configure_ethernet_mtu(9000));
        Hca::EthernetQueues queues;
        Hca::EthernetSteering steering;
        assert(hca.ethernet_create(queues));
        const uint8_t nobody[6] = {}, slow[6] = {0x01, 0x80, 0xc2, 0, 0, 2};
        assert(!hca.ethernet_promiscuous(steering, true) && !hca.ethernet_promiscuous()); // no table
        assert(hca.ethernet_promiscuous(steering, false));
        assert(hca.ethernet_steer(steering, queues, cx5::EthernetSteeringScope::ipv6));
        const size_t rules = sim.ftes.size();
        assert(hca.ethernet_promiscuous(steering, true) && hca.ethernet_promiscuous() && steering.rest_own);
        assert(sim.ftes.size() == rules + 1 && sim.ftes.at(48).tirn == steering.tir && sim.ftes.at(48).ethertype == 0);
        assert(hca.ethernet_promiscuous(steering, true) && sim.ftes.size() == rules + 1); // once
        // The entry is the system's: a process neither gets it nor removes it.
        assert(!hca.ethernet_process_rule_add(steering, nobody, 0, 0x7a) && sim.ftes.at(48).tirn == steering.tir);
        assert(hca.ethernet_process_rule_remove(steering, nobody, 0) && sim.ftes.count(48) &&
               hca.ethernet_promiscuous());
        assert(hca.ethernet_promiscuous(steering, false) && !hca.ethernet_promiscuous() && !steering.rest_own &&
               sim.ftes.size() == rules);
        // A process has it: the system is refused and the process keeps it.
        assert(hca.ethernet_process_rule_add(steering, nobody, 0, 0x7a) && sim.ftes.at(48).tirn == 0x7a);
        assert(!hca.ethernet_promiscuous(steering, true) && !hca.ethernet_promiscuous() &&
               sim.ftes.at(48).tirn == 0x7a);
        assert(hca.ethernet_promiscuous(steering, false) &&
               sim.ftes.at(48).tirn == 0x7a); // off is not the process's entry
        assert(hca.ethernet_process_rule_remove(steering, nobody, 0) && sim.ftes.size() == rules);
        // A refused write leaves it off.
        sim.fail_opcode = 0x936;
        assert(!hca.ethernet_promiscuous(steering, true) && !hca.ethernet_promiscuous() && !steering.rest_own &&
               sim.ftes.size() == rules);
        sim.fail_opcode = 0;
        // It goes with the table and is not made again by itself.
        assert(hca.ethernet_promiscuous(steering, true) && hca.ethernet_unsteer(steering) && sim.ftes.empty() &&
               !hca.ethernet_promiscuous());
        assert(hca.ethernet_steer(steering, queues, cx5::EthernetSteeringScope::ipv6) && sim.ftes.size() == rules &&
               !steering.rest_own);
        // The slow protocols: one rule for their own type, gone at the leave.
        assert(hca.ethernet_multicast_add(steering, slow) && sim.ftes.size() == rules + 1);
        bool found = false;
        for (const auto &entry : sim.ftes)
            found |= !memcmp(entry.second.mac, slow, 6) && entry.second.ethertype == cx5::ethernet_slow_ethertype &&
                     entry.second.tirn == steering.tir;
        assert(found && hca.ethernet_multicast_add(steering, slow) && sim.ftes.size() == rules + 1);
        assert(hca.ethernet_multicast_remove(steering, slow) && sim.ftes.size() == rules);
        // The stack's list keeps it as one of the extra groups; other link
        // control is still left out.
        {
            cx5_native::ManagedMulticastNormalizer list;
            const uint8_t eapol[6] = {0x01, 0x80, 0xc2, 0, 0, 3};
            list.hca(hca.permanent_mac);
            assert(list.add(eapol) && !list.count() && list.add(slow) && list.count() == 1 &&
                   !memcmp(list.groups()[0], slow, 6) && list.add(slow) && list.count() == 1 && list.valid());
        }
        assert(hca.ethernet_unsteer(steering) && hca.ethernet_destroy(queues) && hca.stop() && !sim.buffers &&
               sim.objects.empty());
    }
    // The software filter: foreign unicast only while promiscuous, the new
    // address and not the old after set_address, the slow protocols always.
    RxPair p;
    p.open();
    Hca &hca = p.hca;
    auto &q = p.q;
    Hca::EthernetSteering steering;
    assert(hca.ethernet_steer(steering, q, cx5::EthernetSteeringScope::ipv6));
    uint8_t out[cx5::ethernet_frame_limit]{};
    uint16_t bytes = 0;
    uint8_t own[6];
    memcpy(own, hca.mac, 6);
    const uint8_t bond[6] = {0x02, 0xaa, 0xbb, 0x01, 0x02, 0x03}, slow[6] = {0x01, 0x80, 0xc2, 0, 0, 2};
    p.inject(0, 60, 0, 0, 2, 0x70);
    set_destination(p, 0, bond);
    assert(hca.ethernet_ip_rx_poll(q) && q.rx[0].malformed_foreign == 1 && !q.rx_ring.count());
    assert(hca.ethernet_promiscuous(steering, true));
    p.inject(0, 60, 0, 0, 2, 0x71);
    set_destination(p, 0, bond);
    assert(hca.ethernet_ip_rx_poll(q) && q.rx[0].malformed_foreign == 1 && q.rx[0].accepted == 1);
    assert(hca.ethernet_ip_rx_take(q, out, sizeof out, bytes) && out[11] == 0x71 && !memcmp(out, bond, 6));
    assert(hca.ethernet_promiscuous(steering, false));
    p.inject(0, 60, 0, 0, 2, 0x72);
    set_destination(p, 0, bond);
    assert(hca.ethernet_ip_rx_poll(q) && q.rx[0].malformed_foreign == 2 && q.rx[0].accepted == 1);
    assert(hca.ethernet_readdress(steering, bond) && hca.set_address(bond));
    p.inject(0, 60, 0, 0, 2, 0x73);
    set_destination(p, 0, bond);
    assert(hca.ethernet_ip_rx_poll(q) && q.rx[0].malformed_foreign == 2 && q.rx[0].accepted == 2);
    assert(hca.ethernet_ip_rx_take(q, out, sizeof out, bytes) && out[11] == 0x73);
    p.inject(0, 60, 0, 0, 2, 0x74);
    set_destination(p, 0, own);
    assert(hca.ethernet_ip_rx_poll(q) && q.rx[0].malformed_foreign == 3 && q.rx[0].accepted == 2);
    p.inject(0, 60, 0, 0, 2, 0x75);
    set_destination(p, 0, slow);
    assert(hca.ethernet_ip_rx_poll(q) && q.rx[0].malformed_foreign == 3 && q.rx[0].accepted == 3);
    assert(hca.ethernet_ip_rx_take(q, out, sizeof out, bytes) && out[11] == 0x75);
    assert(hca.ethernet_ip_stop(q) && hca.ethernet_unsteer(steering) && hca.ethernet_destroy(q) && !q.live);
    assert(hca.stop() && !sim.buffers);
    puts("PASS promiscuous receive and the slow protocols: one entry for the rest to the port's queues, never a "
         "process's, "
         "gone with the table; foreign unicast admitted only meanwhile; the bond's address and 01:80:c2:00:00:02 "
         "admitted");
}

// The card's aggregate: CREATE_LAG by queue affinity with the two mappings,
// MODIFY_LAG selecting only them, DESTROY_LAG; a refusal is reported and
// leaves the device usable; QUERY_LAG says whether one exists. A send queue
// is told its port only when the function was given one.
__attribute__((noinline)) void link_aggregate_commands() {
    reset();
    Hca hca;
    assert(hca.attach_and_start(nullptr, nullptr) && hca.configure_ethernet_mtu(9000));
    cx5::LagState state;
    bool active = true;
    assert(hca.lag_query(state, active) && !active && !state.state); // refused: there is none
    assert(!hca.lag_create(0, 1) && !hca.lag_create(1, 3) && !hca.lag_modify(3, 1) && sim.lag_commands.empty());
    sim.refuse_lag = 0x840;
    assert(!hca.lag_create(1, 2) && !sim.lag_active && hca.transport.last.firmware_status == 3 &&
           hca.transport.last.syndrome == 0x1a6 && !hca.transport.quarantined);
    sim.refuse_lag = 0;
    assert(hca.lag_create(1, 2) && sim.lag_active && sim.lag_commands.size() == 1 &&
           sim.lag_commands[0].opcode == 0x840 && sim.lag_commands[0].affinity_1 == 1 &&
           sim.lag_commands[0].affinity_2 == 2);
    assert(hca.lag_query(state, active) && active && state.state == 1 && state.affinity_1 == 1 &&
           state.affinity_2 == 2 && !state.port_select_mode);
    assert(hca.lag_modify(2, 2) && sim.lag_commands.back().opcode == 0x841 && sim.lag_affinity_1 == 2 &&
           sim.lag_affinity_2 == 2);
    assert(hca.lag_query(state, active) && active && state.affinity_1 == 2 && state.affinity_2 == 2);
    sim.refuse_lag = 0x841;
    assert(!hca.lag_modify(1, 2) && sim.lag_affinity_1 == 2 && !hca.transport.quarantined);
    sim.refuse_lag = 0;
    assert(hca.lag_modify(1, 2) && sim.lag_affinity_1 == 1 && sim.lag_affinity_2 == 2);
    sim.refuse_lag = 0x843;
    assert(!hca.lag_destroy() && sim.lag_active);
    sim.refuse_lag = 0;
    assert(hca.lag_destroy() && !sim.lag_active && sim.lag_commands.back().opcode == 0x843);
    assert(hca.lag_query(state, active) && !active);
    // The function's port, in every TIS of its send queues.
    hca.lag_port = 2;
    Hca::EthernetQueues queues;
    assert(hca.ethernet_create(queues) && !sim.tis_lag_ports.empty());
    for (const auto port : sim.tis_lag_ports)
        assert(port == 2);
    assert(hca.ethernet_destroy(queues) && hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS link aggregate commands: create by queue affinity, modify of the two mappings only, destroy, refusals "
         "reported; "
         "send queues told their port only when given one");
}

// What an administrator's tool may send as a port command.
static void port_admin_commands() {
    using cx5_native::Hca;
    bool changes = true;
    uint8_t c[64] = {};
    c[0] = 0x08;
    c[1] = 0x05;
    c[7] = 1;
    c[10] = 0x50;
    c[11] = 0x04; // PTYS read
    assert(Hca::port_admin_valid(c, 64, 64, changes) && !changes);
    c[7] = 0;
    assert(Hca::port_admin_valid(c, 64, 64, changes) && changes); // PTYS write
    c[17] = 2;
    assert(!Hca::port_admin_valid(c, 64, 64, changes));
    c[17] = 1; // another port
    assert(Hca::port_admin_valid(c, 64, 64, changes));
    assert(!Hca::port_admin_valid(c, 62, 64, changes) && !Hca::port_admin_valid(c, 64, 12, changes) &&
           !Hca::port_admin_valid(c, 16, 64, changes));
    c[3] = 1;
    assert(!Hca::port_admin_valid(c, 64, 64, changes));
    c[3] = 0; // a user context
    c[15] = 1;
    assert(!Hca::port_admin_valid(c, 64, 64, changes));
    c[15] = 0; // an argument
    c[10] = 0x50;
    c[11] = 0x03;
    assert(!Hca::port_admin_valid(c, 64, 64, changes)); // the MTU is not on the list
    c[7] = 1;
    assert(!Hca::port_admin_valid(c, 64, 64, changes));
    c[11] = 0x31;
    assert(Hca::port_admin_valid(c, 64, 64, changes) && !changes); // PDDR reads
    c[7] = 0;
    assert(!Hca::port_admin_valid(c, 64, 64, changes)); // and is not written
    uint8_t g[16] = {};
    g[0] = 0x08;
    g[1] = 0x24;
    assert(Hca::port_admin_valid(g, 16, 272, changes) && !changes);
    g[1] = 0x25;
    assert(Hca::port_admin_valid(g, 16, 16, changes) && changes);
    g[1] = 0x26;
    assert(!Hca::port_admin_valid(g, 16, 16, changes));
    g[0] = 0x01;
    g[1] = 0x00;
    assert(!Hca::port_admin_valid(g, 16, 16, changes)); // nothing else
    uint8_t big[516] = {};
    big[0] = 0x08;
    big[1] = 0x05;
    big[7] = 1;
    big[10] = 0x50;
    big[11] = 0x04;
    assert(!Hca::port_admin_valid(big, 516, 64, changes) && !Hca::port_admin_valid(big, 64, 516, changes) &&
           !Hca::port_admin_valid(nullptr, 64, 64, changes));
    std::puts("PASS port commands from an administrator's tool");
}
int main() {
    port_admin_commands();
    user_commands();
    transmit_rules();
    deep_rdma_queues();
    shared_receive_queue();
    ring_receive_queue();
    completion_event_queue();
    runtime_pages();
    unsignaled_sends();
    many_queue_pairs();
    ethernet_lro_software_ipv6();
    ethernet_lro_gap48();
    ethernet_capability_probe();
    ethernet_ip_data_path();
    ethernet_ip_faults();
    ethernet_ip_tx_csum();
    ethernet_ip_tx_lso();
    ethernet_ip_tx_lso_mixed();
    ethernet_ip_rx_rate_limits();
    ethernet_ip_rx_checksum_claims();
    ethernet_caps_rqt_size();
    ethernet_ip_rx_two_queue_delivery();
    ethernet_rss_activation();
    ethernet_rss_hash_config();
    ethernet_rss_fail_reasons();
    ethernet_rss_caps_fallback(); // the kernel consults log_max_rqt_size
    ethernet_ip_rx_two_queue_ring_budget();
    ethernet_ip_rx_single_active_32_bound();
    ethernet_ip_rx_malformed_depth_budget();
    ethernet_ip_rx_per_queue_counters();
    ethernet_ip_rx_fault_isolation();
    ethernet_rx_diagnostic_queue0_only();
    ethernet_ip_rx_start_arms_both();
    ethernet_ip_rx_stop_drops_per_queue();
    ethernet_rx_malformed_short();
    ethernet_rx_malformed_long();
    ethernet_rx_malformed_foreign();
    ethernet_port_address();
    ethernet_promiscuous_receive();
    link_aggregate_commands();
    ethernet_rx_malformed_queue_isolation();
    ethernet_rx_malformed_reset();
    ethernet_tx_pipeline();
    blueflame_shared_stress();
    ethernet_partial_unsteer();
    ethernet_queue_lifecycle();
    ethernet_msix_queues();
    ethernet_msix_drain_arm();
    ethernet_msix_rollover();
    ethernet_msix_polled_fallback();
    ethernet_msix_destroy_with_pending_eqe();
    ethernet_msix_repeated_generations();
    ethernet_msix_arm_doorbell_failure_midlife();
    ethernet_msix_arm_identity_and_consumers();
    ethernet_eq_single_vector();
    ethernet_uar_partition_two_pages();
    ethernet_uar_partition_refused();
    ethernet_uar_partition_release();
    ethernet_eq_second_refused();
    ethernet_eq_arm_both_vectors();
    ethernet_eq_pair_unwind();
    // Deliberately last: the final assertion pins the wrong-queue discard
    // contract, which ethernet_eq_drain does not implement yet (it matches
    // CQ numbers against every queue on any EQ), so every other group
    // reports first.
    ethernet_eq_two_vector_routing();
    tunnel_knobs();
    user_queues();
    detached_credit_recovery(false);
    detached_credit_recovery(true);
    transport_access_guards();
    blueflame_full_wqe_and_shared_alternation();
    blueflame_guards_and_fallback();
    mtu_configuration();
    payload_startup();
    driver_startup();
    issue_9_page_query_without_firmware_error();
    startup_pages_over_one_pool();
    issue_9_large_initial_page_request();
    pcie_counters();
    lifecycle();
    failed_create(false);
    failed_create(true);
    corrupt_completion();
    corrupt_page_return();
    native_data_callbacks();
    for (uint32_t initial : {0u, 29u, 31u, 32u, 63u, 0xfffffffeu}) {
        destroy_pending_qp(initial, false);
        destroy_pending_qp(initial, true);
    }
    ethernet_tss_send_scaling();
    // Deliberately last: its final block pins the failed-startup contract
    // (unmapped page not a partition, no queues on a half-started pair),
    // which the driver does not meet yet, so every other group reports first.
    ethernet_uar_partition_release_refused();
    // Deliberately last: TX CQ1 must report to EQ1 when the second vector
    // exists; the create path builds it before EQ1, so this is a known red.
    ethernet_tss_create_destroy();
    ethernet_cq_observer_quarantine();
    ethernet_lro_create();
    ethernet_lro_delivery();
    ethernet_lro_experimental_objects();
    ethernet_lro_rq_merge_state();
    ethernet_lro_dedicated_isolation();
    ethernet_lro_software_merge();
    ethernet_lro_hw_merge();
    ethernet_software_depth();
    ethernet_lro_experimental_steering();
    ethernet_lro_general_steering();
    ethernet_rx_geometry();
    ethernet_queue_counts();
    ethernet_msix_fanin64();
    ethernet_software_deep4_pressure();
    ethernet_tx_flow_hash_gates();
    ethernet_eq_timeout_pressure();
    ethernet_rx_workers_shards();
    ethernet_rx_workers_wide();
    ethernet_rx_view_shards();
    ethernet_lro_general_wrap();
    puts("PASS kernel HCA lifecycle, Apple data callback translation, credits, errors, port state and failure "
         "retention (fake transport)");
    if (tx_csum_failures) {
        fprintf(stderr, "%d TX checksum gate check(s) failed\n", tx_csum_failures);
        return 1;
    }
    ethernet_cqe_compression();
    ethernet_cqe_compression_switch();
    return 0;
}
