// Original callback/resource tests with fake Apple allocation and fake hardware.
// These do not demonstrate native discovery, a loaded kext or actual DMA.
#include "apple_provider.hpp"
#include "fake_kernel_transport.hpp"
#include "cx5_cq_observer.h"
#include "cx5_context_join.h"
#include "cx5_user_post.h"
#include "cx5_dc.h"
#include <assert.h>
#include <string.h>
#include <stdio.h>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <thread>
#include <algorithm>
#include <memory>
#include <vector>
#include <array>
#include <map>
#include <string>

// The smallest queue layout: the original single work-queue page.
// The layout of a queue pair of 31 requests each way that its process posts to.
static realmlx5_queue_layout user_layout() {
    realmlx5_queue_layout l{};
    (void)realmlx5_queue_layout_make(&l, realmlx5_rq_log(31, 1), realmlx5_sq_log(31, realmlx5_request_blocks(1, 0), 1));
    return l;
}
static const realmlx5_queue_layout L5 = user_layout();
using namespace cx5_native;
using namespace cx5_test;
namespace {
bool build_supported = true, aggregate_build_seen = true;
bool fail_device_alloc = false;
unsigned pins = 0;
void *last_pin_context = nullptr;
void *bound_network = nullptr;
void *default_gid_context = nullptr;
// The family keeps a deleted entry's slot until its last connection is gone;
// adding to it meanwhile does nothing.
bool default_gid_reserved = false;
unsigned port_event = 0;
struct Pin {
    uint64_t dma;
};
template <class T> void put(void *o, size_t offset, T value) {
    memcpy(static_cast<uint8_t *>(o) + offset, &value, sizeof(value));
}
template <class T> T get(const void *o, size_t offset) {
    T v;
    memcpy(&v, static_cast<const uint8_t *>(o) + offset, sizeof(v));
    return v;
}
} // namespace
extern "C" ib_device *_ib_alloc_device(size_t size) {
    assert(size == AppleProvider::device_bytes);
    if (fail_device_alloc) return nullptr;
    auto *device = static_cast<ib_device *>(calloc(1, size));
    // Exact 26A5425a allocation default: legacy post-send/recv are absent.
    put<uint64_t>(device, 0x690, 0x1efcf1f6b3full);
    return device;
}
extern "C" void ib_dealloc_device(ib_device *p) {
    free(p);
}
extern "C" void ib_set_device_ops(ib_device *p, const void *ops) {
    memcpy(static_cast<uint8_t *>(static_cast<void *>(p)) + 8, ops, AppleProvider::ops_bytes);
}
extern "C" void *alloc_netdev(const char *name) {
    if (!strcmp(name, "missing")) return nullptr;
    auto *network = static_cast<uint8_t *>(calloc(1, 0x50));
    network[0x10] = !strcmp(name, "wrong") ? 4 : 2;
    network[0x15] = 0x10;
    return network;
}
extern "C" void free_netdev(void *network) {
    free(network);
}
extern "C" int ib_device_set_netdev(ib_device *, void *network, uint32_t port) {
    assert(port == 1);
    bound_network = network;
    return 0;
}
extern "C" void ib_cache_gid_set_default_gid(ib_device *device, uint32_t port, void *network, uint64_t types,
                                             int mode) {
    assert(port == 1 && types == 4 && network == bound_network);
    if (!mode && default_gid_reserved) return;
    alignas(8) uint8_t attr[0x30]{};
    put(attr, 0, network);
    put(attr, 8, device);
    assert(AppleProvider::query_gid(device, 1, 0, attr + 0x10) == 0);
    put<uint32_t>(attr, 0x20, 2);
    put<uint32_t>(attr, 0x28, 1);
    if (!mode)
        assert(AppleProvider::add_gid(attr, &default_gid_context) == 0);
    else {
        assert(mode == 1);
        // 26A5425a _del_gid clears attr.ndev before invoking the provider.
        put<void *>(attr, 0, nullptr);
        assert(AppleProvider::del_gid(attr, &default_gid_context) == 0);
    }
}
// The family's address table for the one device of a test, as far as the
// provider can tell: ib_cache_cleanup_one takes every entry away through
// del_gid, rdma_roce_rescan_device adds the default entry and one for each
// address of an interface through add_gid. The interface is the one the
// device names at +0x938 (26C91 ib_device_get_resolver_ifp) when there is
// one by that name, else the bound one, here "". The default entry is made
// from that interface's hardware address (26C91 make_default_gid). An entry
// a connection still refers to (`held`) is not handed to del_gid and keeps
// its place until the test lets it go.
namespace {
struct FamilyInterface {
    uint8_t mac[6]{};
    std::vector<std::array<uint8_t, 16>> addresses;
};
std::map<std::string, FamilyInterface> family_interfaces;
struct FamilyEntry {
    bool used = false, held = false, leaving = false;
    uint8_t gid[16]{};
    void *context = nullptr;
};
FamilyEntry family_table[AppleProvider::gid_slots];
unsigned family_cleanups = 0, family_rescans = 0, family_refused = 0;
void family_attr(uint8_t *attr, ib_device *device, const uint8_t gid[16], unsigned index) {
    memset(attr, 0, 0x30);
    put(attr, 0, bound_network);
    put(attr, 8, device);
    memcpy(attr + 0x10, gid, 16);
    put<uint32_t>(attr, 0x20, 2);
    put<uint16_t>(attr, 0x24, uint16_t(index));
    put<uint32_t>(attr, 0x28, 1);
}
void family_reset() {
    family_interfaces.clear();
    for (auto &entry : family_table)
        entry = FamilyEntry{};
    family_cleanups = family_rescans = family_refused = 0;
}
} // namespace
extern "C" void ib_cache_cleanup_one(ib_device *device) {
    ++family_cleanups;
    alignas(8) uint8_t attr[0x30];
    if (default_gid_context) ib_cache_gid_set_default_gid(device, 1, bound_network, 4, 1);
    for (unsigned i = 1; i < AppleProvider::gid_slots; ++i)
        if (family_table[i].used && !family_table[i].leaving) {
            if (family_table[i].held) {
                family_table[i].leaving = true;
                continue;
            }
            family_attr(attr, device, family_table[i].gid, i);
            put<void *>(attr, 0, nullptr);
            assert(AppleProvider::del_gid(attr, &family_table[i].context) == 0);
            family_table[i] = FamilyEntry{};
        }
}
extern "C" void rdma_roce_rescan_device(ib_device *device) {
    ++family_rescans;
    const std::string named(reinterpret_cast<const char *>(device) + 0x938,
                            strnlen(reinterpret_cast<const char *>(device) + 0x938, 16));
    auto source = family_interfaces.find(named);
    if (source == family_interfaces.end()) source = family_interfaces.find("");
    assert(source != family_interfaces.end());
    const uint8_t *mac = source->second.mac;
    const uint8_t first[16] = {0xfe,   0x80,   0,    0,    0,      0,      0,     0, uint8_t(mac[0] ^ 2),
                               mac[1], mac[2], 0xff, 0xfe, mac[3], mac[4], mac[5]};
    alignas(8) uint8_t attr[0x30];
    if (!default_gid_context) {
        family_attr(attr, device, first, 0);
        if (AppleProvider::add_gid(attr, &default_gid_context)) ++family_refused;
    }
    for (const auto &address : source->second.addresses) {
        bool listed = !memcmp(address.data(), first, 16);
        unsigned free = 0;
        for (unsigned i = 1; i < AppleProvider::gid_slots; ++i) {
            if (family_table[i].used && !family_table[i].leaving && !memcmp(family_table[i].gid, address.data(), 16))
                listed = true;
            if (!family_table[i].used && !free) free = i;
        }
        if (listed || !free) continue;
        family_attr(attr, device, address.data(), free);
        void *context = nullptr;
        if (AppleProvider::add_gid(attr, &context)) {
            ++family_refused;
            continue;
        }
        family_table[free].used = true;
        memcpy(family_table[free].gid, address.data(), 16);
        family_table[free].context = context;
    }
}
extern "C" void ib_dispatch_event(const void *event) {
    assert(get<ib_device *>(event, 0) && get<uint64_t>(event, 8) == 1);
    port_event = get<uint32_t>(event, 16);
    assert(port_event == 9 || port_event == 10);
}
static bool task_pin_refused;
static unsigned task_pin_room = ~0u; // pins the mapping window has room for
namespace cx5_native {
bool supported_build() {
    return build_supported;
}
bool aggregate_build() {
    return aggregate_build_seen;
}
IOReturn UserMemory::pin(ib_ucontext *context, uint64_t start, uint64_t length, uint32_t access) {
    if (!context || umem_ || !length || start > UINT64_MAX - length || (access & ~7u) ||
        ((access & 2) && !(access & 1)))
        return kIOReturnBadArgument;
    if (pins >= task_pin_room) return kIOReturnNoMemory;
    auto *pin = new Pin{0x90000000 + uint64_t(pins) * 0x400000};
    umem_ = reinterpret_cast<ib_umem *>(pin);
    start_ = start;
    length_ = length;
    ++pins;
    last_pin_context = context;
    return 0;
}
uint64_t UserMemory::physical(uint64_t) const {
    return 0;
}
static const uint8_t *task_bytes;
static size_t task_bytes_size; // what a process's registered memory holds
bool UserMemory::read(uint64_t offset, void *to, size_t bytes) const {
    if (!task_bytes || offset > task_bytes_size || bytes > task_bytes_size - offset) return false;
    memcpy(to, task_bytes + offset, bytes);
    return true;
}
IOReturn UserMemory::pin_task(task_t task, IOMapper *, uint64_t start, uint64_t length, bool) {
    if (!task || umem_ || !length || start > UINT64_MAX - length || task_pin_refused) return kIOReturnBadArgument;
    if (pins >= task_pin_room) return kIOReturnNoMemory;
    auto *pin = new Pin{0x90000000 + uint64_t(pins) * 0x400000};
    umem_ = reinterpret_cast<ib_umem *>(pin);
    start_ = start;
    length_ = length;
    ++pins;
    return 0;
}
IOReturn UserMemory::translate(uint64_t alias, uint64_t *pages, size_t capacity, size_t &count, unsigned &log_page,
                               unsigned largest_log_page) const {
    // One device-contiguous mapping starting at the first 4 KiB page, exactly
    // what the IOMMU hands the kernel for one pinned range.
    assert(umem_);
    const cx5::Segment segment{start_ & ~uint64_t(4095), reinterpret_cast<Pin *>(umem_)->dma,
                               ((start_ & 4095) + length_ + 4095) & ~uint64_t(4095)};
    log_page = cx5::choose_log_page(&segment, 1, start_, length_, alias, capacity);
    if (log_page && largest_log_page >= 12 && log_page > largest_log_page) log_page = largest_log_page;
    if (!log_page) {
        count = 0;
        return kIOReturnNoSpace;
    }
    count = cx5::page_list(&segment, 1, start_, length_, log_page, pages, capacity);
    return count ? kIOReturnSuccess : kIOReturnUnsupported;
}
void UserMemory::release() {
    assert(umem_ && pins);
    delete reinterpret_cast<Pin *>(umem_);
    umem_ = nullptr;
    --pins;
}
} // namespace cx5_native
namespace {
// Bytes of the mapping of a queue pair its process posts to, sized as the
// provider sizes it (rdma-core's way: realmlx5_request_blocks).
static uint32_t qp_bytes(uint32_t receives, uint32_t sends, unsigned sge = 1, unsigned inline_bytes = 0,
                         unsigned transport = 0) {
    realmlx5_queue_layout l{};
    const int made = realmlx5_queue_layout_make(
        &l, receives ? realmlx5_rq_log(receives, 1) : 0,
        realmlx5_sq_log(sends, realmlx5_request_blocks_over(sge, inline_bytes, transport), 1));
    assert(made);
    return l.map_bytes;
}
// What the tests' usual mappings span: a queue pair of 31 requests each way,
// else the 16 KiB of a small completion queue or a register page.
static uint64_t map_size(uint64_t page) {
    return page >= (uint64_t(2) << 32) && page < (uint64_t(3) << 32) ? qp_bytes(31, 31) : realmlx5_cq_map_bytes(5);
}
struct Session {
    alignas(8) uint8_t context[0x68]{}, udata[0x50]{}, pd[0x58]{}, cq[0xc8]{}, qp[0x120]{}, cq_object[0x38]{};
    void *mr = nullptr;
    // The global route's flow label and traffic class connect() asks for.
    uint32_t flow_label = 0;
    uint8_t traffic_class = 0;
    // The read depths it asks for (max_dest_rd_atomic, max_rd_atomic), and
    // the result expected of the move to RTS.
    uint8_t dest_reads = 1, own_reads = 1;
    int expect_rts = 0;
    void open(AppleProvider &provider) {
        put(context, 0, provider.device());
        put<void *>(udata, 0x48, context);
        put(pd, 8, provider.device());
        put(cq, 0, provider.device());
        put(qp, 0, provider.device());
        put<void *>(qp, 8, pd);
        put<void *>(cq, 8, cq_object);
        put<uint32_t>(cq_object, 0x30, 17);
        assert(AppleProvider::alloc_context(context, udata) == 0);
    }
    void resources() {
        assert(AppleProvider::alloc_pd(pd, udata) == 0);
        uint32_t attr[3] = {31, 0, 0};
        assert(AppleProvider::create_cq(cq, attr, udata) == 0);
        alignas(8) uint8_t qa[0x58]{};
        put<void *>(qa, 0x10, cq);
        put<void *>(qa, 0x18, cq);
        put<uint32_t>(qa, 0x30, 31);
        put<uint32_t>(qa, 0x34, 31);
        put<uint32_t>(qa, 0x38, 1);
        put<uint32_t>(qa, 0x3c, 1);
        put<uint32_t>(qa, 0x4c, 2); // RC, signal all sends
        assert(AppleProvider::create_qp(qp, qa, udata) == 0);
        assert(AppleProvider::register_mr(pd, 0x1000000, 8192, 0x1000000, 7, udata, &mr) == 0);
        assert(mr && last_pin_context == context);
    }
    void connect(Hca &hca, uint8_t access = 6, uint8_t mtu = 3, uint8_t resolved_hop_limit = 64,
                 const uint8_t *source = nullptr, unsigned source_index = 0, int expect_rtr = 0, int route_index = -1) {
        alignas(8) uint8_t attr[0xc8]{}, gid[0x30]{};
        put<uint32_t>(attr, 0, 1);
        put<uint32_t>(attr, 0x20, access);
        put<uint32_t>(attr, 0xbc, 1);
        assert(AppleProvider::modify_qp(qp, attr, 1 | 8 | 16 | 32, udata) == 0);
        // Only the remote write and read rights are programmed.
        assert(cx5::get_bits(sim.command.data() + 24, 232, 0x490, 2) == unsigned((access & 6) >> 1));
        // Initialized again with the same values (UCX does): accepted, and
        // nothing is sent. With other rights: not offered.
        {
            const auto sent = sim.command;
            assert(AppleProvider::modify_qp(qp, attr, 1 | 8 | 16 | 32, udata) == 0 && sim.command == sent);
            put<uint32_t>(attr, 0x20, access ^ 2u);
            assert(AppleProvider::modify_qp(qp, attr, 1 | 8 | 16 | 32, udata) == -EOPNOTSUPP && sim.command == sent);
            put<uint32_t>(attr, 0x20, access);
        }
        put<uint32_t>(attr, 0, 2);
        put<uint32_t>(attr, 8, mtu);
        put<uint32_t>(attr, 0x14, 0x123456);
        put<uint32_t>(attr, 0x1c, 17);
        memcpy(gid + 0x10, source ? source : hca.gid, 16);
        put<uint32_t>(gid, 0x20, 2);
        put<uint32_t>(gid, 0x28, 1);
        put<uint16_t>(gid, 0x24, uint16_t(source_index));
        put<void *>(attr, 0x40, gid);
        attr[0x48] = 0xfe;
        attr[0x49] = 0x80;
        // The family passes the entry number in the route as well.
        attr[0x5c] = uint8_t(route_index < 0 ? int(source_index) : route_index);
        attr[0x5d] = resolved_hop_limit;
        put<uint32_t>(attr, 0x64, 1);
        attr[0x68] = 1;
        put<uint32_t>(attr, 0x6c, 2);
        attr[0x70] = 2;
        attr[0xb7] = dest_reads;
        attr[0xb8] = 9;
        put<uint32_t>(attr, 0x58, flow_label);
        attr[0x5e] = traffic_class;
        if (expect_rtr) { // a refused source GID leaves the QP in INIT
            assert(AppleProvider::modify_qp(qp, attr, 1 | 128 | 256 | 1048576 | 4096 | 131072 | 32768, udata) ==
                   expect_rtr);
            return;
        }
        assert(AppleProvider::modify_qp(qp, attr, 1 | 128 | 256 | 1048576 | 4096 | 131072 | 32768, udata) == 0);
        assert(cx5::get_bits(sim.command.data() + 24 + 24, 44, 0x48, 8) == source_index);
        assert(cx5::get_bits(sim.command.data() + 24, 232, 0x40, 3) == mtu);
        assert(cx5::get_bits(sim.command.data() + 24, 232, 0x4a3, 5) == 9);
        assert(cx5::get_bits(sim.command.data() + 24 + 24, 44, 0x58, 8) ==
               (resolved_hop_limit ? resolved_hop_limit : 64));
        assert(cx5::get_bits(sim.command.data() + 24 + 24, 44, 0x64, 8) == traffic_class);
        assert(cx5::get_bits(sim.command.data() + 24 + 24, 44, 0x6c, 20) == (flow_label & 0xfffffu));
        assert(cx5::get_bits(sim.command.data() + 24 + 24, 44, 0x10a, 6) == unsigned(traffic_class >> 2));
        assert(cx5::get_bits(sim.command.data() + 24 + 24, 44, 0x110, 16) ==
               cx5::roce_udp_source_port(flow_label & 0xfffffu, get<uint32_t>(qp, 0xc0)));
        // Responder resources as log_rra_max, rounded up. With none the
        // read right is withdrawn through the optional parameters instead.
        assert(cx5::get_bits(sim.command.data() + 24, 232, 0x488, 3) == cx5::read_responder_log(dest_reads));
        assert(cx5::read_be32(sim.command.data() + 12) == (dest_reads ? 0u : 0xeu));
        assert(cx5::get_bits(sim.command.data() + 24, 232, 0x490, 2) ==
               (dest_reads ? 0u : unsigned((access & 2) >> 1)));
        assert(cx5::get_bits(sim.command.data() + 24, 232, 0x388, 3) == 0);
        put<uint32_t>(attr, 0, 3);
        put<uint32_t>(attr, 0x18, 0x654321);
        attr[0xb6] = own_reads;
        attr[0xb8] = 0;
        attr[0xc0] = 13;
        attr[0xc1] = 5;
        attr[0xc2] = 6;
        if (expect_rts) { // a refused initiator depth leaves the QP in RTR
            assert(AppleProvider::modify_qp(qp, attr, 1 | 512 | 1024 | 2048 | 65536 | 8192, udata) == expect_rts);
            return;
        }
        assert(AppleProvider::modify_qp(qp, attr, 1 | 512 | 1024 | 2048 | 65536 | 8192, udata) == 0);
        // Initiator depth as log_sra_max, rounded down; nothing optional.
        assert(cx5::get_bits(sim.command.data() + 24, 232, 0x388, 3) == cx5::read_initiator_log(own_reads));
        assert(cx5::get_bits(sim.command.data() + 24, 232, 0x488, 3) == 0 &&
               cx5::read_be32(sim.command.data() + 12) == 0);
        assert(cx5::get_bits(sim.command.data() + 24, 232, 0x38d, 3) == 5);
        assert(cx5::get_bits(sim.command.data() + 24, 232, 0x390, 3) == 6);
        assert(cx5::get_bits(sim.command.data() + 24, 232, 0x100, 5) == 13);
    }
    void close() {
        assert(AppleProvider::destroy_qp(qp, udata) == 0);
        assert(AppleProvider::deregister_mr(mr, udata) == 0);
        mr = nullptr;
        assert(AppleProvider::destroy_cq(cq, udata) == 0);
        assert(AppleProvider::dealloc_pd(pd, udata) == 0);
        AppleProvider::dealloc_context(context);
    }
};
void reset() {
    assert(!sim.buffers && !pins);
    sim = Simulation{};
}
void emit(Session &s, uint32_t consumer, uint16_t counter, uint8_t opcode = 0, uint8_t syndrome = 0) {
    // Each fresh test creates one CQ first; choose its actual allocated mapping.
    const auto qpn = get<uint32_t>(s.qp, 0xc0);
    auto *base = sim.maps.at(sim.cq_dma.begin()->second);
    auto *entry = base + (consumer & 31) * 64;
    memset(entry, 0, 64);
    cx5::write_be32(entry + 56, qpn);
    cx5::write_be32(entry + 44, 4096);
    entry[60] = uint8_t(counter >> 8);
    entry[61] = uint8_t(counter);
    entry[55] = syndrome;
    entry[63] = uint8_t((opcode << 4) | ((consumer >> 5) & 1));
}
void device_identity() {
    for (const uint16_t part :
         {uint16_t(0x1019), uint16_t(0x1017), uint16_t(0x1015), uint16_t(0x101f), uint16_t(0x1021)}) {
        reset();
        sim.device_id = part;
        Hca hca;
        AppleProvider provider;
        assert(hca.start() && provider.prepare(hca));
        alignas(8) uint8_t attr[0x130]{};
        assert(AppleProvider::query_device(provider.device(), attr, nullptr) == 0);
        assert(get<uint32_t>(attr, 0x20) == sim.vendor_id && get<uint32_t>(attr, 0x24) == part);
        assert(provider.dispose() && hca.stop());
        assert(hca.transport.vendor_id() == 0 && hca.transport.device_id() == 0);
    }
    reset();
    sim.device_id = 0x1023; // ConnectX-8: not in the list
    Hca unsupported;
    assert(!unsupported.start());
    reset();
}
void callbacks_and_protection() {
    reset();
    Hca hca;
    AppleProvider provider;
    assert(!provider.prepare(hca));
    assert(hca.start());
    build_supported = false;
    assert(!provider.prepare(hca));
    build_supported = true;
    assert(provider.prepare(hca));
    // An empty completion queue must be observable without a kernel polling call.
    assert(get<void *>(provider.operations(), 0xf8) != nullptr);
    // The core filters commands before reaching any provider callbacks.
    const auto commands = get<uint64_t>(provider.device(), 0x690);
    // Apple ibv_cmd_poll_cq emits command21 (observed at 0x2b2c1cbb4),
    // separately from post-send28 and post-recv29.
    assert((commands & (uint64_t(1) << 21)) && (commands & (uint64_t(1) << 28)) && (commands & (uint64_t(1) << 29)));
    assert((commands & ~((uint64_t(1) << 21) | (uint64_t(1) << 23) | (uint64_t(1) << 28) | (uint64_t(1) << 29))) ==
               0x1efcf1f6b3full &&
           (commands >> 23 & 1));
    assert(!provider.bind_network("missing") && !provider.bind_network("wrong"));
    // Exercise the installed operation table, not just direct helper calls.
    auto query = get<int (*)(void *, void *, void *)>(provider.operations(), 0x70);
    alignas(8) uint8_t attr[0x130]{};
    assert(query(provider.device(), attr, nullptr) == 0);
    assert(get<uint32_t>(attr, 0x20) == 0x15b3 && get<uint32_t>(attr, 0x24) == 0x1019);
    // Read depths from the simulated device's capabilities (16 each).
    assert(get<uint32_t>(attr, 0x64) == 16 && get<uint32_t>(attr, 0x70) == 16 && get<uint32_t>(attr, 0x68) == 0);
    assert(get<uint32_t>(attr, 0x6c) == 16 * get<uint32_t>(attr, 0x2c));
    for (const auto offset : {0x28, 0x30, 0x48, 0x58, 0x70, 0x90, 0xa0, 0x110, 0x118, 0x168, 0x170, 0x180, 0x188, 0x198,
                              0x1a8, 0x1b0, 0x1c8})
        assert(get<void *>(provider.operations(), offset));
    // query_port serves the timer-refreshed cache; populate it first, exactly
    // as RealMLX5CX5Native samples port state before publishing the interface.
    // No network is bound yet, so the sampled port reports down.
    bool sampled = false;
    assert(provider.sample_port(sampled) && !sampled);
    assert(AppleProvider::query_port(provider.device(), 1, attr) == 0 && get<uint32_t>(attr, 8) == 1);
    assert(provider.bind_network("test-only-interface"));
    assert(AppleProvider::query_port(provider.device(), 1, attr) == 0 && get<uint32_t>(attr, 8) == 1);
    alignas(8) uint8_t gid_attr[0x30]{};
    void *gid_context = nullptr;
    put(gid_attr, 0, bound_network);
    put(gid_attr, 8, provider.device());
    memcpy(gid_attr + 0x10, hca.gid, 16);
    put<uint32_t>(gid_attr, 0x20, 2);
    put<uint32_t>(gid_attr, 0x28, 1);
    gid_attr[0x10] ^= 1;
    assert(AppleProvider::add_gid(gid_attr, &gid_context) == -EINVAL && !gid_context);
    gid_attr[0x10] ^= 1;
    assert(AppleProvider::add_gid(gid_attr, &gid_context) == 0 && gid_context);
    assert(AppleProvider::query_port(provider.device(), 1, attr) == 0 && get<uint32_t>(attr, 8) == 4);
    uint16_t pkey = 0;
    assert(AppleProvider::query_pkey(provider.device(), 1, 0, &pkey) == 0 && pkey == 0xffff);
    assert(AppleProvider::query_pkey(provider.device(), 1, 1, &pkey) == -EINVAL);
    // A vport down transition is published by the sampler, not by query_port.
    sim.vport = 0x10;
    assert(provider.sample_port(sampled) && !sampled);
    assert(AppleProvider::query_port(provider.device(), 1, attr) == 0 && get<uint32_t>(attr, 8) == 1);
    sim.vport = 0x11;
    assert(provider.sample_port(sampled) && sampled);
    assert(AppleProvider::query_port(provider.device(), 1, attr) == 0 && get<uint32_t>(attr, 8) == 4);
    provider.dispatch_port_event(sampled);
    assert(port_event == 9);
    { // Interface addresses in further table slots. Slot 0 stays the
        // default hardware-address GID with its own counters.
        alignas(8) uint8_t imm[16]{};
        assert(AppleProvider::immutable(provider.device(), 1, imm) == 0 &&
               get<uint32_t>(imm, 4) == AppleProvider::gid_slots);
        assert(AppleProvider::query_port(provider.device(), 1, attr) == 0 &&
               get<uint32_t>(attr, 0x18) == AppleProvider::gid_slots);
        const auto before = provider.gid_status();
        // The later groups locate their queues as the first the simulator
        // recorded; forget the ones this group creates and destroys.
        const auto cq_before = sim.cq_dma;
        const auto qp_before = sim.qp_dma;
        const uint8_t v6[16] = {0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x00, 0xb8, 0x7d, 0x0f, 0x55, 0xd2, 0x8e, 0x66};
        const uint8_t v4[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 10, 100, 180, 10};
        alignas(8) uint8_t a6[0x30]{}, a4[0x30]{};
        void *c6 = nullptr, *c4 = nullptr;
        auto fill = [&](uint8_t *a, const uint8_t *g, unsigned index) {
            memset(a, 0, 0x30);
            put(a, 0, bound_network);
            put(a, 8, provider.device());
            memcpy(a + 0x10, g, 16);
            put<uint32_t>(a, 0x20, 2);
            put<uint16_t>(a, 0x24, uint16_t(index));
            put<uint32_t>(a, 0x28, 1);
        };
        void *none = nullptr;
        fill(a6, v6, AppleProvider::gid_slots); // past the table
        assert(AppleProvider::add_gid(a6, &none) == -EINVAL && !none);
        fill(a6, hca.gid, 1); // default GID elsewhere
        assert(AppleProvider::add_gid(a6, &none) == -EINVAL && !none);
        const uint8_t zero[16]{};
        fill(a6, zero, 1); // empty GID
        assert(AppleProvider::add_gid(a6, &none) == -EINVAL && !none);
        fill(a6, v6, 1);
        put<uint32_t>(a6, 0x20, 1); // RoCE v1
        assert(AppleProvider::add_gid(a6, &none) == -EINVAL && !none);
        fill(a6, v6, 1);
        put<void *>(a6, 0, a6); // another interface
        assert(AppleProvider::add_gid(a6, &none) == -EINVAL && !none);
        const size_t writes = sim.roce_address_writes.size();
        fill(a6, v6, 1);
        assert(AppleProvider::add_gid(a6, &c6) == 0 && c6);
        fill(a4, v4, 2);
        assert(AppleProvider::add_gid(a4, &c4) == 0 && c4);
        assert(sim.roce_address_writes.size() == writes + 2);
        const auto &w6 = sim.roce_address_writes[writes], &w4 = sim.roce_address_writes[writes + 1];
        assert(w6.index == 1 && w6.enable && w6.l3 == 1 && !memcmp(w6.address, v6, 16));
        const uint8_t v4wire[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 10, 100, 180, 10};
        assert(w4.index == 2 && w4.enable && w4.l3 == 0 && !memcmp(w4.address, v4wire, 16));
        assert(AppleProvider::add_gid(a6, &none) == -EINVAL && !none); // slot already live
        uint8_t got[16];
        assert(AppleProvider::query_gid(provider.device(), 1, 1, got) == 0 && !memcmp(got, v6, 16));
        assert(AppleProvider::query_gid(provider.device(), 1, 2, got) == 0 && !memcmp(got, v4, 16));
        assert(AppleProvider::query_gid(provider.device(), 1, 3, got) == 0 && !memcmp(got, zero, 16));
        assert(AppleProvider::query_gid(provider.device(), 1, 0, got) == 0 && !memcmp(got, hca.gid, 16));
        // The default GID's liveness and counters are untouched by the table.
        const auto during = provider.gid_status();
        assert(during.live == before.live && during.adds == before.adds && during.deletes == before.deletes);
        // A connection may send from a live slot, and only with that slot's GID.
        {
            Session g;
            g.open(provider);
            g.resources();
            g.connect(hca, 6, 3, 64, v6, 2, -EINVAL); // slot 2 holds another address
            g.close();
        }
        {
            Session g;
            g.open(provider);
            g.resources();
            g.connect(hca, 6, 3, 64, v4, 3, -EINVAL); // slot 3 is empty
            g.close();
        }
        {
            Session g;
            g.open(provider);
            g.resources();
            g.connect(hca, 6, 3, 64, v4, 2);
            g.close();
        }
        {
            Session g;
            g.open(provider);
            g.resources();
            g.connect(hca, 6, 3, 64, v4, 2, -EINVAL, 0); // route names slot 0, GID is slot 2
            g.close();
        }
        {
            Session g;
            g.open(provider);
            g.resources();
            g.connect(hca, 6, 3, 64, nullptr, 0, -EINVAL, 2); // and the reverse
            g.close();
        }
        // Deletion checks slot, GID and owner, then clears the card's entry.
        fill(a4, v6, 2);
        assert(AppleProvider::del_gid(a4, &c4) == -EINVAL && c4);
        fill(a4, v4, 2);
        put<void *>(a4, 0, nullptr);
        assert(AppleProvider::del_gid(a4, &c4) == 0 && !c4);
        assert(sim.roce_address_writes.back().index == 2 && !sim.roce_address_writes.back().enable);
        void *stale = &provider;
        fill(a4, v4, 2);
        assert(AppleProvider::del_gid(a4, &stale) == -EINVAL); // already empty
        fill(a6, v6, 1);
        put<void *>(a6, 0, nullptr);
        assert(AppleProvider::del_gid(a6, &c6) == 0 && !c6);
        Session h;
        h.open(provider);
        h.resources();
        h.connect(hca, 6, 3, 64, v6, 1, -EINVAL); // deleted slot no longer accepted
        h.close();
        // An address change deletes every entry, including those in use.
        {
            // The default entry was added by hand above; take it over.
            default_gid_context = gid_context;
            alignas(8) uint8_t a0[0x30]{};
            auto drop = [&](uint8_t *a, const uint8_t *g, unsigned index, void **c) {
                fill(a, g, index);
                put<void *>(a, 0, nullptr);
                return AppleProvider::del_gid(a, c);
            };
            auto cleared = [&](size_t from, unsigned index) {
                unsigned n = 0;
                for (size_t i = from; i < sim.roce_address_writes.size(); ++i)
                    n += sim.roce_address_writes[i].index == index && !sim.roce_address_writes[i].enable;
                return n;
            };
            bool up = false;
            // Publication asked for the default entry.
            provider.remove_default_gid();
            assert(provider.install_default_gid());
            fill(a4, v4, 2);
            assert(AppleProvider::add_gid(a4, &c4) == 0);
            fill(a6, v6, 1);
            assert(AppleProvider::add_gid(a6, &c6) == 0);
            Session d, e, f;
            d.open(provider);
            d.resources();
            d.connect(hca); // entry 0
            e.open(provider);
            e.resources();
            e.connect(hca, 6, 3, 64, v4, 2); // entry 2
            f.open(provider);
            f.resources();
            f.connect(hca, 6, 3, 64, v4, 2); // entry 2 again
            const auto start = provider.gid_status();
            const size_t from = sim.roce_address_writes.size();
            assert(drop(a0, hca.gid, 0, &default_gid_context) == 0 && !default_gid_context);
            assert(drop(a4, v4, 2, &c4) == 0 && !c4);
            assert(sim.roce_address_writes.size() == from);             // both stay on the card
            assert(drop(a6, v6, 1, &c6) == 0 && cleared(from, 1) == 1); // the idle one does not
            assert(!provider.gid_status().live && provider.gid_status().deletes == start.deletes + 1);
            assert(AppleProvider::query_gid(provider.device(), 1, 2, got) == 0 && !memcmp(got, zero, 16));
            assert(provider.sample_port(up) && up); // still carrying RDMA
            default_gid_reserved = true;
            assert(!provider.restore_default_gid()); // in use
            // Neither deleted entry takes a new connection.
            {
                Session n;
                n.open(provider);
                n.resources();
                n.connect(hca, 6, 3, 64, nullptr, 0, -EINVAL);
                n.close();
            }
            {
                Session n;
                n.open(provider);
                n.resources();
                n.connect(hca, 6, 3, 64, v4, 2, -EINVAL);
                n.close();
            }
            // A different address may not take an entry in use; the same one
            // returns without touching the card, and can leave again.
            fill(a6, v6, 2);
            assert(AppleProvider::add_gid(a6, &none) == -EBUSY && !none);
            const size_t quiet = sim.roce_address_writes.size();
            fill(a4, v4, 2);
            assert(AppleProvider::add_gid(a4, &c4) == 0 && c4);
            assert(drop(a4, v4, 2, &c4) == 0 && sim.roce_address_writes.size() == quiet);
            // The last connection on an entry clears it, by destroy or by reset.
            e.close();
            assert(cleared(from, 2) == 0);
            alignas(8) uint8_t reset[0xc8]{};
            assert(AppleProvider::modify_qp(f.qp, reset, 1, f.udata) == 0 && cleared(from, 2) == 1);
            d.close();
            assert(cleared(from, 0) == 1);
            assert(provider.sample_port(up) && !up); // nothing left
            assert(!provider.restore_default_gid()); // family still holds it
            default_gid_reserved = false;
            assert(provider.restore_default_gid() && !provider.restore_default_gid());
            const auto back = provider.gid_status();
            assert(back.live && back.adds == start.adds + 1 && back.adds == back.deletes + 1);
            assert(sim.roce_address_writes.back().index == 0 && sim.roce_address_writes.back().enable);
            assert(provider.sample_port(up) && up);
            // A reused QP sends from the entry it now names, not its old one.
            f.connect(hca);
            f.close();
            assert(cleared(from, 2) == 1);
            // No restore once the default GID was removed on purpose.
            provider.remove_default_gid();
            assert(!provider.restore_default_gid());
            assert(provider.install_default_gid());
            gid_context = default_gid_context;
            puts("PASS GID table address change: entries in use stay on the card until their last "
                 "connection, refuse new ones, and the default entry returns once free");
        }
        sim.cq_dma = cq_before;
        sim.qp_dma = qp_before;
        puts("PASS GID table: 16 slots advertised, IPv6 and IPv4-mapped entries programmed "
             "and cleared on the card, refusals, and connections bound to a live slot");
    }
    Session s, other;
    s.open(provider);
    s.resources();
    other.open(provider);
    assert(AppleProvider::alloc_pd(other.pd, s.udata) == 0);
    void *wrong = nullptr;
    assert(AppleProvider::register_mr(s.pd, 0x1000000, 4096, 0x1000000, 7, other.udata, &wrong) == -EINVAL && !wrong);
    assert(AppleProvider::register_mr(s.pd, 0x1000000, 4096, 0x1000000, 2, s.udata, &wrong) == -EINVAL && !wrong);
    assert(AppleProvider::register_mr(s.pd, UINT64_MAX - 4095, 8192, UINT64_MAX - 4095, 7, s.udata, &wrong) ==
               -EINVAL &&
           !wrong);
    {
        // A region whose mapping only lines up at 4 KiB needs 16,385 entries:
        // more than one ordinary command holds, so it goes as a long command.
        void *big = nullptr;
        const uint32_t before = sim.long_commands;
        assert(AppleProvider::register_mr(s.pd, 0x1001000, 64u << 20, 0x1001000, 7, s.udata, &big) == 0 && big);
        assert(sim.long_commands == before + 1 && sim.command.size() == 0x110 + 16384 * 8);
        assert(cx5::get_bits(sim.command.data() + 16, 64, 0x1da, 6) == 12);
        assert(cx5::read_be64(sim.command.data() + 40) == (64u << 20));
        assert(cx5::read_be64(sim.command.data() + 0x110 + 16383 * 8) - cx5::read_be64(sim.command.data() + 0x110) ==
               16383ull * 4096);
        assert(AppleProvider::deregister_mr(big, s.udata) == 0);
        // Past the long limit the request is refused before any command.
        const uint32_t calls = sim.calls;
        assert(AppleProvider::register_mr(s.pd, 0x1001000, (uint64_t(1) << 33) + (uint64_t(1) << 30), 0x1001000, 7,
                                          s.udata, &big) < 0 &&
               !big);
        assert(sim.calls == calls && sim.long_commands == before + 1);
    }
    assert(!provider.dispose());
    assert(AppleProvider::dealloc_pd(s.pd, s.udata) == -EBUSY);
    assert(AppleProvider::destroy_cq(s.cq, s.udata) == -EBUSY);
    // Apple's live unicast resolver returns hop_limit=0 after resolving the
    // destination MAC, despite userspace supplying 64 (captured kernel trace).
    s.connect(hca, 2, 2, 0);
    AppleSGE sge{0x1000000, 4096, get<uint32_t>(s.mr, 0x10)};
    AppleRDMAWR wr{{nullptr, 0x100000005ull, &sge, 1, 0, 0, 0}, 0x88880000, 0x123400, 0};
    AppleSGE bad_sge{0x1002000, 1, sge.lkey};
    AppleSendWR bad_wr{nullptr, 99, &bad_sge, 1, 2, 0, 0};
    wr.base.next = &bad_wr;
    const AppleSendWR *bad = nullptr;
    assert(AppleProvider::post_send(s.qp, &wr.base, &bad) == -EACCES && bad == &bad_wr);
    assert(sim.doorbells == 1);
    assert(AppleProvider::deregister_mr(s.mr, s.udata) == -EBUSY);
    emit(s, 0, 0);
    AppleWC wc{};
    assert(AppleProvider::poll_cq(s.cq, 1, &wc) == 1 && wc.id == wr.base.id && wc.qp == s.qp && wc.status == 0);
    wr.base.next = nullptr;
    wr.base.opcode = 4;
    wr.base.id = 0x200000006ull;
    assert(AppleProvider::post_send(s.qp, &wr.base, &bad) == 0 && !bad);
    emit(s, 1, 1, 13, 0x13);
    assert(AppleProvider::poll_cq(s.cq, 1, &wc) == 1 && wc.status == 10 && wc.id == wr.base.id);
    // Exact PD ownership: a valid key from one PD is not valid in another QP,
    // and every entry of a scatter list is checked.
    void *other_mr = nullptr;
    assert(AppleProvider::register_mr(other.pd, 0x1000000, 4096, 0x1000000, 7, s.udata, &other_mr) == 0);
    sge.lkey = get<uint32_t>(other_mr, 0x10);
    assert(AppleProvider::post_send(s.qp, &wr.base, &bad) == -EACCES);
    {
        AppleSGE pair[2] = {{0x1000000, 2048, get<uint32_t>(s.mr, 0x10)},
                            {0x1001000, 2048, get<uint32_t>(other_mr, 0x10)}};
        AppleRDMAWR two{{nullptr, 0x300000009ull, pair, 2, 1, 2, 0x0d0c0b0a}, 0x88880000, 0x123400, 0};
        assert(AppleProvider::post_send(s.qp, &two.base, &bad) == -EACCES && bad == &two.base);
        pair[1].lkey = pair[0].lkey;
        pair[1].address = 0x1000800;
        pair[1].length = 7000; // Past the registration.
        assert(AppleProvider::post_send(s.qp, &two.base, &bad) == -EACCES);
        pair[1].length = 2048;
        pair[1].address = 0x1001000;
        assert(AppleProvider::post_send(s.qp, &two.base, &bad) == 0 && !bad);
        emit(s, 2, 2);
        assert(AppleProvider::poll_cq(s.cq, 1, &wc) == 1 && wc.id == two.base.id && wc.opcode == 1 && wc.status == 0);
    }
    assert(AppleProvider::deregister_mr(other_mr, s.udata) == 0);
    // A cached/indexed lkey must never retain a freed registration node.
    assert(AppleProvider::post_send(s.qp, &wr.base, &bad) == -EACCES);
    sge.lkey = get<uint32_t>(s.mr, 0x10);
    AppleRecvWR recv{nullptr, 0x400000007ull, &sge, 1};
    const AppleRecvWR *bad_recv = nullptr;
    assert(AppleProvider::post_recv(s.qp, &recv, &bad_recv) == 0 && !bad_recv);
    emit(s, 3, 0, 2);
    assert(AppleProvider::poll_cq(s.cq, 1, &wc) == 1 && wc.id == recv.id && wc.flags == 0);
    // A SEND with immediate reaches the application with the raw bits.
    recv.id = 0x400000008ull;
    assert(AppleProvider::post_recv(s.qp, &recv, &bad_recv) == 0);
    emit(s, 4, 1, 3);
    memcpy(sim.maps.at(sim.cq_dma.begin()->second) + (4 & 31) * 64 + 36, "\x0a\x0b\x0c\x0d", 4);
    assert(AppleProvider::poll_cq(s.cq, 1, &wc) == 1 && wc.id == recv.id && wc.opcode == 128 && wc.flags == 2 &&
           wc.bytes == 4096);
    assert(!memcmp(&wc.immediate, "\x0a\x0b\x0c\x0d", 4));
    assert(AppleProvider::notify_cq(s.cq, 0) == -EOPNOTSUPP);
    assert(AppleProvider::dma_mr(s.pd, 7, &wrong) == -EOPNOTSUPP && !wrong);
    // RESET stops DMA and permits reuse of the same QP, including WR counter 0.
    alignas(8) uint8_t reset_attr[0xc8]{};
    assert(AppleProvider::modify_qp(s.qp, reset_attr, 1, s.udata) == 0);
    s.connect(hca, 6, 3, 37);
    wr.base.opcode = 2;
    assert(AppleProvider::post_send(s.qp, &wr.base, &bad) == 0);
    emit(s, 5, 0);
    assert(AppleProvider::poll_cq(s.cq, 1, &wc) == 1 && wc.id == wr.base.id);
    assert(AppleProvider::dealloc_pd(other.pd, s.udata) == 0);
    AppleProvider::dealloc_context(other.context);
    s.close();
    put<void *>(gid_attr, 0, gid_attr); // A different non-null network is invalid.
    assert(AppleProvider::del_gid(gid_attr, &gid_context) == -EINVAL && gid_context);
    put<void *>(gid_attr, 0, nullptr);
    assert(AppleProvider::del_gid(gid_attr, &gid_context) == 0 && !gid_context);
    assert(AppleProvider::query_port(provider.device(), 1, attr) == 0 && get<uint32_t>(attr, 8) == 1);
    const auto deleted = provider.gid_status();
    assert(!deleted.live && deleted.adds == deleted.deletes);
    assert(provider.install_default_gid());
    provider.remove_default_gid();
    assert(!default_gid_context);
    assert(!provider.gid_status().live && provider.gid_status().deletes == deleted.deletes + 1);
    assert(provider.install_default_gid());
    assert(provider.gid_status().live && provider.gid_status().adds == deleted.adds + 2);
    assert(provider.sample_port(sampled) && sampled);
    provider.quiesce();
    assert(provider.sample_port(sampled) && !sampled);
    provider.dispatch_port_event(sampled);
    assert(port_event == 10);
    provider.remove_default_gid();
    assert(!default_gid_context);
    assert(provider.dispose());
    assert(hca.stop());
    assert(!sim.buffers && !pins);
}
void registration_index_reuse() {
    reset();
    Hca hca;
    AppleProvider provider;
    assert(hca.start() && provider.prepare(hca));
    Session s;
    s.open(provider);
    s.resources();
    s.connect(hca);
    AppleSGE sge{0x1000000, 64, 0};
    AppleSendWR wr{nullptr, 77, &sge, 1, 2, 0, 0};
    const AppleSendWR *bad = nullptr;
    AppleWC wc{};
    for (unsigned iteration = 0; iteration < 160; ++iteration) {
        sge.lkey = get<uint32_t>(s.mr, 0x10);
        assert(AppleProvider::post_send(s.qp, &wr, &bad) == 0);
        emit(s, iteration, uint16_t(iteration));
        assert(AppleProvider::poll_cq(s.cq, 1, &wc) == 1 && wc.id == 77);
        assert(AppleProvider::deregister_mr(s.mr, s.udata) == 0);
        s.mr = nullptr;
        assert(AppleProvider::post_send(s.qp, &wr, &bad) == -EACCES);
        assert(AppleProvider::register_mr(s.pd, 0x1000000, 8192, 0x1000000, 7, s.udata, &s.mr) == 0);
    }
    s.close();
    assert(provider.dispose() && hca.stop() && !pins && !sim.buffers);
    puts("PASS MR index invalidation, stale-key denial and registration churn beyond table size");
}
void failed_creates() {
    for (uint16_t opcode : {uint16_t(0x800), uint16_t(0x400), uint16_t(0x500), uint16_t(0x200)}) {
        for (bool timeout : {false, true}) {
            reset();
            Hca hca;
            AppleProvider provider;
            assert(hca.start() && provider.prepare(hca));
            Session s;
            s.open(provider);
            bool pd = false, cq = false;
            if (opcode != 0x800) {
                assert(AppleProvider::alloc_pd(s.pd, s.udata) == 0);
                pd = true;
            }
            if (opcode == 0x500) {
                uint32_t ca[3] = {31, 0, 0};
                assert(AppleProvider::create_cq(s.cq, ca, s.udata) == 0);
                cq = true;
            }
            sim.fail_opcode = opcode;
            sim.timeout = timeout;
            int result = 0;
            if (opcode == 0x800) result = AppleProvider::alloc_pd(s.pd, s.udata);
            if (opcode == 0x400) {
                uint32_t ca[3] = {31, 0, 0};
                result = AppleProvider::create_cq(s.cq, ca, s.udata);
            }
            if (opcode == 0x500) {
                alignas(8) uint8_t qa[0x58]{};
                put<void *>(qa, 0x10, s.cq);
                put<void *>(qa, 0x18, s.cq);
                put<uint32_t>(qa, 0x30, 31);
                put<uint32_t>(qa, 0x34, 31);
                put<uint32_t>(qa, 0x38, 1);
                put<uint32_t>(qa, 0x3c, 1);
                put<uint32_t>(qa, 0x4c, 2);
                result = AppleProvider::create_qp(s.qp, qa, s.udata);
            }
            if (opcode == 0x200)
                result = AppleProvider::register_mr(s.pd, 0x1000000, 4096, 0x1000000, 7, s.udata, &s.mr);
            assert(result < 0 && !s.mr);
            assert(provider.orphan_count() == unsigned(timeout));
            if (timeout) {
                const auto held = sim.buffers;
                assert(!provider.reclaim_orphans() && sim.buffers == held);
                if (opcode == 0x200) assert(pins == 1);
                sim.removed = true;
            }
            sim.fail_opcode = 0;
            assert(provider.reclaim_orphans() && !pins);
            if (cq) assert(AppleProvider::destroy_cq(s.cq, s.udata) == 0);
            if (pd) assert(AppleProvider::dealloc_pd(s.pd, s.udata) == 0);
            AppleProvider::dealloc_context(s.context);
            assert(provider.dispose());
            assert(hca.stop());
            assert(!sim.buffers);
        }
    }
}
// Recovery: a command gets no answer, the port is quarantined and nothing
// can be released; a function-level reset then lets every object and page
// go without one more command. A reset the device did not take changes
// nothing.
void function_reset_recovery() {
    using P = AppleProvider;
    for (bool refused : {true, false}) {
        reset();
        Hca hca;
        AppleProvider provider;
        assert(hca.start() && provider.prepare(hca));
        Session s;
        s.open(provider);
        assert(AppleProvider::alloc_pd(s.pd, s.udata) == 0);
        {
            uint32_t ca[3] = {31, 0, 0};
            assert(AppleProvider::create_cq(s.cq, ca, s.udata) == 0);
        }
        // The same process has a command channel with an object of its own.
        uint64_t token = 0;
        uint32_t handle = 0;
        uint8_t in[272]{}, out[64]{};
        assert(provider.user_open(token) == P::user_ok && token);
        cx5::write_be32(in, uint32_t(0x800) << 16);
        assert(provider.user_command(token, in, 16, out, 16, handle) == P::user_ok && handle);
        assert(provider.holders() == 2); // its context and its channel
        sim.fail_opcode = 0x200;
        sim.timeout = true;
        assert(AppleProvider::register_mr(s.pd, 0x1000000, 4096, 0x1000000, 7, s.udata, &s.mr) < 0 && !s.mr);
        assert(hca.transport.quarantined);
        assert(provider.orphan_count() == 1 && pins == 1);
        sim.fail_opcode = 0;
        sim.timeout = false;
        // The process goes: nothing it had can be destroyed on a quarantined
        // port, so its channel and its context's objects are left behind.
        // They are nobody's to close and must not be waited for.
        (void)provider.user_close(token);
        (void)AppleProvider::destroy_cq(s.cq, s.udata);
        (void)AppleProvider::dealloc_pd(s.pd, s.udata);
        AppleProvider::dealloc_context(s.context);
        assert(provider.holders() == 0 && provider.orphan_count() >= 1 && pins == 1);
        const auto held = sim.buffers;
        assert(!provider.reclaim_orphans() && sim.buffers == held);
        sim.reset_refused = refused;
        if (refused) {
            assert(provider.reset_function() == kIOReturnIOError && !hca.transport.reset_done());
            assert(hca.transport.quarantined && !provider.reclaim_orphans() && pins == 1 && sim.buffers == held);
            sim.reset_refused = false;
        }
        assert(provider.reset_function() == kIOReturnSuccess && hca.transport.reset_done() && sim.resets == 1);
        assert(hca.transport.quarantined && hca.transport.detached() && !hca.transport.ready());
        assert(provider.holders() == 0);
        // The stop, as after an unplug: told to quiesce, then everything goes.
        provider.quiesce();
        assert(provider.reclaim_orphans() && !pins && !provider.orphan_count());
        assert(provider.dispose());
        assert(hca.stop());
        assert(!sim.buffers);
    }
    puts("PASS a quarantined port is released after a function-level reset, with what a dead process left on it, and "
         "not after a reset the device refused");
}
void concurrent_allocations() {
    reset();
    Hca hca;
    AppleProvider provider;
    assert(hca.start() && provider.prepare(hca));
    Session s;
    s.open(provider);
    std::vector<std::thread> threads;
    for (unsigned t = 0; t < 4; ++t)
        threads.emplace_back([&] {
            for (unsigned n = 0; n < 100; ++n) {
                alignas(8) uint8_t pd[0x58]{};
                put(pd, 8, provider.device());
                assert(AppleProvider::alloc_pd(pd, s.udata) == 0);
                assert(AppleProvider::dealloc_pd(pd, s.udata) == 0);
            }
        });
    for (auto &thread : threads)
        thread.join();
    AppleProvider::dealloc_context(s.context);
    assert(provider.dispose() && hca.stop());
}
} // namespace
static void jumbo_provider() {
    assert(!sim.buffers);
    sim = Simulation{};
    Hca hca;
    AppleProvider provider;
    assert(hca.start() && hca.configure_ethernet_mtu(9000) && provider.prepare(hca));
    bool active = false;
    assert(provider.sample_port(active)); // No network bound yet.
    alignas(8) uint8_t attr[0x48]{};
    assert(!AppleProvider::query_port(provider.device(), 1, attr));
    assert(get<uint32_t>(attr, 0xc) == 5 && get<uint32_t>(attr, 0x10) == 5);
    Session s;
    s.open(provider);
    s.resources();
    s.connect(hca, 6, 5);
    s.close();
    assert(provider.dispose() && hca.stop() && !sim.buffers);
}
// R2 regression: a stalled firmware port query (health timer path) must not
// prevent post/poll on a healthy CQ; both still serialize against concurrent
// object-lifecycle firmware commands through the command lock.
static thread_local bool tracked_crud = false;
static void command_lock_decoupling() {
    reset();
    Hca hca;
    AppleProvider provider;
    assert(hca.start() && provider.prepare(hca));
    Session s;
    s.open(provider);
    s.resources();
    s.connect(hca);
    // Establish a real ready/port-query baseline before injecting the blocked
    // sampler, so an unrelated startup failure cannot leave the gate unsignaled.
    assert(hca.transport.ready() && hca.transport.initialized);
    bool baseline_active = false;
    assert(provider.sample_port(baseline_active));
    sim.port_gate = true;
    std::thread sampler([&] {
        bool active = false;
        assert(provider.sample_port(active));
    });
    sim.port_arrived.get_future().wait();
    // A CRUD callback waiting for the sampler must not monopolize the data
    // mutex. The hook identifies the real lock attempt, not a timed guess.
    std::promise<void> crud_waiting;
    bool reported = false;
    test_lock_attempt = [&](IOLock *lock) {
        if (tracked_crud && lock == sim.blocked_command_lock && !reported) {
            reported = true;
            crud_waiting.set_value();
        }
    };
    std::thread crud([&] {
        tracked_crud = true;
        alignas(8) uint8_t pd[0x58]{};
        put(pd, 8, provider.device());
        assert(!AppleProvider::alloc_pd(pd, s.udata));
        assert(!AppleProvider::dealloc_pd(pd, s.udata));
    });
    crud_waiting.get_future().wait();
    auto data = std::async(std::launch::async, [&] {
        AppleSGE sge{0x1000000, 4096, get<uint32_t>(s.mr, 0x10)};
        AppleRDMAWR wr{{nullptr, 77, &sge, 1, 0, 0, 0}, 0x8000000, 9, 0};
        const AppleSendWR *bad = nullptr;
        AppleWC completion{};
        assert(!AppleProvider::post_send(s.qp, &wr.base, &bad));
        emit(s, 0, 0);
        assert(AppleProvider::poll_cq(s.cq, 1, &completion) == 1 && completion.id == 77);
    });
    const bool progressed = data.wait_for(std::chrono::milliseconds(100)) == std::future_status::ready;
    sim.port_continue.set_value();
    sampler.join();
    crud.join();
    data.get();
    test_lock_attempt = nullptr;
    sim.port_gate = false;
    assert(progressed && "CRUD waiting on firmware must not hold the data lock");
    s.close();
    assert(provider.dispose() && hca.stop() && !sim.buffers);
    puts("PASS sampler plus waiting CRUD preserve post/poll progress and command serialization");
}
// Deep queues through the provider's own entry points: sizes are granted as
// one less than the ring, the limits are advertised, a kernel-posted QP
// takes exactly what it was granted, and a deep CQ maps whole or not at all.
static void deep_queue_provider() {
    reset();
    Hca hca;
    AppleProvider provider;
    assert(hca.start() && provider.prepare(hca));
    alignas(8) uint8_t device[0x130]{};
    assert(AppleProvider::query_device(provider.device(), device, nullptr) == 0);
    assert(get<uint32_t>(device, 0x30) == 1023 && get<uint32_t>(device, 0x58) == 16383);
    Session s;
    s.open(provider);
    assert(AppleProvider::alloc_pd(s.pd, s.udata) == 0);
    for (uint32_t refused : {0u, 16384u, 100000u}) {
        uint32_t attr[3] = {refused, 0, 0};
        assert(AppleProvider::create_cq(s.cq, attr, s.udata) == -EOPNOTSUPP);
    }
    uint32_t cq_attr[3] = {2000, 0, 0};
    assert(AppleProvider::create_cq(s.cq, cq_attr, s.udata) == 0 && get<uint32_t>(s.cq, 0x28) == 2047);
    alignas(8) uint8_t qa[0x58]{};
    put<void *>(qa, 0x10, s.cq);
    put<void *>(qa, 0x18, s.cq);
    put<uint32_t>(qa, 0x38, 1);
    put<uint32_t>(qa, 0x3c, 1);
    put<uint32_t>(qa, 0x4c, 2);
    for (auto sizes : {std::pair<uint32_t, uint32_t>{0, 31}, {31, 0}, {1024, 31}, {31, 1024}}) {
        put<uint32_t>(qa, 0x30, sizes.first);
        put<uint32_t>(qa, 0x34, sizes.second);
        assert(AppleProvider::create_qp(s.qp, qa, s.udata) == -EOPNOTSUPP);
    }
    put<uint32_t>(qa, 0x30, 256);
    put<uint32_t>(qa, 0x34, 1000);
    assert(AppleProvider::create_qp(s.qp, qa, s.udata) == 0);
    assert((get<uint32_t>(qa, 0x30) == 511 || get<uint32_t>(qa, 0x30) == 256) && get<uint32_t>(qa, 0x34) == 1023);
    assert(AppleProvider::register_mr(s.pd, 0x1000000, 8192, 0x1000000, 7, s.udata, &s.mr) == 0);
    {
        unsigned regions = 0;
        uint64_t bytes = 0;
        provider.region_counts(regions, bytes);
        assert(regions == 1 && bytes == 16384);
    }
    s.connect(hca);
    AppleSGE sge{0x1000000, 4096, get<uint32_t>(s.mr, 0x10)};
    AppleRDMAWR wr{{nullptr, 0, &sge, 1, 0, 0, 0}, 0x8000000, 9, 0};
    AppleRecvWR recv{nullptr, 0, &sge, 1};
    const AppleSendWR *bad = nullptr;
    const AppleRecvWR *bad_recv = nullptr;
    for (unsigned i = 0; i < 511; ++i) {
        wr.base.id = 9000 + i;
        assert(AppleProvider::post_send(s.qp, &wr.base, &bad) == 0);
    }
    assert(AppleProvider::post_send(s.qp, &wr.base, &bad) == -ENOMEM && bad == &wr.base);
    for (unsigned i = 0; i < 1023; ++i) {
        recv.id = 20000 + i;
        assert(AppleProvider::post_recv(s.qp, &recv, &bad_recv) == 0);
    }
    assert(AppleProvider::post_recv(s.qp, &recv, &bad_recv) == -ENOMEM && bad_recv == &recv);
    // The registration cannot go while a deep queue still names it.
    assert(AppleProvider::deregister_mr(s.mr, s.udata) == -EBUSY);
    // Completions in the 2048-entry ring, polled in batches.
    const auto qpn = get<uint32_t>(s.qp, 0xc0);
    auto *ring = sim.maps.at(sim.cq_dma.begin()->second);
    for (unsigned i = 0; i < 511; ++i) {
        auto *entry = ring + (i & 2047) * 64;
        memset(entry, 0, 64);
        cx5::write_be32(entry + 56, qpn);
        entry[60] = uint8_t(i >> 8);
        entry[61] = uint8_t(i);
        entry[63] = 0;
    }
    AppleWC wc[64];
    unsigned polled = 0;
    for (int n; (n = AppleProvider::poll_cq(s.cq, 64, wc)) > 0; polled += unsigned(n))
        for (int i = 0; i < n; ++i)
            assert(wc[i].id == 9000 + polled + unsigned(i) && !wc[i].status && wc[i].opcode == 1);
    assert(polled == 511 && AppleProvider::post_send(s.qp, &wr.base, &bad) == 0);
    // Mapping: the whole deep ring read-only, never the smallest ring's size.
    alignas(8) uint8_t vma[0xb0]{};
    put<uint64_t>(vma, 0x10, 18);
    put<uint64_t>(vma, 0x18, 1);
    put<uint64_t>(vma, 0x20, 0x20000);
    auto map = get<int (*)(void *, void *)>(provider.operations(), 0xf8);
    put<uint64_t>(vma, 8, 16384);
    assert(map(s.context, vma) == -EPERM);
    put<uint64_t>(vma, 8, realmlx5_cq_map_bytes(11) + 16384);
    assert(map(s.context, vma) == -EPERM);
    put<uint64_t>(vma, 8, realmlx5_cq_map_bytes(11) + 1);
    assert(map(s.context, vma) == -EPERM);
    put<uint64_t>(vma, 8, realmlx5_cq_map_bytes(11));
    assert(map(s.context, vma) == 0);
    auto *held = get<IOMemoryDescriptor *>(vma, 0x28);
    assert(held && realmlx5_cq_observe(held->bytes, 11) == 0 && realmlx5_cq_consumer(held->bytes, 11) == 511);
    // A kernel-posted queue is never mapped, whatever its size.
    alignas(8) uint8_t qvma[0xb0]{};
    put<uint64_t>(qvma, 0x10, AppleProvider::queue_page_base + qpn);
    put<uint64_t>(qvma, 0x18, 3);
    put<uint64_t>(qvma, 0x20, 0x20000);
    put<uint64_t>(qvma, 8, 98304);
    assert(map(s.context, qvma) == -EPERM);
    alignas(8) uint8_t reset_attr[0xc8]{};
    assert(AppleProvider::modify_qp(s.qp, reset_attr, 1, s.udata) == 0);
    s.close();
    assert(provider.dispose() && hca.stop());
    assert(sim.buffers == 1 && realmlx5_cq_observe(held->bytes, 11) == -1);
    held->release();
    assert(!sim.buffers);
    puts("PASS deep queues through the provider: granted sizes, advertised limits, exact credits, whole-ring mapping");
}
static void cq_observation_mapping() {
    reset();
    Hca hca;
    AppleProvider provider;
    assert(hca.start() && provider.prepare(hca));
    Session s, other;
    s.open(provider);
    other.open(provider);
    s.resources();
    s.connect(hca);
    alignas(8) uint8_t vma[0xb0]{};
    put<uint64_t>(vma, 8, realmlx5_cq_map_bytes(5));
    put<uint64_t>(vma, 0x10, 18);
    put<uint64_t>(vma, 0x18, 1);
    put<uint64_t>(vma, 0x20, 0x20000);
    auto map = get<int (*)(void *, void *)>(provider.operations(), 0xf8);
    assert(map(other.context, vma) == -ENOENT); // No foreign-context CQ mapping.
    for (uint64_t protection : {0ull, 2ull, 3ull, 4ull, 5ull, 7ull}) {
        put(vma, 0x18, protection);
        assert(map(s.context, vma) == -EPERM);
    }
    put<uint64_t>(vma, 0x18, 1);
    put<uint64_t>(vma, 0x20, 0);
    assert(map(s.context, vma) == -EPERM);
    put<uint64_t>(vma, 0x20, 0x20000);
    put<uint64_t>(vma, 8, 32768);
    assert(map(s.context, vma) == -EPERM);
    put<uint64_t>(vma, 8, realmlx5_cq_map_bytes(5));
    put<uint64_t>(vma, 0, 16384);
    assert(map(s.context, vma) == -EPERM);
    put<uint64_t>(vma, 0, 0);
    for (uint64_t page : {0ull, 0x100000002ull}) {
        put(vma, 0x10, page);
        assert(map(s.context, vma) == -EINVAL);
    }
    // The write-combined UAR page is a defined name even without user queues:
    // read-only is a protection error, writable is an unsupported feature.
    put<uint64_t>(vma, 0x10, AppleProvider::uar_wc_page_number);
    assert(map(s.context, vma) == -EPERM);
    put<uint64_t>(vma, 0x18, 3);
    assert(map(s.context, vma) == -EOPNOTSUPP);
    put<uint64_t>(vma, 0x18, 1);
    put<uint64_t>(vma, 0x10, 18);
    assert(map(s.context, vma) == 0);
    auto *held = get<IOMemoryDescriptor *>(vma, 0x28);
    assert(held && held->references == 1 && realmlx5_cq_observe(held->bytes, 5) == 0);
    assert(map(s.context, vma) == -EPERM); // Never overwrite an existing descriptor.
    AppleSGE sge{0x1000000, 4096, get<uint32_t>(s.mr, 0x10)};
    AppleRDMAWR wr{{nullptr, 0, &sge, 1, 0, 0, 0}, 0x8000000, 9, 0};
    const AppleSendWR *bad = nullptr;
    AppleWC completion{};
    for (unsigned i = 0; i < 65; ++i) {
        wr.base.id = 100 + i;
        assert(AppleProvider::post_send(s.qp, &wr.base, &bad) == 0);
        assert(realmlx5_cq_observe(held->bytes, 5) == 0);
        emit(s, i, uint16_t(i));
        assert(realmlx5_cq_observe(held->bytes, 5) == 1);
        assert(AppleProvider::poll_cq(s.cq, 1, &completion) == 1);
        assert(completion.id == wr.base.id && realmlx5_cq_observe(held->bytes, 5) == 0);
    }
    // Reset purges a queued completion and publishes the new consumer; a
    // userspace-only shadow counter would become stale at this point.
    assert(AppleProvider::post_send(s.qp, &wr.base, &bad) == 0);
    emit(s, 65, 65);
    alignas(8) uint8_t reset_attr[0xc8]{};
    assert(AppleProvider::modify_qp(s.qp, reset_attr, 1, s.udata) == 0);
    assert(realmlx5_cq_observe(held->bytes, 5) == 0);
    provider.quiesce();
    assert(realmlx5_cq_observe(held->bytes, 5) == -1);
    s.close();
    AppleProvider::dealloc_context(other.context);
    assert(provider.dispose() && hca.stop());
    assert(sim.buffers == 1 && held->references == 1 && realmlx5_cq_observe(held->bytes, 5) == -1);
    held->release();
    assert(!sim.buffers); // VMA::close drops its reference.

    alignas(16384) uint8_t bytes[16384]{};
    realmlx5_cq_set_live(bytes, 5, 1);
    for (uint32_t consumer : {31u, 32u, 63u, 64u, 0xffffffu, 0x1000000u}) {
        auto &owner = bytes[(consumer & 31) * 64 + 63];
        owner = uint8_t((consumer >> 5) & 1);
        realmlx5_cq_set_consumer(bytes, 5, consumer);
        assert(realmlx5_cq_observe(bytes, 5) == 1);
        owner ^= 1;
        assert(realmlx5_cq_observe(bytes, 5) == 0);
        owner = 0xf0 | uint8_t((consumer >> 5) & 1);
        assert(realmlx5_cq_observe(bytes, 5) == 0);
    }
    puts("PASS read-only CQ mapping contract, context isolation, retained lifetime, reset and wrap observation (fake "
         "Apple core)");
}
static void cq_mapping_quota() {
    reset();
    Hca hca;
    AppleProvider provider;
    assert(hca.start() && provider.prepare(hca));
    Session s;
    s.open(provider);
    uint32_t attr[3] = {31, 0, 0};
    std::vector<IOMemoryDescriptor *> retained;
    for (unsigned i = 0; i <= AppleProvider::context_mapping_limit; ++i) {
        put<uint32_t>(s.cq_object, 0x30, i);
        assert(AppleProvider::create_cq(s.cq, attr, s.udata) == 0);
        alignas(8) uint8_t vma[0xb0]{};
        put<uint64_t>(vma, 8, realmlx5_cq_map_bytes(5));
        put<uint64_t>(vma, 0x10, uint64_t(i) + 1);
        put<uint64_t>(vma, 0x18, 1);
        put<uint64_t>(vma, 0x20, 0x20000);
        if (i == 0) {
            // Failed descriptor initialization must return its quota slot.
            IOSubMemoryDescriptor::fail_init = true;
            assert(AppleProvider::mmap(s.context, vma) == -ENOMEM);
            assert(!get<void *>(vma, 0x28));
            IOSubMemoryDescriptor::fail_init = false;
        }
        if (i == AppleProvider::context_mapping_limit) {
            assert(AppleProvider::mmap(s.context, vma) == -ENOMEM);
            assert(!get<void *>(vma, 0x28));
            retained.back()->release();
            retained.pop_back();
        }
        assert(AppleProvider::mmap(s.context, vma) == 0);
        retained.push_back(get<IOMemoryDescriptor *>(vma, 0x28));
        if (i == AppleProvider::context_mapping_limit) {
            hca.transport.quarantined = true;
            alignas(8) uint8_t port[0x48]{};
            (void)AppleProvider::query_port(provider.device(), 1, port);
            assert(realmlx5_cq_observe(retained.back()->bytes, 5) == -1);
            hca.transport.quarantined = false; // Only a simulated failure.
        }
        assert(AppleProvider::destroy_cq(s.cq, s.udata) == 0);
        assert(realmlx5_cq_observe(retained.back()->bytes, 5) == -1);
    }
    AppleProvider::dealloc_context(s.context);
    assert(provider.dispose() && hca.stop());
    assert(sim.buffers == AppleProvider::context_mapping_limit);
    for (auto *mapping : retained)
        mapping->release();
    assert(!sim.buffers);
    puts("PASS retired mapping quota, failed-map refund, slot reuse, quarantine publication and provider-independent "
         "lifetime");
}
static void context_quota_fairness() {
    reset();
    Hca hca;
    AppleProvider provider;
    assert(hca.start() && provider.prepare(hca));
    Session a, b;
    a.open(provider);
    b.open(provider);
    constexpr unsigned limit = AppleProvider::context_resource_limit;
    alignas(8) static uint8_t pds[limit + 1][0x58];
    memset(pds, 0, sizeof(pds));
    for (unsigned i = 0; i < limit; ++i) {
        put(pds[i], 8, provider.device());
        assert(!AppleProvider::alloc_pd(pds[i], a.udata));
    }
    put(pds[limit], 8, provider.device());
    assert(AppleProvider::alloc_pd(pds[limit], a.udata) == -ENOMEM);
    assert(!AppleProvider::alloc_pd(pds[limit], b.udata));
    assert(!AppleProvider::dealloc_pd(pds[limit], b.udata));
    for (unsigned i = 0; i < limit; ++i)
        assert(!AppleProvider::dealloc_pd(pds[i], a.udata));
    AppleProvider::dealloc_context(a.context);
    AppleProvider::dealloc_context(b.context);
    assert(provider.dispose() && hca.stop());
    puts("PASS one context cannot consume the full device PD quota");
}
static void remaining_context_quotas() {
    for (unsigned kind = 0; kind < 3; ++kind) {
        reset();
        Hca hca;
        AppleProvider provider;
        assert(hca.start() && provider.prepare(hca));
        Session a, b;
        a.open(provider);
        b.open(provider);
        a.resources();
        b.resources();
        // Memory regions have their own per-context limit.
        constexpr unsigned most = AppleProvider::context_mr_limit;
        static_assert(most >= AppleProvider::context_resource_limit);
        const unsigned limit = kind == 2 ? AppleProvider::context_mr_limit : AppleProvider::context_resource_limit;
        alignas(8) static uint8_t cores[most][0x120];
        static void *mrs[most];
        memset(cores, 0, sizeof(cores));
        memset(mrs, 0, sizeof(mrs));
        auto create = [&](unsigned index, Session &owner) {
            put(cores[index], 0, provider.device());
            if (kind == 0) {
                uint32_t attr[3] = {31, 0, 0};
                return AppleProvider::create_cq(cores[index], attr, owner.udata);
            }
            if (kind == 2)
                return AppleProvider::register_mr(owner.pd, 0x1000000, 8192, 0x1000000, 7, owner.udata, &mrs[index]);
            put<void *>(cores[index], 8, owner.pd);
            alignas(8) uint8_t attr[0x58]{};
            put<void *>(attr, 0x10, owner.cq);
            put<void *>(attr, 0x18, owner.cq);
            put<uint32_t>(attr, 0x30, 31);
            put<uint32_t>(attr, 0x34, 31);
            put<uint32_t>(attr, 0x38, 1);
            put<uint32_t>(attr, 0x3c, 1);
            put<uint32_t>(attr, 0x4c, 2);
            return AppleProvider::create_qp(cores[index], attr, owner.udata);
        };
        auto destroy = [&](unsigned index, Session &owner) {
            return kind == 0   ? AppleProvider::destroy_cq(cores[index], owner.udata)
                   : kind == 1 ? AppleProvider::destroy_qp(cores[index], owner.udata)
                               : AppleProvider::deregister_mr(mrs[index], owner.udata);
        };
        for (unsigned i = 0; i < limit - 1; ++i)
            assert(!create(i, a));
        assert(create(limit - 1, a) == -ENOMEM && !create(limit - 1, b));
        assert(!destroy(limit - 1, b));
        for (unsigned i = 0; i < limit - 1; ++i)
            assert(!destroy(i, a));
        a.close();
        b.close();
        assert(provider.dispose() && hca.stop());
    }
    // Both quotas remain charged through context/provider destruction: full
    // per-context budgets fill the device quota, the next context gets only
    // the remainder, and a released mapping makes room again.
    reset();
    Hca hca;
    AppleProvider provider;
    assert(hca.start() && provider.prepare(hca));
    constexpr unsigned per_context = AppleProvider::context_mapping_limit, device_quota = CQMappingQuota::limit;
    constexpr unsigned full = device_quota / per_context, remainder = device_quota - full * per_context;
    static_assert(remainder > 0 && remainder < per_context);
    static Session sessions[full + 1];
    std::vector<IOMemoryDescriptor *> held;
    for (unsigned c = 0; c <= full; ++c) {
        auto &session = sessions[c];
        session = Session{};
        session.open(provider);
        uint32_t attr[3] = {31, 0, 0};
        assert(!AppleProvider::create_cq(session.cq, attr, session.udata));
        const unsigned maps = c < full ? per_context : remainder + 1;
        for (unsigned n = 0; n < maps; ++n) {
            alignas(8) uint8_t vma[0xb0]{};
            put<uint64_t>(vma, 8, realmlx5_cq_map_bytes(5));
            put<uint64_t>(vma, 0x10, 18);
            put<uint64_t>(vma, 0x18, 1);
            put<uint64_t>(vma, 0x20, 0x20000);
            if (c == full && n == remainder) {
                assert(AppleProvider::mmap(session.context, vma) == -ENOMEM);
                held.front()->release();
                held.erase(held.begin());
            }
            assert(!AppleProvider::mmap(session.context, vma));
            held.push_back(get<IOMemoryDescriptor *>(vma, 0x28));
        }
    }
    for (auto &session : sessions) {
        assert(!AppleProvider::destroy_cq(session.cq, session.udata));
        AppleProvider::dealloc_context(session.context);
    }
    assert(provider.dispose() && hca.stop() && sim.buffers == full + 1);
    for (auto *mapping : held)
        mapping->release();
    assert(!sim.buffers);
    puts("PASS per-context CQ/QP/MR fairness and retained per-context/global mapping quotas");
}
// One simulated process with many objects. The wrappers stand in for the
// core's allocations; QP i uses PD i and CQ i modulo what exists.
struct Crowd {
    alignas(8) uint8_t context[0x68]{}, udata[0x50]{};
    struct PdCore {
        alignas(8) uint8_t bytes[0x58];
    };
    struct CqCore {
        alignas(8) uint8_t bytes[0xc8];
    };
    struct QpCore {
        alignas(8) uint8_t bytes[0x120];
    };
    std::vector<PdCore> pds;
    std::vector<CqCore> cqs;
    std::vector<QpCore> qps;
    std::vector<void *> mrs;
    std::vector<uint32_t> cq_ids;
    AppleProvider *provider = nullptr;
    void open(AppleProvider &p) {
        provider = &p;
        memset(context, 0, sizeof(context));
        memset(udata, 0, sizeof(udata));
        put(context, 0, p.device());
        put<void *>(udata, 0x48, context);
        assert(AppleProvider::alloc_context(context, udata) == 0);
    }
    // Storage is reserved up front: the provider keeps the wrapper addresses.
    void reserve(unsigned queue_objects, unsigned regions) {
        pds.assign(queue_objects + 1, PdCore{});
        cqs.assign(queue_objects + 1, CqCore{});
        qps.assign(queue_objects + 1, QpCore{});
        mrs.assign(regions + 1, nullptr);
        cq_ids.assign(queue_objects + 1, 0);
    }
    int pd(unsigned i) {
        memset(pds[i].bytes, 0, sizeof(pds[i].bytes));
        put(pds[i].bytes, 8, provider->device());
        return AppleProvider::alloc_pd(pds[i].bytes, udata);
    }
    int cq(unsigned i) {
        memset(cqs[i].bytes, 0, sizeof(cqs[i].bytes));
        put(cqs[i].bytes, 0, provider->device());
        uint32_t attr[3] = {31, 0, 0};
        const int error = AppleProvider::create_cq(cqs[i].bytes, attr, udata);
        if (!error) cq_ids[i] = sim.cq_dma.rbegin()->first; // Firmware numbers only grow in the simulation.
        return error;
    }
    int qp(unsigned i, unsigned pd_index, unsigned cq_index) {
        memset(qps[i].bytes, 0, sizeof(qps[i].bytes));
        put(qps[i].bytes, 0, provider->device());
        put<void *>(qps[i].bytes, 8, pds[pd_index].bytes);
        alignas(8) uint8_t attr[0x58]{};
        put<void *>(attr, 0x10, cqs[cq_index].bytes);
        put<void *>(attr, 0x18, cqs[cq_index].bytes);
        put<uint32_t>(attr, 0x30, 31);
        put<uint32_t>(attr, 0x34, 31);
        put<uint32_t>(attr, 0x38, 1);
        put<uint32_t>(attr, 0x3c, 1);
        put<uint32_t>(attr, 0x4c, 2);
        return AppleProvider::create_qp(qps[i].bytes, attr, udata);
    }
    int mr(unsigned i, unsigned pd_index) {
        return AppleProvider::register_mr(pds[pd_index].bytes, 0x1000000, 8192, 0x1000000, 7, udata, &mrs[i]);
    }
    // INIT, RTR and RTS with the same attributes as Session::connect.
    void connect(Hca &hca, unsigned i) {
        alignas(8) uint8_t attr[0xc8]{}, gid[0x30]{};
        auto *core = qps[i].bytes;
        put<uint32_t>(attr, 0, 1);
        put<uint32_t>(attr, 0x20, 6);
        put<uint32_t>(attr, 0xbc, 1);
        assert(AppleProvider::modify_qp(core, attr, 1 | 8 | 16 | 32, udata) == 0);
        put<uint32_t>(attr, 0, 2);
        put<uint32_t>(attr, 8, 3);
        put<uint32_t>(attr, 0x14, 0x123456);
        put<uint32_t>(attr, 0x1c, 17);
        memcpy(gid + 0x10, hca.gid, 16);
        put<uint32_t>(gid, 0x20, 2);
        put<uint32_t>(gid, 0x28, 1);
        put<void *>(attr, 0x40, gid);
        attr[0x48] = 0xfe;
        attr[0x49] = 0x80;
        attr[0x5d] = 64;
        put<uint32_t>(attr, 0x64, 1);
        attr[0x68] = 1;
        put<uint32_t>(attr, 0x6c, 2);
        attr[0x70] = 2;
        attr[0xb7] = 1;
        attr[0xb8] = 9;
        assert(AppleProvider::modify_qp(core, attr, 1 | 128 | 256 | 1048576 | 4096 | 131072 | 32768, udata) == 0);
        put<uint32_t>(attr, 0, 3);
        attr[0xb6] = 1;
        put<uint32_t>(attr, 0x18, 0x654321);
        attr[0xc0] = 14;
        attr[0xc1] = 7;
        attr[0xc2] = 7;
        assert(AppleProvider::modify_qp(core, attr, 1 | 512 | 1024 | 2048 | 65536 | 8192, udata) == 0);
    }
    // One WRITE on QP i from region `region`, completed by the simulated
    // device on CQ `cq_index` and polled back: the whole path by wrapper.
    void transfer(unsigned i, unsigned cq_index, unsigned region, uint64_t id, uint32_t consumer, uint16_t counter) {
        AppleSGE sge{0x1000000, 4096, get<uint32_t>(mrs[region], 0x10)};
        AppleRDMAWR wr{{nullptr, id, &sge, 1, 0, 0, 0}, 0x8000000, 9, 0};
        const AppleSendWR *bad = nullptr;
        assert(AppleProvider::post_send(qps[i].bytes, &wr.base, &bad) == 0 && !bad);
        auto *entry = sim.maps.at(sim.cq_dma.at(cq_ids[cq_index])) + (consumer & 31) * 64;
        memset(entry, 0, 64);
        cx5::write_be32(entry + 56, get<uint32_t>(qps[i].bytes, 0xc0));
        cx5::write_be32(entry + 44, 4096);
        entry[60] = uint8_t(counter >> 8);
        entry[61] = uint8_t(counter);
        entry[63] = uint8_t((consumer >> 5) & 1);
        AppleWC wc{};
        assert(AppleProvider::poll_cq(cqs[cq_index].bytes, 1, &wc) == 1 && wc.id == id && wc.qp == qps[i].bytes &&
               wc.status == 0);
        assert(AppleProvider::poll_cq(cqs[cq_index].bytes, 1, &wc) == 0);
    }
};
static void object_limits_at_scale() {
    // Four processes fill the device: 1024 PDs, CQs and QPs and 2048 memory
    // regions each. Every limit is enforced one past it, per process while
    // the device has room and per device once it is full; posting and
    // polling resolve the right object among thousands; an orderly close, a
    // clean exit that destroys nothing and an exit whose destroys the
    // firmware refuses all return every object.
    constexpr unsigned per = AppleProvider::context_resource_limit, device = AppleProvider::resource_limit;
    constexpr unsigned regions = AppleProvider::context_mr_limit, device_regions = AppleProvider::mr_limit;
    constexpr unsigned crowds = device / per;
    static_assert(per == 1024 && device == 4096 && regions == 16384 && device_regions == 65536);
    static_assert(crowds * per == device && crowds * regions == device_regions && crowds >= 4);
    reset();
    Hca hca;
    AppleProvider provider;
    assert(hca.start() && provider.prepare(hca));
    alignas(8) uint8_t attr[0x130]{};
    assert(AppleProvider::query_device(provider.device(), attr, nullptr) == 0);
    assert(get<uint32_t>(attr, 0x2c) == per && get<uint32_t>(attr, 0x54) == per &&
           get<uint32_t>(attr, 0x5c) == regions && get<uint32_t>(attr, 0x60) == per);
    const size_t idle = sim.objects.size();
    static Crowd crowd[crowds];
    static Crowd late;
    // The late process takes one PD and one CQ first, so it can still ask
    // for a QP once the device is full; the last crowd leaves it that room.
    late = Crowd{};
    late.open(provider);
    late.reserve(per, regions);
    assert(!late.pd(0) && !late.cq(0));
    for (unsigned c = 0; c < crowds; ++c) {
        auto &who = crowd[c];
        who = Crowd{};
        who.open(provider);
        who.reserve(per, regions);
        const unsigned own = c + 1 == crowds ? per - 1 : per;
        for (unsigned i = 0; i < own; ++i)
            assert(!who.pd(i) && !who.cq(i));
        for (unsigned i = 0; i < per; ++i)
            assert(!who.qp(i, i % own, i % own));
        for (unsigned i = 0; i < regions; ++i)
            assert(!who.mr(i, i % own));
        if (c + 1 < crowds) {
            // One past each per-process limit, while the device has room.
            assert(who.pd(per) == -ENOMEM && who.cq(per) == -ENOMEM && who.qp(per, 0, 0) == -ENOMEM &&
                   who.mr(regions, 0) == -ENOMEM);
            assert(!who.mrs[regions]);
        }
    }
    assert(sim.objects.size() == idle + 3 * size_t(device) + device_regions && pins == device_regions);
    // The device is full for every kind, also for a process below its own limit.
    assert(late.pd(1) == -ENOMEM && late.cq(1) == -ENOMEM && late.qp(0, 0, 0) == -ENOMEM && late.mr(0, 0) == -ENOMEM);
    assert(crowd[crowds - 1].pd(per - 1) == -ENOMEM && crowd[crowds - 1].cq(per - 1) == -ENOMEM);
    // A refused create leaves nothing behind and its wrapper is unknown.
    assert(sim.objects.size() == idle + 3 * size_t(device) + device_regions && provider.orphan_count() == 0);
    AppleWC none{};
    const AppleSendWR *bad = nullptr;
    AppleSGE sge{0x1000000, 4096, 1};
    AppleSendWR stray{nullptr, 1, &sge, 1, 0, 0, 0};
    assert(AppleProvider::post_send(late.qps[0].bytes, &stray, &bad) == -EINVAL);
    assert(AppleProvider::poll_cq(late.cqs[1].bytes, 1, &none) == -EINVAL);
    // The first and the last object of the first and the last process.
    uint64_t id = 0x7000;
    for (unsigned c : {0u, crowds - 1})
        for (unsigned i : {0u, per - 1}) {
            // QP i sits on PD and CQ `shared`; so does region shared+own.
            const unsigned own = c + 1 == crowds ? per - 1 : per, shared = i % own;
            // In the last process both QPs share CQ 0: its second completion.
            const uint32_t consumer = shared != i;
            crowd[c].connect(hca, i);
            crowd[c].transfer(i, shared, shared + own, ++id, consumer, 0);
        }
    // A region of another process, or of another PD, is refused by key.
    {
        AppleSGE foreign{0x1000000, 4096, get<uint32_t>(crowd[1].mrs[0], 0x10)};
        AppleRDMAWR wr{{nullptr, 9, &foreign, 1, 0, 0, 0}, 0x8000000, 9, 0};
        assert(AppleProvider::post_send(crowd[0].qps[0].bytes, &wr.base, &bad) == -EACCES);
        AppleSGE other{0x1000000, 4096, get<uint32_t>(crowd[0].mrs[1], 0x10)};
        AppleRDMAWR wr2{{nullptr, 9, &other, 1, 0, 0, 0}, 0x8000000, 9, 0};
        assert(AppleProvider::post_send(crowd[0].qps[0].bytes, &wr2.base, &bad) == -EACCES);
    }
    // Process 0 closes in order.
    {
        auto &who = crowd[0];
        for (unsigned i = 0; i < per; ++i)
            assert(!AppleProvider::destroy_qp(who.qps[i].bytes, who.udata));
        for (unsigned i = 0; i < regions; ++i)
            assert(!AppleProvider::deregister_mr(who.mrs[i], who.udata));
        for (unsigned i = 0; i < per; ++i)
            assert(!AppleProvider::destroy_cq(who.cqs[i].bytes, who.udata));
        for (unsigned i = 0; i < per; ++i)
            assert(!AppleProvider::dealloc_pd(who.pds[i].bytes, who.udata));
        AppleProvider::dealloc_context(who.context);
        assert(provider.orphan_count() == 0);
        assert(sim.objects.size() == idle + 3 * size_t(device - per) + device_regions - regions &&
               pins == device_regions - regions);
        assert(AppleProvider::post_send(who.qps[0].bytes, &stray, &bad) == -EINVAL);
    }
    // Process 1 exits without destroying anything; the firmware answers, so
    // deallocating its context returns every object at once.
    {
        auto &who = crowd[1];
        AppleProvider::dealloc_context(who.context);
        assert(provider.orphan_count() == 0 && provider.orphan_uar_count() == 0);
        assert(sim.objects.size() == idle + 3 * size_t(device - 2 * per) + device_regions - 2 * regions &&
               pins == device_regions - 2 * regions);
        assert(AppleProvider::post_send(who.qps[per - 1].bytes, &stray, &bad) == -EINVAL);
        assert(AppleProvider::poll_cq(who.cqs[per - 1].bytes, 1, &none) == -EINVAL);
    }
    // Process 2 dies while the firmware refuses DESTROY_QP: its QPs, and the
    // CQs and PDs they hold, become orphans; its regions are returned.
    auto &dead = crowd[2];
    sim.fail_opcode = 0x501;
    assert(AppleProvider::destroy_qp(dead.qps[0].bytes, dead.udata) == -EBUSY);
    assert(AppleProvider::destroy_cq(dead.cqs[0].bytes, dead.udata) == -EBUSY);
    AppleProvider::dealloc_context(dead.context);
    assert(provider.orphan_count() == 3 * size_t(per) && pins == device_regions - 3 * regions);
    // The next process gets the same wrapper addresses from the core and
    // fills its own limits beside the orphans, which still count against
    // the device: none of its objects is mistaken for a dead one.
    dead.open(provider);
    assert(provider.orphan_count() == 3 * size_t(per));
    for (unsigned i = 0; i < per; ++i)
        assert(!dead.pd(i) && !dead.cq(i));
    for (unsigned i = 0; i < per; ++i)
        assert(!dead.qp(i, i, i));
    for (unsigned i = 0; i < regions; ++i)
        assert(!dead.mr(i, i % per));
    assert(dead.pd(per) == -ENOMEM && dead.cq(per) == -ENOMEM && dead.qp(per, 0, 0) == -ENOMEM &&
           dead.mr(regions, 0) == -ENOMEM);
    assert(provider.orphan_count() == 3 * size_t(per));
    dead.connect(hca, 0);
    dead.transfer(0, 0, 0, ++id, 0, 0);
    dead.connect(hca, per - 1);
    dead.transfer(per - 1, per - 1, regions - 1, ++id, 0, 0);
    // The orphans hold the device at its limit for anybody else.
    static Crowd extra;
    extra = Crowd{};
    extra.open(provider);
    extra.reserve(per, regions);
    assert(!extra.pd(0) && !extra.cq(0) && !extra.qp(0, 0, 0));
    for (unsigned i = 1; i < per; ++i)
        assert(!extra.pd(i) && !extra.cq(i) && !extra.qp(i, i, i));
    assert(extra.pd(per) == -ENOMEM);
    // late+dead+crowd[3]+extra+orphans: PDs 1+1024+1023+1024+1024.
    assert(late.pd(1) == -ENOMEM && late.cq(1) == -ENOMEM);
    // With the firmware answering again the orphans are reclaimed and the
    // room returns.
    sim.fail_opcode = 0;
    assert(provider.reclaim_orphans() && provider.orphan_count() == 0);
    assert(!late.pd(1) && !late.cq(1) && !late.qp(0, 1, 1) && !late.mr(0, 1));
    late.connect(hca, 0);
    late.transfer(0, 1, 0, ++id, 0, 0);
    // Everything that is left goes through process exit.
    AppleProvider::dealloc_context(late.context);
    AppleProvider::dealloc_context(extra.context);
    AppleProvider::dealloc_context(dead.context);
    AppleProvider::dealloc_context(crowd[crowds - 1].context);
    assert(provider.orphan_count() == 0 && provider.orphan_uar_count() == 0);
    assert(provider.dispose() && hca.stop() && !sim.buffers && !pins && sim.objects.empty());
    puts("PASS 1024 PDs/CQs/QPs and 8192 regions per process, 4096 and 32768 per device: limits one past, lookup by "
         "wrapper, orderly close, exit and orphan reclaim at scale");
}
static void user_queue_mappings_at_scale() {
    // One process maps its UAR page and every one of its 1024 user-posted
    // QPs and 1024 observed CQs; the per-context mapping quota holds them
    // all and exit with every mapping still held retains exactly those.
    constexpr unsigned per = AppleProvider::context_resource_limit;
    static_assert(AppleProvider::context_mapping_limit >= 2 * per + 1);
    reset();
    Hca hca;
    hca.user_queues_requested = true;
    AppleProvider provider;
    assert(hca.start() && hca.user_queues && provider.prepare(hca));
    static Crowd who;
    who = Crowd{};
    who.open(provider);
    who.reserve(per, 0);
    static uint8_t cq_objects[per][0x38];
    std::vector<IOMemoryDescriptor *> held;
    alignas(8) uint8_t vma[0xb0]{};
    auto map = [&](uint64_t page, uint64_t prot) {
        memset(vma, 0, sizeof(vma));
        put<uint64_t>(vma, 8, map_size(page));
        put<uint64_t>(vma, 0x10, page);
        put<uint64_t>(vma, 0x18, prot);
        put<uint64_t>(vma, 0x20, 0x20000);
        const int error = AppleProvider::mmap(who.context, vma);
        if (!error) held.push_back(get<IOMemoryDescriptor *>(vma, 0x28));
        return error;
    };
    assert(map(AppleProvider::uar_page_number, 3) == 0);
    assert(!who.pd(0));
    for (unsigned i = 0; i < per; ++i) {
        assert(!who.cq(i));
        memset(cq_objects[i], 0, sizeof(cq_objects[i]));
        put<uint32_t>(cq_objects[i], 0x30, i);
        put<void *>(who.cqs[i].bytes, 8, cq_objects[i]);
        assert(map(uint64_t(i) + 1, 1) == 0);
        assert(!who.qp(i, 0, i));
        assert(map(AppleProvider::queue_page_base + get<uint32_t>(who.qps[i].bytes, 0xc0), 3) == 0);
    }
    assert(held.size() == 2 * size_t(per) + 1);
    // Each mapping names its own object: the last CQ's page shows it live.
    assert(realmlx5_cq_observe(held[held.size() - 2]->bytes, 5) == 0);
    AppleProvider::dealloc_context(who.context);
    assert(provider.orphan_count() == 0 && provider.orphan_uar_count() == 1);
    assert(realmlx5_cq_observe(held[held.size() - 2]->bytes, 5) == -1);
    // The UAR goes back once its mapping is released; the queue and CQ
    // storage outlives the provider for as long as it stays mapped.
    held.front()->release();
    held.erase(held.begin());
    assert(provider.reclaim_orphans() && provider.orphan_uar_count() == 0);
    assert(provider.dispose() && hca.stop() && sim.objects.empty());
    assert(sim.buffers == 2 * per);
    for (auto *mapping : held)
        mapping->release();
    assert(!sim.buffers);
    puts(
        "PASS a full context's UAR, 1024 queue and 1024 CQ mappings fit its quota and survive its exit until released");
}
static void user_queue_mappings() {
    reset();
    Hca hca;
    hca.user_queues_requested = true;
    AppleProvider provider;
    assert(hca.start() && hca.user_queues && provider.prepare(hca));
    Session s, other;
    s.open(provider);
    other.open(provider);
    alignas(8) uint8_t vma[0xb0]{};
    auto map = [&](Session &who, uint64_t page, uint64_t prot) {
        memset(vma, 0, sizeof(vma));
        put<uint64_t>(vma, 8, map_size(page));
        put<uint64_t>(vma, 0x10, page);
        put<uint64_t>(vma, 0x18, prot);
        put<uint64_t>(vma, 0x20, 0x20000);
        return AppleProvider::mmap(who.context, vma);
    };
    // The UAR page: writable only, exactly once, own context only.
    assert(map(s, AppleProvider::uar_page_number, 1) == -EPERM && !get<void *>(vma, 0x28));
    assert(map(s, AppleProvider::uar_page_number, 3) == 0);
    auto *uar_map = get<IOSubMemoryDescriptor *>(vma, 0x28);
    assert(uar_map && uar_map->writable);
    assert(map(s, AppleProvider::uar_page_number, 3) == -EBUSY);
    // A QP created after the UAR mapping is user-posted; the other context
    // never mapped its UAR, so its QP stays kernel-posted. The user context
    // creates its CQ first so the emit helper targets it.
    s.resources();
    s.connect(hca);
    other.resources();
    const auto qpn = get<uint32_t>(s.qp, 0xc0), other_qpn = get<uint32_t>(other.qp, 0xc0);
    assert(map(other, AppleProvider::queue_page_base + qpn, 3) == -ENOENT); // Not the owner.
    assert(map(s, AppleProvider::queue_page_base + qpn, 1) == -EPERM);
    assert(map(other, AppleProvider::queue_page_base + other_qpn, 3) == -EPERM); // Kernel-posted queues stay private.
    assert(map(s, AppleProvider::queue_page_base + 0xffffff, 3) == -ENOENT);
    assert(map(s, AppleProvider::queue_page_base + qpn, 3) == 0);
    auto *queue_map = get<IOSubMemoryDescriptor *>(vma, 0x28);
    assert(queue_map && queue_map->writable);
    // Kernel posting to the user-posted QP is refused before any MR check.
    AppleSGE sge{0x1000000, 4096, get<uint32_t>(s.mr, 0x10)};
    AppleRDMAWR wr{{nullptr, 5, &sge, 1, 0, 0, 0}, 0x8000000, 9, 0};
    const AppleSendWR *bad = nullptr;
    assert(AppleProvider::post_send(s.qp, &wr.base, &bad) == -EOPNOTSUPP);
    AppleRecvWR recv{nullptr, 6, &sge, 1};
    const AppleRecvWR *bad_recv = nullptr;
    assert(AppleProvider::post_recv(s.qp, &recv, &bad_recv) == -EOPNOTSUPP);
    // A completion the user posted arrives with its counter as the identity.
    emit(s, 0, 7);
    AppleWC wc{};
    assert(AppleProvider::poll_cq(s.cq, 1, &wc) == 1 && wc.id == 7 && wc.opcode == 0 && wc.status == 0 &&
           wc.qp == s.qp);
    emit(s, 1, 8, 2);
    cx5::write_be32(sim.maps.at(sim.cq_dma.begin()->second) + (1 & 31) * 64 + 44, 4000);
    assert(AppleProvider::poll_cq(s.cq, 1, &wc) == 1 && wc.id == 8 && wc.opcode == 128 && wc.bytes == 4000);
    // The other context's kernel-posted QP keeps its full kernel path.
    other.connect(hca);
    AppleSGE other_sge{0x1000000, 4096, get<uint32_t>(other.mr, 0x10)};
    AppleRDMAWR other_wr{{nullptr, 77, &other_sge, 1, 0, 0, 0}, 0x8000000, 9, 0};
    assert(AppleProvider::post_send(other.qp, &other_wr.base, &bad) == 0);
    // Lifetime: the context goes away while its UAR mapping is still held.
    s.close();
    AppleProvider::dealloc_context(s.context);
    assert(provider.orphan_uar_count() == 1);
    uar_map->release(); // VMA close after context close.
    Session third;
    third.open(provider); // The next context allocation sweeps.
    assert(provider.orphan_uar_count() == 0);
    AppleProvider::dealloc_context(third.context);
    queue_map->release();
    other.close();
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS user queue mappings: UAR/queue page namespaces, ownership, kernel post refusal, counter identity, "
         "orphaned UAR sweep");
}
static unsigned channel_events;
static void *channel_cq, *channel_context;
static void channel_handler(void *cq, void *context) {
    ++channel_events;
    channel_cq = cq;
    channel_context = context;
}
static void completion_channel_provider() {
    // The core stores the channel's handler and queue in its wrapper before
    // it asks for the completion queue. Such a queue can be armed, and its
    // event reaches that handler; a queue without a channel cannot be armed.
    reset();
    Hca hca;
    hca.user_queues_requested = true;
    hca.completion_vector = 2;
    AppleProvider provider;
    assert(hca.start() && hca.completion_events && provider.prepare(hca));
    Session s, plain;
    s.open(provider);
    plain.open(provider);
    alignas(8) uint8_t channel[0x40]{};
    put<void *>(s.cq, 0x10, reinterpret_cast<void *>(&channel_handler));
    put<void *>(s.cq, 0x20, channel);
    uint32_t attr[3] = {31, 0, 0};
    assert(AppleProvider::create_cq(s.cq, attr, s.udata) == 0 &&
           AppleProvider::create_cq(plain.cq, attr, plain.udata) == 0);
    const uint8_t *page = reinterpret_cast<const uint8_t *>(sim.uar.words.data());
    assert(AppleProvider::notify_cq(plain.cq, 2) == -EOPNOTSUPP);
    assert(AppleProvider::notify_cq(s.cq, 2) == 0);
    const uint32_t cqn = cx5::read_be32(page + 0x24);
    assert(sim.cq_eqn[cqn] == hca.completion_eqn() && cx5::read_be32(page + 0x20) == 0);
    assert(AppleProvider::notify_cq(s.cq, 1) == 0 && cx5::read_be32(page + 0x20) == 0x01000000u);
    // Nothing pending: an interrupt delivers nothing.
    channel_events = 0;
    assert(provider.completion_interrupt() == 0 && !channel_events);
    uint8_t *entries = hca.completion_event_entries();
    memset(entries, 0, 64);
    cx5::write_be32(entries + 56, cqn);
    assert(provider.completion_interrupt() == 1 && channel_events == 1 && channel_cq == s.cq &&
           channel_context == channel);
    // The next arming carries the next generation, so the hardware reports again.
    assert(AppleProvider::notify_cq(s.cq, 2) == 0 && cx5::read_be32(page + 0x20) == 0x10000000u);
    // An event for a queue that is not listed (here the plain one's number, then a destroyed one) is counted and dropped.
    memset(entries + 64, 0, 64);
    cx5::write_be32(entries + 64 + 56, cqn + 1000);
    assert(provider.completion_interrupt() == 1 && channel_events == 1);
    assert(AppleProvider::destroy_cq(s.cq, nullptr) == 0);
    memset(entries + 128, 0, 64);
    cx5::write_be32(entries + 128 + 56, cqn);
    assert(provider.completion_interrupt() == 1 && channel_events == 1);
    assert(AppleProvider::notify_cq(s.cq, 2) != 0);
    uint64_t interrupts = 0, events = 0, strays = 0, arms = 0;
    provider.completion_counts(interrupts, events, strays, arms);
    assert(interrupts == 4 && events == 1 && strays == 2 && arms == 3);
    assert(AppleProvider::destroy_cq(plain.cq, nullptr) == 0);
    // Without the event queue a channel is refused at creation.
    AppleProvider::dealloc_context(s.context);
    AppleProvider::dealloc_context(plain.context);
    provider.quiesce();
    assert(provider.completion_interrupt() == 0);
    provider.dispose();
    assert(hca.stop());
    reset();
    {
        Hca bare;
        AppleProvider p2;
        assert(bare.start() && !bare.completion_events && p2.prepare(bare));
        Session t;
        t.open(p2);
        put<void *>(t.cq, 0x20, channel);
        assert(AppleProvider::create_cq(t.cq, attr, t.udata) == -EOPNOTSUPP);
        put<void *>(t.cq, 0x20, static_cast<void *>(nullptr));
        assert(AppleProvider::create_cq(t.cq, attr, t.udata) == 0 && AppleProvider::destroy_cq(t.cq, nullptr) == 0);
        AppleProvider::dealloc_context(t.context);
        p2.quiesce();
        p2.dispose();
        assert(bare.stop());
    }
    assert(!sim.buffers);
}
static unsigned object_events;
static void *object_device, *object_element, *object_context;
static uint32_t object_type;
static void object_handler(void *event, void *context) {
    ++object_events;
    object_context = context;
    memcpy(&object_device, event, 8);
    memcpy(&object_element, static_cast<uint8_t *>(event) + 8, 8);
    memcpy(&object_type, static_cast<uint8_t *>(event) + 16, 4);
}
static void user_channel_provider() {
    // A process's own command channel: a token per channel, dead once closed
    // or once the device is being taken down; what the process left is
    // destroyed for it; the provider cannot be disposed over a live channel.
    reset();
    Hca hca;
    AppleProvider provider;
    using P = AppleProvider;
    uint64_t token = 9, second = 0, extra = 0;
    uint32_t handle = 0;
    unsigned open = 0, held = 0;
    uint8_t in[272]{}, out[64]{};
    auto command = [&](uint16_t opcode) {
        memset(in, 0, sizeof(in));
        cx5::write_be32(in, uint32_t(opcode) << 16);
    };
    assert(provider.user_open(token) == P::user_failed && !token); // not prepared
    assert(hca.start() && provider.prepare(hca));
    assert(provider.user_open(token) == P::user_ok && token && provider.user_open(second) == P::user_ok &&
           second != token);
    command(0x800);
    assert(provider.user_command(token, in, 16, out, 16, handle) == P::user_ok && handle == 1);
    command(0x800);
    assert(provider.user_command(second, in, 16, out, 16, handle) == P::user_ok && handle == 1);
    assert(sim.user_commands[0].second != sim.user_commands[1].second && sim.user_objects.size() == 2);
    command(0x801);
    assert(provider.user_command(token, in, 16, out, 16, handle) == P::user_refused && !handle);
    sim.user_refuse_opcode = 0x900;
    command(0x900);
    assert(provider.user_command(token, in, 64, out, 16, handle) == P::user_firmware && out[0] == 3);
    assert(provider.user_command(token + 256, in, 16, out, 16, handle) == P::user_unknown &&
           provider.user_command(0, in, 16, out, 16, handle) == P::user_unknown);
    assert(provider.user_destroy(second, 1) == P::user_ok && provider.user_destroy(second, 1) == P::user_unknown);
    provider.user_counts(open, held);
    assert(open == 2 && !held);
    assert(!provider.dispose());
    // Close destroys what is left; the token is dead and the slot is free.
    assert(provider.user_close(token) == P::user_ok && sim.user_objects.empty() && sim.user_contexts.size() == 1);
    assert(provider.user_close(token) == P::user_unknown &&
           provider.user_command(token, in, 16, out, 16, handle) == P::user_unknown);
    assert(provider.user_open(token) == P::user_ok);
    // The process's memory: pinned, mapped, known to firmware as a list of
    // device pages under the process's identity. Removed by handle; memory
    // an object stands on stays until the object is gone; close removes
    // objects first, then memory, and unpins only what firmware let go of.
    {
        int task_marker = 0;
        task_t task = &task_marker;
        uint32_t memory = 0, id = 0, other = 0, other_id = 0;
        const unsigned before = pins;
        assert(provider.user_memory_add(token, nullptr, 0x100004000, 65536, true, 0, memory, id) == P::user_refused);
        assert(provider.user_memory_add(token, task, 0x100004000, 0, true, 0, memory, id) == P::user_refused);
        assert(provider.user_memory_add(token + 256, task, 0x100004000, 65536, true, 0, memory, id) ==
                   P::user_unknown &&
               pins == before);
        task_pin_refused = true;
        assert(provider.user_memory_add(token, task, 0x100004000, 65536, true, 0, memory, id) == P::user_refused &&
               pins == before);
        task_pin_refused = false;
        assert(provider.user_memory_add(token, task, 0x100004040, 65536, true, 0, memory, id) == P::user_ok &&
               memory == 1 && id && pins == before + 1);
        assert(sim.user_commands.back().first == 0xa08 && sim.user_memory_log_page >= 12 &&
               !sim.user_memory_pages.empty());
        assert(sim.user_memory_offset == (0x100004040ull & ((1ull << sim.user_memory_log_page) - 1)));
        for (uint64_t entry : sim.user_memory_pages)
            assert((entry & 3) == 3 && !((entry & ~3ull) & ((1ull << sim.user_memory_log_page) - 1)));
        P::UserMemoryShape shape;
        assert(provider.user_memory_add(token, task, 0x100100000, 4096, false, 12, other, other_id, &shape) ==
                   P::user_ok &&
               other == 2 && other_id != id);
        // The ceiling holds: one 4 KiB page, although the mapping would allow a larger one.
        assert(shape.log_page == 12 && shape.pages == 1 && shape.offset == 0 && sim.user_memory_log_page == 12);
        {
            uint32_t none = 0, none_id = 0;
            assert(provider.user_memory_add(token, task, 0x100200000, 4096, false, 11, none, none_id) ==
                   P::user_refused);
            assert(provider.user_memory_add(token, task, 0x100200000, 4096, false, 31, none, none_id) ==
                   P::user_refused);
        }
        assert((sim.user_memory_pages[0] & 3) == 1 && pins == before + 2);
        assert(provider.user_memory_remove(token, other) == P::user_ok && pins == before + 1 &&
               provider.user_memory_remove(token, other) == P::user_unknown &&
               provider.user_memory_remove(token, 0) == P::user_unknown);
        // A completion queue on the memory holds it.
        command(0x400);
        assert(provider.user_command(token, in, 272, out, 16, handle) == P::user_ok);
        // Completion events: a queue that reports is its own channel's to
        // hear about, once, and nobody's after the channel stopped listening.
        {
            static unsigned heard;
            static uint32_t heard_queue;
            heard = 0;
            heard_queue = 0;
            auto listen = [](void *, uint32_t queue) {
                ++heard;
                heard_queue = queue;
            };
            const uint32_t queue_number = cx5::read_be32(out + 8) & 0xffffff;
            assert(provider.user_events(token + 256, listen, nullptr) == P::user_unknown);
            if (hca.user_events()) {
                assert(provider.user_events(token, listen, nullptr) == P::user_ok);
                auto report = [&](unsigned index, uint32_t queue) {
                    uint8_t *entry = hca.user_event_entries() + (index & 63) * 64;
                    memset(entry, 0, 63);
                    cx5::write_be32(entry + 56, queue);
                    entry[63] = uint8_t((index >> 6) & 1);
                };
                report(0, queue_number);
                report(1, 0x00abcdef); // ours, and one nobody owns
                assert(provider.completion_interrupt() >= 2 && heard == 1 && heard_queue == queue_number);
                // Link changes reach every listener, with their kind on top.
                heard = 0;
                provider.user_port_event(P::user_event_link_down);
                assert(heard == 1 && heard_queue == (uint32_t(P::user_event_link_down) << 24));
                heard = 1;
                heard_queue = queue_number;
                assert(provider.user_events(token, nullptr, nullptr) == P::user_ok);
                provider.user_port_event(P::user_event_link_up);
                assert(heard == 1);
                report(2, queue_number);
                assert(provider.completion_interrupt() >= 1 && heard == 1);
            } else
                assert(provider.user_events(token, listen, nullptr) == P::user_failed);
        }
        // The whole port: no table here, so refused, and nothing is held.
        {
            Hca::EthernetSteering none{};
            assert(provider.user_claim(token + 256, none) == P::user_unknown &&
                   provider.user_release(token) == P::user_unknown);
            assert(provider.user_claim(token, none) == P::user_refused &&
                   provider.user_release(token) == P::user_unknown);
        }
        // The device clock: both words, and a low word that wrapped between
        // the reads is read again.
        {
            uint64_t ticks = 1;
            assert(provider.user_clock(token + 256, ticks) == P::user_unknown && !ticks);
            sim.clock = 0x0000000500000010ull;
            sim.clock_step = 0;
            assert(provider.user_clock(token, ticks) == P::user_ok && ticks == 0x0000000500000010ull);
            sim.clock = 0x00000005fffffff0ull;
            sim.clock_step = 0x20;
            assert(provider.user_clock(token, ticks) == P::user_ok && ticks == 0x0000000600000010ull);
            sim.clock_step = 0;
        }
        // Pause: the two global bits, each direction on its own.
        {
            const unsigned before = sim.pause_sets;
            assert(provider.user_pause(token + 256, true, true) == P::user_unknown && sim.pause_sets == before);
            assert(provider.user_pause(token, true, false) == P::user_ok && sim.pause_rx && !sim.pause_tx);
            assert(provider.user_pause(token, false, true) == P::user_ok && !sim.pause_rx && sim.pause_tx);
            sim.refuse_pause_set = true;
            assert(provider.user_pause(token, true, true) == P::user_firmware);
            sim.refuse_pause_set = false;
            assert(sim.pause_sets == before + 2);
        }
        // Rate limits: none where the device paces nothing; otherwise one
        // table entry per request, cleared by index or with the channel.
        {
            uint8_t rate[48] = {};
            uint32_t index = 9;
            cx5::write_be32(rate, 1000);
            assert(provider.user_rate_add(token + 256, rate, index) == P::user_unknown);
            assert(provider.user_rate_add(token, rate, index) == P::user_refused && !index && sim.qos_queries == 1);
        }
        // A second holder: the channel outlives the first close and goes
        // with the last.
        {
            unsigned open = 0, held = 0;
            assert(provider.user_attach(token + 256) == P::user_unknown && provider.user_attach(token) == P::user_ok);
            assert(provider.user_close(token) == P::user_ok);
            provider.user_counts(open, held);
            const unsigned with = open;
            uint32_t again = 0;
            command(0x800);
            assert(provider.user_command(token, in, 16, out, 16, again) == P::user_ok && again);
            assert(provider.user_destroy(token, again) == P::user_ok);
            assert(provider.user_attach(token) == P::user_ok && provider.user_close(token) == P::user_ok);
            provider.user_counts(open, held);
            assert(open == with && open >= 1);
        }
        // The port's counters, in the register's order; a refusal is reported.
        {
            uint64_t counters[Hca::port_counter_count];
            assert(provider.user_port_counters(token + 256, counters) == P::user_unknown);
            assert(provider.user_port_counters(token, counters) == P::user_ok && counters[0] == 0x100000000ull &&
                   counters[18] == 0x100000000ull * 19 + 18);
            sim.refuse_port_counters = true;
            assert(provider.user_port_counters(token, counters) == P::user_firmware && !counters[0]);
            sim.refuse_port_counters = false;
        }
        // The interface counters, the other group of the same register.
        {
            uint64_t discards[Hca::port_discard_count];
            assert(provider.user_port_discards(token + 256, discards) == P::user_unknown && !discards[2]);
            assert(provider.user_port_discards(token, discards) == P::user_ok && discards[0] == 0x200000000ull &&
                   discards[2] == 0x200000000ull * 3 + 2 && discards[12] == 0x200000000ull * 13 + 12);
            sim.refuse_port_counters = true;
            assert(provider.user_port_discards(token, discards) == P::user_firmware && !discards[2]);
            sim.refuse_port_counters = false;
        }
        // The device-resources capability: only where allowed, only for a
        // channel that owns nothing, and the identity is a new one.
        {
            uint64_t fresh = 0;
            assert(provider.user_open(fresh) == P::user_ok && fresh);
            const size_t contexts = sim.user_contexts.size();
            const uint16_t before = sim.next_user_context;
            assert(provider.user_steer(fresh + 256) == P::user_unknown);
            hca.user_steering_allowed = false;
            assert(provider.user_steer(fresh) == P::user_refused && sim.next_user_context == before);
            hca.user_steering_allowed = true;
            assert(provider.user_steer(token) == P::user_refused && sim.next_user_context == before); // it owns objects
            assert(provider.user_steer(fresh) == P::user_ok && sim.user_context_cap == 3 &&
                   sim.next_user_context == before + 1 && sim.user_contexts.size() == contexts &&
                   !sim.user_contexts.count(before));
            assert(provider.user_steer(fresh) == P::user_ok && sim.next_user_context == before + 1); // already has it
            // Steering memory: only with the capability, in whole blocks, no
            // two pieces alike; a key over a piece in the channel's own domain.
            {
                uint32_t piece = 0, second = 0, big = 0, key = 0, key_handle = 0, domain = 0, none = 0;
                uint64_t at = 0, next = 0, far = 0;
                assert(provider.user_icm_alloc(token, 0, 13, piece, at) == P::user_refused && !piece &&
                       !at); // no capability
                assert(provider.user_icm_alloc(fresh + 256, 0, 13, piece, at) == P::user_unknown);
                assert(provider.user_icm_alloc(fresh, 3, 13, piece, at) == P::user_refused); // no such kind
                {
                    // Pattern memory: none on a card that reports none, and
                    // nothing is asked of firmware beyond what it has.
                    const size_t sent = sim.user_commands.size();
                    assert(provider.user_icm_alloc(fresh, 2, 13, piece, at) == P::user_refused && !piece && !at &&
                           sim.user_commands.size() == sent && !hca.icm_ready(2));
                }
                assert(provider.user_icm_alloc(fresh, 0, 12, piece, at) == P::user_refused); // less than a block
                assert(provider.user_icm_alloc(fresh, 0, 20, piece, at) == P::user_refused); // more than there is
                assert(provider.user_icm_alloc(fresh, 0, 25, piece, at) ==
                       P::user_refused); // more than one piece may be
                assert(provider.user_icm_alloc(fresh, 0, 13, piece, at) == P::user_ok && piece &&
                       at == 0x183800000000ull);
                assert(sim.user_last[7] == 0x08 && sim.user_last[27] == 13 &&
                       cx5::read_be64(sim.user_last.data() + 32) == at);
                assert(provider.user_icm_alloc(fresh, 0, 15, big, far) == P::user_ok &&
                       far == at + 4 * 8192); // on a multiple of its size
                assert(hca.icm_live() >= (1u << 13) + (1u << 15) &&
                       hca.icm_live() <= Hca::icm_live_max); // counted while out
                assert(provider.user_icm_alloc(fresh, 0, 13, second, next) == P::user_ok && next == at + 8192);
                assert(provider.user_destroy(fresh, piece) == P::user_ok);
                assert(provider.user_icm_alloc(fresh, 0, 14, piece, at) == P::user_ok &&
                       at == 0x183800000000ull + 2 * 8192); // the first block alone is no pair
                assert(provider.user_icm_alloc(fresh, 0, 19, none, far) == P::user_full &&
                       !none); // all of it: some is taken
                uint64_t rewrite = 0;
                uint32_t patch = 0;
                assert(provider.user_icm_alloc(fresh, 1, 16, patch, rewrite) == P::user_ok &&
                       rewrite == 0x0f8000000000ull);
                // A card with steering format 1 (ConnectX-6 Dx on) has a
                // third kind, for rewrite patterns: 16 blocks of it here,
                // fewer than one word of the map. Handed out like the
                // others, counted with them, and its key covers the piece.
                uint32_t pattern = 0, pattern_two = 0;
                uint64_t pattern_at = 0, pattern_next = 0;
                {
                    const uint64_t live = hca.icm_live();
                    sim.icm_pattern_log = 17;
                    assert(provider.user_icm_alloc(token, 2, 13, pattern, pattern_at) == P::user_refused &&
                           !pattern); // no capability
                    assert(provider.user_icm_alloc(fresh, 2, 12, pattern, pattern_at) ==
                           P::user_refused); // less than a block
                    assert(provider.user_icm_alloc(fresh, 2, 18, pattern, pattern_at) ==
                           P::user_refused); // more than there is
                    assert(provider.user_icm_alloc(fresh, 2, 15, pattern, pattern_at) == P::user_ok && pattern &&
                           pattern_at == 0x2a4000000000ull && hca.icm_ready(2));
                    assert(sim.user_last[7] == 0x08 && sim.user_last[27] == 15 &&
                           cx5::read_be64(sim.user_last.data() + 32) == pattern_at);
                    assert(provider.user_icm_alloc(fresh, 2, 13, pattern_two, pattern_next) == P::user_ok &&
                           pattern_next == pattern_at + 4 * 8192);
                    assert(hca.icm_live() == live + (1u << 15) + (1u << 13));
                    assert(provider.user_icm_alloc(fresh, 2, 17, none, far) == P::user_full && !none); // some is taken
                    assert(provider.user_destroy(fresh, pattern_two) == P::user_ok &&
                           hca.icm_live() == live + (1u << 15));
                    assert(provider.user_icm_alloc(fresh, 2, 13, pattern_two, pattern_next) == P::user_ok &&
                           pattern_next == pattern_at + 4 * 8192); // the same place again
                    // The other kinds are where they were.
                    uint32_t more = 0;
                    uint64_t more_at = 0;
                    assert(provider.user_icm_alloc(fresh, 1, 13, more, more_at) == P::user_ok &&
                           more_at == 0x0f8000000000ull + 8 * 8192);
                    assert(provider.user_destroy(fresh, more) == P::user_ok);
                }
                // A process cannot place steering memory itself.
                command(0xa00);
                in[7] = 0x08;
                assert(provider.user_command(fresh, in, 80, out, 16, none) == P::user_refused);
                // What rewriting takes its values from on such a card (a
                // header modify argument, general object 0x23, made as a
                // range of 2^12 under one number): the channel's object,
                // read and changed by its owner alone, destroyed by its
                // type and number.
                uint32_t argument = 0;
                {
                    command(0xa00);
                    in[7] = 0x23;
                    in[12] = 12; // log_obj_range
                    assert(provider.user_command(fresh, in, 80, out, 16, argument) == P::user_ok && argument);
                    const uint32_t number = cx5::read_be32(out + 8);
                    bool recorded = false;
                    for (const auto &object : sim.user_objects)
                        recorded |= std::get<1>(object) == 0xa03 && std::get<2>(object) == number;
                    assert(recorded);
                    command(0xa02);
                    in[7] = 0x23;
                    cx5::write_be32(in + 8, number);
                    assert(provider.user_command(token, in, 16, out, 32, none) == P::user_refused); // not its own
                    command(0xa02);
                    in[7] = 0x24; // another type under the same number
                    cx5::write_be32(in + 8, number);
                    assert(provider.user_command(fresh, in, 16, out, 32, none) == P::user_refused);
                    uint32_t spare = 0;
                    command(0xa00);
                    in[7] = 0x23;
                    assert(provider.user_command(fresh, in, 80, out, 16, spare) == P::user_ok && spare);
                    const size_t sent = sim.user_commands.size();
                    assert(provider.user_destroy(fresh, spare) == P::user_ok && sim.user_commands.size() == sent + 1 &&
                           sim.user_commands.back().first == 0xa03 && sim.user_last[7] == 0x23 &&
                           cx5::read_be32(sim.user_last.data() + 8) == cx5::read_be32(out + 8));
                }
                command(0x800);
                assert(provider.user_command(fresh, in, 16, out, 16, domain) == P::user_ok && domain);
                const unsigned keys = sim.mkey_creates;
                assert(provider.user_icm_key(token, second, domain, key_handle, key) == P::user_refused);
                assert(provider.user_icm_key(fresh, domain, domain, key_handle, key) ==
                       P::user_refused); // not steering memory
                assert(provider.user_icm_key(fresh, second, second, key_handle, key) == P::user_refused &&
                       sim.mkey_creates == keys);
                assert(provider.user_icm_key(fresh, second, domain, key_handle, key) == P::user_ok && key_handle &&
                       key && !(key & 0xff) && sim.mkey_creates == keys + 1 && sim.mkey_start == next &&
                       sim.mkey_length == 8192);
                // Tables of its own; a group or an entry only in one of them.
                uint32_t table = 0, group = 0, entry = 0, foreign = 0;
                command(0x930);
                in[25] = 1;
                assert(provider.user_command(token, in, 80, out, 16, none) == P::user_refused); // no capability
                command(0x930);
                assert(provider.user_command(fresh, in, 80, out, 16, none) == P::user_refused &&
                       !none); // never at the top
                command(0x930);
                in[25] = 1;
                assert(provider.user_command(fresh, in, 80, out, 16, table) == P::user_ok && table);
                const uint32_t number = cx5::read_be32(out + 8) & 0xffffff;
                command(0x933);
                in[23] = uint8_t(number + 1);
                assert(provider.user_command(fresh, in, 80, out, 16, foreign) == P::user_refused);
                command(0x933);
                in[23] = uint8_t(number);
                in[16] = 1;
                assert(provider.user_command(fresh, in, 80, out, 16, foreign) == P::user_refused);
                command(0x933);
                in[23] = uint8_t(number);
                assert(provider.user_command(fresh, in, 80, out, 16, group) == P::user_ok && group);
                command(0x936);
                in[23] = uint8_t(number);
                in[35] = 5;
                assert(provider.user_command(fresh, in, 80, out, 16, entry) == P::user_ok && entry);
                command(0x936);
                in[23] = uint8_t(number);
                in[35] = 5;
                in[7] = 1;
                none = 0;
                assert(provider.user_command(fresh, in, 80, out, 16, none) == P::user_ok &&
                       !none); // a change makes no object
                command(0x932);
                in[23] = uint8_t(number + 1);
                assert(provider.user_command(fresh, in, 64, out, 64, none) == P::user_refused);
                command(0x932);
                in[23] = uint8_t(number);
                assert(provider.user_command(fresh, in, 64, out, 64, none) == P::user_ok);
                // The way out: the frames of a send queue of its own to a
                // transmit table of its own, through a first transmit table
                // that exists only while there is such an entry.
                {
                    uint32_t queue = 0, other = 0, out_table = 0, way = 9, second_way = 0;
                    command(0x904);
                    assert(provider.user_command(fresh, in, 272, out, 16, queue) == P::user_ok && queue);
                    const uint32_t sqn = cx5::read_be32(out + 8) & 0xffffff;
                    command(0x904);
                    assert(provider.user_command(fresh, in, 272, out, 16, other) == P::user_ok && other);
                    const uint32_t other_sqn = cx5::read_be32(out + 8) & 0xffffff;
                    command(0x930);
                    in[16] = 1;
                    in[25] = 1;
                    assert(provider.user_command(fresh, in, 80, out, 16, out_table) == P::user_ok && out_table);
                    const uint32_t out_number = cx5::read_be32(out + 8) & 0xffffff;
                    assert(provider.user_transmit_add(fresh + 256, queue, out_table, way) == P::user_unknown && !way);
                    assert(provider.user_transmit_add(fresh, queue, table, way) == P::user_refused); // a receive table
                    assert(provider.user_transmit_add(fresh, domain, out_table, way) ==
                           P::user_refused);                                                         // not a send queue
                    assert(provider.user_transmit_add(fresh, queue, queue, way) == P::user_refused); // not a table
                    assert(provider.user_transmit_add(fresh, 0, out_table, way) == P::user_refused &&
                           provider.user_transmit_add(fresh, queue, 0, way) == P::user_refused);
                    assert(provider.user_transmit_add(token, queue, out_table, way) ==
                           P::user_refused); // another channel's handles name nothing of its own
                    assert(!way && !sim.tx_table && !hca.transmit_rules());
                    // A refusal at any step leaves no table behind.
                    for (const uint16_t refused : {0x930u, 0x933u, 0x92fu, 0x936u}) {
                        sim.tx_refuse_opcode = refused;
                        assert(provider.user_transmit_add(fresh, queue, out_table, way) == P::user_firmware && !way &&
                               !sim.tx_table && !sim.tx_group && hca.last_refused == ((uint32_t(refused) << 16) | 3));
                    }
                    sim.tx_refuse_opcode = 0;
                    const unsigned named = sim.tx_root_calls;
                    assert(provider.user_transmit_add(fresh, queue, out_table, way) == P::user_ok && way &&
                           sim.tx_table && sim.tx_root == sim.tx_table && sim.tx_root_calls == named + 1 &&
                           sim.tx_ftes.size() == 1 && sim.tx_ftes.begin()->second == std::make_pair(sqn, out_number));
                    assert(provider.user_transmit_add(fresh, queue, out_table, second_way) == P::user_refused &&
                           !second_way); // one per send queue
                    assert(provider.user_transmit_add(fresh, other, out_table, second_way) == P::user_ok &&
                           second_way && second_way != way && sim.tx_ftes.size() == 2 &&
                           sim.tx_root_calls == named + 1 && hca.transmit_rules() == 2);
                    // An entry firmware keeps stays recorded; one it lets go of is gone for good.
                    sim.tx_refuse_opcode = 0x938;
                    assert(provider.user_transmit_remove(fresh, way) == P::user_failed && sim.tx_ftes.size() == 2);
                    sim.tx_refuse_opcode = 0;
                    assert(provider.user_transmit_remove(fresh + 256, way) == P::user_unknown &&
                           provider.user_transmit_remove(fresh, 0) == P::user_unknown &&
                           provider.user_transmit_remove(fresh, P::user_transmit_limit + 1) == P::user_unknown);
                    assert(provider.user_transmit_remove(fresh, way) == P::user_ok && sim.tx_ftes.size() == 1 &&
                           sim.tx_table && sim.tx_ftes.begin()->second.first == other_sqn &&
                           provider.user_transmit_remove(fresh, way) == P::user_unknown);
                    // A send queue is not destroyed under its entry (the simulated
                    // device would stop the test): the entry goes first, and with
                    // the last entry the table.
                    assert(provider.user_destroy(fresh, other) == P::user_ok && sim.tx_ftes.empty() && !sim.tx_table &&
                           !sim.tx_group && !hca.transmit_rules());
                    assert(provider.user_transmit_remove(fresh, second_way) == P::user_unknown);
                    // The same for the table it points to.
                    assert(provider.user_transmit_add(fresh, queue, out_table, way) == P::user_ok &&
                           sim.tx_root_calls == named + 2);
                    assert(provider.user_destroy(fresh, out_table) == P::user_ok && sim.tx_ftes.empty() &&
                           !sim.tx_table);
                    // An emptied table firmware will not yet take back is used again, or goes with the channel.
                    command(0x930);
                    in[16] = 1;
                    in[25] = 1;
                    assert(provider.user_command(fresh, in, 80, out, 16, out_table) == P::user_ok);
                    assert(provider.user_transmit_add(fresh, queue, out_table, way) == P::user_ok);
                    sim.tx_refuse_opcode = 0x931;
                    assert(provider.user_transmit_remove(fresh, way) == P::user_ok && sim.tx_ftes.empty() &&
                           sim.tx_table && !sim.tx_group);
                    sim.tx_refuse_opcode = 0;
                    assert(provider.user_transmit_add(fresh, queue, out_table, way) == P::user_ok && sim.tx_group &&
                           sim.tx_ftes.size() == 1);
                    // Left in place: closing the channel takes it away before the queue and the table. }
                }
                // Flow counters: one, or a block made at once. A query stays
                // inside one object of the channel's and has the device write
                // only through a key the channel made over its own memory.
                {
                    uint32_t one = 0, block = 0, own = 0;
                    command(0x939);
                    assert(provider.user_command(fresh, in, 16, out, 16, one) == P::user_ok && one);
                    const uint32_t single = cx5::read_be32(out + 8);
                    command(0x939);
                    in[15] = 4;
                    assert(provider.user_command(fresh, in, 16, out, 16, block) == P::user_ok && block);
                    const uint32_t base = cx5::read_be32(out + 8);
                    command(0x939);
                    in[15] = 6;
                    assert(provider.user_command(fresh, in, 16, out, 16, none) == P::user_refused); // not one size
                    command(0x939);
                    in[14] = 9;
                    assert(provider.user_command(fresh, in, 16, out, 16, none) ==
                           P::user_refused); // the other way of giving one
                    command(0x200);
                    in[18] = 1;
                    assert(provider.user_command(fresh, in, 272, out, 16, own) == P::user_ok && own);
                    const uint32_t own_key = ((cx5::read_be32(out + 8) & 0xffffff) << 8) | 0x5a;
                    auto query = [&](uint32_t first, uint32_t count, bool to_memory, uint32_t with, size_t bytes = 32) {
                        command(0x93b);
                        cx5::write_be32(in + 12, with);
                        cx5::write_be32(in + 24, count | (to_memory ? 0x40000000u : 0));
                        cx5::write_be32(in + 28, first);
                        if (to_memory) cx5::write_be32(in + 20, 0x4000);
                        return provider.user_command(fresh, in, bytes, out, 64, none);
                    };
                    const size_t sent = sim.user_commands.size();
                    assert(query(single, 0, false, 0, 16) == P::user_refused &&
                           query(single, 2, false, 0) == P::user_refused &&
                           query(single + 0x1000, 0, false, 0) == P::user_refused);
                    assert(query(base, 513, false, 0) == P::user_refused &&
                           query(base + 511, 2, false, 0) == P::user_refused &&
                           query(base + 512, 0, false, 0) == P::user_refused &&
                           query(0xffffffff, 2, false, 0) == P::user_refused);
                    assert(query(base, 512, true, key) == P::user_refused); // the steering memory's key is the kernel's
                    assert(query(base, 512, true, own_key + 0x100) == P::user_refused &&
                           query(base, 512, true, 0) == P::user_refused);
                    assert(query(base, 0, false, own_key) == P::user_refused); // a key, and nothing asked to be written
                    assert(sim.user_commands.size() == sent);                  // none of them reached the device
                    assert(query(single, 0, false, 0) == P::user_ok && query(single, 1, false, 0) == P::user_ok &&
                           query(base, 512, false, 0) == P::user_ok && query(base + 511, 1, false, 0) == P::user_ok &&
                           query(base + 100, 0, false, 0) == P::user_ok);
                    assert(query(base, 512, true, own_key) == P::user_ok &&
                           query(base + 256, 256, true, own_key) == P::user_ok &&
                           sim.user_commands.size() == sent + 7 && sim.user_commands.back().first == 0x93b);
                    // Link aggregation as the card has it: asked under the kernel's identity, nothing but the question.
                    command(0x842);
                    assert(provider.user_command(fresh, in, 32, out, 16, none) == P::user_refused && !sim.lag_queries);
                    command(0x842);
                    assert(provider.user_command(fresh, in, 16, out, 16, none) == P::user_firmware &&
                           sim.lag_queries == 1 && out[0] == 4);
                    sim.lag_active = true;
                    command(0x842);
                    assert(provider.user_command(fresh, in, 16, out, 16, none) == P::user_ok && sim.lag_queries == 2);
                    {
                        cx5::LagState lag;
                        assert(cx5::decode_query_lag(out, 16, lag) && lag.affinity_1 == 1 && lag.affinity_2 == 2 &&
                               !lag.port_select_mode);
                    }
                    sim.lag_active = false;
                }
                // Everything goes with the channel, newest first.
                const size_t owned = sim.user_objects.size();
                (void)owned;
            }
            assert(provider.user_close(fresh) == P::user_ok && sim.user_contexts.size() == contexts - 1);
            assert(!sim.tx_table && !sim.tx_group && sim.tx_ftes.empty() && !hca.transmit_rules());
            {
                bool left = false;
                for (const auto &object : sim.user_objects)
                    left |= std::get<1>(object) == 0x931 || std::get<1>(object) == 0x934 ||
                            std::get<1>(object) == 0x938 || std::get<1>(object) == 0xa03;
                assert(!left);
            }
            // The map is empty again for whoever comes next.
            {
                uint64_t next = 0;
                assert(provider.user_open(next) == P::user_ok && provider.user_steer(next) == P::user_ok);
                uint32_t all = 0;
                uint64_t at = 0;
                assert(provider.user_icm_alloc(next, 0, 19, all, at) == P::user_ok && at == 0x183800000000ull);
                // The pattern memory too: both pieces went with their owner.
                assert(provider.user_icm_alloc(next, 2, 17, all, at) == P::user_ok && at == 0x2a4000000000ull);
                assert(provider.user_close(next) == P::user_ok && !hca.icm_live());
            }
            hca.user_steering_allowed = false;
        }
        // Any other counter group, raw: only the known ones, a priority only where there is one.
        {
            uint8_t group[Hca::port_group_bytes];
            assert(provider.user_port_group(token + 256, 0x10, 3, group) == P::user_unknown && !group[0]);
            assert(provider.user_port_group(token, 0x10, 3, group) == P::user_ok && group[0] == 0x10 && group[1] == 3 &&
                   group[2] == 2 && group[247] == 247);
            assert(provider.user_port_group(token, 0x16, 0, group) == P::user_ok && group[0] == 0x16 &&
                   sim.port_group_reads == 2);
            assert(provider.user_port_group(token, 0x16, 1, group) == P::user_refused &&
                   provider.user_port_group(token, 0x10, 8, group) == P::user_refused &&
                   provider.user_port_group(token, 0x04, 0, group) == P::user_refused &&
                   provider.user_port_group(token, 0x20, 0, group) == P::user_refused && sim.port_group_reads == 2 &&
                   !group[0]);
            sim.refuse_port_counters = true;
            assert(provider.user_port_group(token, 0x12, 0, group) == P::user_firmware && !group[5]);
            sim.refuse_port_counters = false;
        }
        // The module's memory: the port's own module, inside one page, and a module that is not there.
        {
            uint8_t bytes[Hca::module_read_limit];
            uint8_t module_status = 9;
            sim.module_reads_enabled = true;
            sim.module_number = 1;
            assert(provider.user_module_read(token + 256, 0x50, 0, 0, 16, bytes, module_status) == P::user_unknown);
            assert(provider.user_module_read(token, 0x50, 0, 0, 48, bytes, module_status) == P::user_ok &&
                   !module_status && bytes[0] == 0 && bytes[47] == 47);
            assert(provider.user_module_read(token, 0x51, 2, 200, 8, bytes, module_status) == P::user_ok &&
                   bytes[0] == uint8_t(32 + 200) && sim.module_reads == 2);
            assert(provider.user_module_read(token, 0x52, 0, 0, 8, bytes, module_status) == P::user_refused &&
                   provider.user_module_read(token, 0x50, 0, 250, 8, bytes, module_status) == P::user_refused &&
                   provider.user_module_read(token, 0x50, 0, 0, 49, bytes, module_status) == P::user_refused &&
                   provider.user_module_read(token, 0x50, 0, 0, 0, bytes, module_status) == P::user_refused &&
                   sim.module_reads == 2);
            sim.module_absent = true;
            bytes[0] = 7;
            assert(provider.user_module_read(token, 0x50, 0, 0, 8, bytes, module_status) == P::user_ok &&
                   module_status == 1 && !bytes[0]);
            sim.module_absent = false;
            sim.module_reads_enabled = false;
        }
        // Receive steering needs a receive interface of the channel's own and
        // a live table; with neither, nothing is recorded.
        {
            Hca::EthernetSteering none;
            uint32_t flow = 9;
            const uint8_t theirs[6] = {0x01, 0x00, 0x5e, 0x01, 0x02, 0x03};
            assert(provider.user_flow_add(token, none, handle, theirs, 0x0800, flow) == P::user_refused && !flow);
            const uint16_t refusing = sim.user_refuse_opcode;
            sim.user_refuse_opcode = 0;
            uint32_t tir = 0;
            command(0x900);
            assert(provider.user_command(token, in, 272, out, 16, tir) == P::user_ok && tir);
            assert(provider.user_flow_add(token, none, tir, theirs, 0, flow) == P::user_refused);
            assert(provider.user_flow_add(token, none, tir, theirs, 0x0800, flow) == P::user_refused &&
                   !flow); // no table
            assert(provider.user_flow_add(token + 256, none, tir, theirs, 0x0800, flow) == P::user_unknown);
            assert(provider.user_flow_remove(token, 1) == P::user_unknown &&
                   provider.user_flow_remove(token, 0) == P::user_unknown);
            // Rules with a match of their own need the same things.
            {
                uint8_t mask[64] = {}, value[64] = {};
                uint32_t rule = 9;
                mask[6] = mask[7] = 0xff;
                value[6] = 0x08;
                assert(provider.user_match_add(token, none, handle, mask, value, rule) == P::user_refused &&
                       !rule); // not a receive interface
                assert(provider.user_match_add(token, none, tir, mask, value, rule) == P::user_refused &&
                       !rule); // no table
                assert(provider.user_match_add(token + 256, none, tir, mask, value, rule) == P::user_unknown);
                assert(provider.user_flow_add(token, none, 0, theirs, 0, flow) == P::user_refused &&
                       !flow); // the way in, no table
                assert(provider.user_match_remove(token, 1) == P::user_unknown &&
                       provider.user_match_remove(token, 0) == P::user_unknown);
            }
            sim.user_refuse_opcode = refusing;
        }
        // A doorbell page of the channel's own can be mapped into its
        // process; anything else cannot, and a mapped page stays until the
        // channel closes.
        {
            uint32_t page = 0;
            IOMemoryDescriptor *mapped = nullptr;
            command(0x802);
            assert(provider.user_command(token, in, 16, out, 16, page) == P::user_ok && page);
            assert(provider.user_doorbell_page(token, handle, mapped) == P::user_refused && !mapped);
            assert(provider.user_doorbell_page(token + 256, page, mapped) == P::user_unknown && !mapped);
            if (hca.user_queues) {
                assert(provider.user_doorbell_page(token, page, mapped) == P::user_ok && mapped);
                mapped->release();
                assert(provider.user_destroy(token, page) == P::user_refused);
            } else
                assert(provider.user_doorbell_page(token, page, mapped) == P::user_refused && !mapped);
        }
        sim.user_memory_busy = true;
        assert(provider.user_memory_remove(token, memory) == P::user_firmware && pins == before + 1);
        uint32_t number = 0;
        assert(provider.user_event_queue(token, number) == P::user_ok && number && number == hca.user_eqn() &&
               number != hca.completion_eqn() && sim.eq_uids.back() == 0xffff);
        assert(provider.user_close(token) == P::user_ok && pins == before && sim.user_objects.empty());
        sim.user_memory_busy = false;
        assert(provider.user_open(token) == P::user_ok);
    }
    // Every channel in use: no more.
    uint64_t tokens[P::user_channel_limit]{};
    unsigned taken = 0;
    while (provider.user_open(extra) == P::user_ok)
        tokens[taken++] = extra;
    assert(taken == P::user_channel_limit - 2 && provider.user_open(extra) == P::user_full);
    for (unsigned i = 0; i < taken; ++i)
        assert(provider.user_close(tokens[i]) == P::user_ok);
    // Taking the device down closes the rest for their processes.
    command(0x800);
    assert(provider.user_command(token, in, 16, out, 16, handle) == P::user_ok);
    provider.quiesce();
    command(0x800);
    assert(provider.user_command(token, in, 16, out, 16, handle) == P::user_failed &&
           provider.user_open(extra) == P::user_failed);
    assert(provider.reclaim_orphans() && sim.user_objects.empty() && sim.user_contexts.empty());
    assert(provider.user_close(token) == P::user_unknown && provider.user_close(second) == P::user_unknown);
    provider.user_counts(open, held);
    assert(!open && !held);
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
}
static void object_event_provider() {
    // The core stores an event handler and its argument in each wrapper
    // (queue pair +0xa0/+0xa8, completion queue +0x18/+0x20). An object
    // event from the completion event queue reaches the handler of the
    // object it names, as the core's event: device, the wrapper, the number.
    reset();
    Hca hca;
    hca.user_queues_requested = true;
    hca.completion_vector = 2;
    AppleProvider provider;
    assert(hca.start() && hca.async_events && provider.prepare(hca));
    Session s;
    s.open(provider);
    s.resources();
    s.connect(hca);
    alignas(8) uint8_t marker[8]{};
    put<void *>(s.qp, 0xa0, reinterpret_cast<void *>(&object_handler));
    put<void *>(s.qp, 0xa8, marker);
    put<void *>(s.cq, 0x18, reinterpret_cast<void *>(&object_handler));
    const uint32_t qpn = get<uint32_t>(s.qp, 0xc0), cqn = sim.cq_dma.rbegin()->first;
    uint8_t *entries = hca.completion_event_entries();
    unsigned slot = 0;
    auto raise = [&](uint8_t type, uint32_t number) {
        uint8_t *entry = entries + 64 * slot++;
        memset(entry, 0, 64);
        entry[1] = type;
        cx5::write_be32(entry + (type == 0x04 ? 32 : 56), number);
        return provider.completion_interrupt();
    };
    object_events = 0;
    assert(raise(0x11, qpn) == 1 && object_events == 1 && object_device == provider.device() &&
           object_element == s.qp && object_type == 3 && object_context == marker);
    assert(raise(0x05, qpn) == 1 && object_events == 2 && object_type == 1);
    assert(raise(0x10, qpn) == 1 && object_type == 2 && raise(0x02, qpn) == 1 && object_type == 4);
    assert(raise(0x13, qpn) == 1 && object_type == 16 && raise(0x03, qpn) == 1 && object_type == 5 &&
           object_events == 6);
    assert(raise(0x04, cqn) == 1 && object_events == 7 && object_element == s.cq && object_type == 0 &&
           object_context == nullptr);
    // Nothing listed by that number, an event nobody asked for, or a
    // wrapper without a handler: counted, not delivered.
    assert(raise(0x11, qpn + 1000) == 1 && raise(0x09, 1) == 1 && raise(0x12, qpn) == 1 && object_events == 7);
    uint64_t events = 0, strays = 0;
    uint32_t last = 0;
    provider.object_event_counts(events, strays, last);
    assert(events == 7 && strays == 3 && last == ((0x04u << 24) | cqn));
    // The queue pair as firmware holds it: its own state, what it was
    // connected with, and the sizes it was created with.
    alignas(8) uint8_t attr[0xc8]{}, init[0x58]{};
    assert(AppleProvider::query_qp(s.qp, attr, 0, init) == 0);
    assert(get<uint32_t>(attr, 0) == 3 && get<uint32_t>(attr, 4) == 3 && get<uint32_t>(attr, 8) == 3 &&
           get<uint32_t>(attr, 0x20) == 6);
    { // And the address it was connected to, where modify_qp reads one:
        // RoCE, port 1, a global route, a unicast peer.
        static const uint8_t none[16] = {};
        assert(get<uint32_t>(attr, 0x6c) == 2 && get<uint32_t>(attr, 0x64) == 1 && attr[0x68] == 1 && attr[0x5d] != 0);
        assert(memcmp(attr + 0x48, none, 16) && memcmp(attr + 0x70, none, 6) && !(attr[0x70] & 1));
    }
    assert(get<uint32_t>(attr, 0x24) == 31 && get<uint32_t>(attr, 0x28) == 31 && get<uint32_t>(attr, 0x30) == 1 &&
           get<uint32_t>(attr, 0x34) == 0);
    assert(get<uint32_t>(init, 0x30) == 31 && get<uint32_t>(init, 0x34) == 31 &&
           get<uint32_t>(init, 0x38) == cx5::max_rdma_sge && get<uint32_t>(init, 0x3c) == 1 &&
           get<uint32_t>(init, 0x48) == 0);
    assert(get<uint32_t>(attr, 0x1c) && get<uint32_t>(attr, 0xbc) == 1 && get<uint8_t>(attr, 0xb6) == 1 &&
           get<uint8_t>(attr, 0xb7) == 1);
    sim.query_qp_state = 6;
    assert(AppleProvider::query_qp(s.qp, attr, 0, init) == 0 && get<uint32_t>(attr, 0) == 6 &&
           get<uint32_t>(attr, 0x1c));
    sim.query_qp_state = 0xff;
    assert(AppleProvider::query_qp(s.qp, attr, 0, init) == 0 && get<uint32_t>(attr, 0) == 3);
    sim.query_qp_state = 3;
    assert(AppleProvider::query_qp(s.cq, attr, 0, init) == -EINVAL &&
           AppleProvider::query_qp(s.qp, nullptr, 0, init) == -EINVAL);
    // To the error state on request: one firmware command, and what the
    // kernel had outstanding comes back flushed. The connection is still
    // reported; only a reset follows, and then the queue pair connects again.
    {
        alignas(8) uint8_t change[0xc8]{};
        put<uint32_t>(change, 0, 6);
        sim.refuse_qp_error = true;
        assert(AppleProvider::modify_qp(s.qp, change, 1, s.udata) == -EIO && sim.qp_errors.empty());
        sim.refuse_qp_error = false;
        assert(AppleProvider::modify_qp(s.qp, change, 1 | 8, s.udata) == -EINVAL); // the state alone
        assert(AppleProvider::modify_qp(s.qp, change, 1, s.udata) == 0 && sim.qp_errors.size() == 1 &&
               sim.qp_errors[0] == qpn);
        assert(AppleProvider::modify_qp(s.qp, change, 1, s.udata) == 0 && sim.qp_errors.size() == 2);
        sim.query_qp_state = 6;
        assert(AppleProvider::query_qp(s.qp, attr, 0, init) == 0 && get<uint32_t>(attr, 0) == 6 &&
               get<uint32_t>(attr, 0x1c));
        const AppleSendWR *bad = nullptr;
        AppleSendWR send{};
        send.opcode = 2;
        send.flags = 2;
        assert(AppleProvider::post_send(s.qp, &send, &bad) == -EIO); // kernel posting refuses
        put<uint32_t>(change, 0, 2);
        assert(AppleProvider::modify_qp(s.qp, change, 1, s.udata) != 0);
        put<uint32_t>(change, 0, 0);
        assert(AppleProvider::modify_qp(s.qp, change, 1, s.udata) == 0);
        sim.query_qp_state = 0;
        assert(AppleProvider::query_qp(s.qp, attr, 0, init) == 0 && get<uint32_t>(attr, 0) == 0 &&
               !get<uint32_t>(attr, 0x1c));
        put<uint32_t>(change, 0, 6);
        assert(AppleProvider::modify_qp(s.qp, change, 1, s.udata) == -EINVAL); // not from reset
        sim.query_qp_state = 3;
        s.connect(hca);
    }
    // A destroyed queue pair is told nothing.
    assert(AppleProvider::destroy_qp(s.qp, s.udata) == 0 && raise(0x11, qpn) == 1 && object_events == 7);
    assert(AppleProvider::deregister_mr(s.mr, s.udata) == 0);
    s.mr = nullptr;
    assert(AppleProvider::destroy_cq(s.cq, s.udata) == 0 && raise(0x04, cqn) == 1 && object_events == 7);
    assert(AppleProvider::dealloc_pd(s.pd, s.udata) == 0);
    AppleProvider::dealloc_context(s.context);
    provider.quiesce();
    assert(provider.completion_interrupt() == 0);
    provider.dispose();
    assert(hca.stop());
    assert(!sim.buffers);
}
static void shared_receive_queue_provider() {
    reset();
    Hca hca;
    hca.user_queues_requested = true;
    AppleProvider provider;
    assert(hca.start() && hca.user_queues && provider.prepare(hca));
    Session s, other;
    s.open(provider);
    other.open(provider);
    alignas(8) uint8_t vma[0xb0]{};
    auto map = [&](Session &who, uint64_t page, uint64_t prot, uint64_t bytes) {
        memset(vma, 0, sizeof(vma));
        put<uint64_t>(vma, 8, bytes);
        put<uint64_t>(vma, 0x10, page);
        put<uint64_t>(vma, 0x18, prot);
        put<uint64_t>(vma, 0x20, 0x20000);
        return AppleProvider::mmap(who.context, vma);
    };
    assert(map(s, AppleProvider::uar_page_number, 3, realmlx5_cq_map_bytes(5)) == 0);
    auto *uar_map = get<IOSubMemoryDescriptor *>(vma, 0x28);
    assert(AppleProvider::alloc_pd(s.pd, s.udata) == 0 && AppleProvider::alloc_pd(other.pd, other.udata) == 0);
    // A 4095-entry completion queue: room for the shared queue and sends.
    uint32_t cq_attr[3] = {4095, 0, 0};
    assert(AppleProvider::create_cq(s.cq, cq_attr, s.udata) == 0);
    alignas(8) uint8_t srq[0x78]{}, object[0x38]{}, init[0x30]{};
    put(srq, 0, provider.device());
    put<void *>(srq, 8, s.pd);
    put<void *>(srq, 0x10, object);
    put<uint32_t>(object, 0x30, 23);
    auto ask = [&](uint32_t wr, uint32_t sge, uint32_t limit, uint32_t type) {
        memset(init, 0, sizeof(init));
        put<uint32_t>(init, 0x10, wr);
        put<uint32_t>(init, 0x14, sge);
        put<uint32_t>(init, 0x18, limit);
        put<uint32_t>(init, 0x1c, type);
    };
    // Refusals: two scatter entries, an extended type, too many receives.
    ask(100, 2, 0, 0);
    assert(AppleProvider::create_srq(srq, init, s.udata) == -EOPNOTSUPP);
    ask(100, 1, 0, 2);
    assert(AppleProvider::create_srq(srq, init, s.udata) == -EOPNOTSUPP);
    ask(4096, 1, 0, 0);
    assert(AppleProvider::create_srq(srq, init, s.udata) == -EOPNOTSUPP);
    // Another context's protection domain.
    ask(100, 1, 0, 0);
    assert(AppleProvider::create_srq(srq, init, other.udata) == -EINVAL);
    const unsigned idle = sim.buffers;
    assert(AppleProvider::create_srq(srq, init, s.udata) == 0 && get<uint32_t>(init, 0x10) == 127 &&
           sim.buffers == idle + 1);
    assert(AppleProvider::create_srq(srq, init, s.udata) == -EINVAL); // Already created.
    alignas(8) uint8_t query[0x10]{};
    assert(AppleProvider::query_srq(srq, query) == 0 && get<uint32_t>(query, 0) == 127 &&
           get<uint32_t>(query, 4) == 1 && !get<uint32_t>(query, 8));
    // The mapping: writable, whole buffer, owner only, by the core's handle.
    const uint64_t page = AppleProvider::srq_page_base + 23, bytes = realmlx5_srq_map_bytes(7);
    assert(map(s, page, 1, bytes) == -EPERM && map(s, page, 3, bytes - 16384) == -EPERM);
    assert(map(other, page, 3, bytes) == -ENOENT && map(s, page + 1, 3, bytes) == -ENOENT);
    assert(map(s, page, 3, bytes) == 0);
    auto *srq_map = get<IOSubMemoryDescriptor *>(vma, 0x28);
    assert(srq_map && srq_map->writable);
    // A queue pair on it: no receive queue of its own, receive sizes ignored.
    alignas(8) uint8_t qa[0x58]{};
    put<void *>(qa, 0x10, s.cq);
    put<void *>(qa, 0x18, s.cq);
    put<void *>(qa, 0x20, srq);
    put<uint32_t>(qa, 0x30, 31);
    put<uint32_t>(qa, 0x38, 1);
    put<uint32_t>(qa, 0x4c, 2);
    assert(AppleProvider::create_qp(s.qp, qa, s.udata) == 0 &&
           (get<uint32_t>(qa, 0x30) == 31 || get<uint32_t>(qa, 0x30) == 32) && get<uint32_t>(qa, 0x34) == 0);
    AppleSGE sge{0x1000000, 4096, 1};
    AppleRecvWR recv{nullptr, 6, &sge, 1};
    const AppleRecvWR *bad_recv = nullptr;
    assert(AppleProvider::post_recv(s.qp, &recv, &bad_recv) != 0);
    assert(AppleProvider::post_srq_recv(srq, &recv, &bad_recv) == -EOPNOTSUPP && bad_recv == &recv);
    // Another context cannot attach to it, and it cannot go while attached.
    uint32_t small[3] = {31, 0, 0};
    assert(AppleProvider::create_cq(other.cq, small, other.udata) == 0);
    put(other.qp, 0, provider.device());
    alignas(8) uint8_t qb[0x58]{};
    put<void *>(qb, 0x10, other.cq);
    put<void *>(qb, 0x18, other.cq);
    put<void *>(qb, 0x20, srq);
    put<uint32_t>(qb, 0x30, 31);
    put<uint32_t>(qb, 0x38, 1);
    put<uint32_t>(qb, 0x4c, 2);
    assert(AppleProvider::create_qp(other.qp, qb, other.udata) == -EINVAL);
    assert(AppleProvider::destroy_srq(srq, s.udata) == -EBUSY);
    assert(AppleProvider::dealloc_pd(s.pd, s.udata) != 0); // The queue holds its domain.
    assert(AppleProvider::destroy_qp(s.qp, s.udata) == 0);
    // The mapping keeps the buffer (the other context's completion queue is the +1).
    assert(AppleProvider::destroy_srq(srq, s.udata) == 0 && sim.buffers == idle + 2);
    srq_map->release();
    assert(sim.buffers == idle + 1);
    assert(AppleProvider::destroy_srq(srq, s.udata) == -EINVAL);
    // A context that exits with a queue pair on a shared queue: both are reclaimed.
    ask(31, 1, 0, 0);
    assert(AppleProvider::create_srq(srq, init, s.udata) == 0 && get<uint32_t>(init, 0x10) == 31);
    assert(AppleProvider::create_qp(s.qp, qa, s.udata) == 0);
    AppleProvider::dealloc_context(s.context);
    Session third;
    third.open(provider);
    AppleProvider::dealloc_context(third.context);
    uar_map->release();
    assert(AppleProvider::destroy_cq(other.cq, other.udata) == 0 &&
           AppleProvider::dealloc_pd(other.pd, other.udata) == 0);
    AppleProvider::dealloc_context(other.context);
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS shared receive queue provider: refusals, mapping ownership, attach, busy destroy, exit reclaim");
}
// XRC: a domain, a receive queue in it, a target and an initiator. What the
// firmware is asked for, who may do what, where a target's receive is
// reported, and that nothing is left when they go.
static void owned_cq() {
    reset();
    Hca hca;
    hca.user_queues_requested = true;
    AppleProvider provider;
    assert(hca.start() && hca.user_queues && provider.prepare(hca));
    // A queue pair the kernel posts for keeps its CQ with the kernel.
    Session kernel;
    kernel.open(provider);
    kernel.resources();
    alignas(8) uint8_t vma[0xb0]{};
    auto map = [&](Session &who, uint64_t page, uint64_t prot, uint64_t bytes) {
        memset(vma, 0, sizeof(vma));
        put<uint64_t>(vma, 8, bytes);
        put<uint64_t>(vma, 0x10, page);
        put<uint64_t>(vma, 0x18, prot);
        put<uint64_t>(vma, 0x20, 0x20000);
        return AppleProvider::mmap(who.context, vma);
    };
    assert(map(kernel, AppleProvider::cq_own_page_base + 17, 3, realmlx5_cq_map_bytes(5)) == -EBUSY);
    // One a process posts for: handed over whole, writable, to its owner only.
    Session s;
    s.open(provider);
    assert(map(s, AppleProvider::uar_page_number, 3, REALMLX5_QUEUE_PAGE_BYTES) == 0);
    auto *uar_map = get<IOSubMemoryDescriptor *>(vma, 0x28);
    assert(AppleProvider::alloc_pd(s.pd, s.udata) == 0);
    put<uint32_t>(s.cq_object, 0x30, 23);
    uint32_t cq_attr[3] = {31, 0, 0};
    assert(AppleProvider::create_cq(s.cq, cq_attr, s.udata) == 0);
    alignas(8) uint8_t qa[0x58]{};
    put<void *>(qa, 0x10, s.cq);
    put<void *>(qa, 0x18, s.cq);
    put<uint32_t>(qa, 0x30, 31);
    put<uint32_t>(qa, 0x34, 31);
    put<uint32_t>(qa, 0x38, 1);
    put<uint32_t>(qa, 0x3c, 1);
    put<uint32_t>(qa, 0x4c, 2);
    assert(AppleProvider::create_qp(s.qp, qa, s.udata) == 0);
    const uint32_t qpn = get<uint32_t>(s.qp, 0xc0);
    assert(map(s, AppleProvider::cq_own_page_base + 23, 1, realmlx5_cq_map_bytes(5)) == -EPERM);
    assert(map(s, AppleProvider::cq_own_page_base + 23, 3, REALMLX5_QUEUE_PAGE_BYTES * 2) == -EPERM);
    assert(map(kernel, AppleProvider::cq_own_page_base + 23, 3, realmlx5_cq_map_bytes(5)) == -ENOENT);
    assert(map(s, AppleProvider::cq_own_page_base + 99, 3, realmlx5_cq_map_bytes(5)) == -ENOENT);
    assert(map(s, AppleProvider::cq_own_page_base + 23, 3, realmlx5_cq_map_bytes(5)) == 0);
    auto *cq_map = get<IOSubMemoryDescriptor *>(vma, 0x28);
    // The kernel reads nothing of it from here on: neither a completion nor
    // what the process may have written in place of one.
    auto *base = reinterpret_cast<IOMemoryDescriptor *>(cq_map)->bytes;
    assert(base);
    memset(base, 0xa5, 64);
    base[63] = uint8_t(7u << 4); // No opcode the kernel knows.
    AppleWC wc{};
    assert(AppleProvider::poll_cq(s.cq, 1, &wc) == 0 && !hca.transport.quarantined);
    cx5::write_be32(base + 56, qpn);
    base[63] = uint8_t(2u << 4);
    assert(AppleProvider::poll_cq(s.cq, 1, &wc) == 0);
    // A queue pair's leftovers are the process's to discard.
    assert(AppleProvider::destroy_qp(s.qp, s.udata) == 0 && !hca.transport.quarantined);
    assert(AppleProvider::destroy_cq(s.cq, s.udata) == 0 && AppleProvider::dealloc_pd(s.pd, s.udata) == 0);
    AppleProvider::dealloc_context(s.context);
    cq_map->release();
    uar_map->release();
    kernel.close();
    Session last;
    last.open(provider);
    AppleProvider::dealloc_context(last.context);
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS owned CQ: handed to its process whole and writable, never read by the kernel again, not one a "
         "kernel-posted queue pair completes on");
}
// A verbs context joined to a command channel: its objects are made under
// the channel's firmware identity, and keep the channel open.
// A context with its own register page: its completion queue with a channel
// is made on that page, and arming writes the queue's record and leaves the
// register to the process.
static void own_page_channel() {
    reset();
    Hca hca;
    hca.user_queues_requested = true;
    hca.completion_vector = 2;
    AppleProvider provider;
    assert(hca.start() && hca.user_queues && hca.completion_events && provider.prepare(hca));
    Session s;
    s.open(provider);
    alignas(8) uint8_t vma[0xb0]{};
    put<uint64_t>(vma, 8, realmlx5_cq_map_bytes(5));
    put<uint64_t>(vma, 0x10, AppleProvider::uar_page_number);
    put<uint64_t>(vma, 0x18, 3);
    put<uint64_t>(vma, 0x20, 0x20000);
    assert(AppleProvider::mmap(s.context, vma) == 0);
    auto *uar_map = get<IOSubMemoryDescriptor *>(vma, 0x28);
    assert(uar_map);
    alignas(8) uint8_t channel[0x40]{};
    put<void *>(s.cq, 0x10, reinterpret_cast<void *>(&channel_handler));
    put<void *>(s.cq, 0x20, channel);
    uint32_t attr[3] = {31, 0, 0};
    assert(AppleProvider::create_cq(s.cq, attr, s.udata) == 0);
    const uint32_t page = uint32_t(cx5::get_bits(sim.command.data() + 16, 64, 0x68, 24));
    assert(page && page != hca.completion_uar() &&
           cx5::get_bits(sim.command.data() + 16, 64, 0xa0, 32) == hca.completion_eqn());
    const uint8_t *kernel_page = reinterpret_cast<const uint8_t *>(sim.uar.words.data());
    const uint32_t before = cx5::read_be32(kernel_page + 0x24);
    assert(AppleProvider::notify_cq(s.cq, 2) == 0 && cx5::read_be32(kernel_page + 0x24) == before);
    // Its event still reaches the channel.
    uint32_t cqn = 0;
    for (const auto &entry : sim.cq_eqn)
        cqn = entry.first;
    channel_events = 0;
    uint8_t *entries = hca.completion_event_entries();
    memset(entries, 0, 64);
    cx5::write_be32(entries + 56, cqn);
    assert(provider.completion_interrupt() == 1 && channel_events == 1 && channel_cq == s.cq);
    assert(AppleProvider::destroy_cq(s.cq, nullptr) == 0);
    AppleProvider::dealloc_context(s.context);
    uar_map->release();
    provider.reclaim_orphans();
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS own page channel: a completion queue with a channel is made on its process's register page, which the "
         "process rings to arm it");
}
// A connection of the same process may watch a verbs completion queue that
// has a channel: it is told of each event, before the channel is.
static unsigned watch_heard;
static uint32_t watch_queue;
static unsigned watch_before;
static void watched_channel() {
    using P = AppleProvider;
    reset();
    Hca hca;
    hca.user_queues_requested = true;
    hca.completion_vector = 2;
    AppleProvider provider;
    assert(hca.start() && hca.completion_events && provider.prepare(hca));
    test_task = reinterpret_cast<void *>(uintptr_t(0x7a51));
    Session s, plain;
    s.open(provider);
    plain.open(provider);
    alignas(8) uint8_t channel[0x40]{};
    put<void *>(s.cq, 0x10, reinterpret_cast<void *>(&channel_handler));
    put<void *>(s.cq, 0x20, channel);
    uint32_t attr[3] = {31, 0, 0};
    assert(AppleProvider::create_cq(s.cq, attr, s.udata) == 0);
    uint32_t cqn = 0;
    for (const auto &entry : sim.cq_eqn)
        cqn = entry.first;
    assert(AppleProvider::create_cq(plain.cq, attr, plain.udata) == 0);
    uint32_t plain_cqn = 0;
    for (const auto &entry : sim.cq_eqn)
        if (entry.first != cqn) plain_cqn = entry.first;
    // Another process's connection may not; nor a queue without a channel, nor one that does not exist.
    test_task = reinterpret_cast<void *>(uintptr_t(0x999));
    uint64_t other = 0;
    assert(provider.user_open(other) == P::user_ok && provider.user_watch_cq(other, cqn, true) == P::user_refused);
    test_task = reinterpret_cast<void *>(uintptr_t(0x7a51));
    uint64_t name = 0;
    assert(provider.user_open(name) == P::user_ok);
    assert(provider.user_watch_cq(name + 256, cqn, true) == P::user_unknown);
    assert(provider.user_watch_cq(name, plain_cqn, true) == P::user_refused &&
           provider.user_watch_cq(name, 0xabcdef, true) == P::user_refused);
    assert(provider.user_watch_cq(name, cqn, false) == P::user_refused);
    assert(provider.user_watch_cq(name, cqn, true) == P::user_ok &&
           provider.user_watch_cq(other, cqn, false) == P::user_refused);
    auto listen = [](void *, uint32_t queue) {
        ++watch_heard;
        watch_queue = queue;
        watch_before = channel_events;
    };
    assert(provider.user_events(name, listen, nullptr) == P::user_ok);
    watch_heard = 0;
    channel_events = 0;
    assert(AppleProvider::notify_cq(s.cq, 2) == 0);
    uint8_t *entries = hca.completion_event_entries();
    memset(entries, 0, 64);
    cx5::write_be32(entries + 56, cqn);
    assert(provider.completion_interrupt() >= 1 && channel_events == 1 && watch_heard == 1 && watch_queue == cqn &&
           watch_before == 0);
    // Stopped: the channel alone hears the next.
    assert(provider.user_watch_cq(name, cqn, false) == P::user_ok);
    memset(entries + 64, 0, 64);
    cx5::write_be32(entries + 64 + 56, cqn);
    assert(provider.completion_interrupt() >= 1 && channel_events == 2 && watch_heard == 1);
    // A watch ends with its queue.
    assert(provider.user_watch_cq(name, cqn, true) == P::user_ok);
    assert(AppleProvider::destroy_cq(s.cq, nullptr) == 0 &&
           provider.user_watch_cq(name, cqn, false) == P::user_refused);
    assert(AppleProvider::destroy_cq(plain.cq, nullptr) == 0);
    provider.user_events_stop(nullptr);
    assert(provider.user_close(name) == P::user_ok && provider.user_close(other) == P::user_ok);
    AppleProvider::dealloc_context(s.context);
    AppleProvider::dealloc_context(plain.context);
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS watched channel: a connection of the same process is told of a verbs completion queue's events before "
         "its channel, until it stops or the queue goes");
}
// A joined context's completion queue with a channel: on the event queue of
// the shared identity, whose event reaches the channel's handler.
static void joined_channel() {
    using P = AppleProvider;
    reset();
    Hca hca;
    hca.user_queues_requested = true;
    hca.completion_vector = 2;
    AppleProvider provider;
    assert(hca.start() && hca.completion_events && provider.prepare(hca));
    uint64_t name = 0;
    assert(provider.user_open(name) == P::user_ok && name && hca.user_events());
    const uint16_t uid = *sim.user_contexts.begin();
    assert(uid);
    alignas(8) uint8_t sent[24]{}, answer[32]{};
    realmlx5_context_join join{REALMLX5_JOIN_MAGIC, 0, name};
    memcpy(sent + 8, &join, sizeof(join));
    Session s;
    put(s.context, 0, provider.device());
    put<void *>(s.udata, 0x48, s.context);
    put(s.cq, 0, provider.device());
    put<void *>(s.cq, 8, s.cq_object);
    put<uint32_t>(s.cq_object, 0x30, 17);
    put<uint64_t>(s.udata, 0, uint64_t(uintptr_t(sent)));
    put<uint64_t>(s.udata, 0x10, sizeof(sent));
    put<uint64_t>(s.udata, 8, uint64_t(uintptr_t(answer)));
    put<uint64_t>(s.udata, 0x18, sizeof(answer));
    test_task = reinterpret_cast<void *>(uintptr_t(0x7a51));
    sim.identity_in_kernel = true;
    assert(AppleProvider::alloc_context(s.context, s.udata) == 0);
    put<uint64_t>(s.udata, 0x10, 0);
    alignas(8) uint8_t channel[0x40]{};
    put<void *>(s.cq, 0x10, reinterpret_cast<void *>(&channel_handler));
    put<void *>(s.cq, 0x20, channel);
    uint32_t attr[3] = {31, 0, 0};
    assert(AppleProvider::create_cq(s.cq, attr, s.udata) == 0 && sim.create_uids[0x400] == uid);
    assert(cx5::get_bits(sim.command.data() + 16, 64, 0xa0, 32) == hca.user_eqn() &&
           hca.user_eqn() != hca.completion_eqn());
    assert(AppleProvider::notify_cq(s.cq, 2) == 0);
    const uint32_t cqn = cx5::read_be32(reinterpret_cast<const uint8_t *>(sim.uar.words.data()) + 0x24);
    channel_events = 0;
    channel_cq = nullptr;
    uint8_t *entry = hca.user_event_entries();
    memset(entry, 0, 64);
    cx5::write_be32(entry + 56, cqn);
    assert(provider.completion_interrupt() >= 1 && channel_events == 1 && channel_cq == s.cq &&
           channel_context == channel);
    assert(AppleProvider::notify_cq(s.cq, 2) == 0);
    assert(AppleProvider::destroy_cq(s.cq, nullptr) == 0);
    sim.identity_in_kernel = false;
    assert(provider.user_close(name) == P::user_ok);
    sim.identity_in_kernel = true;
    AppleProvider::dealloc_context(s.context);
    sim.identity_in_kernel = false;
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS joined channel: a joined context's completion queue with a channel is made on the shared identity's "
         "event queue and its event reaches the channel");
}
static void joined_context() {
    using P = AppleProvider;
    reset();
    Hca hca;
    hca.user_queues_requested = true;
    AppleProvider provider;
    assert(hca.start() && hca.user_queues && provider.prepare(hca));
    uint64_t name = 0;
    assert(provider.user_open(name) == P::user_ok && name);
    const uint16_t uid = *sim.user_contexts.begin();
    assert(uid);
    alignas(8) uint8_t sent[24]{}, answer[32]{};
    realmlx5_context_join join{REALMLX5_JOIN_MAGIC, 0, name};
    memcpy(sent + 8, &join, sizeof(join));
    Session s;
    put(s.context, 0, provider.device());
    put<void *>(s.udata, 0x48, s.context);
    put(s.pd, 8, provider.device());
    put(s.cq, 0, provider.device());
    put(s.qp, 0, provider.device());
    put<void *>(s.qp, 8, s.pd);
    put<void *>(s.cq, 8, s.cq_object);
    put<uint32_t>(s.cq_object, 0x30, 17);
    put<uint64_t>(s.udata, 0, uint64_t(uintptr_t(sent)));
    put<uint64_t>(s.udata, 0x10, sizeof(sent));
    put<uint64_t>(s.udata, 8, uint64_t(uintptr_t(answer)));
    put<uint64_t>(s.udata, 0x18, sizeof(answer));
    // Not by another process, and not to a name nobody has.
    test_task = reinterpret_cast<void *>(uintptr_t(0x999));
    assert(AppleProvider::alloc_context(s.context, s.udata) == -EACCES);
    test_task = reinterpret_cast<void *>(uintptr_t(0x7a51));
    {
        auto other = join;
        other.name ^= 0x100;
        memcpy(sent + 8, &other, sizeof(other));
        assert(AppleProvider::alloc_context(s.context, s.udata) == -EACCES);
        memcpy(sent + 8, &join, sizeof(join));
    }
    sim.identity_in_kernel = true;
    assert(AppleProvider::alloc_context(s.context, s.udata) == 0 && sim.create_uids[0x802] == uid);
    put<uint64_t>(s.udata, 0x10, 0); // later requests carry no record
    // The domain: under the identity, and its number told.
    assert(AppleProvider::alloc_pd(s.pd, s.udata) == 0 && sim.create_uids[0x800] == uid);
    realmlx5_pd_reply told{};
    memcpy(&told, answer, sizeof(told));
    assert(told.magic == REALMLX5_PD_MAGIC && told.number);
    // A completion queue: under the identity, on the shared event queue;
    // none with a completion channel where that queue reports nothing.
    uint32_t attr[3] = {31, 0, 0};
    assert(AppleProvider::create_cq(s.cq, attr, s.udata) == 0 && sim.create_uids[0x400] == uid);
    assert(cx5::get_bits(sim.command.data() + 16, 64, 0xa0, 32) == hca.user_eqn() && hca.user_eqn());
    {
        Session t;
        put(t.cq, 0, provider.device());
        put<void *>(t.cq, 8, t.cq_object);
        alignas(8) uint8_t channel[8]{};
        put<void *>(t.cq, 0x20, channel);
        assert(AppleProvider::create_cq(t.cq, attr, s.udata) == -EOPNOTSUPP);
    }
    // A queue pair: under the identity, and so is each later command on it.
    alignas(8) uint8_t qa[0x58]{};
    put<void *>(qa, 0x10, s.cq);
    put<void *>(qa, 0x18, s.cq);
    put<uint32_t>(qa, 0x30, 31);
    put<uint32_t>(qa, 0x34, 31);
    put<uint32_t>(qa, 0x38, 1);
    put<uint32_t>(qa, 0x3c, 1);
    put<uint32_t>(qa, 0x4c, 2);
    assert(AppleProvider::create_qp(s.qp, qa, s.udata) == 0 && sim.create_uids[0x500] == uid);
    alignas(8) uint8_t init[0xc8]{};
    put<uint32_t>(init, 0, 1);
    put<uint32_t>(init, 0x20, 6);
    put<uint32_t>(init, 0xbc, 1);
    assert(AppleProvider::modify_qp(s.qp, init, 1 | 8 | 16 | 32, s.udata) == 0);
    assert(cx5::read_be32(sim.command.data()) >> 16 == 0x502 && ((sim.command[2] << 8) | sim.command[3]) == uid);
    assert(AppleProvider::destroy_qp(s.qp, nullptr) == 0 && ((sim.command[2] << 8) | sim.command[3]) == uid);
    assert(AppleProvider::destroy_cq(s.cq, nullptr) == 0 && ((sim.command[2] << 8) | sim.command[3]) == uid);
    assert(AppleProvider::dealloc_pd(s.pd, nullptr) == 0 && ((sim.command[2] << 8) | sim.command[3]) == uid);
    // An ordinary context beside it is the kernel's, as before.
    Session plain;
    plain.open(provider);
    assert(AppleProvider::alloc_pd(plain.pd, plain.udata) == 0 && sim.create_uids[0x800] == 0);
    assert(AppleProvider::dealloc_pd(plain.pd, nullptr) == 0 && !sim.command[2] && !sim.command[3]);
    AppleProvider::dealloc_context(plain.context);
    // The channel outlives its connection while the context is open, and
    // goes with the context.
    sim.identity_in_kernel = false;
    // What the process made through the connection goes with the
    // connection, not with the last context: a region one of its indirect
    // keys lies over could otherwise never be destroyed.
    {
        uint8_t in[272]{}, out[64]{};
        uint32_t handle = 0;
        cx5::write_be32(in, uint32_t(0x800) << 16);
        assert(provider.user_command(name, in, 16, out, 16, handle) == P::user_ok && handle &&
               sim.user_objects.size() == 1);
    }
    assert(provider.user_close(name) == P::user_ok && sim.user_contexts.count(uid) && sim.user_objects.empty());
    sim.identity_in_kernel = true;
    AppleProvider::dealloc_context(s.context);
    sim.identity_in_kernel = false;
    assert(!sim.user_contexts.count(uid));
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS joined context: a verbs context takes a command channel's firmware identity for its objects, only from "
         "the process that opened the channel");
}
// Atomics, where the device does the standard eight-byte ones: the answer is
// asked for in host byte order, the device attributes say so, a queue pair
// asked for the right gets it with the mode, and a region's key carries it.
// On-demand paging: a registration made without wiring anything, mapped a
// chunk at a time as the card reports faults, and given up again at the
// budget or when the window is full.
static void paged_regions() {
    reset();
    { // Asked for on a port without paging: refused as Linux refuses it.
        Hca hca;
        hca.user_queues_requested = true;
        AppleProvider provider;
        assert(hca.start() && provider.prepare(hca) && !hca.faults_elsewhere);
        Session s;
        s.open(provider);
        s.resources();
        void *mr = nullptr;
        assert(AppleProvider::register_mr(s.pd, 0x40000000, 1u << 20, 0x40000000, 7 | 64, s.udata, &mr) ==
                   -EOPNOTSUPP &&
               !mr);
        s.close();
        assert(provider.dispose() && hca.stop());
    }
    reset();
    sim.paging = true;
    const uint8_t most[5] = {0xf4, 0, 0x80, 0xb4, 0xb4}, now[5] = {0xf0, 0, 0x80, 0, 0};
    memcpy(sim.paging_most, most, 5);
    memcpy(sim.paging_now, now, 5);
    Hca hca;
    hca.paging_requested = true;
    hca.user_queues_requested = true;
    hca.completion_vector = 2;
    AppleProvider provider;
    assert(hca.start() && hca.paging_umr && provider.prepare(hca) && hca.faults_elsewhere);
    Session s;
    s.open(provider);
    s.resources();
    sim.paged_leftover = 0x12345003u; // a new key's table holds what an earlier one left
    const unsigned base = pins;
    const uint64_t chunk = RegisteredMemory::default_chunk_bytes;
    AppleProvider::paged_above = 0;
    AppleProvider::paged_budget = 4 * chunk;
    AppleProvider::paged_ahead = 0;
    void *mr = nullptr;
    const uint64_t start = 0x40000000ull + 0x800, length = 6 * chunk - 0x1000;
    assert(AppleProvider::register_mr(s.pd, start, length, start, 7 | 64, s.udata, &mr) == 0 && mr && pins == base);
    const uint32_t key = get<uint32_t>(mr, 0x10);
    auto &card = sim.paged_keys.at(key >> 8);
    assert(!card.free && card.address == start && card.length == length && card.entries.size() == 6 * 1024 &&
           card.rights == 0x0f);
    for (auto entry : card.entries)
        assert(!entry);
    void *fresh = nullptr;
    assert(AppleProvider::reregister_mr(mr, 4, 0, 0, 0, 7, nullptr, s.udata, &fresh) == -EOPNOTSUPP);
    AppleProvider::PagingCounts counts{};
    provider.paging_counts(counts);
    assert(counts.regions == 1 && !counts.chunks);
    unsigned events = 0;
    auto report = [&](uint8_t subtype, const std::function<void(uint8_t *)> &fill) {
        uint8_t *entry = hca.completion_event_entries() + 64 * events++;
        memset(entry, 0, 64);
        entry[1] = 0x0c;
        entry[3] = subtype;
        fill(entry + 32);
        assert(provider.completion_interrupt() >= 1 && provider.faults_waiting());
        provider.serve_faults();
        assert(!provider.faults_waiting());
        provider.paging_counts(counts);
    };
    auto remote = [&](uint32_t rkey, uint64_t address, uint32_t bytes, uint32_t done = 0) {
        report(1, [&](uint8_t *d) {
            cx5::write_be32(d, done);
            cx5::write_be32(d + 4, rkey);
            cx5::write_be32(d + 12, bytes);
            cx5::write_be64(d + 16, address);
            cx5::write_be32(d + 24, 0x06123456u);
        });
    };
    auto there = [&](unsigned k) {
        return (card.entries[k * 1024] & 3) == 3 && card.entries[k * 1024 + 1] - card.entries[k * 1024] == 16384;
    };
    // A remote write into the first chunk: that chunk, and no other.
    remote(key, start + 0x2000, 0x3000);
    assert(sim.fault_resumes == 1 && sim.fault_resume_words[0] == 0x06123456u &&
           sim.fault_resume_words[1] == 0x00123456u);
    assert(pins == base + 1 && there(0) && card.entries[1023] && !card.entries[1024]);
    assert(counts.chunks == 1 && counts.chunks_in == 1 && counts.resolved == 1 && !counts.failed &&
           hca.page_faults_resolved == 1);
    // One that runs on for three chunks' worth, part of it done: half the
    // budget from where it stopped, which reaches into three chunks.
    remote(key, start + chunk, 3 * uint32_t(chunk), 0x4000);
    assert(pins == base + 4 && there(1) && there(2) && there(3) && !card.entries[4 * 1024] && counts.chunks == 4 &&
           !counts.chunks_out);
    // The budget is full: the chunk used longest ago makes room.
    remote(key, start + 5 * chunk, 0x1000);
    assert(pins == base + 4 && there(5) && !card.entries[0] && !card.entries[1023] && counts.chunks == 4 &&
           counts.chunks_out == 1);
    // The window has room for less than the budget: more are given up.
    task_pin_room = base + 3;
    remote(key, start + 0x100, 0x100);
    assert(pins == base + 3 && there(0) && !there(1) && !there(2) && there(3) && there(5) && counts.chunks_out == 3 &&
           counts.resolved == 4);
    task_pin_room = ~0u;
    AppleProvider::paged_budget = 64 * chunk;
    // What cannot be resolved is answered as failed: past the key's end, a
    // key that is not paged, a key nobody has.
    remote(key, start + length + 0x10000, 0x1000);
    assert(sim.fault_resume_words[0] == 0x86123456u && counts.failed == 1 && (counts.last_failure >> 28) == 4);
    remote(get<uint32_t>(s.mr, 0x10), 0x1000000, 0x1000);
    remote(0x00ffff00u, 0, 0x1000);
    assert(counts.failed == 3 && (counts.last_failure >> 28) == 1 && counts.resolved == 4 && pins == base + 3);
    // A send whose piece is absent: the request is read from the queue pair's
    // send queue. Thirty-two receives of one piece, then thirty-two blocks.
    uint32_t qpn = 0;
    for (auto &made : sim.qp_dma)
        if (made.first != sim.umr_qp) qpn = made.first;
    uint8_t *queues = sim.maps.at(sim.qp_dma.at(qpn));
    uint8_t *sends = queues + 512;
    auto piece = [](uint8_t *at, uint32_t bytes, uint32_t lkey, uint64_t address) {
        cx5::write_be32(at, bytes);
        cx5::write_be32(at + 4, lkey);
        cx5::write_be64(at + 8, address);
    };
    auto request = [&](uint8_t kind, uint16_t index, uint32_t done = 0) {
        report(0, [&](uint8_t *d) {
            cx5::write_be32(d, done);
            d[6] = uint8_t(index >> 8);
            d[7] = uint8_t(index);
            cx5::write_be32(d + 12, 0x00777777u);
            cx5::write_be32(d + 24, (uint32_t(kind) << 24) | qpn);
        });
    };
    memset(sends + 3 * 64, 0, 64);
    cx5::write_be32(sends + 3 * 64, (3u << 8) | 0x0a);
    cx5::write_be32(sends + 3 * 64 + 4, (qpn << 8) | 2);
    piece(sends + 3 * 64 + 16, 0x2000, key, start + 2 * chunk + 0x100);
    request(1, 3);
    assert(sim.fault_resume_words[0] == ((1u << 24) | qpn) && sim.fault_resume_words[1] == 0x00777777u && there(2) &&
           !there(1) && counts.resolved == 5);
    // A remote write of three pieces that wraps the queue: an address
    // segment first, a piece on an ordinary key, one already sent, and one
    // part sent, which is mapped from where it stopped.
    memset(sends + 31 * 64, 0, 64);
    memset(sends, 0, 64);
    cx5::write_be32(sends + 31 * 64, (31u << 8) | 0x08);
    cx5::write_be32(sends + 31 * 64 + 4, (qpn << 8) | 5);
    piece(sends + 31 * 64 + 32, 0x1000, get<uint32_t>(s.mr, 0x10), 0x1000000);
    piece(sends + 31 * 64 + 48, 0x1000, key, start + chunk);
    piece(sends, 2 * uint32_t(chunk), key, start + 3 * chunk + 0x1000);
    request(1, 31, 0x2000 + uint32_t(chunk));
    assert(counts.resolved == 6 && !there(1) && there(4) && counts.chunks == 5);
    // A receive: one piece in the queue pair's own receive queue.
    piece(queues + 2 * 16, 0x1000, key, start + chunk + 0x10);
    request(2, 2);
    assert(sim.fault_resume_words[0] == ((2u << 24) | qpn) && there(1) && counts.resolved == 7 && counts.chunks == 6 &&
           pins == base + 6);
    // A queue nobody has, and a request with nothing in it.
    report(0, [&](uint8_t *d) { cx5::write_be32(d + 24, (1u << 24) | 0x00fffff0u); });
    assert(sim.fault_resume_words[0] == (0x80000000u | (1u << 24) | 0x00fffff0u) && counts.failed == 4 &&
           (counts.last_failure >> 28) == 3);
    memset(sends + 5 * 64, 0, 64);
    request(3, 5);
    assert(counts.failed == 5);
    // A request whose pieces name no paged region of this port (a key a
    // process made over one, say): failed, since resuming would only bring
    // the same fault back.
    memset(sends + 7 * 64, 0, 64);
    cx5::write_be32(sends + 7 * 64, (7u << 8) | 0x0a);
    cx5::write_be32(sends + 7 * 64 + 4, (qpn << 8) | 2);
    piece(sends + 7 * 64 + 16, 0x1000, 0x00abcd00u, start);
    request(1, 7);
    assert((sim.fault_resume_words[0] >> 31) == 1 && counts.failed == 6 && (counts.last_failure >> 28) == 6 &&
           pins == base + 6);
    // A read: its whole destination at once, from the beginning, however
    // much had arrived and however much one fault otherwise maps.
    {
        void *wide = nullptr;
        const uint64_t at = 0x300000000ull;
        assert(AppleProvider::register_mr(s.pd, at, 12 * chunk, at, 7 | 64, s.udata, &wide) == 0);
        const uint32_t wkey = get<uint32_t>(wide, 0x10);
        const auto &table = sim.paged_keys.at(wkey >> 8);
        memset(sends + 9 * 64, 0, 128);
        cx5::write_be32(sends + 9 * 64, (9u << 8) | 0x10);
        cx5::write_be32(sends + 9 * 64 + 4, (qpn << 8) | 3);
        piece(sends + 9 * 64 + 32, 10 * uint32_t(chunk), wkey, at + chunk);
        request(1, 9, 5 * uint32_t(chunk));
        assert((sim.fault_resume_words[0] >> 31) == 0 && pins == base + 16 && !table.entries[0] &&
               (table.entries[1024] & 3) == 3 && (table.entries[10 * 1024 + 1023] & 3) == 3 &&
               !table.entries[11 * 1024]);
        assert(AppleProvider::deregister_mr(wide, s.udata) == 0 && pins == base + 6);
        provider.paging_counts(counts);
    }
    // Reads that follow one another: after the second, one whole read of
    // the same size is mapped ahead, not a part of it.
    {
        void *row = nullptr;
        const uint64_t at = 0x380000000ull;
        assert(AppleProvider::register_mr(s.pd, at, 12 * chunk, at, 7 | 64, s.udata, &row) == 0);
        const uint32_t rkey = get<uint32_t>(row, 0x10);
        const auto &table = sim.paged_keys.at(rkey >> 8);
        auto read = [&](unsigned index, uint64_t from) {
            memset(sends + index * 64, 0, 64);
            cx5::write_be32(sends + index * 64, (index << 8) | 0x10);
            cx5::write_be32(sends + index * 64 + 4, (qpn << 8) | 3);
            piece(sends + index * 64 + 32, 3 * uint32_t(chunk), rkey, from);
            request(1, uint16_t(index));
        };
        const uint64_t ahead_was = AppleProvider::paged_ahead;
        AppleProvider::paged_ahead = uint64_t(128) << 20;
        read(11, at);
        assert(pins == base + 9 && (table.entries[2 * 1024] & 3) == 3 && !table.entries[3 * 1024]);
        read(12, at + 3 * chunk);
        assert(pins == base + 15 && (table.entries[5 * 1024] & 3) == 3 && (table.entries[8 * 1024] & 3) == 3 &&
               !table.entries[9 * 1024]);
        AppleProvider::paged_ahead = ahead_was;
        assert(AppleProvider::deregister_mr(row, s.udata) == 0 && pins == base + 6);
        provider.paging_counts(counts);
    }
    // Queues a process made on the command channel, in memory it registered
    // there: a fault on one of their requests is read from that memory.
    {
        using P = AppleProvider;
        void *theirs_mr = nullptr;
        const uint64_t at = 0x400000000ull;
        assert(AppleProvider::register_mr(s.pd, at, 4 * chunk, at, 7 | 64, s.udata, &theirs_mr) == 0);
        const uint32_t tkey = get<uint32_t>(theirs_mr, 0x10);
        const auto &table = sim.paged_keys.at(tkey >> 8);
        static uint8_t theirs[16384];
        memset(theirs, 0, sizeof(theirs));
        task_bytes = theirs;
        task_bytes_size = sizeof(theirs);
        uint64_t token = 0;
        uint32_t memory = 0, id = 0, pair = 0, pool = 0;
        int marker = 0;
        task_t task = &marker;
        assert(provider.user_open(token) == P::user_ok);
        assert(provider.user_memory_add(token, task, 0x700000000ull, sizeof(theirs), true, 0, memory, id) ==
                   P::user_ok &&
               pins == base + 7);
        uint8_t in[272]{}, out[64]{};
        // A queue pair with sixteen sends and no receive queue of its own, 0x400 into the memory.
        cx5::write_be32(in, 0x500u << 16);
        in[24 + 10] = 4u << 3;
        in[24 + 172] = 3;
        cx5::write_be64(in + 256, 0x400);
        cx5::write_be32(in + 264, id);
        assert(provider.user_command(token, in, 272, out, 16, pair) == P::user_ok && pair);
        const uint32_t tqpn = cx5::read_be32(out + 8) & 0xffffff;
        assert(tqpn && tqpn != qpn);
        auto asked = [&](uint8_t kind, uint32_t number, uint16_t index) {
            report(0, [&](uint8_t *d) {
                d[6] = uint8_t(index >> 8);
                d[7] = uint8_t(index);
                cx5::write_be32(d + 24, (uint32_t(kind) << 24) | number);
            });
        };
        uint8_t *send = theirs + 0x400 + 18 % 16 * 64;
        cx5::write_be32(send, (18u << 8) | 0x0a);
        cx5::write_be32(send + 4, (tqpn << 8) | 2);
        piece(send + 16, 0x1000, tkey, at + chunk + 0x40);
        const uint64_t failed = counts.failed;
        asked(1, tqpn, 18);
        assert((sim.fault_resume_words[0] >> 31) == 0 && counts.failed == failed && pins == base + 8 &&
               !table.entries[0] && (table.entries[1024] & 3) == 3);
        // A receive pool of sixteen 32-byte entries at 0x1000: a link, then the piece.
        memset(in, 0, sizeof(in));
        memset(out, 0, sizeof(out));
        cx5::write_be32(in, 0x90cu << 16);
        in[80 + 33] = 5;
        in[80 + 35] = 4;
        cx5::write_be32(in + 80 + 44, id);
        cx5::write_be64(in + 80 + 48, 0x1000);
        assert(provider.user_command(token, in, 272, out, 16, pool) == P::user_ok && pool);
        const uint32_t rmpn = cx5::read_be32(out + 8) & 0xffffff;
        piece(theirs + 0x1000 + 5 * 32 + 16, 0x800, tkey, at + 3 * chunk);
        asked(0, rmpn, 5);
        assert((sim.fault_resume_words[0] >> 31) == 0 && counts.failed == failed && pins == base + 9 &&
               (table.entries[3 * 1024] & 3) == 3 && !table.entries[2 * 1024]);
        // Outside the memory, or once the queue pair is gone: failed.
        cx5::write_be32(theirs + 0x400 + 64 * 3 + 4, (tqpn << 8) | 63);
        task_bytes_size = 0x400 + 64 * 4;
        asked(1, tqpn, 3);
        assert(counts.failed == failed + 1);
        task_bytes_size = sizeof(theirs);
        assert(provider.user_destroy(token, pair) == P::user_ok);
        asked(1, tqpn, 18);
        assert(counts.failed == failed + 2 && (sim.fault_resume_words[0] >> 31) == 1);
        assert(provider.user_close(token) == P::user_ok && pins == base + 8);
        assert(AppleProvider::deregister_mr(theirs_mr, s.udata) == 0 && pins == base + 6);
        task_bytes = nullptr;
        provider.paging_counts(counts);
    }
    // By size, without being asked.
    AppleProvider::paged_above = 2 * chunk;
    void *sized = nullptr, *small = nullptr;
    assert(AppleProvider::register_mr(s.pd, 0x80000000ull, 3 * chunk, 0x80000000ull, 1, s.udata, &sized) == 0 &&
           pins == base + 6);
    assert(AppleProvider::register_mr(s.pd, 0xa0000000ull, chunk, 0xa0000000ull, 1, s.udata, &small) == 0 &&
           pins == base + 7);
    provider.paging_counts(counts);
    assert(counts.regions == 2);
    remote(get<uint32_t>(sized, 0x10), 0x80000000ull + chunk, 0x10);
    assert(pins == base + 8 && counts.chunks == 7);
    // Mapped when made, when that is asked for.
    AppleProvider::paged_prefault = true;
    void *early = nullptr;
    assert(AppleProvider::register_mr(s.pd, 0xe0000000ull, 2 * chunk + 0x1000, 0xe0000000ull, 1 | 64, s.udata,
                                      &early) == 0 &&
           pins == base + 11);
    assert((sim.paged_keys.at(get<uint32_t>(early, 0x10) >> 8).entries[2 * 1024] & 3) == 3);
    assert(AppleProvider::deregister_mr(early, s.udata) == 0 && pins == base + 8);
    AppleProvider::paged_prefault = false;
    // Read only: the entries say so.
    void *reader = nullptr;
    assert(AppleProvider::register_mr(s.pd, 0xc0000000ull, chunk, 0xc0000000ull, 4 | 64, s.udata, &reader) == 0);
    remote(get<uint32_t>(reader, 0x10), 0xc0000000ull, 0x10);
    assert((sim.paged_keys.at(get<uint32_t>(reader, 0x10) >> 8).entries[0] & 3) == 1);
    // Unregistering lets every chunk go.
    assert(AppleProvider::deregister_mr(reader, s.udata) == 0 && AppleProvider::deregister_mr(sized, s.udata) == 0);
    assert(AppleProvider::deregister_mr(small, s.udata) == 0 && AppleProvider::deregister_mr(mr, s.udata) == 0 &&
           pins == base);
    provider.paging_counts(counts);
    assert(!counts.regions && !counts.chunks);
    assert(!hca.umr_out_of_step && RegisteredMemory::logged >= 8 && (RegisteredMemory::log[0].key_chunk >> 32) == key);
    { // Faults that walk forward are read ahead of: nothing after the
        // first, one chunk after the second, then two, then four.
        AppleProvider::paged_ahead = 8 * chunk;
        AppleProvider::paged_budget = 64 * chunk;
        void *walk = nullptr;
        const uint64_t w = 0x100000000ull;
        assert(AppleProvider::register_mr(s.pd, w, 12 * chunk, w, 1 | 64, s.udata, &walk) == 0 && pins == base);
        const uint32_t wkey = get<uint32_t>(walk, 0x10);
        auto &table = sim.paged_keys.at(wkey >> 8);
        const uint64_t resumes = sim.fault_resumes;
        provider.paging_counts(counts);
        const uint64_t a0 = counts.ahead;
        remote(wkey, w + 0x100, 0x1000);
        assert(pins == base + 1 && counts.ahead == a0);
        remote(wkey, w + chunk, 0x1000);
        assert(pins == base + 3 && counts.ahead == a0 + 1 && (table.entries[2 * 1024] & 3) == 3);
        remote(wkey, w + 3 * chunk, 0x1000);
        assert(pins == base + 6 && counts.ahead == a0 + 3);
        remote(wkey, w + 6 * chunk, 0x1000);
        assert(pins == base + 11 && counts.ahead == a0 + 7 && (table.entries[10 * 1024] & 3) == 3 &&
               !table.entries[11 * 1024]);
        // One that goes back does not follow on: nothing more is mapped.
        remote(wkey, w, 0x1000);
        assert(pins == base + 11 && counts.ahead == a0 + 7 && !counts.trimmed);
        // Over the budget: room is made for the fault, and for the next one after it is answered.
        AppleProvider::paged_budget = 8 * chunk;
        remote(wkey, w + 11 * chunk, 0x1000);
        assert(pins == base + 7 && counts.trimmed == 1 && counts.bytes == 7 * chunk &&
               (table.entries[11 * 1024] & 3) == 3 && sim.fault_resumes == resumes + 6);
        assert(counts.resolve && counts.resume && counts.after && RegisteredMemory::times.wire &&
               RegisteredMemory::times.write_out);
        assert(AppleProvider::deregister_mr(walk, s.udata) == 0 && pins == base);
        // Chunks of another size, for regions made from then on: smaller, and
        // larger than the card takes in one request.
        AppleProvider::paged_ahead = 0;
        AppleProvider::paged_budget = uint64_t(1) << 30;
        assert(!RegisteredMemory::chunk_valid(3u << 20) && !RegisteredMemory::chunk_valid(512u << 10) &&
               RegisteredMemory::chunk_valid(256u << 20));
        RegisteredMemory::chunk_setting = 4u << 20;
        void *fine = nullptr, *coarse = nullptr;
        assert(AppleProvider::register_mr(s.pd, w, 12u << 20, w, 1 | 64, s.udata, &fine) == 0);
        RegisteredMemory::chunk_setting = 256u << 20;
        assert(AppleProvider::register_mr(s.pd, 2 * w, (384u << 20) + 0x1000, 2 * w, 1 | 64, s.udata, &coarse) == 0 &&
               pins == base);
        const uint32_t fkey = get<uint32_t>(fine, 0x10), ckey = get<uint32_t>(coarse, 0x10);
        remote(fkey, w + (4u << 20) + 0x10, 0x1000);
        auto &small_table = sim.paged_keys.at(fkey >> 8);
        assert(pins == base + 1 && counts.bytes == (4u << 20) && !small_table.entries[255] &&
               (small_table.entries[256] & 3) == 3 && (small_table.entries[511] & 3) == 3 && !small_table.entries[512]);
        remote(ckey, 2 * w + 0x10, 0x1000);
        auto &large_table = sim.paged_keys.at(ckey >> 8);
        assert(pins == base + 2 && counts.bytes == (260u << 20) && (large_table.entries[0] & 3) == 3 &&
               (large_table.entries[16383] & 3) == 3 &&
               large_table.entries[16383] - large_table.entries[16382] == 16384 && !large_table.entries[16384]);
        remote(ckey, 2 * w + (256u << 20), 0x1000);
        assert(pins == base + 3 && (large_table.entries[16384] & 3) == 3 &&
               (large_table.entries[16384 + 4096] & 3) == 3);
        // Pinned memory that finds the window full: paged chunks make way,
        // the ones used longest ago and as much as the region needs.
        {
            void *firm = nullptr;
            provider.paging_counts(counts);
            const uint64_t out = counts.chunks_out;
            task_pin_room = pins;
            assert(AppleProvider::register_mr(s.pd, 6 * w, 0x4000, 6 * w, 7, s.udata, &firm) == 0 && firm &&
                   pins == base + 2);
            provider.paging_counts(counts);
            assert(counts.chunks == 1 && counts.chunks_out == out + 2 && !small_table.entries[256] &&
                   !large_table.entries[0] && (large_table.entries[16384] & 3) == 3);
            task_pin_room = ~0u;
            assert(AppleProvider::deregister_mr(firm, s.udata) == 0 && pins == base + 1);
        }
        assert(AppleProvider::deregister_mr(fine, s.udata) == 0 && AppleProvider::deregister_mr(coarse, s.udata) == 0 &&
               pins == base);
        // More paged registrations than the card's tables may take of host memory: refused before the card is asked.
        {
            const uint64_t made = sim.paged_keys.size();
            void *wide = nullptr;
            AppleProvider::paged_table = uint64_t(1) << 20;
            assert(RegisteredMemory::table_bytes(uint64_t(2) << 30) == (uint64_t(1) << 20) + 8);
            assert(AppleProvider::register_mr(s.pd, 4 * w, uint64_t(4) << 30, 4 * w, 1 | 64, s.udata, &wide) ==
                       -ENOMEM &&
                   !wide && sim.paged_keys.size() == made);
            assert(AppleProvider::register_mr(s.pd, 4 * w, uint64_t(1) << 30, 4 * w, 1 | 64, s.udata, &wide) == 0 &&
                   wide);
            void *more = nullptr;
            assert(AppleProvider::register_mr(s.pd, 8 * w, uint64_t(1) << 30, 8 * w, 1 | 64, s.udata, &more) ==
                       -ENOMEM &&
                   !more);
            assert(AppleProvider::deregister_mr(wide, s.udata) == 0 && pins == base);
            AppleProvider::paged_table = uint64_t(256) << 20;
        }
        RegisteredMemory::chunk_setting = RegisteredMemory::default_chunk_bytes;
        AppleProvider::paged_ahead = uint64_t(128) << 20;
    }
    AppleProvider::paged_above = 0;
    AppleProvider::paged_budget = uint64_t(1) << 30;
    s.close();
    assert(provider.dispose() && hca.stop());
}
static void atomics() {
    for (int offered = 0; offered < 2; ++offered) {
        reset();
        if (offered) {
            sim.atomic_operations = 3;
            sim.atomic_sizes = 8;
        }
        Hca hca;
        hca.user_queues_requested = true;
        AppleProvider provider;
        assert(hca.start() && hca.user_queues && provider.prepare(hca));
        assert(hca.atomics == bool(offered) && hca.atomic_mode == (offered ? 1 : 0) &&
               sim.atomic_order_set == unsigned(offered));
        alignas(8) uint8_t device[0x130]{};
        assert(AppleProvider::query_device(provider.device(), device, nullptr) == 0 &&
               get<uint32_t>(device, 0x78) == uint32_t(offered));
        Session s;
        s.open(provider);
        s.resources();
        alignas(8) uint8_t init[0xc8]{};
        put<uint32_t>(init, 0, 1);
        put<uint32_t>(init, 0x20, 15);
        put<uint32_t>(init, 0xbc, 1);
        assert(AppleProvider::modify_qp(s.qp, init, 1 | 8 | 16 | 32, s.udata) == 0 &&
               cx5::read_be32(sim.command.data()) >> 16 == 0x502);
        const uint8_t *q = sim.command.data() + 24;
        assert(cx5::get_bits(q, 232, 0x490, 2) == 3 && cx5::get_bits(q, 232, 0x492, 1) == uint64_t(offered) &&
               cx5::get_bits(q, 232, 0x48c, 4) == uint64_t(offered));
        alignas(8) uint8_t attr[0xc8]{}, qinit[0x58]{};
        assert(AppleProvider::query_qp(s.qp, attr, 0, qinit) == 0 && get<uint32_t>(attr, 0x20) == (offered ? 14u : 6u));
        assert(AppleProvider::destroy_qp(s.qp, nullptr) == 0 && AppleProvider::deregister_mr(s.mr, s.udata) == 0);
        assert(AppleProvider::destroy_cq(s.cq, nullptr) == 0 && AppleProvider::dealloc_pd(s.pd, nullptr) == 0);
        AppleProvider::dealloc_context(s.context);
        assert(provider.dispose() && hca.stop());
    }
    // The extended forms choose the largest size offered, eight bytes at least.
    reset();
    sim.atomic_operations = 15;
    sim.atomic_sizes = 0x1c;
    {
        Hca hca;
        assert(hca.start() && hca.atomics && hca.atomic_mode == 4 && hca.stop());
    }
    reset();
    sim.atomic_operations = 15;
    sim.atomic_sizes = 8;
    sim.atomic_host_order = false;
    {
        Hca hca;
        assert(hca.start() && !hca.atomics && !hca.atomic_mode && hca.stop());
    }
    puts("PASS atomics: offered where the device does the standard ones in host byte order; the right and the mode "
         "reach a queue pair that asks");
}
// Connection-establishment options: a queue pair a process posts to is made
// asking for them where the device has the capability, the options named
// with a transition go to the device with that transition alone, and the
// process is told what the device offers.
static void connection_options() {
    for (int offered = 0; offered < 2; ++offered) {
        reset();
        sim.ece = offered;
        Hca hca;
        hca.user_queues_requested = true;
        AppleProvider provider;
        assert(hca.start() && hca.user_queues && hca.ece == bool(offered) && provider.prepare(hca));
        Session s;
        s.open(provider);
        s.resources();
        assert(sim.ece_created == (offered ? 0x10000000u : 0u));
        alignas(8) uint8_t sent[136]{};
        const realmlx5_ece_record named{REALMLX5_ECE_MAGIC, 0x10000005u};
        memcpy(sent + 120, &named, sizeof(named));
        put<uint64_t>(s.udata, 0, uint64_t(uintptr_t(sent)));
        put<uint64_t>(s.udata, 0x10, sizeof(sent));
        alignas(8) uint8_t init[0xc8]{};
        put<uint32_t>(init, 0, 1);
        put<uint32_t>(init, 0x20, 6);
        put<uint32_t>(init, 0xbc, 1);
        assert(AppleProvider::modify_qp(s.qp, init, 1 | 8 | 16 | 32, s.udata) == 0);
        assert(sim.ece_moves.size() == 1 && sim.ece_moves[0] == (offered ? 0x10000005u : 0u));
        put<uint64_t>(s.udata, 0x10, 0); // the next request names none
        // A queue pair the kernel posts to: the device's offer comes back
        // with its creation, where the library left room for it.
        {
            alignas(8) uint8_t second[0x100]{}, qa[0x58]{}, back[32]{};
            put<void *>(second, 0, get<void *>(s.qp, 0));
            put<void *>(second, 8, get<void *>(s.qp, 8));
            put<void *>(qa, 0x10, s.cq);
            put<void *>(qa, 0x18, s.cq);
            put<uint32_t>(qa, 0x30, 31);
            put<uint32_t>(qa, 0x34, 31);
            put<uint32_t>(qa, 0x38, 1);
            put<uint32_t>(qa, 0x3c, 1);
            put<uint32_t>(qa, 0x4c, 2);
            put<uint64_t>(s.udata, 8, uint64_t(uintptr_t(back)));
            put<uint64_t>(s.udata, 0x18, sizeof(back));
            assert(AppleProvider::create_qp(second, qa, s.udata) == 0);
            realmlx5_ece_record offered_back{};
            memcpy(&offered_back, back, sizeof(offered_back));
            assert(offered ? offered_back.magic == REALMLX5_ECE_MAGIC : offered_back.magic == 0);
            put<uint64_t>(s.udata, 8, 0);
            put<uint64_t>(s.udata, 0x18, 0);
            assert(AppleProvider::destroy_qp(second, nullptr) == 0);
        }
        assert(AppleProvider::destroy_qp(s.qp, nullptr) == 0 && AppleProvider::deregister_mr(s.mr, s.udata) == 0);
        assert(AppleProvider::destroy_cq(s.cq, nullptr) == 0 && AppleProvider::dealloc_pd(s.pd, nullptr) == 0);
        AppleProvider::dealloc_context(s.context);
        assert(provider.dispose() && hca.stop());
    }
    puts("PASS connection options: asked for at creation where the device takes them, and carried by the transition "
         "they are named with");
}
// Where macOS drops the driver's part of the open request, the same record
// in a create_cq request joins a context that has made nothing yet.
static void joined_afterwards() {
    using P = AppleProvider;
    reset();
    Hca hca;
    hca.user_queues_requested = true;
    AppleProvider provider;
    assert(hca.start() && hca.user_queues && provider.prepare(hca));
    uint64_t name = 0;
    assert(provider.user_open(name) == P::user_ok && name);
    const uint16_t uid = *sim.user_contexts.begin();
    assert(uid);
    Session s;
    s.open(provider);
    assert(sim.create_uids[0x802] == 0);
    alignas(8) uint8_t sent[24]{}, answer[32]{};
    realmlx5_context_join join{REALMLX5_JOIN_MAGIC, 0, name};
    memcpy(sent + 8, &join, sizeof(join));
    put<uint64_t>(s.udata, 0, uint64_t(uintptr_t(sent)));
    put<uint64_t>(s.udata, 0x10, sizeof(sent));
    put<uint64_t>(s.udata, 8, uint64_t(uintptr_t(answer)));
    put<uint64_t>(s.udata, 0x18, sizeof(answer));
    uint32_t attr[3] = {31, 0, 0};
    const auto queues = sim.create_uids.count(0x400);
    test_task = reinterpret_cast<void *>(uintptr_t(0x999));
    assert(AppleProvider::create_cq(s.cq, attr, s.udata) == -EACCES);
    test_task = reinterpret_cast<void *>(uintptr_t(0x7a51));
    sim.identity_in_kernel = true;
    // Joined: no queue was made, and the doorbell page is one of the identity's.
    assert(AppleProvider::create_cq(s.cq, attr, s.udata) == -EALREADY && sim.create_uids[0x802] == uid);
    assert(sim.create_uids.count(0x400) == queues);
    assert(AppleProvider::create_cq(s.cq, attr, s.udata) == -EALREADY); // asked again: the same answer
    put<uint64_t>(s.udata, 0x10, 0);                                    // an ordinary request from here on
    assert(AppleProvider::alloc_pd(s.pd, s.udata) == 0 && sim.create_uids[0x800] == uid);
    assert(AppleProvider::create_cq(s.cq, attr, s.udata) == 0 && sim.create_uids[0x400] == uid);
    assert(AppleProvider::destroy_cq(s.cq, nullptr) == 0 && AppleProvider::dealloc_pd(s.pd, nullptr) == 0);
    // Not a context that has made something already.
    Session late;
    late.open(provider);
    assert(AppleProvider::alloc_pd(late.pd, late.udata) == 0);
    put<uint64_t>(late.udata, 0, uint64_t(uintptr_t(sent)));
    put<uint64_t>(late.udata, 0x10, sizeof(sent));
    assert(AppleProvider::create_cq(late.cq, attr, late.udata) == -EINVAL);
    assert(AppleProvider::dealloc_pd(late.pd, nullptr) == 0);
    AppleProvider::dealloc_context(late.context);
    AppleProvider::dealloc_context(s.context);
    sim.identity_in_kernel = false;
    assert(provider.user_close(name) == P::user_ok && !sim.user_contexts.count(uid));
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS joined afterwards: a context that has made nothing joins a command channel through a create_cq request");
}
// A completion queue of 128-byte entries, for a process that reads it
// itself: half the entries of the buffer's layout, never read here; and a
// queue pair on it carries short data in its completion entries.
static void wide_completions() {
    reset();
    sim.scatter = true;
    Hca hca;
    hca.user_queues_requested = true;
    AppleProvider provider;
    assert(hca.start() && hca.user_queues && hca.scatter && provider.prepare(hca));
    Session s;
    s.open(provider);
    alignas(8) uint8_t vma[0xb0]{};
    put<uint64_t>(vma, 8, realmlx5_cq_map_bytes(5));
    put<uint64_t>(vma, 0x10, AppleProvider::uar_page_number);
    put<uint64_t>(vma, 0x18, 3);
    put<uint64_t>(vma, 0x20, 0x20000);
    assert(AppleProvider::mmap(s.context, vma) == 0);
    auto *uar_map = get<IOSubMemoryDescriptor *>(vma, 0x28);
    assert(AppleProvider::alloc_pd(s.pd, s.udata) == 0);
    alignas(8) uint8_t asked[0x50]{}, record[16]{};
    memcpy(asked, s.udata, sizeof(asked));
    put<uint64_t>(asked, 0, uint64_t(uintptr_t(record)));
    put<uint64_t>(asked, 0x10, sizeof(record));
    uint32_t attr[3] = {63, 0, 0};
    // Not without ignore overrun: this side would have to read it.
    {
        const realmlx5_cq_create wanted{REALMLX5_CQ_CREATE_MAGIC, REALMLX5_CQ_WIDE};
        memcpy(record + 8, &wanted, sizeof(wanted));
        assert(AppleProvider::create_cq(s.cq, attr, asked) == -EOPNOTSUPP);
    }
    {
        const realmlx5_cq_create wanted{REALMLX5_CQ_CREATE_MAGIC, REALMLX5_CQ_WIDE | REALMLX5_CQ_IGNORE_OVERRUN};
        memcpy(record + 8, &wanted, sizeof(wanted));
    }
    // As many entries as a queue of 64-byte ones may have, in twice the buffer; no more.
    {
        uint32_t many[3] = {16384, 0, 0};
        assert(AppleProvider::create_cq(s.cq, many, asked) == -EOPNOTSUPP);
    }
    {
        uint32_t many[3] = {4095, 0, 0};
        const int made = AppleProvider::create_cq(s.cq, many, asked);
        if (made) printf("wide 4095: %d\n", made);
        assert(made == 0);
        assert(AppleProvider::destroy_cq(s.cq, nullptr) == 0);
    }
    assert(AppleProvider::create_cq(s.cq, attr, asked) == 0 && cx5::read_be32(sim.command.data()) >> 16 == 0x400);
    {
        const uint8_t *c = sim.command.data() + 16;
        assert(cx5::get_bits(c, 64, 0x63, 5) == 6 && cx5::get_bits(c, 64, 0x8, 3) == 1 &&
               cx5::get_bits(c, 64, 0x0e, 1) == 1);
        assert(get<uint32_t>(s.cq, 0x28) == 63);
    }
    // A queue pair on it, every request signalled: 64 bytes of what it
    // receives and of what its reads bring back, in the entry.
    alignas(8) uint8_t qa[0x58]{};
    put<void *>(qa, 0x10, s.cq);
    put<void *>(qa, 0x18, s.cq);
    put<uint32_t>(qa, 0x30, 31);
    put<uint32_t>(qa, 0x34, 31);
    put<uint32_t>(qa, 0x38, 1);
    put<uint32_t>(qa, 0x3c, 1);
    put<uint32_t>(qa, 0x4c, 2);
    assert(AppleProvider::create_qp(s.qp, qa, s.udata) == 0);
    {
        const uint8_t *q = sim.command.data() + 24;
        assert(cx5::read_be32(sim.command.data()) >> 16 == 0x500 && cx5::get_bits(q, 232, 0x638, 8) == 2 &&
               cx5::get_bits(q, 232, 0x630, 8) == 0x22);
    }
    assert(AppleProvider::destroy_qp(s.qp, nullptr) == 0);
    // Forbidden by the process: none.
    {
        alignas(8) uint8_t told[0x50]{}, bytes[16]{};
        memcpy(told, s.udata, sizeof(told));
        const realmlx5_qp_create made{REALMLX5_QP_CREATE_MAGIC, REALMLX5_QP_NO_SCATTER};
        memcpy(bytes + 8, &made, sizeof(made));
        put<uint64_t>(told, 0, uint64_t(uintptr_t(bytes)));
        put<uint64_t>(told, 0x10, sizeof(bytes));
        assert(AppleProvider::create_qp(s.qp, qa, told) == 0);
        const uint8_t *q = sim.command.data() + 24;
        assert(cx5::get_bits(q, 232, 0x638, 8) == 0 && cx5::get_bits(q, 232, 0x630, 8) == 0);
        assert(AppleProvider::destroy_qp(s.qp, nullptr) == 0);
    }
    assert(AppleProvider::destroy_cq(s.cq, nullptr) == 0 && AppleProvider::dealloc_pd(s.pd, nullptr) == 0);
    AppleProvider::dealloc_context(s.context);
    uar_map->release();
    assert(provider.reclaim_orphans());
    assert(provider.dispose());
    assert(hca.stop());
    puts("PASS wide completions: a queue of 128-byte entries for a process that reads it itself, and short data "
         "carried in the entries of a queue pair on it");
}
// A channel opened by an account that does not administer the computer:
// an identity without the raw-transmit capability, the RDMA objects, and
// none of the Ethernet ones or the steering capability.
static void plain_channel() {
    using P = AppleProvider;
    reset();
    Hca hca;
    AppleProvider provider;
    assert(hca.start() && provider.prepare(hca));
    hca.user_steering_allowed = true;
    uint64_t token = 0;
    uint32_t handle = 0;
    uint8_t in[272]{}, out[64]{};
    assert(provider.user_open(token, false) == P::user_ok && token && sim.user_context_cap == 0);
    cx5::write_be32(in, uint32_t(0x800) << 16);
    assert(provider.user_command(token, in, 16, out, 16, handle) == P::user_ok && handle); // a protection domain
    for (uint16_t opcode : {0x900, 0x904, 0x908, 0x912, 0x916, 0x930, 0x939}) {
        memset(in, 0, sizeof(in));
        cx5::write_be32(in, uint32_t(opcode) << 16);
        assert(provider.user_command(token, in, sizeof(in), out, 16, handle) == P::user_refused && !handle);
    }
    assert(provider.user_destroy(token, 1) == P::user_ok);
    assert(provider.user_steer(token) != P::user_ok && sim.user_context_cap == 0);
    assert(provider.user_close(token) == P::user_ok);
    // An administrator's: with the capability, as before.
    assert(provider.user_open(token) == P::user_ok && sim.user_context_cap == 1 &&
           provider.user_close(token) == P::user_ok);
    assert(provider.dispose() && hca.stop());
    puts("PASS plain channel: any account opens a command channel, without raw transmit, Ethernet objects or steering");
}
// What a process asks for after creation: a completion queue's event
// moderation, a shared receive queue's limit event, and the multicast
// groups of a datagram queue pair.
static void later_requests() {
    reset();
    Hca hca;
    hca.user_queues_requested = true;
    hca.completion_vector = 2;
    AppleProvider provider;
    assert(hca.start() && hca.async_events && hca.cq_moderation && hca.user_queues && provider.prepare(hca));
    Session s;
    s.open(provider);
    alignas(8) uint8_t vma[0xb0]{};
    put<uint64_t>(vma, 8, realmlx5_cq_map_bytes(5));
    put<uint64_t>(vma, 0x10, AppleProvider::uar_page_number);
    put<uint64_t>(vma, 0x18, 3);
    put<uint64_t>(vma, 0x20, 0x20000);
    assert(AppleProvider::mmap(s.context, vma) == 0);
    auto *uar_map = get<IOSubMemoryDescriptor *>(vma, 0x28);
    assert(AppleProvider::alloc_pd(s.pd, s.udata) == 0);
    {
        uint32_t attr[3] = {31, 0, 0};
        assert(AppleProvider::create_cq(s.cq, attr, s.udata) == 0);
    }
    const uint32_t cqn = sim.cq_dma.rbegin()->first;
    // Moderation: count and period reach the card as asked, a period of
    // more than twelve bits does not, and a device without it says so.
    assert(AppleProvider::modify_cq(s.cq, 16, 100) == 0 && sim.moderations.size() == 1 &&
           sim.moderations.back() == std::make_tuple(cqn, uint16_t(100), uint16_t(16), uint16_t(0)));
    assert(AppleProvider::modify_cq(s.cq, 0, 0) == 0 && sim.moderations.size() == 2 &&
           sim.moderations.back() == std::make_tuple(cqn, uint16_t(0), uint16_t(0), uint16_t(0)));
    assert(AppleProvider::modify_cq(s.cq, 1, 4096) == -EINVAL && sim.moderations.size() == 2);
    hca.cq_moderation = false;
    assert(AppleProvider::modify_cq(s.cq, 1, 1) == -EOPNOTSUPP);
    hca.cq_moderation = true;
    {
        alignas(8) uint8_t stranger[0xc8]{};
        put(stranger, 0, provider.device());
        assert(AppleProvider::modify_cq(stranger, 1, 1) == -EINVAL && sim.moderations.size() == 2);
    }
    // The limit: what creation names means nothing; modify asks the card,
    // the event reaches the process once and the limit is spent.
    alignas(8) uint8_t srq[0x78]{}, object[0x38]{}, init[0x30]{}, limit[0x10]{}, query[0x10]{};
    put(srq, 0, provider.device());
    put<void *>(srq, 8, s.pd);
    put<void *>(srq, 0x10, object);
    put<uint32_t>(object, 0x30, 23);
    put<uint32_t>(init, 0x10, 100);
    put<uint32_t>(init, 0x14, 1);
    put<uint32_t>(init, 0x18, 9);
    assert(AppleProvider::create_srq(srq, init, s.udata) == 0 && get<uint32_t>(init, 0x10) == 127 &&
           sim.limits.empty());
    put<void *>(srq, 0x18, reinterpret_cast<void *>(&object_handler));
    put<uint32_t>(limit, 8, 127);
    assert(AppleProvider::modify_srq(srq, limit, 2, s.udata) == -EINVAL);
    put<uint32_t>(limit, 8, 10);
    assert(AppleProvider::modify_srq(srq, limit, 1 | 2, s.udata) == -EINVAL &&
           AppleProvider::modify_srq(srq, limit, 0, s.udata) == 0 &&
           AppleProvider::modify_srq(object, limit, 2, s.udata) == -EINVAL && sim.limits.empty());
    assert(AppleProvider::modify_srq(srq, limit, 2, s.udata) == 0 && sim.limits.size() == 1 &&
           std::get<0>(sim.limits.back()) == 0x90d && std::get<2>(sim.limits.back()) == 10 &&
           std::get<3>(sim.limits.back()) == 0);
    const uint32_t pool = std::get<1>(sim.limits.back());
    assert(AppleProvider::query_srq(srq, query) == 0 && get<uint32_t>(query, 0) == 127 &&
           get<uint32_t>(query, 8) == 10);
    {
        uint8_t *entry = hca.completion_event_entries();
        memset(entry, 0, 64);
        entry[1] = 0x14;
        cx5::write_be32(entry + 56, pool);
        object_events = 0;
        assert(provider.completion_interrupt() == 1 && object_events == 1 && object_element == srq &&
               object_type == 15);
    }
    assert(AppleProvider::query_srq(srq, query) == 0 && !get<uint32_t>(query, 8));
    put<uint32_t>(limit, 8, 0);
    assert(AppleProvider::modify_srq(srq, limit, 2, s.udata) == 0 && std::get<2>(sim.limits.back()) == 0);
    // Groups: a datagram queue pair joins and leaves; what it still holds
    // when it is destroyed is given up first.
    alignas(8) uint8_t qa[0x58]{};
    put<void *>(qa, 0x10, s.cq);
    put<void *>(qa, 0x18, s.cq);
    put<uint32_t>(qa, 0x30, 31);
    put<uint32_t>(qa, 0x34, 31);
    put<uint32_t>(qa, 0x38, 1);
    put<uint32_t>(qa, 0x3c, 1);
    put<uint32_t>(qa, 0x4c, 4);
    assert(AppleProvider::create_qp(s.qp, qa, s.udata) == 0);
    const uint32_t qpn = get<uint32_t>(s.qp, 0xc0);
    std::array<uint8_t, 16> one{}, two{};
    one[0] = two[0] = 0xff;
    one[1] = two[1] = 0x0e;
    one[15] = 1;
    two[15] = 2;
    assert(AppleProvider::attach_mcast(s.qp, one.data(), 0) == 0 && sim.groups.count({qpn, one}) == 1);
    assert(AppleProvider::attach_mcast(s.qp, one.data(), 0) == -EEXIST &&
           AppleProvider::detach_mcast(s.qp, two.data(), 0) == -ENOENT);
    sim.refuse_group = true;
    assert(AppleProvider::attach_mcast(s.qp, two.data(), 0) == -EIO);
    sim.refuse_group = false;
    assert(AppleProvider::attach_mcast(s.qp, two.data(), 0) == 0 && sim.groups.size() == 2);
    assert(AppleProvider::detach_mcast(s.qp, one.data(), 0) == 0 && sim.groups.size() == 1 &&
           sim.groups.count({qpn, two}) == 1);
    assert(AppleProvider::attach_mcast(srq, one.data(), 0) == -EINVAL &&
           AppleProvider::attach_mcast(s.qp, nullptr, 0) == -EINVAL);
    assert(AppleProvider::destroy_qp(s.qp, nullptr) == 0 && sim.groups.empty());
    assert(AppleProvider::destroy_srq(srq, nullptr) == 0);
    assert(AppleProvider::destroy_cq(s.cq, nullptr) == 0 && AppleProvider::dealloc_pd(s.pd, nullptr) == 0);
    AppleProvider::dealloc_context(s.context);
    uar_map->release();
    assert(provider.reclaim_orphans());
    assert(provider.dispose());
    assert(hca.stop());
    puts("PASS later requests: event moderation, a shared queue's limit event, and a datagram queue pair's groups");
}
// An unreliable-datagram queue pair: made for a process that posts for
// itself, with the datagram service type, and moved through its states with
// what Linux gives each move.
static void datagrams() {
    reset();
    Hca hca;
    hca.user_queues_requested = true;
    AppleProvider provider;
    assert(hca.start() && hca.user_queues && provider.prepare(hca));
    Session k;
    k.open(provider);
    assert(AppleProvider::alloc_pd(k.pd, k.udata) == 0);
    {
        uint32_t attr[3] = {31, 0, 0};
        assert(AppleProvider::create_cq(k.cq, attr, k.udata) == 0);
    }
    alignas(8) uint8_t qa[0x58]{};
    put<void *>(qa, 0x10, k.cq);
    put<void *>(qa, 0x18, k.cq);
    put<uint32_t>(qa, 0x30, 31);
    put<uint32_t>(qa, 0x34, 31);
    put<uint32_t>(qa, 0x38, 1);
    put<uint32_t>(qa, 0x3c, 1);
    put<uint32_t>(qa, 0x4c, 4);
    // Not where the kernel would have to post.
    assert(AppleProvider::create_qp(k.qp, qa, k.udata) == -EOPNOTSUPP);
    assert(AppleProvider::destroy_cq(k.cq, nullptr) == 0 && AppleProvider::dealloc_pd(k.pd, nullptr) == 0);
    AppleProvider::dealloc_context(k.context);
    Session s;
    s.open(provider);
    alignas(8) uint8_t vma[0xb0]{};
    put<uint64_t>(vma, 8, realmlx5_cq_map_bytes(5));
    put<uint64_t>(vma, 0x10, AppleProvider::uar_page_number);
    put<uint64_t>(vma, 0x18, 3);
    put<uint64_t>(vma, 0x20, 0x20000);
    assert(AppleProvider::mmap(s.context, vma) == 0);
    auto *uar_map = get<IOSubMemoryDescriptor *>(vma, 0x28);
    assert(AppleProvider::alloc_pd(s.pd, s.udata) == 0);
    {
        uint32_t attr[3] = {31, 0, 0};
        assert(AppleProvider::create_cq(s.cq, attr, s.udata) == 0);
    }
    put<void *>(qa, 0x10, s.cq);
    put<void *>(qa, 0x18, s.cq);
    put<uint32_t>(qa, 0x30, 31);
    put<uint32_t>(qa, 0x34, 31);
    assert(AppleProvider::create_qp(s.qp, qa, s.udata) == 0);
    {
        const uint8_t *q = sim.command.data() + 24;
        assert(cx5::read_be32(sim.command.data()) >> 16 == 0x500 && cx5::get_bits(q, 232, 0x8, 8) == 2 &&
               cx5::get_bits(q, 232, 0x638, 8) == 0 && cx5::get_bits(q, 232, 0x630, 8) == 0);
    }
    // One entry: control, the 48-byte destination, the entry: two blocks.
    assert(realmlx5_request_blocks_ud(1, 0) == 2 && realmlx5_request_blocks_ud(2, 0) == 2 &&
           realmlx5_request_blocks_ud(1, 60) == 2 && realmlx5_request_blocks_ud(1, 61) == 3 &&
           get<uint32_t>(qa, 0x30) == 32);
    alignas(8) uint8_t attr[0xc8]{};
    const uint32_t state = 1, pkey = 16, port = 32, qkey = 64, sqpsn = 65536, access = 8;
    put<uint32_t>(attr, 0, 1);
    put<uint32_t>(attr, 0x10, 0x1ee7a330);
    put<uint32_t>(attr, 0xbc, 1);
    assert(AppleProvider::modify_qp(s.qp, attr, state | pkey | port | access, s.udata) ==
           -EINVAL); // rights mean nothing to it
    assert(AppleProvider::modify_qp(s.qp, attr, state | pkey | port | qkey, s.udata) == 0);
    {
        const uint8_t *c = sim.command.data(), *q = c + 24;
        assert(cx5::read_be32(c) >> 16 == 0x502 && cx5::read_be32(c + 12) == 0 && cx5::get_bits(q, 232, 0x8, 8) == 2 &&
               cx5::get_bits(q, 232, 0x540, 32) == 0x1ee7a330 && cx5::get_bits(q, 232, 0x40, 3) == 5 &&
               cx5::get_bits(q, 232, 0x43, 5) == 12 && cx5::get_bits(q, 232, 0xc0 + 0x128, 8) == 1 &&
               cx5::get_bits(q, 232, 0x13, 2) == 3);
    }
    assert(AppleProvider::modify_qp(s.qp, attr, state | pkey | port | qkey, s.udata) ==
           0); // again, the same: nothing to do
    put<uint32_t>(attr, 0, 2);
    assert(AppleProvider::modify_qp(s.qp, attr, state | sqpsn, s.udata) == -EINVAL);
    assert(AppleProvider::modify_qp(s.qp, attr, state, s.udata) == 0 &&
           cx5::read_be32(sim.command.data()) >> 16 == 0x503);
    put<uint32_t>(attr, 0, 3);
    put<uint32_t>(attr, 0x18, 0x123456);
    assert(AppleProvider::modify_qp(s.qp, attr, state, s.udata) == -EINVAL);
    assert(AppleProvider::modify_qp(s.qp, attr, state | sqpsn, s.udata) == 0);
    {
        const uint8_t *c = sim.command.data(), *q = c + 24;
        assert(cx5::read_be32(c) >> 16 == 0x504 && cx5::get_bits(q, 232, 0x3c8, 24) == 0x123456 &&
               cx5::get_bits(q, 232, 0x8, 8) == 2);
    }
    alignas(8) uint8_t got[0xc8]{}, init[0x58]{};
    assert(AppleProvider::query_qp(s.qp, got, 0, init) == 0 && get<uint32_t>(got, 0) == 3 &&
           get<uint32_t>(got, 0x10) == 0x1ee7a330);
    put<uint32_t>(attr, 0, 0);
    assert(AppleProvider::modify_qp(s.qp, attr, state, s.udata) == 0);
    assert(AppleProvider::destroy_qp(s.qp, nullptr) == 0);
    assert(AppleProvider::destroy_cq(s.cq, nullptr) == 0 && AppleProvider::dealloc_pd(s.pd, nullptr) == 0);
    AppleProvider::dealloc_context(s.context);
    uar_map->release();
    assert(provider.reclaim_orphans());
    assert(provider.dispose());
    assert(hca.stop());
    puts("PASS datagrams: an unreliable-datagram queue pair for a process that posts to it, its key and its three "
         "moves");
}
// An unreliable connected queue pair, as JACCL makes one: the three moves
// with exactly what it names, the service type with each, and nothing that
// belongs to acknowledgements, retries or reads.
static void unreliable_connected() {
    reset();
    sim.uc = false;
    {
        Hca hca;
        AppleProvider provider;
        assert(hca.start() && !hca.unreliable_connected && provider.prepare(hca));
        Session s;
        s.open(provider);
        assert(AppleProvider::alloc_pd(s.pd, s.udata) == 0);
        {
            uint32_t attr[3] = {63, 0, 0};
            assert(AppleProvider::create_cq(s.cq, attr, s.udata) == 0);
        }
        alignas(8) uint8_t qa[0x58]{};
        put<void *>(qa, 0x10, s.cq);
        put<void *>(qa, 0x18, s.cq);
        put<uint32_t>(qa, 0x30, 32);
        put<uint32_t>(qa, 0x34, 32);
        put<uint32_t>(qa, 0x38, 1);
        put<uint32_t>(qa, 0x3c, 1);
        put<uint32_t>(qa, 0x4c, 3);
        put<uint32_t>(qa, 0x48, 1);
        assert(AppleProvider::create_qp(s.qp, qa, s.udata) == -EOPNOTSUPP); // a device without the type
        assert(AppleProvider::destroy_cq(s.cq, nullptr) == 0 && AppleProvider::dealloc_pd(s.pd, nullptr) == 0);
        AppleProvider::dealloc_context(s.context);
        assert(provider.dispose());
        assert(hca.stop());
    }
    reset();
    Hca hca;
    AppleProvider provider;
    assert(hca.start() && hca.unreliable_connected && provider.prepare(hca));
    Session s;
    s.open(provider);
    assert(AppleProvider::alloc_pd(s.pd, s.udata) == 0);
    {
        uint32_t attr[3] = {63, 0, 0};
        assert(AppleProvider::create_cq(s.cq, attr, s.udata) == 0);
    }
    alignas(8) uint8_t qa[0x58]{};
    put<void *>(qa, 0x10, s.cq);
    put<void *>(qa, 0x18, s.cq);
    put<uint32_t>(qa, 0x30, 32);
    put<uint32_t>(qa, 0x34, 32);
    put<uint32_t>(qa, 0x38, 1);
    put<uint32_t>(qa, 0x3c, 1);
    put<uint32_t>(qa, 0x4c, 3);
    put<uint32_t>(qa, 0x48, 1);
    assert(AppleProvider::create_qp(s.qp, qa, s.udata) == 0);
    {
        const uint8_t *c = sim.command.data();
        assert(cx5::read_be32(c) >> 16 == 0x500 && cx5::get_bits(c + 24, 232, 0x8, 8) == 1);
    }
    constexpr uint32_t state = 1, access = 8, pkey = 16, port = 32, av = 128, mtu = 256, rqpsn = 4096, sqpsn = 65536,
                       destqpn = 1048576;
    constexpr uint32_t timeout = 512, retry = 1024, rnr = 2048, rdatomic = 8192, minrnr = 32768, destatomic = 131072;
    alignas(8) uint8_t attr[0xc8]{}, gid[0x30]{};
    // Asked for local write, remote read and remote write: it keeps remote write.
    put<uint32_t>(attr, 0, 1);
    put<uint32_t>(attr, 0x20, 7);
    put<uint32_t>(attr, 0xbc, 1);
    assert(AppleProvider::modify_qp(s.qp, attr, state | pkey | port | access, s.udata) == 0);
    {
        const uint8_t *c = sim.command.data(), *q = c + 24;
        assert(cx5::read_be32(c) >> 16 == 0x502 && cx5::get_bits(q, 232, 0x8, 8) == 1 &&
               cx5::get_bits(q, 232, 0x490, 2) == 1 && cx5::get_bits(q, 232, 0x492, 1) == 0);
    }
    {
        const auto sent = sim.command; // the same again: nothing to do
        assert(AppleProvider::modify_qp(s.qp, attr, state | pkey | port | access, s.udata) == 0 && sim.command == sent);
    }
    put<uint32_t>(attr, 0, 2);
    put<uint32_t>(attr, 8, 3);
    put<uint32_t>(attr, 0x14, 7);
    put<uint32_t>(attr, 0x1c, 17);
    memcpy(gid + 0x10, hca.gid, 16);
    put<uint32_t>(gid, 0x20, 2);
    put<uint32_t>(gid, 0x28, 1);
    put<void *>(attr, 0x40, gid);
    attr[0x48] = 0xfe;
    attr[0x49] = 0x80;
    attr[0x5d] = 1;
    put<uint32_t>(attr, 0x64, 1);
    attr[0x68] = 1;
    put<uint32_t>(attr, 0x6c, 2);
    attr[0x70] = 2;
    attr[0xb8] = 0xff; // not named, so not looked at
    // What a reliable one names does not belong here.
    assert(AppleProvider::modify_qp(s.qp, attr, state | av | mtu | destqpn | rqpsn | destatomic | minrnr, s.udata) ==
           -EOPNOTSUPP);
    assert(AppleProvider::modify_qp(s.qp, attr, state | av | mtu | destqpn | rqpsn, s.udata) == 0);
    {
        const uint8_t *c = sim.command.data(), *q = c + 24;
        assert(cx5::read_be32(c) >> 16 == 0x503 && cx5::read_be32(c + 12) == 0 && cx5::get_bits(q, 232, 0x8, 8) == 1 &&
               cx5::get_bits(q, 232, 0x40, 3) == 3 && cx5::get_bits(q, 232, 0xa8, 24) == 17 &&
               cx5::get_bits(q, 232, 0x4a8, 24) == 7 && cx5::get_bits(q, 232, 0x4a3, 5) == 0 &&
               cx5::get_bits(q, 232, 0x488, 3) == 0 && cx5::get_bits(q, 232, 0x380, 4) == 0 &&
               cx5::get_bits(q + 24, 44, 0x58, 8) == 1);
    }
    put<uint32_t>(attr, 0, 3);
    put<uint32_t>(attr, 0x18, 7);
    attr[0xc0] = 0xff;
    attr[0xc1] = 0xff;
    attr[0xc2] = 0xff;
    attr[0xb6] = 0xff;
    assert(AppleProvider::modify_qp(s.qp, attr, state | timeout | retry | rnr | sqpsn | rdatomic, s.udata) ==
           -EOPNOTSUPP);
    assert(AppleProvider::modify_qp(s.qp, attr, state | sqpsn, s.udata) == 0);
    {
        const uint8_t *c = sim.command.data(), *q = c + 24;
        assert(cx5::read_be32(c) >> 16 == 0x504 && cx5::get_bits(q, 232, 0x8, 8) == 1 &&
               cx5::get_bits(q, 232, 0x3c8, 24) == 7 && cx5::get_bits(q, 232, 0x38d, 3) == 0 &&
               cx5::get_bits(q, 232, 0x390, 3) == 0 && cx5::get_bits(q, 232, 0x388, 3) == 0 &&
               cx5::get_bits(q, 232, 0xc0 + 0x40, 5) == 0);
    }
    alignas(8) uint8_t got[0xc8]{}, init[0x58]{};
    assert(AppleProvider::query_qp(s.qp, got, 0, init) == 0 && get<uint32_t>(got, 0) == 3 &&
           get<uint32_t>(got, 0x20) == 2 && get<uint32_t>(got, 0x1c) == 17);
    put<uint32_t>(attr, 0, 0);
    assert(AppleProvider::modify_qp(s.qp, attr, state, s.udata) == 0);
    assert(AppleProvider::destroy_qp(s.qp, nullptr) == 0);
    assert(AppleProvider::destroy_cq(s.cq, nullptr) == 0 && AppleProvider::dealloc_pd(s.pd, nullptr) == 0);
    AppleProvider::dealloc_context(s.context);
    assert(provider.dispose());
    assert(hca.stop());
    puts("PASS unreliable connected: the type where the device has it, its three moves with what they name, and the "
         "write right alone");
}
static void dc_provider() {
    reset();
    Hca hca;
    hca.user_queues_requested = true;
    AppleProvider provider;
    assert(hca.start() && hca.user_queues && provider.prepare(hca));
    Session s;
    s.open(provider);
    alignas(8) uint8_t vma[0xb0]{};
    put<uint64_t>(vma, 8, realmlx5_cq_map_bytes(5));
    put<uint64_t>(vma, 0x10, AppleProvider::uar_page_number);
    put<uint64_t>(vma, 0x18, 3);
    put<uint64_t>(vma, 0x20, 0x20000);
    assert(AppleProvider::mmap(s.context, vma) == 0);
    auto *uar_map = get<IOSubMemoryDescriptor *>(vma, 0x28);
    assert(AppleProvider::alloc_pd(s.pd, s.udata) == 0);
    uint32_t cq_attr[3] = {63, 0, 0};
    assert(AppleProvider::create_cq(s.cq, cq_attr, s.udata) == 0);
    assert(sim.cq_ignore_overrun.back() == 0);
    {
        // A completion queue asked to ignore overrun: the device is told,
        // and no queue pair the kernel posts for may complete on it.
        Session o;
        o.open(provider);
        alignas(8) uint8_t asked[0x50]{}, record[16]{};
        memcpy(asked, o.udata, sizeof(asked));
        const realmlx5_cq_create wanted{REALMLX5_CQ_CREATE_MAGIC, REALMLX5_CQ_IGNORE_OVERRUN};
        memcpy(record + 8, &wanted, sizeof(wanted));
        put<uint64_t>(asked, 0, uint64_t(uintptr_t(record)));
        put<uint64_t>(asked, 0x10, sizeof(record));
        uint32_t small[3] = {31, 0, 0};
        assert(AppleProvider::create_cq(o.cq, small, asked) == 0 && sim.cq_ignore_overrun.back() == 1);
        assert(AppleProvider::destroy_cq(o.cq, nullptr) == 0);
        AppleProvider::dealloc_context(o.context);
    }
    alignas(8) uint8_t srq[0x78]{}, object[0x38]{}, init[0x30]{};
    put(srq, 0, provider.device());
    put<void *>(srq, 8, s.pd);
    put<void *>(srq, 0x10, object);
    put<uint32_t>(object, 0x30, 23);
    put<uint32_t>(init, 0x10, 15);
    put<uint32_t>(init, 0x14, 1);
    assert(AppleProvider::create_srq(srq, init, s.udata) == 0);
    const unsigned idle = sim.buffers;
    const size_t objects = sim.objects.size();
    // The driver's part of a request: the record, somewhere in the bytes the
    // process sent, and room for an answer.
    alignas(8) uint8_t with[0x50]{}, sent[40]{}, answer[32]{};
    memcpy(with, s.udata, sizeof(with));
    put<uint64_t>(with, 0, uint64_t(uintptr_t(sent)));
    put<uint64_t>(with, 0x10, sizeof(sent));
    put<uint64_t>(with, 8, uint64_t(uintptr_t(answer)));
    put<uint64_t>(with, 0x18, sizeof(answer));
    auto say = [&](uint32_t kind, uint64_t key) {
        const realmlx5_dc_create record{REALMLX5_DC_CREATE_MAGIC, kind, key};
        memset(sent, 0, sizeof(sent));
        memcpy(sent + 12, &record, sizeof(record));
    };
    // A target: a CQ and a basic shared queue; nothing in firmware yet.
    alignas(8) uint8_t target[0x120]{}, ta[0x58]{};
    put(target, 0, provider.device());
    put<void *>(target, 8, s.pd);
    put<void *>(ta, 0x10, s.cq);
    put<void *>(ta, 0x18, s.cq);
    put<void *>(ta, 0x20, srq);
    put<uint32_t>(ta, 0x4c, 0xff);
    assert(AppleProvider::create_qp(target, ta, s.udata) == -EINVAL); // The driver's type, and no word which.
    say(3, 0);
    assert(AppleProvider::create_qp(target, ta, with) == -EINVAL);
    say(REALMLX5_DC_TARGET, 0x1122334455667788ull);
    put<void *>(ta, 0x20, nullptr);
    assert(AppleProvider::create_qp(target, ta, with) == -EINVAL); // No queue to receive from.
    put<void *>(ta, 0x20, srq);
    assert(AppleProvider::create_qp(target, ta, with) == 0);
    assert(sim.objects.size() == objects && get<uint32_t>(target, 0xc0) == 0);
    // What it will receive on stays while it exists.
    assert(AppleProvider::destroy_srq(srq, s.udata) == -EBUSY && AppleProvider::destroy_cq(s.cq, s.udata) == -EBUSY);
    alignas(8) uint8_t attr[0xc8]{}, gid[0x30]{}, queried[0xc8]{}, made[0x58]{};
    put<uint32_t>(attr, 0, 2);
    assert(AppleProvider::modify_qp(target, attr, 1 | 32768 | 128 | 256, with) ==
           -EINVAL); // Not before the first move.
    put<uint32_t>(attr, 0, 1);
    put<uint32_t>(attr, 0x20, 6);
    put<uint32_t>(attr, 0xbc, 1);
    assert(AppleProvider::modify_qp(target, attr, 1 | 16 | 32, with) == -EINVAL); // A target is given its rights.
    assert(AppleProvider::modify_qp(target, attr, 1 | 8 | 16 | 32, with) == 0 && sim.objects.size() == objects);
    assert(AppleProvider::query_qp(target, queried, 0, made) == 0 && get<uint32_t>(queried, 0) == 1 &&
           get<uint32_t>(queried, 0x1c) == 0);
    put<uint32_t>(attr, 0, 2);
    put<uint32_t>(attr, 8, 3);
    memcpy(gid + 0x10, hca.gid, 16);
    put<uint32_t>(gid, 0x20, 2);
    put<uint32_t>(gid, 0x28, 1);
    put<void *>(attr, 0x40, gid);
    attr[0x5d] = 64;
    put<uint32_t>(attr, 0x64, 1);
    attr[0x68] = 1;
    put<uint32_t>(attr, 0x6c, 2);
    attr[0xb8] = 9;
    attr[0x5e] = 0x20;
    put<uint32_t>(attr, 0x58, 0x12345);
    assert(AppleProvider::modify_qp(target, attr, 1 | 128 | 256, with) == -EINVAL);
    assert(AppleProvider::modify_qp(target, attr, 1 | 32768 | 128 | 256, with) == 0);
    const uint32_t dctn = get<uint32_t>(target, 0xc0);
    const uint8_t *c = sim.command.data();
    realmlx5_dc_ready ready{};
    memcpy(&ready, answer, sizeof(ready));
    assert(dctn && sim.objects.size() == objects + 1 && ready.magic == REALMLX5_DC_READY_MAGIC && ready.number == dctn);
    assert((cx5::read_be32(c) >> 16) == 0x710 && cx5::get_bits(c + 16, 64, 0x100, 64) == 0x1122334455667788ull &&
           cx5::get_bits(c + 16, 64, 0x48, 24) && cx5::get_bits(c + 16, 64, 0xa8, 24) &&
           cx5::get_bits(c + 16, 64, 0xc8, 24) && cx5::get_bits(c + 16, 64, 0x6c, 1) == 1 &&
           cx5::get_bits(c + 16, 64, 0x6d, 1) == 1 && cx5::get_bits(c + 16, 64, 0x93, 5) == 9 &&
           cx5::get_bits(c + 16, 64, 0x145, 3) == 3 && cx5::get_bits(c + 16, 64, 0x148, 8) == 1 &&
           cx5::get_bits(c + 16, 64, 0x178, 8) == 64 && cx5::get_bits(c + 16, 64, 0xe0, 8) == 0x20 &&
           cx5::get_bits(c + 16, 64, 0xec, 20) == 0x12345 && cx5::get_bits(c + 16, 64, 0x28, 24) == 0xffffff);
    assert(AppleProvider::query_qp(target, queried, 0, made) == 0 && get<uint32_t>(queried, 0) == 2 &&
           get<uint32_t>(queried, 0x1c) == dctn);
    assert(AppleProvider::modify_qp(target, attr, 1 | 32768 | 128 | 256, with) == -EINVAL); // Once.
    // An initiator: a send queue, the service type, the placeholders.
    alignas(8) uint8_t ini[0x120]{}, ia[0x58]{};
    put(ini, 0, provider.device());
    put<void *>(ini, 8, s.pd);
    put<void *>(ia, 0x10, s.cq);
    put<uint32_t>(ia, 0x30, 15);
    put<uint32_t>(ia, 0x38, 2);
    put<uint32_t>(ia, 0x4c, 0xff);
    say(REALMLX5_DC_INITIATOR, 0);
    assert(AppleProvider::create_qp(ini, ia, with) == 0 && get<uint32_t>(ia, 0x30) >= 15 &&
           get<uint32_t>(ia, 0x34) == 0);
    c = sim.command.data();
    assert((cx5::read_be32(c) >> 16) == 0x500 && cx5::get_bits(c + 24, 232, 0x8, 8) == 5 &&
           cx5::get_bits(c + 24, 232, 0x50, 1) == 0 && cx5::get_bits(c + 24, 232, 0x565, 3) == 1 &&
           cx5::get_bits(c + 24, 232, 0x568, 24) && cx5::get_bits(c + 24, 232, 0x4c8, 24) &&
           cx5::get_bits(c + 24, 232, 0x3e8, 24) == cx5::get_bits(c + 24, 232, 0x4e8, 24));
    // Every request has room for its destination.
    assert(realmlx5_request_blocks_dc(2, 0) == 5 && realmlx5_request_blocks_dc(1, 0) == 4 &&
           realmlx5_request_blocks(2, 0) == 4);
    memset(attr, 0, sizeof(attr));
    put<uint32_t>(attr, 0, 1);
    put<uint32_t>(attr, 0xbc, 1);
    assert(AppleProvider::modify_qp(ini, attr, 1 | 8 | 16 | 32, with) == -EINVAL); // An initiator is given none.
    assert(AppleProvider::modify_qp(ini, attr, 1 | 16 | 32, with) == 0 &&
           cx5::get_bits(sim.command.data() + 24, 232, 0x8, 8) == 5);
    put<uint32_t>(attr, 0, 2);
    put<uint32_t>(attr, 8, 3);
    assert(AppleProvider::modify_qp(ini, attr, 1 | 256 | 1048576, with) == -EOPNOTSUPP); // It has no peer.
    put<void *>(attr, 0x40, gid);
    attr[0x5d] = 64;
    put<uint32_t>(attr, 0x64, 1);
    attr[0x68] = 1;
    put<uint32_t>(attr, 0x6c, 2);
    assert(AppleProvider::modify_qp(ini, attr, 1 | 256 | 128, with) == 0 &&
           cx5::get_bits(sim.command.data() + 24, 232, 0x8, 8) == 5 &&
           cx5::get_bits(sim.command.data() + 24, 232, 0xa8, 24) == 0);
    // Nothing optional, no responder values, no UDP source port; the path's size and its source stay.
    assert(cx5::read_be32(sim.command.data() + 12) == 0 && cx5::get_bits(sim.command.data() + 24, 232, 0x4a3, 5) == 0 &&
           cx5::get_bits(sim.command.data() + 48, 44, 0x110, 16) == 0 &&
           cx5::get_bits(sim.command.data() + 24, 232, 0x40, 3) == 3 &&
           cx5::get_bits(sim.command.data() + 48, 44, 0x58, 8) == 64);
    put<uint32_t>(attr, 0, 3);
    put<uint32_t>(attr, 0x18, 0x654321);
    attr[0xb6] = 1;
    attr[0xc0] = 13;
    attr[0xc1] = 5;
    attr[0xc2] = 6;
    assert(AppleProvider::modify_qp(ini, attr, 1 | 512 | 65536, with) == -EOPNOTSUPP);
    assert(AppleProvider::modify_qp(ini, attr, 1 | 512 | 1024 | 2048 | 65536 | 8192, with) == 0);
    // An address handle: the hardware address the core resolved, answered.
    alignas(8) uint8_t ah[0x28]{}, route[0x40]{}, creation[0x18]{};
    put(ah, 0, provider.device());
    put<void *>(creation, 0, route);
    route[0x28] = 1;
    put<uint32_t>(route, 0x2c, 2);
    memset(answer, 0, sizeof(answer));
    assert(AppleProvider::create_ah(ah, creation, with) == -EHOSTUNREACH); // Not resolved.
    const uint8_t mac[6] = {2, 0x11, 0x22, 0x33, 0x44, 0x55};
    memcpy(route + 0x30, mac, 6);
    assert(AppleProvider::create_ah(ah, creation, nullptr) == -EINVAL &&
           AppleProvider::create_ah(ah, creation, with) == 0);
    realmlx5_ah_reply reply{};
    memcpy(&reply, answer, sizeof(reply));
    assert(reply.magic == REALMLX5_AH_MAGIC && !memcmp(reply.mac, mac, 6) && AppleProvider::destroy_ah(ah, 0) == 0);
    // A group's address has a group's hardware address, and nothing else has.
    {
        const uint8_t many[6] = {0x33, 0x33, 0, 0, 0, 1};
        memcpy(route + 0x30, many, 6);
        assert(AppleProvider::create_ah(ah, creation, with) == -EHOSTUNREACH);
        route[8] = 0xff;
        route[9] = 0x0e;
        route[23] = 1;
        assert(AppleProvider::create_ah(ah, creation, with) == 0);
        memcpy(&reply, answer, sizeof(reply));
        assert(!memcmp(reply.mac, many, 6));
        memcpy(route + 0x30, mac, 6);
        assert(AppleProvider::create_ah(ah, creation, with) == -EHOSTUNREACH);
        memset(route + 8, 0, 16);
        route[18] = route[19] = 0xff;
        route[20] = 239;
        route[23] = 7; // ::ffff:239.0.0.7
        assert(AppleProvider::create_ah(ah, creation, with) == -EHOSTUNREACH);
        const uint8_t four[6] = {1, 0, 0x5e, 0, 0, 7};
        memcpy(route + 0x30, four, 6);
        assert(AppleProvider::create_ah(ah, creation, with) == 0);
        memset(route + 8, 0, 16);
        memcpy(route + 0x30, mac, 6);
        assert(AppleProvider::create_ah(ah, creation, with) == 0);
    }
    // A receive by the target is the shared queue's entry, as for any queue pair on one.
    auto *base = sim.maps.at(sim.cq_dma.begin()->second);
    auto *entry = base;
    memset(entry, 0, 64);
    cx5::write_be32(entry + 56, dctn);
    cx5::write_be32(entry + 44, 100);
    entry[61] = 3;
    entry[63] = uint8_t(2u << 4);
    AppleWC wc{};
    assert(AppleProvider::poll_cq(s.cq, 1, &wc) == 1 && wc.qp == target && wc.status == 0 && wc.bytes == 100);
    // Destroyed: drained first, then destroyed when firmware says so.
    assert(AppleProvider::destroy_qp(target, s.udata) == 0 && sim.drained.empty() && !hca.transport.quarantined);
    assert(sim.destroy_log.back().op == 0x711 && sim.destroy_log.back().id == dctn);
    assert(AppleProvider::destroy_qp(ini, s.udata) == 0);
    // A shared receive queue as a list, where its owner's request says so.
    {
        const bool had = hca.cyclic_receive_pool;
        hca.cyclic_receive_pool = true;
        alignas(8) uint8_t other[0x78]{}, handle[0x38]{};
        put(other, 0, provider.device());
        put<void *>(other, 8, s.pd);
        put<void *>(other, 0x10, handle);
        put<uint32_t>(handle, 0x30, 29);
        const realmlx5_srq_create ask{REALMLX5_SRQ_CREATE_MAGIC, REALMLX5_SRQ_FORM_LIST};
        memset(sent, 0, sizeof(sent));
        assert(AppleProvider::create_srq(other, init, with) == 0 &&
               cx5::get_bits(sim.command.data(), sim.command.size(), 0x280, 4) == 1);
        assert(AppleProvider::destroy_srq(other, s.udata) == 0);
        memcpy(sent + 8, &ask, sizeof(ask));
        assert(AppleProvider::create_srq(other, init, with) == 0 &&
               cx5::get_bits(sim.command.data(), sim.command.size(), 0x280, 4) == 0);
        assert(AppleProvider::destroy_srq(other, s.udata) == 0);
        hca.cyclic_receive_pool = had;
    }
    // A target that never became ready has nothing to drain.
    say(REALMLX5_DC_TARGET, 5);
    assert(AppleProvider::create_qp(target, ta, with) == 0 && AppleProvider::destroy_qp(target, s.udata) == 0);
    assert(sim.buffers == idle && sim.objects.size() == objects);
    assert(AppleProvider::destroy_srq(srq, s.udata) == 0 && AppleProvider::destroy_cq(s.cq, s.udata) == 0 &&
           AppleProvider::dealloc_pd(s.pd, s.udata) == 0);
    AppleProvider::dealloc_context(s.context);
    uar_map->release();
    Session last;
    last.open(provider);
    AppleProvider::dealloc_context(last.context);
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS DC provider: a target made at ready-to-receive with its key, its number answered, drained before "
         "destroyed; an initiator with no peer; an address handle's hardware address");
}
static void xrc_provider() {
    reset();
    Hca hca;
    hca.user_queues_requested = true;
    AppleProvider provider;
    assert(hca.start() && hca.user_queues && provider.prepare(hca));
    Session s;
    s.open(provider);
    alignas(8) uint8_t vma[0xb0]{};
    put<uint64_t>(vma, 8, realmlx5_cq_map_bytes(5));
    put<uint64_t>(vma, 0x10, AppleProvider::uar_page_number);
    put<uint64_t>(vma, 0x18, 3);
    put<uint64_t>(vma, 0x20, 0x20000);
    assert(AppleProvider::mmap(s.context, vma) == 0);
    auto *uar_map = get<IOSubMemoryDescriptor *>(vma, 0x28);
    assert(AppleProvider::alloc_pd(s.pd, s.udata) == 0);
    uint32_t cq_attr[3] = {31, 0, 0};
    assert(AppleProvider::create_cq(s.cq, cq_attr, s.udata) == 0);
    const unsigned idle = sim.buffers;
    const size_t objects = sim.objects.size();
    alignas(8) uint8_t xrcd[0x50]{};
    put(xrcd, 0, provider.device());
    assert(AppleProvider::alloc_xrcd(xrcd, s.udata) == 0 && AppleProvider::alloc_xrcd(xrcd, s.udata) == -EINVAL);
    assert(sim.objects.size() == objects + 1);
    // The receive queue: its type needs a CQ and a domain.
    alignas(8) uint8_t srq[0x78]{}, object[0x38]{}, init[0x30]{};
    put(srq, 0, provider.device());
    put<void *>(srq, 8, s.pd);
    put<void *>(srq, 0x10, object);
    put<uint32_t>(object, 0x30, 23);
    auto ask = [&](uint32_t type, void *cq, void *domain) {
        memset(init, 0, sizeof(init));
        put<uint32_t>(init, 0x10, 15);
        put<uint32_t>(init, 0x14, 1);
        put<uint32_t>(init, 0x1c, type);
        put<void *>(init, 0x20, cq);
        put<void *>(init, 0x28, domain);
    };
    ask(1, nullptr, xrcd);
    assert(AppleProvider::create_srq(srq, init, s.udata) == -EINVAL);
    ask(1, s.cq, nullptr);
    assert(AppleProvider::create_srq(srq, init, s.udata) == -EINVAL);
    ask(1, s.cq, xrcd);
    assert(AppleProvider::create_srq(srq, init, s.udata) == 0);
    const uint32_t queue = get<uint32_t>(srq, 0x40), granted = get<uint32_t>(init, 0x10);
    const uint8_t *c = sim.command.data();
    assert(queue && granted >= 15 && (cx5::read_be32(c) >> 16) == 0x705);
    const uint32_t domain = uint32_t(cx5::get_bits(c + 16, 64, 0x28, 24)),
                   cqn = uint32_t(cx5::get_bits(c + 16, 64, 0x48, 24));
    assert(domain && cqn && (1u << cx5::get_bits(c + 16, 64, 0x4, 4)) - 1 == granted &&
           cx5::get_bits(c + 16, 64, 0x25, 3) == 1 && cx5::get_bits(c + 16, 64, 0x88, 24) == 0xffffff &&
           cx5::get_bits(c + 16, 64, 0xc8, 24) && cx5::get_bits(c + 16, 64, 0x140, 64));
    assert(AppleProvider::dealloc_xrcd(xrcd, s.udata) == -EBUSY); // The queue holds its domain.
    // An ordinary queue pair cannot take its receives from it.
    alignas(8) uint8_t plain[0x120]{}, pa[0x58]{};
    put(plain, 0, provider.device());
    put<void *>(plain, 8, s.pd);
    put<void *>(pa, 0x10, s.cq);
    put<void *>(pa, 0x18, s.cq);
    put<void *>(pa, 0x20, srq);
    put<uint32_t>(pa, 0x30, 15);
    put<uint32_t>(pa, 0x38, 1);
    put<uint32_t>(pa, 0x4c, 2);
    assert(AppleProvider::create_qp(plain, pa, s.udata) == -EINVAL);
    // A target: the domain and nothing else. No send queue, receives from a
    // queue, the service type, the driver's own protection domain and CQ.
    alignas(8) uint8_t target[0x120]{}, ta[0x58]{};
    put(target, 0, provider.device());
    put<uint32_t>(ta, 0x4c, 10);
    assert(AppleProvider::create_qp(target, ta, nullptr) == -EINVAL); // No domain.
    put<void *>(ta, 0x28, xrcd);
    assert(AppleProvider::create_qp(target, ta, nullptr) == 0); // And no user data: the core has none.
    const uint32_t tqpn = get<uint32_t>(target, 0xc0);
    c = sim.command.data();
    assert(tqpn && (cx5::read_be32(c) >> 16) == 0x500 && cx5::get_bits(c + 24, 232, 0x8, 8) == 3 &&
           cx5::get_bits(c + 24, 232, 0x50, 1) == 1 && cx5::get_bits(c + 24, 232, 0x565, 3) == 1 &&
           cx5::get_bits(c + 24, 232, 0x4c8, 24) == domain && cx5::get_bits(c + 24, 232, 0x3e8, 24) != cqn &&
           cx5::get_bits(c + 24, 232, 0x3e8, 24) == cx5::get_bits(c + 24, 232, 0x4e8, 24) &&
           cx5::get_bits(c + 24, 232, 0x568, 24) != queue && cx5::get_bits(c + 24, 232, 0x568, 24) &&
           cx5::get_bits(c + 24, 232, 0x28, 24));
    // An initiator: a send CQ and no receive side; its domain is the driver's.
    alignas(8) uint8_t ini[0x120]{}, ia[0x58]{};
    put(ini, 0, provider.device());
    put<void *>(ini, 8, s.pd);
    put<void *>(ia, 0x10, s.cq);
    put<uint32_t>(ia, 0x30, 15);
    put<uint32_t>(ia, 0x38, 2);
    put<uint32_t>(ia, 0x4c, 9);
    assert(AppleProvider::create_qp(ini, ia, s.udata) == 0 && get<uint32_t>(ia, 0x30) >= 15 &&
           get<uint32_t>(ia, 0x34) == 0);
    c = sim.command.data();
    assert((cx5::read_be32(c) >> 16) == 0x500 && cx5::get_bits(c + 24, 232, 0x8, 8) == 3 &&
           cx5::get_bits(c + 24, 232, 0x50, 1) == 0 && cx5::get_bits(c + 24, 232, 0x3e8, 24) == cqn &&
           cx5::get_bits(c + 24, 232, 0x4e8, 24) != cqn && cx5::get_bits(c + 24, 232, 0x4c8, 24) != domain &&
           cx5::get_bits(c + 24, 232, 0x4c8, 24) && cx5::get_bits(c + 24, 232, 0x565, 3) == 1);
    // Each request has room for the segment that names the remote queue.
    assert(realmlx5_request_blocks_xrc(2, 0) == 4 && realmlx5_request_blocks_xrc(13, 0) == 7 &&
           realmlx5_request_blocks(2, 0) == 4 && realmlx5_request_blocks(5, 0) == 5);
    // The states. A target takes the responder's values and no retries; an
    // initiator the other way round. Every transition names the service type.
    alignas(8) uint8_t attr[0xc8]{}, gid[0x30]{};
    put<uint32_t>(attr, 0, 1);
    put<uint32_t>(attr, 0x20, 6);
    put<uint32_t>(attr, 0xbc, 1);
    assert(AppleProvider::modify_qp(ini, attr, 1 | 8 | 16 | 32, nullptr) ==
           -EINVAL); // An owned queue pair needs its owner.
    assert(AppleProvider::modify_qp(target, attr, 1 | 8 | 16 | 32, nullptr) == 0);
    assert(cx5::get_bits(sim.command.data() + 24, 232, 0x8, 8) == 3 &&
           cx5::get_bits(sim.command.data() + 24, 232, 0x3e8, 24) == 0);
    assert(AppleProvider::modify_qp(ini, attr, 1 | 8 | 16 | 32, s.udata) == 0);
    assert(cx5::get_bits(sim.command.data() + 24, 232, 0x8, 8) == 3 &&
           cx5::get_bits(sim.command.data() + 24, 232, 0x3e8, 24) == cqn &&
           cx5::get_bits(sim.command.data() + 24, 232, 0x4e8, 24) == 0);
    put<uint32_t>(attr, 0, 2);
    put<uint32_t>(attr, 8, 3);
    put<uint32_t>(attr, 0x14, 0x123456);
    put<uint32_t>(attr, 0x1c, 17);
    memcpy(gid + 0x10, hca.gid, 16);
    put<uint32_t>(gid, 0x20, 2);
    put<uint32_t>(gid, 0x28, 1);
    put<void *>(attr, 0x40, gid);
    attr[0x48] = 0xfe;
    attr[0x49] = 0x80;
    attr[0x5d] = 64;
    put<uint32_t>(attr, 0x64, 1);
    attr[0x68] = 1;
    put<uint32_t>(attr, 0x6c, 2);
    attr[0x70] = 2;
    attr[0xb7] = 1;
    attr[0xb8] = 9;
    assert(AppleProvider::modify_qp(target, attr, 1 | 128 | 256 | 1048576 | 4096, s.udata) == -EOPNOTSUPP);
    assert(AppleProvider::modify_qp(target, attr, 1 | 128 | 256 | 1048576 | 4096 | 131072 | 32768, s.udata) == 0);
    assert(AppleProvider::modify_qp(ini, attr, 1 | 128 | 256 | 1048576 | 4096 | 131072 | 32768, s.udata) ==
           -EOPNOTSUPP);
    assert(AppleProvider::modify_qp(ini, attr, 1 | 128 | 256 | 1048576 | 4096, s.udata) == 0);
    put<uint32_t>(attr, 0, 3);
    put<uint32_t>(attr, 0x18, 0x654321);
    attr[0xb6] = 1;
    attr[0xb8] = 0;
    attr[0xc0] = 13;
    attr[0xc1] = 5;
    attr[0xc2] = 6;
    assert(AppleProvider::modify_qp(target, attr, 1 | 512 | 1024 | 2048 | 65536 | 8192, s.udata) == -EOPNOTSUPP);
    assert(AppleProvider::modify_qp(target, attr, 1 | 512 | 65536, s.udata) == 0);
    assert(AppleProvider::modify_qp(ini, attr, 1 | 512 | 65536, s.udata) == -EOPNOTSUPP);
    assert(AppleProvider::modify_qp(ini, attr, 1 | 512 | 1024 | 2048 | 65536 | 8192, s.udata) == 0);
    // A receive that arrived by the target is reported on the receive
    // queue's CQ: the entry's index, with the queue's number above it.
    auto *base = sim.maps.at(sim.cq_dma.begin()->second);
    auto arrive = [&](uint32_t consumer, uint32_t qpn, uint32_t number, uint16_t counter) {
        auto *entry = base + (consumer & 31) * 64;
        memset(entry, 0, 64);
        cx5::write_be32(entry + 56, qpn);
        cx5::write_be32(entry + 44, 100);
        cx5::write_be32(entry + 32, number);
        entry[60] = uint8_t(counter >> 8);
        entry[61] = uint8_t(counter);
        entry[63] = uint8_t((2u << 4) | ((consumer >> 5) & 1));
    };
    AppleWC wc{};
    arrive(0, tqpn, queue, 3);
    assert(AppleProvider::poll_cq(s.cq, 1, &wc) == 1 && wc.id == ((uint64_t(queue) << 32) | 3) && wc.qp == target &&
           wc.status == 0 && wc.opcode == 128 && wc.bytes == 100);
    // What nobody read goes with the target, and with the queue.
    arrive(1, tqpn, queue, 4);
    assert(AppleProvider::destroy_qp(target, s.udata) == 0 && AppleProvider::poll_cq(s.cq, 1, &wc) == 0 &&
           !hca.transport.quarantined);
    put<void *>(ta, 0x28, xrcd);
    put<uint32_t>(ta, 0x4c, 10);
    assert(AppleProvider::create_qp(target, ta, nullptr) == 0);
    arrive(1, get<uint32_t>(target, 0xc0), queue, 5);
    assert(AppleProvider::destroy_srq(srq, s.udata) == 0 && AppleProvider::poll_cq(s.cq, 1, &wc) == 0 &&
           !hca.transport.quarantined);
    assert(AppleProvider::dealloc_xrcd(xrcd, s.udata) == -EBUSY); // The target holds its domain.
    assert(AppleProvider::destroy_qp(target, s.udata) == 0 && AppleProvider::destroy_qp(ini, s.udata) == 0);
    assert(AppleProvider::dealloc_xrcd(xrcd, s.udata) == 0 && AppleProvider::dealloc_xrcd(xrcd, s.udata) == -EINVAL);
    // The driver's own placeholders went with the last XRC queue pair.
    assert(sim.buffers == idle && sim.objects.size() == objects);
    assert(AppleProvider::destroy_cq(s.cq, s.udata) == 0 && AppleProvider::dealloc_pd(s.pd, s.udata) == 0);
    AppleProvider::dealloc_context(s.context);
    uar_map->release();
    // The register page outlived its context through the mapping; the next context's end collects it.
    Session last;
    last.open(provider);
    AppleProvider::dealloc_context(last.context);
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS XRC provider: domain, receive queue, target and initiator as the firmware is asked for them, states, a "
         "target's receive on the queue's CQ, clean-up");
}
static void user_blueflame_mappings() {
    // The write-combined UAR page: refused without the personality grant;
    // with it, the descriptor forwards the write-combined cache attribute
    // (only for that page) and the QP's capability block publishes a bank.
    reset();
    Hca hca;
    hca.user_queues_requested = true;
    AppleProvider provider;
    assert(hca.start() && hca.user_queues && hca.blueflame_enabled && !hca.user_blueflame && provider.prepare(hca));
    Session s;
    s.open(provider);
    alignas(8) uint8_t vma[0xb0]{};
    auto map = [&](Session &who, uint64_t page, uint64_t prot) {
        memset(vma, 0, sizeof(vma));
        put<uint64_t>(vma, 8, map_size(page));
        put<uint64_t>(vma, 0x10, page);
        put<uint64_t>(vma, 0x18, prot);
        put<uint64_t>(vma, 0x20, 0x20000);
        return AppleProvider::mmap(who.context, vma);
    };
    assert(map(s, AppleProvider::uar_wc_page_number, 3) == -EOPNOTSUPP && !get<void *>(vma, 0x28));
    assert(map(s, AppleProvider::uar_page_number, 3) == 0);
    auto *plain = get<IOSubMemoryDescriptor *>(vma, 0x28);
    assert(plain);
    assert(map(s, AppleProvider::uar_wc_page_number, 3) == -EOPNOTSUPP &&
           map(s, AppleProvider::uar_page_number, 3) == -EBUSY);
    IOSubMemoryDescriptor::map_calls = 0;
    assert(!plain->makeMapping(plain, nullptr, 0, kIOMapAnywhere, 0, 0));
    assert(IOSubMemoryDescriptor::map_calls == 1 && IOSubMemoryDescriptor::last_map_options == kIOMapAnywhere);
    s.resources();
    auto *queue = sim.maps.at(sim.qp_dma.at(get<uint32_t>(s.qp, 0xc0)));
    uint32_t flags = 0, bank = 0;
    assert(realmlx5_info_read(&L5, queue, &flags, &bank) && flags == REALMLX5_INFO_KERNEL_BLUEFLAME && bank == 0);
    s.close();
    plain->release();
    assert(provider.reclaim_orphans() && provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());

    reset();
    Hca granted;
    granted.user_queues_requested = granted.user_blueflame_requested = true;
    AppleProvider p2;
    assert(granted.start() && granted.user_blueflame && p2.prepare(granted));
    Session t, other;
    t.open(p2);
    other.open(p2);
    auto map2 = [&](Session &who, uint64_t page, uint64_t prot) {
        memset(vma, 0, sizeof(vma));
        put<uint64_t>(vma, 8, map_size(page));
        put<uint64_t>(vma, 0x10, page);
        put<uint64_t>(vma, 0x18, prot);
        put<uint64_t>(vma, 0x20, 0x20000);
        return AppleProvider::mmap(who.context, vma);
    };
    assert(map2(t, AppleProvider::uar_wc_page_number, 1) == -EPERM);
    assert(map2(t, AppleProvider::uar_wc_page_number, 3) == 0);
    auto *wc = get<IOSubMemoryDescriptor *>(vma, 0x28);
    assert(wc && wc->writable);
    assert(map2(t, AppleProvider::uar_page_number, 3) == -EBUSY &&
           map2(t, AppleProvider::uar_wc_page_number, 3) == -EBUSY);
    // Before the core maps it, no QP may claim the attribute.
    t.resources();
    t.connect(granted);
    auto *early = sim.maps.at(sim.qp_dma.at(get<uint32_t>(t.qp, 0xc0)));
    assert(realmlx5_info_read(&L5, early, &flags, &bank) && flags == REALMLX5_INFO_KERNEL_BLUEFLAME && bank == 0);
    IOSubMemoryDescriptor::map_calls = 0;
    assert(!wc->makeMapping(wc, nullptr, 0, kIOMapAnywhere | kIOMapInhibitCache, 0, 0));
    assert(IOSubMemoryDescriptor::map_calls == 1 &&
           IOSubMemoryDescriptor::last_map_options == (kIOMapAnywhere | kIOMapWriteCombineCache));
    // A second QP after the mapping carries the bank; the block survives a
    // reset, which clears only the hardware-visible half of the page.
    alignas(8) uint8_t core[0x120]{};
    put(core, 0, p2.device());
    put<void *>(core, 8, t.pd);
    alignas(8) uint8_t attr[0x60]{};
    put<void *>(attr, 0x10, t.cq);
    put<void *>(attr, 0x18, t.cq);
    put<uint32_t>(attr, 0x30, 31);
    put<uint32_t>(attr, 0x34, 31);
    put<uint32_t>(attr, 0x38, 1);
    put<uint32_t>(attr, 0x3c, 1);
    put<uint32_t>(attr, 0x4c, 2);
    assert(AppleProvider::create_qp(core, attr, t.udata) == 0);
    auto *late = sim.maps.at(sim.qp_dma.at(get<uint32_t>(core, 0xc0)));
    assert(realmlx5_info_read(&L5, late, &flags, &bank) &&
           flags == (REALMLX5_INFO_UAR_WRITE_COMBINED | REALMLX5_INFO_KERNEL_BLUEFLAME) && bank == 256);
    alignas(8) uint8_t modify[0xd0]{};
    put<uint32_t>(modify, 0, 0);
    assert(AppleProvider::modify_qp(core, modify, 1, t.udata) == 0);
    assert(realmlx5_info_read(&L5, late, &flags, &bank) && bank == 256);
    assert(AppleProvider::destroy_qp(core, t.udata) == 0);
    // The other context's ordinary UAR mapping forwards no cache attribute,
    // and a CQ observation mapping never does either.
    assert(map2(other, AppleProvider::uar_page_number, 3) == 0);
    auto *other_uar = get<IOSubMemoryDescriptor *>(vma, 0x28);
    IOSubMemoryDescriptor::map_calls = 0;
    assert(!other_uar->makeMapping(other_uar, nullptr, 0, kIOMapAnywhere, 0, 0) &&
           IOSubMemoryDescriptor::last_map_options == kIOMapAnywhere);
    other.resources();
    const auto *object = get<void *>(other.cq, 8);
    assert(map2(other, uint64_t(get<uint32_t>(object, 0x30)) + 1, 1) == 0);
    auto *cq_map = get<IOSubMemoryDescriptor *>(vma, 0x28);
    assert(!cq_map->makeMapping(cq_map, nullptr, 0, kIOMapAnywhere | kIOMapReadOnly, 0, 0) &&
           IOSubMemoryDescriptor::last_map_options == (kIOMapAnywhere | kIOMapReadOnly));
    t.close();
    wc->release();
    other.close();
    other_uar->release();
    cq_map->release();
    assert(p2.reclaim_orphans() && p2.dispose() && granted.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS userspace BlueFlame mappings: personality gate, write-combined attribute forwarded for the UAR page "
         "only, capability block per QP");
}
static void large_registration() {
    // Registrations are bounded by what the mapping can describe, not by a
    // fixed byte limit: a device-contiguous 64 MiB range takes four 16 MiB
    // pages, an HCA address that only shares the 16 KiB offset forces 16 KiB
    // pages (a long command once the list outgrows an ordinary one), and a
    // range past the long limit is refused.
    reset();
    Hca hca;
    AppleProvider provider;
    assert(hca.start() && provider.prepare(hca));
    Session s;
    s.open(provider);
    assert(AppleProvider::alloc_pd(s.pd, s.udata) == 0);
    void *big = nullptr;
    assert(AppleProvider::register_mr(s.pd, 0x1000000, 64 << 20, 0x1000000, 7, s.udata, &big) == 0 && big);
    assert(cx5::get_bits(sim.command.data() + 16, 64, 0x1da, 6) == 24 &&
           cx5::read_be32(sim.command.data() + 0x60) == 2);
    assert(cx5::read_be64(sim.command.data() + 0x110) == 0x90000000 &&
           cx5::read_be64(sim.command.data() + 0x110 + 24) == 0x93000000);
    assert(cx5::read_be64(sim.command.data() + 16 + 0x80 / 8) == 0x1000000 &&
           cx5::read_be64(sim.command.data() + 16 + 0xc0 / 8) == (64 << 20));
    assert(AppleProvider::deregister_mr(big, s.udata) == 0);
    void *aliased = nullptr;
    assert(AppleProvider::register_mr(s.pd, 0x1000000, 1 << 20, 0x1004000, 7, s.udata, &aliased) == 0 && aliased);
    assert(cx5::get_bits(sim.command.data() + 16, 64, 0x1da, 6) == 14 &&
           cx5::read_be32(sim.command.data() + 0x60) == 32);
    assert(AppleProvider::deregister_mr(aliased, s.udata) == 0);
    // The same alias over 64 MiB needs 4,096 entries of 16 KiB: one long
    // command where it used to be refused.
    const uint32_t long_before = sim.long_commands;
    assert(AppleProvider::register_mr(s.pd, 0x1000000, 64 << 20, 0x1004000, 7, s.udata, &aliased) == 0 && aliased);
    assert(sim.long_commands == long_before + 1 && sim.command.size() == 0x110 + 4096 * 8);
    assert(cx5::get_bits(sim.command.data() + 16, 64, 0x1da, 6) == 14 &&
           cx5::read_be32(sim.command.data() + 0x60) == 2048);
    assert(AppleProvider::deregister_mr(aliased, s.udata) == 0);
    // More entries than a long command carries is still refused, before any command.
    void *refused = nullptr;
    const uint32_t calls_before = sim.calls;
    assert(AppleProvider::register_mr(s.pd, 0x1000000, (uint64_t(cx5::max_long_mkey_pages) << 14) + 16384, 0x1004000, 7,
                                      s.udata, &refused) == -EIO &&
           !refused);
    assert(sim.calls == calls_before && sim.long_commands == long_before + 1);
    assert(AppleProvider::register_mr(s.pd, 0x1000000, max_mr_bytes + 1, 0x1000000, 7, s.udata, &refused) == -EINVAL &&
           !refused);
    assert(provider.orphan_count() == 0 && pins == 0);
    alignas(8) uint8_t attr[0x130]{};
    assert(AppleProvider::query_device(provider.device(), attr, nullptr) == 0 &&
           get<uint64_t>(attr, 0x10) == ~uint64_t(0));
    assert(AppleProvider::dealloc_pd(s.pd, s.udata) == 0);
    AppleProvider::dealloc_context(s.context);
    assert(provider.dispose() && hca.stop() && !sim.buffers);
    puts("PASS large registrations: page size chosen from the mapping, HCA-address alias respected, long page lists "
         "sent as long commands, oversize refused");
}
static void process_death_teardown() {
    // A process dies holding a connected kernel-posted QP whose WRITE is still
    // in flight (so its MR is busy) and a second context with mapped UAR,
    // queue and CQ pages. The core's cleanup rounds are refused, it frees its
    // wrappers regardless and deallocates the contexts. The provider must turn
    // the abandoned objects into orphans, keep the retained mappings valid,
    // let a later process reuse the same wrapper addresses and recover the
    // hardware once the firmware answers again.
    reset();
    Hca hca;
    hca.user_queues_requested = true;
    AppleProvider provider;
    assert(hca.start() && hca.user_queues && provider.prepare(hca));
    Session k, s;
    k.open(provider);
    s.open(provider);
    alignas(8) uint8_t vma[0xb0]{};
    auto map = [&](Session &who, uint64_t page, uint64_t prot) {
        memset(vma, 0, sizeof(vma));
        put<uint64_t>(vma, 8, map_size(page));
        put<uint64_t>(vma, 0x10, page);
        put<uint64_t>(vma, 0x18, prot);
        put<uint64_t>(vma, 0x20, 0x20000);
        return AppleProvider::mmap(who.context, vma);
    };
    assert(map(s, AppleProvider::uar_page_number, 3) == 0);
    auto *uar_map = get<IOMemoryDescriptor *>(vma, 0x28);
    assert(uar_map);
    k.resources();
    k.connect(hca);
    s.resources();
    s.connect(hca);
    assert(map(s, AppleProvider::queue_page_base + get<uint32_t>(s.qp, 0xc0), 3) == 0);
    auto *queue_map = get<IOMemoryDescriptor *>(vma, 0x28);
    assert(queue_map);
    assert(map(s, 18, 1) == 0);
    auto *cq_map = get<IOMemoryDescriptor *>(vma, 0x28);
    assert(cq_map && realmlx5_cq_observe(cq_map->bytes, 5) == 0);
    AppleSGE sge{0x1000000, 4096, get<uint32_t>(k.mr, 0x10)};
    AppleRDMAWR wr{{nullptr, 5, &sge, 1, 0, 0, 0}, 0x8000000, 9, 0};
    const AppleSendWR *bad = nullptr;
    assert(AppleProvider::post_send(k.qp, &wr.base, &bad) == 0);
    // An ordinary close round: the busy MR and the referenced CQ are refused
    // until the QP is gone, which the core retries.
    assert(AppleProvider::deregister_mr(k.mr, k.udata) == -EBUSY);
    assert(AppleProvider::destroy_cq(k.cq, k.udata) == -EBUSY);
    // The firmware now refuses DESTROY_QP, so the core's forced round fails
    // for everything behind it. It gives up and frees its wrappers anyway.
    sim.fail_opcode = 0x501;
    assert(AppleProvider::destroy_qp(k.qp, k.udata) == -EBUSY);
    // The refused destroy still reset the QP, so its MR is no longer busy. A
    // process that never deregistered it leaves it behind as well.
    assert(AppleProvider::destroy_cq(k.cq, k.udata) == -EBUSY);
    assert(AppleProvider::dealloc_pd(k.pd, k.udata) == -EBUSY);
    assert(AppleProvider::destroy_qp(s.qp, s.udata) == -EBUSY);
    assert(AppleProvider::destroy_cq(s.cq, s.udata) == -EBUSY);
    assert(AppleProvider::dealloc_pd(s.pd, s.udata) == -EBUSY);
    assert(AppleProvider::deregister_mr(s.mr, s.udata) == 0);
    s.mr = nullptr;
    AppleProvider::dealloc_context(k.context);
    k.mr = nullptr; // The provider freed the wrapper.
    AppleProvider::dealloc_context(s.context);
    // Deallocation reclaimed what it could at once: the reset QP freed k's
    // MR, while the refused QPs keep their CQs and PDs, and s's UAR page is
    // still mapped.
    assert(provider.orphan_count() == 6 && provider.orphan_uar_count() == 1);
    assert(realmlx5_cq_observe(cq_map->bytes, 5) == -1); // A retained mapping sees the invalidation.
    // The next process gets the same wrapper addresses from the core; none of
    // them may be mistaken for the dead process's objects.
    k.open(provider);
    k.resources();
    k.connect(hca);
    assert(provider.orphan_count() == 6);
    // With the firmware answering again the orphans are reclaimed; the UAR
    // page stays leased while its mapping is still held.
    sim.fail_opcode = 0;
    assert(!provider.reclaim_orphans() && provider.orphan_count() == 0 && provider.orphan_uar_count() == 1);
    uar_map->release();
    assert(provider.reclaim_orphans() && provider.orphan_uar_count() == 0);
    AppleSGE live{0x1000000, 4096, get<uint32_t>(k.mr, 0x10)};
    AppleRDMAWR ok{{nullptr, 6, &live, 1, 0, 0, 0}, 0x8000000, 9, 0};
    assert(AppleProvider::post_send(k.qp, &ok.base, &bad) == 0);
    alignas(8) uint8_t reset_attr[0xc8]{};
    assert(AppleProvider::modify_qp(k.qp, reset_attr, 1, k.udata) == 0);
    k.close();
    queue_map->release();
    cq_map->release();
    assert(provider.dispose() && hca.stop() && !sim.buffers && !pins && sim.objects.empty());
    puts("PASS process-death teardown: refused destroys become orphans, wrapper addresses are reusable, retained "
         "mappings stay valid, hardware is reclaimed");
}
static void review_immediate_orphan_reclaim() {
    // Cleanup can be refused once and then succeed during dealloc_context.
    // Reclaim must not free the context while that callback still uses it.
    for (unsigned kind = 0; kind < 3; ++kind) {
        reset();
        Hca hca;
        AppleProvider provider;
        assert(hca.start() && provider.prepare(hca));
        Session s;
        s.open(provider);
        if (kind == 2)
            s.resources();
        else if (kind == 0)
            assert(AppleProvider::alloc_pd(s.pd, s.udata) == 0);
        else {
            uint32_t attr[3] = {31, 0, 0};
            assert(AppleProvider::create_cq(s.cq, attr, s.udata) == 0);
        }
        sim.fail_opcode = kind == 0 ? 0x801 : kind == 1 ? 0x401 : 0x501;
        if (kind == 0)
            assert(AppleProvider::dealloc_pd(s.pd, s.udata) != 0);
        else if (kind == 1)
            assert(AppleProvider::destroy_cq(s.cq, s.udata) != 0);
        else
            assert(AppleProvider::destroy_qp(s.qp, s.udata) != 0);
        sim.fail_opcode = 0;
        AppleProvider::dealloc_context(s.context);
        s.mr = nullptr;
        assert(provider.orphan_count() == 0);
        assert(provider.dispose() && hca.stop() && !sim.buffers && !pins && sim.objects.empty());
    }
    puts("PASS immediate context reclaim after transient PD/CQ/QP destroy refusal");
}
static void user_counter_block_rules() {
    // A rule in the port's first table that counts in one counter of a
    // block: the counter is the block's first plus the offset, never one
    // past the block, and the rule comes back the same when the port's
    // table is rebuilt.
    reset();
    Hca hca;
    AppleProvider provider;
    using P = AppleProvider;
    assert(hca.start() && hca.configure_ethernet_mtu(9000) && provider.prepare(hca));
    Hca::EthernetQueues queues;
    Hca::EthernetSteering steering;
    assert(provider.ethernet_create(queues) && provider.ethernet_ip_start(queues, 9000));
    assert(provider.ethernet_steer(steering, queues, cx5::EthernetSteeringScope::ipv6));
    uint64_t token = 0;
    uint32_t tir = 0, one = 0, block = 0, rule = 9, second = 0, third = 0;
    uint8_t in[272]{}, out[16]{}, mask[64]{}, value[64]{};
    auto command = [&](uint16_t opcode) {
        memset(in, 0, sizeof(in));
        cx5::write_be32(in, uint32_t(opcode) << 16);
    };
    assert(provider.user_open(token) == P::user_ok);
    command(0x900);
    assert(provider.user_command(token, in, 272, out, 16, tir) == P::user_ok && tir);
    command(0x939);
    assert(provider.user_command(token, in, 16, out, 16, one) == P::user_ok && one);
    const uint32_t single = cx5::read_be32(out + 8);
    command(0x939);
    in[15] = 4;
    assert(provider.user_command(token, in, 16, out, 16, block) == P::user_ok && block);
    const uint32_t base = cx5::read_be32(out + 8);
    mask[6] = mask[7] = 0xff;
    value[6] = 0x08;
    assert(provider.user_match_add(token, steering, tir, mask, value, rule, false, 0, block, 512) == P::user_refused &&
           !rule); // one past the block
    assert(provider.user_match_add(token, steering, tir, mask, value, rule, false, 0, block, 0xffffffff) ==
           P::user_refused);
    assert(provider.user_match_add(token, steering, tir, mask, value, rule, false, 0, one, 1) ==
           P::user_refused); // a single counter has no second
    assert(provider.user_match_add(token, steering, tir, mask, value, rule, false, 0, 0, 3) ==
           P::user_refused); // an offset into nothing
    assert(provider.user_match_add(token, steering, tir, mask, value, rule, false, 0, tir, 0) == P::user_refused &&
           !rule && sim.match_ftes.empty());
    assert(provider.user_match_add(token, steering, tir, mask, value, rule, false, 0, block, 511) == P::user_ok &&
           rule);
    value[7] = 0x06;
    assert(provider.user_match_add(token, steering, tir, mask, value, second, false, 0, block, 0) == P::user_ok &&
           second);
    value[7] = 0x11;
    assert(provider.user_match_add(token, steering, tir, mask, value, third, false, 0, one, 0) == P::user_ok && third);
    auto counters = [&]() {
        std::vector<uint32_t> seen;
        for (const auto &fte : sim.match_ftes) {
            assert(fte.second.counted);
            seen.push_back(fte.second.counter);
        }
        std::sort(seen.begin(), seen.end());
        return seen;
    };
    std::vector<uint32_t> wanted = {single, base, base + 511};
    std::sort(wanted.begin(), wanted.end());
    assert(sim.match_ftes.size() == 3 && counters() == wanted);
    // The port's table rebuilt: each rule again, with the counter it had.
    assert(provider.ethernet_unsteer(steering) && sim.match_ftes.empty());
    assert(provider.ethernet_steer(steering, queues, cx5::EthernetSteeringScope::ipv6));
    assert(sim.match_ftes.size() == 3 && counters() == wanted);
    assert(provider.user_match_remove(token, rule) == P::user_ok && sim.match_ftes.size() == 2);
    assert(provider.user_close(token) == P::user_ok && sim.match_ftes.empty() && sim.user_objects.empty());
    assert(provider.ethernet_ip_stop(queues) && provider.ethernet_unsteer(steering) &&
           provider.ethernet_teardown(queues));
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS counter blocks in first-table rules: the block's first counter plus an offset inside it, refused past "
         "it, kept across a rebuilt table");
}
static void ethernet_data_path() {
    reset();
    Hca hca;
    AppleProvider provider;
    assert(hca.start() && hca.configure_ethernet_mtu(9000) && provider.prepare(hca));
    Hca::EthernetQueues queues;
    Hca::EthernetSteering steering;
    assert(provider.ethernet_create(queues));
    assert(provider.ethernet_ip_start(queues, 9000));
    assert(provider.ethernet_steer(steering, queues, cx5::EthernetSteeringScope::ipv6));
    // IPv6 membership through the provider's command-locked path.
    const uint8_t group[6] = {0x33, 0x33, 0, 0, 0, 3};
    assert(provider.ethernet_multicast(steering, group, true));
    assert(provider.ethernet_multicast(steering, group, false));

    // Ordinary transmit takes the data lock, stages one frame and kicks the
    // pump; no firmware command and no blocking wait are involved.
    uint8_t wire[60];
    const uint8_t broadcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    memset(wire, 0, sizeof wire);
    memcpy(wire, broadcast, 6);
    memcpy(wire + 6, hca.mac, 6);
    wire[12] = 0x08;
    wire[13] = 0x06;
    struct Source {
        static size_t read(void *context, uint64_t offset, uint8_t *destination, size_t length) {
            auto *wire = static_cast<const uint8_t *>(context);
            if (offset > 60 || length > 60 - size_t(offset)) return 0;
            memcpy(destination, wire + offset, length);
            return length;
        }
    };
    uint16_t bytes = 0;
    assert(provider.ethernet_try_transmit(queues, {wire, Source::read, 60}, bytes) == 0);
    assert(bytes == 60 && queues.tx[0].sent == 1);
    // A completion retires the outstanding frame and lets the next one run.
    memset(queues.tx[0].cq.buffer.cpu, 0, 64);
    queues.tx[0].cq.buffer.cpu[0x3D] = 0;
    queues.tx[0].cq.buffer.cpu[0x3F] = uint8_t((cx5::ethernet_cqe_req << 4) | 0);
    assert(provider.ethernet_service(queues) && queues.tx[0].completed == 1);
    // A received frame is copied out under the provider lock and delivered by
    // the driver afterwards.
    {
        uint8_t *frame = queues.rx[0].pool.cpu;
        memcpy(frame, wire, 60);
        memset(queues.rx[0].cq.buffer.cpu, 0, 64);
        cx5::write_be32(queues.rx[0].cq.buffer.cpu + 0x2C, 60);
        queues.rx[0].cq.buffer.cpu[0x3D] = 0;
        queues.rx[0].cq.buffer.cpu[0x3F] = uint8_t((cx5::ethernet_cqe_resp_send << 4) | 0);
        assert(provider.ethernet_service(queues));
    }
    uint8_t received[16384]{};
    // Origin report: a too-small take answers false with zero bytes and the
    // preloaded queue tag untouched; a full take names the delivering RQ.
    uint8_t origin = 0xC7;
    assert(!provider.ethernet_take_frame(queues, received, 59, bytes, nullptr, nullptr, &origin));
    assert(bytes == 0 && origin == 0xC7);
    assert(provider.ethernet_take_frame(queues, received, sizeof received, bytes, nullptr, nullptr, &origin));
    assert(bytes == 60 && !memcmp(received, wire, 60) && origin == 0);
    assert(!provider.ethernet_take_frame(queues, received, sizeof received, bytes));

    assert(provider.ethernet_ip_stop(queues));
    assert(provider.ethernet_unsteer(steering));
    assert(provider.ethernet_teardown(queues));
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS Ethernet data path through the provider: try-transmit, completion service, frame take and teardown");
}

// MSI-X service through the provider: the vector is selected before create,
// drain and arm are gated by admission (set only at ip_start, withdrawn at
// ip_stop), and the re-arm after a completion carries the bumped generation
// into the dedicated UAR page.
__attribute__((noinline)) static void ethernet_msix_service() {
    reset();
    Hca hca;
    hca.user_queues_requested = true;
    AppleProvider provider;
    assert(hca.start() && hca.configure_ethernet_mtu(9000) && provider.prepare(hca));
    assert(hca.has_ethernet_uar());
    provider.ethernet_set_vectors(7, 0xff);
    Hca::EthernetQueues queues;
    assert(provider.ethernet_create(queues) && queues.eq_live[0] && queues.eq_vector[0] == 7);
    bool rx = false, tx = false;
    // Not admitted yet: neither drain nor arm may touch the event queue.
    assert(provider.ethernet_eq_drain(queues, rx, tx) == 0 && !rx && !tx);
    assert(!provider.ethernet_arm(queues, true, true));
    assert(provider.ethernet_ip_start(queues, 9000));
    // A completion EQE naming the RX CQ drains under the data lock.
    auto *eqe = queues.eq_buffer[0].cpu;
    memset(eqe, 0, 64);
    cx5::write_be32(eqe + 56, queues.rx[0].cq.object.id);
    eqe[63] = 0;
    assert(provider.ethernet_eq_drain(queues, rx, tx) == 1 && rx && !tx);
    assert(queues.eq_consumer[0] == 1 && queues.rx[0].cq.arm_sn == 1 && queues.tx[0].cq.arm_sn == 0);
    // Re-arm: RX now carries sn 1 with its own consumer record; TX stays at
    // sn 0. Both records sit at the second page of the CQ buffer.
    assert(provider.ethernet_arm(queues, true, true));
    assert(cx5::read_be32(queues.rx[0].cq.buffer.cpu + cx5::ethernet_queue_page_bytes + 4) == 0x10000000u);
    assert(cx5::read_be32(queues.tx[0].cq.buffer.cpu + cx5::ethernet_queue_page_bytes + 4) == 0u);
    // Stop withdraws admission: a later service pass must not read the EQ
    // that teardown is about to destroy, and cannot arm anything either.
    assert(provider.ethernet_ip_stop(queues));
    rx = tx = true;
    assert(provider.ethernet_eq_drain(queues, rx, tx) == 0 && !rx && !tx);
    assert(!provider.ethernet_arm(queues, true, true) && queues.rx[0].cq.arm_sn == 1);
    assert(provider.ethernet_teardown(queues));
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS Ethernet MSI-X service: vector at create, admit-gated drain/arm, generation on re-arm, no EQ touch "
         "after stop");
}

// G4b concurrency: ordinary Ethernet service must never wait for the verbs
// lock that RDMA posting and registration hold, and a transmit deferred for
// lock contention must stay queued in order instead of being dropped.
struct WireRead {
    static size_t read(void *context, uint64_t offset, uint8_t *destination, size_t length) {
        auto *wire = static_cast<const uint8_t *>(context);
        if (offset > 60 || length > 60 - size_t(offset)) return 0;
        memcpy(destination, wire + offset, length);
        return length;
    }
};
static void ethernet_lock_discipline() {
    reset();
    Hca hca;
    AppleProvider provider;
    assert(hca.start() && hca.configure_ethernet_mtu(9000) && provider.prepare(hca));
    Hca::EthernetQueues queues;
    assert(provider.ethernet_create(queues));
    uint8_t wire[60];
    auto frame = [&](uint8_t tag) {
        memset(wire, 0, sizeof wire);
        const uint8_t destination[6] = {0xff, 0xff, 0xff, 0xff, 0xff, tag};
        memcpy(wire, destination, 6);
        memcpy(wire + 6, hca.mac, 6);
        wire[12] = 0x08;
        wire[13] = 0x06;
    };
    frame(0xa1);
    uint16_t bytes = 0;
    // Without an ip generation nothing is admitted in either direction.
    assert(provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes) == ENETDOWN);
    assert(!provider.ethernet_rx_service(queues) && !provider.ethernet_tx_service(queues));
    assert(provider.ethernet_ip_start(queues, 9000));

    // Record the real lock objects: the service pair takes the Ethernet data
    // lock first and only tries the verbs lock for the shared UAR.
    std::vector<IOLock *> seen;
    test_lock_attempt = [&](IOLock *lock) {
        seen.push_back(lock);
    };
    (void)provider.ethernet_tx_service(queues);
    test_lock_attempt = nullptr;
    assert(seen.size() == 2 && seen[0] && seen[1] && seen[0] != seen[1]);
    IOLock *ethernet_lock = seen[0], *verbs_lock = seen[1];
    (void)ethernet_lock;

    // Hold the verbs lock exactly as RDMA posting would. IP receive and the
    // confirmed-counter snapshot must still make progress; transmit must
    // accept the frames and defer only the pump.
    std::promise<void> acquired;
    std::atomic<bool> release{false};
    std::thread holder([&] {
        IOLockLock(verbs_lock);
        acquired.set_value();
        while (!release.load())
            std::this_thread::yield();
        IOLockUnlock(verbs_lock);
    });
    acquired.get_future().wait();
    for (uint8_t tag : {uint8_t(0xa1), uint8_t(0xb2), uint8_t(0xc3)}) {
        frame(tag);
        assert(provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes) == 0);
        assert(bytes == 60);
    }
    assert(queues.tx[0].ring.count() == 3 && queues.tx[0].sent == 0);
    assert(provider.ethernet_counters().full == 0 && provider.ethernet_counters().tx_deferred >= 2);
    // RX is independent of the verbs lock: stage one frame through the real
    // completion ring and take it back out.
    {
        uint8_t rx_wire[60];
        memset(rx_wire, 0, sizeof rx_wire);
        const uint8_t broadcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
        memcpy(rx_wire, broadcast, 6);
        memcpy(rx_wire + 6, hca.mac, 6);
        rx_wire[12] = 0x08;
        rx_wire[13] = 0x06;
        rx_wire[59] = 0x5a;
        uint8_t *slot = queues.rx[0].pool.cpu + uint64_t(queues.rx[0].harvest % 32) * 65536;
        memcpy(slot, rx_wire, 60);
        auto *entry = queues.rx[0].cq.buffer.cpu + (queues.rx[0].consumer & 31) * 64;
        memset(entry, 0, 64);
        cx5::write_be32(entry + 0x2C, 60);
        entry[0x3C] = uint8_t(queues.rx[0].harvest >> 8);
        entry[0x3D] = uint8_t(queues.rx[0].harvest);
        entry[0x3F] = uint8_t((cx5::ethernet_cqe_resp_send << 4) | ((queues.rx[0].consumer >> 5) & 1));
        assert(provider.ethernet_rx_service(queues) && queues.rx_ring.count() == 1);
    }
    uint8_t received[16384]{};
    assert(provider.ethernet_take_frame(queues, received, sizeof received, bytes));
    assert(bytes == 60 && received[59] == 0x5a && received[5] == 0xff);
    uint32_t confirmed = 0, confirmed_bytes = 0;
    assert(provider.ethernet_try_take_confirmed(queues, confirmed, confirmed_bytes));
    assert(!confirmed && !confirmed_bytes);
    // The TX pump alone is deferred: one tick that sees the lock busy keeps
    // every frame queued.
    assert(!provider.ethernet_tx_service(queues) && queues.tx[0].ring.count() == 3);
    release.store(true);
    holder.join();

    // On the next tick the deferred frames are sent oldest first.
    auto posted_tag = [&](uint32_t index) {
        const uint8_t *wqe = queues.tx[0].sq_page.cpu + uint64_t(index & 63) * cx5::ethernet_wqe_bytes;
        return wqe[30 + 5]; // inline header starts at byte 30: dst MAC byte 5
    };
    // A completion reports the start block of its WQE. The posted ring holds
    // that expectation, and a padding NOP would make it differ from the
    // completion count.
    auto complete_tx = [&] {
        auto &t = queues.tx[0];
        auto *entry = t.cq.buffer.cpu + (t.consumer & ((1u << Hca::TxQueue::cq_log) - 1)) * 64;
        const uint16_t counter = t.posted_start[t.posted_tail & Hca::TxQueue::posted_mask];
        memset(entry, 0, 64);
        entry[0x3C] = uint8_t(counter >> 8);
        entry[0x3D] = uint8_t(counter);
        entry[0x3F] = uint8_t((cx5::ethernet_cqe_req << 4) | ((t.consumer >> Hca::TxQueue::cq_log) & 1));
    };
    // One tick with a free window posts the whole deferred burst, oldest
    // first: the pipeline depth is tx_slots, so three queued frames and three
    // posts happen in the same pass.
    assert(provider.ethernet_tx_service(queues));
    assert(queues.tx[0].sent == 3 && !queues.tx[0].ring.count() && posted_tag(0) == 0xa1 && posted_tag(1) == 0xb2 &&
           posted_tag(2) == 0xc3);
    complete_tx();
    assert(provider.ethernet_tx_service(queues) && queues.tx[0].completed == 1);
    complete_tx();
    assert(provider.ethernet_tx_service(queues) && queues.tx[0].completed == 2);
    complete_tx();
    assert(provider.ethernet_tx_service(queues) && queues.tx[0].completed == 3);
    // Many more sends than the completion queue has entries or the ring has
    // blocks: each is posted and completed in turn, across every wrap of
    // both, and nothing is left staged or outstanding.
    {
        const uint32_t rounds = 4 * Hca::TxQueue::sq_blocks + 7;
        assert(rounds > 4 * (1u << Hca::TxQueue::cq_log));
        for (uint32_t n = 0; n < rounds; ++n) {
            frame(uint8_t(n));
            assert(provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes) == 0);
            (void)provider.ethernet_tx_service(queues);
            assert(queues.tx[0].sent == 4 + n);
            complete_tx();
            (void)provider.ethernet_tx_service(queues);
            assert(queues.tx[0].completed == 4 + n);
        }
        assert(!queues.tx[0].ring.count() && queues.tx[0].posted_head == queues.tx[0].posted_tail);
        // A full window: every slot posted before any completes, then all
        // completed in order.
        for (uint32_t n = 0; n < Hca::TxQueue::slots; ++n) {
            frame(uint8_t(n));
            assert(provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes) == 0);
            (void)provider.ethernet_tx_service(queues);
        }
        assert(queues.tx[0].posted_head - queues.tx[0].posted_tail == Hca::TxQueue::slots);
        const uint32_t before = queues.tx[0].completed;
        for (uint32_t n = 0; n < Hca::TxQueue::slots; ++n) {
            complete_tx();
            (void)provider.ethernet_tx_service(queues);
        }
        assert(queues.tx[0].completed == before + Hca::TxQueue::slots &&
               queues.tx[0].posted_head == queues.tx[0].posted_tail);
    }

    // Stop withdraws admission immediately: no transmit, RX or pump survives
    // it, and the queue pair can be recreated for a new generation.
    assert(provider.ethernet_ip_stop(queues));
    frame(0xd4);
    assert(provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes) == ENETDOWN);
    assert(!provider.ethernet_rx_service(queues) && !provider.ethernet_tx_service(queues));
    assert(!provider.ethernet_take_frame(queues, received, sizeof received, bytes));
    assert(provider.ethernet_teardown(queues));
    assert(provider.ethernet_create(queues) && provider.ethernet_ip_start(queues, 9000));
    assert(provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes) == 0);
    assert(provider.ethernet_ip_stop(queues));
    assert(provider.ethernet_teardown(queues));
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS Ethernet lock discipline: RX and counter snapshots progress under verbs-lock contention, deferred "
         "frames keep FIFO order, stop withdraws admission");
}
static void ethernet_stop_and_faults() {
    reset();
    Hca hca;
    AppleProvider provider;
    assert(hca.start() && hca.configure_ethernet_mtu(9000) && provider.prepare(hca));
    Hca::EthernetQueues queues;
    assert(provider.ethernet_create(queues) && provider.ethernet_ip_start(queues, 9000));
    uint8_t wire[60];
    memset(wire, 0, sizeof wire);
    const uint8_t broadcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    memcpy(wire, broadcast, 6);
    memcpy(wire + 6, hca.mac, 6);
    wire[12] = 0x08;
    wire[13] = 0x06;
    uint16_t bytes = 0;
    auto complete_tx = [&](uint8_t opcode) {
        auto *entry = queues.tx[0].cq.buffer.cpu + (queues.tx[0].consumer & ((1u << Hca::TxQueue::cq_log) - 1)) * 64;
        memset(entry, 0, 64);
        entry[0x3C] = uint8_t(queues.tx[0].consumer >> 8);
        entry[0x3D] = uint8_t(queues.tx[0].consumer);
        entry[0x3F] = uint8_t((opcode << 4) | ((queues.tx[0].consumer >> Hca::TxQueue::cq_log) & 1));
    };
    // Two frames: the free window posts both immediately. A completion fault
    // must stop posting without confirming either of their bytes.
    assert(provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes) == 0);
    assert(provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes) == 0);
    assert(queues.tx[0].sent == 2 && queues.tx[0].ring.count() == 0);
    complete_tx(15);
    (void)provider.ethernet_tx_service(queues);
    assert(queues.tx[0].fault && !queues.tx[0].live && queues.tx[0].errors == 1);
    assert(queues.tx[0].completed == 0 && queues.tx[0].done_packets == 0 && queues.tx[0].done_bytes == 0);
    assert(queues.tx[0].ring.count() == 0);
    // Stop with an outstanding faulted frame: the FIFO stays clear, the fault
    // stands, and admission is withdrawn.
    assert(provider.ethernet_ip_stop(queues));
    assert(!queues.tx[0].live && !queues.rx_live && !queues.tx[0].ring.count());
    assert(provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes) == ENETDOWN);
    assert(provider.ethernet_teardown(queues));

    // A fresh generation confirms one frame, then a recreate resets the
    // baseline instead of underflowing the delta.
    assert(provider.ethernet_create(queues) && provider.ethernet_ip_start(queues, 9000));
    assert(provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes) == 0);
    complete_tx(uint8_t(cx5::ethernet_cqe_req));
    assert(provider.ethernet_tx_service(queues) && queues.tx[0].done_packets == 1);
    uint32_t confirmed = 0, confirmed_bytes = 0;
    assert(provider.ethernet_try_take_confirmed(queues, confirmed, confirmed_bytes));
    assert(confirmed == 1 && confirmed_bytes == 60);
    assert(provider.ethernet_ip_stop(queues) && provider.ethernet_teardown(queues));
    assert(provider.ethernet_create(queues) && provider.ethernet_ip_start(queues, 9000));
    assert(provider.ethernet_try_take_confirmed(queues, confirmed, confirmed_bytes));
    assert(confirmed == 0 && confirmed_bytes == 0);
    assert(provider.ethernet_ip_stop(queues) && provider.ethernet_teardown(queues));

    // Quiescence closes admission for good: a later start cannot republish it.
    provider.quiesce();
    // Every command path is closed, not only the packet path.
    assert(!provider.ethernet_create(queues));
    assert(!provider.ethernet_ip_start(queues, 9000));
    assert(provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes) == ENETDOWN);
    assert(!provider.ethernet_rx_service(queues) && !provider.ethernet_tx_service(queues));
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS Ethernet faults and lifecycle: a bad completion keeps queued frames, stop clears both directions, "
         "recreate resets the confirmed baseline and quiescence refuses a later start");
}

// The provider's batch pass: one ethernet_tx_service moves at most tx_slots
// posts, no matter how deep the FIFO is, and a completion-free pass on a full
// window posts nothing. One pass therefore retires a batch and refills it.
static void ethernet_tx_pipeline_batching() {
    reset();
    Hca hca;
    AppleProvider provider;
    assert(hca.start() && hca.configure_ethernet_mtu(9000) && provider.prepare(hca));
    Hca::EthernetQueues queues;
    assert(provider.ethernet_create(queues) && provider.ethernet_ip_start(queues, 9000));
    uint8_t wire[60];
    memset(wire, 0, sizeof wire);
    const uint8_t broadcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    memcpy(wire, broadcast, 6);
    memcpy(wire + 6, hca.mac, 6);
    wire[12] = 0x08;
    wire[13] = 0x06;
    uint16_t bytes = 0;
    auto complete_tx = [&](uint32_t ahead) {
        const uint32_t at = queues.tx[0].consumer + ahead;
        auto *entry = queues.tx[0].cq.buffer.cpu + (at & ((1u << Hca::TxQueue::cq_log) - 1)) * 64;
        const uint16_t counter =
            queues.tx[0].posted_start[(queues.tx[0].posted_tail + ahead) & Hca::TxQueue::posted_mask];
        memset(entry, 0, 64);
        entry[0x3C] = uint8_t(counter >> 8);
        entry[0x3D] = uint8_t(counter);
        entry[0x3F] = uint8_t((cx5::ethernet_cqe_req << 4) | ((at >> Hca::TxQueue::cq_log) & 1));
    };
    // Record the verbs lock, then hold it exactly as RDMA posting would while
    // twenty frames queue up: every opportunistic kick defers, so the whole
    // burst is waiting for one uncontended pass.
    std::vector<IOLock *> seen;
    test_lock_attempt = [&](IOLock *lock) {
        seen.push_back(lock);
    };
    (void)provider.ethernet_tx_service(queues);
    test_lock_attempt = nullptr;
    assert(seen.size() == 2 && seen[0] && seen[1] && seen[0] != seen[1]);
    IOLock *verbs_lock = seen[1];
    IOLockLock(verbs_lock);
    // A window and a half: the staging ring holds one window, so the
    // second half is staged after the first pass.
    constexpr uint32_t window = Hca::EthernetQueues::tx_slots, burst = window + window / 2;
    for (uint32_t n = 0; n < window; ++n) {
        wire[59] = uint8_t(0x10 + n);
        assert(provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes) == 0);
    }
    IOLockUnlock(verbs_lock);
    assert(queues.tx[0].sent == 0 && queues.tx[0].ring.count() == window);
    // One pass: bounded by tx_slots.
    assert(provider.ethernet_tx_service(queues));
    assert(queues.tx[0].sent == window && !queues.tx[0].ring.count());
    for (uint32_t n = window; n < burst; ++n) {
        wire[59] = uint8_t(0x10 + n);
        assert(provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes) == 0);
    }
    assert(queues.tx[0].sent == window && queues.tx[0].ring.count() == burst - window);
    // A second pass with no completions posts nothing more.
    assert(!provider.ethernet_tx_service(queues) && queues.tx[0].sent == Hca::EthernetQueues::tx_slots);
    // One batch of completions: the same pass retires the window and posts
    // what was waiting.
    for (uint32_t i = 0; i < window; ++i)
        complete_tx(i);
    assert(provider.ethernet_tx_service(queues));
    assert(queues.tx[0].completed == window && queues.tx[0].sent == burst && !queues.tx[0].ring.count());
    for (uint32_t i = 0; i < burst - window; ++i)
        complete_tx(i);
    assert(provider.ethernet_tx_service(queues) && queues.tx[0].completed == burst &&
           queues.tx[0].done_packets == burst && queues.tx[0].done_bytes == burst * 60);
    assert(provider.ethernet_ip_stop(queues) && provider.ethernet_teardown(queues));
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS Ethernet pipeline batching: one pass posts at most tx_slots, a full window posts nothing and one "
         "completion batch refills the window");
}

// Per-queue send service. The sending thread posts its own frame with
// neither provider lock, a queue that is owned is left to its owner, who is
// told to look again, and stop still drains everything. The original model
// is untouched when it is not asked for.
__attribute__((noinline)) static void ethernet_tx_lanes() {
    reset();
    Hca hca;
    hca.user_queues_requested = true; // the dedicated Ethernet doorbell page
    AppleProvider provider;
    assert(hca.start() && hca.configure_ethernet_mtu(9000) && provider.prepare(hca));
    assert(hca.ethernet_uar_dedicated());
    provider.ethernet_set_vectors(7, 0xff);
    // On the heap: the queue set is megabytes, and this file already fills its stack.
    auto queue_storage = std::make_unique<Hca::EthernetQueues>();
    Hca::EthernetQueues &queues = *queue_storage;
    assert(provider.ethernet_create(queues) && provider.ethernet_ip_start(queues, 9000));
    assert(!provider.ethernet_tx_lanes() && !queues.tx_lanes);
    uint8_t wire[60];
    memset(wire, 0, sizeof wire);
    memset(wire, 0xff, 6);
    memcpy(wire + 6, hca.mac, 6);
    wire[12] = 0x08;
    wire[13] = 0x06;
    uint16_t bytes = 0;
    auto complete_tx = [&](uint32_t ahead) {
        const uint32_t at = queues.tx[0].consumer + ahead;
        auto *entry = queues.tx[0].cq.buffer.cpu + (at & ((1u << Hca::TxQueue::cq_log) - 1)) * 64;
        const uint16_t counter =
            queues.tx[0].posted_start[(queues.tx[0].posted_tail + ahead) & Hca::TxQueue::posted_mask];
        memset(entry, 0, 64);
        entry[0x3C] = uint8_t(counter >> 8);
        entry[0x3D] = uint8_t(counter);
        entry[0x3F] = uint8_t((cx5::ethernet_cqe_req << 4) | ((at >> Hca::TxQueue::cq_log) & 1));
    };
    // The two locks of the original model, learned from one of its passes.
    std::vector<IOLock *> seen;
    test_lock_attempt = [&](IOLock *lock) {
        seen.push_back(lock);
    };
    (void)provider.ethernet_tx_service(queues);
    test_lock_attempt = nullptr;
    assert(seen.size() == 2);
    IOLock *data_lock = seen[0], *verbs_lock = seen[1];
    // Arming in the original model writes the consumer record.
    auto *record = queues.tx[0].cq.buffer.cpu + queues.tx[0].cq.dbr_offset;
    cx5::write_be32(record, 0x00abcdef);
    assert(provider.ethernet_arm(queues, true, true) && cx5::read_be32(record) == 0);
    // Asking changes nothing until the engine starts again.
    provider.ethernet_tx_lanes_request(true);
    assert(provider.ethernet_tx_lanes_requested() && !provider.ethernet_tx_lanes());
    assert(provider.ethernet_ip_stop(queues) && provider.ethernet_teardown(queues));
    assert(provider.ethernet_create(queues) && provider.ethernet_ip_start(queues, 9000));
    assert(hca.ethernet_uar_dedicated() && provider.ethernet_tx_lanes() && queues.tx_lanes);
    // With lanes the record is the owner's: arming leaves it alone.
    record = queues.tx[0].cq.buffer.cpu + queues.tx[0].cq.dbr_offset;
    cx5::write_be32(record, 0x00abcdef);
    assert(provider.ethernet_arm(queues, true, true) && cx5::read_be32(record) == 0x00abcdef);
    cx5::write_be32(record, 0);
    // Both locks held by someone else, as an RDMA post and an arm would:
    // the sending thread still posts its frame, and tries neither.
    IOLockLock(data_lock);
    IOLockLock(verbs_lock);
    unsigned attempts = 0;
    test_lock_attempt = [&](IOLock *) {
        ++attempts;
    };
    for (uint8_t tag = 0; tag < Hca::EthernetQueues::tx_slots; ++tag) {
        wire[59] = tag;
        assert(provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes) == 0 && bytes == 60);
        assert(queues.tx[0].sent == uint32_t(tag) + 1 && !queues.tx[0].ring.count());
    }
    // The window is full: the next frames stay staged, in order.
    constexpr uint32_t W = Hca::EthernetQueues::tx_slots;
    for (uint32_t tag = W; tag < W + 3; ++tag) {
        wire[59] = uint8_t(tag);
        assert(provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes) == 0);
    }
    assert(queues.tx[0].sent == W && queues.tx[0].ring.count() == 3);
    // A sender takes the completions that are there before it posts.
    complete_tx(0);
    complete_tx(1);
    wire[59] = 11;
    assert(provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes) == 0);
    assert(queues.tx[0].completed == 2 && queues.tx[0].sent == W + 2 && queues.tx[0].ring.count() == 2);
    auto counters = provider.ethernet_counters();
    assert(counters.direct_posts == W + 2 && counters.direct_completions == 2 && !counters.lane_busy &&
           !counters.deferred_ethernet && !counters.deferred_verbs && counters.dma_blocked);
    // The all-queue pass is the same thing for every queue.
    for (uint32_t i = 0; i < W; ++i)
        complete_tx(i);
    assert(provider.ethernet_tx_service(queues) && queues.tx[0].completed == W + 2 && queues.tx[0].sent == W + 4 &&
           !queues.tx[0].ring.count());
    assert(provider.ethernet_counters().direct_posts == W + 2);
    test_lock_attempt = nullptr;
    assert(!attempts);
    IOLockUnlock(verbs_lock);
    IOLockUnlock(data_lock);
    // An owned queue: the frame is staged and left, the owner is asked to
    // look again, and nothing waits.
    complete_tx(0);
    complete_tx(1);
    queues.tx[0].busy = 1;
    wire[59] = 12;
    assert(provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes) == 0);
    assert(queues.tx[0].kick == 1 && queues.tx[0].ring.count() == 1 && queues.tx[0].sent == W + 4 &&
           queues.tx[0].completed == W + 2 && provider.ethernet_counters().lane_busy == 1);
    AppleProvider::EthernetTxPass pass;
    assert(!provider.ethernet_tx_lane_group(queues, 0, 1, pass) && !pass.posted && !pass.completed);
    queues.tx[0].busy = 0;
    // A group that does not hold queue 0 does not touch it.
    assert(!provider.ethernet_tx_lane_group(queues, 1, 2, pass) && queues.tx[0].sent == W + 4);
    assert(provider.ethernet_tx_lane_group(queues, 0, 2, pass) && pass.posted == 1 && pass.completed == 2 &&
           !pass.deferred && queues.tx[0].sent == W + 5 && !queues.tx[0].kick && !queues.tx[0].busy);
    // Confirmed totals are read without owning the queue.
    uint32_t confirmed = 0, confirmed_bytes = 0;
    assert(provider.ethernet_try_take_confirmed(queues, confirmed, confirmed_bytes) && confirmed == W + 4 &&
           confirmed_bytes == (W + 4) * 60);
    // An epoch that is not this engine's is refused before any queue is read.
    const uint64_t stale = 0;
    assert(!provider.ethernet_tx_lane_group(queues, 0, 1, pass, &stale));
    // Stop: nothing is admitted afterwards and no pass runs.
    assert(provider.ethernet_ip_stop(queues) && !provider.ethernet_tx_lanes());
    assert(provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes) == ENETDOWN);
    assert(!provider.ethernet_tx_lane_group(queues, 0, 1, pass) && !provider.ethernet_tx_service(queues));
    assert(provider.ethernet_teardown(queues));
    // Asked off again: the next engine is the original model, both locks tried.
    provider.ethernet_tx_lanes_request(false);
    assert(provider.ethernet_create(queues) && provider.ethernet_ip_start(queues, 9000) && !queues.tx_lanes);
    seen.clear();
    test_lock_attempt = [&](IOLock *lock) {
        seen.push_back(lock);
    };
    wire[59] = 13;
    assert(provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes) == 0 && queues.tx[0].sent == 1);
    test_lock_attempt = nullptr;
    assert(seen.size() == 2 && seen[0] == data_lock && seen[1] == verbs_lock);
    assert(provider.ethernet_ip_stop(queues) && provider.ethernet_teardown(queues));
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    // Without the dedicated doorbell page a doorbell shares the verbs lock's
    // page: lanes are asked for and not given.
    {
        reset();
        Hca plain;
        AppleProvider shared;
        assert(plain.start() && plain.configure_ethernet_mtu(9000) && shared.prepare(plain));
        if (!plain.ethernet_uar_dedicated()) {
            shared.ethernet_tx_lanes_request(true);
            assert(shared.ethernet_create(queues) && shared.ethernet_ip_start(queues, 9000));
            assert(!shared.ethernet_tx_lanes() && !queues.tx_lanes);
            assert(shared.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes) == 0 &&
                   queues.tx[0].sent == 1 && !shared.ethernet_counters().direct_posts);
            assert(shared.ethernet_ip_stop(queues) && shared.ethernet_teardown(queues));
        }
        assert(shared.dispose() && plain.stop() && !sim.buffers && sim.objects.empty());
    }
    puts("PASS Ethernet send lanes: a sender posts its own frame with neither provider lock, an owned queue is left "
         "to its owner, groups keep to their queues, and stop closes it");
}

// Several senders and a servicing thread on one queue at once: every frame
// is posted exactly once and completed, nothing is left staged, and a stop
// in the middle of it returns with no one inside.
__attribute__((noinline)) static void ethernet_tx_lanes_threads() {
    reset();
    Hca hca;
    hca.user_queues_requested = true; // the dedicated Ethernet doorbell page
    AppleProvider provider;
    assert(hca.start() && hca.configure_ethernet_mtu(9000) && provider.prepare(hca));
    assert(hca.ethernet_uar_dedicated());
    provider.ethernet_set_vectors(7, 0xff);
    // On the heap: the queue set is megabytes, and this file already fills its stack.
    auto queue_storage = std::make_unique<Hca::EthernetQueues>();
    Hca::EthernetQueues &queues = *queue_storage;
    provider.ethernet_tx_lanes_request(true);
    // Senders that find the queue theirs copy once, straight to the card;
    // the others stage behind them. Both paths run against each other here.
    provider.ethernet_tx_single_copy(true);
    assert(provider.ethernet_create(queues) && provider.ethernet_ip_start(queues, 9000) &&
           provider.ethernet_tx_lanes());
    constexpr unsigned senders = 4, frames = 400;
    std::atomic<unsigned> accepted{0}, finished{0};
    std::atomic<bool> halt{false};
    auto &t = queues.tx[0];
    // The card: owns the queue for a moment, as any other servicer would,
    // and completes everything that is posted.
    auto card = [&] {
        uint8_t expected = 0;
        while (
            !__atomic_compare_exchange_n(&t.busy, &expected, uint8_t(1), false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
            expected = 0;
            std::this_thread::yield();
        }
        const uint32_t outstanding = t.posted_head - t.posted_tail;
        for (uint32_t ahead = 0; ahead < outstanding; ++ahead) {
            const uint32_t at = t.consumer + ahead;
            auto *entry = t.cq.buffer.cpu + (at & ((1u << Hca::TxQueue::cq_log) - 1)) * 64;
            const uint16_t counter = t.posted_start[(t.posted_tail + ahead) & Hca::TxQueue::posted_mask];
            memset(entry, 0, 60);
            entry[0x3C] = uint8_t(counter >> 8);
            entry[0x3D] = uint8_t(counter);
            entry[0x3F] = uint8_t((cx5::ethernet_cqe_req << 4) | ((at >> Hca::TxQueue::cq_log) & 1));
        }
        __atomic_store_n(&t.busy, uint8_t(0), __ATOMIC_SEQ_CST);
    };
    std::vector<std::thread> threads;
    for (unsigned sender = 0; sender < senders; ++sender)
        threads.emplace_back([&, sender] {
            uint8_t wire[60];
            memset(wire, 0, sizeof wire);
            memset(wire, 0xff, 6);
            wire[12] = 0x08;
            wire[13] = 0x06;
            wire[58] = uint8_t(sender);
            uint16_t bytes = 0;
            for (unsigned i = 0; i < frames && !halt; ++i) {
                wire[59] = uint8_t(i);
                for (;;) {
                    const int status = provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes);
                    if (status == 0) {
                        ++accepted;
                        break;
                    }
                    assert(status == ENOBUFS || status == ENETDOWN);
                    if (status == ENETDOWN || halt) return;
                    std::this_thread::yield();
                }
            }
            ++finished;
        });
    while (finished < senders) {
        card();
        (void)provider.ethernet_tx_service(queues);
    }
    for (auto &thread : threads)
        thread.join();
    threads.clear();
    for (unsigned pass = 0; pass < 64 && (t.ring.count() || t.posted_head != t.posted_tail); ++pass) {
        card();
        (void)provider.ethernet_tx_service(queues);
    }
    assert(accepted == senders * frames && t.sent == senders * frames && t.completed == senders * frames &&
           t.done_packets == senders * frames && t.done_bytes == uint64_t(senders) * frames * 60 && !t.ring.count() &&
           !t.fault && !t.errors && !t.busy);
    const auto counters = provider.ethernet_counters();
    assert(counters.enqueued == senders * frames && counters.direct_posts <= senders * frames);
    assert(counters.single_copy_posts > 0 && counters.single_copy_posts <= senders * frames);
    // Senders running while the engine is stopped: stop waits them out and
    // every later attempt is refused.
    finished = 0;
    for (unsigned sender = 0; sender < senders; ++sender)
        threads.emplace_back([&] {
            uint8_t wire[60];
            memset(wire, 0, sizeof wire);
            memset(wire, 0xff, 6);
            wire[12] = 0x08;
            wire[13] = 0x06;
            uint16_t bytes = 0;
            while (provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes) != ENETDOWN)
                std::this_thread::yield();
            ++finished;
        });
    std::this_thread::sleep_for(std::chrono::milliseconds(2));
    assert(provider.ethernet_ip_stop(queues));
    assert(!t.busy && !t.live);
    for (auto &thread : threads)
        thread.join();
    assert(finished == senders && provider.ethernet_teardown(queues));
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS Ethernet send lanes under threads: four senders and a servicer post and complete every frame once, "
         "and a stop among them leaves no one inside");
}

// Back-pressure by holding the sender: a full queue puts the sender to
// sleep, room wakes it and the frame goes, the time limit refuses it as
// before, and a stop does not leave it asleep.
__attribute__((noinline)) static void ethernet_tx_wait_for_room() {
    reset();
    Hca hca;
    hca.user_queues_requested = true; // the dedicated Ethernet doorbell page
    AppleProvider provider;
    assert(hca.start() && hca.configure_ethernet_mtu(9000) && provider.prepare(hca));
    assert(hca.ethernet_uar_dedicated());
    provider.ethernet_set_vectors(7, 0xff);
    // On the heap: the queue set is megabytes, and this file already fills its stack.
    auto queue_storage = std::make_unique<Hca::EthernetQueues>();
    Hca::EthernetQueues &queues = *queue_storage;
    provider.ethernet_tx_wait_set(1000000);
    assert(provider.ethernet_tx_wait() == AppleProvider::ethernet_tx_wait_max);
    provider.ethernet_tx_wait_set(0);
    for (unsigned lanes = 0; lanes < 2; ++lanes) {
        provider.ethernet_tx_lanes_request(lanes != 0);
        assert(provider.ethernet_create(queues) && provider.ethernet_ip_start(queues, 9000));
        assert(provider.ethernet_tx_lanes() == (lanes != 0));
        auto &t = queues.tx[0];
        uint8_t wire[60];
        memset(wire, 0, sizeof wire);
        memset(wire, 0xff, 6);
        wire[12] = 0x08;
        wire[13] = 0x06;
        uint16_t bytes = 0;
        const unsigned capacity = Hca::EthernetQueues::tx_slots + cx5::ethernet_tx_queue_slots;
        for (unsigned i = 0; i < capacity; ++i)
            assert(provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes) == 0);
        const auto before = provider.ethernet_counters();
        // No wait asked for: refused at once, as always.
        assert(provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes) == ENOBUFS);
        assert(provider.ethernet_counters().waits == before.waits);
        // A short wait with no completion: the limit ends it and the frame
        // is refused.
        provider.ethernet_tx_wait_set(200);
        assert(provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes) == ENOBUFS);
        auto after = provider.ethernet_counters();
        assert(after.waits == before.waits + 1 && after.wait_timeouts == before.wait_timeouts + 1 &&
               after.full == before.full + 2);
        // A sleeping sender is woken by the pass that makes room. The limit
        // is the longest there is; a machine too busy to get there in time
        // only repeats the round.
        provider.ethernet_tx_wait_set(AppleProvider::ethernet_tx_wait_max);
        bool woken = false;
        for (unsigned round = 0; round < 200 && !woken; ++round) {
            const auto start = provider.ethernet_counters();
            std::atomic<int> status{-1};
            std::thread sender([&] {
                uint16_t length = 0;
                status = provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, length);
            });
            while (provider.ethernet_counters().waits == start.waits)
                std::this_thread::yield();
            const uint32_t outstanding = t.posted_head - t.posted_tail;
            for (uint32_t ahead = 0; ahead < outstanding; ++ahead) {
                const uint32_t at = t.consumer + ahead;
                auto *entry = t.cq.buffer.cpu + (at & ((1u << Hca::TxQueue::cq_log) - 1)) * 64;
                const uint16_t counter = t.posted_start[(t.posted_tail + ahead) & Hca::TxQueue::posted_mask];
                memset(entry, 0, 60);
                entry[0x3C] = uint8_t(counter >> 8);
                entry[0x3D] = uint8_t(counter);
                entry[0x3F] = uint8_t((cx5::ethernet_cqe_req << 4) | ((at >> Hca::TxQueue::cq_log) & 1));
            }
            (void)provider.ethernet_tx_service(queues);
            sender.join();
            const auto end = provider.ethernet_counters();
            woken = status == 0 && end.wait_timeouts == start.wait_timeouts && end.wait_wakes == start.wait_wakes + 1;
            // Fill what the pass emptied, for the next round or the stop.
            provider.ethernet_tx_wait_set(0);
            while (provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes) == 0) {}
            provider.ethernet_tx_wait_set(AppleProvider::ethernet_tx_wait_max);
        }
        assert(woken);
        // Stop with a sender asleep: it comes back refused, and stop returns.
        {
            const auto start = provider.ethernet_counters();
            std::atomic<int> status{-1};
            std::thread sender([&] {
                uint16_t length = 0;
                status = provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, length);
            });
            while (provider.ethernet_counters().waits == start.waits)
                std::this_thread::yield();
            assert(provider.ethernet_ip_stop(queues));
            sender.join();
            assert(status == ENETDOWN || status == ENOBUFS);
        }
        provider.ethernet_tx_wait_set(0);
        assert(provider.ethernet_teardown(queues));
    }
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS Ethernet send wait: a full queue holds its sender, room wakes it, the limit refuses the frame and a "
         "stop does not leave it asleep, in both service models");
}

// The provider bounds a segment by the configured interface, not by the
// slot: at MTU 1500 a 1461-payload IPv4/TCP LSO send is accepted at MSS
// 1460 (segment one is 54+1460=1514, exactly the wire limit) and refused
// at MSS 1461, where the single-segment fallback would put 1515 bytes on
// a 1514-byte wire. A high MSS is no bound by itself: a frame that fits
// the wire whole stays a valid single-segment send. A refusal publishes
// nothing and leaks no reservation.
static uint8_t lso_wire[9024]; // static, not on any stack
static uint32_t lso_length;
struct LsoWire {
    static size_t read(void *context, uint64_t offset, uint8_t *destination, size_t length) {
        const uint32_t total = *static_cast<const uint32_t *>(context);
        if (offset > total || length > total - size_t(offset)) return 0;
        memcpy(destination, lso_wire + offset, length);
        return length;
    }
};
static void ethernet_tx_mtu_offload_limits() {
    reset();
    Hca hca;
    AppleProvider provider;
    assert(hca.start() && hca.configure_ethernet_mtu(9000) && provider.prepare(hca));
    Hca::EthernetQueues queues;
    assert(provider.ethernet_create(queues) && provider.ethernet_ip_start(queues, 1500));
    const uint8_t broadcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    auto lso_send = [&](uint32_t payload, uint16_t mss) {
        memset(lso_wire, 0x5a, sizeof lso_wire);
        memset(lso_wire, 0, 54); // headers written whole
        memcpy(lso_wire, broadcast, 6);
        memcpy(lso_wire + 6, hca.mac, 6);
        lso_wire[12] = 0x08;
        lso_wire[13] = 0x00; // IPv4
        lso_wire[14] = 0x45; // IHL 20
        const uint16_t total = uint16_t(40 + payload);
        lso_wire[16] = uint8_t(total >> 8);
        lso_wire[17] = uint8_t(total);
        lso_wire[23] = 6;    // TCP
        lso_wire[46] = 0x50; // TCP data offset 20
        lso_length = 54 + payload;
        cx5::EthernetFrameSource src;
        src.context = &lso_length;
        src.read = LsoWire::read;
        src.length = lso_length;
        src.metadata.flags = cx5::ethernet_tx_lso | cx5::ethernet_tx_csum_l4;
        src.metadata.family = 4;
        src.metadata.protocol = 6;
        src.metadata.mss = mss;
        uint16_t bytes = 0;
        return provider.ethernet_try_transmit(queues, src, bytes);
    };
    const uint64_t req0 = provider.ethernet_counters().offload_requested;
    const uint64_t ref0 = provider.ethernet_counters().offload_refused;
    const uint64_t enq0 = provider.ethernet_counters().enqueued;
    assert(lso_send(1461, 1460) == 0); // segment 1514 = the MTU
    assert(provider.ethernet_counters().enqueued == enq0 + 1);
    assert(lso_send(1461, 1461) == EMSGSIZE); // fallback 1515 > 1514
    assert(provider.ethernet_counters().offload_requested == req0 + 2 &&
           provider.ethernet_counters().offload_refused == ref0 + 1 &&
           provider.ethernet_counters().enqueued == enq0 + 1);
    assert(lso_send(900, 1461) == 0); // high MSS, one segment
    assert(provider.ethernet_counters().enqueued == enq0 + 2 &&
           provider.ethernet_counters().offload_refused == ref0 + 1);
    unsigned reserved = 0;
    for (unsigned i = 0; i < queues.tx_count; ++i)
        reserved += queues.tx[i].ring.reserved();
    assert(!reserved); // no leaked reservation
    assert(provider.ethernet_ip_stop(queues) && provider.ethernet_teardown(queues));
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS provider MTU offload limits: MSS 1460 accepted at MTU 1500, MSS 1461 refused with no publish or leaked "
         "reservation, and a high MSS on a fitting frame stays a valid single-segment send");
}
// A large TCP send whose payload the card reads where the stack left it: one
// work element with the headers inline and a data segment a piece, the
// packet kept until the card completes the send and given back exactly once,
// also when the queues go away with sends outstanding. A frame that cannot
// say where its bytes lie, or lies in too many pieces, is copied as before.
static unsigned gather_released, gather_kept, gather_pieces_asked;
static unsigned gather_piece_count = 3;
static uint8_t gather_cookies[64];
struct GatherWire {
    static size_t pieces(void *, uint64_t offset, uint32_t length, cx5::EthernetTxPiece *out, size_t capacity) {
        ++gather_pieces_asked;
        if (!gather_piece_count || gather_piece_count > capacity || offset != 54) return 0;
        uint32_t left = length;
        for (unsigned i = 0; i < gather_piece_count; ++i) {
            const uint32_t run = i + 1 == gather_piece_count ? left : length / gather_piece_count;
            out[i] = cx5::EthernetTxPiece{0x100000000ull + (uint64_t(i) << 24), run};
            left -= run;
        }
        return gather_piece_count;
    }
    static void keep(void *) { ++gather_kept; }
    static void release(void *cookie) {
        assert(cookie >= gather_cookies && cookie < gather_cookies + sizeof gather_cookies);
        auto *mark = static_cast<uint8_t *>(cookie);
        assert(*mark == 1); // held, and released once
        *mark = 0;
        ++gather_released;
    }
};
__attribute__((noinline)) static void tx_no_copy() {
    reset();
    gather_released = gather_kept = gather_pieces_asked = 0;
    gather_piece_count = 3;
    memset(gather_cookies, 0, sizeof gather_cookies);
    Hca hca;
    hca.user_queues_requested = true; // the dedicated Ethernet doorbell page
    AppleProvider provider;
    hca.ethernet_tx_held_release = GatherWire::release;
    assert(hca.start() && hca.configure_ethernet_mtu(9000) && provider.prepare(hca));
    Hca::EthernetQueues queues;
    provider.ethernet_tx_lanes_request(true);
    provider.ethernet_tx_single_copy(true);
    assert(provider.ethernet_create(queues) && provider.ethernet_ip_start(queues, 1500) &&
           provider.ethernet_tx_lanes());
    assert(queues.tx_direct.live && queues.tx_direct_key);
    const uint8_t broadcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    unsigned next_cookie = 0;
    auto send = [&](uint32_t payload, bool placed) {
        memset(lso_wire, 0x5a, sizeof lso_wire);
        memset(lso_wire, 0, 54);
        memcpy(lso_wire, broadcast, 6);
        memcpy(lso_wire + 6, hca.mac, 6);
        lso_wire[12] = 0x08;
        lso_wire[14] = 0x45;
        const uint16_t total = uint16_t(40 + payload);
        lso_wire[16] = uint8_t(total >> 8);
        lso_wire[17] = uint8_t(total);
        lso_wire[23] = 6;
        lso_wire[46] = 0x50;
        lso_length = 54 + payload;
        cx5::EthernetFrameSource src;
        src.context = &lso_length;
        src.read = LsoWire::read;
        src.length = lso_length;
        src.metadata.flags = cx5::ethernet_tx_lso | cx5::ethernet_tx_csum_l4;
        src.metadata.family = 4;
        src.metadata.protocol = 6;
        src.metadata.mss = 1460;
        if (placed) {
            src.pieces = GatherWire::pieces;
            src.keep = GatherWire::keep;
            src.cookie = &gather_cookies[next_cookie % sizeof gather_cookies];
        }
        const unsigned kept = gather_kept;
        uint16_t bytes = 0;
        assert(provider.ethernet_try_transmit(queues, src, bytes) == 0 && bytes == lso_length);
        if (gather_kept != kept) gather_cookies[next_cookie++ % sizeof gather_cookies] = 1;
        return gather_kept != kept;
    };
    auto complete_tx = [&] {
        auto &t = queues.tx[0];
        auto *entry = t.cq.buffer.cpu + (t.consumer & ((1u << Hca::TxQueue::cq_log) - 1)) * 64;
        const uint16_t counter = t.posted_start[t.posted_tail & Hca::TxQueue::posted_mask];
        memset(entry, 0, 64);
        entry[0x3C] = uint8_t(counter >> 8);
        entry[0x3D] = uint8_t(counter);
        entry[0x3F] = uint8_t((cx5::ethernet_cqe_req << 4) | ((t.consumer >> Hca::TxQueue::cq_log) & 1));
        (void)provider.ethernet_tx_service(queues);
    };
    auto &t = queues.tx[0];
    // Off: the frame is copied though it could say where it lies.
    assert(!send(8000, true) && !gather_pieces_asked && provider.ethernet_counters().single_copy_posts == 1);
    complete_tx();
    provider.ethernet_tx_no_copy(true);
    // On: three pieces, one work element of 2 + 4 + 3 segments, the key
    // that reads addresses as they are, and the packet held.
    const uint32_t at = t.producer;
    assert(send(8000, true) && t.gather_posted == 1 && provider.ethernet_counters().no_copy_posts == 1 &&
           provider.ethernet_counters().no_copy_held == 1 && provider.ethernet_counters().single_copy_posts == 1);
    {
        const uint8_t *wqe = t.sq_page.cpu + uint64_t(at & (Hca::TxQueue::sq_blocks - 1)) * cx5::ethernet_wqe_bytes;
        assert((cx5::read_be32(wqe) & 0xff) == 0x0e && (cx5::read_be32(wqe + 4) & 0x3f) == 9);
        assert(t.producer - at == 3);
        uint32_t sum = 0;
        for (unsigned i = 0; i < 3; ++i) {
            const uint8_t *data = wqe + (6 + i) * 16;
            sum += cx5::read_be32(data);
            assert(cx5::read_be32(data + 4) == queues.tx_direct_key);
            assert(cx5::read_be32(data + 8) == 1 && cx5::read_be32(data + 12) == (i << 24));
        }
        assert(sum == 8000);
    }
    assert(!gather_released);
    complete_tx();
    assert(gather_released == 1 && provider.ethernet_counters().no_copy_held == 0 && t.posted_head == t.posted_tail);
    // A frame that cannot say where it lies, one in more pieces than a work
    // element carries, and one with nothing to ask: copied, never kept.
    gather_piece_count = 0;
    assert(!send(8000, true) && provider.ethernet_counters().no_copy_unplaced == 1);
    gather_piece_count = cx5::ethernet_gather_pieces + 1;
    assert(!send(8000, true) && provider.ethernet_counters().no_copy_unplaced == 2);
    gather_piece_count = 3;
    assert(!send(8000, false));
    assert(provider.ethernet_counters().single_copy_posts == 4 && gather_released == 1);
    complete_tx();
    complete_tx();
    complete_tx();
    // Many of them, across every wrap of the ring and of the completion
    // queue, with the most pieces a work element takes: each given back
    // once, in order.
    gather_piece_count = cx5::ethernet_gather_pieces;
    for (uint32_t n = 0; n < 4 * Hca::TxQueue::sq_blocks + 5; ++n) {
        assert(send(8000 + n % 7, true));
        if (n % 3 == 2) {
            complete_tx();
            complete_tx();
            complete_tx();
        }
    }
    while (t.posted_head != t.posted_tail)
        complete_tx();
    assert(gather_released == gather_kept && provider.ethernet_counters().no_copy_held == 0 && !t.errors);
    // The queue in another thread's hands: the send is staged, not as a
    // copy but as the packet and where its payload lies, and whoever has
    // the queue next posts it exactly as the sender would have.
    {
        gather_piece_count = 3;
        const uint64_t referenced = provider.ethernet_counters().no_copy_referenced;
        const uint64_t staged = provider.ethernet_counters().no_copy_staged;
        const uint64_t copies = provider.ethernet_counters().single_copy_posts;
        const uint32_t was = t.producer, gathered = t.gather_posted;
        const unsigned released = gather_released;
        __atomic_store_n(&t.busy, uint8_t(1), __ATOMIC_SEQ_CST);
        assert(send(8000, true) && send(8001, true));
        assert(t.producer == was && t.ring.count() == 2 && provider.ethernet_counters().no_copy_held == 2);
        assert(provider.ethernet_counters().no_copy_referenced == referenced + 2 &&
               provider.ethernet_counters().no_copy_staged == staged);
        // One that cannot say where it lies is staged as a copy, behind them.
        gather_piece_count = 0;
        assert(!send(8000, true) && t.ring.count() == 3 && provider.ethernet_counters().no_copy_staged == staged + 1);
        gather_piece_count = 3;
        __atomic_store_n(&t.busy, uint8_t(0), __ATOMIC_SEQ_CST);
        (void)provider.ethernet_tx_service(queues);
        assert(!t.ring.count() && t.gather_posted == gathered + 2 && t.producer != was &&
               provider.ethernet_counters().single_copy_posts == copies);
        const uint8_t *wqe = t.sq_page.cpu + uint64_t(was & (Hca::TxQueue::sq_blocks - 1)) * cx5::ethernet_wqe_bytes;
        assert((cx5::read_be32(wqe) & 0xff) == 0x0e && (cx5::read_be32(wqe + 4) & 0x3f) == 9);
        assert(cx5::read_be32(wqe + 6 * 16 + 4) == queues.tx_direct_key);
        assert(gather_released == released);
        complete_tx();
        complete_tx();
        complete_tx();
        assert(gather_released == released + 2 && provider.ethernet_counters().no_copy_held == 0 && !t.errors &&
               t.posted_head == t.posted_tail);
    }
    // A full window of them outstanding when the interface stops, and two
    // more staged behind it: the staged ones come back at the stop, the
    // posted ones when the queues are destroyed, none before.
    gather_piece_count = 2;
    for (uint32_t n = 0; n < Hca::TxQueue::slots; ++n)
        assert(send(8000, true));
    assert(provider.ethernet_counters().no_copy_held == int64_t(Hca::TxQueue::slots));
    assert(send(8000, true) && send(8000, true) && t.ring.count() == 2);
    assert(provider.ethernet_counters().no_copy_held == int64_t(Hca::TxQueue::slots) + 2);
    const unsigned stopping = gather_released;
    assert(provider.ethernet_ip_stop(queues));
    assert(gather_released == stopping + 2 &&
           provider.ethernet_counters().no_copy_held == int64_t(Hca::TxQueue::slots));
    const unsigned before = gather_released;
    assert(provider.ethernet_teardown(queues));
    assert(gather_released == before + Hca::TxQueue::slots && gather_released == gather_kept &&
           provider.ethernet_counters().no_copy_held == 0);
    for (uint8_t mark : gather_cookies)
        assert(!mark);
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS provider send without the copy: pieces posted through the direct key, the packet held to its "
         "completion and released once, across ring wraps and at teardown; unplaceable frames are copied");
}

// A producer that is inside its frame copy must never be able to write into a
// slot the next generation reuses. Stop waits for the reservation instead.
static std::mutex slow_mutex;
static std::condition_variable slow_cv;
static bool slow_entered = false, slow_release = false;
struct SlowSource {
    static size_t read(void *context, uint64_t offset, uint8_t *destination, size_t length) {
        {
            std::unique_lock<std::mutex> lock(slow_mutex);
            slow_entered = true;
            slow_cv.notify_all();
            slow_cv.wait(lock, [] { return slow_release; });
        }
        memcpy(destination, static_cast<const uint8_t *>(context) + offset, length);
        return length;
    }
};
// SDET: an EQE is pending when the stop runs, then a drain and a restart.
// After admission is withdrawn the drain must consume nothing and ring
// nothing (so no doorbell can ever land on the EQ teardown is about to
// destroy), the recreation must start at consumer 0 with fresh arm
// generations, and the first arm of the new generation must name the new EQ.
__attribute__((noinline)) static void ethernet_msix_pending_stop_restart() {
    reset();
    Hca hca;
    hca.user_queues_requested = true;
    AppleProvider provider;
    assert(hca.start() && hca.configure_ethernet_mtu(9000) && provider.prepare(hca));
    provider.ethernet_set_vectors(7, 0xff);
    Hca::EthernetQueues queues;
    assert(provider.ethernet_create(queues) && queues.eq_live[0]);
    assert(provider.ethernet_ip_start(queues, 9000));
    assert(provider.ethernet_arm(queues, true, true));
    auto *eqe = queues.eq_buffer[0].cpu;
    memset(eqe, 0, 64);
    cx5::write_be32(eqe + 56, queues.rx[0].cq.object.id);
    eqe[63] = 0;
    bool rx = false, tx = false;
    assert(provider.ethernet_eq_drain(queues, rx, tx) == 1 && rx && !tx);
    // A second EQE is pending exactly when the administrative stop lands.
    memset(eqe + 64, 0, 64);
    cx5::write_be32(eqe + 64 + 56, queues.rx[0].cq.object.id);
    eqe[64 + 63] = 0;
    const uint32_t old_eq = queues.eq[0].id;
    assert(provider.ethernet_ip_stop(queues));
    const unsigned db = sim.doorbells;
    const uint8_t *bar = reinterpret_cast<const uint8_t *>(sim.uar.words.data());
    const uint32_t r40 = cx5::read_be32(bar + 0x40), r48 = cx5::read_be32(bar + 0x48);
    rx = tx = true;
    assert(provider.ethernet_eq_drain(queues, rx, tx) == 0 && !rx && !tx);
    assert(queues.eq_consumer[0] == 1 && queues.rx[0].cq.arm_sn == 1); // pending EQE untouched
    assert(sim.doorbells == db && cx5::read_be32(bar + 0x40) == r40 && cx5::read_be32(bar + 0x48) == r48);
    assert(!provider.ethernet_arm(queues, true, true)); // and arm is closed too
    assert(sim.doorbells == db && cx5::read_be32(bar + 0x40) == r40 && cx5::read_be32(bar + 0x48) == r48);
    assert(provider.ethernet_teardown(queues)); // EQ destroyed with the EQE inside
    rx = tx = true;
    assert(provider.ethernet_eq_drain(queues, rx, tx) == 0 && !rx && !tx);
    assert(sim.doorbells == db);
    // Restart: the new generation starts from consumer 0 with fresh arm
    // generations and arms the new EQ, not the destroyed one.
    assert(provider.ethernet_create(queues) && queues.eq_live[0]);
    assert(queues.eq[0].id != old_eq && queues.eq_consumer[0] == 0 && queues.rx[0].cq.arm_sn == 0 &&
           queues.tx[0].cq.arm_sn == 0);
    assert(provider.ethernet_ip_start(queues, 9000));
    rx = tx = true;
    assert(provider.ethernet_eq_drain(queues, rx, tx) == 0 && !rx && !tx); // no stale EQE
    assert(queues.eq_consumer[0] == 0 && sim.doorbells == db);
    assert(provider.ethernet_arm(queues, true, true));
    assert(cx5::read_be32(bar + 0x40) == (queues.eq[0].id << 24));
    assert(provider.ethernet_ip_stop(queues) && provider.ethernet_teardown(queues));
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS Ethernet MSI-X stop with a pending EQE: closed drain and arm ring nothing, teardown with an EQE inside, "
         "restart at consumer 0 arming the new EQ");
}

// SDET: 12 provider generations (create, start, arm, drain, re-arm, stop,
// teardown) on one reused struct. Objects, buffers, EQ consumer and arm
// generations must return to baseline every time.
__attribute__((noinline)) static void ethernet_msix_provider_generations() {
    reset();
    Hca hca;
    hca.user_queues_requested = true;
    AppleProvider provider;
    assert(hca.start() && hca.configure_ethernet_mtu(9000) && provider.prepare(hca));
    provider.ethernet_set_vectors(7, 0xff);
    Hca::EthernetQueues queues;
    const size_t objects = sim.objects.size();
    const unsigned buffers = sim.buffers;
    for (unsigned gen = 0; gen < 12; ++gen) {
        assert(provider.ethernet_create(queues) && queues.eq_live[0]);
        assert(queues.eq_consumer[0] == 0 && queues.rx[0].cq.arm_sn == 0 && queues.tx[0].cq.arm_sn == 0);
        assert(provider.ethernet_ip_start(queues, 9000));
        assert(provider.ethernet_arm(queues, true, true));
        auto *eqe = queues.eq_buffer[0].cpu;
        memset(eqe, 0, 64);
        cx5::write_be32(eqe + 56, queues.tx[0].cq.object.id);
        eqe[63] = 0;
        bool rx = true, tx = false;
        assert(provider.ethernet_eq_drain(queues, rx, tx) == 1 && !rx && tx);
        assert(queues.eq_consumer[0] == 1 && queues.tx[0].cq.arm_sn == 1 && queues.rx[0].cq.arm_sn == 0);
        assert(provider.ethernet_arm(queues, true, true));
        assert(cx5::read_be32(queues.tx[0].cq.buffer.cpu + cx5::ethernet_queue_page_bytes + 4) == 0x10000000u);
        assert(provider.ethernet_ip_stop(queues) && provider.ethernet_teardown(queues));
        assert(sim.objects.size() == objects && sim.buffers == buffers);
    }
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS Ethernet MSI-X provider generations: 12 admitted generations arm, drain and unwind with objects, "
         "buffers, consumer and generations back to baseline");
}

// SDET: arm under transient eth_lock_ contention. The split invariant, part
// (a): a failed arm is not harmless like a skipped drain - the CQ stays
// unarmed until the 50 ms watchdog (measured as ~7 arm failures/s and a 3x
// receive throughput loss under ordinary TX load), so ethernet_arm WAITS for
// eth_lock_ instead of trying it. With the interface admitted and another
// thread holding eth_lock_ for a bounded batch, arm must wait and then arm
// exactly once. The drain now waits too (the lost-wakeup fix): with nothing
// pending it still returns 0, but only after the wait; see
// ethernet_wake_drain_waits_for_pending_eqe for the case that matters, a
// pending EQE behind the same holder.
__attribute__((noinline)) static void ethernet_msix_arm_waits_when_busy() {
    reset();
    Hca hca;
    hca.user_queues_requested = true;
    AppleProvider provider;
    assert(hca.start() && hca.configure_ethernet_mtu(9000) && provider.prepare(hca));
    provider.ethernet_set_vectors(7, 0xff);
    Hca::EthernetQueues queues;
    assert(provider.ethernet_create(queues) && queues.eq_live[0]);
    assert(provider.ethernet_ip_start(queues, 9000));
    // Capture the Ethernet data lock: ethernet_arm waits on it and nothing else.
    std::vector<IOLock *> seen;
    test_lock_attempt = [&](IOLock *lock) {
        seen.push_back(lock);
    };
    assert(provider.ethernet_arm(queues, true, true));
    test_lock_attempt = nullptr;
    assert(seen.size() == 1 && seen[0]);
    IOLock *ethernet_lock = seen[0];
    const uint8_t *bar = reinterpret_cast<const uint8_t *>(sim.uar.words.data());
    assert(sim.doorbells + sim.eth2_writes == 4u); // one arm: two RX CQ arms, TX CQ arm, EQ arm
    // A completion arrives and is drained before the contention window: the
    // RX CQ now carries generation 1, which the contended arm must record.
    auto *eqe = queues.eq_buffer[0].cpu;
    memset(eqe, 0, 64);
    cx5::write_be32(eqe + 56, queues.rx[0].cq.object.id);
    eqe[63] = 0;
    bool rx = false, tx = false;
    assert(provider.ethernet_eq_drain(queues, rx, tx) == 1 && rx && !tx);
    assert(queues.eq_consumer[0] == 1 && queues.rx[0].cq.arm_sn == 1 && !queues.tx[0].cq.arm_sn);
    std::promise<void> acquired;
    std::thread holder([&] {
        IOLockLock(ethernet_lock);
        acquired.set_value();
        std::this_thread::sleep_for(std::chrono::milliseconds(50)); // a bounded batch
        IOLockUnlock(ethernet_lock);
    });
    const auto t0 = std::chrono::steady_clock::now();
    acquired.get_future().wait();
    const unsigned db = sim.doorbells, dbx = sim.eth2_writes;
    const uint32_t r48 = cx5::read_be32(bar + 0x48);
    // The wake fix made this drain wait for eth_lock_ too. Nothing is pending
    // here, so the wait ends empty: it must consume nothing and ring nothing.
    rx = true;
    tx = true;
    assert(provider.ethernet_eq_drain(queues, rx, tx) == 0 && !rx && !tx);
    assert(sim.doorbells == db);
    // The arm must wait for the holder instead of failing closed.
    const bool armed = provider.ethernet_arm(queues, true, true);
    const auto waited =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    holder.join();
    assert(armed);                         // admitted: wait, then arm
    assert(waited >= 40 && waited < 5000); // it waited for the 50 ms batch
    assert(sim.doorbells + sim.eth2_writes ==
           db + dbx + 4u); // two RX CQ arms, TX CQ arm, EQ arm: none lost, none doubled
    assert(queues.rx[0].cq.arm_sn == 1 && !queues.tx[0].cq.arm_sn); // the arm consumed no event
    assert(cx5::read_be32(queues.rx[0].cq.buffer.cpu + cx5::ethernet_queue_page_bytes + 4) ==
           0x10000000u); // gen 1 recorded
    assert(cx5::read_be32(queues.tx[0].cq.buffer.cpu + cx5::ethernet_queue_page_bytes + 4) == 0u);
    assert(cx5::read_be32(bar + 0x40) == (1u | (queues.eq[0].id << 24))); // EQ re-armed at consumer 1
    assert(cx5::read_be32(bar + 0x48) == r48);
    // The uncontended path still works after the wait: drain, then re-arm.
    eqe = queues.eq_buffer[0].cpu + 64; // the next producer slot
    memset(eqe, 0, 64);
    cx5::write_be32(eqe + 56, queues.rx[0].cq.object.id);
    eqe[63] = 0;
    rx = tx = false;
    assert(provider.ethernet_eq_drain(queues, rx, tx) == 1 && rx && !tx);
    assert(queues.eq_consumer[0] == 2 && queues.rx[0].cq.arm_sn == 2);
    assert(provider.ethernet_arm(queues, true, true));
    assert(cx5::read_be32(queues.rx[0].cq.buffer.cpu + cx5::ethernet_queue_page_bytes + 4) == 0x20000000u);
    assert(cx5::read_be32(bar + 0x40) == (2u | (queues.eq[0].id << 24)));
    assert(provider.ethernet_ip_stop(queues) && provider.ethernet_teardown(queues));
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS Ethernet arm under transient eth_lock_ contention: arm waits for a bounded holder and arms exactly "
         "once, and an empty drain now waits too and still consumes and rings nothing");
}

// SDET: the split invariant, part (b). Waiting is only correct while the
// interface is admitted: once ip_stop has withdrawn admission and quiesced
// the queues, arm must return false and write no doorbell, both at the
// admission gate and (see ethernet_arm_admission_race) at the re-check under
// eth_lock_. A pending EQE must ride out teardown untouched.
__attribute__((noinline)) static void ethernet_msix_arm_closed_after_stop() {
    reset();
    Hca hca;
    hca.user_queues_requested = true;
    AppleProvider provider;
    assert(hca.start() && hca.configure_ethernet_mtu(9000) && provider.prepare(hca));
    provider.ethernet_set_vectors(7, 0xff);
    Hca::EthernetQueues queues;
    assert(provider.ethernet_create(queues) && queues.eq_live[0]);
    assert(provider.ethernet_ip_start(queues, 9000));
    assert(provider.ethernet_arm(queues, true, true));
    auto *eqe = queues.eq_buffer[0].cpu;
    memset(eqe, 0, 64);
    cx5::write_be32(eqe + 56, queues.rx[0].cq.object.id);
    eqe[63] = 0;
    bool rx = false, tx = false;
    assert(provider.ethernet_eq_drain(queues, rx, tx) == 1 && rx && !tx); // generation 1 pending re-arm
    eqe = queues.eq_buffer[0].cpu + 64; // a second event is pending when the stop lands
    memset(eqe, 0, 64);
    cx5::write_be32(eqe + 56, queues.rx[0].cq.object.id);
    eqe[63] = 0;
    assert(provider.ethernet_ip_stop(queues));
    const uint8_t *bar = reinterpret_cast<const uint8_t *>(sim.uar.words.data());
    const unsigned db = sim.doorbells;
    const uint32_t r40 = cx5::read_be32(bar + 0x40), r48 = cx5::read_be32(bar + 0x48);
    const uint32_t rword = cx5::read_be32(queues.rx[0].cq.buffer.cpu + cx5::ethernet_queue_page_bytes + 4);
    for (unsigned i = 0; i < 3; ++i) {
        assert(!provider.ethernet_arm(queues, true, true)); // quiesced: false, never waits
        rx = true;
        tx = true;
        assert(provider.ethernet_eq_drain(queues, rx, tx) == 0 && !rx && !tx);
    }
    assert(sim.doorbells == db && cx5::read_be32(bar + 0x40) == r40 && cx5::read_be32(bar + 0x48) == r48);
    assert(queues.eq_consumer[0] == 1 && queues.rx[0].cq.arm_sn == 1 && !queues.tx[0].cq.arm_sn);
    assert(cx5::read_be32(queues.rx[0].cq.buffer.cpu + cx5::ethernet_queue_page_bytes + 4) == rword);
    assert(provider.ethernet_teardown(queues)); // EQ destroyed with the pending EQE inside
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS Ethernet arm closed after ip_stop: repeated arms return false with no doorbell and the pending EQE "
         "rides out teardown untouched");
}

// SDET: arm must fail closed on the same admission race the drain defends
// against. The provider documents (ethernet_eq_drain, ethernet_tx_service):
// "stop withdraws admission before it takes this lock, so a path that was
// preempted on the way in cannot touch a queue that is already stopping".
// Simulate exactly that window with the existing lock hook: the arm clears
// the admission check, is then preempted while a full stop runs to completion
// on the same lock, and finally reaches its blocking acquisition of
// eth_lock_. Waiting is only safe because ethernet_arm re-checks admission
// under that lock: fail-closed requires false and no doorbell after a stop
// the preempted arm never saw.
__attribute__((noinline)) static void ethernet_arm_admission_race() {
    reset();
    Hca hca;
    hca.user_queues_requested = true;
    AppleProvider provider;
    assert(hca.start() && hca.configure_ethernet_mtu(9000) && provider.prepare(hca));
    provider.ethernet_set_vectors(7, 0xff);
    Hca::EthernetQueues queues;
    assert(provider.ethernet_create(queues) && queues.eq_live[0]);
    assert(provider.ethernet_ip_start(queues, 9000));
    std::vector<IOLock *> seen;
    test_lock_attempt = [&](IOLock *lock) {
        seen.push_back(lock);
    };
    assert(provider.ethernet_arm(queues, true, true));
    test_lock_attempt = nullptr;
    assert(seen.size() == 1 && seen[0]);
    IOLock *ethernet_lock = seen[0];
    const uint8_t *bar = reinterpret_cast<const uint8_t *>(sim.uar.words.data());
    const unsigned db = sim.doorbells;
    const uint32_t r20 = cx5::read_be32(bar + 0x20), r24 = cx5::read_be32(bar + 0x24);
    const uint32_t r40 = cx5::read_be32(bar + 0x40), r48 = cx5::read_be32(bar + 0x48);
    // The preempted arm: admission is read as open, then the whole stop runs
    // (withdraw + take eth_lock_ + quiesce + release) before the try-lock.
    bool raced = false;
    test_lock_attempt = [&](IOLock *lock) {
        if (!raced && lock == ethernet_lock) {
            raced = true;
            (void)provider.ethernet_ip_stop(queues);
        }
    };
    const bool armed = provider.ethernet_arm(queues, true, true);
    test_lock_attempt = nullptr;
    const bool closed = !armed && sim.doorbells == db && cx5::read_be32(bar + 0x20) == r20 &&
                        cx5::read_be32(bar + 0x24) == r24 && cx5::read_be32(bar + 0x40) == r40 &&
                        cx5::read_be32(bar + 0x48) == r48;
    fprintf(stderr,
            "DEFECT ethernet_arm admission race: returned=%d doorbells %u->%u "
            "arm word 0x%08x->0x%08x EQ arm 0x%08x->0x%08x (after a completed stop; "
            "drain/tx_service would have failed closed)\n",
            int(armed), db, unsigned(sim.doorbells), r20, cx5::read_be32(bar + 0x20), r40, cx5::read_be32(bar + 0x40));
    assert(closed); // fail closed after admission was withdrawn, like ethernet_eq_drain
    assert(provider.ethernet_teardown(queues));
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS Ethernet arm fail-closed on the admission race");
}

// SDET: arm against ordinary TX contention - the hardware condition that made
// the old try-lock a defect (~7 arm failures/s while the TX pump held
// eth_lock_ for a batch, arming nothing until the watchdog). One thread runs
// the real transmit service: queue frames, write "hardware" TX completions,
// then ethernet_tx_service holds/releases eth_lock_ posting a batch. The
// other thread runs the workloop body - one RX and one TX completion
// delivered, drain, then arm both directions. Over N iterations every arm
// must succeed (it waits, never fails closed), both CQ generations must
// advance exactly once per iteration with the pass's arm recording them, and
// the doorbell total must equal 4 per pass (one EQ CI store plus three arm
// rings) plus one per TX post, exactly: none lost, none duplicated. Only
// these two threads are live; the EQ ring is touched only by the pass thread
// and the TX CQ ring only by the thread that polls it, exactly what the owner
// phase orders. Built under ASan/UBSan; the binary runs under an external
// timeout, so a lost wakeup or a deadlock shows up as a hang, not a pass.
__attribute__((noinline)) static void ethernet_arm_tx_contention() {
    reset();
    Hca hca;
    hca.user_queues_requested = true;
    AppleProvider provider;
    assert(hca.start() && hca.configure_ethernet_mtu(9000) && provider.prepare(hca));
    provider.ethernet_set_vectors(3, 0xff);
    Hca::EthernetQueues queues;
    assert(provider.ethernet_create(queues) && queues.eq_live[0]);
    assert(provider.ethernet_ip_start(queues, 9000));
    uint8_t wire[60];
    memset(wire, 0, sizeof wire);
    const uint8_t broadcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    memcpy(wire, broadcast, 6);
    memcpy(wire + 6, hca.mac, 6);
    wire[12] = 0x08;
    wire[13] = 0x06;
    auto complete_tx = [&](uint32_t at) { // one hardware-style TX CQE
        auto *entry = queues.tx[0].cq.buffer.cpu + (at & ((1u << Hca::TxQueue::cq_log) - 1)) * 64;
        const uint16_t counter = queues.tx[0].posted_start[at & Hca::TxQueue::posted_mask];
        memset(entry, 0, 64);
        entry[0x3C] = uint8_t(counter >> 8);
        entry[0x3D] = uint8_t(counter);
        entry[0x3F] = uint8_t((cx5::ethernet_cqe_req << 4) | ((at >> Hca::TxQueue::cq_log) & 1));
    };
    constexpr unsigned tx_rounds = 400, frames_per_round = 4, passes = 2000;
    const unsigned db0 = sim.doorbells, db0x = sim.eth2_writes;
    std::atomic<unsigned> arms{0};
    std::thread tx([&] {
        for (unsigned round = 0; round < tx_rounds; ++round) {
            // The wire completed everything posted: the window reopens.
            for (uint32_t at = queues.tx[0].completed; at < queues.tx[0].sent; ++at)
                complete_tx(at);
            uint16_t bytes = 0;
            for (unsigned f = 0; f < frames_per_round; ++f) {
                wire[59] = uint8_t(round);
                int result = 0;
                do {
                    result = provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes);
                    if (result == ENOBUFS) {
                        // A saturated FIFO is drained only by this thread's own pump:
                        // the round's completions are already written, so a service
                        // pass opens the window and the retry makes progress.
                        (void)provider.ethernet_tx_service(queues);
                        std::this_thread::yield();
                    }
                } while (result == ENOBUFS);
                assert(result == 0 && bytes == 60);
            }
            (void)provider.ethernet_tx_service(queues); // the batch that contends
        }
    });
    std::thread pass([&] {
        const auto inject = [&](uint32_t at, uint32_t cqn) { // one hardware-style EQE
            auto *e = queues.eq_buffer[0].cpu + (at & 31) * 64;
            memset(e, 0, 64);
            cx5::write_be32(e + 56, cqn);
            e[1] = 0;
            e[63] = uint8_t((at >> 5) & 1); // the owner phase this consumer index expects
        };
        const auto t0 = std::chrono::steady_clock::now();
        for (unsigned k = 1; k <= passes; ++k) {
            // The wire delivers one completion per CQ. Only this thread
            // touches the EQ ring, so the producer slots are plain memory.
            inject(queues.eq_consumer[0], queues.rx[0].cq.object.id);
            inject(queues.eq_consumer[0] + 1, queues.tx[0].cq.object.id);
            unsigned consumed = 0;
            bool rx = false, tx_r = false;
            while (!(consumed = provider.ethernet_eq_drain(queues, rx, tx_r)))
                std::this_thread::yield(); // a busy drain is retried, exactly as the workloop does
            assert(consumed == 2 && rx && tx_r);
            assert(provider.ethernet_arm(queues, true, true));                  // every arm succeeds: it waits
            assert(queues.rx[0].cq.arm_sn == k && queues.tx[0].cq.arm_sn == k); // exactly one per arm
            const uint32_t rx_word = cx5::read_be32(queues.rx[0].cq.buffer.cpu + cx5::ethernet_queue_page_bytes + 4);
            const uint32_t tx_word = cx5::read_be32(queues.tx[0].cq.buffer.cpu + cx5::ethernet_queue_page_bytes + 4);
            assert(rx_word >> 28 == (k & 3u) && tx_word >> 28 == (k & 3u)); // this pass's generation recorded
            assert(queues.eq_consumer[0] == 2u * k);
            ++arms;
        }
        // Bounded waiting: every holder keeps eth_lock_ for one batch, so the
        // loop finishes long before any 50 ms watchdog could matter.
        assert(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count() <
               10000);
    });
    tx.join();
    pass.join();
    assert(arms == passes);
    assert(!queues.tx[0].fault && !queues.tx[0].errors);
    // Quiet the queue deterministically: complete what the last rounds left
    // posted, pump what is still queued, and nothing rings a doorbell again.
    for (;;) {
        (void)provider.ethernet_tx_service(queues);
        for (uint32_t at = queues.tx[0].completed; at < queues.tx[0].sent; ++at)
            complete_tx(at);
        if (!queues.tx[0].ring.count() && queues.tx[0].completed == queues.tx[0].sent) break;
    }
    assert(queues.tx[0].sent == tx_rounds * frames_per_round && queues.tx[0].completed == queues.tx[0].sent &&
           queues.tx[0].done_packets == queues.tx[0].sent && queues.tx[0].done_bytes == queues.tx[0].sent * 60);
    // Each pass rang one EQ CI store plus four arm rings (two receive CQs, the
    // transmit CQ and the EQ), each post rang its one doorbell: exact, none
    // lost, none duplicated.
    assert(sim.doorbells + sim.eth2_writes == db0 + db0x + 5u * passes + queues.tx[0].sent);
    const uint8_t *bar = reinterpret_cast<const uint8_t *>(sim.uar.words.data());
    assert(cx5::read_be32(bar + 0x40) == ((2u * passes & 0xffffff) | (queues.eq[0].id << 24)));
    const unsigned db = sim.doorbells;
    assert(provider.ethernet_ip_stop(queues));
    assert(!provider.ethernet_arm(queues, true, true)); // quiesce closes the arm again
    assert(!provider.ethernet_tx_service(queues));
    assert(sim.doorbells == db);
    assert(provider.ethernet_teardown(queues) && provider.dispose() && hca.stop() && !sim.buffers &&
           sim.objects.empty());
    puts("PASS Ethernet arm under TX-service contention: every arm waits and succeeds, both generations advance "
         "exactly once per pass, doorbells exactly 5 per drain-and-arm pass plus 1 per post, quiesce closes it again");
}

// SDET round 2: the re-arm loop. The interrupt/workloop pass is exactly
// "drain, then arm the directions the drain reported" with a try-lock on both
// sides, so a real system runs it concurrently with completion arrival and
// with teardown. RearmRig runs that loop on a worker thread against the
// provider's lock-safe surface; the test thread plays the hardware, injecting
// one EQE at the producer slot under eth_lock_ with the owner phase the next
// drain expects. A pass that consumed events re-arms until the try-lock
// succeeds (a skipped arm is a lost wakeup), so each non-empty pass costs
// exactly one EQ CI store plus one CQ arm per reported direction plus the EQ
// arm, and the doorbell count is asserted exactly. sim.doorbells is observed
// while the worker rings doorbells, which is why DoorbellCount is atomic.
struct RearmRig {
    Hca hca;
    AppleProvider provider;
    Hca::EthernetQueues queues;
    const uint8_t *bar = nullptr;
    IOLock *eth = nullptr;
    std::thread loop;
    std::atomic<std::thread::id> loop_id{};
    std::atomic<bool> halting{false}, in_arm_gap{false};
    std::atomic<unsigned> drained{0}, arms{0}, arm_retries{0}, trap_hits{0};
    std::atomic<uint32_t> trap_cqn{0};
    bool ip_live = false;
    explicit RearmRig(unsigned vector) {
        reset();
        hca.user_queues_requested = true;
        assert(hca.attach_and_start(nullptr, nullptr) && hca.configure_ethernet_mtu(9000) && provider.prepare(hca));
        provider.ethernet_set_vectors(uint8_t(vector), 0xff);
        assert(provider.ethernet_create(queues) && queues.eq_live[0]);
        assert(provider.ethernet_ip_start(queues, 9000));
        ip_live = true;
        std::vector<IOLock *> seen;
        test_lock_attempt = [&](IOLock *lock) {
            seen.push_back(lock);
        };
        assert(provider.ethernet_arm(queues, true, true));
        test_lock_attempt = nullptr;
        assert(seen.size() == 1 && seen[0]);
        eth = seen[0];
        bar = reinterpret_cast<const uint8_t *>(sim.uar.words.data());
    }
    uint32_t reg(uint64_t off) const { return cx5::read_be32(bar + off); }
    static uint32_t arm_word(const HardwareCQ &c) {
        return cx5::read_be32(c.buffer.cpu + cx5::ethernet_queue_page_bytes + 4);
    }
    // One hardware-style EQE at the producer slot, written under eth_lock_ so
    // it lands atomically between drain reads.
    void inject(uint32_t cqn) {
        IOLockLock(eth);
        auto *e = queues.eq_buffer[0].cpu + (queues.eq_consumer[0] & 31) * 64;
        memset(e, 0, 64);
        cx5::write_be32(e + 56, cqn);
        e[1] = 0;
        e[63] = uint8_t((queues.eq_consumer[0] >> 5) & 1);
        IOLockUnlock(eth);
    }
    // The while-loop body the workloop source runs every interrupt.
    void run() {
        while (!halting.load()) {
            bool rx = false, tx = false;
            const unsigned n = provider.ethernet_eq_drain(queues, rx, tx);
            if (!n) {
                std::this_thread::yield();
                continue;
            }
            drained += n;
            in_arm_gap = true;
            while (!provider.ethernet_arm(queues, rx, tx)) {
                if (halting.load()) {
                    in_arm_gap = false;
                    return;
                }
                ++arm_retries;
                std::this_thread::yield();
            }
            in_arm_gap = false;
            ++arms;
        }
    }
    void start() {
        test_lock_attempt = [this](IOLock *lock) {
            if (lock != eth || std::this_thread::get_id() != loop_id.load() || !in_arm_gap.load()) return;
            const uint32_t cqn = trap_cqn.exchange(0u); // fires inside ethernet_arm's try-lock
            if (!cqn) return;
            inject(cqn);
            ++trap_hits;
        };
        loop = std::thread([this] { run(); });
        loop_id = loop.get_id();
    }
    // A pass is only finished when its re-arm landed: waiting on the arm
    // count too keeps halt() and the test thread from racing the last pass.
    bool wait_drained(unsigned want) {
        for (unsigned spin = 0; spin < 20000000u && (drained.load() < want || arms.load() < want); ++spin)
            std::this_thread::yield();
        return drained.load() >= want && arms.load() >= want;
    }
    void halt() {
        halting = true;
        if (loop.joinable()) loop.join();
        test_lock_attempt = nullptr;
    }
    void finish() {
        halt();
        if (ip_live) {
            assert(provider.ethernet_ip_stop(queues));
            ip_live = false;
        }
        assert(provider.ethernet_teardown(queues) && !queues.eq_live[0]);
        assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    }
};

// 64 RX completions, one in flight at a time, through 64 loop passes. The EQ
// consumer crosses the 32-entry owner-phase boundary; every completion earns
// exactly one arm generation, one CQ doorbell and one EQ arm, so 192
// doorbells and consumer/arm/EQ registers must all agree at the end.
__attribute__((noinline)) static void ethernet_msix_rearm_loop_rx() {
    RearmRig rig(5);
    const unsigned db0 = sim.doorbells, db0x = sim.eth2_writes;
    rig.start();
    for (unsigned k = 1; k <= 64; ++k) {
        rig.inject(rig.queues.rx[0].cq.object.id);
        assert(rig.wait_drained(k));
    }
    rig.halt();
    assert(rig.drained == 64u && rig.arms == 64u);
    assert(rig.queues.eq_consumer[0] == 64 && rig.queues.rx[0].cq.arm_sn == 64 && !rig.queues.tx[0].cq.arm_sn);
    assert(sim.doorbells + sim.eth2_writes == db0 + db0x + 4u * 64u); // per pass: EQ CI store, two RX CQ arms, EQ arm
    assert(rig.reg(0x48) == (64u | (rig.queues.eq[0].id << 24)) &&
           rig.reg(0x40) == (64u | (rig.queues.eq[0].id << 24)));
    rig.finish();
    puts("PASS Ethernet MSI-X re-arm loop (RX): 64 events through 64 concurrent passes, phase boundary at 32, every "
         "generation and doorbell accounted for");
}

// 21 RX and 19 TX completions through the same loop with nonzero per-direction
// consumers: each CQ must land at its own generation, the final arm words
// must carry the (sn&3) generation each direction earned with its own
// consumer, and the doorbell count must be exact while the main thread reads
// sim.doorbells concurrently (the atomic DoorbellCount).
__attribute__((noinline)) static void ethernet_msix_rearm_loop_txrx() {
    RearmRig rig(9);
    rig.queues.rx[0].consumer = 0x112233;
    rig.queues.tx[0].consumer = 0x445566;
    const unsigned db0 = sim.doorbells, db0x = sim.eth2_writes;
    rig.start();
    for (unsigned k = 0; k < 38; ++k) { // 19 alternating pairs, then two lone RX
        rig.inject(k % 2 ? rig.queues.tx[0].cq.object.id : rig.queues.rx[0].cq.object.id);
        assert(rig.wait_drained(k + 1));
        if (k == 19) assert(sim.doorbells > db0); // observed while the worker is ringing
    }
    rig.inject(rig.queues.rx[0].cq.object.id);
    assert(rig.wait_drained(39));
    rig.inject(rig.queues.rx[0].cq.object.id);
    assert(rig.wait_drained(40));
    rig.halt();
    assert(rig.drained == 40u && rig.arms == 40u);
    assert(rig.queues.eq_consumer[0] == 40 && rig.queues.rx[0].cq.arm_sn == 21 && rig.queues.tx[0].cq.arm_sn == 19);
    assert(rig.arm_word(rig.queues.rx[0].cq) == 0x10112233u); // sn 21&3=1 with the RX consumer
    assert(rig.arm_word(rig.queues.tx[0].cq) == 0x30445566u); // sn 19&3=3 with the TX consumer
    // Every pass rings one EQ CI store, one CQ arm and one EQ arm; an RX
    // pass rings the second receive CQ as well (21 of the 40 are RX).
    assert(sim.doorbells + sim.eth2_writes == db0 + db0x + 3u * 40u + 21u);
    rig.finish();
    puts("PASS Ethernet MSI-X re-arm loop (TX+RX): mixed directions keep separate generations, consumers and arm "
         "words, doorbells exact under concurrent counting");
}

// The completion-during-re-arm race, made deterministic: the rig hook fires
// inside ethernet_arm's try-lock on the loop thread (in_arm_gap is true only
// between a non-empty drain and its completed arm), so the injected TX EQE
// lands exactly after the drain saw the ring empty and before the arm record
// is written. The arm must not swallow it: the next pass consumes it, earns
// its own generation, and both events are armed away in order.
__attribute__((noinline)) static void ethernet_msix_rearm_loop_completion_during_rearm() {
    RearmRig rig(11);
    const unsigned db0 = sim.doorbells, db0x = sim.eth2_writes;
    rig.start();
    rig.trap_cqn = rig.queues.tx[0].cq.object.id;
    rig.inject(rig.queues.rx[0].cq.object.id);
    assert(rig.wait_drained(1));
    assert(rig.wait_drained(2));
    rig.halt();
    assert(rig.trap_hits == 1u && rig.drained == 2u && rig.arms == 2u);
    assert(rig.queues.eq_consumer[0] == 2 && rig.queues.rx[0].cq.arm_sn == 1 && rig.queues.tx[0].cq.arm_sn == 1);
    assert(rig.arm_word(rig.queues.tx[0].cq) == 0x10000000u);
    assert(sim.doorbells + sim.eth2_writes == db0 + db0x + 7u); // drain(1)+arm(3, RX)+drain(1)+arm(2, TX)
    assert(rig.reg(0x40) == (2u | (rig.queues.eq[0].id << 24)) && rig.reg(0x48) == (2u | (rig.queues.eq[0].id << 24)));
    rig.finish();
    puts("PASS Ethernet MSI-X completion during re-arm: EQE injected inside the arm try-lock is not lost and earns its "
         "own generation");
}

// The loop is still spinning when the administrative stop lands. Admission
// closes under eth_lock_; two EQEs written afterwards by the "hardware" must
// stay unconsumed, no doorbell may ever ring again, and a direct arm from the
// test thread must fail closed. Teardown then disposes with two pending EQEs.
__attribute__((noinline)) static void ethernet_msix_rearm_loop_stop_under_load() {
    RearmRig rig(13);
    rig.start();
    for (unsigned k = 1; k <= 8; ++k) {
        rig.inject(rig.queues.rx[0].cq.object.id);
        assert(rig.wait_drained(k));
    }
    assert(rig.arms == 8u);
    assert(rig.provider.ethernet_ip_stop(rig.queues));
    rig.ip_live = false;
    rig.inject(rig.queues.rx[0].cq.object.id); // the hardware does not know yet
    rig.inject(rig.queues.rx[0].cq.object.id);
    const unsigned db = sim.doorbells, dbx = sim.eth2_writes;
    for (unsigned spin = 0; spin < 200000u; ++spin) {
        assert(sim.doorbells + sim.eth2_writes == db + dbx && rig.drained.load() == 8u);
        std::this_thread::yield();
    }
    assert(!rig.provider.ethernet_arm(rig.queues, true, true));
    assert(sim.doorbells + sim.eth2_writes == db + dbx);
    rig.halt();
    assert(rig.drained == 8u && rig.arms == 8u && rig.queues.eq_consumer[0] == 8 && rig.queues.rx[0].cq.arm_sn == 8);
    assert(rig.provider.ethernet_teardown(rig.queues) && !rig.queues.eq_live[0]);
    assert(rig.provider.dispose() && rig.hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS Ethernet MSI-X re-arm loop stop under load: closed drain and arm keep the loop silent, pending EQEs "
         "ride out teardown, loop exits with everything quiesced");
}

// ---------------------------------------------------------------------------
// SDET: lost-wakeup fix (drain waits for eth_lock_, the interrupt action
// re-arms on an empty drain, an unnamed queue, or a skipped service pass).
// The driver action itself is not fakeable offline, so these exercise the
// provider invariants the re-arm decisions rely on: (1) a drain never
// reports "no events" while an event is pending behind a bounded eth_lock_
// holder; (2) after stop or quiesce a drain and the empty-drain re-arm are
// closed and touch nothing; (3) re-arming with no new event is observably
// idempotent, so re-arming every pass is safe; (4) the wait stays correct
// and bounded against the real ethernet_tx_service contention.
// ---------------------------------------------------------------------------

// (1) A bounded holder owns eth_lock_ while an EQE lands. The old try-lock
// drain returned 0 and the action treated that as "no event": the wakeup was
// lost until the 50 ms watchdog. The drain must wait, then consume that EQE
// exactly once - its CI store only - and never report 0.
__attribute__((noinline)) static void ethernet_wake_drain_waits_for_pending_eqe() {
    reset();
    Hca hca;
    hca.user_queues_requested = true;
    AppleProvider provider;
    assert(hca.start() && hca.configure_ethernet_mtu(9000) && provider.prepare(hca));
    provider.ethernet_set_vectors(7, 0xff);
    Hca::EthernetQueues queues;
    assert(provider.ethernet_create(queues) && queues.eq_live[0]);
    assert(provider.ethernet_ip_start(queues, 9000));
    // Capture the Ethernet data lock: the drain waits on this lock now.
    std::vector<IOLock *> seen;
    test_lock_attempt = [&](IOLock *lock) {
        seen.push_back(lock);
    };
    assert(provider.ethernet_arm(queues, true, true));
    test_lock_attempt = nullptr;
    assert(seen.size() == 1 && seen[0]);
    IOLock *ethernet_lock = seen[0];
    const uint8_t *bar = reinterpret_cast<const uint8_t *>(sim.uar.words.data());
    const unsigned db = sim.doorbells, dbx = sim.eth2_writes;
    std::promise<void> acquired;
    std::thread holder([&] {
        IOLockLock(ethernet_lock);
        acquired.set_value();
        std::this_thread::sleep_for(std::chrono::milliseconds(60)); // a bounded batch
        IOLockUnlock(ethernet_lock);
    });
    acquired.get_future().wait();
    // The wire delivers while the lock is held: exactly the wakeup the old
    // try-lock drain dropped on the floor.
    auto *eqe = queues.eq_buffer[0].cpu;
    memset(eqe, 0, 64);
    cx5::write_be32(eqe + 56, queues.rx[0].cq.object.id);
    eqe[63] = 0;
    const auto t0 = std::chrono::steady_clock::now();
    bool rx = false, tx = false;
    const unsigned consumed = provider.ethernet_eq_drain(queues, rx, tx);
    const auto waited =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();
    holder.join();
    assert(consumed == 1 && rx && !tx);    // waited, then consumed: never 0
    assert(waited >= 40 && waited < 5000); // it really waited for the batch
    assert(queues.eq_consumer[0] == 1 && queues.rx[0].cq.arm_sn == 1 && !queues.tx[0].cq.arm_sn);
    assert(sim.doorbells == db + 1u); // only the drain's EQ CI store
    assert(cx5::read_be32(bar + 0x48) == (1u | (queues.eq[0].id << 24)));
    // Exactly once: a second drain finds nothing left and consumes nothing.
    rx = true;
    tx = true;
    assert(provider.ethernet_eq_drain(queues, rx, tx) == 0 && !rx && !tx);
    assert(queues.eq_consumer[0] == 1 && sim.doorbells == db + 1u);
    // And the action's following arm records exactly one generation per event.
    assert(provider.ethernet_arm(queues, true, true));
    assert(sim.doorbells + sim.eth2_writes == db + dbx + 5u); // two RX CQ arms, TX CQ arm, EQ arm
    assert(cx5::read_be32(bar + 0x40) == (1u | (queues.eq[0].id << 24)));
    assert(cx5::read_be32(queues.rx[0].cq.buffer.cpu + cx5::ethernet_queue_page_bytes + 4) == 0x10000000u);
    assert(provider.ethernet_ip_stop(queues) && provider.ethernet_teardown(queues));
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS wake invariant 1: drain waits for a bounded eth_lock_ holder and consumes a pending EQE exactly once, "
         "never returning 0");
}

// (2) The action re-arms after an empty drain, so the empty answer must never
// come from a closed interface: after ip_stop, or after quiesce, the drain
// must return 0 at the admission gate without waiting, and consume nothing,
// leave the pending EQE byte-identical, and ring nothing - the re-arm that
// follows such a drain must likewise stay false with no doorbell.
__attribute__((noinline)) static void ethernet_wake_drain_closed_rings_nothing() {
    reset();
    Hca hca;
    hca.user_queues_requested = true;
    AppleProvider provider;
    assert(hca.start() && hca.configure_ethernet_mtu(9000) && provider.prepare(hca));
    provider.ethernet_set_vectors(7, 0xff);
    Hca::EthernetQueues queues;
    assert(provider.ethernet_create(queues) && queues.eq_live[0]);
    assert(provider.ethernet_ip_start(queues, 9000));
    assert(provider.ethernet_arm(queues, true, true));
    auto *eqe = queues.eq_buffer[0].cpu;
    memset(eqe, 0, 64);
    cx5::write_be32(eqe + 56, queues.rx[0].cq.object.id);
    eqe[63] = 0;
    bool rx = false, tx = false;
    assert(provider.ethernet_eq_drain(queues, rx, tx) == 1 && rx && !tx);
    // A second EQE is pending exactly when the administrative stop lands.
    eqe = queues.eq_buffer[0].cpu + 64;
    memset(eqe, 0, 64);
    cx5::write_be32(eqe + 56, queues.rx[0].cq.object.id);
    eqe[63] = 0;
    uint8_t pending[64];
    memcpy(pending, eqe, 64);
    const uint8_t *bar = reinterpret_cast<const uint8_t *>(sim.uar.words.data());
    const unsigned db = sim.doorbells;
    const uint32_t r40 = cx5::read_be32(bar + 0x40), r48 = cx5::read_be32(bar + 0x48);
    const uint32_t rx_word = cx5::read_be32(queues.rx[0].cq.buffer.cpu + cx5::ethernet_queue_page_bytes + 4);
    assert(provider.ethernet_ip_stop(queues));
    for (unsigned i = 0; i < 3; ++i) {
        rx = true;
        tx = true;
        assert(provider.ethernet_eq_drain(queues, rx, tx) == 0 && !rx && !tx); // closed at the gate
        assert(!provider.ethernet_arm(queues, true, true));                    // so is the re-arm
    }
    assert(queues.eq_consumer[0] == 1 && queues.rx[0].cq.arm_sn == 1 && !queues.tx[0].cq.arm_sn);
    assert(!memcmp(pending, queues.eq_buffer[0].cpu + 64, 64)); // the pending EQE is untouched
    assert(sim.doorbells == db && cx5::read_be32(bar + 0x40) == r40 && cx5::read_be32(bar + 0x48) == r48);
    assert(cx5::read_be32(queues.rx[0].cq.buffer.cpu + cx5::ethernet_queue_page_bytes + 4) == rx_word);
    assert(provider.ethernet_teardown(queues)); // EQ destroyed with an EQE inside
    rx = true;
    tx = true;
    assert(provider.ethernet_eq_drain(queues, rx, tx) == 0 && !rx && !tx);
    assert(sim.doorbells == db);
    // Quiesce closes the same gate without any stop: a live EQ with a pending
    // EQE and the whole provider quiesced still consumes nothing and rings
    // nothing, and disposal under quiescence stays possible.
    assert(provider.ethernet_create(queues) && queues.eq_live[0]);
    assert(provider.ethernet_ip_start(queues, 9000));
    assert(provider.ethernet_arm(queues, true, true));
    eqe = queues.eq_buffer[0].cpu;
    memset(eqe, 0, 64);
    cx5::write_be32(eqe + 56, queues.tx[0].cq.object.id);
    eqe[63] = 0;
    uint8_t pending2[64];
    memcpy(pending2, eqe, 64);
    const unsigned db2 = sim.doorbells;
    provider.quiesce();
    rx = true;
    tx = true;
    assert(provider.ethernet_eq_drain(queues, rx, tx) == 0 && !rx && !tx);
    assert(!provider.ethernet_arm(queues, true, true));
    assert(queues.eq_consumer[0] == 0 && !queues.rx[0].cq.arm_sn && !queues.tx[0].cq.arm_sn);
    assert(!memcmp(pending2, eqe, 64));
    assert(sim.doorbells == db2);
    assert(provider.ethernet_teardown(queues));
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS wake invariant 2: after ip_stop or quiesce the drain and the empty-drain re-arm return closed, leave "
         "the pending EQE byte-identical and ring nothing");
}

// (3) Re-arming on an empty drain is now the common path, so arming with no
// new event must be observably idempotent: identical values in the EQ and CQ
// arm records, unchanged consumer and per-direction generations, and only
// the four expected rings per call. Then exactly one EQE must advance
// exactly one direction by exactly one generation.
__attribute__((noinline)) static void ethernet_wake_empty_arm_is_idempotent() {
    reset();
    Hca hca;
    hca.user_queues_requested = true;
    AppleProvider provider;
    assert(hca.start() && hca.configure_ethernet_mtu(9000) && provider.prepare(hca));
    provider.ethernet_set_vectors(7, 0xff);
    Hca::EthernetQueues queues;
    assert(provider.ethernet_create(queues) && queues.eq_live[0]);
    assert(provider.ethernet_ip_start(queues, 9000));
    assert(provider.ethernet_arm(queues, true, true));
    const uint8_t *bar = reinterpret_cast<const uint8_t *>(sim.uar.words.data());
    const uint8_t *rxp = queues.rx[0].cq.buffer.cpu + cx5::ethernet_queue_page_bytes;
    const uint8_t *txp = queues.tx[0].cq.buffer.cpu + cx5::ethernet_queue_page_bytes;
    const unsigned db = sim.doorbells, dbx = sim.eth2_writes;
    assert(db + dbx == 4u); // one arm: two RX CQ rings, TX CQ ring, EQ ring
    const uint32_t eq40 = cx5::read_be32(bar + 0x40), eq48 = cx5::read_be32(bar + 0x48);
    const uint32_t rxw = cx5::read_be32(rxp + 4), txw = cx5::read_be32(txp + 4);
    const uint32_t rxc = cx5::read_be32(rxp), txc = cx5::read_be32(txp);
    for (unsigned i = 1; i <= 8; ++i) {
        assert(provider.ethernet_arm(queues, true, true));            // the action's empty-drain re-arm
        assert(sim.doorbells + sim.eth2_writes == db + dbx + 4u * i); // same four rings, nothing extra
        assert(queues.eq_consumer[0] == 0u && !queues.rx[0].cq.arm_sn && !queues.tx[0].cq.arm_sn);
        assert(cx5::read_be32(bar + 0x40) == eq40 && cx5::read_be32(bar + 0x48) == eq48); // identical values
        assert(cx5::read_be32(rxp + 4) == rxw && cx5::read_be32(txp + 4) == txw);
        assert(cx5::read_be32(rxp) == rxc && cx5::read_be32(txp) == txc);
    }
    // Exactly one event: one drain, one arm, one generation, one direction.
    auto *eqe = queues.eq_buffer[0].cpu;
    memset(eqe, 0, 64);
    cx5::write_be32(eqe + 56, queues.tx[0].cq.object.id);
    eqe[63] = 0;
    bool rx = true, tx = false;
    assert(provider.ethernet_eq_drain(queues, rx, tx) == 1 && !rx && tx);
    assert(queues.eq_consumer[0] == 1 && !queues.rx[0].cq.arm_sn && queues.tx[0].cq.arm_sn == 1);
    assert(sim.doorbells + sim.eth2_writes == db + dbx + 4u * 8u + 1u); // only the EQ CI store beyond the re-arms
    assert(cx5::read_be32(bar + 0x48) == (1u | (queues.eq[0].id << 24)));
    assert(provider.ethernet_arm(queues, true, true));
    assert(cx5::read_be32(bar + 0x40) == (1u | (queues.eq[0].id << 24))); // consumer advanced by one
    assert(cx5::read_be32(txp + 4) == 0x10000000u);                       // generation 1 recorded for TX only
    assert(cx5::read_be32(rxp + 4) == rxw);                               // RX stays at its old record
    // A further empty re-arm keeps that generation exactly.
    assert(provider.ethernet_arm(queues, true, true));
    assert(queues.tx[0].cq.arm_sn == 1 && cx5::read_be32(txp + 4) == 0x10000000u);
    assert(provider.ethernet_ip_stop(queues) && provider.ethernet_teardown(queues));
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS wake invariant 3: eight empty re-arms write identical values with unchanged consumer and generations; "
         "one EQE advances exactly one direction by one generation");
}

// (4) The drain's wait must stay correct and bounded under the real hardware
// condition that made the try-lock a defect: one thread runs the interrupt
// body (deliver one EQE, drain, arm); the other churns eth_lock_ with real
// ethernet_tx_service batches. Over N passes: no drain ever returns 0 while
// its EQE is pending (the old contention drop), no EQE is consumed twice
// (consumer and RX generation advance exactly one per pass, TX never), every
// arm succeeds, the doorbell total is exact, and the loop finishes long
// before any watchdog could mask a lost wakeup. Built under ASan/UBSan and
// run under an external timeout: a deadlock or lost wakeup is a failure, not
// a pass.
__attribute__((noinline)) static void ethernet_wake_drain_never_drops_under_tx_load() {
    reset();
    Hca hca;
    hca.user_queues_requested = true;
    AppleProvider provider;
    assert(hca.start() && hca.configure_ethernet_mtu(9000) && provider.prepare(hca));
    provider.ethernet_set_vectors(3, 0xff);
    Hca::EthernetQueues queues;
    assert(provider.ethernet_create(queues) && queues.eq_live[0]);
    assert(provider.ethernet_ip_start(queues, 9000));
    uint8_t wire[60];
    memset(wire, 0, sizeof wire);
    const uint8_t broadcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    memcpy(wire, broadcast, 6);
    memcpy(wire + 6, hca.mac, 6);
    wire[12] = 0x08;
    wire[13] = 0x06;
    auto complete_tx = [&](uint32_t at) { // one hardware-style TX CQE
        auto *entry = queues.tx[0].cq.buffer.cpu + (at & ((1u << Hca::TxQueue::cq_log) - 1)) * 64;
        const uint16_t counter = queues.tx[0].posted_start[at & Hca::TxQueue::posted_mask];
        memset(entry, 0, 64);
        entry[0x3C] = uint8_t(counter >> 8);
        entry[0x3D] = uint8_t(counter);
        entry[0x3F] = uint8_t((cx5::ethernet_cqe_req << 4) | ((at >> Hca::TxQueue::cq_log) & 1));
    };
    constexpr unsigned passes = 400;
    const unsigned db0 = sim.doorbells, db0x = sim.eth2_writes;
    std::atomic<bool> done{false};
    std::atomic<unsigned> zeros{0}, arms{0}, consumed_total{0};
    std::thread tx([&] { // keeps eth_lock_ hot exactly as the real TX pump does
        uint16_t bytes = 0;
        unsigned round = 0;
        while (!done.load()) {
            for (uint32_t at = queues.tx[0].completed; at < queues.tx[0].sent; ++at)
                complete_tx(at);
            wire[59] = uint8_t(round++);
            for (unsigned f = 0; f < 4; ++f) {
                int result = 0;
                do {
                    result = provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes);
                    if (result == ENOBUFS) { // only this thread's pump can reopen the window
                        (void)provider.ethernet_tx_service(queues);
                        std::this_thread::yield();
                    }
                } while (result == ENOBUFS);
                assert(result == 0 && bytes == 60);
            }
            (void)provider.ethernet_tx_service(queues); // the batch that holds eth_lock_
        }
    });
    std::thread pass([&] {
        const auto t0 = std::chrono::steady_clock::now();
        for (unsigned k = 1; k <= passes; ++k) {
            // Exactly one EQE pending, at the slot the next drain reads, with
            // the owner phase that consumer expects. Only this thread ever
            // touches the EQ ring, so plain writes are ordered by program
            // order against its own drains; the stale phase of an earlier
            // wrap (k-32) makes the drain stop after consuming just this one.
            auto *e = queues.eq_buffer[0].cpu + (queues.eq_consumer[0] & 31) * 64;
            memset(e, 0, 64);
            cx5::write_be32(e + 56, queues.rx[0].cq.object.id);
            e[1] = 0;
            e[63] = uint8_t((queues.eq_consumer[0] >> 5) & 1);
            bool rx = false, tx_r = false;
            const unsigned n = provider.ethernet_eq_drain(queues, rx, tx_r);
            if (!n) ++zeros;                    // the regression: a dropped wakeup
            assert(n == 1 && rx && !tx_r);      // never 0 while an EQE is pending
            assert(queues.eq_consumer[0] == k); // exactly one consumed, never twice
            assert(queues.rx[0].cq.arm_sn == k && !queues.tx[0].cq.arm_sn);
            assert(provider.ethernet_arm(queues, true, true)); // waits for a batch, never fails
            ++arms;
            consumed_total += n;
        }
        // Every holder keeps eth_lock_ for one bounded batch: the whole loop
        // finishes long before any 50 ms watchdog could hide a lost wakeup.
        assert(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count() <
               15000);
    });
    pass.join();
    done = true;
    tx.join();
    assert(zeros == 0u && arms == passes && consumed_total == passes);
    assert(!queues.tx[0].fault && !queues.tx[0].errors);
    for (;;) { // quiet the queue deterministically before the final count
        (void)provider.ethernet_tx_service(queues);
        for (uint32_t at = queues.tx[0].completed; at < queues.tx[0].sent; ++at)
            complete_tx(at);
        if (!queues.tx[0].ring.count() && queues.tx[0].completed == queues.tx[0].sent) break;
    }
    // One EQ CI store plus three arm rings per pass, one doorbell per post:
    // exact, none lost, none duplicated.
    assert(sim.doorbells + sim.eth2_writes == db0 + db0x + 5u * passes + queues.tx[0].sent);
    assert(provider.ethernet_ip_stop(queues));
    bool closed_rx = true, closed_tx = true;
    assert(provider.ethernet_eq_drain(queues, closed_rx, closed_tx) == 0 && !closed_rx && !closed_tx);
    assert(!provider.ethernet_arm(queues, true, true)); // quiesce closes the re-arm too
    assert(provider.ethernet_teardown(queues) && provider.dispose() && hca.stop() && !sim.buffers &&
           sim.objects.empty());
    puts("PASS wake invariant 4: 400 drain-and-arm passes against a churning ethernet_tx_service: no zero drain with "
         "an EQE pending, no double consumption, exact doorbells, no deadlock");
}

// Stop waits out the in-flight copy, and once admission is withdrawn the
// copy itself is REFUSED: the publish gate re-reads admission, epoch,
// topology and lane health under the FIFO lock, cancels the reservation,
// and returns ENETDOWN with zero bytes - never counted, never staged,
// never posted. The in-flight pin is what keeps the slot backing alive
// while the (ultimately discarded) copy is running. The pause source and
// its flags are the shared slow_* globals defined above.
// Blocks inside the SECOND read: with TSS the first read is the flow-hash
// prefix, so the pause lands inside the reserved copy like SlowSource's does
// on a direct layout.
static std::mutex copy_mutex;
static std::condition_variable copy_cv;
static bool copy_entered = false, copy_release = false;
struct CopyPauseSource {
    static size_t read(void *context, uint64_t offset, uint8_t *destination, size_t length) {
        static thread_local unsigned calls = 0;
        if (++calls == 2) {
            std::unique_lock<std::mutex> lock(copy_mutex);
            copy_entered = true;
            copy_cv.notify_all();
            copy_cv.wait(lock, [] { return copy_release; });
        }
        memcpy(destination, static_cast<const uint8_t *>(context) + offset, length);
        return length;
    }
};
// Prefix read succeeds, the copy read fails: the reservation must resolve
// as cancelled - no hole, no count, no stage - and the same slot must serve
// the next frame.
struct FailingCopySource {
    static size_t read(void *context, uint64_t offset, uint8_t *destination, size_t length) {
        static thread_local unsigned calls = 0;
        if (++calls == 2) return 0;
        memcpy(destination, static_cast<const uint8_t *>(context) + offset, length);
        return length;
    }
};
// Shared fixtures
// for the lane tests below: one minimal IPv4/TCP wire frame,
// deterministic sport pickers for the hashed lanes, and the hardware-style
// TX completion writer for a lane's CQ.
static void eth_lane_frame(uint8_t *wire, const uint8_t mac[6], uint16_t sport) {
    static const uint8_t peer[6] = {0x02, 0, 0, 0, 0, 0x99};
    static const uint8_t a4[4] = {10, 0, 0, 1}, b4[4] = {10, 0, 0, 2};
    memset(wire, 0, 60);
    memcpy(wire, peer, 6);
    memcpy(wire + 6, mac, 6);
    wire[12] = 0x08;
    wire[13] = 0x00;
    uint8_t *ip = wire + 14;
    ip[0] = 0x45;
    ip[3] = 46;
    ip[8] = 64;
    ip[9] = 6;
    memcpy(ip + 12, a4, 4);
    memcpy(ip + 16, b4, 4);
    ip[20] = uint8_t(sport >> 8);
    ip[21] = uint8_t(sport);
    ip[22] = 0x01;
    ip[23] = 0xbb;
    ip[33] = 0x10;
}
// First sport whose (nonzero) hash lands EXACTLY on lane%4.
static uint16_t eth_lane_sport(const uint8_t mac[6], unsigned lane) {
    uint8_t wire[60];
    for (uint16_t p = 40000; p < 60000; ++p) {
        eth_lane_frame(wire, mac, p);
        const uint32_t h = cx5::ethernet_flow_hash(wire, 60, 60);
        if (h && h % 4 == lane) return p;
    }
    return 0;
}
// First sport whose hash lands on a HIGH lane (>=2); reports the lane.
static uint16_t eth_high_sport(const uint8_t mac[6], unsigned &lane) {
    uint8_t wire[60];
    for (uint16_t p = 40000; p < 60000; ++p) {
        eth_lane_frame(wire, mac, p);
        const uint32_t h = cx5::ethernet_flow_hash(wire, 60, 60);
        if (h && h % 4 >= 2) {
            lane = unsigned(h % 4);
            return p;
        }
    }
    return 0;
}
static void eth_complete_tx_lane(Hca::EthernetQueues &q, unsigned lane, uint32_t at) {
    auto *e = q.tx_at(lane).cq.buffer.cpu + (at & ((1u << Hca::TxQueue::cq_log) - 1)) * 64;
    const uint16_t c = q.tx_at(lane).posted_start[at & Hca::TxQueue::posted_mask];
    memset(e, 0, 64);
    e[0x3C] = uint8_t(c >> 8);
    e[0x3D] = uint8_t(c);
    e[0x3F] = uint8_t((cx5::ethernet_cqe_req << 4) | ((at >> Hca::TxQueue::cq_log) & 1));
}
// A pause-source consumer must never wait on the clock: bounded waiting
// surfaces a missed release as a failed assertion, never as a hang.
static void eth_slow_cv_wait(std::unique_lock<std::mutex> &lock, bool &entered, std::condition_variable &cv) {
    const bool got = cv.wait_for(lock, std::chrono::seconds(10), [&] { return entered; });
    assert(got); // the pause really landed
}
__attribute__((noinline)) static void ethernet_paused_producer() {
    reset();
    Hca hca;
    AppleProvider provider;
    assert(hca.start() && hca.configure_ethernet_mtu(9000) && provider.prepare(hca));
    Hca::EthernetQueues queues;
    assert(provider.ethernet_create(queues) && provider.ethernet_ip_start(queues, 9000));
    static uint8_t wire[cx5::ethernet_frame_limit];
    memset(wire, 0, sizeof wire);
    const uint8_t broadcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    memcpy(wire, broadcast, 6);
    memcpy(wire + 6, hca.mac, 6);
    wire[12] = 0x08;
    wire[13] = 0x06;
    const uint16_t jumbo = 9000; // a full-length copy
    const uint64_t enq0 = provider.ethernet_counters().enqueued;
    const uint64_t full0 = provider.ethernet_counters().full;
    const unsigned db0 = sim.doorbells, dbx0 = sim.eth2_writes;
    {
        std::lock_guard<std::mutex> lock(slow_mutex);
        slow_entered = false;
        slow_release = false;
    }
    std::thread producer([&] {
        uint16_t bytes = 0;
        // Admission was withdrawn while this copy was in flight: refuse with
        // zero bytes, cancel the reservation, count nothing, post nothing.
        assert(provider.ethernet_try_transmit(queues, {wire, SlowSource::read, jumbo}, bytes) == ENETDOWN);
        assert(bytes == 0);
    });
    { // The pause is real: the copy is inside the reserved slot.
        std::unique_lock<std::mutex> lock(slow_mutex);
        eth_slow_cv_wait(lock, slow_entered, slow_cv);
    }
    std::atomic<bool> stop_done{false};
    auto stop = std::async(std::launch::async, [&] {
        const bool ok = provider.ethernet_ip_stop(queues);
        stop_done = true;
        return ok;
    });
    // Synchronize with the ACTUAL withdrawal, not the clock: an over-limit
    // frame answers EMSGSIZE while admitted and ENETDOWN the instant
    // admission closes, and neither answer reads, copies or counts anything.
    // Bounded: a withdrawal that never arrives fails the assert below
    // instead of spinning forever.
    uint16_t pb = 0;
    int pr = EMSGSIZE;
    for (unsigned spin = 0; spin < 2000000; ++spin) {
        pr = provider.ethernet_try_transmit(queues,
                                            {wire, WireRead::read, uint16_t(cx5::ethernet_ip_max_frame(9000) + 1)}, pb);
        if (pr == ENETDOWN) break;
        assert(pr == EMSGSIZE); // the only other legal answer
        std::this_thread::yield();
    }
    assert(pr == ENETDOWN); // withdrawal detected, not assumed
    assert(pb == 0);
    // Stop must still be waiting for the reservation instead of clearing the
    // ring under the copy: a 50 ms future timeout plus the worker's own
    // flag say the block is real.
    assert(stop.wait_for(std::chrono::milliseconds(50)) == std::future_status::timeout);
    assert(!stop_done); // pinned through the copy
    {
        std::lock_guard<std::mutex> lock(slow_mutex);
        slow_release = true;
        slow_cv.notify_all();
    }
    producer.join();
    assert(stop.get()); // drained the cancelled pin
    assert(!queues.tx[0].live && !queues.tx[0].ring.count());
    assert(queues.tx[0].sent == 0);
    const auto counters = provider.ethernet_counters();
    assert(counters.enqueued == enq0 && counters.full == full0);
    assert(sim.doorbells == db0 && sim.eth2_writes == dbx0);
    uint16_t bytes = 0;
    assert(provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes) == ENETDOWN);
    assert(bytes == 0);
    assert(provider.ethernet_teardown(queues));
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS paused producer: stop waits out the in-flight copy, the paused copy is refused ENETDOWN with zero bytes "
         "after withdrawal (cancelled, uncounted, unposted), and teardown is clean");
}

// A pause inside the flow-hash PREFIX, then a full stop AND a recreate with
// identical counts: the generation moved twice, so the frame that hashed
// against the old generation must refuse itself even though the topology it
// checks is indistinguishable. The new generation must still serve the very
// same flow on the same lane afterwards.
__attribute__((noinline)) static void ethernet_paused_prefix_recreate() {
    reset();
    Hca hca;
    AppleProvider provider;
    assert(hca.start() && hca.configure_ethernet_mtu(9000) && provider.prepare(hca));
    Hca::EthernetQueues queues;
    sim.eth_log_max_rqt_size = 2; // four-entry RQTs fit
    assert(provider.ethernet_create(queues, true, true, false, {}, false, false, false, 4, 4) && queues.tss &&
           queues.rx_count == 4 && queues.tx_count == 4);
    assert(provider.ethernet_ip_start(queues, 9000));
    uint8_t wire[60];
    unsigned txq = 0;
    const uint16_t sport = eth_high_sport(hca.mac, txq);
    assert(sport && txq >= 2); // a high lane, as required
    auto complete_lane = [&](unsigned lane, uint32_t at) {
        eth_complete_tx_lane(queues, lane, at);
    };
    uint16_t bytes = 0;
    { // Baseline: the tuple rides its hashed HIGH lane, not SQ 0.
        std::vector<IOLock *> seen;
        test_lock_attempt = [&](IOLock *lock) {
            seen.push_back(lock);
        };
        (void)provider.ethernet_tx_service(queues);
        test_lock_attempt = nullptr;
        assert(seen.size() == 2 && seen[0] && seen[1] && seen[0] != seen[1]);
        IOLock *verbs_lock = seen[1];
        IOLockLock(verbs_lock); // defer every pump kick
        eth_lane_frame(wire, hca.mac, sport);
        assert(provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes) == 0 && bytes == 60);
        IOLockUnlock(verbs_lock);
        assert(queues.tx_at(txq).ring.count() == 1 && !queues.tx[0].ring.count());
        assert(provider.ethernet_tx_service(queues)); // posts the deferral
        complete_lane(txq, 0);                        // retire the baseline
        (void)provider.ethernet_tx_service(queues);
        assert(queues.tx_at(txq).ring.count() == 0 && queues.tx_at(txq).sent == 1);
    }
    const uint64_t enq0 = provider.ethernet_counters().enqueued;
    const unsigned db0 = sim.doorbells, dbx0 = sim.eth2_writes;
    {
        std::lock_guard<std::mutex> lock(slow_mutex);
        slow_entered = false;
        slow_release = false;
    }
    std::thread producer([&] {
        uint16_t b = 0;
        // Stopped, torn down and recreated while the prefix read was paused:
        // both the closed admission and the epoch mismatch refuse the frame.
        assert(provider.ethernet_try_transmit(queues, {wire, SlowSource::read, 60}, b) == ENETDOWN);
        assert(b == 0);
    });
    {
        std::unique_lock<std::mutex> lock(slow_mutex);
        eth_slow_cv_wait(lock, slow_entered, slow_cv); // inside the prefix read
    }
    assert(provider.ethernet_ip_stop(queues));
    assert(provider.ethernet_teardown(queues));
    sim.eth_log_max_rqt_size = 2; // four-entry RQTs fit
    assert(provider.ethernet_create(queues, true, true, false, {}, false, false, false, 4, 4) &&
           provider.ethernet_ip_start(queues, 9000));
    {
        std::lock_guard<std::mutex> lock(slow_mutex);
        slow_release = true;
        slow_cv.notify_all();
    }
    producer.join(); // refused: ENETDOWN asserted
    assert(provider.ethernet_counters().enqueued == enq0);
    assert(sim.doorbells == db0 && sim.eth2_writes == dbx0);
    { // The refused frame cost nothing: the same flow rides the same lane.
        std::vector<IOLock *> seen;
        test_lock_attempt = [&](IOLock *lock) {
            seen.push_back(lock);
        };
        (void)provider.ethernet_tx_service(queues);
        test_lock_attempt = nullptr;
        assert(seen.size() == 2 && seen[0] && seen[1] && seen[0] != seen[1]);
        IOLock *verbs_lock = seen[1];
        IOLockLock(verbs_lock);
        eth_lane_frame(wire, hca.mac, sport);
        assert(provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes) == 0 && bytes == 60);
        IOLockUnlock(verbs_lock);
        assert(queues.tx_at(txq).ring.count() == 1 && !queues.tx[0].ring.count());
        assert(provider.ethernet_counters().enqueued == enq0 + 1);
    }
    assert(provider.ethernet_ip_stop(queues) && provider.ethernet_teardown(queues));
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS paused prefix across stop and recreate: a frame hashed on the old generation refuses itself ENETDOWN "
         "with zero bytes, counts and doorbells unmoved, and the recreated lanes serve the same flow on the same high "
         "lane");
}

// A lane that faults while its frame is inside the reserved copy must refuse
// the frame - not stage it, and never move the flow to another queue.
__attribute__((noinline)) static void ethernet_faulted_lane_copy() {
    reset();
    Hca hca;
    AppleProvider provider;
    assert(hca.start() && hca.configure_ethernet_mtu(9000) && provider.prepare(hca));
    Hca::EthernetQueues queues;
    sim.eth_log_max_rqt_size = 2; // four-entry RQTs fit
    assert(provider.ethernet_create(queues, true, true, false, {}, false, false, false, 4, 4) && queues.tss &&
           queues.tx_count == 4);
    assert(provider.ethernet_ip_start(queues, 9000));
    uint8_t wire[60];
    unsigned txq = 0;
    const uint16_t sport = eth_high_sport(hca.mac, txq);
    assert(sport && txq >= 2);
    eth_lane_frame(wire, hca.mac, sport); // the paused copy's content
    const uint64_t enq0 = provider.ethernet_counters().enqueued;
    const uint64_t full0 = provider.ethernet_counters().full;
    const unsigned db0 = sim.doorbells, dbx0 = sim.eth2_writes;
    {
        std::lock_guard<std::mutex> lock(copy_mutex);
        copy_entered = false;
        copy_release = false;
    }
    std::thread producer([&] {
        uint16_t b = 0;
        // The lane faulted mid-copy: publish is gated, the reservation is
        // cancelled, the frame is refused as if the queue were gone.
        assert(provider.ethernet_try_transmit(queues, {wire, CopyPauseSource::read, 60}, b) == ENETDOWN);
        assert(b == 0);
    });
    {
        std::unique_lock<std::mutex> lock(copy_mutex);
        eth_slow_cv_wait(lock, copy_entered, copy_cv); // inside the reserved copy
    }
    __atomic_store_n(&queues.tx_at(txq).fault, true, __ATOMIC_RELAXED);
    {
        std::lock_guard<std::mutex> lock(copy_mutex);
        copy_release = true;
        copy_cv.notify_all();
    }
    producer.join();
    assert(queues.tx_at(txq).fault); // fault is sticky
    unsigned staged = 0;
    for (unsigned i = 0; i < 4; ++i)
        staged += queues.tx_at(i).ring.count();
    assert(!staged); // refused, never rerouted
    const auto counters = provider.ethernet_counters();
    assert(counters.enqueued == enq0 && counters.full == full0);
    assert(sim.doorbells == db0 && sim.eth2_writes == dbx0);
    assert(provider.ethernet_ip_stop(queues) && provider.ethernet_teardown(queues));
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS faulted lane during copy: a lane that faults mid-copy cancels and refuses the frame ENETDOWN - not "
         "staged on the dead lane, not moved to another, uncounted and unposted");
}

// Deterministic cancel/re-credit, single-threaded: a copy that FAILS resolves
// its reservation as cancelled (EMSGSIZE while healthy), the next frame takes
// the freed slot, and a saturated ring re-credits exactly as the wire retires
// frames - every ENOBUFS counted, none lost, none double-charged.
__attribute__((noinline)) static void ethernet_copy_cancel_recredit() {
    reset();
    Hca hca;
    AppleProvider provider;
    assert(hca.start() && hca.configure_ethernet_mtu(9000) && provider.prepare(hca));
    Hca::EthernetQueues queues;
    sim.eth_log_max_rqt_size = 2; // four-entry RQTs fit
    assert(provider.ethernet_create(queues, true, true, false, {}, false, false, false, 4, 4) && queues.tss);
    assert(provider.ethernet_ip_start(queues, 9000));
    uint8_t wire[60];
    unsigned txq = 0;
    const uint16_t sport = eth_high_sport(hca.mac, txq);
    assert(sport);
    auto complete_lane = [&](unsigned lane, uint32_t at) {
        eth_complete_tx_lane(queues, lane, at);
    };
    std::vector<IOLock *> seen;
    test_lock_attempt = [&](IOLock *lock) {
        seen.push_back(lock);
    };
    (void)provider.ethernet_tx_service(queues);
    test_lock_attempt = nullptr;
    IOLock *verbs_lock = seen[1];
    uint16_t bytes = 0;
    const uint64_t enq0 = provider.ethernet_counters().enqueued;
    const uint64_t full0 = provider.ethernet_counters().full;
    { // Failed copy: EMSGSIZE while the lane is healthy, nothing staged,
        // nothing counted, and the slot is immediately reusable.
        IOLockLock(verbs_lock);
        eth_lane_frame(wire, hca.mac, sport);
        assert(provider.ethernet_try_transmit(queues, {wire, FailingCopySource::read, 60}, bytes) == EMSGSIZE);
        assert(bytes == 0 && !queues.tx_at(txq).ring.count());
        assert(provider.ethernet_counters().enqueued == enq0); // no enqueued charge
        // The retry lands in the cancelled slot: one unit on the lane.
        assert(provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes) == 0 && bytes == 60);
        assert(queues.tx_at(txq).ring.count() == 1);
        IOLockUnlock(verbs_lock);
    }
    { // Saturation and re-credit: fill until ENOBUFS, count every refusal,
        // then retire on the wire and watch space return one slot at a time.
        IOLockLock(verbs_lock);
        unsigned staged = 1, refused = 0;
        int result = 0;
        for (unsigned guard = 0; guard < 64; ++guard) {
            eth_lane_frame(wire, hca.mac, sport); // same flow, same lane
            result = provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes);
            if (result == 0) {
                ++staged;
                continue;
            }
            if (result == ENOBUFS) {
                ++refused;
                break;
            }
            assert(result == 0); // nothing else may refuse
        }
        assert(result == ENOBUFS && refused == 1 && staged >= 1);
        assert(provider.ethernet_counters().full == full0 + 1);
        assert(provider.ethernet_counters().enqueued == enq0 + staged);
        assert(queues.tx_at(txq).ring.count() == staged);
        IOLockUnlock(verbs_lock);
        unsigned rounds = 0;
        while (queues.tx_at(txq).ring.count() && rounds < 8) {
            ++rounds;
            for (uint32_t at = queues.tx_at(txq).completed; at < queues.tx_at(txq).sent; ++at)
                complete_lane(txq, at);
            provider.ethernet_tx_service(queues);
        }
        assert(!queues.tx_at(txq).ring.count()); // fully re-credited
        eth_lane_frame(wire, hca.mac, sport);    // the freed window takes work
        assert(provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes) == 0 && bytes == 60);
        assert(provider.ethernet_counters().full == full0 + 1); // no extra charge
    }
    assert(provider.ethernet_ip_stop(queues) && provider.ethernet_teardown(queues));
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS cancel and re-credit: a failed copy answers EMSGSIZE and frees its slot for the next frame, a full ring "
         "answers ENOBUFS once per refusal, and wire retirements re-credit the ring exactly");
}
// Shrink to a single SQ: the retired lane-1 generation must leave no inline
// confirmations behind. The new generation posts on SQ 0 and must show
// nothing completed until its OWN wire completion lands, must retire exactly
// that one completion, and its coherent snapshot must name exactly one lane.
__attribute__((noinline)) static void ethernet_shrink_sq1_confirmations() {
    reset();
    Hca hca;
    AppleProvider provider;
    assert(hca.start() && hca.configure_ethernet_mtu(9000) && provider.prepare(hca));
    sim.eth_log_max_rqt_size = 2; // four-entry RQTs fit
    Hca::EthernetQueues queues;
    assert(provider.ethernet_create(queues, true, true, false, {}, false, false, false, 4, 4) && queues.tss &&
           queues.tx_count == 4);
    assert(provider.ethernet_ip_start(queues, 9000));
    uint8_t wire[60];
    const uint16_t sport = eth_lane_sport(hca.mac, 1); // a flow pinned to SQ 1
    assert(sport);
    auto complete_lane = [&](unsigned lane, uint32_t at) {
        eth_complete_tx_lane(queues, lane, at);
    };
    uint16_t bytes = 0;
    { // Old generation: one frame through SQ 1, posted and legitimately
        // confirmed on the wire, so lane 1 holds a real confirmation record.
        eth_lane_frame(wire, hca.mac, sport);
        assert(provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes) == 0);
        assert(queues.tx_at(1).sent == 1 && queues.tx_at(1).completed == 0);
        complete_lane(1, 0); // wire-retire lane 1
        assert(provider.ethernet_tx_service(queues));
        assert(queues.tx_at(1).sent == 1 && queues.tx_at(1).completed == 1);
    }
    assert(provider.ethernet_ip_stop(queues) && provider.ethernet_teardown(queues));
    // Lane 1 is retired with its records (counters, cursor, CQ mapping all
    // released): the fresh single-lane generation below must post, confirm
    // and snapshot as if lane 1 never existed.
    assert(provider.ethernet_create(queues, true, true, false, {}, false, false, false, 4, 1) && queues.tx_count == 1 &&
           provider.ethernet_ip_start(queues, 9000));
    // Confirmed-counter ladder for the fresh generation: reset the reported
    // baseline at generation start, then every take must show exact deltas -
    // nothing recredited from the retired SQ 1 before the post, exactly the
    // one new frame on wire retire, and nothing double-charged after it.
    provider.ethernet_reset_confirmed();
    uint32_t cpk = 1, cby = 1;
    assert(provider.ethernet_try_take_confirmed(queues, cpk, cby));
    assert(cpk == 0 && cby == 0); // generation start: 0/0
    assert(queues.tx[0].sent == 0 && queues.tx[0].completed == 0 && !queues.tx[0].errors && !queues.tx[0].fault &&
           !queues.tx[0].ring.count());
    { // The snapshot must name exactly one lane, all zero.
        AppleProvider::EthernetTxLane lanes[4]{};
        unsigned count = 99;
        uint64_t done = 1;
        uint32_t errs = 1;
        bool faulted = true;
        assert(provider.ethernet_try_take_tx_snapshot(queues, lanes, 4, count, done, errs, faulted));
        assert(count == 1 && done == 0 && errs == 0 && !faulted);
        assert(lanes[0].sent == 0 && lanes[0].completed == 0 && lanes[0].errors == 0);
    }
    assert(provider.ethernet_try_take_confirmed(queues, cpk, cby));
    assert(cpk == 0 && cby == 0);     // before any post: 0/0
    {                                 // Post on the new SQ 0: nothing may confirm inline from stale state.
        memset(wire, 0, sizeof wire); // tuple-less: SQ 0
        static const uint8_t peer6[6] = {0x02, 0, 0, 0, 0, 0x99};
        memcpy(wire, peer6, 6);
        memcpy(wire + 6, hca.mac, 6);
        wire[12] = 0x08;
        wire[13] = 0x06;
        assert(provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes) == 0);
        assert(queues.tx[0].sent == 1 && queues.tx[0].completed == 0);
        // (the pump kick posts; nothing may confirm inline from stale state)
        AppleProvider::EthernetTxLane lanes[4]{};
        unsigned count = 99;
        uint64_t done = 1;
        uint32_t errs = 1;
        bool faulted = true;
        assert(provider.ethernet_try_take_tx_snapshot(queues, lanes, 4, count, done, errs, faulted));
        assert(count == 1 && done == 0 && lanes[0].sent == 1 && lanes[0].completed == 0); // no stale confirmation
        assert(provider.ethernet_try_take_confirmed(queues, cpk, cby));
        assert(cpk == 0 && cby == 0); // a post alone confirms nothing: 0/0
        complete_lane(0, 0);          // its OWN wire completion
        (void)provider.ethernet_tx_service(queues);
        assert(queues.tx[0].completed == 1 && queues.tx[0].done_packets == 1 && queues.tx[0].done_bytes == 60);
        assert(provider.ethernet_try_take_confirmed(queues, cpk, cby));
        assert(cpk == 1 && cby == 60); // retire: exactly 1/60
        assert(provider.ethernet_try_take_confirmed(queues, cpk, cby));
        assert(cpk == 0 && cby == 0); // already taken: nothing double-counted
        assert(provider.ethernet_try_take_tx_snapshot(queues, lanes, 4, count, done, errs, faulted));
        assert(count == 1 && done == 1 && errs == 0 && !faulted);
    }
    assert(provider.ethernet_ip_stop(queues) && provider.ethernet_teardown(queues));
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS shrink to SQ 0: a retired lane leaves no inline confirmations - the single-lane generation starts its "
         "confirmed ladder clean, posts unconfirmed, recredits exactly 1/60 once on its own wire completion, and its "
         "snapshot names exactly one lane");
}
static void ethernet_sampler_skips() {
    // The timer-side sampler must distinguish a busy lock from a firmware
    // refusal: only the latter may change published state or disable a
    // query, and a skipped round keeps the previous values.
    reset();
    Hca hca;
    AppleProvider provider;
    assert(hca.start() && provider.prepare(hca));
    bool baseline_port = false;
    assert(provider.sample_port(baseline_port));
    bool active = true;
    assert(provider.try_sample_port(active) == AppleProvider::SampleStatus::ok);
    const auto before = provider.sampler_counters();
    assert(before.attempts == 1 && !before.command_busy && !before.provider_busy && !before.publish_busy &&
           !before.failures);

    // Record the real lock objects: the sampler takes the command lock first,
    // then the data lock, exactly as the blocking sampler does.
    std::vector<IOLock *> seen;
    test_lock_attempt = [&](IOLock *lock) {
        seen.push_back(lock);
    };
    bool ignored = false;
    assert(provider.sample_port(ignored));
    test_lock_attempt = nullptr;
    assert(seen.size() >= 2 && seen[0] && seen[1] && seen[0] != seen[1]);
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
    active = true;
    assert(provider.try_sample_port(active) == AppleProvider::SampleStatus::skipped);
    assert(!active); // a skipped round never reports link-up
    cx5_native::Hca::PcieCounters counters{};
    bool sampled = false;
    assert(provider.try_sample_pcie(counters, sampled) == AppleProvider::SampleStatus::skipped);
    assert(!sampled);
    release.store(true);
    holder.join();
    auto skipped = provider.sampler_counters();
    assert(skipped.command_busy == 2 && !skipped.failures);

    // Holding only the data lock also skips, without running the command.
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
    assert(provider.try_sample_port(active) == AppleProvider::SampleStatus::skipped);
    data_release.store(true);
    data_holder.join();
    assert(provider.sampler_counters().provider_busy >= 1);

    // A firmware refusal is reported as failed, not skipped.
    sim.fail_opcode = 0x805;
    assert(provider.try_sample_port(active) == AppleProvider::SampleStatus::failed);
    sim.fail_opcode = 0;
    assert(provider.sampler_counters().failures == 1);
    assert(provider.try_sample_port(active) == AppleProvider::SampleStatus::ok);
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS timer sampler: command/data lock contention is a skipped round that never reports link-up, a firmware "
         "refusal is a failure, and recovery resumes");
}
static void prepare_unwind() {
    // A failed prepare must release every lock it allocated; otherwise the
    // provider refuses the retry that recovery depends on.
    reset();
    Hca hca;
    AppleProvider provider;
    assert(hca.start());
    fail_device_alloc = true;
    assert(!provider.prepare(hca));
    fail_device_alloc = false;
    assert(provider.prepare(hca));
    assert(provider.dispose() && hca.stop());
    puts("PASS failed prepare releases the provider locks and the retry succeeds");
}
// Provider staging for transmit scaling: the hash picks the send queue,
// frames without a tuple stay on queue 0, a faulted target refuses before
// reserving, one service pass posts both rings, and the confirmed totals
// span both queues.
static void ethernet_tss_provider_staging() {
    reset();
    Hca hca;
    hca.user_queues_requested = true;
    AppleProvider provider;
    assert(hca.start() && hca.configure_ethernet_mtu(9000) && provider.prepare(hca));
    Hca::EthernetQueues queues;
    assert(provider.ethernet_create(queues, false, true) && queues.tss);
    assert(provider.ethernet_ip_start(queues, 9000));
    assert(queues.tx[0].live && queues.tx[1].live);
    uint8_t wire[60];
    const uint8_t peer[6] = {0x02, 0, 0, 0, 0, 0x99};
    const uint8_t a4[4] = {10, 0, 0, 1}, b4[4] = {10, 0, 0, 2};
    auto tcp = [&](uint16_t sport, uint16_t frag = 0) {
        memset(wire, 0, sizeof wire);
        memcpy(wire, peer, 6);
        memcpy(wire + 6, hca.mac, 6);
        wire[12] = 0x08;
        wire[13] = 0x00;
        uint8_t *ip = wire + 14;
        ip[0] = 0x45;
        ip[3] = 46;
        ip[6] = uint8_t(frag >> 8);
        ip[7] = uint8_t(frag);
        ip[8] = 64;
        ip[9] = 6;
        memcpy(ip + 12, a4, 4);
        memcpy(ip + 16, b4, 4);
        ip[20] = uint8_t(sport >> 8);
        ip[21] = uint8_t(sport);
        ip[22] = 0x01;
        ip[23] = 0xbb;
        ip[33] = 0x10;
    };
    uint16_t bytes = 0, q0 = 0, q1 = 0;
    for (uint16_t p = 40000; p < 42000; ++p) {
        tcp(p);
        const uint32_t h = cx5::ethernet_flow_hash(wire, 60, 60);
        if (!h) continue;
        if (h % 2 == 0 && !q0) q0 = p;
        if (h % 2 == 1 && !q1) q1 = p;
        if (q0 && q1) break;
    }
    assert(q0 && q1);
    // Hold the verbs lock exactly as RDMA posting would: every opportunistic
    // pump kick defers, so the staged frames stay observable on their rings.
    std::vector<IOLock *> seen;
    test_lock_attempt = [&](IOLock *lock) {
        seen.push_back(lock);
    };
    (void)provider.ethernet_tx_service(queues);
    test_lock_attempt = nullptr;
    assert(seen.size() == 2 && seen[0] && seen[1] && seen[0] != seen[1]);
    IOLock *verbs_lock = seen[1];
    IOLockLock(verbs_lock);
    // One flow per ring, chosen by hash.
    tcp(q0);
    assert(provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes) == 0 && bytes == 60);
    tcp(q1);
    assert(provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes) == 0);
    assert(queues.tx[0].ring.count() == 1 && queues.tx[1].ring.count() == 1);
    assert(provider.ethernet_tx_pending(queues) == 2); // spans both queues
    // Frames without a tuple stay on queue 0: ARP, an IPv4 fragment and an
    // IPv6 next header that is neither TCP nor UDP.
    memset(wire, 0, sizeof wire);
    memcpy(wire, peer, 6);
    memcpy(wire + 6, hca.mac, 6);
    wire[12] = 0x08;
    wire[13] = 0x06;
    assert(provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes) == 0);
    tcp(q1, 1);
    assert(cx5::ethernet_flow_hash(wire, 60, 60) == 0);
    assert(provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes) == 0);
    memset(wire, 0, sizeof wire);
    memcpy(wire, peer, 6);
    memcpy(wire + 6, hca.mac, 6);
    wire[12] = 0x86;
    wire[13] = 0xdd;
    uint8_t *ip6 = wire + 14;
    ip6[0] = 0x60;
    ip6[5] = 6;
    ip6[6] = 89;
    ip6[7] = 64;
    ip6[40] = 0x4e;
    ip6[41] = 0x20;
    ip6[42] = 0x01;
    ip6[43] = 0xbb;
    assert(cx5::ethernet_flow_hash(wire, 60, 60) == 0);
    assert(provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes) == 0);
    assert(queues.tx[0].ring.count() == 4 && queues.tx[1].ring.count() == 1);
    // A faulted chosen queue refuses before reserving and keeps its held
    // frame; the flow is never moved to the healthy queue. Queue 0 continues.
    queues.tx[1].fault = true;
    tcp(q1);
    assert(provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes) == ENETDOWN && bytes == 0);
    assert(queues.tx[0].ring.count() == 4 && queues.tx[1].ring.count() == 1);
    tcp(q0);
    assert(provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes) == 0);
    queues.tx[1].fault = false;
    tcp(q1);
    assert(provider.ethernet_try_transmit(queues, {wire, WireRead::read, 60}, bytes) == 0);
    assert(queues.tx[0].ring.count() == 5 && queues.tx[1].ring.count() == 2);
    IOLockUnlock(verbs_lock);
    assert(queues.tx[0].sent == 0 && queues.tx[1].sent == 0); // nothing leaked early
    // One service pass posts both rings, each queue ringing its own doorbell
    // page: queue 0 through the shared window, queue 1 through the second.
    const unsigned page0 = sim.doorbells, page1 = sim.eth2_writes;
    assert(provider.ethernet_tx_service(queues));
    assert(queues.tx[0].sent == 5 && queues.tx[1].sent == 2);
    assert(queues.tx[0].ring.count() == 0 && queues.tx[1].ring.count() == 0);
    assert(sim.doorbells > page0 && sim.eth2_writes > page1);
    auto complete_tx = [&](Hca::TxQueue &t, uint32_t index) {
        const uint32_t at = t.consumer + index;
        auto *entry = t.cq.buffer.cpu + (at & ((1u << Hca::TxQueue::cq_log) - 1)) * 64;
        const uint16_t counter = t.posted_start[(t.posted_tail + index) & Hca::TxQueue::posted_mask];
        memset(entry, 0, 64);
        entry[0x3C] = uint8_t(counter >> 8);
        entry[0x3D] = uint8_t(counter);
        entry[0x3F] = uint8_t((cx5::ethernet_cqe_req << 4) | ((at >> Hca::TxQueue::cq_log) & 1));
    };
    for (uint32_t i = 0; i < 5; ++i)
        complete_tx(queues.tx[0], i);
    for (uint32_t i = 0; i < 2; ++i)
        complete_tx(queues.tx[1], i);
    assert(provider.ethernet_tx_service(queues));
    assert(queues.tx[0].completed == 5 && queues.tx[1].completed == 2);
    assert(queues.tx[0].done_packets == 5 && queues.tx[0].done_bytes == 300 && queues.tx[1].done_packets == 2 &&
           queues.tx[1].done_bytes == 120);
    assert(queues.tx[0].errors == 0 && queues.tx[1].errors == 0);
    // The provider's confirmed totals span both send queues.
    uint32_t confirmed = 0, confirmed_bytes = 0;
    assert(provider.ethernet_try_take_confirmed(queues, confirmed, confirmed_bytes));
    assert(confirmed == 7 && confirmed_bytes == 420);
    assert(provider.ethernet_ip_stop(queues) && provider.ethernet_teardown(queues));
    // With tss off everything is exactly as before: the queue-1 flow stages
    // on queue 0, which is the only live queue.
    Hca::EthernetQueues one;
    assert(provider.ethernet_create(one) && provider.ethernet_ip_start(one, 9000));
    assert(!one.tss && !one.tx[1].live);
    tcp(q1);
    assert(provider.ethernet_try_transmit(one, {wire, WireRead::read, 60}, bytes) == 0);
    assert(one.tx[0].sent == 1 && one.tx[1].sent == 0); // the queue-1 flow queues on 0
    assert(one.tx[1].ring.count() == 0);
    assert(provider.ethernet_ip_stop(one) && provider.ethernet_teardown(one));
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS Ethernet TSS provider staging: hash picks the send queue, no-tuple frames stay on queue 0, a faulted "
         "target refuses, one pass posts both rings and totals span both queues");
}

// Worker shards through the provider: the driver-side shard poll stages an
// RQ 3 completion onto worker 1, and the provider's shard take names the
// delivering queue. The serial take refuses a multi-worker generation
// without consuming, an out-of-range worker and a too-small buffer refuse
// too, each leaving the preloaded origin and the zero byte count.
__attribute__((noinline)) static void ethernet_shard_take_origin() {
    reset();
    Hca hca;
    AppleProvider provider;
    assert(hca.start() && hca.configure_ethernet_mtu(9000) && provider.prepare(hca));
    sim.eth_log_max_rqt_size = 2; // four-entry RQTs fit
    Hca::EthernetQueues queues;
    assert(provider.ethernet_create(queues, true, true, false, {}, false, false, false, 4, 2, 2));
    assert(queues.rx_workers == 2 && queues.rqt_entries == 4);
    assert(provider.ethernet_ip_start(queues, 9000));
    uint8_t wire[60];
    const uint8_t broadcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    memset(wire, 0, sizeof wire);
    memcpy(wire, broadcast, 6);
    memcpy(wire + 6, hca.mac, 6);
    wire[12] = 0x08;
    wire[13] = 0x06;
    wire[11] = 0x3D;
    {
        auto &rx = queues.rx[3]; // one completion on RQ 3
        memcpy(rx.pool.cpu, wire, 60);
        memset(rx.cq.buffer.cpu, 0, 64);
        cx5::write_be32(rx.cq.buffer.cpu + 0x2C, 60);
        rx.cq.buffer.cpu[0x3D] = 0;
        rx.cq.buffer.cpu[0x3F] = uint8_t((cx5::ethernet_cqe_resp_send << 4) | 0);
    }
    unsigned consumed = 0;
    assert(hca.ethernet_ip_rx_poll_shard(queues, 1, 2, &consumed) && consumed == 1);
    uint8_t received[16384]{};
    uint16_t bytes = 99;
    uint8_t origin = 0xC5;
    assert(!provider.ethernet_take_frame(queues, received, sizeof received, bytes, nullptr, nullptr, &origin));
    assert(bytes == 0 && origin == 0xC5); // serial API: wrong mode
    bytes = 99;
    assert(!provider.ethernet_take_frame_shard(queues, 2, received, sizeof received, bytes, nullptr, nullptr, &origin));
    assert(bytes == 0 && origin == 0xC5); // worker out of range
    bytes = 99;
    assert(!provider.ethernet_take_frame_shard(queues, 1, received, 59, bytes, nullptr, nullptr, &origin));
    assert(bytes == 0 && origin == 0xC5); // too-small: origin kept
    assert(provider.ethernet_take_frame_shard(queues, 1, received, sizeof received, bytes, nullptr, nullptr, &origin));
    assert(bytes == 60 && !memcmp(received, wire, 60) && origin == 3);
    assert(provider.ethernet_ip_stop(queues));
    assert(provider.ethernet_teardown(queues));
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS provider shard take: serial take refuses a multi-worker "
         "generation, out-of-range and too-small shard takes keep the "
         "preloaded origin, and the serving take names RQ 3 on worker 1");
}

// Shard peek/retire through the provider: every refused peek zeroes the
// caller's view - guard, idle shard or closed admission; a peeked head
// carries the exact payload and origin until a retire or a take consumes
// it; and quiescence clears a borrowed view, no-ops the stale retire and
// leaves the staged head for stop to charge RQ 3 exactly once.
__attribute__((noinline)) static void ethernet_shard_view_retire() {
    reset();
    Hca hca;
    AppleProvider provider;
    assert(hca.start() && hca.configure_ethernet_mtu(9000) && provider.prepare(hca));
    sim.eth_log_max_rqt_size = 2; // four-entry RQTs fit
    Hca::EthernetQueues queues;
    assert(provider.ethernet_create(queues, true, true, false, {}, false, false, false, 4, 2, 2));
    assert(queues.rx_workers == 2);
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
    {
        cx5::EthernetRxRing::View v;
        dirty(v);
        assert(!provider.ethernet_peek_frame_shard(queues, 1, v) && zeroed(v));
        provider.ethernet_retire_frame_shard(queues, 1); // no-op pre-start
    }
    assert(provider.ethernet_ip_start(queues, 9000));
    uint8_t wire[60];
    const uint8_t broadcast[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    memset(wire, 0, sizeof wire);
    memcpy(wire, broadcast, 6);
    memcpy(wire + 6, hca.mac, 6);
    wire[12] = 0x08;
    wire[13] = 0x06;
    auto stage3 = [&](uint8_t tag) {
        wire[11] = tag;
        auto &rx = queues.rx[3];
        assert(rx.producer - rx.harvest >= 1);
        memcpy(rx.pool.cpu + uint64_t(rx.harvest % 32) * 65536, wire, 60);
        const uint32_t h = rx.harvest, cc = rx.consumer;
        auto *e = rx.cq.buffer.cpu + (cc & 31) * 64;
        memset(e, 0, 64);
        cx5::write_be32(e + 0x2C, 60);
        e[0x3C] = uint8_t(h >> 8);
        e[0x3D] = uint8_t(h);
        e[0x3F] = uint8_t((cx5::ethernet_cqe_resp_send << 4) | ((cc >> 5) & 1u));
        unsigned consumed = 0;
        assert(hca.ethernet_ip_rx_poll_shard(queues, 1, 2, &consumed) && consumed == 1);
    };
    {
        cx5::EthernetRxRing::View v;
        dirty(v);
        assert(!provider.ethernet_peek_frame_shard(queues, 0, v) && zeroed(v));
        stage3(0x55);
        dirty(v);
        assert(!provider.ethernet_peek_frame_shard(queues, 2, v) && zeroed(v));
        assert(provider.ethernet_peek_frame_shard(queues, 1, v) && v.bytes == 60 && v.queue == 3 && !v.segments &&
               v.checksum == cx5::EthernetRxChecksum::none && v.data[11] == 0x55 && !memcmp(v.data, wire, 60));
        assert(provider.ethernet_peek_frame_shard(queues, 1, v) && v.data[11] == 0x55); // a peek consumes nothing
        provider.ethernet_retire_frame_shard(queues, 1);
        assert(!provider.ethernet_peek_frame_shard(queues, 1, v) && zeroed(v));
    }
    { // Peek then take: the same frame, consumed once, origin exact.
        stage3(0x66);
        cx5::EthernetRxRing::View v;
        assert(provider.ethernet_peek_frame_shard(queues, 1, v) && v.data[11] == 0x66 && v.queue == 3);
        uint8_t received[16384]{};
        uint16_t bytes = 0;
        uint8_t origin = 0xC5;
        assert(
            provider.ethernet_take_frame_shard(queues, 1, received, sizeof received, bytes, nullptr, nullptr, &origin));
        assert(bytes == 60 && origin == 3 && received[11] == 0x66);
        assert(!provider.ethernet_peek_frame_shard(queues, 1, v) && zeroed(v));
        bytes = 99;
        origin = 0xC5; // preload both again
        assert(!provider.ethernet_take_frame_shard(queues, 1, received, sizeof received, bytes, nullptr, nullptr,
                                                   &origin));
        assert(bytes == 0 && origin == 0xC5); // empty shard: nothing taken
    }
    { // A successful shard borrow followed by provider quiescence: the
        // repeat peek on the SAME view is refused and comes back zeroed,
        // the stale retire is a no-op so the head stays staged, and stop
        // then charges RQ 3 for it exactly once. Teardown under
        // quiescence is the documented lifecycle.
        stage3(0x77);
        cx5::EthernetRxRing::View v;
        assert(provider.ethernet_peek_frame_shard(queues, 1, v) && v.data[11] == 0x77 && v.queue == 3); // borrowed head
        provider.quiesce();
        assert(!provider.ethernet_peek_frame_shard(queues, 1, v) && zeroed(v));
        dirty(v); // out-of-range too
        assert(!provider.ethernet_peek_frame_shard(queues, 2, v) && zeroed(v));
        provider.ethernet_retire_frame_shard(queues, 1); // no-op: closed
        const unsigned dropped = queues.rx[3].dropped;
        assert(provider.ethernet_ip_stop(queues));
        assert(queues.rx[3].dropped == dropped + 1); // the staged head
        assert(!provider.ethernet_peek_frame_shard(queues, 1, v) && zeroed(v));
        provider.ethernet_retire_frame_shard(queues, 1); // no-op after stop
    }
    assert(provider.ethernet_teardown(queues));
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS provider shard peek/retire: every refused peek zeroes the "
         "preloaded view, the borrowed head matches the serving take "
         "through retire, and quiescence clears the borrowed view before "
         "stop charges the staged head once");
}
// What a standard verbs application (UCX, perftest) asks for by default:
// more inline data than there is room for, the local-write and
// remote-atomic rights on queue pairs and regions, a flow label and a
// traffic class, and a port that reports its width and speed.
static void standard_application_requests() {
    reset();
    Hca hca;
    hca.user_queues_requested = true;
    AppleProvider provider;
    assert(hca.start() && hca.user_queues && provider.prepare(hca) && provider.bind_network("test-only-interface"));
    assert(provider.install_default_gid());
    // No atomics are advertised, so none may be granted below.
    alignas(8) uint8_t device[0x130]{};
    assert(AppleProvider::query_device(provider.device(), device, nullptr) == 0 && get<uint32_t>(device, 0x68) == 0);
    Session s, other;
    s.open(provider);
    other.open(provider);
    alignas(8) uint8_t vma[0xb0]{};
    put<uint64_t>(vma, 8, realmlx5_cq_map_bytes(5));
    put<uint64_t>(vma, 0x10, AppleProvider::uar_page_number);
    put<uint64_t>(vma, 0x18, 3);
    put<uint64_t>(vma, 0x20, 0x20000);
    assert(AppleProvider::mmap(s.context, vma) == 0);
    auto *uar_map = get<IOSubMemoryDescriptor *>(vma, 0x28);
    assert(uar_map);
    auto create = [&](Session &who, uint32_t inline_wanted) {
        alignas(8) uint8_t qa[0x58]{};
        put<void *>(qa, 0x10, who.cq);
        put<void *>(qa, 0x18, who.cq);
        put<uint32_t>(qa, 0x30, 31);
        put<uint32_t>(qa, 0x34, 31);
        put<uint32_t>(qa, 0x38, 1);
        put<uint32_t>(qa, 0x3c, 1);
        put<uint32_t>(qa, 0x40, inline_wanted);
        put<uint32_t>(qa, 0x4c, 2);
        assert(AppleProvider::create_qp(who.qp, qa, who.udata) == 0 && get<uint32_t>(qa, 0x30) >= 31 &&
               (get<uint32_t>(qa, 0x34) == 31 || get<uint32_t>(qa, 0x34) == 32));
        { // Sized as Linux sizes it where the process posts for itself,
            // with one request's room kept where the kernel posts.
            const unsigned blocks = realmlx5_request_blocks(1, get<uint32_t>(qa, 0x40));
            const uint32_t granted = get<uint32_t>(qa, 0x30);
            assert(granted == realmlx5_sq_requests(realmlx5_sq_log(31, blocks, 1), blocks, 1) ||
                   granted == realmlx5_sq_requests(realmlx5_sq_log(31, blocks, 0), blocks, 0));
        }
        return get<uint32_t>(qa, 0x40);
    };
    for (auto *who : {&s, &other}) {
        assert(AppleProvider::alloc_pd(who->pd, who->udata) == 0);
        uint32_t attr[3] = {31, 0, 0};
        assert(AppleProvider::create_cq(who->cq, attr, who->udata) == 0);
    }
    // Inline data: granted where the process posts (the send queue then
    // holds larger requests), up to the most a request may carry; nothing
    // where the kernel posts, never above what was asked; query_qp names
    // the same room.
    assert(create(s, 64) == 64);
    assert(AppleProvider::destroy_qp(s.qp, s.udata) == 0);
    assert(create(s, 12) == 12);
    assert(AppleProvider::destroy_qp(s.qp, s.udata) == 0);
    assert(create(s, 0) == 0);
    assert(AppleProvider::destroy_qp(s.qp, s.udata) == 0);
    assert(create(s, 0xffffffffu) == REALMLX5_USER_MAX_INLINE);
    assert(create(other, 64) == 0);
    {
        alignas(8) uint8_t attr[0xc8]{}, init[0x58]{};
        assert(AppleProvider::query_qp(s.qp, attr, 0, init) == 0 &&
               get<uint32_t>(attr, 0x34) == REALMLX5_USER_MAX_INLINE);
        assert(AppleProvider::query_qp(other.qp, attr, 0, init) == 0 && get<uint32_t>(attr, 0x34) == 0);
    }
    // Registration with remote atomic: the right is in the memory key (a
    // queue pair made through a command channel may use it); the driver's
    // own queue pairs check no request against it.
    const int all = 1 | 2 | 4 | 8;
    assert(AppleProvider::register_mr(s.pd, 0x1000000, 8192, 0x1000000, all, s.udata, &s.mr) == 0 && s.mr);
    {
        const uint8_t *key = sim.command.data() + 16;
        assert(cx5::get_bits(key, 64, 0x11, 1) == 1 && cx5::get_bits(key, 64, 0x12, 4) == 15);
    }
    assert(AppleProvider::register_mr(other.pd, 0x1000000, 8192, 0x1000000, 4 | 8, other.udata, &other.mr) == 0 &&
           other.mr);
    {
        const uint8_t *key = sim.command.data() + 16;
        assert(cx5::get_bits(key, 64, 0x11, 1) == 1 && cx5::get_bits(key, 64, 0x12, 4) == 5);
    }
    void *refused = nullptr;
    assert(AppleProvider::register_mr(s.pd, 0x1000000, 8192, 0x1000000, 2 | 8, s.udata, &refused) == -EINVAL &&
           !refused);
    assert(AppleProvider::register_mr(s.pd, 0x1000000, 8192, 0x1000000, 1 | 32, s.udata, &refused) == -EINVAL &&
           !refused);
    // A region windows may be bound to (16) is made like any other. A
    // window of either kind is a free, changeable, indirect key in the same
    // protection domain; the second kind may be invalidated by the peer.
    // Re-registration keeps the object and gives it new keys.
    {
        void *bindable = nullptr;
        assert(AppleProvider::register_mr(s.pd, 0x1000000, 8192, 0x1000000, 1 | 16, s.udata, &bindable) == 0 &&
               bindable);
        for (uint32_t kind : {1u, 2u}) {
            alignas(8) uint8_t mw[0x20]{};
            put<void *>(mw, 0, provider.device());
            put<void *>(mw, 8, s.pd);
            put<uint32_t>(mw, 0x1c, kind);
            assert(AppleProvider::alloc_mw(mw, s.udata) == 0 && get<uint32_t>(mw, 0x18));
            const uint8_t *key = sim.command.data() + 16;
            assert(cx5::get_bits(key, 64, 0x1, 1) == 1 && cx5::get_bits(key, 64, 0x10, 1) == 1 &&
                   cx5::get_bits(key, 64, 0x16, 2) == 2 && cx5::get_bits(key, 64, 0x67, 1) == (kind == 2) &&
                   cx5::get_bits(key, 64, 0x40, 32) == 0 && cx5::get_bits(key, 64, 0x1a0, 32) == 4);
            assert(AppleProvider::alloc_mw(mw, s.udata) == -EINVAL);
            assert(AppleProvider::alloc_mw(mw, other.udata) == -EINVAL);
            assert(AppleProvider::dealloc_mw(mw) == 0 && AppleProvider::dealloc_mw(mw) == -EINVAL);
        }
        alignas(8) uint8_t odd[0x20]{};
        put<void *>(odd, 0, provider.device());
        put<void *>(odd, 8, s.pd);
        put<uint32_t>(odd, 0x1c, 3);
        assert(AppleProvider::alloc_mw(odd, s.udata) == -EOPNOTSUPP);
        const uint32_t before = get<uint32_t>(bindable, 0x10);
        void *fresh = &odd;
        assert(AppleProvider::reregister_mr(bindable, 4, 0, 0, 0, 7, nullptr, s.udata, &fresh) == 0 && !fresh);
        assert(get<uint32_t>(bindable, 0x10) != before &&
               get<uint32_t>(bindable, 0x10) == get<uint32_t>(bindable, 0x14));
        assert(AppleProvider::reregister_mr(bindable, 0, 0, 0, 0, 7, nullptr, s.udata, &fresh) == -EINVAL);
        assert(AppleProvider::reregister_mr(bindable, 4, 0, 0, 0, 7, nullptr, other.udata, &fresh) == -EINVAL);
        assert(AppleProvider::reregister_mr(bindable, 1, 0x2000000, 4096, 0x2000000, 0, nullptr, s.udata, &fresh) == 0);
        assert(AppleProvider::deregister_mr(bindable, nullptr) == 0);
    }
    // To INIT with every right an application names: accepted, the remote
    // write and read rights programmed, and only those reported back. A
    // right nobody knows is still refused. Then to RTR with a flow label
    // and a traffic class, both programmed into the primary path.
    {
        alignas(8) uint8_t attr[0xc8]{};
        put<uint32_t>(attr, 0, 1);
        put<uint32_t>(attr, 0x20, 16 | 6);
        put<uint32_t>(attr, 0xbc, 1);
        assert(AppleProvider::modify_qp(s.qp, attr, 1 | 8 | 16 | 32, s.udata) == -EOPNOTSUPP);
    }
    s.flow_label = 0xabcde;
    s.traffic_class = 0x6a;
    s.connect(hca, 15);
    {
        alignas(8) uint8_t attr[0xc8]{}, init[0x58]{};
        assert(AppleProvider::query_qp(s.qp, attr, 0, init) == 0 && get<uint32_t>(attr, 0) == 3 &&
               get<uint32_t>(attr, 0x20) == 6);
    }
    // Local write alone, a label wider than twenty bits and a class of all
    // ones on the kernel-posted queue pair.
    other.flow_label = 0xfff12345;
    other.traffic_class = 0xff;
    other.connect(hca, 1 | 4);
    {
        alignas(8) uint8_t attr[0xc8]{}, init[0x58]{};
        assert(AppleProvider::query_qp(other.qp, attr, 0, init) == 0 && get<uint32_t>(attr, 0x20) == 4);
    }
    // A reset and a second connection without either carries neither.
    {
        alignas(8) uint8_t reset_attr[0xc8]{};
        assert(AppleProvider::modify_qp(other.qp, reset_attr, 1, other.udata) == 0);
        other.flow_label = 0;
        other.traffic_class = 0;
        other.connect(hca);
    }

    // Port width and speed follow the rate a media sample read: 1X SDR
    // until one did, then the Linux codes for the rate, and 1X SDR again
    // once the link is seen down. A state-only sample issues no media
    // command and leaves a known rate alone while the link is up.
    alignas(8) uint8_t port[0x48]{};
    auto width_speed = [&] {
        memset(port, 0xa5, sizeof(port));
        assert(AppleProvider::query_port(provider.device(), 1, port) == 0);
        return std::pair<unsigned, unsigned>{get<uint8_t>(port, 0x41), get<uint16_t>(port, 0x42)};
    };
    using SS = AppleProvider::SampleStatus;
    bool a = false, p = false, v = false;
    Hca::PortMedia media{};
    assert(provider.sample_port(a) && a && !sim.ptys.calls);
    assert(width_speed() == std::make_pair(1u, 1u) && get<uint32_t>(port, 8) == 4);
    sim.ptys.reply[0x25] = 0x10;
    sim.ptys.reply[0x2f] = 7; // 100GBASE-CR4 on a direct-attach cable
    assert(provider.try_sample_port(a, p, v, &media) == SS::ok && v && p && a && sim.ptys.calls == 1);
    assert(width_speed() == std::make_pair(2u, 32u) && get<uint32_t>(port, 8) == 4 && get<uint8_t>(port, 0x44) == 5);
    assert(provider.sample_port(a) && a && provider.try_sample_port(a) == SS::ok && sim.ptys.calls == 1);
    assert(width_speed() == std::make_pair(2u, 32u));
    assert(provider.sample_port(a, p, v) == SS::ok && sim.ptys.calls == 1 && width_speed() == std::make_pair(2u, 32u));
    sim.ptys.reply[0x25] = 0;
    sim.ptys.reply[0x27] = 0x40; // 40GBASE-CR4
    assert(provider.sample_port(a, p, v, nullptr, &media) == SS::ok && width_speed() == std::make_pair(2u, 8u));
    sim.ptys.reply[0x27] = 0;
    sim.ptys.reply[0x24] = 0x08; // 25GBASE-CR
    assert(provider.try_sample_port(a, p, v, &media) == SS::ok && width_speed() == std::make_pair(1u, 32u));
    sim.ptys.reply[0x24] = 0;
    sim.ptys.reply[0x26] = 0x10; // 10GBASE-CR
    assert(provider.try_sample_port(a, p, v, &media) == SS::ok && width_speed() == std::make_pair(1u, 8u));
    sim.ptys.reply[0x26] = 0;
    sim.ptys.reply[6] = 0x01;
    sim.ptys.reply[7] = 0xf4; // the data rate alone: 50 Gb/s
    assert(provider.try_sample_port(a, p, v, &media) == SS::ok && width_speed() == std::make_pair(1u, 64u));
    // Firmware refuses the media register: the rate is not known any more.
    sim.ptys.refuse = true;
    assert(provider.try_sample_port(a, p, v, &media) == SS::ok && a && width_speed() == std::make_pair(1u, 1u));
    sim.ptys.refuse = false;
    assert(provider.try_sample_port(a, p, v, &media) == SS::ok && width_speed() == std::make_pair(1u, 64u));
    // The virtual port down with carrier: a media sample keeps the rate, a
    // state-only one forgets it. No carrier: forgotten by either.
    sim.vport = 0x10;
    assert(provider.try_sample_port(a, p, v, &media) == SS::ok && p && !a && width_speed() == std::make_pair(1u, 64u));
    assert(get<uint32_t>(port, 8) == 1);
    assert(provider.sample_port(a) && !a && width_speed() == std::make_pair(1u, 1u));
    sim.vport = 0x11;
    assert(provider.try_sample_port(a, p, v, &media) == SS::ok && a && width_speed() == std::make_pair(1u, 64u));
    const unsigned reads = sim.ptys.calls;
    sim.paos_state = 0;
    assert(provider.try_sample_port(a, p, v, &media) == SS::ok && !p && !a && sim.ptys.calls == reads);
    assert(width_speed() == std::make_pair(1u, 1u) && get<uint32_t>(port, 8) == 1 && get<uint8_t>(port, 0x44) == 3);
    sim.paos_state = 1;

    // The context goes while its UAR mapping is held; the next one sweeps.
    s.close();
    other.close();
    uar_map->release();
    Session third;
    third.open(provider);
    AppleProvider::dealloc_context(third.context);
    assert(provider.dispose() && hca.stop() && !sim.buffers);
    reset();
    puts("PASS standard application requests: inline data granted down, local-write and remote-atomic rights accepted "
         "and not granted, flow label and traffic class programmed, port width and speed from the sampled rate");
}

// RDMA read depths: what the device reports, what a queue pair may ask for
// at RTR (inbound reads answered) and at RTS (reads initiated), what is
// programmed and what query_qp reports afterwards.
static void read_depths() {
    auto depths = [](void *qp) {
        alignas(8) uint8_t attr[0xc8]{}, init[0x58]{};
        assert(AppleProvider::query_qp(qp, attr, 0, init) == 0);
        return std::pair<unsigned, unsigned>{get<uint8_t>(attr, 0xb7), get<uint8_t>(attr, 0xb6)};
    };
    auto access = [](void *qp) {
        alignas(8) uint8_t attr[0xc8]{}, init[0x58]{};
        assert(AppleProvider::query_qp(qp, attr, 0, init) == 0);
        return get<uint32_t>(attr, 0x20);
    };
    auto state = [](void *qp) {
        alignas(8) uint8_t attr[0xc8]{}, init[0x58]{};
        assert(AppleProvider::query_qp(qp, attr, 0, init) == 0);
        return get<uint32_t>(attr, 0);
    };
    auto to_reset = [](Session &s) {
        alignas(8) uint8_t attr[0xc8]{};
        assert(AppleProvider::modify_qp(s.qp, attr, 1, s.udata) == 0);
    };
    { // A device that reports 16 each way (the simulation's default).
        reset();
        sim.query_qp_state = 0xff; // query_qp answers with the state the driver asked for
        Hca hca;
        AppleProvider provider;
        assert(hca.start() && provider.prepare(hca) && provider.bind_network("test-only-interface"));
        assert(provider.install_default_gid());
        assert(hca.log_read_responder_max == 4 && hca.log_read_requester_max == 4);
        alignas(8) uint8_t device[0x130]{};
        assert(AppleProvider::query_device(provider.device(), device, nullptr) == 0);
        assert(get<uint32_t>(device, 0x64) == 16 && get<uint32_t>(device, 0x70) == 16 &&
               get<uint32_t>(device, 0x6c) == 16 * get<uint32_t>(device, 0x2c) && get<uint32_t>(device, 0x68) == 0);
        Session s;
        s.open(provider);
        s.resources();
        // The default request, one each: both fields zero, as before.
        s.connect(hca);
        assert(state(s.qp) == 3 && depths(s.qp) == std::make_pair(1u, 1u) && access(s.qp) == 6);
        // Sixteen each, what a stock UCX peer needs.
        to_reset(s);
        s.dest_reads = 16;
        s.own_reads = 16;
        s.connect(hca);
        assert(depths(s.qp) == std::make_pair(16u, 16u) && access(s.qp) == 6);
        // Not powers of two: the responder holds more (5 -> 8), the
        // requester sends fewer (5 -> 4), and both are reported so.
        to_reset(s);
        s.dest_reads = 5;
        s.own_reads = 5;
        s.connect(hca);
        assert(depths(s.qp) == std::make_pair(8u, 4u));
        to_reset(s);
        s.dest_reads = 9;
        s.own_reads = 15;
        s.connect(hca);
        assert(depths(s.qp) == std::make_pair(16u, 8u));
        // None: no remote read right, remote write kept; the requester
        // still has the hardware's one.
        to_reset(s);
        s.dest_reads = 0;
        s.own_reads = 0;
        s.connect(hca);
        assert(depths(s.qp) == std::make_pair(0u, 1u) && access(s.qp) == 2);
        // The right comes back with the next connection that asks.
        to_reset(s);
        s.dest_reads = 1;
        s.own_reads = 1;
        s.connect(hca);
        assert(depths(s.qp) == std::make_pair(1u, 1u) && access(s.qp) == 6);
        // Above the device's limit: refused where it is asked, no command
        // sent, the queue pair left in the state it had.
        to_reset(s);
        s.dest_reads = 17;
        s.connect(hca, 6, 3, 64, nullptr, 0, -EINVAL);
        assert(state(s.qp) == 1);
        to_reset(s);
        s.dest_reads = 16;
        s.own_reads = 17;
        s.expect_rts = -EINVAL;
        s.connect(hca);
        assert(state(s.qp) == 2 && depths(s.qp) == std::make_pair(16u, 0u));
        to_reset(s);
        s.dest_reads = 255;
        s.connect(hca, 6, 3, 64, nullptr, 0, -EINVAL);
        to_reset(s);
        s.dest_reads = 1;
        s.own_reads = 255;
        s.connect(hca);
        assert(state(s.qp) == 2);
        to_reset(s);
        s.own_reads = 16;
        s.expect_rts = 0;
        s.connect(hca);
        assert(state(s.qp) == 3 && depths(s.qp) == std::make_pair(1u, 16u));
        s.close();
        assert(provider.dispose() && hca.stop() && !sim.buffers);
    }
    { // A device that reports different limits: each is its own.
        reset();
        sim.log_max_ra_res_qp = 3;
        sim.log_max_ra_req_qp = 1;
        Hca hca;
        AppleProvider provider;
        assert(hca.start() && provider.prepare(hca) && provider.bind_network("test-only-interface"));
        assert(provider.install_default_gid());
        alignas(8) uint8_t device[0x130]{};
        assert(AppleProvider::query_device(provider.device(), device, nullptr) == 0);
        assert(get<uint32_t>(device, 0x64) == 8 && get<uint32_t>(device, 0x70) == 2 &&
               get<uint32_t>(device, 0x6c) == 8 * get<uint32_t>(device, 0x2c));
        Session s;
        s.open(provider);
        s.resources();
        s.dest_reads = 9;
        s.connect(hca, 6, 3, 64, nullptr, 0, -EINVAL);
        to_reset(s);
        s.dest_reads = 8;
        s.own_reads = 3;
        s.expect_rts = -EINVAL;
        s.connect(hca);
        to_reset(s);
        s.own_reads = 2;
        s.expect_rts = 0;
        s.connect(hca);
        assert(depths(s.qp) == std::make_pair(8u, 2u));
        s.close();
        assert(provider.dispose() && hca.stop() && !sim.buffers);
    }
    { // A device that reports one, or more than the context field holds.
        reset();
        sim.log_max_ra_res_qp = 0;
        sim.log_max_ra_req_qp = 0;
        {
            Hca hca;
            AppleProvider provider;
            assert(hca.start() && provider.prepare(hca) && provider.bind_network("test-only-interface"));
            assert(provider.install_default_gid());
            alignas(8) uint8_t device[0x130]{};
            assert(AppleProvider::query_device(provider.device(), device, nullptr) == 0);
            assert(get<uint32_t>(device, 0x64) == 1 && get<uint32_t>(device, 0x70) == 1);
            Session s;
            s.open(provider);
            s.resources();
            s.dest_reads = 2;
            s.connect(hca, 6, 3, 64, nullptr, 0, -EINVAL);
            to_reset(s);
            s.dest_reads = 1;
            s.own_reads = 2;
            s.expect_rts = -EINVAL;
            s.connect(hca);
            to_reset(s);
            s.own_reads = 1;
            s.expect_rts = 0;
            s.connect(hca);
            s.close();
            assert(provider.dispose() && hca.stop() && !sim.buffers);
        }
        reset();
        sim.log_max_ra_res_qp = 20;
        sim.log_max_ra_req_qp = 63;
        {
            Hca hca;
            AppleProvider provider;
            assert(hca.start() && provider.prepare(hca) && provider.bind_network("test-only-interface"));
            assert(provider.install_default_gid() && hca.log_read_responder_max == 7 &&
                   hca.log_read_requester_max == 7);
            alignas(8) uint8_t device[0x130]{};
            assert(AppleProvider::query_device(provider.device(), device, nullptr) == 0);
            assert(get<uint32_t>(device, 0x64) == 128 && get<uint32_t>(device, 0x70) == 128);
            assert(provider.dispose() && hca.stop() && !sim.buffers);
        }
    }
    reset();
    puts("PASS read depths: device attributes from the capabilities, responder resources and initiator depth "
         "programmed at RTR and RTS, rounded up and down, none withdraws remote read, above the limit refused");
}

// The address the system gives the port, through the provider: refused as
// busy while a queue pair or a process's channel exists; otherwise entry 0
// of the address table leaves and returns with the new address, the other
// live entries are written with it, the family's copy agrees, the rules
// move. A failure puts back what was there. Promiscuous receive is asked
// for again with each table; the aggregate commands go through.
static void port_address_provider() {
    reset();
    Hca hca;
    AppleProvider provider;
    using P = AppleProvider;
    using A = P::AddressStatus;
    Hca::EthernetQueues queues;
    Hca::EthernetSteering steering;
    const uint8_t bond[6] = {0x02, 0xaa, 0xbb, 0x01, 0x02, 0x03}, group[6] = {0x01, 0, 0x5e, 1, 2, 3}, nobody[6] = {};
    assert(provider.port_address(steering, bond) == A::failed); // not prepared
    assert(hca.start() && hca.configure_ethernet_mtu(9000) && provider.prepare(hca) &&
           provider.bind_network("test-only-interface"));
    default_gid_context = nullptr;
    default_gid_reserved = false;
    assert(provider.install_default_gid());
    uint8_t own[6], own_gid[16];
    memcpy(own, hca.mac, 6);
    memcpy(own_gid, hca.gid, 16);
    assert(provider.ethernet_create(queues) && provider.ethernet_ip_start(queues, 9000));
    assert(provider.ethernet_steer(steering, queues, cx5::EthernetSteeringScope::ipv6));
    auto fill = [&](uint8_t *a, const uint8_t *g, unsigned index) {
        memset(a, 0, 0x30);
        put(a, 0, bound_network);
        put(a, 8, provider.device());
        memcpy(a + 0x10, g, 16);
        put<uint32_t>(a, 0x20, 2);
        put<uint16_t>(a, 0x24, uint16_t(index));
        put<uint32_t>(a, 0x28, 1);
    };
    const uint8_t v4[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 7};
    const uint8_t v6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7};
    alignas(8) uint8_t a4[0x30], a6[0x30];
    void *c4 = nullptr, *c6 = nullptr;
    fill(a4, v4, 2);
    assert(AppleProvider::add_gid(a4, &c4) == 0);
    fill(a6, v6, 1);
    assert(AppleProvider::add_gid(a6, &c6) == 0);
    auto rules = [&](const uint8_t mac[6]) {
        unsigned n = 0;
        for (const auto &entry : sim.ftes)
            n += !memcmp(entry.second.mac, mac, 6);
        return n;
    };
    const unsigned ours = rules(own);
    assert(ours >= 4 && !rules(bond));
    const auto first = provider.gid_status();
    assert(first.live);
    size_t writes = sim.roce_address_writes.size();
    // The one it has: nothing to do. Not a station address: refused.
    assert(provider.port_address(steering, own) == A::ok && provider.port_address(steering, group) == A::refused &&
           provider.port_address(steering, nobody) == A::refused && sim.roce_address_writes.size() == writes &&
           rules(own) == ours);
    assert(!memcmp(hca.mac, own, 6) && provider.gid_status().adds == first.adds &&
           provider.gid_status().deletes == first.deletes);
    // Changed, and neither a process's channel nor a queue pair holds it up.
    {
        uint64_t token = 0;
        assert(provider.user_open(token) == P::user_ok);
        Session s;
        s.open(provider);
        s.resources();
        assert(provider.queue_pairs() == 1);
        assert(provider.port_address(steering, bond) == A::ok && !memcmp(hca.mac, bond, 6) &&
               !memcmp(hca.permanent_mac, own, 6));
        s.close();
        assert(provider.queue_pairs() == 0);
        assert(provider.user_close(token) == P::user_ok);
    }
    assert(rules(bond) == ours && !rules(own));
    assert(!memcmp(static_cast<uint8_t *>(bound_network) + 0x10, bond, 6));
    {
        const auto now = provider.gid_status();
        assert(now.live && now.adds == first.adds + 1 && now.deletes == first.deletes + 1);
    }
    assert(sim.roce_address_writes.size() == writes + 4);
    {
        const auto &w = sim.roce_address_writes;
        assert(w[writes].index == 0 && !w[writes].enable); // entry 0 leaves first
        assert(w[writes + 1].index == 1 && w[writes + 1].enable && !memcmp(w[writes + 1].mac, bond, 6) &&
               !memcmp(w[writes + 1].address, v6, 16));
        assert(w[writes + 2].index == 2 && w[writes + 2].enable && !memcmp(w[writes + 2].mac, bond, 6) &&
               !memcmp(w[writes + 2].address + 12, v4 + 12, 4));
        assert(w[writes + 3].index == 0 && w[writes + 3].enable && !memcmp(w[writes + 3].mac, bond, 6) &&
               !memcmp(w[writes + 3].address, hca.gid, 16));
    }
    assert(memcmp(hca.gid, own_gid, 16) && hca.gid[8] == (bond[0] ^ 2) && !memcmp(hca.gid + 13, bond + 3, 3));
    {
        uint8_t got[16];
        assert(AppleProvider::query_gid(provider.device(), 1, 0, got) == 0 && !memcmp(got, hca.gid, 16));
    }
    assert(provider.port_address_listed() && sim.address_lists.size() == 1 &&
           !memcmp(sim.address_lists[0].data(), bond, 6));
    {
        P::UserPort port{};
        uint64_t token = 0;
        assert(provider.user_open(token) == P::user_ok);
        assert(provider.user_port(token, port) == P::user_ok && !memcmp(port.mac, bond, 6)); // what a process is told
        assert(provider.user_close(token) == P::user_ok);
    }
    // A connection made now leaves from entry 0 with the new address.
    {
        Session s;
        s.open(provider);
        s.resources();
        s.connect(hca);
        s.close();
    }
    // A table made later is made for it.
    assert(provider.ethernet_unsteer(steering) &&
           provider.ethernet_steer(steering, queues, cx5::EthernetSteeringScope::ipv6));
    assert(rules(bond) == ours && !rules(own));
    // A refused rule on the way back: the rules, the address, the GID and
    // entry 0 are as they were before the call.
    writes = sim.roce_address_writes.size();
    sim.fail_opcode = 0x936;
    sim.fail_nth = 2;
    sim.fail_opcode_attempts = 0;
    assert(provider.port_address(steering, own) == A::failed);
    sim.fail_opcode = 0;
    sim.fail_nth = 0;
    assert(!memcmp(hca.mac, bond, 6) && rules(bond) == ours && !rules(own) && provider.gid_status().live);
    assert(sim.roce_address_writes.size() == writes + 2 && !sim.roce_address_writes[writes].enable &&
           sim.roce_address_writes.back().index == 0 && sim.roce_address_writes.back().enable &&
           !memcmp(sim.roce_address_writes.back().mac, bond, 6));
    assert(!memcmp(static_cast<uint8_t *>(bound_network) + 0x10, bond, 6));
    // The vport refuses the list: the change stands, and says so.
    sim.refuse_address_list = true;
    // The family slow to take entry 0 again: the change stands and the
    // sampler's retry brings the entry back.
    default_gid_reserved = true;
    assert(provider.port_address(steering, own) == A::ok && !memcmp(hca.mac, own, 6) && !memcmp(hca.gid, own_gid, 16));
    assert(!provider.port_address_listed() && rules(own) == ours && !rules(bond) && !provider.gid_status().live);
    assert(!memcmp(static_cast<uint8_t *>(bound_network) + 0x10, own, 6));
    sim.refuse_address_list = false;
    assert(!provider.restore_default_gid());
    default_gid_reserved = false;
    assert(provider.restore_default_gid() && provider.gid_status().live &&
           !memcmp(sim.roce_address_writes.back().mac, own, 6) &&
           !memcmp(sim.roce_address_writes.back().address, own_gid, 16));
    // Promiscuous receive: asked for again with each table; a process that
    // has the entry for the remaining frames keeps it.
    assert(provider.port_promiscuous(steering, true) && provider.port_promiscuous_wanted() &&
           sim.ftes.at(48).tirn == steering.tir);
    assert(provider.ethernet_unsteer(steering) && !sim.ftes.count(48) && provider.port_promiscuous_wanted());
    assert(provider.ethernet_steer(steering, queues, cx5::EthernetSteeringScope::ipv6) &&
           sim.ftes.at(48).tirn == steering.tir);
    assert(provider.port_promiscuous(steering, false) && !provider.port_promiscuous_wanted() && !sim.ftes.count(48));
    {
        uint64_t token = 0;
        uint32_t tir = 0, flow = 0;
        uint8_t in[272]{}, out[16]{};
        assert(provider.user_open(token) == P::user_ok);
        cx5::write_be32(in, uint32_t(0x900) << 16);
        assert(provider.user_command(token, in, 272, out, 16, tir) == P::user_ok && tir);
        assert(provider.port_promiscuous(steering, true) && sim.ftes.at(48).tirn == steering.tir);
        assert(provider.user_flow_add(token, steering, tir, nobody, 0, flow) == P::user_refused &&
               sim.ftes.at(48).tirn == steering.tir);
        assert(provider.port_promiscuous(steering, false) && !sim.ftes.count(48));
        assert(provider.user_flow_add(token, steering, tir, nobody, 0, flow) == P::user_ok && flow &&
               sim.ftes.count(48) && sim.ftes.at(48).tirn != steering.tir);
        assert(!provider.port_promiscuous(steering, true) && !provider.port_promiscuous_wanted() &&
               sim.ftes.at(48).tirn != steering.tir);
        assert(provider.user_close(token) == P::user_ok && !sim.ftes.count(48));
    }
    // Before there is a table it is only remembered.
    assert(provider.ethernet_unsteer(steering) && provider.port_promiscuous(steering, true) &&
           provider.port_promiscuous_wanted() && !sim.ftes.count(48));
    assert(provider.ethernet_steer(steering, queues, cx5::EthernetSteeringScope::ipv6) &&
           sim.ftes.at(48).tirn == steering.tir);
    assert(provider.port_promiscuous(steering, false));
    // The aggregate, as the card's first function issues it.
    {
        cx5::LagState state;
        bool active = true;
        cx5_command_result refused{};
        assert(provider.link_aggregate_state(state, active) && !active);
        sim.refuse_lag = 0x840;
        assert(!provider.link_aggregate(P::LagCommand::create, 1, 2, &refused) && refused.firmware_status == 3 &&
               refused.syndrome == 0x1a6);
        sim.refuse_lag = 0;
        assert(provider.link_aggregate(P::LagCommand::create, 1, 2) && sim.lag_active);
        assert(provider.link_aggregate_state(state, active) && active && state.affinity_1 == 1 &&
               state.affinity_2 == 2);
        assert(provider.link_aggregate(P::LagCommand::modify, 2, 2) && sim.lag_affinity_1 == 2 &&
               sim.lag_affinity_2 == 2);
        assert(provider.link_aggregate(P::LagCommand::destroy, 0, 0) && !sim.lag_active &&
               sim.lag_commands.size() == 3);
    }
    fill(a4, v4, 2);
    put<void *>(a4, 0, nullptr);
    assert(AppleProvider::del_gid(a4, &c4) == 0);
    fill(a6, v6, 1);
    put<void *>(a6, 0, nullptr);
    assert(AppleProvider::del_gid(a6, &c6) == 0);
    provider.remove_default_gid();
    assert(!default_gid_context);
    assert(provider.ethernet_ip_stop(queues) && provider.ethernet_unsteer(steering) &&
           provider.ethernet_teardown(queues));
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    puts("PASS port address through the provider: busy with a queue pair or a process's channel, entry 0 and the live "
         "entries "
         "rewritten, the family's copy and the rules moved, a failure undone; promiscuous kept across tables; "
         "aggregate commands");
}
// The RDMA device of an aggregate (docs/link-aggregation.md, step 3). The
// first function's takes its addresses from the bond and gives each queue
// pair a port; the second function's keeps none and takes no queue pair;
// both return to what a port has by itself. The port's link events reach
// whoever asked for them.
static void port_note(void *context, bool up) {
    auto *seen = static_cast<unsigned *>(context);
    seen[up ? 1 : 0]++;
}
static void aggregate_provider() {
    reset();
    family_reset();
    Hca hca;
    AppleProvider provider;
    using P = AppleProvider;
    using Role = P::Aggregate;
    hca.user_queues_requested = true;
    hca.completion_vector = 2;
    hca.port_events_requested = true;
    assert(hca.start() && hca.port_events && provider.prepare(hca));
    // Not bound to an interface yet: asked again later.
    assert(!provider.aggregate(Role::pair, "bond0") && provider.aggregate_role() == Role::own && !family_cleanups);
    assert(provider.bind_network("test-only-interface"));
    default_gid_context = nullptr;
    default_gid_reserved = false;
    assert(provider.install_default_gid());
    const std::array<uint8_t, 16> own4 = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 7};
    const std::array<uint8_t, 16> bond4 = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 198, 51, 100, 9};
    const std::array<uint8_t, 16> bond6 = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9};
    const std::array<uint8_t, 16> later6 = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x21};
    auto &port = family_interfaces[""];
    memcpy(port.mac, hca.mac, 6);
    port.addresses = {own4};
    auto &bond = family_interfaces["bond0"];
    memcpy(bond.mac, hca.mac, 6);
    bond.addresses = {bond4, bond6};
    auto named = [&]() {
        return std::string(reinterpret_cast<const char *>(provider.device()) + 0x938);
    };
    auto entry = [&](unsigned index, const std::array<uint8_t, 16> &gid) {
        uint8_t got[16];
        return P::query_gid(provider.device(), 1, int(index), got) == 0 && !memcmp(got, gid.data(), 16);
    };
    auto empty = [&](unsigned index) {
        const std::array<uint8_t, 16> none{};
        return entry(index, none);
    };
    auto state = [&]() {
        alignas(8) uint8_t attr[0x48]{};
        assert(P::query_port(provider.device(), 1, attr) == 0);
        return get<uint32_t>(attr, 8);
    };
    // The stage a queue pair's first transition leaves in the command: the
    // four bits after the state are the aggregate's port.
    auto init_port = [&](Session &s) {
        alignas(8) uint8_t attr[0xc8]{};
        put<uint32_t>(attr, 0, 1);
        put<uint32_t>(attr, 0x20, 6);
        put<uint32_t>(attr, 0xbc, 1);
        assert(P::modify_qp(s.qp, attr, 1 | 8 | 16 | 32, s.udata) == 0);
        return unsigned(cx5::get_bits(sim.command.data() + 24, 232, 0x4, 4));
    };
    // A port by itself: its own interface's addresses, as the family adds
    // them; asking for what it already is does nothing; no port in a
    // queue pair.
    rdma_roce_rescan_device(provider.device());
    assert(entry(1, own4) && empty(2) && provider.gid_status().live && named().empty());
    assert(provider.aggregate(Role::own) && provider.aggregate_role() == Role::own && !family_cleanups &&
           family_rescans == 1);
    assert(!provider.aggregate_refresh() && !family_cleanups);
    bool up = false;
    sim.vport = 0x11;
    assert(provider.sample_port(up) && up && state() == 4);
    {
        Session s;
        s.open(provider);
        s.resources();
        assert(init_port(s) == 0);
        s.close();
    }
    const auto before = provider.gid_status();
    size_t writes = sim.roce_address_writes.size();
    // A build whose family was not seen to keep the name there: no role
    // but a port's own, and nothing written.
    aggregate_build_seen = false;
    assert(!provider.aggregate(Role::pair, "bond0") && !provider.aggregate(Role::withdrawn) &&
           provider.aggregate(Role::own));
    assert(provider.aggregate_role() == Role::own && named().empty() && !family_cleanups);
    aggregate_build_seen = true;
    // The pair's device: the table is emptied and filled from the bond.
    assert(!provider.aggregate(Role::pair, "an-interface-name-too-long") && named().empty() && !family_cleanups);
    assert(provider.aggregate(Role::pair, "bond0") && provider.aggregate_role() == Role::pair && named() == "bond0");
    assert(family_cleanups == 1 && family_rescans == 2 && !family_refused);
    assert(entry(1, bond4) && entry(2, bond6) && empty(3) && provider.gid_status().live);
    {
        const auto now = provider.gid_status();
        assert(now.adds == before.adds + 1 && now.deletes == before.deletes + 1);
    }
    {
        const auto &w = sim.roce_address_writes;
        assert(w.size() == writes + 5);
        assert(w[writes].index == 0 && !w[writes].enable && w[writes + 1].index == 1 && !w[writes + 1].enable);
        assert(w[writes + 2].index == 0 && w[writes + 2].enable && !memcmp(w[writes + 2].address, hca.gid, 16) &&
               !memcmp(w[writes + 2].mac, hca.mac, 6));
        assert(w[writes + 3].index == 1 && w[writes + 3].enable &&
               !memcmp(w[writes + 3].address + 12, bond4.data() + 12, 4));
        assert(w[writes + 4].index == 2 && w[writes + 4].enable && !memcmp(w[writes + 4].address, bond6.data(), 16));
    }
    assert(provider.aggregate(Role::pair, "bond0") && family_cleanups == 1); // already so
    uint64_t refills = 0, closed = 0;
    provider.aggregate_counts(refills, closed);
    assert(refills == 1 && !closed);
    // Its port is up while either link is.
    sim.vport = 0x10;
    assert(provider.sample_port(up) && !up && state() == 1);
    provider.aggregate_partner(true);
    assert(provider.sample_port(up) && up && state() == 4);
    {
        bool active = false, physical = true, valid = false;
        P::PortBinding binding{};
        assert(provider.sample_port(active, physical, valid, &binding) == P::SampleStatus::ok && valid && active &&
               !binding.raw_active);
    }
    provider.aggregate_partner(false);
    assert(provider.sample_port(up) && !up);
    sim.vport = 0x11;
    assert(provider.sample_port(up) && up);
    // Queue pairs take the two ports in turn, and connect from the bond's
    // addresses.
    Session a, b, c;
    a.open(provider);
    a.resources();
    b.open(provider);
    b.resources();
    c.open(provider);
    c.resources();
    assert(init_port(a) == 1 && init_port(b) == 2 && init_port(c) == 1);
    {
        Session d;
        d.open(provider);
        d.resources();
        d.connect(hca, 6, 3, 64, bond6.data(), 2);
        assert(cx5::get_bits(sim.command.data() + 24, 232, 0x4, 4) == 2); // the port stays in the later moves
        // The bond's addresses change: the table follows on request. The
        // entry a connection sends from keeps its place, as the family
        // keeps it, until the connection is gone; its address is listed
        // again in a free place.
        family_table[2].held = true;
        bond.addresses = {bond6, later6};
        writes = sim.roce_address_writes.size();
        assert(provider.aggregate_refresh() && family_cleanups == 2 && family_rescans == 3 && !family_refused);
        assert(entry(1, bond6) && entry(2, bond6) && entry(3, later6) && empty(4) && provider.gid_status().live);
        {
            const auto &w = sim.roce_address_writes;
            assert(w.size() == writes + 5);
            assert(w[writes].index == 0 && !w[writes].enable && w[writes + 1].index == 1 && !w[writes + 1].enable);
            assert(w[writes + 2].index == 0 && w[writes + 2].enable && w[writes + 3].index == 1 &&
                   w[writes + 3].enable && w[writes + 4].index == 3 && w[writes + 4].enable &&
                   !memcmp(w[writes + 4].address, later6.data(), 16));
        }
        provider.aggregate_counts(refills, closed);
        assert(refills == 2 && !closed);
        d.close();
        alignas(8) uint8_t attr[0x30];
        family_attr(attr, provider.device(), family_table[2].gid, 2);
        put<void *>(attr, 0, nullptr);
        assert(P::del_gid(attr, &family_table[2].context) == 0 && empty(2));
        family_table[2] = FamilyEntry{};
    }
    // The aggregate ends: every queue pair that left reset goes to the
    // error state first, one that did not is left alone.
    {
        Session e;
        e.open(provider);
        e.resources();
        const size_t errors = sim.qp_errors.size();
        assert(provider.link_aggregate(P::LagCommand::create, 1, 2) && sim.lag_active);
        // A refused DESTROY_LAG is asked again: nothing is moved twice.
        sim.refuse_lag = 0x843;
        assert(!provider.link_aggregate(P::LagCommand::destroy, 0, 0) && sim.lag_active &&
               sim.qp_errors.size() == errors + 3);
        sim.refuse_lag = 0;
        assert(provider.link_aggregate(P::LagCommand::destroy, 0, 0) && !sim.lag_active &&
               sim.qp_errors.size() == errors + 3);
        provider.aggregate_counts(refills, closed);
        assert(closed == 3);
        e.close();
    }
    a.close();
    b.close();
    c.close();
    // Stepped back: no address, none accepted, no queue pair, down to RDMA
    // whatever the link; the sampler does not bring entry 0 back.
    writes = sim.roce_address_writes.size();
    assert(provider.aggregate(Role::withdrawn) && provider.aggregate_role() == Role::withdrawn && named().empty());
    assert(family_cleanups == 3 && family_rescans == 3 && !provider.gid_status().live && empty(1) && empty(2) &&
           !default_gid_context);
    for (size_t i = writes; i < sim.roce_address_writes.size(); ++i)
        assert(!sim.roce_address_writes[i].enable);
    assert(sim.roce_address_writes.size() == writes + 3);
    assert(provider.sample_port(up) && !up && state() == 1 && !provider.restore_default_gid());
    provider.aggregate_partner(true);
    assert(provider.sample_port(up) && !up);
    rdma_roce_rescan_device(provider.device()); // an address event of its interface
    assert(family_refused == 2 && !provider.gid_status().live && empty(1) &&
           sim.roce_address_writes.size() == writes + 3);
    {
        Session s;
        s.open(provider);
        assert(P::alloc_pd(s.pd, s.udata) == 0);
        uint32_t attr[3] = {31, 0, 0};
        assert(P::create_cq(s.cq, attr, s.udata) == 0);
        alignas(8) uint8_t qa[0x58]{};
        put<void *>(qa, 0x10, s.cq);
        put<void *>(qa, 0x18, s.cq);
        put<uint32_t>(qa, 0x30, 31);
        put<uint32_t>(qa, 0x34, 31);
        put<uint32_t>(qa, 0x38, 1);
        put<uint32_t>(qa, 0x3c, 1);
        put<uint32_t>(qa, 0x4c, 2);
        assert(P::create_qp(s.qp, qa, s.udata) == -ENETDOWN && provider.queue_pairs() == 0);
        assert(P::destroy_cq(s.cq, s.udata) == 0 && P::dealloc_pd(s.pd, s.udata) == 0);
        P::dealloc_context(s.context);
    }
    // A port by itself again: its own addresses, queue pairs without a port.
    family_refused = 0;
    assert(provider.aggregate(Role::own) && provider.aggregate_role() == Role::own && named().empty());
    assert(family_cleanups == 4 && family_rescans == 5 && !family_refused && provider.gid_status().live &&
           entry(1, own4) && empty(2));
    assert(provider.sample_port(up) && up && state() == 4);
    {
        Session s;
        s.open(provider);
        s.resources();
        assert(init_port(s) == 0);
        s.close();
        Session t;
        t.open(provider);
        t.resources();
        t.connect(hca);
        t.close();
    }
    // The port's link as firmware reports it: down and active are told,
    // anything else of that event is counted only.
    {
        unsigned seen[2] = {0, 0};
        provider.port_change(port_note, seen);
        uint8_t *entries = hca.completion_event_entries();
        unsigned slot = 0;
        auto raise = [&](uint8_t subtype) {
            uint8_t *entry = entries + 64 * slot++;
            memset(entry, 0, 64);
            entry[1] = 0x09;
            entry[3] = subtype;
            entry[40] = 0x10;
            return provider.completion_interrupt();
        };
        assert(raise(1) == 1 && seen[0] == 1 && !seen[1] && raise(4) == 1 && seen[1] == 1 && raise(5) == 1 &&
               seen[0] == 1 && seen[1] == 1);
        // One that names another port is not this port's.
        {
            uint8_t *entry = entries + 64 * slot++;
            memset(entry, 0, 64);
            entry[1] = 0x09;
            entry[3] = 1;
            entry[40] = 0x20;
            assert(provider.completion_interrupt() == 1 && seen[0] == 1 && provider.port_changes() == 3);
        }
        uint64_t events = 0, strays = 0;
        uint32_t last = 0;
        provider.object_event_counts(events, strays, last);
        assert(provider.port_changes() == 3 && !events && !strays);
        provider.port_change(nullptr, nullptr);
        assert(raise(1) == 1 && seen[0] == 1 && provider.port_changes() == 4);
    }
    // Going away: asked for nothing more.
    provider.quiesce();
    assert(!provider.aggregate(Role::pair, "bond0") && named().empty() && family_cleanups == 4);
    ib_cache_cleanup_one(provider.device());
    assert(!default_gid_context);
    assert(provider.dispose() && hca.stop() && !sim.buffers && sim.objects.empty());
    family_reset();
    puts("PASS aggregate RDMA device: the pair's device takes the bond's addresses through the family's own source "
         "name and "
         "refills on request, its queue pairs get the two ports in turn, its port is up while either link is, they go "
         "to the "
         "error state before the aggregate ends; the stepped-back device has no address, accepts none and makes no "
         "queue pair; "
         "both return to a port by itself; link events reach their listener");
}
// The counter the send path and the packet gate pin with: threads enter and
// leave on their own counters, a closer sets its flag and waits for none.
// No thread may be inside after the closer has seen none.
__attribute__((noinline)) static void pin_shards_close() {
    for (unsigned round = 0; round < 200; ++round) {
        cx5::PinShards pins;
        std::atomic<bool> open{true}, inside_after_close{false}, closed_seen_idle{false};
        std::atomic<unsigned> entered{0};
        std::vector<std::thread> threads;
        for (unsigned t = 0; t < 6; ++t)
            threads.emplace_back([&] {
                for (;;) {
                    const unsigned shard = cx5::PinShards::here();
                    pins.raise(shard);
                    if (!open.load()) {
                        pins.lower(shard);
                        return;
                    }
                    ++entered;
                    if (closed_seen_idle.load()) inside_after_close = true;
                    // Leaves through another counter than it entered by, as
                    // a thread that moved would.
                    pins.lower(shard + 1);
                    pins.raise(shard + 1);
                    pins.lower(shard);
                }
            });
        while (entered < 50)
            std::this_thread::yield();
        open = false;
        while (!pins.idle())
            std::this_thread::yield();
        closed_seen_idle = true;
        for (auto &thread : threads)
            thread.join();
        assert(!inside_after_close && pins.count() == 0);
    }
    puts("PASS pin counters: no thread is inside after a closer has seen none, whichever counter it left by");
}

// Flows are given send queues in turn and keep them: eight flows whose plain
// hashes would meet on a few queues each get their own.
__attribute__((noinline)) static void tx_flow_spread() {
    auto provider = std::make_unique<AppleProvider>();
    const uint32_t hashes[8] = {0x10010008u, 0x20020010u, 0x30030018u, 0x40040020u,
                                0x50050028u, 0x60060030u, 0x70070038u, 0x80080040u};
    unsigned plain = 0, given = 0;
    for (uint32_t hash : hashes) {
        plain |= 1u << (hash % 8);
        given |= 1u << provider->ethernet_tx_flow_queue(hash, 8, 5);
    }
    assert(plain != 0xff && given == 0xff);
    // The same flow again: the same queue, every time.
    for (unsigned again = 0; again < 100; ++again)
        for (unsigned i = 0; i < 8; ++i)
            assert(provider->ethernet_tx_flow_queue(hashes[i], 8, 5) == i);
    // Another flow in an occupied place of the table shares by its hash.
    assert(provider->ethernet_tx_flow_queue(0x99990008u, 8, 5) == 0x99990008u % 8);
    // A new engine, or fewer queues: given again, within the queues there are.
    for (uint32_t hash : hashes)
        assert(provider->ethernet_tx_flow_queue(hash, 4, 6) < 4);
    puts("PASS send flows: queues are given in turn and kept; a flow meeting another in the table shares by hash");
}

int main() {
    tx_flow_spread();
    pin_shards_close();
    read_depths();
    device_identity();
    deep_queue_provider();
    standard_application_requests();
    review_immediate_orphan_reclaim();
    large_registration();
    process_death_teardown();
    user_blueflame_mappings();
    user_queue_mappings();
    shared_receive_queue_provider();
    xrc_provider();
    dc_provider();
    joined_context();
    joined_channel();
    watched_channel();
    own_page_channel();
    atomics();
    paged_regions();
    connection_options();
    wide_completions();
    plain_channel();
    datagrams();
    later_requests();
    unreliable_connected();
    joined_afterwards();
    owned_cq();
    completion_channel_provider();
    object_event_provider();
    user_channel_provider();
    user_counter_block_rules();
    port_address_provider();
    aggregate_provider();
    registration_index_reuse();
    context_quota_fairness();
    remaining_context_quotas();
    object_limits_at_scale();
    user_queue_mappings_at_scale();
    cq_mapping_quota();
    cq_observation_mapping();
    command_lock_decoupling();
    jumbo_provider();
    ethernet_data_path();
    ethernet_shard_take_origin();
    ethernet_shard_view_retire();
    ethernet_msix_service();
    ethernet_msix_pending_stop_restart();
    ethernet_msix_provider_generations();
    ethernet_msix_arm_waits_when_busy();   // arm waits out a transient eth_lock_ holder and arms exactly once
    ethernet_msix_arm_closed_after_stop(); // arm is false with no doorbell after ip_stop
    ethernet_lock_discipline();
    ethernet_stop_and_faults();
    ethernet_tx_pipeline_batching();
    ethernet_tx_lanes();
    ethernet_tx_lanes_threads();
    ethernet_tx_wait_for_room();
    ethernet_tx_mtu_offload_limits();
    tx_no_copy();
    ethernet_paused_producer();
    ethernet_paused_prefix_recreate();
    ethernet_faulted_lane_copy();
    ethernet_copy_cancel_recredit();
    ethernet_shrink_sq1_confirmations();
    ethernet_sampler_skips();
    prepare_unwind();
    callbacks_and_protection();
    failed_creates();
    function_reset_recovery();
    concurrent_allocations();
    ethernet_arm_admission_race(); // regression guard: ethernet_arm re-checks admission under eth_lock_
    ethernet_arm_tx_contention();  // arm vs the TX pump holding eth_lock_ for real batches
    ethernet_msix_rearm_loop_rx();
    ethernet_msix_rearm_loop_txrx();
    ethernet_msix_rearm_loop_completion_during_rearm();
    ethernet_msix_rearm_loop_stop_under_load();
    ethernet_wake_drain_waits_for_pending_eqe(); // wake fix (1): drain waits, consumes a pending EQE once
    ethernet_wake_drain_closed_rings_nothing(); // wake fix (2): closed drain/re-arm after stop or quiesce touch nothing
    ethernet_wake_empty_arm_is_idempotent();    // wake fix (3): empty re-arms write identical values
    ethernet_wake_drain_never_drops_under_tx_load(); // wake fix (4): no zero drain while pending under real TX contention
    ethernet_tss_provider_staging();
    puts("PASS native callback table, context/PD isolation, MR bounds, transitions, completion IDs, reset reuse, "
         "failure retention and serialized concurrency (fake Apple core and transport)");
}
