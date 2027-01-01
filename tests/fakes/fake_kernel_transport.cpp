#include "pcie_payload.hpp"
#include "cx5_user_command.hpp"
#include "fake_kernel_transport.hpp"
#include "cx5_device.h"
#include "command_queue_ownership.hpp"
#include <assert.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
namespace cx5_test {
Simulation sim;
}
using namespace cx5_test;
namespace cx5_native {
// What a rule of a match table does, as the entry says it: forward to a
// TIR or drop, a tag, a counter after the destination in the list.
static void read_match_action(const uint8_t *in, cx5_test::Simulation::MatchFte &made) {
    made.action = uint32_t(cx5::get_bits(in, 848, 0x270, 16));
    made.tag = uint32_t(cx5::get_bits(in, 848, 0x248, 24));
    const uint32_t destinations = uint32_t(cx5::get_bits(in, 848, 0x288, 24)),
                   counters = uint32_t(cx5::get_bits(in, 848, 0x2A8, 24));
    assert(destinations <= 1 && counters <= 1 && (made.action & ~0xeu) == 0);
    assert(((made.action & 4) != 0) == (destinations == 1) && ((made.action & 2) != 0) == (destinations == 0) &&
           ((made.action & 8) != 0) == (counters == 1));
    if (destinations) {
        made.to_table = cx5::get_bits(in, 848, 0x1A00, 8) == 1; // a flow table, or a receive interface
        assert(made.to_table || cx5::get_bits(in, 848, 0x1A00, 8) == 2);
        made.tirn = uint32_t(cx5::get_bits(in, 848, 0x1A08, 24));
    }
    made.counted = counters == 1;
    if (counters) made.counter = uint32_t(cx5::get_bits(in, 848, 0x1A00 + destinations * 0x40, 32));
}
IOReturn Buffer::allocate(IOMapper *, uint64_t bytes) {
    assert(!cpu && bytes);
    if (bytes > max_allocation_bytes) return kIOReturnBadArgument;
    if (bytes == sim.fail_buffer_allocate_bytes) {
        if (!sim.fail_buffer_allocate_after) return kIOReturnNoMemory;
        --sim.fail_buffer_allocate_after;
    }
    size = (bytes + 16383) & ~uint64_t(16383);
    cpu = static_cast<uint8_t *>(calloc(1, size));
    assert(cpu);
    memory = new IOBufferMemoryDescriptor;
    memory->bytes = cpu;
    memory->live_buffers = &sim.buffers;
    dma = sim.next_dma;
    sim.next_dma += size;
    prepared = true;
    ++sim.buffers;
    // Deliberately different from CPU VA, exposing accidental identity mapping.
    assert(dma != reinterpret_cast<uint64_t>(cpu));
    sim.maps[dma] = cpu;
    return kIOReturnSuccess;
}
IOReturn Buffer::release() {
    if (cpu) sim.maps.erase(dma);
    if (memory) memory->release();
    *this = {};
    return kIOReturnSuccess;
}
void Transport::await_memory() {}

size_t Transport::system_seed(uint8_t *seed, size_t bytes) const {
    if (!seed || bytes < 8) return 0;
    for (unsigned i = 0; i < 8; ++i)
        seed[i] = uint8_t(i + 1);
    return 8;
}

IOReturn Transport::attach(IOPCIDevice *, IOService *) {
    return kIOReturnSuccess;
}
IOReturn Transport::open() {
    // Match the real transport: a bound command queue cannot be opened twice.
    if (bound_ || !command_queue_available(sim.command_queue_high, sim.command_queue_low)) return kIOReturnBusy;
    if (!realmlx5_supported_device(sim.vendor_id, sim.device_id)) return kIOReturnUnsupported;
    vendor_id_ = sim.vendor_id;
    device_id_ = sim.device_id;
    pci_ = &sim.pci;
    sim.pci.inactive = &sim.removed;
    bar_ = &sim.bar;
    bar_bytes_ = sim.bar.length;
    sim.uar.writes = &sim.doorbells;
    side_offset_ = sim.single_slot ? 0 : 64;
    bound_ = true;
    return kIOReturnSuccess;
}
bool Transport::execute_side_long(const uint8_t *in, size_t in_bytes, uint8_t *out) {
    // Only a whole page request given at once is this long.
    assert(in && out && in_bytes >= 16 && in_bytes <= cx5::max_long_command_bytes);
    if (in_bytes <= 16 + 2048) return side(in, in_bytes, out, 16, nullptr);
    if (!side_offset_ || !ready() || quarantined) return false;
    assert(uint16_t(cx5::read_be32(in) >> 16) == 0x108 && cx5::read_be32(in + 4) == 1);
    ++sim.side_commands;
    memset(out, 0, 16);
    if (sim.fail_side) {
        quarantined = true;
        return false;
    }
    const auto count = cx5::read_be32(in + 12);
    assert(count > 256 && in_bytes == 16 + size_t(8) * count);
    for (unsigned i = 0; i < count; ++i)
        sim.pages.push_back(cx5::read_be64(in + 16 + size_t(8) * i));
    return true;
}
bool Transport::execute_side(const uint8_t *in, size_t in_bytes, uint8_t *out, size_t out_bytes) {
    return side(in, in_bytes, out, out_bytes, nullptr);
}
bool Transport::side(const uint8_t *in, size_t in_bytes, uint8_t *out, size_t out_bytes, Buffer *) {
    assert(in && out && in_bytes >= 16 && in_bytes <= 16 + 2048 && out_bytes >= 16 && out_bytes <= 16 + 2048 &&
           (in_bytes == 16 || out_bytes == 16));
    if (!side_offset_ || !ready() || quarantined) return false;
    ++sim.side_commands;
    memset(out, 0, 16);
    if (uint16_t(cx5::read_be32(in) >> 16) == 0x204) { // a page fault answered
        assert(in_bytes == 16 && out_bytes == 16);
        ++sim.fault_resumes;
        sim.fault_resume_words[0] = cx5::read_be32(in + 8);
        sim.fault_resume_words[1] = cx5::read_be32(in + 12);
        return true;
    }
    assert(uint16_t(cx5::read_be32(in) >> 16) == 0x108); // otherwise only page commands
    if (sim.fail_side) {
        quarantined = true;
        return false;
    }
    const auto count = cx5::read_be32(in + 12);
    if (cx5::read_be32(in + 4) == 1) {
        assert(count && count <= 256 && in_bytes == 16 + 8 * count);
        for (unsigned i = 0; i < count; ++i)
            sim.pages.push_back(cx5::read_be64(in + 16 + 8 * i));
    } else if (cx5::read_be32(in + 4) == 2) {
        // Pages back: the reply names them. Refused when the test says so.
        assert(in_bytes == 16 && out_bytes == 16 + 8 * count && count <= sim.pages.size());
        if (sim.fail_opcode == 0x108) {
            side_status = 1;
            return false;
        }
        cx5::write_be32(out + 8, count);
        for (unsigned i = 0; i < count; ++i) {
            cx5::write_be64(out + 16 + 8 * i, sim.bad_reclaim ? 0xdead0000 : sim.pages.back());
            sim.pages.pop_back();
        }
    } else {
        assert(cx5::read_be32(in + 4) == 0 && in_bytes == 16 && out_bytes == 16);
        ++sim.page_refusals;
    }
    return true;
}
// A function-level reset: the simulated device forgets everything, unless
// the test says the device kept its queue address.
IOReturn Transport::reset_function() {
    if (sim.reset_refused) {
        quarantined = true;
        reset_stage = 5;
        return kIOReturnIOError;
    }
    quarantined = true;
    reset_done_ = true;
    reset_stage = 8;
    ++sim.resets;
    return kIOReturnSuccess;
}
void Transport::fault_stamp() {
    fault_time = 1;
}
IOReturn Transport::close() {
    if (resources || (!sim.removed && !reset_done_ && (enabled || initialized || quarantined))) return kIOReturnBusy;
    vendor_id_ = device_id_ = 0;
    bound_ = false;
    pci_ = nullptr;
    bar_ = bf_map_ = nullptr;
    eth_map2_ = nullptr;
    bf_base_ = bf_uar_ = 0;
    bf_buffer_ = bf_options_ = 0;
    bar_bytes_ = 0;
    return kIOReturnSuccess;
}
bool Transport::configure_eth_uar(uint64_t offset) {
    if (offset < 16384 || (offset & 16383) || bar_bytes_ < 16384 || offset > bar_bytes_ - 16384 || sim.uc_map_fail)
        return false;
    eth_map_ = &sim.uar;
    eth_base_ = offset;
    eth_uar_ = offset;
    sim.eth_uar0_offset = offset;
    sim.uar.length = 16384;
    return true;
}
bool Transport::configure_eth_uar2(uint64_t offset) {
    if (offset < 16384 || (offset & 16383) || bar_bytes_ < 16384 || offset > bar_bytes_ - 16384 || sim.uc_map_fail ||
        sim.fail_eth_uar2)
        return false;
    // A distinct window per page: writes to page 1 land in sim.uar2 and are
    // counted on their own doorbell log, separate from the page-0 window.
    eth_map2_ = &sim.uar2;
    eth_base2_ = offset;
    eth_uar2_ = offset;
    sim.eth_uar2_offset = offset;
    ++sim.eth_uar2_configs;
    sim.uar2.writes = &sim.eth2_writes;
    sim.uar2.length = 16384;
    return true;
}
bool Transport::map_uar(uint64_t offset, bool wc) {
    if (bf_map_ || offset < 16384 || (offset & 16383) || bar_bytes_ < 16384 || offset > bar_bytes_ - 16384 ||
        (wc ? sim.bf_map_fail : sim.uc_map_fail))
        return false;
    bf_map_ = &sim.uar;
    bf_base_ = offset;
    bf_options_ = wc ? 0x400 : 0x100;
    sim.uar.length = 16384;
    return true;
}
IOMemoryDescriptor *Transport::bar_page_descriptor(uint64_t offset) {
    if (!ready() || offset < 16384 || (offset & 16383) || bar_bytes_ < 16384 || offset > bar_bytes_ - 16384 ||
        offset == bf_base_)
        return nullptr;
    auto &page = sim.user_pages[offset];
    if (page.empty()) page.assign(16384, 0);
    auto *descriptor = new IOMemoryDescriptor;
    descriptor->bytes = page.data();
    return descriptor;
}
bool Transport::raise_payload(uint32_t bytes, char *note, size_t note_bytes) {
    if (note && note_bytes) note[0] = 0;
    if (!bytes) return true;
    ++sim.payload_requests;
    if (bytes == cx5::payload_auto) bytes = sim.payload_path_limit;
    const bool ok = cx5::payload_size_valid(bytes) && bytes <= sim.payload_path_limit;
    if (ok) payload_applied_ = bytes;
    if (note && note_bytes)
        snprintf(note, note_bytes, "%s", ok ? "applied" : "a device on the path does not support the size");
    return ok;
}
bool Transport::configure_pcie(uint32_t bytes, char *text, size_t text_bytes) {
    if (!text || !text_bytes) return false;
    if (bytes && (bytes < 128 || bytes > 4096 || (bytes & (bytes - 1)))) return false;
    ++sim.pcie_configs;
    sim.mrrs_requested = bytes;
    mrrs_applied_ = bytes;
    snprintf(text, text_bytes, "3:0:0 mps=512 mrrs=%u ro=1 aspm=0 | 2:1:0 mps=512 mrrs=512 ro=1 aspm=0",
             bytes ? bytes : 512u);
    return true;
}
uint32_t Transport::read32(uint64_t offset) const {
    if (offset == 0x1000) return sim.removed ? UINT32_MAX : uint32_t(sim.clock >> 32);
    if (offset == 0x1004) {
        if (sim.removed) return UINT32_MAX;
        const uint32_t low = uint32_t(sim.clock);
        sim.clock += sim.clock_step;
        return low;
    }
    return 0;
}
bool Transport::write32(uint64_t, uint32_t) {
    return !sim.removed;
}
bool Transport::execute_long(const uint8_t *in, size_t in_bytes, uint8_t *out, size_t out_bytes) {
    assert(out_bytes == 16 && in_bytes <= cx5::max_long_command_bytes);
    if (in_bytes > cx5::max_command_bytes) ++sim.long_commands;
    return execute(in, in_bytes, out, out_bytes);
}
bool Transport::execute(const uint8_t *in, size_t in_bytes, uint8_t *out, size_t out_bytes) {
    assert(in_bytes >= 16 && out_bytes >= 16);
    ++sim.calls;
    sim.command.assign(in, in + in_bytes);
    memset(out, 0, out_bytes);
    last = {};
    const uint16_t op = uint16_t(cx5::read_be32(in) >> 16);
    last.opcode = op;
    if (!ready()) return false;
    // As the driver does: requests that arrived while no command waited are
    // answered first, and may use this slot.
    if (service_ && !servicing_) {
        const std::vector<uint8_t> mine(in, in + in_bytes);
        servicing_ = true;
        service_(service_context_);
        servicing_ = false;
        sim.command = mine;
        memset(out, 0, out_bytes);
        last = {};
        last.opcode = op;
        if (quarantined) return false;
    }
    if (sim.page_request_pages && op == sim.page_request_opcode && sim.control_eq) {
        const int32_t pages = sim.page_request_pages;
        sim.page_request_pages = 0;
        uint8_t *entry = sim.control_eq + (sim.control_eq_producer & 31) * 64;
        memset(entry, 0, 63);
        entry[1] = 0x0b;
        entry[35] = 1; // the function QUERY_PAGES names
        cx5::write_be32(entry + 36, uint32_t(pages));
        entry[63] = uint8_t((sim.control_eq_producer >> 5) & 1);
        ++sim.control_eq_producer;
        const size_t before = sim.pages.size();
        const unsigned refused = sim.page_refusals;
        if (service_ && !servicing_) {
            in_flight_ = true;
            servicing_ = true;
            service_(service_context_);
            servicing_ = false;
            in_flight_ = false;
        }
        if (pages > 0 && sim.page_refusals != refused) {
            last.firmware_status = 8;
            return false;
        }
        if (pages > 0 && sim.pages.size() - before != size_t(pages)) {
            quarantined = true;
            return false; // the held command times out
        }
    }
    if (op == 0x802 && ++sim.uar_allocations == sim.fail_uar_allocation) {
        if (sim.timeout)
            quarantined = true;
        else
            last.firmware_status = 1;
        return false;
    }
    if (op == 0x803 && sim.fail_next_dealloc_uar) { // DEALLOC_UAR refused once
        sim.fail_next_dealloc_uar = false;
        last.firmware_status = 1;
        return false;
    }
    if (op == sim.fail_opcode) {
        ++sim.fail_opcode_attempts; // every attempt counts, refused or served
        if (!sim.fail_nth || sim.fail_opcode_attempts == sim.fail_nth) {
            if (sim.timeout)
                quarantined = true;
            else
                last.firmware_status = 1;
            return false;
        }
    }
    if (op == 0xa04) { // CREATE_UCTX
        assert(in_bytes == 64 && initialized);
        sim.user_context_cap = cx5::read_be32(in + 16);
        const uint16_t uid = ++sim.next_user_context;
        sim.user_contexts.insert(uid);
        cx5::write_be32(out + 8, uid);
        sim.objects.insert(0x7c000000u | uid);
        return true;
    }
    if (op == 0xa06) { // DESTROY_UCTX
        const uint16_t uid = uint16_t(cx5::read_be32(in + 8));
        for (const auto &object : sim.user_objects)
            assert(std::get<0>(object) != uid);
        assert(sim.user_contexts.erase(uid) == 1 && sim.objects.erase(0x7c000000u | uid) == 1);
        return true;
    }
    // 0xffff is the shared identity the kernel gives its own objects, not a process.
    if (const uint16_t uid = uint16_t(cx5::read_be32(in) & 0xffff); uid && uid != 0xffff && sim.identity_in_kernel) {
        assert(sim.user_contexts.count(uid));
    } else if (uid && uid != 0xffff) {
        // A process's own command: nothing here knows its layout, only who
        // owns what.
        assert(sim.user_contexts.count(uid));
        sim.user_commands.push_back({op, uid});
        sim.user_last.assign(in, in + in_bytes);
        if (op == sim.user_refuse_opcode) {
            last.firmware_status = 3;
            last.syndrome = 0x51a7e;
            return false;
        }
        if (op == 0xa08) { // CREATE_UMEM: the kernel's own, for this owner
            const uint64_t count = (uint64_t(cx5::read_be32(in + 40)) << 32) | cx5::read_be32(in + 44);
            assert(count && in_bytes == 48 + count * 8 && in[35] < 32);
            sim.user_memory_log_page = unsigned(in[35]) + 12;
            sim.user_memory_offset = cx5::read_be32(in + 36);
            sim.user_memory_pages.clear();
            for (uint64_t i = 0; i < count; ++i)
                sim.user_memory_pages.push_back((uint64_t(cx5::read_be32(in + 48 + i * 8)) << 32) |
                                                cx5::read_be32(in + 52 + i * 8));
            const uint32_t id = ++sim.next_user_object;
            cx5::write_be32(out + 8, id);
            sim.user_objects.insert({uid, 0xa0a, id});
            sim.objects.insert(0x7d000000u | id);
            return true;
        }
        if (op == 0xa0a) {
            // Memory a completion queue was created on cannot be removed.
            for (const auto &object : sim.user_objects)
                if (sim.user_memory_busy && std::get<0>(object) == uid && std::get<1>(object) == 0x401) {
                    last.firmware_status = 6;
                    return false;
                }
            if (!sim.user_objects.erase({uid, op, cx5::read_be32(in + 8)})) {
                last.firmware_status = 1;
                return false;
            }
            sim.objects.erase(0x7d000000u | cx5::read_be32(in + 8));
            return true;
        }
        cx5::UserCommandRule rule = cx5::user_command_rule(op);
        // A flow entry is named by where it is, and changing one makes none.
        if (op == cx5::flow_entry_set_opcode) {
            if (in[6] || in[7])
                return sim.user_objects.count({uid, rule.destroy, cx5::read_be32(in + 32)})
                           ? true
                           : (last.firmware_status = 1, false);
            if (!sim.user_objects.insert({uid, rule.destroy, cx5::read_be32(in + 32)}).second) {
                last.firmware_status = 1;
                return false;
            }
            return true;
        }
        if (rule.kind == cx5::UserCommandKind::create) {
            const uint32_t id = ++sim.next_user_object;
            cx5::write_be32(out + 8, id);
            // Address bits above a table's number, as firmware returns them.
            if (op == cx5::flow_table_create_opcode) out[8] = 0xa5;
            sim.user_objects.insert({uid, rule.destroy, id});
            return true;
        }
        if (rule.kind != cx5::UserCommandKind::refused) {
            if (out_bytes > 16) out[16] = 0x5a;
            return true;
        }
        // Only a destroy is left.
        if (op == 0x801)
            for (const auto &object : sim.user_objects)
                if (std::get<0>(object) == uid && std::get<1>(object) == 0x202) {
                    last.firmware_status = 1;
                    return false;
                }
        uint32_t id = cx5::read_be32(in + 8);
        if (op == cx5::flow_table_destroy_opcode || op == cx5::flow_group_destroy_opcode ||
            op == cx5::flow_entry_delete_opcode) {
            assert(in_bytes == 64);
            id = op == cx5::flow_table_destroy_opcode
                     ? cx5::read_be32(in + 20) & 0xffffff
                     : cx5::read_be32(in + (op == cx5::flow_group_destroy_opcode ? 24 : 32));
        }
        // The driver takes a way out away before the send queue or the table it names.
        for (const auto &fte : sim.tx_ftes)
            assert(!(op == 0x906 && fte.second.first == id) &&
                   !(op == cx5::flow_table_destroy_opcode && fte.second.second == id));
        if (!sim.user_objects.erase({uid, op, id})) {
            last.firmware_status = 1;
            return false;
        }
        return true;
    }
    // The first transmit table: the kernel's own, one group on the send
    // queue's number, entries that pass a send queue's frames to a table a
    // process made. Named the first table before any entry; gone with the last.
    if ((op == 0x930 || op == 0x92f || op == 0x931 || op == 0x933 || op == 0x934 || op == 0x936 || op == 0x938) &&
        in_bytes >= 64 && cx5::get_bits(in, 64, 0x80, 8) == 1) {
        if (op == sim.tx_refuse_opcode) {
            last.completed = 1;
            last.firmware_status = 3;
            last.syndrome = 0x7e57;
            return false;
        }
        const uint32_t table = uint32_t(cx5::get_bits(in, 64, 0xA8, 24));
        switch (op) {
        case 0x930: {
            assert(in_bytes == 64 && !sim.tx_table && !cx5::get_bits(in, 64, 0xC8, 8) &&
                   cx5::get_bits(in, 64, 0xD8, 8) == 8 && !cx5::get_bits(in, 64, 0xC4, 4));
            const uint32_t id = sim.next_id++;
            sim.objects.insert(id);
            sim.tx_table = id;
            cx5::write_be32(out + 8, id);
            return true;
        }
        case 0x933: {
            assert(in_bytes == 1024 && table == sim.tx_table && !sim.tx_group && !cx5::get_bits(in, 1024, 0xE0, 32) &&
                   cx5::get_bits(in, 1024, 0x120, 32) == 255 && cx5::get_bits(in, 1024, 0x1F8, 8) == 2 &&
                   cx5::get_bits(in, 1024, 0x400, 32) == 0x00ffffff);
            for (unsigned i = 64; i < 128; ++i)
                assert(!in[i]); // no header is matched
            for (unsigned i = 132; i < 1024; ++i)
                assert(!in[i]); // and nothing else of the frame
            const uint32_t id = sim.next_id++;
            sim.objects.insert(id);
            sim.tx_group = id;
            cx5::write_be32(out + 8, id);
            return true;
        }
        case 0x92f:
            assert(in_bytes == 64 && table && table == sim.tx_table && sim.tx_group && sim.tx_ftes.empty());
            sim.tx_root = table;
            ++sim.tx_root_calls;
            return true;
        case 0x936: {
            assert(in_bytes == 840 && table == sim.tx_table && sim.tx_root == table &&
                   cx5::get_bits(in, 840, 0x220, 32) == sim.tx_group);
            const uint32_t at = uint32_t(cx5::get_bits(in, 840, 0x100, 32)),
                           sqn = uint32_t(cx5::get_bits(in, 840, 0x608, 24));
            const uint32_t to = uint32_t(cx5::get_bits(in, 840, 0x1A08, 24));
            assert(at < 256 && sqn && cx5::get_bits(in, 840, 0x270, 16) == 4 &&
                   cx5::get_bits(in, 840, 0x288, 24) == 1 && cx5::get_bits(in, 840, 0x1A00, 8) == 1 &&
                   !cx5::get_bits(in, 840, 0x600, 8) && !cx5::get_bits(in, 840, 0x2A8, 24));
            for (unsigned i = 128; i < 192; ++i)
                assert(!in[i]);
            // Only a send queue and a table that some process owns, and no send queue twice.
            bool queue = false, owned = false;
            for (const auto &object : sim.user_objects) {
                queue |= std::get<1>(object) == 0x906 && std::get<2>(object) == sqn;
                owned |= std::get<1>(object) == 0x931 && std::get<2>(object) == to;
            }
            assert(queue && owned);
            for (const auto &fte : sim.tx_ftes)
                assert(fte.second.first != sqn);
            assert(sim.tx_ftes.emplace(at, std::make_pair(sqn, to)).second);
            return true;
        }
        case 0x938:
            assert(in_bytes == 64 && table == sim.tx_table &&
                   sim.tx_ftes.erase(uint32_t(cx5::get_bits(in, 64, 0x100, 32))) == 1);
            return true;
        case 0x934:
            assert(in_bytes == 64 && table == sim.tx_table && cx5::get_bits(in, 64, 0xC0, 32) == sim.tx_group &&
                   sim.tx_ftes.empty());
            assert(sim.objects.erase(sim.tx_group) == 1);
            sim.tx_group = 0;
            return true;
        default:
            assert(in_bytes == 64 && table == sim.tx_table && !sim.tx_group && sim.tx_ftes.empty());
            assert(sim.objects.erase(sim.tx_table) == 1);
            sim.tx_table = 0;
            sim.tx_root = 0;
            return true;
        }
    }
    switch (op) {
    case 0x824: { // QUERY_CONG_PARAMS
        assert(in_bytes == 16 && out_bytes == 16 + 256 && (in[11] == 1 || in[11] == 2) && !in[8] && !in[9] && !in[10]);
        memcpy(out + 16, sim.congestion[in[11]], 256);
        break;
    }
    case 0x825: { // MODIFY_CONG_PARAMS: the selected fields only
        assert(in_bytes == 32 + 256 && out_bytes == 16 && (in[11] == 1 || in[11] == 2));
        for (size_t i = 16; i < 32; ++i)
            assert(!in[i]);
        const uint32_t select = cx5::read_be32(in + 12);
        assert(select);
        // Field offsets by select bit, as the card lays them out.
        static const int reaction[32] = {-1,   -1,   -1,   0x14, 0x18, 0x1c, 0x20, 0x24, 0x28,
                                         0x30, 0x34, 0x54, 0x58, 0x5c, 0x60, 0x68, 0x2c};
        for (unsigned bit = 0; bit < 32; ++bit)
            if (select & (1u << bit)) {
                const int at = in[11] == 1 ? (bit < 17 ? reaction[bit] : -1) : bit == 2 ? 0x14 : -1;
                if (at <= 0) {
                    last.completed = 1;
                    last.firmware_status = 3;
                    return false;
                }
                memcpy(sim.congestion[in[11]] + at, in + 32 + at, 4);
            }
        break;
    }
    case 0x842: // QUERY_LAG, the kernel's identity only
        assert(in_bytes == 16 && !in[2] && !in[3]);
        ++sim.lag_queries;
        if (!sim.lag_active) {
            last.completed = 1;
            last.firmware_status = 4;
            return false;
        }
        if (out_bytes >= 16) {
            out[10] = 0;
            out[11] = 1;
            out[14] = sim.lag_affinity_2;
            out[15] = sim.lag_affinity_1;
        }
        break;
    // The second port's RDMA traffic to the first function: only with an
    // aggregate; ending one that is not there is refused.
    case 0x844:
    case 0x845:
        assert(in_bytes == 16 && !in[2] && !in[3]);
        if (op == 0x844) {
            assert(sim.lag_active && !sim.lag_vport);
            sim.lag_vport = true;
        } else if (!sim.lag_vport) {
            last.completed = 1;
            last.firmware_status = 3;
            return false;
        } else {
            assert(!sim.lag_demux);
            sim.lag_vport = false;
        }
        break;
    // The aggregate itself: made once, changed and ended only while it exists.
    case 0x840:
    case 0x841:
    case 0x843: {
        assert(!in[2] && !in[3] && in_bytes == (op == 0x841 ? 24u : 16u));
        if (sim.refuse_lag == op) {
            last.completed = 1;
            last.firmware_status = 3;
            last.syndrome = 0x1a6;
            return false;
        }
        const unsigned at = op == 0x841 ? 0x80 : 0x40;
        unsigned affinity_1 = 0, affinity_2 = 0;
        if (op != 0x843) {
            if (op == 0x841) assert(cx5::get_bits(in, in_bytes, 0x60, 32) == 1); // the two affinities and nothing else
            assert(cx5::get_bits(in, in_bytes, at + 0x15, 3) == 0 && cx5::get_bits(in, in_bytes, at, 1) == 0);
            affinity_1 = unsigned(cx5::get_bits(in, in_bytes, at + 0x3C, 4));
            affinity_2 = unsigned(cx5::get_bits(in, in_bytes, at + 0x34, 4));
            assert((affinity_1 == 1 || affinity_1 == 2) && (affinity_2 == 1 || affinity_2 == 2));
        }
        assert(sim.lag_active == (op != 0x840));
        if (op == 0x843) assert(!sim.lag_vport); // ended first
        sim.lag_active = op != 0x843;
        sim.lag_affinity_1 = op == 0x843 ? 1 : uint8_t(affinity_1);
        sim.lag_affinity_2 = op == 0x843 ? 2 : uint8_t(affinity_2);
        sim.lag_commands.push_back({op, uint8_t(affinity_1), uint8_t(affinity_2)});
        break;
    }
    // Queue counters, which only the kernel's identity may make.
    case 0x771: {
        const uint32_t id = ++sim.next_queue_counter;
        assert(id < 256);
        sim.queue_counters.insert(id);
        cx5::write_be32(out + 8, id);
        break;
    }
    case 0x772: assert(sim.queue_counters.erase(cx5::read_be32(in + 8)) == 1); break;
    case 0x773:
        assert(in_bytes >= 32 && sim.queue_counters.count(in[31]));
        ++sim.queue_counter_reads;
        if (out_bytes > 16) out[16] = 0x6b;
        break;
    case 0x104: enabled = true; break;
    case 0x105:
        assert(!initialized && sim.objects.empty() && sim.pages.empty());
        enabled = false;
        break;
    case 0x102:
        assert(enabled);
        initialized = true;
        break;
    case 0x103:
        assert(sim.objects.empty());
        initialized = false;
        break;
    case 0x10a:
        assert(out_bytes == 112);
        out[111] = 2;
        break;
    case 0x10b: assert(cx5::read_be32(in + 8) == 1); break;
    case 0x780: {
        // The kernel's table, under the shared identity; a zero rate clears.
        assert(in_bytes == 64 && out_bytes == 16 && in[2] == 0xff && in[3] == 0xff);
        const unsigned index = (in[10] << 8) | in[11];
        const uint32_t rate = cx5::read_be32(in + 16);
        assert(index >= 1 && index <= sim.rate_table);
        if (sim.refuse_rate) {
            last.completed = 1;
            last.firmware_status = 3;
            return false;
        }
        if (rate) {
            assert(!sim.rates.count(index));
            sim.rates[index] = rate;
        } else
            assert(sim.rates.erase(index) == 1);
        break;
    }
    case 0x100:
        assert(out_bytes == 4112);
        if ((cx5::read_be32(in + 4) >> 1) == 2) { // on-demand paging, at most (0) or now (1)
            for (unsigned t = 0; t < 5; ++t)
                out[16 + 0x10 + 4 * t] = (cx5::read_be32(in + 4) & 1) ? sim.paging_now[t] : sim.paging_most[t];
            break;
        }
        if (cx5::read_be32(in + 4) == ((0xc << 1) | 1)) { // QoS
            ++sim.qos_queries;
            if (sim.rate_table) {
                out[16] |= 0x80;
                out[16 + 18] = uint8_t(sim.rate_table >> 8);
                out[16 + 19] = uint8_t(sim.rate_table);
            }
            break;
        }
        if (cx5::read_be32(in + 4) ==
            ((0xf << 1) | 1)) { // device memory: 64 blocks of 8 KiB for entries, 128 for rewriting
            cx5::write_be32(out + 16 + 24, 0x1838);
            out[16 + 34] = 13;
            out[16 + 35] = 19;
            cx5::write_be32(out + 16 + 40, 0x0f80);
            out[16 + 33] = uint8_t(sim.icm_rewrite_log);
            if (sim.icm_pattern_log) { // a card with steering format 1: memory for rewrite patterns too
                cx5::write_be32(out + 16 + 56, 0x2a40);
                out[16 + 39] = uint8_t(sim.icm_pattern_log);
            }
            break;
        }
        if (cx5::read_be32(in + 4) == ((3 << 1) | 1)) { // atomics
            cx5::set_bits(out + 16, 4096, 0x46, 1, sim.atomic_host_order);
            cx5::set_bits(out + 16, 4096, 0x40, 2, sim.atomic_order_set);
            cx5::set_bits(out + 16, 4096, 0x90, 16, sim.atomic_operations);
            cx5::set_bits(out + 16, 4096, 0xb0, 16, sim.atomic_sizes);
            cx5::set_bits(out + 16, 4096, 0xd0, 16, sim.atomic_sizes);
            break;
        }
        if (cx5::read_be32(in + 4) == 3) { // Ethernet offload caps, type 1
            if (sim.fail_eth_caps) {
                last.firmware_status = 1;
                return false;
            }
            cx5::set_bits(out + 16, 4096, 0x02, 1, sim.eth_lro_cap);
            cx5::set_bits(out + 16, 4096, 0x03, 1, sim.eth_lro_psh);
            cx5::set_bits(out + 16, 4096, 0x04, 1, sim.eth_lro_timestamp);
            cx5::set_bits(out + 16, 4096, 0x50, 16, sim.eth_lro_min_mss);
            for (unsigned p = 0; p < 4; ++p)
                cx5::set_bits(out + 16, 4096, 0x180 + p * 32, 32, sim.eth_lro_timers[p]);
            break;
        }
        cx5::set_bits(out + 16, 4096, 0x260, 1, sim.bf_capable);
        cx5::set_bits(out + 16, 4096, 0x26b, 5, sim.bf_log);
        cx5::set_bits(out + 16, 4096, 0x490, 16, sim.uar_page_log);
        cx5::set_bits(out + 16, 4096, 0x21e, 1, sim.atomic_operations != 0);
        cx5::set_bits(out + 16, 4096, 0x227, 1, sim.paging);
        cx5::set_bits(out + 16, 4096, 0xa3, 1, sim.ece);
        cx5::set_bits(out + 16, 4096, 0x215, 1, sim.scatter);
        cx5::set_bits(out + 16, 4096, 0x380, 1, sim.cyclic_receive_pool);
        cx5::set_bits(out + 16, 4096, 0x222, 1, sim.cq_moderation);
        cx5::set_bits(out + 16, 4096, 0x23e, 1, sim.uc);
        cx5::set_bits(out + 16, 4096, 0x14a, 6, sim.log_max_ra_req_qp);
        cx5::set_bits(out + 16, 4096, 0x15a, 6, sim.log_max_ra_res_qp);
        cx5::set_bits(out + 16, 4096, 0x1A0, 1, sim.eth_vport_group_manager);
        cx5::set_bits(out + 16, 4096, 0x1A6, 1, sim.eth_nic_flow_table);
        cx5::set_bits(out + 16, 4096, 0x363, 5, sim.eth_log_max_rq);
        cx5::set_bits(out + 16, 4096, 0x36B, 5, sim.eth_log_max_sq);
        cx5::set_bits(out + 16, 4096, 0x373, 5, sim.eth_log_max_tir);
        cx5::set_bits(out + 16, 4096, 0x37B, 5, sim.eth_log_max_tis);
        cx5::set_bits(out + 16, 4096, 0x3DB, 5, sim.eth_log_max_wq_sz);
        cx5::set_bits(out + 16, 4096, 0x393, 5, sim.eth_log_max_rqt_size);
        cx5::set_bits(out + 16, 4096, 0x5BF, 1, sim.eth_cqe_compression);
        cx5::set_bits(out + 16, 4096, 0x5B0, 1, sim.eth_cqe_compression_enhanced);
        cx5::set_bits(out + 16, 4096, 0x5C0, 16, sim.eth_cqe_compression_timeout);
        cx5::set_bits(out + 16, 4096, 0x5D0, 16, sim.eth_cqe_compression_max);
        break;
    case 0x109: // SET_HCA_CAP, general capabilities, before the init pages.
        assert(in_bytes == 4112 && !initialized);
        if (cx5::read_be32(in + 4) == (3 << 1)) {
            sim.atomic_order_set = unsigned(cx5::get_bits(in + 16, 4096, 0x40, 2));
            break;
        }
        if (cx5::read_be32(in + 4) == (2 << 1)) { // paging: nothing beyond what the card can do at most
            for (unsigned t = 0; t < 5; ++t) {
                assert(!(in[16 + 0x10 + 4 * t] & ~sim.paging_most[t]));
                sim.paging_now[t] = in[16 + 0x10 + 4 * t];
            }
            ++sim.paging_sets;
            break;
        }
        assert(cx5::read_be32(in + 4) == 0);
        ++sim.set_caps;
        if (!sim.uar_pages_16k_supported) {
            last.firmware_status = 1;
            return false;
        }
        sim.uar_page_log = unsigned(cx5::get_bits(in + 16, 4096, 0x490, 16));
        break;
    case 0x107:
        cx5::write_be32(out + 8, 1);
        cx5::write_be32(out + 12,
                        uint32_t(cx5::read_be32(in + 4) == 2 ? sim.query_initial_pages_count : sim.query_pages_count));
        break;
    case 0x108: {
        const auto count = cx5::read_be32(in + 12);
        if (cx5::read_be32(in + 4) == 1) {
            assert(in_bytes == 16 + 8 * count);
            for (unsigned i = 0; i < count; ++i)
                sim.pages.push_back(cx5::read_be64(in + 16 + 8 * i));
        } else {
            assert(out_bytes == 16 + 8 * count && count <= sim.pages.size());
            cx5::write_be32(out + 8, count);
            for (unsigned i = 0; i < count; ++i) {
                cx5::write_be64(out + 16 + 8 * i, sim.bad_reclaim ? 0xdead0000 : sim.pages.back());
                sim.pages.pop_back();
            }
        }
        break;
    }
    case 0x930:
        assert(cx5::get_bits(in, 64, 0x80, 8) == 0); // NIC_RX
        assert(cx5::get_bits(in, 64, 0xC4, 4) == 0); // domain default miss
        if (cx5::get_bits(in, 64, 0x30, 16) == 1) {  // the aggregate's demux table
            assert(sim.lag_vport && !sim.lag_demux &&
                   cx5::get_bits(in, 64, 0xC8, 8) == (sim.port_level == 3 ? 2u : 0u) &&
                   !cx5::get_bits(in, 64, 0xD8, 8));
            if (sim.refuse_lag_demux) {
                last.completed = 1;
                last.firmware_status = 3;
                last.syndrome = 0xde;
                return false;
            }
            sim.lag_demux_next = uint32_t(cx5::get_bits(in, 64, 0x108, 24));
            sim.lag_demux_pending = true;
            goto create_object;
        }
        assert(!cx5::get_bits(in, 64, 0x30, 16) && !cx5::get_bits(in, 64, 0x108, 24));
        {
            const unsigned level = unsigned(cx5::get_bits(in, 64, 0xC8, 8));
            if (!sim.port_table) { // the port's table: two levels down, or at the top
                assert(level == 3 || level == 0);
                if (level && sim.refuse_low_table) {
                    last.completed = 1;
                    last.firmware_status = 3;
                    return false;
                }
                sim.flow_table_log = unsigned(cx5::get_bits(in, 64, 0xD8, 8));
                sim.port_level = level;
                sim.port_table_pending = true;
                goto create_object;
            }
            if (level == sim.port_level + 1) { // one level below the port's: the match table
                assert(cx5::get_bits(in, 64, 0xD8, 8) == 12 && !sim.match_table);
                if (sim.refuse_match_table) {
                    last.completed = 1;
                    last.firmware_status = 4;
                    return false;
                }
                sim.match_table_pending = true;
                goto create_object;
            }
            if (level == 1 &&
                !cx5::get_bits(in, 64, 0xD8, 8)) { // no entries: first for a moment after an aggregate ends
                assert(!sim.lag_active && !sim.lag_other);
                sim.lag_other_pending = true;
                goto create_object;
            }
            if (level == 1) { // between the top and the port's: the table ahead
                assert(sim.port_level == 3 && cx5::get_bits(in, 64, 0xD8, 8) == 12 && !sim.ahead_table);
                if (sim.refuse_ahead_table) {
                    last.completed = 1;
                    last.firmware_status = 3;
                    return false;
                }
                sim.ahead_table_pending = true;
                goto create_object;
            }
            // A table at the top beside or above the port's, two entries: the claim.
            assert(level == 0 && cx5::get_bits(in, 64, 0xD8, 8) == 1 && !sim.claim_table && sim.match_table);
            if (sim.refuse_claim_table) {
                last.completed = 1;
                last.firmware_status = 3;
                return false;
            }
            sim.claim_table_pending = true;
            goto create_object;
        }
    case 0x92f: {
        assert(in_bytes == 64 && cx5::get_bits(in, 64, 0x80, 8) == 0);
        const uint32_t table = uint32_t(cx5::get_bits(in, 64, 0xA8, 24));
        if (table == sim.lag_other && table) {
            sim.lag_other_first = true;
            ++sim.lag_other_roots;
            break;
        }
        if (table == sim.lag_demux && table) { // the demux table is put first
            if (sim.refuse_lag_demux_root) {
                last.completed = 1;
                last.firmware_status = 3;
                return false;
            }
            sim.lag_demux_first = true;
            sim.root_table = sim.lag_demux_next;
            break;
        }
        assert(table &&
               (table == sim.port_table || (table == sim.claim_table && sim.claim_entry) ||
                (table == sim.match_table && sim.refuse_claim_table) || (table == sim.ahead_table && sim.ahead_miss)));
        if (sim.refuse_root) {
            last.completed = 1;
            last.firmware_status = 4;
            return false;
        }
        // With a demux table: only to hand the first place back, or the table ahead, whose entry onward is to the demux table.
        assert(!sim.lag_demux || (table == sim.ahead_table   ? sim.ahead_miss_to == sim.lag_demux
                                  : table == sim.claim_table ? (sim.claim_lacp || sim.claim_no_lacp)
                                                             : !sim.lag_demux_first || table == sim.lag_demux_next));
        if (sim.lag_demux && table == sim.ahead_table) ++sim.ahead_over_roots;
        sim.lag_demux_first = false;
        sim.lag_other_first = false;
        sim.root_table = table;
        sim.root_shadow = table;
        ++sim.root_calls;
        break;
    }
    case 0x93c: {
        assert(in_bytes == 64 && cx5::get_bits(in, 64, 0x80, 8) == 0 && cx5::get_bits(in, 64, 0x70, 16) == 0x8000 &&
               sim.lag_demux && cx5::get_bits(in, 64, 0xA8, 24) == sim.lag_demux && !cx5::get_bits(in, 64, 0x30, 16));
        if (sim.refuse_root) {
            last.completed = 1;
            last.firmware_status = 4;
            return false;
        }
        sim.lag_demux_next = uint32_t(cx5::get_bits(in, 64, 0x108, 24));
        ++sim.lag_demux_modifies;
        // What the port's own steering means as first, as the 0x92f it replaces would have said.
        if (sim.lag_demux_next) {
            sim.root_table = sim.lag_demux_next;
            ++sim.root_calls;
        }
        sim.root_shadow = sim.lag_demux_next;
        break;
    }
    case 0x933:
        assert(cx5::get_bits(in, 1024, 0x80, 8) == 0);
        if (sim.claim_table && cx5::get_bits(in, 1024, 0xA8, 24) == sim.claim_table) {
            if (cx5::get_bits(in, 1024, 0x1F8, 8)) { // the aggregate's frames: entry 0, matched on the outer headers
                assert(!sim.claim_lacp_group && sim.lag_demux && !cx5::get_bits(in, 1024, 0xE0, 32) &&
                       !cx5::get_bits(in, 1024, 0x120, 32));
                sim.claim_lacp_group_pending = true;
                goto create_object;
            }
            assert(!sim.claim_group && cx5::get_bits(in, 1024, 0xE0, 32) == 1 &&
                   cx5::get_bits(in, 1024, 0x120, 32) == 1);
            sim.claim_group_pending = true;
            goto create_object;
        }
        if (sim.ahead_table && cx5::get_bits(in, 1024, 0xA8, 24) == sim.ahead_table) {
            Simulation::MatchGroup made;
            made.first = uint32_t(cx5::get_bits(in, 1024, 0xE0, 32));
            made.last = uint32_t(cx5::get_bits(in, 1024, 0x120, 32));
            if (made.first == 4032) { // the entry onward to the port's table
                assert(made.last == 4032 && !cx5::get_bits(in, 1024, 0x1F8, 8) && !sim.ahead_miss_group);
                sim.ahead_miss_group_pending = true;
                goto create_object;
            }
            memcpy(made.mask, in + 64, 64);
            bool any = false;
            for (auto byte : made.mask)
                any |= byte != 0;
            assert(made.first % 64 == 0 && made.last == made.first + 63 && made.last < 4032 &&
                   cx5::get_bits(in, 1024, 0x1F8, 8) == (any ? 1u : 0u));
            for (const auto &other : sim.ahead_groups) {
                assert(other.second.first != made.first && memcmp(other.second.mask, made.mask, 64));
                unsigned mine = 0, theirs = 0; // the mask with more bits is met first
                for (unsigned i = 0; i < 64; ++i) {
                    mine += unsigned(__builtin_popcount(made.mask[i]));
                    theirs += unsigned(__builtin_popcount(other.second.mask[i]));
                }
                assert(mine == theirs || (mine > theirs) == (made.first < other.second.first));
            }
            sim.match_group_made = made;
            sim.ahead_group_pending = true;
            goto create_object;
        }
        if (sim.match_table && cx5::get_bits(in, 1024, 0xA8, 24) == sim.match_table) {
            Simulation::MatchGroup made;
            made.first = uint32_t(cx5::get_bits(in, 1024, 0xE0, 32));
            made.last = uint32_t(cx5::get_bits(in, 1024, 0x120, 32));
            memcpy(made.mask, in + 64, 64);
            bool any = false;
            for (auto byte : made.mask)
                any |= byte != 0;
            assert(made.first % 64 == 0 && made.last == made.first + 63 && made.last < 4096 &&
                   cx5::get_bits(in, 1024, 0x1F8, 8) == (any ? 1u : 0u));
            for (const auto &other : sim.match_groups)
                assert(other.second.first != made.first && memcmp(other.second.mask, made.mask, 64));
            sim.match_group_made = made;
            sim.match_group_pending = true;
            goto create_object;
        }
        // The processes' groups: the destination alone, or nothing at all.
        if (cx5::get_bits(in, 1024, 0x230, 16) == 0) {
            const bool any = cx5::get_bits(in, 1024, 0x1F8, 8) == 0;
            assert(cx5::get_bits(in, 1024, 0x240, 32) == (any ? 0u : 0xffffffffu));
            assert(cx5::get_bits(in, 1024, 0xE0, 32) >= 32 &&
                   cx5::get_bits(in, 1024, 0x120, 32) < (1u << sim.flow_table_log));
            ++sim.process_groups;
            if (sim.refuse_process_groups) {
                last.completed = 1;
                last.firmware_status = 2;
                return false;
            }
            goto create_object;
        }
        sim.flow_group_ethertype_mask = uint16_t(cx5::get_bits(in, 1024, 0x230, 16));
        assert(sim.flow_group_ethertype_mask == 0xffff);
        assert(cx5::get_bits(in, 1024, 0x240, 32) == 0xffffffff);
        sim.flow_group_first = uint32_t(cx5::get_bits(in, 1024, 0xE0, 32));
        sim.flow_group_last = uint32_t(cx5::get_bits(in, 1024, 0x120, 32));
        assert(sim.flow_group_last >= sim.flow_group_first);
        assert(sim.flow_group_last < (1u << sim.flow_table_log));
        sim.flow_groups.push_back(
            {sim.flow_group_first, sim.flow_group_last,
             cx5::get_bits(in, 1024, 0x280, 8) == 0xff && cx5::get_bits(in, 1024, 0x292, 1) == 1});
        goto create_object;
    case 0x936: {
        assert(cx5::get_bits(in, 840, 0x80, 8) == 0);
        assert(cx5::get_bits(in, 840, 0xA8, 24) != 0);
        if (sim.claim_table && cx5::get_bits(in, 840, 0xA8, 24) == sim.claim_table) {
            if (!cx5::get_bits(in, 840, 0x100, 32)) { // entry 0: slow protocols on to the demux table
                assert(!sim.claim_lacp && sim.claim_lacp_group &&
                       cx5::get_bits(in, 840, 0x220, 32) == sim.claim_lacp_group && sim.lag_demux &&
                       cx5::get_bits(in, 840, 0x1A00, 8) == 1 && cx5::get_bits(in, 840, 0x1A08, 24) == sim.lag_demux);
                sim.claim_lacp = true;
                ++sim.claim_lacp_sets;
                break;
            }
            assert(!sim.claim_entry && cx5::get_bits(in, 840, 0x220, 32) == sim.claim_group &&
                   cx5::get_bits(in, 840, 0x100, 32) == 1);
            assert(cx5::get_bits(in, 840, 0x1A00, 8) == 1 && sim.match_table &&
                   cx5::get_bits(in, 840, 0x1A08, 24) == sim.match_table);
            sim.claim_entry = true;
            break;
        }
        if (sim.ahead_table && cx5::get_bits(in, 840, 0xA8, 24) == sim.ahead_table) {
            const uint32_t at = uint32_t(cx5::get_bits(in, 840, 0x100, 32));
            if (at == 4032) {
                assert(!sim.ahead_miss && cx5::get_bits(in, 840, 0x220, 32) == sim.ahead_miss_group &&
                       cx5::get_bits(in, 840, 0x1A00, 8) == 1 && sim.port_table &&
                       (cx5::get_bits(in, 840, 0x1A08, 24) == sim.port_table ||
                        (sim.lag_demux && cx5::get_bits(in, 840, 0x1A08, 24) == sim.lag_demux)));
                sim.ahead_miss = true;
                sim.ahead_miss_to = uint32_t(cx5::get_bits(in, 840, 0x1A08, 24));
                break;
            }
            Simulation::MatchFte made;
            made.group = uint32_t(cx5::get_bits(in, 840, 0x220, 32));
            read_match_action(in, made);
            memcpy(made.value, in + 128, 64);
            const auto &group = sim.ahead_groups.at(made.group);
            assert(at >= group.first && at <= group.last && sim.ahead_miss);
            for (unsigned i = 0; i < 64; ++i)
                assert(!(made.value[i] & ~group.mask[i]));
            assert(sim.ahead_ftes.emplace(at, made).second);
            break;
        }
        if (sim.match_table && cx5::get_bits(in, 840, 0xA8, 24) == sim.match_table) {
            Simulation::MatchFte made;
            made.group = uint32_t(cx5::get_bits(in, 840, 0x220, 32));
            read_match_action(in, made);
            memcpy(made.value, in + 128, 64);
            const uint32_t at = uint32_t(cx5::get_bits(in, 840, 0x100, 32));
            const auto &group = sim.match_groups.at(made.group);
            assert(at >= group.first && at <= group.last);
            for (unsigned i = 0; i < 64; ++i)
                assert(!(made.value[i] & ~group.mask[i]));
            assert(sim.match_ftes.emplace(at, made).second);
            break;
        }
        const auto index = uint16_t(cx5::get_bits(in, 840, 0x100, 32));
        assert(index < (1u << sim.flow_table_log));
        if (cx5::get_bits(in, 840, 0x1A00, 8) == 1) {
            // To the match table: only from the processes' two groups.
            assert(index >= 32 && sim.match_table && cx5::get_bits(in, 840, 0x1A08, 24) == sim.match_table);
            sim.fte_tables[index] = sim.match_table;
        }
        Simulation::Fte entry{};
        entry.tirn = uint32_t(cx5::get_bits(in, 840, 0x1A08, 24));
        entry.ethertype = uint16_t(cx5::get_bits(in, 840, 0x430, 16));
        // Five-tuple value fields: zero on every ordinary rule, pinned on a
        // tcp_flow entry, where the group's full-width masks make them exact.
        entry.ip_protocol = uint8_t(cx5::get_bits(in, 840, 0x480, 8));
        entry.sport = uint16_t(cx5::get_bits(in, 840, 0x4a0, 16));
        entry.dport = uint16_t(cx5::get_bits(in, 840, 0x4b0, 16));
        entry.src_ipv4 = uint32_t(cx5::get_bits(in, 840, 0x560, 32));
        entry.dst_ipv4 = uint32_t(cx5::get_bits(in, 840, 0x5e0, 32));
        assert(index >= 32 ? entry.ethertype == 0
                           : (entry.ethertype == 0x88b5 || entry.ethertype == 0x0800 || entry.ethertype == 0x0806 ||
                              entry.ethertype == 0x86dd || entry.ethertype == 0x8809));
        for (unsigned i = 0; i < 6; ++i)
            entry.mac[i] = uint8_t(cx5::get_bits(in, 840, i < 4 ? 0x440 + i * 8 : 0x460 + (i - 4) * 8, 8));
        bool nonzero = false;
        for (auto byte : entry.mac)
            nonzero |= byte != 0;
        assert(nonzero == (index != 48));
        assert(sim.ftes.emplace(index, entry).second);
        sim.fte_set = true;
        sim.fte_tirn = entry.tirn;
        memcpy(sim.fte_mac, entry.mac, 6);
        break;
    }
    case 0x938: {
        assert(in_bytes == 64 && cx5::get_bits(in, 64, 0x80, 8) == 0);
        assert(cx5::get_bits(in, 64, 0xA8, 24) != 0);
        if (sim.claim_table && cx5::get_bits(in, 64, 0xA8, 24) == sim.claim_table) {
            if (!cx5::get_bits(in, 64, 0x100, 32)) {
                assert(sim.claim_lacp);
                sim.claim_lacp = false;
                break;
            }
            // Not while frames still meet this table first.
            assert(sim.claim_entry && sim.root_table != sim.claim_table);
            sim.claim_entry = false;
            break;
        }
        if (sim.ahead_table && cx5::get_bits(in, 64, 0xA8, 24) == sim.ahead_table) {
            if (cx5::get_bits(in, 64, 0x100, 32) == 4032) {
                // Not while frames still meet this table first, unless an aggregate is
                // coming or going and the entry is put in again at once (counted).
                assert(sim.ahead_miss);
                if (sim.root_table == sim.ahead_table) ++sim.ahead_miss_moved;
                sim.ahead_miss = false;
                sim.ahead_miss_to = 0;
                break;
            }
            assert(sim.ahead_ftes.erase(uint32_t(cx5::get_bits(in, 64, 0x100, 32))) == 1);
            break;
        }
        if (sim.match_table && cx5::get_bits(in, 64, 0xA8, 24) == sim.match_table) {
            assert(sim.match_ftes.erase(uint32_t(cx5::get_bits(in, 64, 0x100, 32))) == 1);
            break;
        }
        const auto index = uint16_t(cx5::get_bits(in, 64, 0x100, 32));
        sim.fte_tables.erase(index);
        ++sim.fte_delete_calls;
        if (sim.fail_fte_delete_after && sim.fte_delete_calls > sim.fail_fte_delete_after) {
            last.completed = 1;
            last.firmware_status = 1;
            return false;
        }
        assert(sim.ftes.erase(index) == 1);
        sim.fte_set = !sim.ftes.empty();
        break;
    }
    case 0x931:
        assert(in_bytes == 64 && cx5::get_bits(in, 64, 0x80, 8) == 0);
        if (sim.lag_other && cx5::get_bits(in, 64, 0xA8, 24) == sim.lag_other) {
            assert(!sim.lag_other_first);
            assert(sim.objects.erase(sim.lag_other) == 1);
            sim.lag_other = 0;
            break;
        }
        if (sim.lag_demux && cx5::get_bits(in, 64, 0xA8, 24) == sim.lag_demux) {
            assert(sim.ahead_miss_to != sim.lag_demux && !sim.claim_lacp); // nothing still sends to it
            sim.lag_demux_first = false;
            assert(sim.objects.erase(sim.lag_demux) == 1);
            sim.lag_demux = 0;
            sim.lag_demux_next = 0;
            break;
        }
        if (sim.match_table && cx5::get_bits(in, 64, 0xA8, 24) == sim.match_table) {
            // Empty, and nothing forwards to it any more.
            assert(sim.match_ftes.empty() && sim.match_groups.empty() && sim.fte_tables.empty() && !sim.claim_entry &&
                   sim.root_table != sim.match_table);
            assert(sim.objects.erase(sim.match_table) == 1);
            sim.match_table = 0;
            break;
        }
        if (sim.ahead_table && cx5::get_bits(in, 64, 0xA8, 24) == sim.ahead_table) {
            assert(sim.ahead_ftes.empty() && sim.ahead_groups.empty() && !sim.ahead_miss && !sim.ahead_miss_group &&
                   sim.root_table != sim.ahead_table);
            assert(sim.objects.erase(sim.ahead_table) == 1);
            sim.ahead_table = 0;
            break;
        }
        if (sim.claim_table && cx5::get_bits(in, 64, 0xA8, 24) == sim.claim_table) {
            assert(!sim.claim_entry && !sim.claim_group && !sim.claim_lacp_group && sim.root_table != sim.claim_table);
            assert(sim.objects.erase(sim.claim_table) == 1);
            sim.claim_table = 0;
            break;
        }
        assert(sim.ftes.empty()); // entries must be deleted before the table
        assert(!sim.claim_table && !sim.ahead_miss && cx5::get_bits(in, 64, 0xA8, 24) == sim.port_table);
        sim.port_table = 0;
        assert(sim.objects.erase(cx5::get_bits(in, 64, 0xA8, 24)) == 1);
        break;
    case 0x918: // DESTROY_RQT
        assert(in_bytes == 16);
        sim.destroy_log.push_back({op, uint32_t(cx5::get_bits(in, 16, 0x48, 24))});
        assert(sim.objects.erase(uint32_t(cx5::get_bits(in, 16, 0x48, 24))) == 1);
        break;
    case 0x934:
        assert(in_bytes == 64 && cx5::get_bits(in, 64, 0x80, 8) == 0);
        sim.destroy_log.push_back({op, uint32_t(cx5::get_bits(in, 64, 0xC0, 32))});
        if (sim.claim_group && cx5::get_bits(in, 64, 0xC0, 32) == sim.claim_group) {
            assert(!sim.claim_entry);
            sim.claim_group = 0;
        }
        if (sim.claim_lacp_group && cx5::get_bits(in, 64, 0xC0, 32) == sim.claim_lacp_group) {
            assert(!sim.claim_lacp);
            sim.claim_lacp_group = 0;
        }
        if (sim.ahead_miss_group && cx5::get_bits(in, 64, 0xC0, 32) == sim.ahead_miss_group) {
            assert(!sim.ahead_miss);
            sim.ahead_miss_group = 0;
        }
        if (sim.ahead_groups.count(uint32_t(cx5::get_bits(in, 64, 0xC0, 32)))) {
            for (const auto &fte : sim.ahead_ftes)
                assert(fte.second.group != cx5::get_bits(in, 64, 0xC0, 32));
            sim.ahead_groups.erase(uint32_t(cx5::get_bits(in, 64, 0xC0, 32)));
        }
        if (sim.match_groups.count(uint32_t(cx5::get_bits(in, 64, 0xC0, 32)))) {
            for (const auto &fte : sim.match_ftes)
                assert(fte.second.group != cx5::get_bits(in, 64, 0xC0, 32));
            sim.match_groups.erase(uint32_t(cx5::get_bits(in, 64, 0xC0, 32)));
        }
        assert(sim.objects.erase(cx5::get_bits(in, 64, 0xC0, 32)) == 1);
        break;
    case 0x816:
    case 0x900:
    case 0x904:
    case 0x908:
    case 0x912:
    case 0x916:
        if (op == 0x816) assert(cx5::read_be32(in + 4) == 0);
        if (op == 0x908) sim.rq_logs.push_back(unsigned(cx5::get_bits(in, 272, 0x39B, 5)));
        if (op == 0x912) assert(cx5::get_bits(in, 192, 0x228, 24) != 0); // transport domain
        if (op == 0x912) sim.tis_lag_ports.push_back(uint8_t(cx5::get_bits(in, 192, 0x104, 4)));
        if (op == 0x900) {
            assert(cx5::get_bits(in, 272, 0x228, 24) != 0); // transport domain
            sim.tir_disp = unsigned(cx5::get_bits(in, 272, 0x120, 4));
            const unsigned lro_timeout = unsigned(cx5::get_bits(in, 272, 0x184, 16));
            const unsigned lro_merge = unsigned(cx5::get_bits(in, 272, 0x194, 4));
            const unsigned lro_payload = unsigned(cx5::get_bits(in, 272, 0x198, 8));
            ++sim.tir_create_count;
            const unsigned inline_rqn = unsigned(cx5::get_bits(in, 272, 0x1E8, 24));
            const unsigned indirect_table = unsigned(cx5::get_bits(in, 272, 0x208, 24));
            sim.tir_creates.push_back(
                {sim.tir_disp, lro_timeout, lro_merge, lro_payload, sim.tir_disp == 0 ? inline_rqn : indirect_table});
            {
                auto &record = sim.tir_creates.back();
                record.l3 = unsigned(cx5::get_bits(in, 272, 0x380, 1));
                record.l4 = unsigned(cx5::get_bits(in, 272, 0x381, 1));
                record.selected = unsigned(cx5::get_bits(in, 272, 0x382, 30));
            }
            if (sim.create_tir_fails_at && sim.tir_create_count == sim.create_tir_fails_at) {
                last.firmware_status = 1;
                return false; // the Nth TIR is refused
            }
            if (sim.tir_disp == 0) {     // direct
                assert(inline_rqn != 0); // inline rqn
                // Merge fields on a direct TIR are legal: they are state of
                // the named RQ, and which combination of TIRs may carry them
                // is driver policy - pinned by the test suite, not here.
                sim.tir_direct_inline = inline_rqn;
            } else {                                            // indirect
                assert(cx5::get_bits(in, 272, 0x1E8, 24) == 0); // no inline rqn
                // A table number of 0 is legal if the firmware returned 0;
                // the destination decoding test covers that quirk.
                // Keep the last indirect TIR's fields for the older gates.
                sim.tir_lro_timeout = lro_timeout;
                sim.tir_lro_merge = lro_merge;
                sim.tir_lro_payload = lro_payload;
                assert(cx5::get_bits(in, 272, 0x220, 4) == 2);  // toeplitz
                assert(cx5::get_bits(in, 272, 0x240, 32) != 0); // hash key word
                sim.tir_indirect_disp = sim.tir_disp;
                sim.tir_hash_fn = unsigned(cx5::get_bits(in, 272, 0x220, 4));
                sim.tir_symmetric = unsigned(cx5::get_bits(in, 272, 0x200, 1));
                sim.tir_indirect_table = indirect_table;
                for (unsigned w = 0; w < 10; ++w) {
                    const uint32_t value = uint32_t(cx5::get_bits(in, 272, 0x240 + w * 32, 32));
                    for (unsigned b = 0; b < 4; ++b)
                        sim.tir_key[w * 4 + b] = uint8_t(value >> (24 - 8 * b));
                }
                sim.tir_l3 = unsigned(cx5::get_bits(in, 272, 0x380, 1));
                sim.tir_l4 = unsigned(cx5::get_bits(in, 272, 0x381, 1));
                sim.tir_selected = unsigned(cx5::get_bits(in, 272, 0x382, 30));
            }
        }
        if (op == 0x916) { // CREATE_RQT
            // Firmware-grade checks only: a size within the table capacity,
            // an exact command length, reserved entry bytes and nonzero 24-bit
            // targets. Which mode may repeat a destination is driver policy
            // and lives in the test suite; the record keeps the actual list.
            assert(in_bytes >= 0x110 && in_bytes <= 0x110u + 4u * 256u);
            const unsigned count = unsigned(cx5::get_bits(in, in_bytes, 0x1D0, 16));
            assert(count >= 1 && count <= 256 && cx5::get_bits(in, in_bytes, 0x1B0, 16) == count &&
                   size_t(in_bytes) == 0x110u + 4u * count);
            assert((count & (count - 1)) == 0); // tables are powers of two
            Simulation::RqtRecord rec{};
            rec.count = count;
            for (unsigned index = 0; index < count; ++index) {
                assert(cx5::get_bits(in, in_bytes, (0x110 + 4 * index) * 8, 8) == 0);
                const uint32_t target = uint32_t(cx5::get_bits(in, in_bytes, (0x110 + 4 * index) * 8 + 8, 24));
                assert(target);
                if (index < 2) rec.target[index] = target;
                rec.all.push_back(target);
            }
            // Whether one mode may repeat a destination is driver policy;
            // the test suite pins it, the fake only keeps the actual list.
            sim.rqt_creates.push_back(rec);
        }
        if (op == 0x904 || op == 0x908) {
            assert(cx5::get_bits(in, 280, 0x108, 4) == 0);      // created in reset
            assert(cx5::get_bits(in, 280, 0x2C8, 24) != 0);     // pd
            assert(cx5::get_bits(in, 280, 0x300, 64) != 0);     // dbr
            assert(cx5::get_bits(in, 280, 0x110 * 8, 64) != 0); // PAS
            assert(cx5::get_bits(in, 280, 0x300, 64) != cx5::get_bits(in, 280, 0x110 * 8, 64));
        }
        if (op == 0x908) {                                            // CREATE_RQ: keep the
            Simulation::WqPages wq;                                   // whole page list and
            for (size_t b = 0x110; b + 8 <= size_t(in_bytes); b += 8) // the doorbell-record
                wq.pas.push_back(cx5::read_be64(in + b));             // address
            wq.dbr = cx5::get_bits(in, 280, 0x300, 64);
            sim.rq_wq.push_back(std::move(wq));
        }
        goto create_object;
    case 0x800:
    case 0x802:
    case 0x301:
    case 0x400:
    case 0x500:
    case 0x200:
    case 0x90c:
    case 0x80e:
    case 0x705:
    case 0x710: {
        sim.create_uids[op] = uint16_t((in[2] << 8) | in[3]);
        if (op == 0x301) sim.eq_events = cx5::read_be64(in + 0x58);
        if (op == 0x500) { // the device answers what it offers
            sim.ece_created = cx5::read_be32(in + 20);
            assert(sim.ece || !sim.ece_created);
            if (sim.ece_created) cx5::write_be32(out + 12, 0x10000003u);
        }
        if (op == 0x301) {
            ++sim.eq_attempts; // the nth CREATE_EQ can be
            if (sim.fail_eq_create_at == sim.eq_attempts ||
                sim.fail_eq_create_also == sim.eq_attempts) { // refused without
                last.firmware_status = 1;
                return false; // touching the first
            }
            if (sim.refuse_object_events && (cx5::read_be64(in + 0x58) & ~(uint64_t(1) << 0x0b))) {
                last.firmware_status = 1;
                return false;
            }
            if (sim.refuse_port_events && (cx5::read_be64(in + 0x58) & (uint64_t(1) << 0x09))) {
                last.firmware_status = 1;
                return false;
            }
            sim.eq_uids.push_back(uint16_t((in[2] << 8) | in[3]));
            sim.eq_logs.push_back(unsigned(cx5::get_bits(in + 16, 64, 0x63, 5)));
            sim.eq_masks.push_back(cx5::read_be64(in + 0x58));
            if (cx5::read_be64(in + 0x58) & (uint64_t(1) << 0x0b)) {
                sim.control_eq = sim.maps.at(cx5::read_be64(in + 0x110));
                sim.control_eq_producer = 0;
            }
        }
        if (op == 0x400) {
            sim.cq_logs.push_back(unsigned(cx5::get_bits(in, in_bytes, 0xE3, 5)));
            sim.cq_ignore_overrun.push_back(unsigned(cx5::get_bits(in, in_bytes, 0x8E, 1)));
            sim.cq_compress.push_back({unsigned(cx5::get_bits(in, in_bytes, 0x91, 1)),
                                       unsigned(cx5::get_bits(in, in_bytes, 0x92, 2)),
                                       unsigned(cx5::get_bits(in, in_bytes, 0x9E, 2))});
            std::vector<uint64_t> pas; // every PAS the command actually carries
            for (size_t b = 0x110; b + 8 <= size_t(in_bytes); b += 8)
                pas.push_back(cx5::read_be64(in + b));
            Simulation::WqPages rec;                          // the command's own
            rec.pas = std::move(pas);                         // doorbell-record
            rec.dbr = cx5::get_bits(in, in_bytes, 0x240, 64); // address at +0x48
            sim.cq_pas.push_back(std::move(rec));
        }
    create_object:
        if (op == 0x200 && (in[12] & 0x80)) { // made free, for the key-update queue pair
            assert(in_bytes == 0x110 && cx5::get_bits(in + 16, 64, 0x1, 1) && cx5::get_bits(in + 16, 64, 0x10, 1) &&
                   cx5::get_bits(in + 16, 64, 0x16, 2) == 1);
        } else if (op == 0x200) {
            const bool relaxed = cx5::get_bits(in + 16, 64, 0xd, 1) == 1;
            if (relaxed && sim.refuse_relaxed_ordering) {
                last.completed = 1;
                last.firmware_status = 3;
                return false;
            }
            if (relaxed)
                ++sim.relaxed_keys;
            else
                ++sim.strict_keys;
            // Record the key's coverage: start, length and every non-zero
            // page entry (pas_list_len counts 16-byte pairs of 8-byte PAS).
            ++sim.mkey_creates;
            sim.mkey_start = cx5::read_be64(in + 0x20);
            sim.mkey_length = cx5::read_be64(in + 0x28);
            sim.mkey_pages.clear();
            const unsigned pas = unsigned(cx5::get_bits(in + 16, 64, 0x1a0, 32));
            for (unsigned i = 0; i < 2 * pas && 0x110 + 8 * i + 8 <= in_bytes; ++i) {
                const uint64_t page = cx5::read_be64(in + 0x110 + 8 * i);
                if (page) sim.mkey_pages.push_back(page);
            }
            Simulation::MkeyRecord rec{sim.mkey_start, sim.mkey_length, sim.mkey_pages};
            rec.log_page = unsigned(cx5::get_bits(in + 16, 64, 0x1da, 6)); // pgsz field
            sim.mkey_log.push_back(rec);
        }
        uint32_t id = sim.next_id++;
        if ((op == 0x912 && sim.eth_tis_id_zero) || (op == 0x916 && sim.force_rqt_id_zero) ||
            (op == 0x900 && sim.force_tir_id_zero_at && sim.tir_create_count == sim.force_tir_id_zero_at)) {
            id = 0;
            ++sim.next_id; // burn the real id
        }
        sim.objects.insert(id);
        if (op == 0x930 && sim.lag_other_pending) {
            sim.lag_other = id;
            sim.lag_other_pending = false;
        } else if (op == 0x930 && sim.lag_demux_pending) {
            sim.lag_demux = id;
            sim.lag_demux_pending = false;
        } else if (op == 0x930 && sim.match_table_pending) {
            sim.match_table = id;
            sim.match_table_pending = false;
        }
        if (op == 0x930 && sim.claim_table_pending) {
            sim.claim_table = id;
            sim.claim_table_pending = false;
        }
        if (op == 0x930 && sim.ahead_table_pending) {
            sim.ahead_table = id;
            sim.ahead_table_pending = false;
        }
        if (op == 0x933 && sim.ahead_miss_group_pending) {
            sim.ahead_miss_group = id;
            sim.ahead_miss_group_pending = false;
        }
        if (op == 0x933 && sim.ahead_group_pending) {
            sim.ahead_groups[id] = sim.match_group_made;
            sim.ahead_group_pending = false;
        }
        if (op == 0x930 && sim.port_table_pending) {
            sim.port_table = id;
            sim.port_table_pending = false;
        }
        if (op == 0x933 && sim.claim_group_pending) {
            sim.claim_group = id;
            sim.claim_group_pending = false;
        }
        if (op == 0x933 && sim.claim_lacp_group_pending) {
            sim.claim_lacp_group = id;
            sim.claim_lacp_group_pending = false;
        }
        if (op == 0x933 && sim.match_group_pending) {
            sim.match_groups[id] = sim.match_group_made;
            sim.match_group_pending = false;
        }
        if (op == 0x904 || op == 0x908) sim.queue_states[id] = 0;
        if (op == 0x400) {
            sim.cq_dma[id] = cx5::read_be64(in + 0x110);
            sim.cq_eqn[id] = uint32_t(cx5::get_bits(in, 280, 0x120, 32)); // eqn field
            sim.cq_uar[id] = uint32_t(cx5::get_bits(in, 280, 0xE8, 24));  // UAR page index
        }
        if (op == 0x301) sim.eq_vectors.push_back(unsigned(cx5::get_bits(in, 280, 0x134, 12))); // vector field
        if (op == 0x500) sim.qp_dma[id] = cx5::read_be64(in + 0x110);
        if (op == 0x500 && in[24 + 1] == 0xc) {
            assert(cx5::get_bits(in + 24, 232, 0x565, 3) == 3 && cx5::get_bits(in + 24, 232, 0x51, 4) == 4);
            sim.umr_qp = id;
            sim.umr_cq = uint32_t(cx5::get_bits(in + 24, 232, 0x3e8, 24));
            sim.umr_done = 0;
        }
        if (op == 0x400) sim.cq_log_of[id] = unsigned(cx5::get_bits(in + 16, 64, 0x63, 5));
        if (op == 0x200 && (in[12] & 0x80)) {
            Simulation::PagedKey made;
            made.entries.assign(size_t(cx5::get_bits(in + 16, 64, 0x1a0, 32)) * 2,
                                sim.paged_leftover); // not emptied, as on the card
            sim.paged_keys[id] = made;
        }
        if (op == 0x916 && !sim.rqt_creates.empty()) sim.rqt_creates.back().id = id;
        if (op == 0x900 && !sim.tir_creates.empty()) sim.tir_creates.back().id = id;
        cx5::write_be32(out + 8, id);
        break;
    }
    case 0x906:
    case 0x90a: sim.queue_states.erase(cx5::read_be32(in + 8)); goto destroy_object;
    case 0x817:
    case 0x902:
    case 0x914:
    destroy_object:
    case 0x801:
    case 0x803:
    case 0x302:
    case 0x401:
    case 0x501:
    case 0x202:
    case 0x90e:
    case 0x80f:
    case 0x706:
    case 0x711:
        // A DC target is destroyed only once it has drained.
        if (op == 0x711) assert(sim.drained.count(cx5::read_be32(in + 8)) && sim.drained.erase(cx5::read_be32(in + 8)));
        sim.destroy_log.push_back({op, cx5::read_be32(in + 8)});
        assert(sim.objects.erase(cx5::read_be32(in + 8)) == 1);
        break;
    case 0x901: { // MODIFY_TIR: aggregation only
        assert(in_bytes == 272);
        const uint32_t id = uint32_t(cx5::get_bits(in, 272, 0x48, 24));
        assert(sim.objects.count(id) && cx5::get_bits(in, 272, 0x80, 64) == 1);
        if (sim.fail_tir_modify && sim.tir_modifies.size() + 1 == sim.fail_tir_modify) {
            sim.fail_tir_modify = 0;
            last.firmware_status = 3;
            return false;
        }
        cx5_test::Simulation::TirRecord record{};
        record.id = id;
        record.lro_timeout = unsigned(cx5::get_bits(in, 272, 0x184, 16));
        record.lro_merge = unsigned(cx5::get_bits(in, 272, 0x194, 4));
        record.lro_payload = unsigned(cx5::get_bits(in, 272, 0x198, 8));
        sim.tir_modifies.push_back(record);
        break;
    }
    case 0x905:
    case 0x909: {
        const uint32_t id = uint32_t(cx5::get_bits(in, 272, 0x48, 24));
        assert(sim.objects.count(id));
        sim.last_queue_current = uint8_t(cx5::get_bits(in, 272, 0x40, 4));
        sim.last_queue_next = uint8_t(cx5::get_bits(in, 272, 0x108, 4));
        assert(sim.queue_states.count(id));
        assert(sim.queue_states[id] == sim.last_queue_current);
        assert(sim.last_queue_current != sim.last_queue_next);
        assert(sim.last_queue_next == 0 || sim.last_queue_next == 1);
        sim.queue_states[id] = sim.last_queue_next;
        break;
    }
    case 0x204: // a page fault answered, by whoever resolves them
        assert(sim.paging && in_bytes == 16);
        ++sim.fault_resumes;
        sim.fault_resume_words[0] = cx5::read_be32(in + 8);
        sim.fault_resume_words[1] = cx5::read_be32(in + 12);
        break;
    case 0x502:
    case 0x503:
    case 0x504:
    case 0x50a:
        assert(sim.objects.count(cx5::read_be32(in + 8)));
        if (op != 0x50a) {
            sim.ece_moves.push_back(cx5::read_be32(in + 20));
            assert(sim.ece || !sim.ece_moves.back());
            cx5::write_be32(out + 12, sim.ece_moves.back() ? sim.ece_moves.back() & 0x10000001u : 0);
        }
        break;
    case 0x507: // 2ERR_QP
        assert(sim.objects.count(cx5::read_be32(in + 8)));
        if (sim.refuse_qp_error) {
            last.firmware_status = 1;
            return false;
        }
        sim.qp_errors.push_back(cx5::read_be32(in + 8));
        break;
    case 0x712: // DRAIN_DCT
        assert(sim.objects.count(cx5::read_be32(in + 8)) && !sim.drained.count(cx5::read_be32(in + 8)));
        sim.drained[cx5::read_be32(in + 8)] = 0;
        break;
    case 0x713: // QUERY_DCT: draining, and drained at the third look
        assert(sim.objects.count(cx5::read_be32(in + 8)) && out_bytes == 128);
        if (sim.drained.count(cx5::read_be32(in + 8)))
            out[16] = uint8_t(++sim.drained[cx5::read_be32(in + 8)] >= 3 ? 2 : 1);
        break;
    case 0x403: // MODIFY_CQ: period and count, nothing else
        assert(sim.objects.count(cx5::read_be32(in + 8)) && in_bytes == 0x110 && cx5::read_be32(in + 4) == 0 &&
               cx5::read_be32(in + 12) == 3 && !(in[32] & 0xf0));
        for (size_t b = 16; b < 0x110; ++b)
            assert(b >= 32 && b < 36 ? true : !in[b]);
        sim.moderations.emplace_back(cx5::read_be32(in + 8), uint16_t(cx5::get_bits(in, 0x110, 0x104, 12)),
                                     uint16_t(cx5::get_bits(in, 0x110, 0x110, 16)), uint16_t((in[2] << 8) | in[3]));
        break;
    case 0x806:
    case 0x807: { // ATTACH_TO_MCG, DETACH_FROM_MCG
        assert(sim.objects.count(cx5::read_be32(in + 8)) && in_bytes == 32 && cx5::read_be32(in + 4) == 0 &&
               cx5::read_be32(in + 12) == 0);
        std::array<uint8_t, 16> gid;
        memcpy(gid.data(), in + 16, 16);
        const auto key = std::make_pair(cx5::read_be32(in + 8), gid);
        if (sim.refuse_group || (op == 0x806) == (sim.groups.count(key) != 0)) {
            last.completed = 1;
            last.firmware_status = 3;
            return false;
        }
        if (op == 0x806)
            sim.groups.insert(key);
        else
            sim.groups.erase(key);
        break;
    }
    case 0x708: // ARM_XRC_SRQ
        assert(sim.objects.count(cx5::read_be32(in + 8)) && in_bytes == 16 && cx5::read_be32(in + 4) == 1 && !in[12] &&
               !in[13]);
        sim.limits.emplace_back(op, cx5::read_be32(in + 8), uint16_t((in[14] << 8) | in[15]),
                                uint16_t((in[2] << 8) | in[3]));
        break;
    case 0x90d: { // MODIFY_RMP: ready, and the limit alone
        const uint32_t rmpn = uint32_t(cx5::get_bits(in, 0x110, 0x48, 24));
        assert(sim.objects.count(rmpn) && in_bytes == 0x110 && cx5::get_bits(in, 0x110, 0x40, 4) == 1 &&
               cx5::get_bits(in, 0x110, 0x80, 64) == 1 &&
               cx5::get_bits(in, 0x110, 0x108, 4) == 1); // ready in the context too
        for (size_t b = 12; b < 0x110; ++b)
            assert(b == 23 || b == 0x21 || b == 0x56 || b == 0x57 || !in[b]);
        sim.limits.emplace_back(op, rmpn, uint16_t(cx5::get_bits(in, 0x110, 0x2b0, 16)),
                                uint16_t((in[2] << 8) | in[3]));
        break;
    }
    case 0x50b: // QUERY_QP: only the state
        assert(sim.objects.count(cx5::read_be32(in + 8)) && out_bytes == 272);
        if (sim.query_qp_state == 0xff) {
            last.firmware_status = 1;
            return false;
        }
        out[0x18] = uint8_t(sim.query_qp_state << 4);
        break;
    case 0x754:
        assert(out_bytes == 272);
        out[262] = 0x02;
        out[267] = 0x10;
        cx5::set_bits(out + 16, 256, 0x130, 16, sim.vport_frame);
        break;
    case 0x755:
        if (cx5::read_be32(in + 12) == 2) {
            assert(in[259] == 1);
            break;
        }
        if (cx5::read_be32(in + 12) == 4) {
            // The allowed list: one unicast address, in the first entry.
            assert(in_bytes == 520 && cx5::get_bits(in + 256, 264, 0x790, 16) == 1 &&
                   cx5::get_bits(in + 256, 264, 0x785, 3) == 0 && !in[512] && !in[513]);
            if (sim.refuse_address_list) {
                last.completed = 1;
                last.firmware_status = 3;
                return false;
            }
            sim.address_lists.push_back({});
            memcpy(sim.address_lists.back().data(), in + 514, 6);
            break;
        }
        if (cx5::read_be32(in + 12) == 0xc00) {
            // Local loopback off, multicast and unicast.
            assert(in_bytes == 512 && in[259] == 0x06);
            if (sim.refuse_local_loopback) {
                last.completed = 1;
                last.firmware_status = 3;
                return false;
            }
            ++sim.local_loopback_writes;
            break;
        }
        assert(cx5::read_be32(in + 12) == 64 && in_bytes == 512);
        if (sim.reject_jumbo_vport_once && cx5::get_bits(in + 256, 256, 0x130, 16) == 9022) {
            sim.reject_jumbo_vport_once = false;
            last.firmware_status = 1;
            return false;
        }
        sim.vport_frame = uint16_t(cx5::get_bits(in + 256, 256, 0x130, 16));
        break;
    case 0x761:
        assert(in[11] == 1 && (in[43] == 2 || in[43] == 0));
        sim.roce_address_writes.push_back({uint16_t((in[8] << 8) | in[9]), in[43] == 2, in[42], {}, {}});
        memcpy(sim.roce_address_writes.back().address, in + 16, 16);
        memcpy(sim.roce_address_writes.back().mac, in + 34, 6);
        break;
    case 0x805:
        if (cx5::read_be32(in + 8) == 0x9051) {
            // Query only, PCIe index 0, group 0, no clear.
            assert(in_bytes == 272 && out_bytes == 272 && cx5::read_be32(in + 4) == 1);
            for (size_t i = 16; i < 24; ++i)
                assert(in[i] == 0);
            ++sim.mpcnt_queries;
            if (!sim.mpcnt_supported) {
                last.completed = 1;
                last.firmware_status = 2;
                return false;
            }
            for (unsigned i = 0; i < 16; ++i)
                cx5::write_be32(out + 24 + 4 * i, sim.mpcnt[i]);
            break;
        }
        if (cx5::read_be32(in + 8) == 0x5007 && cx5::read_be32(in + 4) == 0) {
            // A write: local port one, the two global bits and nothing else.
            assert(in_bytes == 48 && in[17] == 1 && !(in[24] & 0x7f) && !(in[28] & 0x7f) && !in[25] && !in[29]);
            if (sim.refuse_pause_set) {
                last.completed = 1;
                last.firmware_status = 3;
                return false;
            }
            sim.pause_tx = in[24] >> 7;
            sim.pause_rx = in[28] >> 7;
            ++sim.pause_sets;
            break;
        }
        if (cx5::read_be32(in + 8) == 0x5002 && in_bytes == 80 && sim.module_reads_enabled) {
            // PMLP read: the port's lanes go to module sim.module_number.
            assert(out_bytes == 80 && cx5::read_be32(in + 4) == 1 && in[17] == 1);
            out[16 + 3] = 4;
            out[16 + 7] = sim.module_number;
            break;
        }
        if (cx5::read_be32(in + 8) == 0x9014) {
            // MCIA read: the module PMLP named, a bus address, a page, an offset and a length within the page.
            assert(in_bytes == 80 && out_bytes == 80 && cx5::read_be32(in + 4) == 1 && in[17] == sim.module_number &&
                   (in[20] == 0x50 || in[20] == 0x51));
            const unsigned offset = (unsigned(in[22]) << 8) | in[23], length = (unsigned(in[26]) << 8) | in[27];
            assert(length && length <= 48 && offset + length <= 256);
            ++sim.module_reads;
            if (sim.module_absent) {
                out[19] = 1;
                break;
            }
            for (unsigned i = 0; i < length; ++i)
                out[32 + i] = uint8_t(in[21] * 16 + offset + i);
            break;
        }
        if (cx5::read_be32(in + 8) == 0x5008) {
            // Query only, local port one, a known group, no clear.
            assert(in_bytes == 272 && out_bytes == 272 && cx5::read_be32(in + 4) == 1 && in[17] == 1 && in[20] == 0);
            if (sim.refuse_port_counters) {
                last.completed = 1;
                last.firmware_status = 2;
                return false;
            }
            if (in[19] > 1) {
                // Any other group: its number and priority, then a ramp.
                assert(in[19] == 2 || in[19] == 3 || in[19] == 5 || in[19] == 0x10 || in[19] == 0x11 ||
                       in[19] == 0x12 || in[19] == 0x16);
                assert(in[23] < 8 && (!in[23] || in[19] == 0x10 || in[19] == 0x11));
                out[24] = in[19];
                out[25] = in[23];
                for (unsigned i = 2; i < 248; ++i)
                    out[24 + i] = uint8_t(i);
                ++sim.port_group_reads;
                break;
            }
            if (in[19] == 1) {
                for (unsigned i = 0; i < 13; ++i)
                    cx5::write_be64(out + 24 + 8 * i, 0x200000000ull * (i + 1) + i);
                break;
            }
            for (unsigned i = 0; i < 19; ++i)
                cx5::write_be64(out + 24 + 8 * i, 0x100000000ull * (i + 1) + i);
            break;
        }
        if (const auto id = cx5::read_be32(in + 8); id == 0x5004 || id == 0x5007) {
            auto &reg = id == 0x5004 ? sim.ptys : sim.pfcc;
            ++reg.calls;
            reg.request = sim.command;
            reg.out_bytes = out_bytes;
            reg.locks = test_held_locks;
            if (reg.fault) {
                quarantined = true;
                last.transport_error = 1;
                return false;
            }
            if (reg.refuse) {
                last.completed = 1;
                last.firmware_status = 1;
                return false;
            }
            if (out_bytes - 16 > reg.reply.size()) return false;
            memcpy(out + 16, reg.reply.data(), out_bytes - 16);
            break;
        }
        assert(in_bytes == 32 && out_bytes == 32 && in[17] == 1);
        if (cx5::read_be32(in + 8) == 0x5006) {
            if (sim.port_gate) {
                sim.blocked_command_lock = test_held_locks.back();
                sim.port_arrived.set_value();
                sim.port_continue.get_future().wait();
            }
            out[19] = sim.paos_state;
            break;
        }
        assert(cx5::read_be32(in + 8) == 0x5003);
        if (cx5::read_be32(in + 4) == 0) {
            const auto requested = uint16_t(cx5::get_bits(in + 16, 16, 0x40, 16));
            assert(requested <= sim.max_frame);
            if (sim.ignore_jumbo_port_once && requested == 9022)
                sim.ignore_jumbo_port_once = false;
            else
                sim.admin_frame = sim.oper_frame = requested;
        } else
            assert(cx5::read_be32(in + 4) == 1);
        cx5::set_bits(out + 16, 16, 0x20, 16, sim.max_frame);
        cx5::set_bits(out + 16, 16, 0x40, 16, sim.admin_frame);
        cx5::set_bits(out + 16, 16, 0x60, 16, sim.oper_frame);
        break;
    case 0x750: out[15] = sim.vport; break;
    default: assert(false);
    }
    last.completed = 1;
    return true;
}
} // namespace cx5_native

// The fake card's side of a key update: reads the request the driver just
// rang for, checks it is the one Linux would write, applies it to the key
// and puts the answer in the queue pair's completion queue.
namespace cx5_native {
void test_umr_rung(uint32_t qpn) {
    assert(qpn == sim.umr_qp && sim.umr_cq);
    const uint8_t *queue = sim.maps.at(sim.qp_dma.at(qpn));
    const uint32_t index = cx5::read_be32(queue + 4096 + 4) - 3; // the send counter, less this request
    uint8_t wqe[192];
    for (unsigned i = 0; i < 3; ++i)
        memcpy(wqe + i * 64, queue + uint64_t((index + i) & 15) * 64, 64);
    assert(cx5::read_be32(wqe) == (((index & 0xffffu) << 8) | 0x25u) && cx5::read_be32(wqe + 4) == ((qpn << 8) | 9u) &&
           wqe[11] == 0x28);
    const uint32_t key = cx5::read_be32(wqe + 12);
    const bool enable = (wqe[16] & 0x60) == 0x20;
    assert((wqe[16] & 0x10) && ((wqe[16] & 0x60) == 0x20 || (wqe[16] & 0x60) == 0x40));
    const uint32_t bytes = cx5::read_be32(wqe + 128);
    const uint64_t first = ((uint64_t(cx5::read_be32(wqe + 32)) << 16) | (uint64_t(wqe[22]) << 8) | wqe[23]) * 2;
    assert(bytes && !(bytes & 63) && ((uint32_t(wqe[20]) << 8) | wqe[21]) == bytes / 16);
    ++sim.umr_done;
    uint8_t kind = 0, syndrome = 0;
    auto found = sim.paged_keys.find(key >> 8);
    if (sim.umr_fail_at == sim.umr_done || found == sim.paged_keys.end() || found->second.free != enable ||
        first + bytes / 8 > found->second.entries.size()) {
        kind = 13;
        syndrome = 0x04;
    } else {
        const uint8_t *table = sim.maps.at(cx5::read_be64(wqe + 136));
        for (uint32_t i = 0; i < bytes / 8; ++i)
            found->second.entries[first + i] = cx5::read_be64(table + uint64_t(i) * 8);
        if (enable) {
            assert(cx5::read_be64(wqe + 24) & (uint64_t(1) << 29));
            found->second.free = false;
            found->second.pd = uint32_t(cx5::get_bits(wqe + 64, 64, 0x68, 24));
            found->second.rights = uint32_t(cx5::get_bits(wqe + 64, 64, 0x11, 5));
            found->second.address = cx5::get_bits(wqe + 64, 64, 0x80, 64);
            found->second.length = cx5::get_bits(wqe + 64, 64, 0xc0, 64);
        } else
            assert(!cx5::read_be64(wqe + 24));
    }
    const unsigned log = sim.cq_log_of.at(sim.umr_cq);
    uint8_t *entry = sim.maps.at(sim.cq_dma.at(sim.umr_cq)) + uint64_t((sim.umr_done - 1) & ((1u << log) - 1)) * 64;
    memset(entry, 0, 64);
    entry[55] = syndrome;
    entry[60] = uint8_t(index >> 8);
    entry[61] = uint8_t(index);
    entry[63] = uint8_t((kind << 4) | (((sim.umr_done - 1) >> log) & 1));
}
} // namespace cx5_native
