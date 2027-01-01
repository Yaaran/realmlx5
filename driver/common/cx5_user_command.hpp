// SPDX-License-Identifier: Apache-2.0
#pragma once
// Firmware commands a process may issue for itself (the DevX model).
//
// A process that drives its own Ethernet queues builds firmware commands and
// hands them to the kernel. The kernel does three things and no more: it
// lets through only the opcodes listed here, it writes the process's own
// user-context id into every command so firmware confines the command to
// that process's objects, and it remembers what was created so it can
// destroy it when the process goes away. A process never issues a destroy
// itself; it names the object and the kernel sends the destroy it recorded.
//
// The list is what DPDK 26.11's mlx5 driver sends for queues, RSS, counters
// and queries. Flow tables and register access are not here: they reach
// state shared with the rest of the port and get their own checked calls.
#include <stddef.h>
#include <stdint.h>
#include "cx5_protocol.hpp"

namespace cx5 {

enum class UserCommandKind : uint8_t { refused, query, modify, create };
struct UserCommandRule {
    UserCommandKind kind = UserCommandKind::refused;
    uint16_t destroy = 0;  // for a create: the opcode that undoes it
    bool steering = false; // only for an identity with the device-resources capability
};
// What the kernel must remember about one created object.
struct UserObject {
    uint16_t destroy = 0; // 0: slot is free
    uint16_t type = 0;    // general objects only
    uint32_t id = 0;
    uint32_t order = 0; // creation order, for teardown
    // A flow table: its type in the top byte. A flow group or entry: the
    // type and the table it is in. Steering memory: where it is (kernel_hca).
    uint32_t aux = 0;
    // A flow counter: how many counters the object is (1, or a block).
    bool held = false;   // mapped into the process: goes only when the process does
    bool kernel = false; // made under the kernel's identity, and undone under it
};
// Flow tables, their groups and entries are named by more than a number, so
// their undoing is longer than the 16 bytes every other object takes.
constexpr uint16_t flow_table_create_opcode = 0x930, flow_table_destroy_opcode = 0x931;
constexpr uint16_t flow_group_create_opcode = 0x933, flow_group_destroy_opcode = 0x934;
constexpr uint16_t flow_entry_set_opcode = 0x936, flow_entry_delete_opcode = 0x938;
constexpr size_t user_destroy_bytes = 64;
// Steering memory is a general object of this type. A process never makes
// one itself: where it lies is the kernel's to choose (Hca::user_icm_alloc).
constexpr uint16_t steering_memory_object_type = 0x0008;
constexpr uint16_t flow_counter_create_opcode = 0x939, flow_counter_destroy_opcode = 0x93a,
                   flow_counter_query_opcode = 0x93b;
constexpr uint16_t lag_query_opcode = 0x842;
constexpr uint16_t user_doorbell_destroy_opcode = 0x803; // what a doorbell page (ALLOC_UAR) is undone by

constexpr uint16_t user_context_create_opcode = 0xa04, user_context_destroy_opcode = 0xa06;
constexpr uint16_t general_object_create_opcode = 0xa00, general_object_destroy_opcode = 0xa03;
// Raw Ethernet sends are the only privilege a user context is given.
constexpr uint32_t user_context_cap_raw_tx = 1;
// "Internal device resources": with it firmware shows the context the
// capabilities it hides from an ordinary one and lets it own steering
// tables and their memory. Linux gives it to a process with CAP_NET_ADMIN.
constexpr uint32_t user_context_cap_device_resources = 2;
// A process's memory as firmware knows it: a list of device addresses the
// kernel pinned and mapped. Queues are then created "on" it by id and
// offset, so a process never hands firmware an address of its own choosing.
constexpr uint16_t user_memory_create_opcode = 0xa08, user_memory_destroy_opcode = 0xa0a;
constexpr size_t user_memory_header_bytes = 48;
// Builds CREATE_UMEM; returns its size, or 0 if it does not fit `room`.
// Pages are whole device pages of 1 << log_page bytes; the memory starts
// `page_offset` bytes into the first.
inline size_t user_memory_command(uint8_t *wire, size_t room, uint16_t uid, const uint64_t *pages, size_t count,
                                  unsigned log_page, uint32_t page_offset, bool writable) {
    if (!wire || !uid || !pages || !count || log_page < 12 || log_page > 43 ||
        count > (room - (room < user_memory_header_bytes ? room : user_memory_header_bytes)) / 8 ||
        room < user_memory_header_bytes || uint64_t(page_offset) >> log_page)
        return 0;
    for (size_t i = 0; i < user_memory_header_bytes; ++i)
        wire[i] = 0;
    wire[0] = uint8_t(user_memory_create_opcode >> 8);
    wire[1] = uint8_t(user_memory_create_opcode);
    wire[2] = uint8_t(uid >> 8);
    wire[3] = uint8_t(uid);
    wire[35] = uint8_t(log_page - 12);
    write_be32(wire + 36, page_offset);
    write_be32(wire + 40, uint32_t(uint64_t(count) >> 32));
    write_be32(wire + 44, uint32_t(count));
    for (size_t i = 0; i < count; ++i) {
        const uint64_t entry = pages[i] | (writable ? 3u : 1u); // readable, and writable if asked
        write_be32(wire + 48 + i * 8, uint32_t(entry >> 32));
        write_be32(wire + 52 + i * 8, uint32_t(entry));
    }
    return user_memory_header_bytes + count * 8;
}

inline UserCommandRule user_command_rule(uint16_t opcode) {
    using K = UserCommandKind;
    switch (opcode) {
    // Objects: {create, destroy}.
    case 0x200: return {K::create, 0x202}; // memory key
    case 0x400: return {K::create, 0x401}; // completion queue
    case 0x500: return {K::create, 0x501}; // queue pair
    case 0x710: return {K::create, 0x711}; // DC target (drained before it is destroyed: kernel_hca)
    case 0x771: return {K::create, 0x772}; // queue counter
    case 0x800: return {K::create, 0x801}; // protection domain
    case 0x802: return {K::create, 0x803}; // UAR page (mapped through the driver)
    case 0x816: return {K::create, 0x817}; // transport domain
    case 0x900: return {K::create, 0x902}; // TIR
    case 0x904: return {K::create, 0x906}; // send queue
    case 0x908: return {K::create, 0x90a}; // receive queue
    case 0x90c: return {K::create, 0x90e}; // receive memory pool
    case 0x912: return {K::create, 0x914}; // TIS
    case 0x916: return {K::create, 0x918}; // RQ table
    case flow_counter_create_opcode: return {K::create, flow_counter_destroy_opcode};
    case general_object_create_opcode: return {K::create, general_object_destroy_opcode};
    // What the software steering engine of rdma-core asks of firmware
    // beside the above: tables it owns the contents of, the few entries it
    // has firmware keep, header rewriting and encapsulation contexts.
    case flow_table_create_opcode: return {K::create, flow_table_destroy_opcode, true};
    case flow_group_create_opcode: return {K::create, flow_group_destroy_opcode, true};
    case flow_entry_set_opcode: return {K::create, flow_entry_delete_opcode, true}; // a change of one is no new object
    case 0x93d: return {K::create, 0x93e, true};                                    // packet reformat context
    case 0x940: return {K::create, 0x941, true};                                    // modify header context
    case 0xb00: return {K::modify, 0, true};                                        // sync steering
    case 0x932:
    case 0x760:
        return {K::query, 0, true}; // flow table, RoCE address
    // Changes to an object the process owns (user_command_names_object: the
    // kernel checks the owner; this card's firmware does not).
    case 0x403: // completion queue moderation
    case 0x502:
    case 0x503:
    case 0x504:
    case 0x505:
    case 0x506:
    case 0x507:
    case 0x50a:
    case 0x50c:
    case 0x50e: // queue pair states
    case 0x901:
    case 0x905:
    case 0x909:
    case 0x90d:
    case 0x917:
    case 0xa01: return {K::modify, 0};
    // Reads.
    case 0x100: // capabilities
    case 0x402:
    case 0x50b:
    case 0x752: // e-switch vport context: DPDK reads it at start for the vport metadata register
    case 0x754:
    case 0x773:
    case 0x907:
    case 0x90b:
    case 0x90f:
    case 0x915:
    case flow_counter_query_opcode:
    case lag_query_opcode: // link aggregation as it is now
    case 0xa02: return {K::query, 0};
    default: return {};
    }
}

// A queue counter cannot belong to a process: this firmware refuses one made
// under a process's identity (status 2), and refuses a process's receive
// queue that names one made under the kernel's (status 9). It is made and
// freed under the shared identity, which every owner's objects may name, and
// read under the kernel's, as Linux does all three. The driver itself checks
// that a counter read or freed is one the channel made.
// The state of link aggregation is the card's and nobody's object; firmware
// hides the capability from a process's identity, so it is read under the
// kernel's as well.
inline bool user_command_unowned(uint16_t opcode) {
    return opcode == 0x771 || opcode == 0x772 || opcode == 0x773 || opcode == lag_query_opcode;
}
constexpr uint16_t user_shared_identity = 0xffff;
inline uint16_t user_command_unowned_identity(uint16_t opcode) {
    return opcode == 0x773 || opcode == lag_query_opcode ? 0 : user_shared_identity;
}
// The counter a queue counter query names (query_q_counter_in.counter_set_id).
constexpr size_t user_queue_counter_query_bytes = 32;
inline uint32_t user_queue_counter_queried(const uint8_t *in) {
    return in[31];
}

// A flow counter is one counter, or a block of them made at once that a
// rule names by the first and an offset (alloc_flow_counter_in: the last
// byte is flow_counter_bulk, one bit set, for 128 times its value). Returns
// how many the command makes, or 0 for a command the kernel could not tell
// that of: more than one bit, or the other way of giving a size
// (flow_counter_bulk_log_size), which this firmware may not know and would
// then answer with a single counter.
inline uint32_t user_flow_counters(const uint8_t *in, size_t in_bytes) {
    if (in_bytes < 16 || (in[14] & 0x1f)) return 0;
    const uint32_t bulk = in[15];
    if (bulk & (bulk - 1)) return 0;
    return bulk ? bulk * 128 : 1;
}
// What a flow counter query names (query_flow_counter_in): the first
// counter, how many (0 is one), and for a query that has firmware write the
// result into memory the key of that memory.
constexpr size_t user_flow_counter_query_bytes = 32;
struct UserFlowCounterQuery {
    uint32_t first = 0, count = 0, key = 0;
    bool to_memory = false;
};
inline bool user_flow_counter_query(const uint8_t *in, size_t in_bytes, UserFlowCounterQuery &query) {
    query = {};
    if (in_bytes < user_flow_counter_query_bytes) return false;
    query.to_memory = (in[24] & 0x40) != 0;
    query.count = read_be32(in + 24) & 0x3fffffff;
    query.first = read_be32(in + 28);
    query.key = read_be32(in + 12);
    // Without the request to write there, no key and no address.
    if (!query.to_memory)
        for (unsigned i = 12; i < 24; ++i)
            if (in[i]) return false;
    return true;
}

// Checks a command as a process handed it over and writes the owner into it.
// Every command starts with a 16-byte header: opcode, owner, modifier.
inline bool user_command_prepare(uint8_t *in, size_t in_bytes, size_t out_bytes, uint16_t uid, UserCommandRule &rule,
                                 bool steering = false) {
    rule = {};
    if (!in || !uid || in_bytes < 16 || in_bytes > max_command_bytes || (in_bytes & 3) || out_bytes < 16 ||
        out_bytes > max_command_bytes || (out_bytes & 3))
        return false;
    rule = user_command_rule(uint16_t((uint32_t(in[0]) << 8) | in[1]));
    if (rule.kind == UserCommandKind::refused || (rule.steering && !steering)) {
        rule = {};
        return false;
    }
    if (const uint16_t op = uint16_t((uint32_t(in[0]) << 8) | in[1]); op == flow_table_create_opcode ||
                                                                      op == flow_group_create_opcode ||
                                                                      op == flow_entry_set_opcode || op == 0x932) {
        // This function's own receive or transmit tables and no other's:
        // no other port, no switch, no other owner (create_flow_table_in
        // and the rest share these fields).
        if (in_bytes < (op == flow_table_create_opcode ? 80u : 64u) || (in[8] & 0xc0) || in[10] || in[11] ||
            in[16] > 1 || in[18] || in[19]) {
            rule = {};
            return false;
        }
        // Never a table at the top (flow_table_context.level 0): it could
        // become the first table every frame of the port meets, received or
        // sent. A process's tables are reached from the kernel's first
        // tables, by the entries it asks the kernel for.
        if (op == flow_table_create_opcode && !in[25]) {
            rule = {};
            return false;
        }
        // An entry that exists is changed, not made.
        if (op == flow_entry_set_opcode && (in[6] || in[7])) rule.kind = UserCommandKind::modify;
    }
    if (in[0] == 0x09 && in[1] == 0x40 && in[12] > 1) {
        rule = {};
        return false;
    } // a rewrite for another kind of table
    if (in[0] == 0x0a && in[1] == 0x00 && in[6] == uint8_t(steering_memory_object_type >> 8) &&
        in[7] == uint8_t(steering_memory_object_type)) {
        rule = {};
        return false;
    }
    // Nothing is sent on to another function of the card. Bytes 4 and 5
    // are empty in every command listed here, and are where a card with
    // tunnelled commands reads the function a command is for
    // (general_obj_in_cmd_hdr.vhca_tunnel_id; Linux passes such a command
    // without looking further, devx_is_general_cmd).
    if (in[4] || in[5]) {
        rule = {};
        return false;
    }
    // Nor is an alias made of another function's object
    // (general_obj_create_param.alias_object): the rest of that byte is how
    // many objects one number stands for (log_obj_range), which is the
    // process's to say.
    if (in[0] == 0x0a && in[1] == 0x00 && (in[12] & 0x80)) {
        rule = {};
        return false;
    }
    if (in[0] == 0x09 && in[1] == 0x39 && !user_flow_counters(in, in_bytes)) {
        rule = {};
        return false;
    }
    if (in[0] == 0x09 && in[1] == 0x3b) {
        UserFlowCounterQuery query;
        if (!user_flow_counter_query(in, in_bytes, query)) {
            rule = {};
            return false;
        }
    }
    // Nothing to ask but the question itself.
    if (in[0] == 0x08 && in[1] == 0x42 && in_bytes != 16) {
        rule = {};
        return false;
    }
    // A capability query may not name another function.
    if (in[0] == 0x01 && in[1] == 0x00 && (in[8] & 0x80)) {
        rule = {};
        return false;
    }
    in[2] = uint8_t(uid >> 8);
    in[3] = uint8_t(uid);
    if (const uint16_t unowned = uint16_t((uint32_t(in[0]) << 8) | in[1]); user_command_unowned(unowned)) {
        const uint16_t as = user_command_unowned_identity(unowned);
        in[2] = uint8_t(as >> 8);
        in[3] = uint8_t(as);
        if (in[0] == 0x07 && in[1] == 0x73 && in_bytes < user_queue_counter_query_bytes) {
            rule = {};
            return false;
        }
    }
    // Whatever holds a buffer or a doorbell record stands on memory the
    // kernel registered (user_memory_command), never on addresses the
    // process chose: the "this names registered memory" bits are set here,
    // as Linux sets them, so firmware reads those fields as memory ids and
    // offsets and ignores any address list. Layouts: mlx5_ifc create_cq_in,
    // create_qp_in/qpc, create_rq_in/create_sq_in/create_rmp_in (context at
    // byte 32, its work queue 48 further, the two bits 36 into that) and
    // create_mkey_in.
    const uint16_t opcode = uint16_t((uint32_t(in[0]) << 8) | in[1]);
    const bool on_memory = opcode == 0x200 || opcode == 0x400 || opcode == 0x403 || opcode == 0x500 ||
                           opcode == 0x904 || opcode == 0x908 || opcode == 0x90c;
    if (on_memory && in_bytes < 272) {
        rule = {};
        return false;
    }
    switch (opcode) {
    case 0x200:
        // No key over raw device addresses (access mode 0): it would reach
        // everything mapped for the device.
        if (!(in[16] & 0x1c) && !(in[18] & 3)) {
            rule = {};
            return false;
        }
        // An indirect key (access mode 2, KLMs, or 3, KSM: mlx5_ifc's
        // MLX5_MKC_ACCESS_MODE_*) is a list of other keys and has no pages
        // of its own, from a memory id or anywhere: firmware refuses one
        // marked as described by memory. Which keys it may name is firmware's
        // rule for the identity, as for every other object a command names.
        if (!(in[16] & 0x1c) && (in[18] & 2)) {
            in[12] &= uint8_t(~0x40);
            break;
        }
        in[12] |= 0x40;
        break;
    case 0x403:
        // Moderation only; a resize would bring a new buffer.
        if (in[6] || in[7]) {
            rule = {};
            return false;
        }
        in[92] |= 0x80;
        break;
    case 0x400:
        in[16] |= 0x02;
        in[92] |= 0x80;
        break;
    case 0x500:
        in[232] |= 0x10;
        in[268] |= 0x80;
        break;
    case 0x908:
        // A receive queue fed from a receive memory pool has no buffer or
        // record of its own: it gets none, so there is no address to read.
        if ((in[32] & 0x0f) == 1) {
            for (size_t i = 80; i < 272; ++i)
                in[i] = 0;
            break;
        }
        [[fallthrough]];
    case 0x904:
        // A hairpin queue (rqc.hairpin, sqc.hairpin) is one end of a pair
        // firmware moves frames through without the host: its buffer is
        // firmware's own (buffer type 0 and no other), so it has no record
        // and no pages, and nothing in the command is read as an address.
        if (in[33] & 0x02) {
            if (in[34] & 0x07) {
                rule = {};
                return false;
            }
            for (size_t i = 96; i < 104; ++i)
                in[i] = 0; // the record's address
            in[116] &= uint8_t(~0xc0);
            for (size_t i = 272; i < in_bytes; ++i)
                in[i] = 0; // the page list
            break;
        }
        in[116] |= 0xc0;
        break;
    case 0x90c: in[116] |= 0xc0; break;
    default: break;
    }
    return true;
}
// After a successful create: the object as the reply names it.
inline UserObject user_object_created(const UserCommandRule &rule, const uint8_t *in, const uint8_t *out) {
    UserObject object;
    object.destroy = rule.destroy;
    object.id = read_be32(out + 8);
    if (rule.destroy == general_object_destroy_opcode) object.type = uint16_t((uint32_t(in[6]) << 8) | in[7]);
    // create_flow_table_out and create_flow_group_out: the number in the
    // low 24 bits (a table's reply has address bits above it).
    const uint32_t table_type = uint32_t(in[16]) << 24,
                   table = (uint32_t(in[21]) << 16) | (uint32_t(in[22]) << 8) | in[23];
    // create_tir_out: for an identity with the device-resources capability
    // firmware puts address bits above the number there too. Kept, the
    // number would name no TIR: no rule could go to it and it could not be
    // destroyed.
    if (rule.destroy == 0x902) object.id &= 0xffffff;
    if (rule.destroy == flow_counter_destroy_opcode) object.aux = user_flow_counters(in, 16);
    if (rule.destroy == flow_table_destroy_opcode) {
        object.id &= 0xffffff;
        object.aux = table_type;
    }
    if (rule.destroy == flow_group_destroy_opcode) {
        object.id &= 0xffffff;
        object.aux = table_type | table;
    }
    if (rule.destroy == flow_entry_delete_opcode) {
        object.id = read_be32(in + 32);
        object.aux = table_type | table;
    }
    return object;
}
// The table a group, entry or table query names (0 for anything else), with
// its type in the top byte as UserObject::aux of the table holds it.
inline bool user_command_names_table(const uint8_t *in, uint32_t &type, uint32_t &table) {
    const uint16_t op = uint16_t((uint32_t(in[0]) << 8) | in[1]);
    if (op != flow_group_create_opcode && op != flow_entry_set_opcode && op != 0x932) return false;
    type = uint32_t(in[16]) << 24;
    table = (uint32_t(in[21]) << 16) | (uint32_t(in[22]) << 8) | in[23];
    return true;
}
// The object a change or a read names, by the command that destroys its kind
// (as UserObject::destroy holds it), or false for a command that names none.
// The card does not confine these to the identity that made the object: on
// the lab card (firmware 16.28.2006) one identity read and changed another's
// completion queue and moved a queue pair made through verbs to error. So
// the kernel checks the owner itself, as Linux does for a DevX modify or
// query (devx_is_valid_obj_id). Layouts: Linux's mlx5_ifc.h, the number in
// the low 24 bits of bytes 8 to 11; a general object's type in bytes 6 and 7
// and its whole number in bytes 8 to 11.
inline bool user_command_names_object(const uint8_t *in, uint16_t &destroy, uint32_t &id, uint16_t &type) {
    const uint16_t op = uint16_t((uint32_t(in[0]) << 8) | in[1]);
    type = 0;
    id = read_be32(in + 8) & 0xffffff;
    switch (op) {
    case 0x402:
    case 0x403: destroy = 0x401; return true; // completion queue
    case 0x502:
    case 0x503:
    case 0x504:
    case 0x505:
    case 0x506:
    case 0x507:
    case 0x50a:
    case 0x50b:
    case 0x50c:
    case 0x50e: destroy = 0x501; return true; // queue pair
    case 0x901: destroy = 0x902; return true; // TIR
    case 0x905:
    case 0x907: destroy = 0x906; return true; // send queue
    case 0x909:
    case 0x90b: destroy = 0x90a; return true; // receive queue
    case 0x90d:
    case 0x90f: destroy = 0x90e; return true; // receive memory pool
    case 0x915: destroy = 0x914; return true; // TIS
    case 0x917: destroy = 0x918; return true; // RQ table
    case 0xa01:
    case 0xa02:
        destroy = general_object_destroy_opcode;
        type = uint16_t((uint32_t(in[6]) << 8) | in[7]);
        id = read_be32(in + 8);
        return true;
    default: return false;
    }
}
// Whether `object` is the one such a command names.
inline bool user_object_named(const UserObject &object, uint16_t destroy, uint32_t id, uint16_t type) {
    if (!object.destroy || object.destroy != destroy) return false;
    if (destroy == general_object_destroy_opcode) return object.type == type && object.id == id;
    return (object.id & 0xffffff) == id;
}
// The command that destroys it, on behalf of its owner, into
// user_destroy_bytes of room; returns its size: 16 bytes, or 64 for a flow
// table, group or entry (destroy_flow_table_in, destroy_flow_group_in,
// delete_fte_in).
inline size_t user_object_destroy_command(const UserObject &object, uint16_t uid, uint8_t *in) {
    for (unsigned i = 0; i < user_destroy_bytes; ++i)
        in[i] = 0;
    in[0] = uint8_t(object.destroy >> 8);
    in[1] = uint8_t(object.destroy);
    if (user_command_unowned(object.destroy)) uid = user_command_unowned_identity(object.destroy);
    if (object.kernel) uid = 0;
    in[2] = uint8_t(uid >> 8);
    in[3] = uint8_t(uid);
    if (object.destroy == flow_table_destroy_opcode || object.destroy == flow_group_destroy_opcode ||
        object.destroy == flow_entry_delete_opcode) {
        in[16] = uint8_t(object.aux >> 24);
        const uint32_t table = object.destroy == flow_table_destroy_opcode ? object.id : object.aux & 0xffffff;
        in[21] = uint8_t(table >> 16);
        in[22] = uint8_t(table >> 8);
        in[23] = uint8_t(table);
        if (object.destroy == flow_group_destroy_opcode) write_be32(in + 24, object.id);
        if (object.destroy == flow_entry_delete_opcode) write_be32(in + 32, object.id);
        return user_destroy_bytes;
    }
    in[6] = uint8_t(object.type >> 8);
    in[7] = uint8_t(object.type);
    write_be32(in + 8, object.id);
    return 16;
}

} // namespace cx5
