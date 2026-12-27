// The userspace WQE/receive encoders must produce exactly the bytes the kernel
// encoder produces, and the doorbell helpers must publish in the right places.
#include "cx5_verbs.hpp"
#include "cx5_user_post.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

// The smallest queue layout: the original single work-queue page.
static constexpr realmlx5_queue_layout L5 = {5, 5, 31, 31, 512, 4096, 8192, 16384, 4};

int main() {
    static uint8_t page[REALMLX5_QUEUE_PAGE_BYTES], uar[16384];
    unsigned checks = 0;
    const uint32_t producers[] = {0, 1, 31, 32, 63, 65535, 65536, 0x12345};
    const uint8_t opcodes[] = {REALMLX5_WQE_WRITE, REALMLX5_WQE_READ, REALMLX5_WQE_SEND};
    for (uint32_t producer : producers)
        for (uint8_t opcode : opcodes) {
            uint8_t expected[64];
            assert(cx5::encode_wqe(expected, 64, 0x123456, uint16_t(producer), opcode, 0x100000000ull, 7, 4096,
                                   0x200000000ull, 9));
            const uint64_t doorbell = realmlx5_encode_send_wqe(&L5, page, 0x123456, producer, opcode, 0x100000000ull, 7,
                                                               4096, 0x200000000ull, 9);
            assert(doorbell && !memcmp(page + L5.sq_offset + (producer & 31u) * 64, expected, 64) &&
                   !memcmp(&doorbell, expected, 8));
            ++checks;
        }
    // Full requests are byte-identical too: immediate, flags, lists, inline.
    {
        cx5::SendRequest k;
        struct realmlx5_send_request u;
        memset(&u, 0, sizeof(u));
        k.opcode = cx5::wqe_write_imm;
        k.flags = cx5::send_flag_fence;
        k.immediate = 0x44332211;
        k.remote = 0x300000000ull;
        k.rkey = 5;
        k.sge[0] = {0x100000000ull, 7, 4000};
        k.sge[1] = {0x100001000ull, 8, 96};
        k.sge_count = 2;
        u.opcode = REALMLX5_WQE_WRITE_IMM;
        u.flags = REALMLX5_SEND_FENCE;
        u.immediate = 0x44332211;
        u.remote = 0x300000000ull;
        u.rkey = 5;
        u.sge[0].address = 0x100000000ull;
        u.sge[0].lkey = 7;
        u.sge[0].length = 4000;
        u.sge[1].address = 0x100001000ull;
        u.sge[1].lkey = 8;
        u.sge[1].length = 96;
        u.sge_count = 2;
        uint8_t expected[64];
        assert(cx5::encode_send_request(expected, 64, 0x123456, 40, k));
        const uint64_t doorbell = realmlx5_encode_send_request(&L5, page, 0x123456, 40, &u);
        assert(doorbell && !memcmp(page + L5.sq_offset + (40 & 31u) * 64, expected, 64) &&
               !memcmp(&doorbell, expected, 8));
        assert(realmlx5_request_bytes(&u) == 4096 && cx5::request_bytes(k) == 4096);
        const uint8_t payload[28] = "twenty-eight inline bytes..";
        k = {};
        k.opcode = cx5::wqe_send;
        k.flags = cx5::send_flag_solicited;
        k.inline_data = payload;
        k.inline_bytes = 28;
        memset(&u, 0, sizeof(u));
        u.opcode = REALMLX5_WQE_SEND;
        u.flags = REALMLX5_SEND_SOLICITED;
        u.inline_data = payload;
        u.inline_bytes = 28;
        assert(cx5::encode_send_request(expected, 64, 0x123456, 41, k));
        assert(realmlx5_encode_send_request(&L5, page, 0x123456, 41, &u) &&
               !memcmp(page + L5.sq_offset + (41 & 31u) * 64, expected, 64));
        u.inline_bytes = 45;
        assert(!realmlx5_encode_send_request(&L5, page, 0x123456, 41, &u));
        u.opcode = REALMLX5_WQE_READ;
        u.inline_bytes = 8;
        assert(!realmlx5_encode_send_request(&L5, page, 0x123456, 41, &u));
        u.flags = REALMLX5_SEND_INLINE;
        assert(!realmlx5_request_bytes(&u));
        // A request that carries nothing: a control segment alone for a SEND,
        // plus the RDMA segment for a WRITE, whose key is not required.
        const uint8_t empties[] = {REALMLX5_WQE_SEND, REALMLX5_WQE_SEND_IMM, REALMLX5_WQE_WRITE, REALMLX5_WQE_WRITE_IMM,
                                   REALMLX5_WQE_READ};
        for (uint8_t opcode : empties) {
            k = {};
            k.opcode = opcode;
            k.flags = cx5::send_flag_signaled;
            k.immediate = 0x04030201;
            memset(&u, 0, sizeof(u));
            u.opcode = opcode;
            u.flags = REALMLX5_SEND_SIGNALED;
            u.immediate = 0x04030201;
            uint32_t kb = 9, ub = 9;
            assert(cx5::request_check(k, kb) && realmlx5_request_check(&u, &ub) && !kb && !ub);
            assert(cx5::encode_send_request(expected, 64, 0x123456, 42, k));
            assert(realmlx5_encode_send_request(&L5, page, 0x123456, 42, &u) &&
                   !memcmp(page + L5.sq_offset + (42 & 31u) * 64, expected, 64));
            assert((expected[7] & 0x3f) == (realmlx5_rdma_opcode(opcode) ? 2 : 1));
            ++checks;
        }
        ++checks;
    }
    // Rejections mirror the kernel encoder.
    assert(!realmlx5_encode_send_wqe(&L5, page, 0x123456, 0, REALMLX5_WQE_WRITE, 0x1000, 7, 0, 0x2000, 9));
    assert(!realmlx5_encode_send_wqe(&L5, page, 0x123456, 0, REALMLX5_WQE_WRITE, 0x1000, 0, 64, 0x2000, 9));
    assert(!realmlx5_encode_send_wqe(&L5, page, 0x123456, 0, REALMLX5_WQE_READ, 0x1000, 7, 64, 0x2000, 0));
    assert(!realmlx5_encode_send_wqe(&L5, page, 0x123456, 0, 0x42, 0x1000, 7, 64, 0x2000, 9));
    assert(!realmlx5_encode_send_wqe(&L5, page, 0x1000000, 0, REALMLX5_WQE_SEND, 0x1000, 7, 64, 0, 0));
    assert(!realmlx5_encode_send_wqe(&L5, page, 0x123456, 0, REALMLX5_WQE_WRITE, UINT64_MAX, 7, 64, 0x2000, 9));
    assert(!realmlx5_encode_send_wqe(&L5, nullptr, 0x123456, 0, REALMLX5_WQE_WRITE, 0x1000, 7, 64, 0x2000, 9));
    // Receive entries: the kernel writes length, lkey, address big-endian.
    assert(realmlx5_encode_recv_wqe(&L5, page, 33, 0x300000000ull, 4096, 11));
    const uint8_t *entry = page + 0u + (33 & 31u) * 16;
    assert(cx5::read_be32(entry) == 4096 && cx5::read_be32(entry + 4) == 11 &&
           cx5::read_be64(entry + 8) == 0x300000000ull);
    assert(!realmlx5_encode_recv_wqe(&L5, page, 0, 0x1000, 64, 0) &&
           !realmlx5_encode_recv_wqe(&L5, page, 0, UINT64_MAX, 64, 11));
    // A receive with no buffer names no memory, whatever the caller passed.
    assert(realmlx5_encode_recv_wqe(&L5, page, 34, 0x1000, 0, 11));
    entry = page + 0u + (34 & 31u) * 16;
    assert(cx5::read_be32(entry) == 0 && cx5::read_be32(entry + 4) == 0x100 && cx5::read_be64(entry + 8) == 0 &&
           cx5::invalid_lkey == REALMLX5_INVALID_LKEY);
    // Doorbell record and UAR register writes.
    const uint64_t doorbell =
        realmlx5_encode_send_wqe(&L5, page, 0x123456, 5, REALMLX5_WQE_WRITE, 0x1000, 7, 64, 0x2000, 9);
    realmlx5_ring_send(&L5, page, uar, 6, doorbell);
    assert(cx5::read_be32(page + L5.dbr_offset + 4) == 6 && !memcmp(uar + REALMLX5_UAR_DOORBELL, &doorbell, 8));
    for (unsigned i = 0; i < 16384; ++i)
        if (i < REALMLX5_UAR_DOORBELL || i >= REALMLX5_UAR_DOORBELL + 8) assert(!uar[i]);
    realmlx5_publish_recv(&L5, page, 34);
    assert(cx5::read_be32(page + L5.dbr_offset) == 34 && cx5::read_be32(page + L5.dbr_offset + 4) == 6);
    // Write-combined doorbell: same bytes, same places.
    memset(uar, 0, sizeof(uar));
    realmlx5_ring_send_wc(&L5, page, uar, 7, doorbell);
    assert(cx5::read_be32(page + L5.dbr_offset + 4) == 7 && !memcmp(uar + REALMLX5_UAR_DOORBELL, &doorbell, 8));
    for (unsigned i = 0; i < 16384; ++i)
        if (i < REALMLX5_UAR_DOORBELL || i >= REALMLX5_UAR_DOORBELL + 8) assert(!uar[i]);
    // Capability block: beyond the queues and the doorbell record, valid only
    // with the magic, and a bank size only for a write-combined page.
    static_assert(L5.info_offset >= L5.dbr_offset + 8 && L5.info_offset + 32 <= REALMLX5_QUEUE_PAGE_BYTES);
    uint32_t flags = 1, bank = 1;
    assert(!realmlx5_info_read(&L5, page, &flags, &bank));
    realmlx5_info_write(&L5, page, REALMLX5_INFO_KERNEL_BLUEFLAME, 256);
    assert(realmlx5_info_read(&L5, page, &flags, &bank) && flags == REALMLX5_INFO_KERNEL_BLUEFLAME && bank == 0);
    realmlx5_info_write(&L5, page, REALMLX5_INFO_UAR_WRITE_COMBINED | REALMLX5_INFO_KERNEL_BLUEFLAME, 256);
    assert(realmlx5_info_read(&L5, page, &flags, &bank) && flags == 3 && bank == 256);
    assert(cx5::read_be32(page + L5.dbr_offset) == 34 && cx5::read_be32(page + L5.dbr_offset + 4) == 7); // Untouched.
    realmlx5_put_le32(page + L5.info_offset + 8, 192);
    assert(!realmlx5_info_read(&L5, page, &flags, &bank));
    realmlx5_put_le32(page + L5.info_offset + 8, 2048);
    assert(!realmlx5_info_read(&L5, page, &flags, &bank));
    realmlx5_put_le32(page + L5.info_offset + 8, 256);
    realmlx5_put_le32(page + L5.info_offset + 12, 3);
    assert(!realmlx5_info_read(&L5, page, &flags, &bank));
    realmlx5_info_write(&L5, page, 3, 256);
    assert(realmlx5_info_read(&L5, page, &flags, &bank));
    // Layouts: the smallest is the original page; deeper queues move the
    // send queue, the record and the block, and one slot stays free.
    {
        realmlx5_queue_layout l{};
        assert(realmlx5_queue_layout_make(&l, 5, 5) && !memcmp(&l, &L5, sizeof(l)));
        assert(!realmlx5_queue_layout_make(&l, 4, 5) && !realmlx5_queue_layout_make(&l, 5, 16) &&
               realmlx5_queue_layout_make(&l, 5, 15) && realmlx5_queue_layout_make(&l, 13, 5) &&
               !realmlx5_queue_layout_make(&l, 14, 5));
        assert(realmlx5_queue_log(0) == 0 && realmlx5_queue_log(1) == 5 && realmlx5_queue_log(31) == 5 &&
               realmlx5_queue_log(32) == 6);
        // A receive of several pieces: entries of 16 bytes a piece, rounded
        // up to a power of two, the send queue after them; an entry with
        // room left ends at a piece that names no memory.
        {
            realmlx5_queue_layout m{};
            assert(!realmlx5_queue_layout_make_sge(&m, 5, 5, 0) && !realmlx5_queue_layout_make_sge(&m, 5, 5, 17));
            assert(realmlx5_queue_layout_make_sge(&m, 5, 5, 1) && !memcmp(&m, &L5, sizeof(m)));
            assert(realmlx5_queue_layout_make_sge(&m, 5, 5, 2) && m.rq_shift == 5 && m.sq_offset == 1024 &&
                   realmlx5_recv_pieces(&m) == 2);
            assert(realmlx5_queue_layout_make_sge(&m, 5, 5, 16) && m.rq_shift == 8 && m.sq_offset == 8192 &&
                   m.dbr_offset == 12288);
            // More pages than one creation can name.
            assert(!realmlx5_queue_layout_make_sge(&m, 13, 15, 16) && realmlx5_queue_layout_make_sge(&m, 13, 15, 1));
            assert(realmlx5_queue_layout_make_sge(&m, 5, 5, 3) && m.rq_shift == 6 && realmlx5_recv_pieces(&m) == 4);
            static uint8_t page[16384];
            memset(page, 0xee, sizeof(page));
            const realmlx5_send_sge three[3] = {{0x1000, 7, 100}, {0x2000, 8, 0}, {0x3000, 9, 50}};
            assert(realmlx5_encode_recv_pieces(&m, page, 33, three, 3)); // index 33 is entry 1
            const uint8_t *e = page + 64;
            assert(cx5::read_be32(e) == 100 && cx5::read_be32(e + 4) == 7 && cx5::read_be64(e + 8) == 0x1000);
            assert(cx5::read_be32(e + 16) == 50 && cx5::read_be32(e + 20) == 9 &&
                   cx5::read_be64(e + 24) == 0x3000); // the empty piece is left out
            assert(cx5::read_be32(e + 32) == 0 && cx5::read_be32(e + 36) == REALMLX5_INVALID_LKEY && e[48] == 0xee &&
                   page[63] == 0xee);
            const realmlx5_send_sge five[5] = {{1, 1, 1}, {1, 1, 1}, {1, 1, 1}, {1, 1, 1}, {1, 1, 1}};
            assert(!realmlx5_encode_recv_pieces(&m, page, 0, five, 5));
            const realmlx5_send_sge keyless[2] = {{0x1000, 0, 10}, {0x2000, 2, 10}};
            assert(!realmlx5_encode_recv_pieces(&m, page, 0, keyless, 2));
            // One piece in a wider entry is closed the same way.
            assert(realmlx5_encode_recv_wqe(&m, page, 2, 0x5000, 10, 3) && cx5::read_be32(page + 128) == 10 &&
                   cx5::read_be32(page + 128 + 20) == REALMLX5_INVALID_LKEY);
            // The capability block names the entry size; one made for another is refused.
            static uint8_t whole[32768];
            memset(whole, 0, sizeof(whole));
            uint32_t flags = 0, bank = 0;
            realmlx5_info_write(&m, whole, 0, 0);
            assert(realmlx5_info_read(&m, whole, &flags, &bank));
            realmlx5_queue_layout other{};
            assert(realmlx5_queue_layout_make_sge(&other, 5, 5, 3));
            other.rq_shift = 4;
            assert(!realmlx5_info_read(&other, whole, &flags, &bank));
            // The connection options live beside it and do not disturb it
            // (they did, in one build: every connected queue pair was refused).
            realmlx5_info_ece_write(&m, whole, 0x30000000u);
            assert(realmlx5_info_read(&m, whole, &flags, &bank) && realmlx5_info_ece(&m, whole) == 0x30000000u);
            // A block from before the field was named is taken as it is.
            memset(whole + m.info_offset + 32, 0, 4);
            assert(realmlx5_info_read(&m, whole, &flags, &bank) && realmlx5_info_read(&other, whole, &flags, &bank));
        }
        assert(realmlx5_queue_log(256) == 9 && realmlx5_queue_log(1023) == 10 && realmlx5_queue_log(1024) == 0);
        assert(realmlx5_queue_layout_make(&l, 10, 10) && l.rq_mask == 1023 && l.sq_mask == 1023 &&
               l.sq_offset == 16384 && l.dbr_offset == 81920 && l.info_offset == 86016 && l.map_bytes == 98304);
        static uint8_t deep[98304];
        memset(deep, 0, sizeof(deep));
        // Request 1024+7 lands in slot 7 of the deep send queue, and nowhere else.
        const uint64_t db =
            realmlx5_encode_send_wqe(&l, deep, 0x123456, 1031, REALMLX5_WQE_WRITE, 0x1000, 7, 64, 0x2000, 9);
        assert(db && (cx5::read_be32(deep + 16384 + 7 * 64) >> 8) == 1031);
        for (unsigned i = 0; i < sizeof(deep); ++i)
            if (i < 16384 + 7 * 64 || i >= 16384 + 8 * 64) assert(!deep[i]);
        memset(deep, 0, sizeof(deep));
        assert(realmlx5_encode_recv_wqe(&l, deep, 2047, 0x3000, 128, 5) && cx5::read_be32(deep + 1023 * 16) == 128);
        for (unsigned i = 0; i < sizeof(deep); ++i)
            if (i < 1023 * 16 || i >= 1024 * 16) assert(!deep[i]);
        memset(deep, 0, sizeof(deep));
        memset(uar, 0, sizeof(uar));
        realmlx5_ring_send(&l, deep, uar, 1032, db);
        realmlx5_publish_recv(&l, deep, 2048);
        assert(cx5::read_be32(deep + 81920) == 2048 && cx5::read_be32(deep + 81924) == 1032);
        for (unsigned i = 0; i < sizeof(deep); ++i)
            if (i < 81920 || i >= 81928) assert(!deep[i]);
        // The block names the queue sizes: a reader with another layout refuses it.
        uint32_t f = 0, b = 0;
        realmlx5_info_write(&l, deep, REALMLX5_INFO_UAR_WRITE_COMBINED, 256);
        assert(realmlx5_info_read(&l, deep, &f, &b) && f == 1 && b == 256);
        realmlx5_queue_layout other{};
        assert(realmlx5_queue_layout_make(&other, 10, 9) && other.info_offset != l.info_offset);
        realmlx5_put_le32(deep + l.info_offset + 24, 9);
        assert(!realmlx5_info_read(&l, deep, &f, &b));
        memset(uar, 0, sizeof(uar));
    }
    // BlueFlame push: exactly the WQEBB (or the WQEBB plus 64 zero bytes) at
    // the requested bank, the doorbell record first, nothing else touched.
    const uint32_t index = 9;
    assert(realmlx5_encode_send_wqe(&L5, page, 0x123456, index, REALMLX5_WQE_READ, 0x1000, 7, 4096, 0x2000, 9));
    const uint8_t *wqe = page + L5.sq_offset + (index & 31u) * 64;
    for (unsigned variant = 0; variant < 4; ++variant) {
        const unsigned bytes = variant < 2 ? 64 : 128;
        const int vector = variant & 1;
        const uint32_t bank_offset = REALMLX5_UAR_DOORBELL + (variant & 1) * 256;
        memset(uar, 0x5a, sizeof(uar));
        realmlx5_ring_send_bf(&L5, page, uar, index + 1, index, bank_offset, bytes, vector);
        assert(cx5::read_be32(page + L5.dbr_offset + 4) == index + 1);
        assert(!memcmp(uar + bank_offset, wqe, 64));
        for (unsigned i = 64; i < bytes; ++i)
            assert(uar[bank_offset + i] == 0);
        for (unsigned i = 0; i < 16384; ++i)
            if (i < bank_offset || i >= bank_offset + bytes) assert(uar[i] == 0x5a);
        ++checks;
    }
    {
        // An XRC initiator's request: the remote receive queue in a segment of
        // its own after the control segment, everything else 16 bytes later.
        struct realmlx5_send_request r;
        memset(&r, 0, sizeof(r));
        r.opcode = REALMLX5_WQE_SEND;
        r.flags = REALMLX5_SEND_SIGNALED;
        r.xrc = 1;
        r.xrc_queue = 0xabcdef;
        r.sge[0].address = 0x100000000ull;
        r.sge[0].lkey = 7;
        r.sge[0].length = 4096;
        r.sge_count = 1;
        memset(page, 0, sizeof(page));
        assert(realmlx5_request_units(&r) == 1 && realmlx5_encode_send_request(&L5, page, 0x123456, 3, &r));
        const uint8_t *w = page + L5.sq_offset + 3 * 64;
        assert(cx5::read_be32(w + 4) == ((0x123456u << 8) | 3u) && cx5::read_be32(w + 16) == 0xabcdef &&
               cx5::read_be32(w + 20) == 0 && cx5::read_be32(w + 32) == 4096 && cx5::read_be32(w + 36) == 7 &&
               cx5::read_be64(w + 40) == 0x100000000ull);
        // A WRITE: the remote address follows the XRC segment; one entry still fits a block.
        r.opcode = REALMLX5_WQE_WRITE;
        r.remote = 0x200000000ull;
        r.rkey = 9;
        assert(realmlx5_request_units(&r) == 1 && realmlx5_encode_send_request(&L5, page, 0x123456, 4, &r));
        w = page + L5.sq_offset + 4 * 64;
        assert(cx5::read_be32(w + 4) == ((0x123456u << 8) | 4u) && cx5::read_be32(w + 16) == 0xabcdef &&
               cx5::read_be64(w + 32) == 0x200000000ull && cx5::read_be32(w + 40) == 9 &&
               cx5::read_be32(w + 48) == 4096 && cx5::read_be32(w + 52) == 7);
        // A second entry needs a second block, which a one-block queue pair does not have.
        r.sge[1] = r.sge[0];
        r.sge_count = 2;
        assert(!realmlx5_request_units(&r));
        r.blocks = 2;
        assert(realmlx5_request_units(&r) == 2 && realmlx5_encode_send_request(&L5, page, 0x123456, 5, &r));
        w = page + L5.sq_offset + 5 * 64;
        assert((cx5::read_be32(w + 4) & 0xff) == 5 && cx5::read_be32(w + 64) == 4096);
        // No window requests on an initiator, and a queue number has 24 bits.
        r.sge_count = 1;
        r.opcode = REALMLX5_WQE_SEND;
        r.xrc_queue = 0x1000000;
        assert(!realmlx5_request_units(&r));
        r.xrc_queue = 5;
        r.opcode = REALMLX5_WQE_UMR_RELEASE;
        r.sge_count = 0;
        r.rkey = 0x100;
        r.window_kind = 1;
        assert(!realmlx5_request_units(&r));
        ++checks;
    }
    {
        // A DC initiator's request: the 48 bytes of its destination after the
        // control segment, everything else after them.
        struct realmlx5_send_request r;
        memset(&r, 0, sizeof(r));
        uint8_t to[REALMLX5_DC_ADDRESS_BYTES];
        for (unsigned i = 0; i < sizeof(to); ++i)
            to[i] = uint8_t(0xa0 + i);
        r.opcode = REALMLX5_WQE_SEND;
        r.flags = REALMLX5_SEND_SIGNALED;
        r.dc_address = to;
        r.sge[0].address = 0x100000000ull;
        r.sge[0].lkey = 7;
        r.sge[0].length = 4096;
        r.sge_count = 1;
        // It does not fit one block; a DC queue pair's requests have two.
        assert(!realmlx5_request_units(&r) && realmlx5_request_blocks_dc(1, 0) == 4 &&
               realmlx5_request_blocks_dc(4, 64) == 5);
        r.blocks = 2;
        memset(page, 0, sizeof(page));
        assert(realmlx5_request_units(&r) == 2 && realmlx5_encode_send_request(&L5, page, 0x123456, 6, &r));
        const uint8_t *w = page + L5.sq_offset + 6 * 64;
        assert(cx5::read_be32(w + 4) == ((0x123456u << 8) | 5u) && !memcmp(w + 16, to, sizeof(to)) &&
               cx5::read_be32(w + 64) == 4096 && cx5::read_be32(w + 68) == 7 &&
               cx5::read_be64(w + 72) == 0x100000000ull);
        // A WRITE: the remote address follows the destination.
        r.opcode = REALMLX5_WQE_WRITE;
        r.remote = 0x200000000ull;
        r.rkey = 9;
        assert(realmlx5_request_units(&r) == 2 && realmlx5_encode_send_request(&L5, page, 0x123456, 8, &r));
        w = page + L5.sq_offset + 8 * 64;
        assert((cx5::read_be32(w + 4) & 0xff) == 6 && !memcmp(w + 16, to, sizeof(to)) &&
               cx5::read_be64(w + 64) == 0x200000000ull && cx5::read_be32(w + 72) == 9 &&
               cx5::read_be32(w + 80) == 4096);
        // No window requests on an initiator.
        r.opcode = REALMLX5_WQE_UMR_RELEASE;
        r.sge_count = 0;
        r.rkey = 0x100;
        r.window_kind = 1;
        assert(!realmlx5_request_units(&r));
        ++checks;
    }
    // Atomic requests, as rdma-core's mlx5 lays them out: the place at the
    // peer, what is swapped in or added and what is compared, then the one
    // eight-byte place for the old value. Four segments: one block.
    {
        struct realmlx5_send_request r;
        memset(&r, 0, sizeof(r));
        r.blocks = 1;
        r.opcode = REALMLX5_WQE_ATOMIC_CS;
        r.flags = REALMLX5_SEND_SIGNALED;
        r.remote = 0x300000008ull;
        r.rkey = 0x2f5a;
        r.atomic_swap_add = 0x1122334455667788ull;
        r.atomic_compare = 0x99aabbccddeeff00ull;
        r.sge[0].address = 0x100000000ull;
        r.sge[0].lkey = 7;
        r.sge[0].length = 8;
        r.sge_count = 1;
        memset(page, 0, sizeof(page));
        assert(realmlx5_request_units(&r) == 1 && realmlx5_request_bytes(&r) == 8 &&
               realmlx5_encode_send_request(&L5, page, 0x123456, 3, &r));
        const uint8_t *w = page + L5.sq_offset + 3 * 64;
        assert(w[3] == 0x11 && (cx5::read_be32(w + 4) & 0xff) == 4 && cx5::read_be64(w + 16) == 0x300000008ull &&
               cx5::read_be32(w + 24) == 0x2f5a);
        assert(cx5::read_be64(w + 32) == 0x1122334455667788ull && cx5::read_be64(w + 40) == 0x99aabbccddeeff00ull);
        assert(cx5::read_be32(w + 48) == 8 && cx5::read_be32(w + 52) == 7 && cx5::read_be64(w + 56) == 0x100000000ull);
        r.opcode = REALMLX5_WQE_ATOMIC_FA;
        r.atomic_swap_add = 5;
        r.atomic_compare = 0;
        assert(realmlx5_encode_send_request(&L5, page, 0x123456, 5, &r));
        w = page + L5.sq_offset + 5 * 64;
        assert(w[3] == 0x12 && cx5::read_be64(w + 32) == 5 && cx5::read_be64(w + 40) == 0);
        // Not with another length, more or fewer places, inline bytes or no key.
        r.sge[0].length = 4;
        assert(!realmlx5_request_units(&r));
        r.sge[0].length = 8;
        r.sge_count = 0;
        assert(!realmlx5_request_units(&r));
        r.sge_count = 1;
        r.rkey = 0;
        assert(!realmlx5_request_units(&r));
        r.rkey = 0x2f5a;
        const uint8_t bytes[8] = {0};
        r.inline_data = bytes;
        r.inline_bytes = 8;
        r.sge_count = 0;
        assert(!realmlx5_request_units(&r));
        ++checks;
    }
    printf("PASS %u userspace WQE encodings identical to the kernel encoder, receive entries, doorbell publication, "
           "capability block and BlueFlame bank writes\n",
           checks);
    return 0;
}
