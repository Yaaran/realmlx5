#include "cx5_protocol.hpp"
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <initializer_list>
using namespace cx5;
static unsigned checks;
#define CHECK(x)                                                                                                       \
    do {                                                                                                               \
        ++checks;                                                                                                      \
        if (!(x)) {                                                                                                    \
            std::fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #x);                                                  \
            std::exit(1);                                                                                              \
        }                                                                                                              \
    } while (0)
int main() {
    uint8_t blocks[max_mailboxes * mailbox_stride], input[max_command_bytes], output[max_command_bytes], entry[64];
    for (size_t i = 0; i < sizeof(input); ++i)
        input[i] = uint8_t(i * 37 + 19);
    const uint64_t dma = 0x12345678000ull;
    for (size_t n : {size_t(1), size_t(511), size_t(512), size_t(513), size_t(2048), size_t(8176)}) {
        memset(output, 0xa5, sizeof(output));
        CHECK(prepare_mailboxes(blocks, sizeof(blocks), dma, input, n, 43) == Error::none);
        size_t count = (n + 511) / 512;
        for (size_t b = 0; b < count; ++b) {
            CHECK(read_be64(blocks + b * 1024 + 0x230) == (b + 1 < count ? dma + (b + 1) * 1024 : 0));
            CHECK(read_be32(blocks + b * 1024 + 0x238) == b);
            uint8_t control = 0, full = 0;
            for (size_t j = 0; j < 576; ++j)
                full ^= blocks[b * 1024 + j];
            for (size_t j = 512; j < 575; ++j)
                control ^= blocks[b * 1024 + j];
            CHECK(control == 255 && full == 255);
        }
        CHECK(collect_mailboxes(blocks, sizeof(blocks), dma, output, n, 43) == Error::none);
        CHECK(memcmp(input, output, n) == 0 && output[n] == 0xa5);
        blocks[(count - 1) * 1024 + 0x23d] ^= 1;
        memset(output, 0xa5, sizeof(output));
        CHECK(collect_mailboxes(blocks, sizeof(blocks), dma, output, n, 43) == Error::bad_mailbox);
        CHECK(output[0] == 0xa5);
    }
    CHECK(prepare_mailboxes(blocks, 1024, dma, input, 513, 1) == Error::invalid_length);
    CHECK(prepare_mailboxes(blocks, sizeof(blocks), UINT64_MAX - 1023, input, 513, 1) == Error::invalid_length);
    CHECK(prepare_mailboxes(blocks, sizeof(blocks), dma, nullptr, 2048, 0) == Error::invalid_token);
    CHECK(encode_command(entry, input, 16, 4112, 9, 0, dma) == Error::none);
    CHECK(read_be64(entry + 8) == 0 && read_be64(entry + 48) == dma && read_be32(entry + 56) == 4112);
    CHECK(entry[60] == 9 && entry[63] == 1);
    CHECK(encode_command(entry, input, 17, 16, 9, 0, 0) == Error::invalid_address);
    CHECK(encode_command(entry, input, 16, 17, 9, 0, dma + 1) == Error::invalid_address);
    CHECK(encode_command(entry, input, 8193, 16, 9, dma, 0) == Error::invalid_length);
    // A long chain: refused by the ordinary form, linked and signed block by
    // block in the long form, and bounded by the long limit.
    {
        const size_t n = 100000, count = (n + 511) / 512;
        auto *longer = static_cast<uint8_t *>(std::malloc(count * mailbox_stride));
        auto *data = static_cast<uint8_t *>(std::malloc(n));
        CHECK(longer && data);
        for (size_t i = 0; i < n; ++i)
            data[i] = uint8_t(i * 131 + 7);
        CHECK(prepare_mailboxes(longer, count * mailbox_stride, dma, data, n, 77) == Error::invalid_length);
        CHECK(prepare_mailboxes(longer, count * mailbox_stride - 1024, dma, data, n, 77, true) ==
              Error::invalid_length);
        CHECK(prepare_mailboxes(longer, count * mailbox_stride, dma, data, n, 77, true) == Error::none);
        for (size_t b = 0; b < count; ++b) {
            CHECK(read_be64(longer + b * 1024 + 0x230) == (b + 1 < count ? dma + (b + 1) * 1024 : 0));
            CHECK(read_be32(longer + b * 1024 + 0x238) == b && longer[b * 1024 + 0x23d] == 77);
            uint8_t full = 0;
            for (size_t j = 0; j < 576; ++j)
                full ^= longer[b * 1024 + j];
            CHECK(full == 255);
            const size_t part = n - b * 512 < 512 ? n - b * 512 : 512;
            CHECK(memcmp(longer + b * 1024, data + b * 512, part) == 0);
        }
        CHECK(encode_command(entry, data, n + 16, 16, 9, dma, 0) == Error::invalid_length);
        CHECK(encode_command(entry, data, n + 16, 16, 9, dma, 0, true) == Error::none);
        CHECK(read_be32(entry + 4) == n + 16 && read_be64(entry + 8) == dma);
        CHECK(encode_command(entry, data, max_long_command_bytes + 1, 16, 9, dma, 0, true) == Error::invalid_length);
        CHECK(encode_command(entry, data, n + 16, 17, 9, dma, dma, true) == Error::none);
        CHECK(encode_command(entry, data, n + 16, max_command_bytes + 1, 9, dma, dma, true) == Error::invalid_length);
        std::free(longer);
        std::free(data);
    }
    CHECK(mailbox_count(16) == 0 && mailbox_count(528) == 1 && mailbox_count(529) == 2 && mailbox_count(8192) == 16);
    std::printf("PASS %u mailbox boundary/integrity checks\n", checks);
}
