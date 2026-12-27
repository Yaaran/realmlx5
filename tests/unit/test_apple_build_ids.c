#include "apple_build_ids.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    const char *valid[] = {"26A5425a", "26A428", "26B5101f", "26A434", "26B131", "26C91"};
    for (size_t n = 0; n < sizeof(valid) / sizeof(valid[0]); ++n) {
        const size_t bytes = strlen(valid[n]) + 1;
        const char *result = realmlx5_verified_apple_build(valid[n], bytes);
        if (!result) {
            fprintf(stderr, "FAIL audited build rejected: %s\n", valid[n]);
            return 1;
        }
        assert(strcmp(result, valid[n]) == 0);
        for (size_t short_size = 0; short_size < bytes; ++short_size)
            assert(!realmlx5_verified_apple_build(valid[n], short_size));
        // The helper must reject an oversized count before reading past a
        // short caller buffer, rather than passing an unchecked C string.
        assert(!realmlx5_verified_apple_build(valid[n], (size_t)-1));
        char changed[32];
        memcpy(changed, valid[n], bytes);
        for (size_t i = 0; i < bytes; ++i) {
            changed[i] ^= 1;
            assert(!realmlx5_verified_apple_build(changed, bytes));
            changed[i] ^= 1;
        }
        changed[bytes] = 'x';
        assert(!realmlx5_verified_apple_build(changed, bytes + 1));
    }
    assert(!realmlx5_verified_apple_build(NULL, 0));
    assert(!realmlx5_verified_apple_build(NULL, (size_t)-1));
    assert(!realmlx5_verified_apple_build("26A429", sizeof("26A429")));
    assert(!realmlx5_verified_apple_build("26A428a", sizeof("26A428a")));
    assert(!realmlx5_verified_apple_build("26A428\0x", sizeof("26A428\0x")));
    assert(!realmlx5_verified_apple_build("26B5101", sizeof("26B5101")));
    // Any macOS 27 build is run on, audited or not; another major version is not.
    assert(realmlx5_supported_apple_build("26A428", sizeof("26A428")) &&
           realmlx5_supported_apple_build("26A429", sizeof("26A429")));
    assert(realmlx5_supported_apple_build("26D5034e", sizeof("26D5034e")) &&
           realmlx5_macos27_build("26Z9", sizeof("26Z9")));
    assert(!realmlx5_supported_apple_build("25F71", sizeof("25F71")) &&
           !realmlx5_supported_apple_build("27A100", sizeof("27A100")));
    assert(!realmlx5_supported_apple_build("26", sizeof("26")) &&
           !realmlx5_supported_apple_build("26a428", sizeof("26a428")));
    assert(!realmlx5_supported_apple_build("26AB28", sizeof("26AB28")) && !realmlx5_supported_apple_build(NULL, 0));
    assert(!realmlx5_supported_apple_build("26A428", sizeof("26A428") - 1)); // not terminated within the count
    assert(!realmlx5_verified_apple_build("26B5101g", sizeof("26B5101g")));
    assert(!realmlx5_verified_apple_build("26A433", sizeof("26A433")));
    assert(!realmlx5_verified_apple_build("26A435", sizeof("26A435")));
    assert(!realmlx5_verified_apple_build("26A434a", sizeof("26A434a")));
    puts("PASS exact audited beta/release build IDs, malformed lengths, terminators and near-miss rejection");
    return 0;
}
