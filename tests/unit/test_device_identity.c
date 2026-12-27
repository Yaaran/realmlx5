#include "cx5_device.h"
#include <assert.h>

int main(void) {
    assert(realmlx5_supported_device(0x15b3, 0x1015));
    assert(realmlx5_supported_device(0x15b3, 0x1019));
    assert(realmlx5_supported_device(0x15b3, 0x1017));
    assert(!realmlx5_supported_device(0x15b3, 0x101f));
    assert(!realmlx5_supported_device(0xffff, 0x1015));
    assert(!realmlx5_supported_device(0, 0));
    assert(realmlx5_native_peer(0x15b3, 0x1015, 2));
    assert(realmlx5_native_peer(0x15b3, 0x1019, 2));
    assert(realmlx5_native_peer(0x15b3, 0x1017, 2));
    assert(!realmlx5_native_peer(0x15b3, 0x1015, 100));
    assert(!realmlx5_native_peer(0, 0, 100));
    assert(!realmlx5_native_peer(0, 0, 2));
    return 0;
}
