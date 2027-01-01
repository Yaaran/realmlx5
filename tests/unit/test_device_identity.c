#include "cx5_device.h"
#include <assert.h>

int main(void) {
    assert(realmlx5_supported_device(0x15b3, 0x1015));
    assert(realmlx5_supported_device(0x15b3, 0x1019));
    assert(realmlx5_supported_device(0x15b3, 0x1017));
    assert(realmlx5_supported_device(0x15b3, 0x1013));
    assert(realmlx5_supported_device(0x15b3, 0x101b));
    assert(realmlx5_supported_device(0x15b3, 0x101d));
    assert(realmlx5_supported_device(0x15b3, 0x101f));
    assert(realmlx5_supported_device(0x15b3, 0x1021));
    assert(realmlx5_native_peer(0x15b3, 0x1021, 2));
    assert(!realmlx5_supported_device(0x15b3, 0x1023));
    /* The cards' virtual functions are in the list; Connect-IB's, which is
     * no Ethernet card's, is not. */
    assert(realmlx5_supported_device(0x15b3, 0x1018));
    assert(realmlx5_supported_device(0x15b3, 0x101a));
    assert(realmlx5_supported_device(0x15b3, 0x101e));
    assert(!realmlx5_supported_device(0x15b3, 0x1012));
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
