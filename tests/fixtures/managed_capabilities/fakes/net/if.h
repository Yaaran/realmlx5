/* Offline stand-in for <net/if.h>, TEST COMPILE ONLY.
 * The IFCAP constants are pinned to the target kernel receipt
 * (kernel 26B131, header 70fb4fb5…), not to any SDK copy, so
 * the fixture compiles identically on hosts whose net/if.h differs. */
#pragma once
#include <stdint.h>

enum : uint32_t {
    IFCAP_RXCSUM = 0x00001,
    IFCAP_TXCSUM = 0x00002,
    IFCAP_TSO4 = 0x00020,
    IFCAP_TSO6 = 0x00040,
    IFCAP_LRO = 0x00080,
    IFCAP_CSUM_PARTIAL = 0x02000,
    IFCAP_CSUM_ZERO_INVERT = 0x04000,
    IFCAP_LRO_NUM_SEG = 0x08000,
};
