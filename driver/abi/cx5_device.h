/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
#include <stdint.h>

/* Shared by attachment, verbs discovery and the standalone acceptance client. */
/* The cards the driver attaches to: the same list as pci_devices in
 * driver/common/cx5_protocol.hpp and IOPCIMatch in tools/kext_bundle.py.
 * ConnectX-4, 4 Lx, 5, 5 Ex, 6, 6 Dx, 6 Lx and 7, then their virtual
 * functions. */
static inline int realmlx5_supported_device(uint32_t vendor, uint32_t device) {
    static const uint16_t known[] = {0x1013, 0x1015, 0x1017, 0x1019, 0x101b, 0x101d, 0x101f,
                                     0x1021, 0x1014, 0x1016, 0x1018, 0x101a, 0x101c, 0x101e};
    if (vendor != 0x15b3) return 0;
    for (unsigned i = 0; i < sizeof(known) / sizeof(known[0]); ++i)
        if (device == known[i]) return 1;
    return 0;
}

static inline int realmlx5_native_peer(uint32_t vendor, uint32_t device, unsigned link_layer) {
    return realmlx5_supported_device(vendor, device) && link_layer == 2;
}
