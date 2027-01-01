// SPDX-License-Identifier: Apache-2.0
#pragma once
#include <stdint.h>

namespace cx5_native {
// The initialization segment holds the command queue address in bits 63:12
// and the NIC interface mode in bits 10:8: 0 is a full driver, 1 is disabled.
// A zero address is the ordinary unbound state. A disabled interface has no
// owner whatever address it still shows: a cold CX5 Ex presents 0x80000156,
// and a ConnectX-7 keeps the last driver's address through a function level
// reset (1:c6d94156). Linux goes by the same bits (mlx5_get_nic_state) and
// writes its own address over both words. A queue in full-driver mode, or in
// a mode this driver does not know, stays busy.
constexpr bool command_queue_available(uint32_t high, uint32_t low) {
    return (high == 0 && (low & 0xfffff000u) == 0) || ((low >> 8) & 7u) == 1;
}
} // namespace cx5_native
