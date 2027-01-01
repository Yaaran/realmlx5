// SPDX-License-Identifier: Apache-2.0
// The maximum payload size field of a PCI Express Device Control register,
// and what a Device Capabilities register says a device can take.
#pragma once
#include <stdint.h>

namespace cx5 {
// Asked for instead of a size: the most that every device on the path supports.
constexpr uint32_t payload_auto = 1;
inline bool payload_size_valid(uint32_t bytes) {
    return bytes >= 128 && bytes <= 4096 && !(bytes & (bytes - 1));
}
inline unsigned payload_code(uint32_t bytes) {
    unsigned code = 0;
    while ((128u << code) < bytes)
        ++code;
    return code;
}
// Device Capabilities bits 2:0.
inline uint32_t payload_supported(uint32_t device_capabilities) {
    return 128u << (device_capabilities & 7);
}
// Device Control bits 7:5.
inline uint32_t payload_set(uint16_t device_control) {
    return 128u << ((device_control >> 5) & 7);
}
// `control` with its payload field naming `bytes`; every other bit as it was.
inline uint16_t payload_control(uint16_t control, uint32_t bytes) {
    return uint16_t((control & ~uint16_t(7u << 5)) | uint16_t(payload_code(bytes) << 5));
}
// `current` with only its payload field taken from `saved`: a restore that
// leaves whatever else changed since (the read request size) alone.
inline uint16_t payload_restored(uint16_t current, uint16_t saved) {
    return uint16_t((current & ~uint16_t(7u << 5)) | (saved & uint16_t(7u << 5)));
}
} // namespace cx5
