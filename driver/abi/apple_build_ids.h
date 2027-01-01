/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
#include <stddef.h>

// Shared kernel/userspace gate for Apple's interfaces.
//
// The driver runs on every build of macOS 27. The builds named below are the
// ones whose RDMA family was compared with the one the driver was written
// against; on any other macOS 27 build it runs the same way and says so
// (RealMLX5BuildAudited = No in the registry, a warning from the installer).
// The driver reads Apple's RDMA structures at fixed offsets: if a later build
// moves one, this is where a table of offsets by build would be chosen.
// Another major version of macOS is another kernel and is refused.
// The byte count includes the terminal NUL returned by kern.osversion.
// Return a known constant only after a full, bounded match, never a prefix.
static inline const char *realmlx5_verified_apple_build(const char *build, size_t bytes) {
    // 26A428 was compared against the beta kernel and userspace contracts;
    // see the private build-26A428-audit evidence retained with this work.
    // 26B5101f (27.2 beta) was compared against 26A428; see
    // docs/builds/build-26B5101f.md and tools/compare-apple-build.py.
    // 26A434 (27.0.1) was compared against 26A428 the same way; see docs/builds/build-26A434.md.
    // 26B131 (27.2.1) was compared against 26A428 with tools/compare-apple-build.py;
    // see docs/builds/build-26B131.md. The mechanical checks passed: all 409 kext imports
    // resolved, no exports were removed, sizeof(ib_device) and the 167 device-op call
    // sites were unchanged. The differing IORDMAFamily bodies are implementation-only.
    // 26C91 (27.3.1) was compared against 26B131 the same way; see docs/builds/build-26C91.md.
    // Imports, sizeof(ib_device) and the device-op call sites were unchanged. IORDMAFamily
    // moved its connection manager to a device node and added device reference counting
    // in its user client; the kext imports none of the changed interfaces.
    // 26C62 (27.3) was compared against 26C91 the same way; see docs/builds/build-26C62.md.
    // IORDMAFamily is the same code: no function differs.
    static const char *const verified[] = {"26A5425a", "26A428", "26B5101f", "26A434", "26B131", "26C91", "26C62"};
    if (!build) return NULL;
    for (size_t entry = 0; entry < sizeof(verified) / sizeof(verified[0]); ++entry) {
        const char *known = verified[entry];
        size_t length = 0;
        while (known[length])
            ++length;
        if (bytes != length + 1) continue;
        size_t i = 0;
        while (i < bytes && build[i] == known[i])
            ++i;
        if (i == bytes) return known;
    }
    return NULL;
}
// macOS 27: its builds are numbered 26 and a letter (26A428, 26C91).
static inline int realmlx5_macos27_build(const char *build, size_t bytes) {
    return build && bytes >= 5 && bytes <= 16 && build[0] == '2' && build[1] == '6' && build[2] >= 'A' &&
           build[2] <= 'Z' && build[3] >= '0' && build[3] <= '9' && !build[bytes - 1];
}
// Whether the driver runs here at all.
static inline int realmlx5_supported_apple_build(const char *build, size_t bytes) {
    return realmlx5_verified_apple_build(build, bytes) != NULL || realmlx5_macos27_build(build, bytes);
}
