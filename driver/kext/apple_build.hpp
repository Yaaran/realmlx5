// SPDX-License-Identifier: Apache-2.0
// Which macOS build the kernel is, and whether it is one of those the RDMA
// family's structures were compared on (driver/abi/apple_build_ids.h).
#pragma once
#ifdef CX5_NATIVE_TEST
namespace cx5_native {
bool supported_build();
bool aggregate_build();
inline bool audited_build() {
    return supported_build();
}
} // namespace cx5_native
#else
#include <libkern/sysctl.h>
#include "../abi/apple_build_ids.h"

namespace cx5_native {
inline const char *verified_build_name() {
    // osversion is declared by the SDK but is not exported by this kernel;
    // use the public kernel sysctl API rather than an unresolved data import.
    char build[32]{};
    size_t size = sizeof(build);
    if (sysctlbyname("kern.osversion", build, &size, nullptr, 0) || size > sizeof(build)) return nullptr;
    return realmlx5_verified_apple_build(build, size);
}
// One of the builds whose RDMA family was compared.
inline bool audited_build() {
    return verified_build_name() != nullptr;
}
// Any build of macOS 27.
inline bool supported_build() {
    char build[32]{};
    size_t size = sizeof(build);
    if (sysctlbyname("kern.osversion", build, &size, nullptr, 0) || size > sizeof(build)) return false;
    return realmlx5_supported_apple_build(build, size) != 0;
}
// An aggregate's RDMA device takes the bond's addresses through the name of
// the interface a device's addresses come from, at ib_device+0x938
// (ib_device_get_resolver_ifp), seen on 26A428, 26B131 and 26C91. Like every
// other offset here it is used on any macOS 27 build; a build that moved it
// would need its own entry in a table of offsets.
inline bool aggregate_build() {
    return supported_build();
}
} // namespace cx5_native
#endif
