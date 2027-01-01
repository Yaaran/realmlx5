// SPDX-License-Identifier: Apache-2.0
#include <mach/kmod.h>
extern "C" kern_return_t _start(kmod_info_t *, void *);
extern "C" kern_return_t _stop(kmod_info_t *, void *);
extern "C" {
// The version comes from the build (CMakeLists.txt) and must equal the
// bundle's CFBundleVersion.
KMOD_EXPLICIT_DECL(org.pancakes.realmlx5, REALMLX5_KEXT_VERSION, _start, _stop)
__private_extern__ kmod_start_func_t *_realmain = nullptr;
__private_extern__ kmod_stop_func_t *_antimain = nullptr;
__private_extern__ int _kext_apple_cc = __APPLE_CC__;
}
