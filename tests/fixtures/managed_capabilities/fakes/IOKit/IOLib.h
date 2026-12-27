/* Offline stand-in for <IOKit/IOLib.h>, TEST COMPILE ONLY.
 * Same pattern as tests/startup_profile/files/fakes: the kernel-side types
 * come from tests/fakes/kernel_test_types.hpp, selected through the -I path.
 *
 * current_thread() seam for the MTU claim: identity is the address of a
 * per-thread object, so every live thread gets a DISTINCT, stable value and
 * the same thread always compares equal. This models the kernel's thread
 * identity for the coordinator's claim/thread gate; it is a TEST SEAM, not
 * a kernel receipt. */
#pragma once
#include <kernel_test_types.hpp>

typedef struct fake_thread *thread_t;
inline thread_t current_thread(void) {
    thread_local char self;
    return reinterpret_cast<thread_t>(&self);
}
