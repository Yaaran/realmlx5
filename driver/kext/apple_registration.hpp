// SPDX-License-Identifier: Apache-2.0
#pragma once

// Original interoperability declarations, verified against macOS 27 26A5425a.
// This is a kernel-side adapter, not a DriverKit class or a complete provider.
#include <IOKit/IOService.h>

struct ib_device;

namespace cx5_native {
// The caller must own a fully initialized ib_device and its real verbs backend.
// No service is published until Apple's registration function succeeds.
// `stage`, when given, says how far a failed attempt came: 1 no such class,
// 2 not a service, 3 init, 4 attach, 5 start, 6 Apple's registration; 0 done.
IOService *publish(IOService *parent, ib_device *device, const char *name, bool advertise = true,
                   unsigned *stage = nullptr);
// Caller must prevent new requests and drain the backend before unpublishing.
bool unpublish(IOService *service);
} // namespace cx5_native
