// SPDX-License-Identifier: Apache-2.0
// The connection a process opens to the driver: the calls of its own firmware
// command channel and of the settings tool, checked for who is asking and
// for size before anything reaches the port.
#include "RealMLX5UserClient.hpp"
#include "RealMLX5CX5Native.hpp"
#include "realmlx5_devx.h"
#include <IOKit/IOLib.h>
#include <IOKit/IOKitKeys.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <libkern/c++/OSBoolean.h>

OSDefineMetaClassAndStructors(RealMLX5UserClient, IOUserClient)

    bool RealMLX5UserClient::initWithTask(task_t owningTask, void *securityID, UInt32 type, OSDictionary *properties) {
    if (!IOUserClient::initWithTask(owningTask, securityID, type, properties)) return false;
    task_ = owningTask;
    pages_lock_ = IOLockAlloc();
    if (!pages_lock_) return false;
    // The kernel serializes this client's calls, so one process's commands
    // and its close never overlap. Root is checked by the port before this
    // object exists; no entitlement is asked for besides.
    setProperty(kIOUserClientDefaultLockingKey, kOSBooleanTrue);
    setProperty(kIOUserClientDefaultLockingSetPropertiesKey, kOSBooleanTrue);
    setProperty(kIOUserClientDefaultLockingSingleThreadExternalMethodKey, kOSBooleanTrue);
    setProperty(kIOUserClientEntitlementsKey, kOSBooleanFalse);
    return true;
}
void RealMLX5UserClient::free() {
    // The mappings went with the connection; these are the last references.
    for (auto &page : pages_)
        if (page.memory) {
            page.memory->release();
            page.memory = nullptr;
        }
    if (pages_lock_) {
        IOLockFree(pages_lock_);
        pages_lock_ = nullptr;
    }
    IOUserClient::free();
}
bool RealMLX5UserClient::start(IOService *provider) {
    owner_ = OSDynamicCast(RealMLX5CX5Native, provider);
    if (!owner_ || !IOUserClient::start(provider)) return false;
    if (owner_->userOpen(token_, privileged_) != 0) {
        token_ = 0;
        IOUserClient::stop(provider);
        return false;
    }
    return true;
}
// From the completion interrupt. The driver stops calling before the
// channel's close returns, so the reference is still ours here. A process
// that does not read loses events, not memory: the queue is finite.
void RealMLX5UserClient::event(void *self, uint32_t what) {
    auto *client = static_cast<RealMLX5UserClient *>(self);
    // The number, then the kind (0 for a completion).
    if (client->completions_only_ && (what >> 24)) return;
    io_user_reference_t arguments[2] = {what & 0xffffff, what >> 24};
    (void)sendAsyncResult64WithOptions(client->events_, kIOReturnSuccess, arguments, 2, kIOUserNotifyOptionCanDrop);
}
void RealMLX5UserClient::close_channel() {
    // First, and whatever else is refused: nothing may call event() again.
    if (owner_) owner_->userEventsStop(this);
    if (owner_ && token_) (void)owner_->userClose(token_);
    token_ = 0;
    if (events_set_) {
        events_set_ = false;
        (void)releaseAsyncReference64(events_);
    }
}
void RealMLX5UserClient::stop(IOService *provider) {
    close_channel();
    IOUserClient::stop(provider);
}
IOReturn RealMLX5UserClient::clientClose() {
    close_channel();
    if (!isInactive()) terminate();
    return kIOReturnSuccess;
}
IOReturn RealMLX5UserClient::clientDied() {
    return clientClose();
}

// One firmware command from the process: copy it in, have the provider
// check and run it, and copy the reply out. The scalars carry the driver's
// status and the handle of an object the command made.
IOReturn RealMLX5UserClient::command(IOExternalMethodArguments *a) {
    // The command and its reply, inline or (past 4096 bytes) as memory of the caller.
    const size_t in_bytes =
        a->structureInputDescriptor ? size_t(a->structureInputDescriptor->getLength()) : a->structureInputSize;
    const size_t out_bytes =
        a->structureOutputDescriptor ? size_t(a->structureOutputDescriptor->getLength()) : a->structureOutputSize;
    if (a->scalarOutputCount < 2 || in_bytes < 16 || in_bytes > REALMLX5_DEVX_MAX_BYTES || out_bytes < 16 ||
        out_bytes > REALMLX5_DEVX_MAX_BYTES)
        return kIOReturnBadArgument;
    auto *in = static_cast<uint8_t *>(IOMallocData(REALMLX5_DEVX_MAX_BYTES));
    auto *out = static_cast<uint8_t *>(IOMallocZeroData(REALMLX5_DEVX_MAX_BYTES));
    IOReturn result = kIOReturnNoMemory;
    if (in && out) {
        result = kIOReturnSuccess;
        if (a->structureInputDescriptor) {
            result = a->structureInputDescriptor->prepare();
            if (result == kIOReturnSuccess) {
                if (a->structureInputDescriptor->readBytes(0, in, in_bytes) != in_bytes) result = kIOReturnVMError;
                a->structureInputDescriptor->complete();
            }
        } else
            memcpy(in, a->structureInput, in_bytes);
    }
    if (result == kIOReturnSuccess) {
        uint32_t handle = 0;
        const uint32_t status = owner_->userCommand(token_, in, in_bytes, out, out_bytes, handle);
        a->scalarOutput[0] = status;
        a->scalarOutput[1] = handle;
        a->scalarOutputCount = 2;
        if (a->structureOutputDescriptor) {
            result = a->structureOutputDescriptor->prepare();
            if (result == kIOReturnSuccess) {
                if (a->structureOutputDescriptor->writeBytes(0, out, out_bytes) != out_bytes) result = kIOReturnVMError;
                a->structureOutputDescriptor->complete();
                a->structureOutputDescriptorSize = uint32_t(out_bytes);
            }
        } else {
            memcpy(a->structureOutput, out, out_bytes);
            a->structureOutputSize = uint32_t(out_bytes);
        }
        // An object whose handle cannot reach the process would be lost to it.
        if (result != kIOReturnSuccess && handle) (void)owner_->userDestroy(token_, handle);
    }
    if (in) IOFreeData(in, REALMLX5_DEVX_MAX_BYTES);
    if (out) IOFreeData(out, REALMLX5_DEVX_MAX_BYTES);
    return result;
}
IOReturn RealMLX5UserClient::clientMemoryForType(UInt32 type, IOOptionBits *options, IOMemoryDescriptor **memory) {
    if (!memory || !owner_ || !token_) return kIOReturnBadArgument;
    *memory = nullptr;
    // Only into the process that owns the connection.
    if (current_task() != task_) return kIOReturnNotPermitted;
    if (!type || !pages_lock_) return kIOReturnBadArgument;
    IOReturn result = kIOReturnSuccess;
    IOLockLock(pages_lock_);
    Page *slot = nullptr;
    for (auto &page : pages_) {
        if (page.memory && page.handle == type) {
            slot = &page;
            break;
        }
        if (!page.memory && !slot) slot = &page;
    }
    if (!slot)
        result = kIOReturnNoResources;
    else if (!slot->memory) {
        IOMemoryDescriptor *page = nullptr;
        const uint32_t status = owner_->userDoorbellPage(token_, type, page);
        if (status != 0 || !page)
            result = status == 1 || status == 5 ? kIOReturnBadArgument : kIOReturnNotReady;
        else {
            slot->handle = type;
            slot->memory = page;
        }
    }
    if (result == kIOReturnSuccess) {
        slot->memory->retain(); // the caller takes this reference
        *memory = slot->memory;
        if (options) *options = 0; // read and write, the device's own cache attribute
    }
    IOLockUnlock(pages_lock_);
    return result;
}
// IOKit: every call a process makes on its command channel arrives here.
// The selector (driver/abi/realmlx5_devx.h) says which; each case checks
// its argument counts and the caller's right to it before doing anything.
IOReturn RealMLX5UserClient::externalMethod(uint32_t selector, IOExternalMethodArguments *a, IOExternalMethodDispatch *,
                                            OSObject *, void *) {
    if (!a || !owner_ || !token_ || isInactive()) return kIOReturnNotReady;
    // Only the events call is asynchronous.
    if (a->asyncWakePort && selector != REALMLX5_DEVX_EVENTS) return kIOReturnUnsupported;
    // Without an administrator: commands, memory, events and reading the
    // port. Not its frames, rules, rates, settings or steering, and not
    // another connection's channel.
    if (!privileged_) switch (selector) {
        case REALMLX5_DEVX_COMMAND:
        case REALMLX5_DEVX_DESTROY:
        case REALMLX5_DEVX_MEMORY_ADD:
        case REALMLX5_DEVX_MEMORY_REMOVE:
        case REALMLX5_DEVX_EVENT_QUEUE:
        case REALMLX5_DEVX_PORT:
        case REALMLX5_DEVX_EVENTS:
        case REALMLX5_DEVX_PORT_COUNTERS:
        case REALMLX5_DEVX_SHARE:
        case REALMLX5_DEVX_CLOCK:
        case REALMLX5_DEVX_PORT_DISCARDS:
        case REALMLX5_DEVX_PORT_GROUP:
        case REALMLX5_DEVX_WATCH: break;
        default: return kIOReturnNotPrivileged;
        }
    switch (selector) {
    case REALMLX5_DEVX_COMMAND: return command(a);
    case REALMLX5_DEVX_DESTROY:
        if (a->scalarInputCount != 1 || a->scalarOutputCount < 1 || a->scalarInput[0] > 0xffffffffull)
            return kIOReturnBadArgument;
        a->scalarOutput[0] = owner_->userDestroy(token_, uint32_t(a->scalarInput[0]));
        a->scalarOutputCount = 1;
        return kIOReturnSuccess;
    case REALMLX5_DEVX_MEMORY_ADD: {
        // Flags: bit 0 writable; bits 8-15 the largest page size to describe
        // the memory with (log2), or 0 for the largest that fits.
        if (a->scalarInputCount != 3 || a->scalarOutputCount < 3 || (a->scalarInput[2] & ~0xff01ull))
            return kIOReturnBadArgument;
        // Only the caller's own memory, and only while it is the owner.
        if (current_task() != task_) return kIOReturnNotPermitted;
        uint32_t handle = 0, id = 0, shape[3] = {0, 0, 0};
        a->scalarOutput[0] =
            owner_->userMemoryAdd(token_, task_, a->scalarInput[0], a->scalarInput[1], (a->scalarInput[2] & 1) != 0,
                                  unsigned(a->scalarInput[2] >> 8), handle, id, shape);
        a->scalarOutput[1] = handle;
        a->scalarOutput[2] = id;
        // A caller with room also learns how it was described: page size, entries, offset.
        if (a->scalarOutputCount >= 6) {
            a->scalarOutput[3] = shape[0];
            a->scalarOutput[4] = shape[1];
            a->scalarOutput[5] = shape[2];
            a->scalarOutputCount = 6;
        } else
            a->scalarOutputCount = 3;
        return kIOReturnSuccess;
    }
    case REALMLX5_DEVX_MEMORY_REMOVE:
        if (a->scalarInputCount != 1 || a->scalarOutputCount < 1 || a->scalarInput[0] > 0xffffffffull)
            return kIOReturnBadArgument;
        a->scalarOutput[0] = owner_->userMemoryRemove(token_, uint32_t(a->scalarInput[0]));
        a->scalarOutputCount = 1;
        return kIOReturnSuccess;
    case REALMLX5_DEVX_EVENT_QUEUE: {
        if (a->scalarInputCount || a->scalarOutputCount < 2) return kIOReturnBadArgument;
        uint32_t number = 0;
        a->scalarOutput[0] = owner_->userEventQueue(token_, number);
        a->scalarOutput[1] = number;
        a->scalarOutputCount = 2;
        return kIOReturnSuccess;
    }
    case REALMLX5_DEVX_FLOW_ADD: {
        // The receive interface's handle, the destination address in the low
        // 48 bits (first byte highest), the type.
        if (a->scalarInputCount != 3 || a->scalarOutputCount < 2 || a->scalarInput[0] > 0xffffffffull ||
            (a->scalarInput[1] >> 48) || a->scalarInput[2] > 0xffff)
            return kIOReturnBadArgument;
        uint8_t mac[6];
        uint32_t flow = 0;
        for (unsigned i = 0; i < 6; ++i)
            mac[i] = uint8_t(a->scalarInput[1] >> (40 - 8 * i));
        a->scalarOutput[0] =
            owner_->userFlowAdd(token_, uint32_t(a->scalarInput[0]), mac, uint16_t(a->scalarInput[2]), flow);
        a->scalarOutput[1] = flow;
        a->scalarOutputCount = 2;
        return kIOReturnSuccess;
    }
    case REALMLX5_DEVX_PORT: {
        if (a->scalarInputCount || a->scalarOutputCount < 1 || a->structureOutputDescriptor || !a->structureOutput ||
            a->structureOutputSize < sizeof(realmlx5_devx_port))
            return kIOReturnBadArgument;
        cx5_native::AppleProvider::UserPort port;
        a->scalarOutput[0] = owner_->userPort(token_, port);
        a->scalarOutputCount = 1;
        realmlx5_devx_port reply{};
        memcpy(reply.mac, port.mac, 6);
        reply.mtu = port.mtu;
        reply.rate_mbps = port.rate_mbps;
        reply.carrier = port.carrier;
        reply.active = port.active;
        reply.pause = port.pause;
        reply.pause_each = uint8_t(port.pause_known ? REALMLX5_DEVX_PAUSE_KNOWN |
                                                          (port.pause_receive ? REALMLX5_DEVX_PAUSE_RECEIVE : 0) |
                                                          (port.pause_transmit ? REALMLX5_DEVX_PAUSE_TRANSMIT : 0)
                                                    : 0);
        memcpy(a->structureOutput, &reply, sizeof(reply));
        a->structureOutputSize = sizeof(reply);
        return kIOReturnSuccess;
    }
    case REALMLX5_DEVX_PORT_COUNTERS: {
        if (a->scalarInputCount || a->scalarOutputCount < 1 || a->structureOutputDescriptor || !a->structureOutput ||
            a->structureOutputSize < sizeof(realmlx5_devx_port_counters))
            return kIOReturnBadArgument;
        static_assert(sizeof(realmlx5_devx_port_counters) == 8 * cx5_native::Hca::port_counter_count,
                      "one word per counter");
        realmlx5_devx_port_counters reply{};
        a->scalarOutput[0] = owner_->userPortCounters(token_, reinterpret_cast<uint64_t *>(&reply));
        a->scalarOutputCount = 1;
        memcpy(a->structureOutput, &reply, sizeof(reply));
        a->structureOutputSize = sizeof(reply);
        return kIOReturnSuccess;
    }
    case REALMLX5_DEVX_PORT_DISCARDS: {
        if (a->scalarInputCount || a->scalarOutputCount < 1 || a->structureOutputDescriptor || !a->structureOutput ||
            a->structureOutputSize < sizeof(realmlx5_devx_port_discards))
            return kIOReturnBadArgument;
        static_assert(sizeof(realmlx5_devx_port_discards) == 8 * cx5_native::Hca::port_discard_count,
                      "one word per counter");
        realmlx5_devx_port_discards reply{};
        a->scalarOutput[0] = owner_->userPortDiscards(token_, reinterpret_cast<uint64_t *>(&reply));
        a->scalarOutputCount = 1;
        memcpy(a->structureOutput, &reply, sizeof(reply));
        a->structureOutputSize = sizeof(reply);
        return kIOReturnSuccess;
    }
    case REALMLX5_DEVX_PORT_GROUP: {
        if (a->scalarInputCount != 2 || a->scalarOutputCount < 1 || a->structureOutputDescriptor ||
            !a->structureOutput || a->structureOutputSize < cx5_native::Hca::port_group_bytes ||
            a->scalarInput[0] > 0xff || a->scalarInput[1] > 0xff)
            return kIOReturnBadArgument;
        uint8_t reply[cx5_native::Hca::port_group_bytes];
        a->scalarOutput[0] =
            owner_->userPortGroup(token_, uint8_t(a->scalarInput[0]), uint8_t(a->scalarInput[1]), reply);
        a->scalarOutputCount = 1;
        memcpy(a->structureOutput, reply, sizeof(reply));
        a->structureOutputSize = sizeof(reply);
        return kIOReturnSuccess;
    }
    case REALMLX5_DEVX_PORT_ADMIN: {
        constexpr size_t limit = cx5_native::Hca::port_admin_bytes;
        if (a->scalarInputCount || a->scalarOutputCount < 3 || a->structureInputDescriptor ||
            a->structureOutputDescriptor || !a->structureInput || !a->structureOutput ||
            a->structureInputSize > limit || a->structureOutputSize < 16)
            return kIOReturnBadArgument;
        const size_t out_bytes = (a->structureOutputSize > limit ? limit : a->structureOutputSize) & ~size_t(3);
        uint8_t request[limit] = {}, reply[limit] = {};
        uint32_t device_status = 0, syndrome = 0;
        memcpy(request, a->structureInput, a->structureInputSize);
        // What changes the port is root's, as the interface's MTU is.
        const bool root =
            IOUserClient::clientHasPrivilege(current_task(), kIOClientPrivilegeAdministrator) == kIOReturnSuccess;
        a->scalarOutput[0] = owner_->userPortAdmin(token_, request, a->structureInputSize, reply, out_bytes, root,
                                                   device_status, syndrome);
        a->scalarOutput[1] = device_status;
        a->scalarOutput[2] = syndrome;
        a->scalarOutputCount = 3;
        memcpy(a->structureOutput, reply, out_bytes);
        a->structureOutputSize = uint32_t(out_bytes);
        return kIOReturnSuccess;
    }
    case REALMLX5_DEVX_MODULE_READ: {
        if (a->scalarInputCount != 4 || a->scalarOutputCount < 2 || a->structureOutputDescriptor ||
            !a->structureOutput || a->scalarInput[0] > 0xff || a->scalarInput[1] > 0xff || a->scalarInput[2] > 0xffff ||
            !a->scalarInput[3] || a->scalarInput[3] > cx5_native::Hca::module_read_limit ||
            a->structureOutputSize < a->scalarInput[3])
            return kIOReturnBadArgument;
        uint8_t reply[cx5_native::Hca::module_read_limit] = {};
        uint8_t module_status = 0;
        const uint8_t length = uint8_t(a->scalarInput[3]);
        a->scalarOutput[0] = owner_->userModuleRead(token_, uint8_t(a->scalarInput[0]), uint8_t(a->scalarInput[1]),
                                                    uint16_t(a->scalarInput[2]), length, reply, module_status);
        a->scalarOutput[1] = module_status;
        a->scalarOutputCount = 2;
        memcpy(a->structureOutput, reply, length);
        a->structureOutputSize = length;
        return kIOReturnSuccess;
    }
    case REALMLX5_DEVX_RATE_ADD: {
        if (a->scalarInputCount || a->scalarOutputCount < 2 || a->structureInputDescriptor || !a->structureInput ||
            a->structureInputSize != cx5_native::Hca::rate_context_bytes)
            return kIOReturnBadArgument;
        uint32_t index = 0;
        a->scalarOutput[0] = owner_->userRateAdd(token_, static_cast<const uint8_t *>(a->structureInput), index);
        a->scalarOutput[1] = index;
        a->scalarOutputCount = 2;
        return kIOReturnSuccess;
    }
    case REALMLX5_DEVX_RATE_REMOVE:
        if (a->scalarInputCount != 1 || a->scalarOutputCount < 1 || a->scalarInput[0] > 0xffff)
            return kIOReturnBadArgument;
        a->scalarOutput[0] = owner_->userRateRemove(token_, uint32_t(a->scalarInput[0]));
        a->scalarOutputCount = 1;
        return kIOReturnSuccess;
    case REALMLX5_DEVX_PAUSE:
        if (a->scalarInputCount != 2 || a->scalarOutputCount < 1 || a->scalarInput[0] > 1 || a->scalarInput[1] > 1)
            return kIOReturnBadArgument;
        a->scalarOutput[0] = owner_->userPause(token_, a->scalarInput[0] != 0, a->scalarInput[1] != 0);
        a->scalarOutputCount = 1;
        return kIOReturnSuccess;
    case REALMLX5_DEVX_MATCH_ADD: {
        // The receive interface's handle, and optionally whether the rule
        // goes ahead of the port's own, and then what else it does and a
        // flow counter's handle, and then which counter of that object;
        // the mask, then the value.
        if ((a->scalarInputCount != 1 && a->scalarInputCount != 2 && a->scalarInputCount != 4 &&
             a->scalarInputCount != 5) ||
            a->scalarOutputCount < 2 || a->scalarInput[0] > 0xffffffffull ||
            (a->scalarInputCount >= 2 && a->scalarInput[1] > 1) ||
            (a->scalarInputCount >= 4 && (a->scalarInput[2] > 0xffffffffull || a->scalarInput[3] > 0xffffffffull)) ||
            (a->scalarInputCount == 5 && a->scalarInput[4] > 0xffffffffull) || a->structureInputDescriptor ||
            !a->structureInput || a->structureInputSize != 2 * cx5::ethernet_match_bytes)
            return kIOReturnBadArgument;
        const auto *match = static_cast<const uint8_t *>(a->structureInput);
        uint32_t flow = 0;
        a->scalarOutput[0] =
            owner_->userMatchAdd(token_, uint32_t(a->scalarInput[0]), match, match + cx5::ethernet_match_bytes, flow,
                                 a->scalarInputCount >= 2 && a->scalarInput[1] == 1,
                                 a->scalarInputCount >= 4 ? uint32_t(a->scalarInput[2]) : 0,
                                 a->scalarInputCount >= 4 ? uint32_t(a->scalarInput[3]) : 0,
                                 a->scalarInputCount == 5 ? uint32_t(a->scalarInput[4]) : 0);
        a->scalarOutput[1] = flow;
        a->scalarOutputCount = 2;
        return kIOReturnSuccess;
    }
    case REALMLX5_DEVX_MATCH_REMOVE:
        if (a->scalarInputCount != 1 || a->scalarOutputCount < 1 || a->scalarInput[0] > 0xffffffffull)
            return kIOReturnBadArgument;
        a->scalarOutput[0] = owner_->userMatchRemove(token_, uint32_t(a->scalarInput[0]));
        a->scalarOutputCount = 1;
        return kIOReturnSuccess;
    case REALMLX5_DEVX_TRANSMIT_ADD: {
        // A send queue's handle and a transmit flow table's.
        if (a->scalarInputCount != 2 || a->scalarOutputCount < 2 || a->scalarInput[0] > 0xffffffffull ||
            a->scalarInput[1] > 0xffffffffull)
            return kIOReturnBadArgument;
        uint32_t flow = 0;
        a->scalarOutput[0] =
            owner_->userTransmitAdd(token_, uint32_t(a->scalarInput[0]), uint32_t(a->scalarInput[1]), flow);
        a->scalarOutput[1] = flow;
        a->scalarOutputCount = 2;
        return kIOReturnSuccess;
    }
    case REALMLX5_DEVX_TRANSMIT_REMOVE:
        if (a->scalarInputCount != 1 || a->scalarOutputCount < 1 || a->scalarInput[0] > 0xffffffffull)
            return kIOReturnBadArgument;
        a->scalarOutput[0] = owner_->userTransmitRemove(token_, uint32_t(a->scalarInput[0]));
        a->scalarOutputCount = 1;
        return kIOReturnSuccess;
    case REALMLX5_DEVX_ICM_ALLOC: {
        if (a->scalarInputCount != 2 || a->scalarOutputCount < 3 || a->scalarInput[0] > 1 || a->scalarInput[1] > 63)
            return kIOReturnBadArgument;
        uint32_t handle = 0;
        uint64_t address = 0;
        a->scalarOutput[0] =
            owner_->userIcmAlloc(token_, uint32_t(a->scalarInput[0]), uint32_t(a->scalarInput[1]), handle, address);
        a->scalarOutput[1] = handle;
        a->scalarOutput[2] = address;
        a->scalarOutputCount = 3;
        return kIOReturnSuccess;
    }
    case REALMLX5_DEVX_ICM_KEY: {
        if (a->scalarInputCount != 2 || a->scalarOutputCount < 3 || a->scalarInput[0] > 0xffffffffull ||
            a->scalarInput[1] > 0xffffffffull)
            return kIOReturnBadArgument;
        uint32_t handle = 0, key = 0;
        a->scalarOutput[0] =
            owner_->userIcmKey(token_, uint32_t(a->scalarInput[0]), uint32_t(a->scalarInput[1]), handle, key);
        a->scalarOutput[1] = handle;
        a->scalarOutput[2] = key;
        a->scalarOutputCount = 3;
        return kIOReturnSuccess;
    }
    case REALMLX5_DEVX_STEERING:
        if (a->scalarInputCount || a->scalarOutputCount < 1) return kIOReturnBadArgument;
        a->scalarOutput[0] = owner_->userSteer(token_);
        a->scalarOutputCount = 1;
        return kIOReturnSuccess;
    case REALMLX5_DEVX_WATCH: {
        if (a->scalarInputCount != 2 || a->scalarOutputCount < 1 || a->scalarInput[0] > 0xffffff ||
            a->scalarInput[1] > 1)
            return kIOReturnBadArgument;
        a->scalarOutput[0] = owner_->userWatch(token_, uint32_t(a->scalarInput[0]), a->scalarInput[1] != 0);
        a->scalarOutputCount = 1;
        return kIOReturnSuccess;
    }
    case REALMLX5_DEVX_CLAIM:
    case REALMLX5_DEVX_RELEASE: {
        // A claim may carry one input of flags; no input is no flags.
        const bool claim = selector == REALMLX5_DEVX_CLAIM;
        if (a->scalarInputCount > (claim ? 1u : 0u) || a->scalarOutputCount < 1) return kIOReturnBadArgument;
        const uint64_t flags = a->scalarInputCount ? a->scalarInput[0] : 0;
        if (flags & ~uint64_t(REALMLX5_DEVX_CLAIM_LACP)) return kIOReturnBadArgument;
        a->scalarOutput[0] =
            claim ? owner_->userClaim(token_, (flags & REALMLX5_DEVX_CLAIM_LACP) != 0) : owner_->userRelease(token_);
        a->scalarOutputCount = 1;
        return kIOReturnSuccess;
    }
    case REALMLX5_DEVX_CLOCK: {
        if (a->scalarInputCount || a->scalarOutputCount < 2) return kIOReturnBadArgument;
        uint64_t ticks = 0;
        a->scalarOutput[0] = owner_->userClock(token_, ticks);
        a->scalarOutput[1] = ticks;
        a->scalarOutputCount = 2;
        return kIOReturnSuccess;
    }
    case REALMLX5_DEVX_SHARE:
        // The name another root process's connection attaches by.
        if (a->scalarInputCount || a->scalarOutputCount < 2) return kIOReturnBadArgument;
        a->scalarOutput[0] = REALMLX5_DEVX_OK;
        a->scalarOutput[1] = token_;
        a->scalarOutputCount = 2;
        return kIOReturnSuccess;
    case REALMLX5_DEVX_ATTACH: {
        // This connection gives up its own, still empty, channel for the
        // one named. Refused once it has mapped a page or asked for events:
        // those belong to the channel it would be leaving.
        if (a->scalarInputCount != 1 || a->scalarOutputCount < 1) return kIOReturnBadArgument;
        bool used = events_set_;
        IOLockLock(pages_lock_);
        for (const auto &page : pages_)
            used |= page.memory != nullptr;
        IOLockUnlock(pages_lock_);
        uint32_t status = REALMLX5_DEVX_REFUSED;
        if (!used && a->scalarInput[0] != token_) {
            status = owner_->userAttach(a->scalarInput[0]);
            if (status == 0) {
                (void)owner_->userClose(token_);
                token_ = a->scalarInput[0];
            }
        }
        a->scalarOutput[0] = status;
        a->scalarOutputCount = 1;
        return kIOReturnSuccess;
    }
    case REALMLX5_DEVX_EVENTS: {
        // An asynchronous call: its port is where events are sent from now on.
        // One optional input: 1 for completions only.
        if (a->scalarInputCount > 1 || (a->scalarInputCount && a->scalarInput[0] > 1) || a->scalarOutputCount < 1 ||
            !a->asyncWakePort || !a->asyncReference || a->asyncReferenceCount != kOSAsyncRef64Count)
            return kIOReturnBadArgument;
        // A call that returns success owns the port right in the reference;
        // one that is not kept is given back here.
        OSAsyncReference64 reference;
        memcpy(reference, a->asyncReference, sizeof(reference));
        uint32_t status = REALMLX5_DEVX_REFUSED;
        if (!events_set_) {
            // In place before the driver may call event().
            memcpy(events_, reference, sizeof(events_));
            completions_only_ = a->scalarInputCount && a->scalarInput[0] == 1;
            status = owner_->userEvents(token_, event, this);
            if (status == 0) events_set_ = true;
        }
        if (status != 0) (void)releaseAsyncReference64(reference);
        a->scalarOutput[0] = status;
        a->scalarOutputCount = 1;
        return kIOReturnSuccess;
    }
    case REALMLX5_DEVX_FLOW_REMOVE:
        if (a->scalarInputCount != 1 || a->scalarOutputCount < 1 || a->scalarInput[0] > 0xffffffffull)
            return kIOReturnBadArgument;
        a->scalarOutput[0] = owner_->userFlowRemove(token_, uint32_t(a->scalarInput[0]));
        a->scalarOutputCount = 1;
        return kIOReturnSuccess;
    default: return kIOReturnUnsupported;
    }
}
