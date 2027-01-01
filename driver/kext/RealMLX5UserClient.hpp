// SPDX-License-Identifier: Apache-2.0
#pragma once
// The connection a root process opens on a port to issue its own firmware
// commands (driver/common/cx5_user_command.hpp, driver/abi/realmlx5_devx.h).
// Opening it opens one command channel; closing it, or the process dying,
// destroys whatever the process created.
#include <IOKit/IOUserClient.h>

class RealMLX5CX5Native;

class RealMLX5UserClient : public IOUserClient {
OSDeclareDefaultStructors(RealMLX5UserClient) public
    : bool initWithTask(task_t owningTask, void *securityID, UInt32 type, OSDictionary *properties) override;
    bool start(IOService *provider) override;
    void free() override;
    void stop(IOService *provider) override;
    IOReturn clientClose() override;
    IOReturn clientDied() override;
    // The memory type is the handle of a doorbell page this connection allocated.
    IOReturn clientMemoryForType(UInt32 type, IOOptionBits *options, IOMemoryDescriptor **memory) override;
    IOReturn externalMethod(uint32_t selector, IOExternalMethodArguments *arguments, IOExternalMethodDispatch *dispatch,
                            OSObject *target, void *reference) override;
    // Whether an administrator opened it; set by the port before start.
    bool privileged_ = false;

private:
    void close_channel();
    IOReturn command(IOExternalMethodArguments *arguments);
    RealMLX5CX5Native *owner_ = nullptr;
    task_t task_ = nullptr; // the process: its memory is what gets pinned
    uint64_t token_ = 0;
    // One descriptor per mapped doorbell page, kept for the life of the
    // connection: the kernel finds a mapping to remove by asking for the
    // memory again and expects the same object back.
    // As many as a process with a worker a thread may hold; each is one
    // descriptor and one page of the card's doorbell space.
    static constexpr unsigned page_limit = 128;
    struct Page {
        uint32_t handle = 0;
        IOMemoryDescriptor *memory = nullptr;
    };
    Page pages_[page_limit];
    IOLock *pages_lock_ = nullptr;
    // Where completion events go, once the process asked for them.
    OSAsyncReference64 events_{};
    bool events_set_ = false;
    bool completions_only_ = false; // asked with the events: nothing about the port or a queue pair
    static void event(void *self, uint32_t cqn);
};
