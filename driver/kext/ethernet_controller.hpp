// SPDX-License-Identifier: Apache-2.0
// The IOKit classes of the Ethernet service: the controller and the interface
// macOS's networking family attaches to an enN name.
#pragma once
#include <IOKit/network/IOEthernetController.h>
#include <IOKit/network/IOEthernetInterface.h>
#include <IOKit/network/IONetworkMedium.h>
#include <net/if.h>
#include <IOKit/IOLib.h>
#include "cx5_ethernet_frame.hpp"
#include "managed_media.hpp"
#include "managed_mtu_gate.hpp"

class RealMLX5CX5Native;

namespace cx5_native {
class RdmaNetwork;
class RealMLX5EthernetInterface : public IOEthernetInterface {
OSDeclareDefaultStructors(RealMLX5EthernetInterface) public : bool init(IONetworkController *) override;
    const char *getNamePrefix() const override;
    bool initIfnetParams(struct ifnet_init_params *) override;
    bool setMaxTransferUnit(UInt32) override;
    IOReturn attachToDataLinkLayer(IOOptionBits, void *) override;
    void detachFromDataLinkLayer(IOOptionBits, void *) override;
    SInt32 performCommand(IONetworkController *, unsigned long, void *, void *) override;
    void free() override;
    ifnet_t copyAttachmentReference();
    bool attachmentMatches(ifnet_t);
    bool mtuAvailable() const;
    bool mtuFenced() const { return __atomic_load_n(&mtu_power_fenced_, __ATOMIC_ACQUIRE); }
    IOReturn controllerWillChangePowerState(IONetworkController *, IOPMPowerFlags, UInt32, IOService *) override;

private:
    IOLock *attachment_lock_ = nullptr;
    ifnet_t attached_ifnet_ = nullptr;
    bool attached_ = false;
    bool mtu_power_fenced_ = false;
    bool detaching_ = false;
    thread_t attaching_thread_ = nullptr;
};

class RealMLX5EthernetController : public IOEthernetController {
OSDeclareDefaultStructors(RealMLX5EthernetController) public : bool init(OSDictionary *) override;
    bool initWithOwner(RealMLX5CX5Native *, const uint8_t[6], uint16_t);
    bool start(IOService *) override;
    void stop(IOService *) override;
    void free() override;
    IOWorkLoop *getWorkLoop() const override;
    bool createWorkLoop() override;
    UInt32 getFeatures() const override;
    IOReturn enable(IONetworkInterface *) override;
    IOReturn disable(IONetworkInterface *) override;
    UInt32 outputPacket(mbuf_t, void *) override;
    IOReturn getHardwareAddress(IOEthernetAddress *) override;
    IOReturn setHardwareAddress(const IOEthernetAddress *) override;
    IOReturn getMaxPacketSize(UInt32 *) const override;
    IOReturn getMinPacketSize(UInt32 *) const override;
    IOReturn setMaxPacketSize(UInt32) override;
    IOReturn selectMedium(const IONetworkMedium *) override;
    IOReturn selectMediaType(IOMediumType);
    bool mediaStale() const { return __atomic_load_n(&media_stale_, __ATOMIC_ACQUIRE); }
    uint64_t mediaGeneration() const { return __atomic_load_n(&media_generation_, __ATOMIC_ACQUIRE); }
    IOReturn getPacketFilters(const OSSymbol *, UInt32 *) const override;
    IOReturn getPacketFilters(UInt32 *) const override;
    IOReturn getChecksumSupport(UInt32 *, UInt32, bool) override;
    IOReturn setMulticastMode(bool) override;
    IOReturn setMulticastList(IOEthernetAddress *, UInt32) override;
    IOReturn setPromiscuousMode(bool) override;
    IONetworkInterface *createInterface() override;
    bool configureInterface(IONetworkInterface *) override;
    bool shutdown();
    void publishInterface();
    // Ask Apple's network family to run input on the calling thread. Only valid
    // before the interface is published; false leaves ordinary input in place.
    bool requestSynchronousInput();
    SInt32 changeMtu(RealMLX5EthernetInterface *, ifnet_t, int);
    // From the interface's ioctl thread: the port takes the address, then
    // getHardwareAddress and setHardwareAddress answer with it.
    SInt32 changeAddress(const uint8_t mac[6]);
    SInt32 changeSpeed(uint32_t offer); // caller holds a callback pin
    bool availableForMtu(RealMLX5EthernetInterface *, ifnet_t) const;
    ManagedPacketGate packets;
    void bindManaged(RdmaNetwork *network) { network_ = network; }
    uint64_t adminState() const { return admin_.state(); }
    bool downPending() const { return admin_.pendingDown(); }
    bool txOpen() const { return (adminState() & 3) == 3; }
    void closeTx() { admin_.stopTx(); }
    bool openTxAt(uint64_t intent) { return !callbacksClosed() && !packets.stopped() && admin_.openAt(intent); }
    bool callbacksClosed() const { return __atomic_load_n(&callbacks_closed_, __ATOMIC_SEQ_CST); }
    // Frames from the stack freed before they reached the send path: the
    // callbacks were closed, or the packet gate or the admin state said no.
    uint64_t outputClosed() const { return __atomic_load_n(&output_closed_, __ATOMIC_RELAXED); }
    uint64_t outputGated() const { return __atomic_load_n(&output_gated_, __ATOMIC_RELAXED); }
    uint64_t output_closed_ = 0, output_gated_ = 0;
    // Frames the stack sent while the packet gate was fenced for an MTU
    // change. They are kept, in order and up to hold_limit, and sent when the
    // gate opens again: freed, they are a run of data each connection has to
    // find missing by its timers.
    static constexpr uint32_t hold_limit = 8192;
    bool holdPacket(mbuf_t packet, uint64_t intent);
    void releaseHeld(bool send);
    uint64_t outputHeld() const { return __atomic_load_n(&output_held_, __ATOMIC_RELAXED); }
    uint64_t outputHeldSent() const { return __atomic_load_n(&output_held_sent_, __ATOMIC_RELAXED); }
    IOSimpleLock *hold_lock_ = nullptr;
    mbuf_t hold_head_ = nullptr, hold_tail_ = nullptr;
    uint32_t hold_count_ = 0;
    uint64_t output_held_ = 0, output_held_sent_ = 0;
    void revoke() {
        __atomic_store_n(&callbacks_closed_, true, __ATOMIC_SEQ_CST);
        packets.close();
        admin_.close();
    }
    // Raise, then read: revoke sets the flag and then waits for no pins.
    bool pinCallback() {
        const unsigned shard = cx5::PinShards::here();
        callback_pins_.raise(shard);
        if (!callbacksClosed()) return true;
        callback_pins_.lower(shard);
        return false;
    }
    void unpinCallback() { callback_pins_.lower(); }
    bool drainCallbacks(unsigned timeout_ms) {
        revoke();
        for (unsigned i = 0;; ++i) {
            if (callback_pins_.idle() && packets.drained()) return true;
            if (i == timeout_ms) return false;
            IOSleep(1);
        }
    }
    void waitForCallbacks();
    bool setLink(bool active, ManagedMedia media = {});
    bool takePinnedName(char *, size_t);
    void releasePinned();
    bool pinnedAttachmentLive() const;
    const void *pinnedIfnet() const { return pinned_ifnet_; }
    uint32_t pinnedIndex() const { return pinned_index_; }

private:
    RealMLX5CX5Native *owner_ = nullptr;
    IONetworkInterface *interface_ = nullptr;
    bool updateMedia(ManagedMedia);
    // Keep the Automatic-only source for withdrawal even under allocation
    // pressure. The published copy owns negotiated_. Only the link publisher
    // replaces it; selection can race on the controller or ioctl thread.
    OSDictionary *automatic_choices_ = nullptr;
    const IONetworkMedium *automatic_ = nullptr, *negotiated_ = nullptr;
    // The speeds a user may ask for, as last learned from the port, what
    // was published of them, and the medium a user asked for (0: none).
    uint32_t capable_ = 0, media_flags_ = 0, published_capable_ = 0, published_flags_ = 0;
    uint8_t connector_ = 0;
    IOMediumType forced_type_ = 0;
    IOLock *media_lock_ = nullptr;
    uint64_t media_generation_ = 0;
    bool media_stale_ = false;
    IOWorkLoop *workloop_ = nullptr;
    RdmaNetwork *network_ = nullptr;
    ManagedAdminGate admin_{};
    // Callbacks in progress, each thread on its own counter, and whether
    // new ones are refused.
    cx5::PinShards callback_pins_;
    bool callbacks_closed_ = false;
    bool shutdown_started_ = false;
    bool shutdown_done_ = false;
    ifnet_t pinned_ifnet_ = nullptr;
    uint32_t pinned_index_ = 0;
    char pinned_name_[IFNAMSIZ]{};
    uint8_t mac_[6]{};
    uint16_t mtu_ = 9000;
    bool started_ = false;
};
} // namespace cx5_native
