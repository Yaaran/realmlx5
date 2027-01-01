// SPDX-License-Identifier: Apache-2.0
// The Ethernet controller and interface macOS's networking family sees
// (RealMLX5EthernetController, RealMLX5EthernetInterface): attachment, the
// work loop, interface parameters, and the calls macOS makes for MTU, media,
// addresses and packet output, which are passed on to the port.
#include "ethernet_controller.hpp"
#include "rdma_network.hpp"
#include <IOKit/IOBSD.h>
#include <IOKit/IOLib.h>
#include <ptrauth.h>
#include "apple_build.hpp"
#include <net/if.h>
#include <net/if_types.h>
#include <sys/errno.h>
#include <sys/sockio.h>
#include <sys/kpi_mbuf.h>
#include <kern/thread.h>
#include <string.h>

// IONetworkInterface::configureSynchronousInput() is not in the public header
// and the auxiliary collection does not bind it for this driver: a weak import
// is pointed at gOSKextUnresolved, and OSKextSymbolIsResolved() does not
// detect that here (calling it panicked on 27.3.1). So it is located like the
// LRO setters: at a fixed distance from a function this driver already
// imports from the same Apple kext, and only if every instruction up to its
// flag write matches build 26C91.
extern "C" void realmlx5_networking_anchor(void) __asm__("__ZN18IONetworkInterface15flushInputQueueEv");
namespace {
constexpr uintptr_t sync_input_delta = 0x4368;
const uint8_t sync_input_code[56] = {
    0x5f, 0x24, 0x03, 0xd5, 0x7f, 0x23, 0x03, 0xd5, 0xf4, 0x4f, 0xbe, 0xa9, 0xfd, 0x7b, 0x01, 0xa9, 0xfd, 0x43, 0x00,
    0x91, 0xf3, 0x03, 0x00, 0xaa, 0x00, 0x4c, 0x40, 0xf9, 0x2c, 0x20, 0x00, 0x94, 0x68, 0x86, 0x40, 0xf9, 0x09, 0x91,
    0x40, 0xb9, 0xa9, 0x00, 0x00, 0x37, 0x14, 0x00, 0x80, 0x52, 0x29, 0x01, 0x1b, 0x32, 0x09, 0x91, 0x00, 0xb9};
} // namespace

namespace cx5_native {
OSDefineMetaClassAndStructors(RealMLX5EthernetInterface, IOEthernetInterface)
    OSDefineMetaClassAndStructors(RealMLX5EthernetController, IOEthernetController)

        bool RealMLX5EthernetInterface::init(IONetworkController *controller) {
    if (!controller || !IOEthernetInterface::init(controller)) return false;
    attachment_lock_ = IOLockAlloc();
    return attachment_lock_ != nullptr;
}
ifnet_t RealMLX5EthernetInterface::copyAttachmentReference() {
    if (!attachment_lock_) return nullptr;
    IOLockLock(attachment_lock_);
    ifnet_t pin = attached_ifnet_;
    if (pin && ifnet_reference(pin) != 0) pin = nullptr;
    IOLockUnlock(attachment_lock_);
    return pin;
}
bool RealMLX5EthernetInterface::attachmentMatches(ifnet_t pin) {
    if (!attachment_lock_) return false;
    IOLockLock(attachment_lock_);
    const bool same = pin && attached_ifnet_ == pin;
    IOLockUnlock(attachment_lock_);
    return same;
}
bool RealMLX5EthernetInterface::mtuAvailable() const {
    return !__atomic_load_n(&mtu_power_fenced_, __ATOMIC_ACQUIRE) && !isInactive() &&
           !(getInterfaceState() & kIONetworkInterfaceDisabledState);
}
IOReturn RealMLX5EthernetInterface::controllerWillChangePowerState(IONetworkController *controller,
                                                                   IOPMPowerFlags flags, UInt32 state,
                                                                   IOService *maker) {
    // This lab driver has no verified recovery from a real power loss.
    // Never reuse this attachment's change authority after such a notice.
    if (!(flags & kIOPMDeviceUsable)) {
        __atomic_store_n(&mtu_power_fenced_, true, __ATOMIC_RELEASE);
        auto *owner = OSDynamicCast(RealMLX5EthernetController, controller);
        if (owner) owner->revoke();
    }
    return IOEthernetInterface::controllerWillChangePowerState(controller, flags, state, maker);
}
void RealMLX5EthernetInterface::free() {
    if (attached_ifnet_) {
        ifnet_release(attached_ifnet_);
        attached_ifnet_ = nullptr;
    }
    if (attachment_lock_) {
        IOLockFree(attachment_lock_);
        attachment_lock_ = nullptr;
    }
    IOEthernetInterface::free();
}
const char *RealMLX5EthernetInterface::getNamePrefix() const {
    return "en";
}
bool RealMLX5EthernetInterface::initIfnetParams(struct ifnet_init_params *params) {
    if (!params || !IOEthernetInterface::initIfnetParams(params)) return false;
    params->family = IFNET_FAMILY_ETHERNET;
    params->type = IFT_ETHER;
    return true;
}
bool RealMLX5EthernetInterface::setMaxTransferUnit(UInt32 mtu) {
    if (mtu < 1280 || mtu > 9000) return false;
    if (attachment_lock_) {
        IOLockLock(attachment_lock_);
        const bool attached = attached_ifnet_ != nullptr;
        const UInt32 current = attached ? ifnet_mtu(attached_ifnet_) : 0;
        IOLockUnlock(attachment_lock_);
        if (attached) return mtu == current;
    }
    return IONetworkInterface::setMaxTransferUnit(mtu);
}
IOReturn RealMLX5EthernetInterface::attachToDataLinkLayer(IOOptionBits options, void *parameter) {
    __atomic_store_n(&attaching_thread_, current_thread(), __ATOMIC_RELEASE);
    const IOReturn status = IOEthernetInterface::attachToDataLinkLayer(options, parameter);
    if (status != kIOReturnSuccess) {
        __atomic_store_n(&attaching_thread_, nullptr, __ATOMIC_RELEASE);
        return status;
    }
    ifnet_t pin = getIfnet();
    if (!pin || !attachment_lock_ || ifnet_reference(pin) != 0) {
        __atomic_store_n(&attaching_thread_, nullptr, __ATOMIC_RELEASE);
        IOEthernetInterface::detachFromDataLinkLayer(options, parameter);
        return kIOReturnError;
    }
    IOLockLock(attachment_lock_);
    if (attached_ifnet_) ifnet_release(attached_ifnet_);
    attached_ifnet_ = pin;
    attached_ = true;
    IOLockUnlock(attachment_lock_);
    __atomic_store_n(&attaching_thread_, nullptr, __ATOMIC_RELEASE);
    return status;
}
void RealMLX5EthernetInterface::detachFromDataLinkLayer(IOOptionBits options, void *parameter) {
    if (__atomic_exchange_n(&detaching_, true, __ATOMIC_ACQ_REL)) return;
    __atomic_store_n(&mtu_power_fenced_, true, __ATOMIC_RELEASE);
    // This entry may precede the PCI owner's termination. A BSD reference
    // preserves storage, not the class queues needed by a TSO setter. Shut
    // both gates here and never run superclass detach beneath a live user.
    auto *owner = OSDynamicCast(RealMLX5EthernetController, getController());
    if (owner) owner->waitForCallbacks();
    ifnet_t pin = nullptr;
    if (attachment_lock_) {
        IOLockLock(attachment_lock_);
        pin = attached_ifnet_;
        attached_ifnet_ = nullptr;
        attached_ = false;
        IOLockUnlock(attachment_lock_);
    }
    if (pin) ifnet_release(pin);
    IOEthernetInterface::detachFromDataLinkLayer(options, parameter);
}
// The interface's ioctls. Media, MTU, capabilities, the alternate MTU a
// VLAN asks for and the link address are answered here; everything else
// goes to IOEthernetInterface. Returns an errno.
SInt32 RealMLX5EthernetInterface::performCommand(IONetworkController *controller, unsigned long cmd, void *arg0,
                                                 void *arg1) {
    auto *ifr = static_cast<struct ifreq *>(arg1);
    // DLIL translates extended GETs to SIOCGIFMEDIA (group i, ordinal
    // 56). Match both pointer widths without depending on a private layout.
    // The inherited GET copies the dictionary and link properties separately.
    // Reject a mixed snapshot or a stale list without locking over copyout
    // or waiting on a publisher that can synchronously call back here.
    if (IOCBASECMD(cmd) == _IOC(IOC_INOUT, 'i', 56, 0)) {
        auto *owner = OSDynamicCast(RealMLX5EthernetController, controller);
        if (!owner || !owner->pinCallback()) return ENXIO;
        SInt32 result = EAGAIN;
        const uint64_t generation = owner->mediaGeneration();
        if (!(generation & 1) && !owner->mediaStale()) {
            result = IOEthernetInterface::performCommand(controller, cmd, arg0, arg1);
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (generation != owner->mediaGeneration()) result = EAGAIN;
        }
        owner->unpinCallback();
        return result;
    }
    if (cmd == SIOCSIFMEDIA) {
        // The inherited partial-match fallback can turn a half-duplex or
        // different pause request into a successful full-duplex selection.
        if (!ifr) return EINVAL;
        auto *owner = OSDynamicCast(RealMLX5EthernetController, controller);
        if (!owner || !arg0 || arg0 != getIfnet() || !mtuAvailable()) return ENXIO;
        return errnoFromReturn(owner->selectMediaType(IOMediumType(ifr->ifr_media)));
    }
    const bool managed_cmd = cmd == SIOCSIFMTU || cmd == SIOCSIFCAP || cmd == SIOCSIFALTMTU || cmd == SIOCSIFLLADDR ||
                             cmd == SIOCGIFALTMTU || cmd == SIOCGIFDEVMTU;
    if (!managed_cmd) return IOEthernetInterface::performCommand(controller, cmd, arg0, arg1);
    if (cmd == SIOCSIFMTU) {
        if (!ifr) return EINVAL;
        const int requested = ifr->ifr_mtu; // copy before any wait or narrowing
        if (requested < 1280 || requested > 9000) return EINVAL;
        auto *owner = OSDynamicCast(RealMLX5EthernetController, controller);
        if (!owner || !arg0 || !mtuAvailable()) return ENXIO;
        if (__atomic_load_n(&attaching_thread_, __ATOMIC_ACQUIRE) == current_thread()) return EBUSY;
        return owner->changeMtu(this, static_cast<ifnet_t>(arg0), requested);
    }
    ifnet_t ifp = copyAttachmentReference();
    if (!ifp && cmd == SIOCGIFDEVMTU && arg0 && arg0 == getIfnet() &&
        __atomic_load_n(&attaching_thread_, __ATOMIC_ACQUIRE) && ifnet_reference(static_cast<ifnet_t>(arg0)) == 0)
        ifp = static_cast<ifnet_t>(arg0);
    if (!ifp) return ENXIO;
    auto finish = [&](SInt32 status) {
        ifnet_release(ifp);
        return status;
    };
    if (cmd == SIOCSIFCAP)
        return finish(ifr && uint32_t(ifr->ifr_reqcap) == ifnet_capabilities_enabled(ifp) ? 0 : EOPNOTSUPP);
    if (cmd == SIOCSIFALTMTU) {
        // A VLAN interface asks this of its parent whenever its own MTU is
        // set. The port already carries a frame of its MTU with a tag, so
        // anything up to the MTU needs nothing done.
        return finish(ifr && ifr->ifr_mtu >= 0 && uint32_t(ifr->ifr_mtu) <= ifnet_mtu(ifp) ? 0 : EOPNOTSUPP);
    }
    if (cmd == SIOCSIFLLADDR) {
        if (!ifr) return finish(EINVAL);
        uint8_t mac[6]{};
        if (ifnet_lladdr_copy_bytes(ifp, mac, 6) != 0) return finish(EIO);
        const auto *sa = reinterpret_cast<const struct sockaddr *>(&ifr->ifr_addr);
        if (!sa || sa->sa_len < 6) return finish(EINVAL);
        if (!memcmp(sa->sa_data, mac, 6)) return finish(0);
        // The hardware first, on this thread: the framework's own handler
        // runs gated, asks the controller (which by then has the address)
        // and writes the interface's. An address the framework did not
        // write is taken off the hardware again.
        auto *owner = OSDynamicCast(RealMLX5EthernetController, controller);
        if (!owner) return finish(ENXIO);
        uint8_t next[6];
        memcpy(next, sa->sa_data, 6);
        SInt32 status = owner->changeAddress(next);
        if (status) return finish(status);
        status = IOEthernetInterface::performCommand(controller, cmd, arg0, arg1);
        uint8_t now[6]{};
        if (!status && (ifnet_lladdr_copy_bytes(ifp, now, 6) != 0 || memcmp(now, next, 6))) status = EIO;
        if (status) (void)owner->changeAddress(mac);
        return finish(status);
    }
    if (cmd == SIOCGIFALTMTU) {
        if (!ifr) return finish(EINVAL);
        ifr->ifr_mtu = 0;
        return finish(0);
    }
    if (cmd == SIOCGIFDEVMTU) {
        if (!ifr || !controller || arg0 != ifp) return finish(EINVAL);
        UInt32 frame = 0;
        const IOReturn status = controller->getMaxPacketSize(&frame);
        if (status != kIOReturnSuccess || frame <= 18) return finish(EOPNOTSUPP);
        ifr->ifr_devmtu.ifdm_current = int(ifnet_mtu(ifp));
        ifr->ifr_devmtu.ifdm_min = 1280;
        ifr->ifr_devmtu.ifdm_max = int(frame - 18 < 9000 ? frame - 18 : 9000);
        return finish(0);
    }
    return finish(IOEthernetInterface::performCommand(controller, cmd, arg0, arg1));
}
bool RealMLX5EthernetController::init(OSDictionary *properties) {
    if (!IOEthernetController::init(properties)) return false;
    media_lock_ = IOLockAlloc();
    hold_lock_ = IOSimpleLockAlloc();
    return media_lock_ != nullptr;
}
bool RealMLX5EthernetController::initWithOwner(RealMLX5CX5Native *owner, const uint8_t mac[6], uint16_t mtu) {
    if (!owner || !mac || mtu < 1280 || mtu > 9000 || !init(nullptr)) return false;
    owner_ = owner;
    memcpy(mac_, mac, 6);
    mtu_ = mtu;
    return true;
}
bool RealMLX5EthernetController::createWorkLoop() {
    if (!workloop_) workloop_ = IOWorkLoop::workLoop();
    return workloop_ != nullptr;
}
IOWorkLoop *RealMLX5EthernetController::getWorkLoop() const {
    return workloop_;
}
bool RealMLX5EthernetController::start(IOService *provider) {
    if (!IOEthernetController::start(provider)) return false;
    OSDictionary *mediums = OSDictionary::withCapacity(1);
    IONetworkMedium *medium = IONetworkMedium::medium(kIOMediumEthernetAuto, 0);
    if (!mediums || !medium || medium->getType() != IOMediumType(IFM_ETHER | IFM_AUTO) ||
        !mediums->setObject(medium->getKey(), medium) || !publishMediumDictionary(mediums)) {
        if (mediums) mediums->release();
        if (medium) medium->release();
        shutdown();
        IOEthernetController::stop(provider);
        return false;
    }
    automatic_ = medium;
    medium->release();
    automatic_choices_ = mediums;
    if (!setSelectedMedium(automatic_)) {
        shutdown();
        IOEthernetController::stop(provider);
        return false;
    }
    if (!attachInterface(&interface_, false) || !interface_) {
        shutdown();
        IOEthernetController::stop(provider);
        return false;
    }
    // Bounded default before attachment; the stock stack may probe 1500.
    auto *port = OSDynamicCast(RealMLX5EthernetInterface, interface_);
    if (!port || !port->setMaxTransferUnit(mtu_) || port->getMaxTransferUnit() != mtu_) {
        shutdown();
        IOEthernetController::stop(provider);
        return false;
    }
    started_ = true;
    setLink(false);
    return true;
}
bool RealMLX5EthernetController::requestSynchronousInput() {
    if (!started_ || !interface_ || interface_->getIfnet()) return false;
    // Seen on build 26C91; used on any macOS 27 build, as the rest is.
    if (!supported_build()) return false;
    const uintptr_t anchor = reinterpret_cast<uintptr_t>(
        ptrauth_strip(reinterpret_cast<void *>(&realmlx5_networking_anchor), ptrauth_key_function_pointer));
    if (!anchor) return false;
    const uintptr_t site = anchor + sync_input_delta;
    if (memcmp(reinterpret_cast<const void *>(site), sync_input_code, sizeof sync_input_code)) return false;
    using Fn = IOReturn (*)(IONetworkInterface *);
    auto fn = reinterpret_cast<Fn>(
        ptrauth_sign_unauthenticated(reinterpret_cast<void *>(site), ptrauth_key_function_pointer, 0));
    return fn(interface_) == kIOReturnSuccess;
}
void RealMLX5EthernetController::publishInterface() {
    // The native owner and its independent binding timer are ready before
    // configd can see the new interface. No BSD lookup on this thread.
    if (!pinCallback()) return;
    interface_->registerService();
    unpinCallback();
}
bool RealMLX5EthernetController::availableForMtu(RealMLX5EthernetInterface *port, ifnet_t ifp) const {
    return port && port == interface_ && owner_ && started_ && !isInactive() && !callbacksClosed() &&
           port->mtuAvailable() && port->attachmentMatches(ifp) && port->getIfnet() == ifp;
}
void RealMLX5EthernetController::waitForCallbacks() {
    // Data-link detach has a synchronous completion contract. Wait outside
    // the attachment lock and let the original detach finish on late release.
    if (drainCallbacks(2000)) return;
    setProperty("RealMLX5ControllerDrain", "waiting");
    while (!drainCallbacks(100))
        IOSleep(1);
    setProperty("RealMLX5ControllerDrain", "complete");
}
void RealMLX5EthernetController::stop(IOService *provider) {
    if (!shutdown()) {
        retain();
        setProperty("RealMLX5ControllerDrain", "retained");
        return;
    }
    IOEthernetController::stop(provider);
}
void RealMLX5EthernetController::free() {
    shutdown();
    releaseHeld(false);
    if (hold_lock_) {
        IOSimpleLockFree(hold_lock_);
        hold_lock_ = nullptr;
    }
    if (media_lock_) {
        IOLockFree(media_lock_);
        media_lock_ = nullptr;
    }
    if (workloop_) {
        workloop_->release();
        workloop_ = nullptr;
    }
    IOEthernetController::free();
}
bool RealMLX5EthernetController::shutdown() {
    if (__atomic_load_n(&shutdown_done_, __ATOMIC_ACQUIRE)) return true;
    waitForCallbacks();
    if (__atomic_exchange_n(&shutdown_started_, true, __ATOMIC_ACQ_REL))
        return __atomic_load_n(&shutdown_done_, __ATOMIC_ACQUIRE);
    started_ = false;
    releaseHeld(false);
    releasePinned();
    if (interface_) {
        detachInterface(interface_, true);
        interface_->release();
        interface_ = nullptr;
    }
    automatic_ = negotiated_ = nullptr;
    if (automatic_choices_) {
        automatic_choices_->release();
        automatic_choices_ = nullptr;
    }
    __atomic_store_n(&shutdown_done_, true, __ATOMIC_RELEASE);
    return true;
}
IONetworkInterface *RealMLX5EthernetController::createInterface() {
    auto *interface = new RealMLX5EthernetInterface;
    if (!interface || !interface->init(this)) {
        if (interface) interface->release();
        return nullptr;
    }
    return interface;
}
bool RealMLX5EthernetController::configureInterface(IONetworkInterface *interface) {
    if (!interface || !IOEthernetController::configureInterface(interface)) return false;
    OSString *prefix = OSString::withCString("en");
    if (prefix) {
        interface->setProperty(kIOInterfaceNamePrefix, prefix);
        prefix->release();
    }
    return true;
}
// Take and keep a reference to the interface macOS made for this port,
// after checking it is the one expected (an Ethernet enN with this port's
// address and MTU, found again by its name). `name` receives that name.
bool RealMLX5EthernetController::takePinnedName(char *name, size_t capacity) {
    if (!name || !capacity || pinned_ifnet_) return false;
    auto *port = OSDynamicCast(RealMLX5EthernetInterface, interface_);
    ifnet_t ifp = port ? port->copyAttachmentReference() : nullptr;
    if (!ifp) return false;
    const char *prefix = ifnet_name(ifp);
    const uint32_t unit = ifnet_unit(ifp);
    const uint32_t index = ifnet_index(ifp);
    if (!prefix || strcmp(prefix, "en") || index == 0 || ifnet_type(ifp) != IFT_ETHER || ifnet_addrlen(ifp) != 6 ||
        ifnet_mtu(ifp) != mtu_) {
        ifnet_release(ifp);
        return false;
    }
    char full[IFNAMSIZ]{};
    const int length = snprintf(full, sizeof full, "%s%u", prefix, unit);
    if (length <= 0 || size_t(length) >= sizeof full) {
        ifnet_release(ifp);
        return false;
    }
    uint8_t physical[6]{};
    if (ifnet_lladdr_copy_bytes(ifp, physical, 6) != 0 || memcmp(physical, mac_, 6)) {
        ifnet_release(ifp);
        return false;
    }
    ifnet_t found = nullptr;
    if (ifnet_find_by_name(full, &found) != 0 || found != ifp) {
        if (found) ifnet_release(found);
        ifnet_release(ifp);
        return false;
    }
    if (found) ifnet_release(found);
    if (!port->attachmentMatches(ifp)) {
        ifnet_release(ifp);
        return false;
    }
    pinned_ifnet_ = ifp;
    pinned_index_ = index;
    strlcpy(pinned_name_, full, sizeof pinned_name_);
    strlcpy(name, pinned_name_, capacity);
    return true;
}
bool RealMLX5EthernetController::pinnedAttachmentLive() const {
    auto *port = OSDynamicCast(RealMLX5EthernetInterface, interface_);
    return pinned_ifnet_ && availableForMtu(port, pinned_ifnet_);
}
void RealMLX5EthernetController::releasePinned() {
    if (pinned_ifnet_) {
        ifnet_release(pinned_ifnet_);
        pinned_ifnet_ = nullptr;
    }
    pinned_index_ = 0;
    pinned_name_[0] = '\0';
}
// Publish the link as System Settings shows it: the negotiated medium,
// Automatic, and on a direct-attach cable each speed the port can run.
bool RealMLX5EthernetController::updateMedia(ManagedMedia media) {
    // What the port can run is learned with the link up and kept while it
    // is down, so a speed that did not link can still be changed.
    if (media.capable) {
        capable_ = media.capable;
        connector_ = media.connector;
        media_flags_ = media.flags;
    }
    const bool speeds = capable_ && connector_ == managed_connector_direct;
    if (!mediaStale() && media.type == (negotiated_ ? negotiated_->getType() : 0) &&
        published_capable_ == (speeds ? capable_ : 0) && published_flags_ == (speeds ? media_flags_ : 0))
        return true;

    // Offer the negotiated mode alongside Automatic, and on a direct-attach
    // cable each speed the port can run: choosing one offers the peer that
    // speed alone. The choice outlives a new negotiation.
    auto *choices = (media.type || speeds) ? OSDictionary::withCapacity(8) : nullptr;
    auto *next = media.type ? IONetworkMedium::medium(media.type, media.speed, 0, 1) : nullptr;
    bool built = choices && choices->setObject(automatic_->getKey(), automatic_) &&
                 (!media.type || (next && next->getType() == media.type));
    const IONetworkMedium *forced = nullptr;
    if (built && speeds)
        for (const auto &speed : managed_speeds) {
            if (!(capable_ & (1u << speed.bit))) continue;
            auto *medium =
                IONetworkMedium::medium(media_flags_ | speed.subtype, uint64_t(speed.gbps) * 1000000000ull, 0, 1);
            if (!medium) continue;
            if (choices->setObject(medium->getKey(), medium) && forced_type_ &&
                ((medium->getType() ^ forced_type_) & ~IOMediumType(IFM_FLOW)) == 0)
                forced = medium;
            medium->release();
        }
    // The negotiated medium last: where it is also one of the speeds, the
    // dictionary keeps this object.
    if (built && next) {
        // Putting it there frees the speed's own object of the same type:
        // that object is not looked at again.
        const bool same = forced && forced->getType() == next->getType();
        if (same) forced = nullptr;
        built = choices->setObject(next->getKey(), next);
        if (same && built) forced = next;
    }
    IOLockLock(media_lock_);
    // Selection and dictionary replacement take the framework medium lock
    // internally. Neither issues a link event. The notification below can.
    const bool selected = setSelectedMedium(automatic_);
    const bool exact = selected && built && publishMediumDictionary(choices);
    const bool current =
        exact || (publishMediumDictionary(automatic_choices_) && (selected || setSelectedMedium(automatic_)));
    if (exact && forced) (void)setSelectedMedium(forced);
    published_capable_ = exact && speeds ? capable_ : 0;
    published_flags_ = exact && speeds ? media_flags_ : 0;
    negotiated_ = exact ? next : nullptr;
    __atomic_store_n(&media_stale_, !current, __ATOMIC_RELEASE);
    IOLockUnlock(media_lock_);
    if (next) next->release();
    if (choices) choices->release();
    return current && (!media.type || exact);
}
bool RealMLX5EthernetController::setLink(bool active, ManagedMedia media) {
    if (!pinCallback()) return false;
    if (!active) media = {};
    // Single writer: initial publication precedes polling; termination joins
    // both. The odd interval includes both dictionary and property changes.
    __atomic_fetch_add(&media_generation_, 1, __ATOMIC_ACQ_REL);
    const bool published = updateMedia(media);
    // Drop the selection lock before the synchronous interface notification.
    const auto *current = negotiated_ ? negotiated_ : automatic_;
    const bool ok = setLinkStatus(kIONetworkLinkValid | (active ? kIONetworkLinkActive : 0), active ? current : nullptr,
                                  media.speed);
    if (!ok) __atomic_store_n(&media_stale_, true, __ATOMIC_RELEASE);
    __atomic_fetch_add(&media_generation_, 1, __ATOMIC_RELEASE);
    unpinCallback();
    return published && ok;
}
IOReturn RealMLX5EthernetController::getHardwareAddress(IOEthernetAddress *address) {
    if (!address) return kIOReturnBadArgument;
    memcpy(address->bytes, mac_, 6);
    return kIOReturnSuccess;
}
IOReturn RealMLX5EthernetController::setHardwareAddress(const IOEthernetAddress *address) {
    // The interface's ioctl changes the address before the framework comes
    // here, and the framework writes the address it has again each time the
    // interface is enabled: the one in use is all that is ever accepted.
    if (!address) return kIOReturnBadArgument;
    return memcmp(address->bytes, mac_, 6) ? kIOReturnUnsupported : kIOReturnSuccess;
}
IOReturn RealMLX5EthernetController::getMaxPacketSize(UInt32 *size) const {
    if (!size) return kIOReturnBadArgument;
    *size = uint32_t(mtu_) + 18;
    return kIOReturnSuccess;
}
IOReturn RealMLX5EthernetController::getMinPacketSize(UInt32 *size) const {
    if (!size) return kIOReturnBadArgument;
    *size = kIOEthernetMinPacketSize;
    return kIOReturnSuccess;
}
IOReturn RealMLX5EthernetController::setMaxPacketSize(UInt32 size) {
    return size == uint32_t(mtu_) + 18 ? kIOReturnSuccess : kIOReturnUnsupported;
}
IOReturn RealMLX5EthernetController::selectMedium(const IONetworkMedium *medium) {
    return medium ? selectMediaType(medium->getType()) : kIOReturnBadArgument;
}
// A medium was chosen (ifconfig media, or the Hardware pane): one of the
// published speeds makes the port offer that speed alone, Automatic
// afterwards offers all of them again.
IOReturn RealMLX5EthernetController::selectMediaType(IOMediumType type) {
    if (!pinCallback()) return kIOReturnOffline;
    IOLockLock(media_lock_);
    // One of the published speeds, or Automatic after one: the port is told.
    uint32_t offer = 0;
    if (type != kIOMediumEthernetAuto && published_capable_)
        for (const auto &speed : managed_speeds)
            if ((published_capable_ & (1u << speed.bit)) && type == IOMediumType(published_flags_ | speed.subtype))
                offer = 1u << speed.bit;
    const bool was_forced = forced_type_ != 0;
    IOLockUnlock(media_lock_);
    if (offer || (type == kIOMediumEthernetAuto && was_forced)) {
        const SInt32 status = changeSpeed(offer);
        IOReturn told = status == 0 ? kIOReturnSuccess : status == EBUSY ? kIOReturnBusy : kIOReturnUnsupported;
        if (told == kIOReturnSuccess) {
            IOLockLock(media_lock_);
            forced_type_ = offer ? type : 0;
            const IONetworkMedium *medium =
                offer ? IONetworkMedium::getMediumWithType(getMediumDictionary(), type) : automatic_;
            if (!medium || !setSelectedMedium(medium)) told = kIOReturnError;
            IOLockUnlock(media_lock_);
        }
        unpinCallback();
        return told;
    }
    IOLockLock(media_lock_);
    const auto *choice = type == kIOMediumEthernetAuto ? automatic_ : negotiated_;
    IOReturn result = kIOReturnUnsupported;
    if (choice && choice->getType() == type && (choice == automatic_ || !mediaStale()))
        result = setSelectedMedium(choice) ? kIOReturnSuccess : kIOReturnError;
    IOLockUnlock(media_lock_);
    unpinCallback();
    return result;
}
IOReturn RealMLX5EthernetController::getPacketFilters(const OSSymbol *group, UInt32 *filters) const {
    if (!group || !filters) return kIOReturnBadArgument;
    if (group->isEqualTo(gIONetworkFilterGroup)) {
        *filters =
            kIOPacketFilterUnicast | kIOPacketFilterBroadcast | kIOPacketFilterMulticast | kIOPacketFilterPromiscuous;
        return kIOReturnSuccess;
    }
    const char *name = group->getCStringNoCopy();
    if (name && !strcmp(name, kIOEthernetWakeOnLANFilterGroup)) {
        *filters = 0; // no wake filters
        return kIOReturnSuccess;
    }
    return IOEthernetController::getPacketFilters(group, filters);
}
IOReturn RealMLX5EthernetController::getPacketFilters(UInt32 *filters) const {
    if (!filters) return kIOReturnBadArgument;
    *filters =
        kIOPacketFilterUnicast | kIOPacketFilterBroadcast | kIOPacketFilterMulticast | kIOPacketFilterPromiscuous;
    return kIOReturnSuccess;
}
IOReturn RealMLX5EthernetController::getChecksumSupport(UInt32 *mask, UInt32, bool) {
    if (mask) *mask = kChecksumIP | kChecksumTCP | kChecksumUDP | kChecksumTCPIPv6 | kChecksumUDPIPv6;
    return kIOReturnSuccess;
}
UInt32 RealMLX5EthernetController::getFeatures() const {
    // VLAN interfaces: the system tags what it sends (those frames are four
    // bytes longer), the device untags what arrives and the tag rides on
    // the packet.
    return kIONetworkFeatureTSOIPv4 | kIONetworkFeatureTSOIPv6 | kIONetworkFeatureSoftwareVlan;
}
IOReturn RealMLX5EthernetController::setMulticastMode(bool active) {
    if (!pinCallback()) return kIOReturnOffline;
    const bool ok = !callbacksClosed() && network_ && network_->managed_multicast_set_mode(active);
    unpinCallback();
    return ok ? kIOReturnSuccess : kIOReturnUnsupported;
}
IOReturn RealMLX5EthernetController::setMulticastList(IOEthernetAddress *addresses, UInt32 count) {
    if (!pinCallback()) return kIOReturnOffline;
    bool ok = false;
    if (!callbacksClosed() && network_) {
        if (!count)
            ok = network_->managed_multicast_replace(nullptr, 0);
        else if (addresses && count <= cx5::ethernet_multicast_limit) {
            uint8_t groups[cx5::ethernet_multicast_limit][6]{};
            for (UInt32 i = 0; i < count; ++i)
                memcpy(groups[i], addresses[i].bytes, 6);
            ok = network_->managed_multicast_replace(groups, count);
        }
    }
    unpinCallback();
    return ok ? kIOReturnSuccess : kIOReturnUnsupported;
}
IOReturn RealMLX5EthernetController::enable(IONetworkInterface *) {
    if (!pinCallback()) return kIOReturnOffline;
    const bool enabled = admin_.enable();
    unpinCallback();
    return enabled ? kIOReturnSuccess : kIOReturnOffline;
}
IOReturn RealMLX5EthernetController::disable(IONetworkInterface *) {
    if (!pinCallback()) return kIOReturnOffline;
    admin_.beginDown();
    if (network_) network_->data_path(false);
    admin_.endDown();
    unpinCallback();
    return kIOReturnSuccess;
}
bool RealMLX5EthernetController::holdPacket(mbuf_t packet, uint64_t intent) {
    if (!hold_lock_ || !packets.fenced() || callbacksClosed() || (intent & 3) != 3 || adminState() != intent)
        return false;
    uint32_t count = 1;
    mbuf_t tail = packet;
    for (mbuf_t next = mbuf_nextpkt(tail); next; next = mbuf_nextpkt(tail)) {
        tail = next;
        ++count;
    }
    IOSimpleLockLock(hold_lock_);
    const bool room = hold_count_ + count <= hold_limit;
    if (room) {
        if (hold_tail_)
            mbuf_setnextpkt(hold_tail_, packet);
        else
            hold_head_ = packet;
        hold_tail_ = tail;
        hold_count_ += count;
    }
    IOSimpleLockUnlock(hold_lock_);
    if (!room) return false;
    __atomic_fetch_add(&output_held_, count, __ATOMIC_RELAXED);
    // The gate opened, or closed for good, while this frame was being kept:
    // whoever did that may already have emptied the list.
    if (!packets.fenced()) releaseHeld(!packets.stopped());
    return true;
}

// Sends, or frees, what was kept. With the gate open again; never from a
// thread inside the gate.
void RealMLX5EthernetController::releaseHeld(bool send) {
    if (!hold_lock_) return;
    IOSimpleLockLock(hold_lock_);
    mbuf_t list = hold_head_;
    const uint32_t count = hold_count_;
    hold_head_ = hold_tail_ = nullptr;
    hold_count_ = 0;
    IOSimpleLockUnlock(hold_lock_);
    if (!list) return;
    if (send && pinCallback()) {
        const uint64_t intent = adminState();
        bool sent = false;
        {
            ManagedPacketGate::Pin service(&packets);
            if (service && !callbacksClosed() && (intent & 3) == 3 && network_) {
                (void)network_->outputManaged(list);
                sent = true;
            }
        }
        unpinCallback();
        if (sent) {
            __atomic_fetch_add(&output_held_sent_, count, __ATOMIC_RELAXED);
            return;
        }
    }
    __atomic_fetch_add(&output_gated_, count, __ATOMIC_RELAXED);
    mbuf_freem_list(list);
}

UInt32 RealMLX5EthernetController::outputPacket(mbuf_t packet, void *) {
    if (!packet) return 0;
    const uint32_t generation = packets.generation();
    const uint64_t intent = adminState();
    if (!pinCallback()) {
        __atomic_fetch_add(&output_closed_, 1, __ATOMIC_RELAXED);
        mbuf_freem_list(packet);
        return ENETDOWN;
    }
    UInt32 result = ENETDOWN;
    {
        ManagedPacketGate::Pin service(&packets, generation);
        if (service && !callbacksClosed() && (intent & 3) == 3 && adminState() == intent && network_)
            result = UInt32(network_->outputManaged(packet));
        else if (!service && holdPacket(packet, intent))
            result = 0;
        else {
            __atomic_fetch_add(&output_gated_, 1, __ATOMIC_RELAXED);
            mbuf_freem_list(packet);
        }
    }
    unpinCallback();
    return result;
}
} // namespace cx5_native
