// SPDX-License-Identifier: Apache-2.0
#pragma once

#ifdef CX5_NATIVE_TEST
// Offline resource-lifetime tests compile the same HCA code against a fake
// command transport; this flag is never set by the kernel build.
#include "kernel_test_types.hpp"
#else
#include <IOKit/IOLib.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODMACommand.h>
#include <IOKit/IOMultiMemoryDescriptor.h>
#include <IOKit/IOMapper.h>
#include <IOKit/pci/IOPCIDevice.h>
#endif
#include "cx5_protocol.hpp"
#include "cx5_status.h"

namespace cx5_native {
// Kernel allocation and IOMMU mapping remain distinct; never use CPU virtual
// or physical addresses as device addresses on Apple Silicon.
struct Buffer {
    static constexpr uint64_t max_allocation_bytes = 64ull * 1024 * 1024;
    // One buffer in `memory`, or (see `contiguous_first`) several joined into
    // one descriptor, which `view` then maps as one run of kernel addresses.
    IOBufferMemoryDescriptor *memory = nullptr;
    IOMemoryDescriptor *joined = nullptr;
    IOMemoryMap *view = nullptr;
    IOMemoryDescriptor *descriptor() const { return memory ? memory : joined; }
    IODMACommand *mapping = nullptr;
    uint8_t *cpu = nullptr;
    uint64_t dma = 0, size = 0;
    bool prepared = false;
    IOReturn allocate(IOMapper *mapper, uint64_t bytes);
    IOReturn release(); // Only after the last hardware reference is destroyed.
    // Bytes the driver itself holds mapped through `mapper` now: its command
    // queue, the pages given to firmware, every queue and packet buffer.
    static uint64_t mapped(IOMapper *mapper);
    IOMapper *through = nullptr;
    // Behind a virtual machine's IOMMU each separate run of memory is one more
    // piece of a request to the host, so memory in one piece is asked for
    // first there; elsewhere the pieces cost nothing and are not asked for.
    // A small machine may not have 32 MiB in one piece, and its memory taken
    // as it comes can be more runs than one request carries: between the
    // two, the buffer is built from smaller pieces, each of them one run.
    static bool contiguous_first;
    // Only where the owner says so (the packet pools), and only large ones:
    // 8 MiB as it comes is at most 512 runs of 16 KiB. Other buffers are
    // tested through `memory` for "allocated" or mapped to a process from it.
    bool may_piece = false;
    static constexpr uint64_t pieces_above = 8ull << 20;
    static constexpr uint32_t most_pieces = 768;
    // Buffers built from pieces since load, and the piece size of the last.
    static uint32_t pieced, pieced_bytes;
    IOReturn allocate_pieces(uint64_t piece);
};

// The sampler and data path hold different locks. These flags are latched
// across both paths; resets happen only during drained startup/teardown.
class SharedFlag {
    bool value_ = false;

public:
    constexpr SharedFlag(bool initial = false) : value_(initial) {}
    operator bool() const { return __atomic_load_n(&value_, __ATOMIC_ACQUIRE); }
    bool operator=(bool value) {
        __atomic_store_n(&value_, value, __ATOMIC_RELEASE);
        return value;
    }
    // For a flag that one side writes and then reads a counter, while the
    // other side raises that counter and then reads the flag: fully ordered,
    // so that one of the two sees the other.
    bool ordered() const { return __atomic_load_n(&value_, __ATOMIC_SEQ_CST); }
    void set_ordered(bool value) { __atomic_store_n(&value_, value, __ATOMIC_SEQ_CST); }
    SharedFlag(const SharedFlag &) = delete;
    SharedFlag &operator=(const SharedFlag &) = delete;
};

// One PCIe function or bridge on the path to the host: negotiated maximum
// payload and read-request sizes, relaxed-ordering enable and ASPM control.
struct PcieLink {
    char name[24]{};
    uint32_t max_payload = 0, max_read_request = 0;
    bool relaxed_ordering = false;
    uint8_t aspm_control = 0;
    bool valid = false;
};
class Transport {
public:
    IOReturn attach(IOPCIDevice *device, IOService *owner);
    uint16_t vendor_id() const { return vendor_id_; }
    uint16_t device_id() const { return device_id_; }
    // A function's device and vendor ids in one word, as its id registers
    // give them. A virtual function's own id registers read all ones though
    // it is there (the ids are in its physical function's SR-IOV
    // capability); a hypervisor normally fills them in for its guest, and
    // where nothing does, whoever made the device recorded them in its
    // "RealMLX5VfVendorId" and "RealMLX5VfDeviceId" properties, which are then what is used.
    static uint32_t identity(IOPCIDevice *device, bool *recorded = nullptr);
    // The function no longer answers: its id registers read all ones, or
    // for a function whose ids always do, its class code does.
    bool absent() const;
    // A virtual function's device can appear before its memory answers:
    // whoever turned the functions on learns where their memory goes only
    // from the scan that publishes the device, and switches it on after.
    // Waits for the first register to read as something, up to three
    // seconds; returns at once on any other function.
    void await_memory();
    // What tells this system and this function's place in it from any
    // other, for an address that has to be made up: at most `bytes` of it.
    size_t system_seed(uint8_t *seed, size_t bytes) const;
    // Reads the device's and its ancestors' PCIe control state into `text`
    // (registry diagnostic) and, when bytes is a power of two in 128..4096,
    // sets this device's maximum read request size, restored on close.
    bool configure_pcie(uint32_t max_read_request_bytes, char *text, size_t text_bytes);
    uint32_t max_read_request_applied() const { return mrrs_applied_; }
    // Raises the maximum payload size of this function, of the card's other
    // functions and of every bridge up to the root port to `bytes`, which
    // all of them must support; cx5::payload_auto asks for the most they
    // all support and changes nothing when the path is there already. Only before this driver has started any
    // function of the card (every start calls this, with 0 to change
    // nothing, so that it can tell), and only when nothing else sits below the root
    // port: a size that differs along a path makes the smaller side reject
    // packets. Every write is read back; a failure puts back what was
    // written. The first function to ask does the writing, a later one
    // joins it, and the last one to close restores what the first found.
    // Says why in `note` when it does nothing.
    bool raise_payload(uint32_t bytes, char *note, size_t note_bytes);
    uint32_t max_payload_applied() const { return payload_applied_; }
    // Puts the raised size back on the path when the system has written
    // its own over it; how many devices were written, 0 when all is as set.
    unsigned reassert_payload();
    IOReturn open();
    bool execute(const uint8_t *input, size_t input_bytes, uint8_t *output, size_t output_bytes);
    // Input longer than the queue's own chain, up to
    // cx5::max_long_command_bytes, with a 16-byte output. The chain is
    // allocated for this command and freed when its fate is known; after a
    // timeout it stays mapped, because firmware may still read it.
    bool execute_long(const uint8_t *input, size_t input_bytes, uint8_t *output, size_t output_bytes);
    // Work to do while a command is outstanding: firmware can hold a command
    // until it has been given the memory pages it asked for, so the owner
    // must be able to answer during the wait. The callback runs on the
    // commanding thread, between polls, and may call execute_side only.
    void set_service(void (*work)(void *), void *context) {
        service_ = work;
        service_context_ = context;
    }
    // One command on the queue's second slot, independent of the command in
    // the first: input up to 16+2048 bytes, a 16-byte output. False when the
    // queue has a single slot. A timeout quarantines the device.
    // A reply longer than sixteen bytes (pages coming back) shares the slot's
    // mailboxes with the request, so such a command has a sixteen-byte request.
    bool execute_side(const uint8_t *input, size_t input_bytes, uint8_t *output, size_t output_bytes = 16);
    // The same with an input longer than the slot's own mailboxes hold (a
    // whole page request answered at once, as Linux answers it), up to
    // cx5::max_long_command_bytes, with a 16-byte output. Its chain is
    // allocated for the command; after a timeout it stays mapped.
    bool execute_side_long(const uint8_t *input, size_t input_bytes, uint8_t *output);
    uint8_t side_status = 0;
    bool side_slot() const { return side_offset_ != 0; }
    // True while the first command slot waits for its answer: the service
    // routine may then use only the second slot.
    bool command_in_flight() const { return in_flight_; }
    // Refuses to unmap uncertain or live DMA, just like our DriverKit path.
    IOReturn close();
    bool detached() const;
    // Recovery from quarantine: a PCIe function-level reset of this function
    // alone, as Linux does it (pcie_flr; mlx5 takes it through reset_prepare
    // and reset_done). Bus mastering is turned off first and stays off; the
    // reset is believed only when the device has forgotten the command queue
    // address it was given. From then on the function holds none of this
    // driver's objects or memory, detached() is true, and the unplug path
    // may release everything without a command. No command may be in flight:
    // the caller holds the lock that serializes them.
    IOReturn reset_function();
    bool reset_done() const { return reset_done_; }
    // What the reset found, for the registry: 0 nothing tried, else a stage.
    uint32_t reset_stage = 0;
    uint32_t read32(uint64_t offset) const;
    bool write32(uint64_t offset, uint32_t value);
    bool write64(uint64_t offset, uint64_t value);
    // Completion/EQ doorbells. The CQ arm carries the arm word and the CQ
    // number in one 64-bit register; the EQ update is one 32-bit word written
    // to the arm or the CI-only register. Both validate the UAR page.
    bool write_cq_arm(uint32_t cqn, uint32_t arm_word);
    // Arm a completion queue through the second Ethernet UAR page, used when
    // each receive queue has its own doorbell page.
    bool write_cq_arm2(uint32_t cqn, uint32_t arm_word);
    // 64-bit doorbell through the second Ethernet UAR page.
    bool write_eth2_64(uint64_t offset, uint64_t value);
    bool write_eq_ci(uint32_t word, bool arm);
    bool configure_doorbell(uint64_t uar_offset);
    // Dedicated uncached page for the ordinary Ethernet UAR: the kernel UAR
    // may be write-combining (BlueFlame), and cache aliases must not mix.
    bool configure_eth_uar(uint64_t uar_offset);
    // Map a second Ethernet UAR page for a partitioned doorbell set. The two
    // pages are allocated separately and may not share a 16 KiB window, so
    // this mapping is independent of the first.
    bool configure_eth_uar2(uint64_t uar_offset);
    bool write_eth64(uint64_t offset, uint64_t value);
    bool write_eth32(uint64_t offset, uint32_t value);
    bool configure_blueflame(uint64_t uar_offset, uint32_t buffer_bytes);
    bool write_blueflame(uint64_t offset, const uint8_t *wqe);
    // 64 or 128 forces the form of that write; 0 chooses again by the
    // processor. Returns what is in force (0: not chosen yet).
    uint32_t blueflame_block(uint32_t bytes) { return bf_block_ = bytes; }
    uint32_t blueflame_block() const { return bf_block_; }
    uint32_t blueflame_map_options() const { return bf_options_; }
    // One bounded 16 KiB BAR page as a physical-range descriptor that the
    // Apple core can map into a user task (device memory, never the control
    // page, never overlapping the kernel's own UAR page). Caller releases.
    IOMemoryDescriptor *bar_page_descriptor(uint64_t page_offset);
    IOMapper *mapper() const { return mapper_; }
    // The address at which the card reads memory the driver did not
    // allocate (a buffer of the network stack's), given its physical
    // address; false when it has none without a mapping. Behind an IOMMU
    // it has none: the caller maps the pages of each packet it sends
    // (send_page_map below).
    // One page of memory the driver did not allocate, mapped for the card
    // to read, and the mapping undone. May sleep.
    bool send_page_map(uint64_t physical, uint64_t bytes, uint64_t &dma, void *&handle);
    void send_page_unmap(void *handle);
    // The pages of one packet (whole pages, by physical address) mapped in
    // one call, `dma` given for each; null when they cannot be. The objects
    // a mapping needs are kept and used again. May sleep.
    static constexpr uint32_t send_run_pages = 48;
    void *send_pages_map(const uint64_t *pages, uint32_t count, uint64_t *dma);
    void send_pages_unmap(void *handle);
    void send_pages_drain();
#if REALMLX5_SRIOV
    // TEST ONLY. One virtual function brought far enough to answer one
    // command of its own: see vf_probe in kernel_transport.cpp. What each
    // step read is left in `VfProbe`; `stage` is the last one reached.
    struct VfProbe {
        uint32_t stage = 0;
        uint32_t enable_status = 0, enable_syndrome = 0;
        uint64_t window_base = 0, window_limit = 0, own_bar = 0, own_physical = 0, other_bar = 0;
        uint64_t vf_bar_bytes = 0, vf_bar = 0;
        // The bridge's and its parent's 32-bit memory windows (register
        // 0x20), and what the bridge's was set to for the test.
        uint32_t bridge_memory = 0, parent_memory = 0, bridge_memory_set = 0;
        uint32_t control = 0, vf_command = 0;
        uint32_t segment[5] = {}; // +0, +4, +0x10, +0x14, +0x1fc as first read
        uint64_t queue_dma = 0;
        uint32_t queue_read[2] = {}, starting = 0;
        uint32_t completed = 0, polls = 0, delivery = 0, status = 0, syndrome = 0;
    };
    void vf_probe(uint32_t capability, VfProbe &probe);
    // TEST ONLY: `count` virtual functions given macOS devices. Each gets a
    // record in the PCI family's own lists, made from the family's own
    // allocation zones, with a range for its BAR 0 that the family places
    // and a device-tree entry naming its owner (two bits of `owners` each),
    // and the family is asked to scan. With `command`, each then runs its
    // first firmware command through its own device. vf_remove takes them
    // away again the way an unplugged function goes. A note of what
    // happened in `text`.
    struct VfDevice {
        IOPCIDevice *nub = nullptr;
        IORegistryEntry *entry = nullptr;
        uint8_t *record = nullptr;
    };
    VfDevice vf_devices_[6];
    unsigned vf_made_ = 0;
    void vf_make(uint32_t capability, unsigned count, uint32_t owners, bool command, const uint8_t own_mac[6],
                 char *text, size_t text_bytes);
    // The card's switch in Linux's legacy layout, for the test: one table,
    // an entry for this function's address, one for each virtual
    // function's (which it is given here), one for group addresses to
    // every port and the wire, and what else comes from the wire to this
    // function. `stage` says how far it got (9 is all of it).
    unsigned vf_switch_on(const uint8_t own_mac[6], unsigned count);
    void vf_switch_off();
    bool vf_table_made_ = false;
    uint32_t vf_switch_status_ = 0, vf_switch_syndrome_ = 0;
    uint32_t vf_table_ = 0, vf_groups_[3] = {}, vf_group_count_ = 0, vf_entries_ = 0;
    void vf_remove(uint32_t capability, char *text, size_t text_bytes);
    // Each virtual function's address as the switch has it, and its
    // port's state as last asked. A new address is given to the function
    // and replaces its entry in the switch's table; the function's driver
    // reads it when it next starts. False when the card refused.
    // How many interrupt vectors each one made is told to ask for (0: not
    // told, and its driver goes by the setting).
    unsigned vf_vectors_each_ = 0;
    uint8_t vf_macs_[6][6] = {};
    uint8_t vf_links_[6] = {};
    bool vf_set_mac(unsigned index, const uint8_t mac[6]);
    bool vf_set_link(unsigned index, unsigned admin);
    // What the switch holds a virtual function to: a VLAN put on what it
    // sends and taken off what it is given, with nothing of another VLAN
    // or untagged given to it and nothing it tagged itself passed; and its
    // own address as the only one it may send from. The second is off
    // unless asked for. Both are the function's filters in the switch,
    // made when either is on and replaced whole when either changes.
    // False when the card refused, with nothing left on.
    struct VfFilter {
        uint32_t table = 0, groups[2] = {};
        uint8_t group_count = 0, entry_count = 0, entries[2] = {};
        bool made = false;
    };
    VfFilter vf_filters_[6][2]; // what it sends, what it is given
    uint16_t vf_vlans_[6] = {};
    uint8_t vf_vlan_priorities_[6] = {};
    bool vf_spoof_checks_[6] = {};
    uint32_t vf_policy_status_ = 0, vf_policy_syndrome_ = 0;
    unsigned vf_policy_stage_ = 0;
    bool vf_set_policy(unsigned index, uint16_t vlan, unsigned priority, bool spoof_check);
    // The most a virtual function may send, in Mbit/s, and its share when
    // several contend: its element in the switch's scheduler, under one
    // arbiter made with the first and gone with the last. Both zero takes
    // the function's element away. False when the card refused; the
    // caller has checked that the card offers the scheduler.
    uint32_t vf_rate_root_ = 0, vf_rate_elements_[6] = {}, vf_rate_most_[6] = {}, vf_rate_shares_[6] = {};
    bool vf_rate_root_made_ = false, vf_rate_made_[6] = {};
    bool vf_set_rate(unsigned index, uint32_t most, uint32_t share);
    void vf_filters_off(unsigned index);
    // What the card counted for one virtual function's port, read by this
    // function as the switch's owner and left on the function's device
    // when it has changed. One function a call, in turn. False when the
    // card refused, after which it is not asked again.
    bool vf_counters_step();
    unsigned vf_counter_next_ = 0;
    bool vf_counters_refused_ = false;
    uint32_t vf_counters_status_ = 0, vf_counters_syndrome_ = 0;
    uint64_t vf_counters_[6][10] = {}; // realmlx5_sriov_vport_counters, as last left there
    unsigned vf_first_command(IOPCIDevice *device, char *text, size_t text_bytes);
#endif
    bool send_address(uint64_t physical, uint32_t bytes, uint64_t &dma) const {
        (void)bytes;
        // Decided at run time by whether the system has an IOMMU for the
        // card: with none (a guest in a virtual machine whose host isolates
        // the card) the card's address is the physical one.
        if (!mapper_) {
            dma = physical;
            return true;
        }
        dma = 0;
        return false;
    }
    // Data callbacks hold the provider lock; willTerminate quiesces them before
    // mappings are released. IOService inactivity is local state, whereas a
    // vendor-ID read synchronously traverses Thunderbolt on every invocation.
    // Keep the stronger detached() check for control operations and teardown.
    bool ready() const { return bound_ && !quarantined && pci_ && !pci_->isInactive(); }
    SharedFlag enabled{}, initialized{}, quarantined{};
    // The system sleeps with the card left as it is, to wake the system: no
    // register and no configuration word is read or written until it is
    // cleared, and the card is taken to be present.
    SharedFlag asleep{};
    uint32_t resources = 0;
    // Set around a command that may have firmware ask for a great many pages
    // before it answers (steering memory): it is then given the minute Linux
    // gives every command, not five seconds.
    bool patient = false;
    // What quarantined the transport, the first time a command did: its
    // opcode, the error (cx5::Error) and how often completion was looked for.
    uint32_t fault_opcode = 0, fault_error = 0, fault_polls = 0;
    // When it happened: seconds since 1970, by the system's clock.
    uint64_t fault_time = 0;
    void fault_stamp();
    cx5_command_result last{};

private:
    IOPCIDevice *pci_ = nullptr;
    IOService *owner_ = nullptr;
    IOMemoryDescriptor *bar_memory_ = nullptr;
    uint64_t bar_bytes_ = 0;
    IOMemoryMap *bar_ = nullptr; // Only the first 16 KiB: control MMIO.
    IOMemoryMap *bf_map_ = nullptr;
    IOMemoryMap *eth_map_ = nullptr;
    uint64_t eth_base_ = 0, eth_uar_ = 0;
    IOMemoryMap *eth_map2_ = nullptr;
    uint64_t eth_base2_ = 0, eth_uar2_ = 0;
    uint64_t bf_base_ = 0, bf_uar_ = 0;
    uint32_t bf_buffer_ = 0, bf_options_ = 0;
    // Bytes one BlueFlame write covers: 128 or 64; 0 until the first write
    // chooses by the processor's cache line.
    uint32_t bf_block_ = 0;
    bool map_uar(uint64_t page_offset, bool write_combine);
    IOMemoryMap *map_bar_page(uint64_t page_offset, bool write_combine);
    IOMapper *mapper_ = nullptr;
    IOSimpleLock *send_pool_lock_ = nullptr;
    void *send_pool_ = nullptr;
    bool run(const uint8_t *input, size_t input_bytes, uint8_t *output, size_t output_bytes, Buffer *chain);
    Buffer queue_{};
    bool bound_ = false, opened_ = false, command_saved_ = false, reset_done_ = false;
    uint16_t saved_command_ = 0, vendor_id_ = 0, device_id_ = 0;
    // The vendor number as the configuration space reads it: the card's, or
    // the one a virtual machine was given in its place.
    uint16_t config_vendor_ = 0;
    uint8_t express_capability_ = 0;
    uint16_t saved_device_control_ = 0;
    bool device_control_saved_ = false;
    uint32_t mrrs_applied_ = 0;
    uint32_t payload_applied_ = 0;
    bool payload_counted_ = false;
    void restore_payload();
    uint8_t token_ = 0;
    void (*service_)(void *) = nullptr;
    bool ids_recorded_ = false;
    void *service_context_ = nullptr;
    bool servicing_ = false;
    bool in_flight_ = false;   // the first command slot is waiting for its answer
    uint32_t side_offset_ = 0; // Second command entry, 0 when there is none.
    bool side(const uint8_t *input, size_t input_bytes, uint8_t *output, size_t output_bytes, Buffer *chain);
};

inline void publish_dma() {
    __asm__ volatile("dsb oshst" ::: "memory");
}
inline void acquire_dma() {
    __asm__ volatile("dmb oshld" ::: "memory");
}
} // namespace cx5_native
