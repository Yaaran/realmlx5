#pragma once

#ifdef CX5_NATIVE_TEST
// Offline resource-lifetime tests compile the same HCA code against a fake
// command transport; this flag is never set by the kernel build.
#include "kernel_test_types.hpp"
#else
#include <IOKit/IOLib.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IODMACommand.h>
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
    IOBufferMemoryDescriptor *memory = nullptr;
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
    uint32_t blueflame_map_options() const { return bf_options_; }
    // One bounded 16 KiB BAR page as a physical-range descriptor that the
    // Apple core can map into a user task (device memory, never the control
    // page, never overlapping the kernel's own UAR page). Caller releases.
    IOMemoryDescriptor *bar_page_descriptor(uint64_t page_offset);
    IOMapper *mapper() const { return mapper_; }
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
    bool map_uar(uint64_t page_offset, bool write_combine);
    IOMemoryMap *map_bar_page(uint64_t page_offset, bool write_combine);
    IOMapper *mapper_ = nullptr;
    bool run(const uint8_t *input, size_t input_bytes, uint8_t *output, size_t output_bytes, Buffer *chain);
    Buffer queue_{};
    bool bound_ = false, opened_ = false, command_saved_ = false, reset_done_ = false;
    uint16_t saved_command_ = 0, vendor_id_ = 0, device_id_ = 0;
    uint8_t express_capability_ = 0;
    uint16_t saved_device_control_ = 0;
    bool device_control_saved_ = false;
    uint32_t mrrs_applied_ = 0;
    uint32_t payload_applied_ = 0;
    bool payload_counted_ = false;
    void restore_payload();
    uint8_t token_ = 0;
    void (*service_)(void *) = nullptr;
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
