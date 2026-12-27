// UserMemory: a pinned range of a process's memory, and the bounds on how
// large a registration may be.
#pragma once
#ifdef CX5_NATIVE_TEST
#include "kernel_test_types.hpp"
#else
#include <IOKit/IOLib.h>
#include <IOKit/IODMACommand.h>
#endif
#include <stdint.h>
#include <stddef.h>

struct ib_ucontext;
struct ib_umem;
namespace cx5_native {
// Largest registration accepted; the page list, not this bound, decides what
// a given mapping can describe.
constexpr uint64_t max_mr_bytes = uint64_t(1) << 40;
// A paged region wires nothing when it is made, so nothing bounds it but
// what the card's key can describe: Linux puts no limit on one where the
// card takes long translation offsets (odp_max_size), and neither does this.
// With the key's 16 KiB pages its table size field reaches past any address
// a process has; what bounds paged regions in practice is the host memory
// the card's tables take (AppleProvider::paged_table).
constexpr uint64_t max_paged_mr_bytes = uint64_t(1) << 47;
// Observed Apple ABI for 26A5425a; unlike Linux, ib_umem_get returns an
// IOReturn and fills an out-parameter. The native ucontext identifies the task.
class UserMemory {
public:
    IOReturn pin(ib_ucontext *context, uint64_t start, uint64_t length, uint32_t access);
    // Fills the MKey page list for the pinned range with the largest page size
    // the IOMMU mapping allows, given the HCA address `alias` the key will
    // carry. kIOReturnNoSpace when no page size fits `capacity` entries.
    IOReturn translate(uint64_t alias, uint64_t *pages, size_t capacity, size_t &count, unsigned &log_page,
                       unsigned largest_log_page = 0) const; // 0: no ceiling; else pages no larger than this
    void release();                                          // Caller MUST destroy the hardware MKey before this call.
    bool pinned() const { return umem_ != nullptr || own_ != nullptr; }
    // The same for memory of a task that has no verbs context (a process on
    // the command channel): wires the range and maps it for the device
    // through `mapper`. translate and release work as for pin.
    IOReturn pin_task(task_t task, IOMapper *mapper, uint64_t start, uint64_t length, bool writable);
    // The physical address behind byte `offset` of what pin_task wired, from
    // its 16 KiB page; 0 when not known. For diagnosis only.
    uint64_t physical(uint64_t offset) const;
    // Copies `bytes` of what pin_task wired, from `offset` bytes after its
    // start, whatever task is running. False outside the range.
    bool read(uint64_t offset, void *to, size_t bytes) const;
    // Registrations the system refused to pin or map, on any port, and the
    // last one: the step in the top half (1 Apple's ib_umem_get, 2 wiring the
    // pages, 3 mapping them for the device), its IOReturn in the low half.
    // Whether a verbs registration is pinned by Apple's ib_umem_get rather
    // than by pin_task. For registrations made from then on.
    static bool apple_pin();
    static void set_apple_pin(bool yes);
    static uint32_t failures();
    static uint64_t last_failure();

private:
    IODMACommand *own_ = nullptr;
    IOMemoryDescriptor *own_memory_ = nullptr; // wired for as long as own_ maps it
    ib_umem *umem_ = nullptr;
    uint64_t start_ = 0, length_ = 0;
};
} // namespace cx5_native
