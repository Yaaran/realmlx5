// SPDX-License-Identifier: Apache-2.0
// Original project implementation; hardware references are in PROVENANCE.md.
#pragma once
#include <stddef.h>
#include <stdint.h>

namespace cx5 {
constexpr uint32_t pci_identity = 0x101915b3;
constexpr uint32_t pci_identity_non_ex = 0x101715b3; // ConnectX-5 without Ex: the same command interface
// The cards the driver attaches to, as Linux's mlx5_core_pci_table names
// them: one command interface from ConnectX-4 on, with what a card can do
// read from its capabilities. Developed and checked on a ConnectX-5 Ex
// only; the others are accepted untested.
constexpr uint16_t pci_devices[] = {
    0x1013, // ConnectX-4
    0x1015, // ConnectX-4 Lx
    0x1017, // ConnectX-5
    0x1019, // ConnectX-5 Ex
    0x101b, // ConnectX-6
    0x101d, // ConnectX-6 Dx
    0x101f, // ConnectX-6 Lx
    0x1021, // ConnectX-7
};
// Their virtual functions, as that table marks them (MLX5_PCI_DEV_IS_VF):
// what a guest sees of a card whose host has turned SR-IOV on and handed it
// one. The same command interface, without the say over the port that the
// physical function has. One id serves every card from ConnectX-6 Dx on.
// Accepted untested.
constexpr uint16_t pci_virtual_devices[] = {
    0x1014, // ConnectX-4
    0x1016, // ConnectX-4 Lx
    0x1018, // ConnectX-5
    0x101a, // ConnectX-5 Ex
    0x101c, // ConnectX-6
    0x101e, // ConnectX-6 Dx, 6 Lx, 7
};
// The vendor number a virtual function carries inside a virtual machine when
// its host hides the card's: not an assigned one. With it the device number
// stays the card's.
constexpr uint16_t pci_guest_vendor = 0xfe00;
// How many interrupt vectors one physical function asks for when the
// platform's pool for its port is `pool` (0: no pool is known, and nothing is
// held back), `physical` functions share it with `vfs` virtual functions of
// `vf_vectors` each. Ten are left for what else draws on it: on the Mac
// seen, the host's port and the bridges of a Thunderbolt enclosure held ten
// of the 32 (with eight held back, the last of four virtual functions was
// granted one vector of its three, and passed nothing). Never under three,
// which is what the driver asks for at least.
constexpr uint32_t sriov_vector_share(uint32_t pool, uint32_t physical, uint32_t vfs, uint32_t vf_vectors,
                                      uint32_t ceiling) {
    if (!pool || !physical) return ceiling;
    const uint64_t others = 10 + uint64_t(vfs) * vf_vectors;
    const uint64_t share = pool > others ? (pool - others) / physical : 0;
    return share < 3 ? 3 : share > ceiling ? ceiling : uint32_t(share);
}
// How many vectors each of `vfs` virtual functions may ask for: `asked` when
// the pool has that many left after the `held` its physical functions took
// and the ten of the bridges, fewer when it has not, and never under two,
// the least that carries Ethernet. With no pool known, `asked`.
constexpr uint32_t sriov_vf_vectors(uint32_t pool, uint32_t held, uint32_t vfs, uint32_t asked) {
    if (!pool || !vfs) return asked;
    const uint64_t taken = 10 + uint64_t(held);
    const uint64_t each = pool > taken ? (pool - taken) / vfs : 0;
    return each >= asked ? asked : each < 2 ? 2 : uint32_t(each);
}
constexpr bool pci_device_virtual(uint16_t device) {
    for (const uint16_t known : pci_virtual_devices)
        if (known == device) return true;
    return false;
}
// The card's name for the system's listings (System Information shows a
// device's "model"), from the same two tables. A virtual function's id does
// not always say which card it is of.
constexpr const char *pci_device_name(uint16_t device) {
    switch (device) {
    case 0x1013: return "ConnectX-4";
    case 0x1015: return "ConnectX-4 Lx";
    case 0x1017: return "ConnectX-5";
    case 0x1019: return "ConnectX-5 Ex";
    case 0x101b: return "ConnectX-6";
    case 0x101d: return "ConnectX-6 Dx";
    case 0x101f: return "ConnectX-6 Lx";
    case 0x1021: return "ConnectX-7";
    case 0x1014: return "ConnectX-4 Virtual Function";
    case 0x1016: return "ConnectX-4 Lx Virtual Function";
    case 0x1018: return "ConnectX-5 Virtual Function";
    case 0x101a: return "ConnectX-5 Ex Virtual Function";
    case 0x101c: return "ConnectX-6 Virtual Function";
    case 0x101e: return "ConnectX Virtual Function";
    default: return nullptr;
    }
}
constexpr bool pci_device_supported(uint16_t device) {
    for (const uint16_t known : pci_devices)
        if (known == device) return true;
    return pci_device_virtual(device);
}
// A virtual function whose host gave it no address has none: its vport
// reads zero. Linux makes up a random one at every start; this one comes
// from `seed` (the system's identity and the function's place in it), so
// the same guest has the same address, and macOS the same network service,
// at every start. Locally administered, not a group address.
inline void derived_mac(const uint8_t *seed, size_t bytes, uint8_t mac[6]) {
    uint64_t hash = 0xcbf29ce484222325ull;
    for (size_t i = 0; i < bytes; ++i) {
        hash ^= seed[i];
        hash *= 0x100000001b3ull;
    }
    for (unsigned i = 0; i < 6; ++i)
        mac[i] = uint8_t(hash >> (8 * i));
    mac[0] = uint8_t((mac[0] & 0xfcu) | 2u);
}
// The identity register: device in the top half, the vendor below.
constexpr bool pci_identity_supported(uint32_t identity) {
    return (identity & 0xffffu) == 0x15b3u && pci_device_supported(uint16_t(identity >> 16));
}
constexpr size_t command_bytes = 64;
constexpr size_t mailbox_data_bytes = 512;
constexpr size_t mailbox_record_bytes = 576;
constexpr size_t mailbox_stride = 1024;
constexpr size_t max_command_bytes = 8192;
constexpr size_t max_mailboxes = 16;
// A long command carries its input in a chain allocated for that command
// alone. Only memory registration uses one: its page list can run to
// megabytes. Output is never long.
constexpr size_t max_long_command_bytes = (size_t(16) << 20) + 4096;

enum class Error : uint32_t {
    none,
    wrong_device,
    removed,
    initializing,
    command_revision,
    queue_geometry,
    invalid_length,
    invalid_token,
    busy,
    poisoned,
    delivery,
    firmware,
    token_mismatch,
    invalid_address,
    bad_mailbox,
    timeout
};
struct Registers {
    uint32_t identity, revision, firmware, interface_version, queue_geometry, initializing;
};
struct Device {
    uint16_t major, minor, patch, command_revision;
    uint8_t pci_revision, log_slots, log_stride;
};
uint32_t read_be32(const uint8_t *p);
void write_be32(uint8_t *p, uint32_t value);
uint64_t read_be64(const uint8_t *p);
void write_be64(uint8_t *p, uint64_t value);
size_t mailbox_count(size_t bytes);
Error encode_command(uint8_t *entry, const uint8_t *input, size_t input_size, size_t output_size, uint8_t token,
                     uint64_t input_dma, uint64_t output_dma, bool long_input = false);
Error prepare_mailboxes(uint8_t *blocks, size_t capacity, uint64_t dma, const uint8_t *payload, size_t bytes,
                        uint8_t token, bool long_chain = false);
Error collect_mailboxes(const uint8_t *blocks, size_t capacity, uint64_t dma, uint8_t *payload, size_t bytes,
                        uint8_t token);
Error inspect(const Registers &raw, Device &device);
// This first codec deliberately handles only commands whose input and output
// fit entirely in the entry; mailbox chaining is a separate implementation step.
Error encode_inline(uint8_t *entry, const uint8_t *input, size_t input_size, size_t output_size, uint8_t token);
Error decode_inline(const uint8_t *entry, uint8_t token, uint8_t *output, size_t output_size, uint8_t &delivery,
                    uint8_t &firmware);

class CommandLease {
public:
    Error begin(uint8_t token);
    Error finish(uint8_t token);
    void timeout();
    bool releasable() const { return state_ == State::idle; }
    bool poisoned() const { return state_ == State::quarantined; }

private:
    enum class State { idle, submitted, quarantined };
    State state_ = State::idle;
    uint8_t token_ = 0;
};
} // namespace cx5
