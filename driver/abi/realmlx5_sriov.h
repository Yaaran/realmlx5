/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/* Virtual functions (SR-IOV) on the card: what the driver, its tool and the
 * tests share. Nothing here talks to a card. It reads what the card and the
 * PCI configuration space reported, and it lays out the firmware commands
 * that the physical function issues to make virtual functions and to switch
 * frames between them and the port (the embedded switch in its "legacy"
 * mode: one table that forwards by destination address).
 *
 * Layouts are the card's command interface as Linux's mlx5_ifc.h records it
 * (field offsets below are bit offsets from the start of the command, most
 * significant bit first), the PCI SR-IOV capability as the PCI Express
 * specification lays it out, and the non-volatile configuration items as
 * Linux's nv_param.c reads them. None of the commands has been issued to a
 * card by this driver: see docs/sriov.md for what is checked and what is not.
 *
 * C and C++; no allocation, no IOKit. */
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* ---- big-endian bit fields ------------------------------------------------ */
/* A field `width` bits wide (64 at most) starting `offset` bits into `wire`.
 * Whatever lies beyond `bytes` reads as zero: the registry keeps capability
 * pages with their trailing zeros dropped. */
static inline uint64_t realmlx5_field(const uint8_t *wire, size_t bytes, size_t offset, unsigned width) {
    uint64_t value = 0;
    if (!wire || !width || width > 64) return 0;
    for (unsigned i = 0; i < width; ++i) {
        const size_t bit = offset + i;
        const unsigned set = bit / 8 < bytes ? (wire[bit / 8] >> (7 - bit % 8)) & 1u : 0u;
        value = value << 1 | set;
    }
    return value;
}
/* Writes one; 0 when it does not fit the buffer or the value the field. */
static inline int realmlx5_field_set(uint8_t *wire, size_t bytes, size_t offset, unsigned width, uint64_t value) {
    if (!wire || !width || width > 64 || (offset + width + 7) / 8 > bytes) return 0;
    if (width < 64 && value >> width) return 0;
    for (unsigned i = 0; i < width; ++i) {
        const size_t bit = offset + i;
        const uint8_t mask = (uint8_t)(1u << (7 - bit % 8));
        if (value >> (width - 1 - i) & 1u)
            wire[bit / 8] |= mask;
        else
            wire[bit / 8] &= (uint8_t)~mask;
    }
    return 1;
}

/* ---- what firmware offers --------------------------------------------------- */
/* The capability pages QUERY_HCA_CAP returns, by the card's own numbering. */
enum {
    REALMLX5_CAP_GENERAL = 0,
    REALMLX5_CAP_ESWITCH_FLOW_TABLE = 8, /* read only by a function that is the switch's manager */
    REALMLX5_CAP_ESWITCH = 9,
    REALMLX5_CAP_QOS = 0xc
};
struct realmlx5_sriov_caps {
    /* General page (cmd_hca_cap). */
    uint8_t eswitch_manager;     /* this function owns the embedded switch */
    uint8_t vport_group_manager; /* and may act on the other functions' ports */
    uint8_t ethernet;            /* port_type 1 */
    uint8_t nic_flow_table, vport_counters;
    uint8_t log_max_l2_table;                                 /* 0: no change events, no address table */
    uint8_t log_max_current_uc_list, log_max_current_mc_list; /* addresses a function may list */
    uint8_t log_max_vlan_list;
    uint16_t vhca_id;
    /* E-switch page (e_switch_cap); all zero when it was not read. */
    uint8_t vlan_strip, vlan_insert_if_absent, vlan_insert_overwrite;
    uint8_t node_guid_modify, merged_eswitch;
    uint8_t manager_vport_valid;
    uint16_t manager_vport;
    /* E-switch flow tables (flow_table_eswitch_cap); all zero when not read. */
    uint8_t fdb, fdb_log_max_size, fdb_max_level; /* the forwarding table */
    uint8_t ingress_acl, egress_acl;              /* per-function filters: spoof check, forced VLAN */
};
static inline void realmlx5_sriov_caps_decode(const uint8_t *general, size_t general_bytes, const uint8_t *eswitch,
                                              size_t eswitch_bytes, const uint8_t *tables, size_t tables_bytes,
                                              struct realmlx5_sriov_caps *caps) {
    memset(caps, 0, sizeof(*caps));
    caps->vhca_id = (uint16_t)realmlx5_field(general, general_bytes, 0x30, 16);
    caps->vport_counters = (uint8_t)realmlx5_field(general, general_bytes, 0x181, 1);
    caps->vport_group_manager = (uint8_t)realmlx5_field(general, general_bytes, 0x1a0, 1);
    caps->nic_flow_table = (uint8_t)realmlx5_field(general, general_bytes, 0x1a6, 1);
    caps->eswitch_manager = (uint8_t)realmlx5_field(general, general_bytes, 0x1a7, 1);
    caps->ethernet = realmlx5_field(general, general_bytes, 0x1b6, 2) == 1;
    caps->log_max_vlan_list = (uint8_t)realmlx5_field(general, general_bytes, 0x3eb, 5);
    caps->log_max_current_mc_list = (uint8_t)realmlx5_field(general, general_bytes, 0x3f3, 5);
    caps->log_max_current_uc_list = (uint8_t)realmlx5_field(general, general_bytes, 0x3fb, 5);
    caps->log_max_l2_table = (uint8_t)realmlx5_field(general, general_bytes, 0x483, 5);
    caps->vlan_strip = (uint8_t)realmlx5_field(eswitch, eswitch_bytes, 0x01, 1);
    caps->vlan_insert_if_absent = (uint8_t)realmlx5_field(eswitch, eswitch_bytes, 0x03, 1);
    caps->vlan_insert_overwrite = (uint8_t)realmlx5_field(eswitch, eswitch_bytes, 0x04, 1);
    caps->merged_eswitch = (uint8_t)realmlx5_field(eswitch, eswitch_bytes, 0x1d, 1);
    caps->node_guid_modify = (uint8_t)realmlx5_field(eswitch, eswitch_bytes, 0x1e, 1);
    caps->manager_vport_valid = (uint8_t)realmlx5_field(eswitch, eswitch_bytes, 0x60, 1);
    caps->manager_vport = (uint16_t)realmlx5_field(eswitch, eswitch_bytes, 0x70, 16);
    /* Three flow_table_prop_layout blocks: forwarding at 0x200, ingress
     * filters at 0x400, egress filters at 0x600. In each: ft_support in
     * the first bit, log_max_ft_size at 0x22, max_ft_level at 0x38. */
    caps->fdb = (uint8_t)realmlx5_field(tables, tables_bytes, 0x200, 1);
    caps->fdb_log_max_size = (uint8_t)realmlx5_field(tables, tables_bytes, 0x200 + 0x22, 6);
    caps->fdb_max_level = (uint8_t)realmlx5_field(tables, tables_bytes, 0x200 + 0x38, 8);
    caps->ingress_acl = (uint8_t)realmlx5_field(tables, tables_bytes, 0x400, 1);
    caps->egress_acl = (uint8_t)realmlx5_field(tables, tables_bytes, 0x600, 1);
}
/* Why virtual functions cannot be switched on this function, as Linux's
 * mlx5_eswitch_check and mlx5_eswitch_enable_locked decide it; 0 when they
 * can as far as firmware's capabilities say. */
enum {
    REALMLX5_SRIOV_NOT_ETHERNET = 1u << 0,
    REALMLX5_SRIOV_NOT_MANAGER = 1u << 1,      /* eswitch_manager */
    REALMLX5_SRIOV_NO_FDB = 1u << 2,           /* no forwarding table in the switch */
    REALMLX5_SRIOV_NO_GROUP_MANAGER = 1u << 3, /* cannot name another function's port */
    REALMLX5_SRIOV_NO_L2_TABLE = 1u << 4       /* a virtual function's address changes are not reported */
};
static inline unsigned realmlx5_sriov_caps_missing(const struct realmlx5_sriov_caps *caps) {
    unsigned missing = 0;
    if (!caps->ethernet) missing |= REALMLX5_SRIOV_NOT_ETHERNET;
    if (!caps->eswitch_manager) missing |= REALMLX5_SRIOV_NOT_MANAGER;
    if (!caps->fdb) missing |= REALMLX5_SRIOV_NO_FDB;
    if (!caps->vport_group_manager) missing |= REALMLX5_SRIOV_NO_GROUP_MANAGER;
    if (!caps->log_max_l2_table) missing |= REALMLX5_SRIOV_NO_L2_TABLE;
    return missing;
}

/* ---- the PCI SR-IOV capability ------------------------------------------------ */
/* Extended capability 0x0010, 64 bytes, as configuration space holds it
 * (little-endian). The driver publishes those bytes; this reads them. */
#define REALMLX5_SRIOV_PCI_ID 0x0010u
#define REALMLX5_SRIOV_PCI_BYTES 64u
enum {
    REALMLX5_SRIOV_PCI_VF_ENABLE = 1u << 0,    /* control: virtual functions exist */
    REALMLX5_SRIOV_PCI_VF_MEMORY = 1u << 3,    /* control: they answer in memory space */
    REALMLX5_SRIOV_PCI_ARI_HIERARCHY = 1u << 4 /* control: function numbers are eight bits wide */
};
struct realmlx5_sriov_pci {
    uint8_t version;
    uint16_t next; /* offset of the next extended capability */
    uint32_t capabilities;
    uint16_t control, status;
    uint16_t initial_vfs, total_vfs, num_vfs;
    uint8_t dependency_link;
    uint16_t first_vf_offset, vf_stride, vf_device_id;
    uint32_t supported_page_sizes, system_page_size; /* bit n: pages of 4096 << n bytes */
    uint32_t vf_bar[6];
};
static inline uint16_t realmlx5_le16(const uint8_t *p) {
    return (uint16_t)(p[0] | (uint16_t)p[1] << 8);
}
static inline uint32_t realmlx5_le32(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
/* 1 when `raw` is an SR-IOV capability that could be read (not all ones). */
static inline int realmlx5_sriov_pci_decode(const uint8_t *raw, size_t bytes, struct realmlx5_sriov_pci *pci) {
    memset(pci, 0, sizeof(*pci));
    if (!raw || bytes < REALMLX5_SRIOV_PCI_BYTES) return 0;
    const uint32_t header = realmlx5_le32(raw);
    if (header == 0xffffffffu || (header & 0xffffu) != REALMLX5_SRIOV_PCI_ID) return 0;
    pci->version = (uint8_t)(header >> 16 & 0xf);
    pci->next = (uint16_t)(header >> 20);
    pci->capabilities = realmlx5_le32(raw + 0x04);
    pci->control = realmlx5_le16(raw + 0x08);
    pci->status = realmlx5_le16(raw + 0x0a);
    pci->initial_vfs = realmlx5_le16(raw + 0x0c);
    pci->total_vfs = realmlx5_le16(raw + 0x0e);
    pci->num_vfs = realmlx5_le16(raw + 0x10);
    pci->dependency_link = raw[0x12];
    pci->first_vf_offset = realmlx5_le16(raw + 0x14);
    pci->vf_stride = realmlx5_le16(raw + 0x16);
    pci->vf_device_id = realmlx5_le16(raw + 0x1a);
    pci->supported_page_sizes = realmlx5_le32(raw + 0x1c);
    pci->system_page_size = realmlx5_le32(raw + 0x20);
    for (unsigned i = 0; i < 6; ++i)
        pci->vf_bar[i] = realmlx5_le32(raw + 0x24 + i * 4);
    return 1;
}
/* Finds the capability in a function's extended configuration space.
 * `read` returns 0 when a word cannot be read. Returns its offset, or 0:
 * none, an unreadable word, or a list that does not end. */
static inline uint16_t realmlx5_sriov_pci_find(int (*read)(void *context, uint16_t offset, uint32_t *word),
                                               void *context) {
    uint16_t offset = 0x100;
    for (unsigned steps = 0; steps < 96; ++steps) {
        uint32_t header = 0;
        if (offset < 0x100 || offset > 0xffc || (offset & 3) || !read(context, offset, &header)) return 0;
        if (header == 0 || header == 0xffffffffu) return 0;
        if ((header & 0xffffu) == REALMLX5_SRIOV_PCI_ID)
            return offset <= 0x1000 - REALMLX5_SRIOV_PCI_BYTES ? offset : 0;
        offset = (uint16_t)(header >> 20);
        if (!offset) return 0;
    }
    return 0;
}
/* A routing id: bus in the top byte, then device (5 bits) and function (3),
 * or with ARI an eight-bit function. Virtual function `index` (from 0) of a
 * physical function has the id below; more than 0xffff when there is none. */
static inline uint32_t realmlx5_sriov_vf_rid(uint16_t pf_rid, uint16_t first_vf_offset, uint16_t vf_stride,
                                             unsigned index) {
    return (uint32_t)pf_rid + first_vf_offset + (uint32_t)index * vf_stride;
}
/* Whether configuration requests for that id pass the bridge above the
 * card as it is: the same bus (a higher one needs bus numbers the bridge
 * was not given), and without ARI forwarding in that bridge the same
 * device number, because a PCIe downstream port passes device 0 only. */
static inline int realmlx5_sriov_vf_reachable(uint16_t pf_rid, uint32_t vf_rid, int ari) {
    if (vf_rid > 0xffffu || (vf_rid >> 8) != (uint32_t)(pf_rid >> 8)) return 0;
    return ari || ((vf_rid >> 3) & 0x1f) == (uint32_t)((pf_rid >> 3) & 0x1f);
}
/* How many of the first `wanted` virtual functions can be reached so. */
static inline unsigned realmlx5_sriov_vfs_reachable(uint16_t pf_rid, const struct realmlx5_sriov_pci *pci,
                                                    unsigned wanted, int ari) {
    unsigned count = 0;
    if (wanted > pci->total_vfs) wanted = pci->total_vfs;
    while (count < wanted &&
           realmlx5_sriov_vf_reachable(pf_rid,
                                       realmlx5_sriov_vf_rid(pf_rid, pci->first_vf_offset, pci->vf_stride, count), ari))
        ++count;
    return count;
}

/* ---- the card's non-volatile configuration (read) ----------------------------- */
/* Whether the card is set to offer virtual functions at all is stored on
 * the card and read through the MNVDA register. This driver reads it and
 * never writes it. A request is the register with its header filled in
 * (what to read, how long it is) and the reply is the same register. */
#define REALMLX5_MNVDA_REGISTER 0x9024u
#define REALMLX5_MNVDA_HEADER 12u
#define REALMLX5_MNVDA_BYTES 268u
enum realmlx5_sriov_nv_item {
    REALMLX5_NV_GLOBAL_PCI_CONF, /* class 0, parameter 0x80: on or off, how many, for every function */
    REALMLX5_NV_GLOBAL_PCI_CAP,  /* class 0, parameter 0x81: what the card could be set to */
    REALMLX5_NV_PF_PCI_CONF      /* class 3, parameter 0x80: this physical function's own setting */
};
/* Fills `reg` (REALMLX5_MNVDA_BYTES) with the request; 0 for an unknown item. */
static inline int realmlx5_sriov_nv_request(uint8_t *reg, size_t bytes, enum realmlx5_sriov_nv_item item) {
    if (!reg || bytes < REALMLX5_MNVDA_BYTES) return 0;
    memset(reg, 0, bytes);
    switch (item) {
    case REALMLX5_NV_GLOBAL_PCI_CONF:
        realmlx5_field_set(reg, bytes, 0x17, 9, 12);    /* length of nv_global_pci_conf */
        realmlx5_field_set(reg, bytes, 0x28, 24, 0x80); /* class 0 (the byte before), parameter */
        return 1;
    case REALMLX5_NV_GLOBAL_PCI_CAP:
        realmlx5_field_set(reg, bytes, 0x17, 9, 20);
        realmlx5_field_set(reg, bytes, 0x28, 24, 0x81);
        return 1;
    case REALMLX5_NV_PF_PCI_CONF:
        realmlx5_field_set(reg, bytes, 0x17, 9, 16);
        realmlx5_field_set(reg, bytes, 0x20, 8, 3);     /* class 3: for one physical function */
        realmlx5_field_set(reg, bytes, 0x36, 10, 0x80); /* its index and bus are left 0, as Linux leaves them */
        return 1;
    }
    return 0;
}
struct realmlx5_sriov_nv {
    /* What the card could be set to. */
    uint8_t supported, max_vfs_per_pf_valid, per_pf_supported;
    uint16_t max_vfs_per_pf;
    /* What it is set to, for the next time it starts. */
    uint8_t enabled;    /* SRIOV_EN */
    uint8_t per_pf;     /* the count is each function's own */
    uint16_t total_vfs; /* NUM_OF_VFS, for every function alike */
    uint8_t pf_enabled;
    uint16_t pf_total_vfs;
};
/* Reads one reply into `nv`; the other items' fields are left as they are. */
static inline void realmlx5_sriov_nv_decode(const uint8_t *reg, size_t bytes, enum realmlx5_sriov_nv_item item,
                                            struct realmlx5_sriov_nv *nv) {
    const size_t data = REALMLX5_MNVDA_HEADER * 8;
    switch (item) {
    case REALMLX5_NV_GLOBAL_PCI_CONF:
        nv->per_pf = (uint8_t)realmlx5_field(reg, bytes, data + 0x11, 1);
        nv->enabled = (uint8_t)realmlx5_field(reg, bytes, data + 0x20, 1);
        nv->total_vfs = (uint16_t)realmlx5_field(reg, bytes, data + 0x30, 16);
        break;
    case REALMLX5_NV_GLOBAL_PCI_CAP:
        nv->max_vfs_per_pf_valid = (uint8_t)realmlx5_field(reg, bytes, data + 0x00, 1);
        nv->per_pf_supported = (uint8_t)realmlx5_field(reg, bytes, data + 0x14, 1);
        nv->supported = (uint8_t)realmlx5_field(reg, bytes, data + 0x20, 1);
        nv->max_vfs_per_pf = (uint16_t)realmlx5_field(reg, bytes, data + 0x30, 16);
        break;
    case REALMLX5_NV_PF_PCI_CONF:
        nv->pf_enabled = (uint8_t)realmlx5_field(reg, bytes, data + 0x09, 1);
        nv->pf_total_vfs = (uint16_t)realmlx5_field(reg, bytes, data + 0x50, 16);
        break;
    }
}
/* How many virtual functions the stored configuration gives this function
 * when the card next starts; 0 when they are off (as Linux's devlink
 * parameters enable_sriov and total_vfs read it). */
static inline unsigned realmlx5_sriov_nv_vfs(const struct realmlx5_sriov_nv *nv) {
    if (!nv->supported || !nv->enabled) return 0;
    if (!nv->per_pf) return nv->total_vfs;
    return nv->pf_enabled ? nv->pf_total_vfs : 0;
}

/* ---- firmware commands --------------------------------------------------------- */
/* Each fills `in` and returns the command's length, or 0 when it does not
 * fit `room` or an argument is out of range. A port of the switch ("vport")
 * is numbered: 0 the physical function itself, 1 + n virtual function n,
 * 0xffff the wire (uplink). A function id in ENABLE_HCA and in page
 * requests is numbered the same way: 0, then 1 + n. */
#define REALMLX5_VPORT_PF 0u
#define REALMLX5_VPORT_UPLINK 0xffffu
static inline uint16_t realmlx5_sriov_vf_vport(unsigned index) {
    return (uint16_t)(index + 1);
}
/* What `realmlx5 sriov` asks of the driver on a physical function, as one
 * number in the setting RealMLX5SriovCommand: the operation in the top
 * byte, a virtual function's number (or how many to make) in the next,
 * and 48 bits of what it is given: for CREATE two bits for each one's
 * owner (enum realmlx5_sriov_owner), for MAC the address, for LINK one of
 * REALMLX5_VPORT_DOWN, _UP, _FOLLOW. */
enum {
    REALMLX5_SRIOV_CREATE = 1,
    REALMLX5_SRIOV_REMOVE = 2,
    REALMLX5_SRIOV_MAC = 3,
    REALMLX5_SRIOV_LINK = 4,
    REALMLX5_SRIOV_VLAN = 5,  /* given: the VLAN in the low 12 bits (0 for none), its priority in the next 3 */
    REALMLX5_SRIOV_SPOOF = 6, /* given: 1 to pass only frames sent from the function's own address, 0 for any */
    REALMLX5_SRIOV_RATE =
        7 /* given: the most it may send in Mbit/s in the low 32 bits (0: no limit), its share above */
};
/* The switch's scheduler, which would hold a function to a rate: three bits
 * of the quality-of-service capability page (mlx5_ifc qos_cap_bits). */
struct realmlx5_sriov_qos {
    uint8_t esw_scheduling, esw_bw_share, esw_rate_limit;
    uint32_t max_share; /* the largest share an element may be given */
};
static inline void realmlx5_sriov_qos_decode(const uint8_t *qos, size_t bytes, struct realmlx5_sriov_qos *out) {
    out->esw_scheduling = (uint8_t)realmlx5_field(qos, bytes, 0x01, 1);
    out->esw_bw_share = (uint8_t)realmlx5_field(qos, bytes, 0x02, 1);
    out->esw_rate_limit = (uint8_t)realmlx5_field(qos, bytes, 0x03, 1);
    out->max_share = (uint32_t)realmlx5_field(qos, bytes, 0xe0, 32);
}
enum realmlx5_sriov_owner {
    REALMLX5_SRIOV_OWNER_HELD = 0, /* realmlx5-vf: kept, driven by nothing */
    REALMLX5_SRIOV_OWNER_KEXT = 1, /* realmlx5-vf-kext: a kernel extension that passes it to a guest */
    REALMLX5_SRIOV_OWNER_DEXT = 2, /* realmlx5-vf-dext: a driver extension that does */
    REALMLX5_SRIOV_OWNER_SELF = 3  /* realmlx5-vf-self: this driver, as another interface */
};
#define REALMLX5_SRIOV_MAX_VFS 6u
static inline uint64_t realmlx5_sriov_command(unsigned operation, unsigned number, uint64_t given) {
    return (uint64_t)(operation & 0xff) << 56 | (uint64_t)(number & 0xff) << 48 | (given & 0xffffffffffffull);
}
static inline unsigned realmlx5_sriov_command_operation(uint64_t command) {
    return (unsigned)(command >> 56);
}
static inline unsigned realmlx5_sriov_command_number(uint64_t command) {
    return (unsigned)(command >> 48) & 0xff;
}
static inline uint64_t realmlx5_sriov_command_given(uint64_t command) {
    return command & 0xffffffffffffull;
}
/* Who a virtual function is for, as the commands and the setting take it:
 * host, this Mac, as another interface of this driver; guest, a virtual
 * machine, through whichever driver passes it there; reserved, nobody. The
 * words of the first builds are still taken: self for host, kext for guest,
 * held for reserved, and dext for a guest served by a driver extension, which
 * no passthrough driver is today. Returns the owner, or -1 for another word. */
static inline int realmlx5_sriov_owner_named(const char *word, size_t length) {
    static const struct {
        const char *name;
        int owner;
    } words[] = {{"host", REALMLX5_SRIOV_OWNER_SELF},     {"guest", REALMLX5_SRIOV_OWNER_KEXT},
                 {"reserved", REALMLX5_SRIOV_OWNER_HELD}, {"self", REALMLX5_SRIOV_OWNER_SELF},
                 {"kext", REALMLX5_SRIOV_OWNER_KEXT},     {"dext", REALMLX5_SRIOV_OWNER_DEXT},
                 {"held", REALMLX5_SRIOV_OWNER_HELD}};
    for (unsigned which = 0; which < sizeof(words) / sizeof(words[0]); ++which) {
        size_t i = 0;
        while (words[which].name[i] && i < length && words[which].name[i] == word[i])
            ++i;
        if (!words[which].name[i] && i == length) return words[which].owner;
    }
    return -1;
}
/* The word shown for an owner. */
static inline const char *realmlx5_sriov_owner_word(unsigned owner) {
    switch (owner & 3) {
    case REALMLX5_SRIOV_OWNER_SELF: return "host";
    case REALMLX5_SRIOV_OWNER_KEXT: return "guest";
    case REALMLX5_SRIOV_OWNER_DEXT: return "guest-dext";
    default: return "reserved";
    }
}
/* The setting RealMLX5SriovAtStart, kept in the machine's non-volatile
 * variables: the virtual functions the driver makes on the card's first
 * port each time it starts on it, written as the arguments of `realmlx5
 * sriov create` after the port: how many (1 to REALMLX5_SRIOV_MAX_VFS), then
 * up to that many owners (host, guest, reserved), the last one given
 * standing for the rest and host where none is given. The text ends at
 * `length` or at a zero byte. Returns 1 and the CREATE command, or 0 for a
 * text that is not that. */
static inline int realmlx5_sriov_at_start(const char *text, size_t length, uint64_t *command) {
    size_t at = 0;
    unsigned count = 0, digits = 0, owner = REALMLX5_SRIOV_OWNER_SELF, given = 0;
    uint64_t owners = 0;
    while (at < length && text[at] == ' ')
        ++at;
    for (; at < length && text[at] >= '0' && text[at] <= '9' && digits < 2; ++at, ++digits)
        count = count * 10 + (unsigned)(text[at] - '0');
    if (!digits || count < 1 || count > REALMLX5_SRIOV_MAX_VFS) return 0;
    if (at < length && text[at] && text[at] != ' ') return 0;
    for (;;) {
        while (at < length && text[at] == ' ')
            ++at;
        if (at >= length || !text[at]) break;
        size_t end = at;
        while (end < length && text[end] && text[end] != ' ')
            ++end;
        const int which = realmlx5_sriov_owner_named(text + at, end - at);
        if (which < 0 || given == count) return 0;
        owner = (unsigned)which;
        owners |= (uint64_t)owner << (2 * given++);
        at = end;
    }
    for (; given < count; ++given)
        owners |= (uint64_t)owner << (2 * given);
    *command = realmlx5_sriov_command(REALMLX5_SRIOV_CREATE, count, owners);
    return 1;
}
/* An address a virtual function may be given: not a group address, not all zero. */
static inline int realmlx5_sriov_mac_usable(uint64_t mac) {
    return mac && !(mac >> 48) && !((mac >> 40) & 1);
}
enum {
    REALMLX5_OP_ENABLE_HCA = 0x104,
    REALMLX5_OP_DISABLE_HCA = 0x105,
    REALMLX5_OP_QUERY_ESW_FUNCTIONS = 0x740,
    REALMLX5_OP_QUERY_VPORT_STATE = 0x750,
    REALMLX5_OP_MODIFY_VPORT_STATE = 0x751,
    REALMLX5_OP_MODIFY_ESW_VPORT_CONTEXT = 0x753,
    REALMLX5_OP_QUERY_NIC_VPORT_CONTEXT = 0x754,
    REALMLX5_OP_QUERY_VPORT_COUNTER = 0x770,
    REALMLX5_OP_MODIFY_NIC_VPORT_CONTEXT = 0x755,
    REALMLX5_OP_SET_L2_TABLE_ENTRY = 0x829,
    REALMLX5_OP_DELETE_L2_TABLE_ENTRY = 0x82b,
    REALMLX5_OP_SET_FLOW_TABLE_ROOT = 0x92f,
    REALMLX5_OP_CREATE_FLOW_TABLE = 0x930,
    REALMLX5_OP_DESTROY_FLOW_TABLE = 0x931,
    REALMLX5_OP_CREATE_FLOW_GROUP = 0x933,
    REALMLX5_OP_DESTROY_FLOW_GROUP = 0x934,
    REALMLX5_OP_SET_FLOW_TABLE_ENTRY = 0x936,
    REALMLX5_OP_DELETE_FLOW_TABLE_ENTRY = 0x938
};
enum { REALMLX5_FLOW_TABLE_FDB = 4 };
/* The event the card raises when a function changed its addresses or its
 * receive mode (the port number is 16 bits, 2 bytes into the event's data). */
enum { REALMLX5_EVENT_NIC_VPORT_CHANGE = 0x0d };
/* The header every command starts with; clears `bytes` first. */
static inline size_t realmlx5_command_begin(uint8_t *in, size_t room, size_t bytes, uint16_t opcode,
                                            uint16_t modifier) {
    if (!in || room < bytes || bytes < 16) return 0;
    memset(in, 0, bytes);
    in[0] = (uint8_t)(opcode >> 8);
    in[1] = (uint8_t)opcode;
    in[6] = (uint8_t)(modifier >> 8);
    in[7] = (uint8_t)modifier;
    return bytes;
}
/* Which port a command is about: another function's when it is not ours. */
static inline void realmlx5_command_vport(uint8_t *in, uint16_t vport, int other) {
    in[8] = other ? 0x80 : 0;
    in[10] = (uint8_t)(vport >> 8);
    in[11] = (uint8_t)vport;
}

/* ENABLE_HCA / DISABLE_HCA for a virtual function: `function` is 1 + index.
 * Function 0 is this one and is not to be touched through here. */
static inline size_t realmlx5_sriov_enable_hca(uint8_t *in, size_t room, uint16_t function, int enable) {
    if (!function) return 0;
    const size_t bytes =
        realmlx5_command_begin(in, room, 16, enable ? REALMLX5_OP_ENABLE_HCA : REALMLX5_OP_DISABLE_HCA, 0);
    if (!bytes) return 0;
    in[10] = (uint8_t)(function >> 8);
    in[11] = (uint8_t)function;
    return bytes;
}
/* QUERY_ESW_FUNCTIONS: what the card says of the host's functions. The
 * reply's host_params_context starts 16 bytes in. */
static inline size_t realmlx5_sriov_query_functions(uint8_t *in, size_t room) {
    return realmlx5_command_begin(in, room, 16, REALMLX5_OP_QUERY_ESW_FUNCTIONS, 0);
}
struct realmlx5_sriov_functions {
    uint8_t pf_absent, pf_disabled;
    uint16_t num_vfs, total_vfs;
};
static inline int realmlx5_sriov_functions_decode(const uint8_t *out, size_t bytes,
                                                  struct realmlx5_sriov_functions *functions) {
    memset(functions, 0, sizeof(*functions));
    if (!out || bytes < 16 + 8) return 0;
    functions->pf_absent = (uint8_t)realmlx5_field(out, bytes, 0x80 + 0x0d, 1);
    functions->pf_disabled = (uint8_t)realmlx5_field(out, bytes, 0x80 + 0x0f, 1);
    functions->num_vfs = (uint16_t)realmlx5_field(out, bytes, 0x80 + 0x10, 16);
    functions->total_vfs = (uint16_t)realmlx5_field(out, bytes, 0x80 + 0x20, 16);
    return 1;
}

/* The state of a port of the switch. */
enum { REALMLX5_VPORT_DOWN = 0, REALMLX5_VPORT_UP = 1, REALMLX5_VPORT_FOLLOW = 2 }; /* follow: as the wire is */
enum { REALMLX5_VPORT_STATE_OWN = 0, REALMLX5_VPORT_STATE_ESW = 1, REALMLX5_VPORT_STATE_UPLINK = 2 }; /* op_mod */
static inline size_t realmlx5_sriov_query_vport_state(uint8_t *in, size_t room, uint16_t vport) {
    const size_t bytes = realmlx5_command_begin(in, room, 16, REALMLX5_OP_QUERY_VPORT_STATE, REALMLX5_VPORT_STATE_ESW);
    if (bytes) realmlx5_command_vport(in, vport, vport != 0);
    return bytes;
}
/* QUERY_VPORT_COUNTER for a virtual function's port, asked by the function
 * that runs the switch: what the card counted for that port alone. The reply
 * is 16 bytes and thirteen pairs of packets and bytes; `received` is what
 * the virtual function received. Asked with vport 0 it is the asking
 * function's own, which a virtual function may ask too. The totals are
 * Ethernet's and RDMA's together; the card keeps RDMA's apart as well. */
#define REALMLX5_VPORT_COUNTER_BYTES 224u
/* The whole reply as the card writes it, reserved end included: what is asked for. */
#define REALMLX5_VPORT_COUNTER_REPLY_BYTES 528u
struct realmlx5_sriov_vport_counters {
    uint64_t rx_packets, rx_bytes, tx_packets, tx_bytes, rx_errors, tx_errors;
    uint64_t rdma_rx_packets, rdma_rx_bytes, rdma_tx_packets, rdma_tx_bytes;
};
static inline size_t realmlx5_sriov_query_vport_counter(uint8_t *in, size_t room, uint16_t vport) {
    const size_t bytes = realmlx5_command_begin(in, room, 32, REALMLX5_OP_QUERY_VPORT_COUNTER, 0);
    if (bytes) realmlx5_command_vport(in, vport, vport != 0);
    return bytes;
}
static inline int realmlx5_sriov_vport_counters_decode(const uint8_t *out, size_t bytes,
                                                       struct realmlx5_sriov_vport_counters *counters) {
    /* Pairs in the reply's order: errors received and sent, then unicast,
     * multicast and broadcast each received and sent, InfiniBand's first. */
    enum { rx_errors = 0, tx_errors = 1, first_traffic = 2, first_ethernet = 6, pairs = 12 };
    if (!out || !counters || bytes < REALMLX5_VPORT_COUNTER_BYTES) return 0;
    memset(counters, 0, sizeof(*counters));
    for (unsigned pair = 0; pair < pairs; ++pair) {
        uint64_t packets = 0, octets = 0;
        for (unsigned i = 0; i < 8; ++i) {
            packets = packets << 8 | out[16 + 16 * pair + i];
            octets = octets << 8 | out[16 + 16 * pair + 8 + i];
        }
        if (pair == rx_errors)
            counters->rx_errors = packets;
        else if (pair == tx_errors)
            counters->tx_errors = packets;
        else if ((pair - first_traffic) % 2 == 0) {
            counters->rx_packets += packets;
            counters->rx_bytes += octets;
            if (pair < first_ethernet) {
                counters->rdma_rx_packets += packets;
                counters->rdma_rx_bytes += octets;
            }
        } else {
            counters->tx_packets += packets;
            counters->tx_bytes += octets;
            if (pair < first_ethernet) {
                counters->rdma_tx_packets += packets;
                counters->rdma_tx_bytes += octets;
            }
        }
    }
    return 1;
}
/* From the reply (16 bytes at least): what it was set to, and what it is. */
static inline void realmlx5_sriov_vport_state_decode(const uint8_t *out, uint8_t *admin, uint8_t *state) {
    *admin = out[15] >> 4;
    *state = out[15] & 0xf;
}
/* MODIFY_VPORT_STATE for a virtual function's port, as the switch's manager.
 * 20 bytes: the length Linux sends to every card. */
static inline size_t realmlx5_sriov_modify_vport_state(uint8_t *in, size_t room, uint16_t vport, unsigned admin) {
    if (!vport || vport == REALMLX5_VPORT_UPLINK || admin > REALMLX5_VPORT_FOLLOW) return 0;
    const size_t bytes = realmlx5_command_begin(in, room, 20, REALMLX5_OP_MODIFY_VPORT_STATE, REALMLX5_VPORT_STATE_ESW);
    if (!bytes) return 0;
    realmlx5_command_vport(in, vport, 1);
    in[15] = (uint8_t)(admin << 4);
    return bytes;
}

/* A function's own view of its port (nic_vport_context): its address, the
 * addresses it listed, its receive mode. The context starts 16 bytes into
 * the reply; an address list follows it, eight bytes each with the address
 * in the last six. */
enum { REALMLX5_VPORT_LIST_UNICAST = 0, REALMLX5_VPORT_LIST_MULTICAST = 1, REALMLX5_VPORT_LIST_VLAN = 2 };
#define REALMLX5_NIC_VPORT_CONTEXT_BYTES 256u
static inline size_t realmlx5_sriov_query_nic_vport(uint8_t *in, size_t room, uint16_t vport, unsigned list) {
    if (list > REALMLX5_VPORT_LIST_VLAN) return 0;
    const size_t bytes = realmlx5_command_begin(in, room, 16, REALMLX5_OP_QUERY_NIC_VPORT_CONTEXT, 0);
    if (!bytes) return 0;
    realmlx5_command_vport(in, vport, vport != 0);
    in[12] = (uint8_t)list;
    return bytes;
}
struct realmlx5_sriov_nic_vport {
    uint8_t mac[6]; /* the address the function starts with (permanent_address) */
    uint64_t node_guid;
    uint16_t mtu;
    uint8_t promisc_uc, promisc_mc, promisc_all;
    uint8_t list_type;
    uint16_t list_size;
};
static inline int realmlx5_sriov_nic_vport_decode(const uint8_t *out, size_t bytes,
                                                  struct realmlx5_sriov_nic_vport *vport) {
    memset(vport, 0, sizeof(*vport));
    if (!out || bytes < 16 + REALMLX5_NIC_VPORT_CONTEXT_BYTES) return 0;
    const uint8_t *context = out + 16;
    vport->mtu = (uint16_t)realmlx5_field(context, 256, 0x130, 16);
    vport->node_guid = realmlx5_field(context, 256, 0x1c0, 64);
    vport->promisc_uc = (uint8_t)realmlx5_field(context, 256, 0x780, 1);
    vport->promisc_mc = (uint8_t)realmlx5_field(context, 256, 0x781, 1);
    vport->promisc_all = (uint8_t)realmlx5_field(context, 256, 0x782, 1);
    vport->list_type = (uint8_t)realmlx5_field(context, 256, 0x785, 3);
    vport->list_size = (uint16_t)realmlx5_field(context, 256, 0x790, 16);
    memcpy(vport->mac, context + 246, 6);
    return 1;
}
/* Address `index` of the list in a reply; 0 when the reply does not hold it. */
static inline int realmlx5_sriov_nic_vport_address(const uint8_t *out, size_t bytes, unsigned index, uint8_t mac[6]) {
    const size_t at = 16 + REALMLX5_NIC_VPORT_CONTEXT_BYTES + (size_t)index * 8 + 2;
    if (!out || at + 6 > bytes) return 0;
    memcpy(mac, out + at, 6);
    return 1;
}
#define REALMLX5_MODIFY_NIC_VPORT_BYTES 512u
/* MODIFY_NIC_VPORT_CONTEXT of a virtual function: the address it starts
 * with. Not a group address. */
static inline size_t realmlx5_sriov_set_vf_mac(uint8_t *in, size_t room, uint16_t vport, const uint8_t mac[6]) {
    if (!vport || vport == REALMLX5_VPORT_UPLINK || !mac || (mac[0] & 1)) return 0;
    const size_t bytes =
        realmlx5_command_begin(in, room, REALMLX5_MODIFY_NIC_VPORT_BYTES, REALMLX5_OP_MODIFY_NIC_VPORT_CONTEXT, 0);
    if (!bytes) return 0;
    realmlx5_command_vport(in, vport, 1);
    in[15] = 0x08; /* field_select.permanent_address */
    memcpy(in + 256 + 246, mac, 6);
    return bytes;
}
/* The node GUID Linux derives from that address, for RDMA in the guest:
 * the address with ff fe in its middle. */
static inline uint64_t realmlx5_sriov_guid_from_mac(const uint8_t mac[6]) {
    return (uint64_t)mac[0] << 56 | (uint64_t)mac[1] << 48 | (uint64_t)mac[2] << 40 | (uint64_t)0xfffe << 24 |
           (uint64_t)mac[3] << 16 | (uint64_t)mac[4] << 8 | mac[5];
}
static inline size_t realmlx5_sriov_set_vf_guid(uint8_t *in, size_t room, uint16_t vport, uint64_t guid) {
    if (!vport || vport == REALMLX5_VPORT_UPLINK) return 0;
    const size_t bytes =
        realmlx5_command_begin(in, room, REALMLX5_MODIFY_NIC_VPORT_BYTES, REALMLX5_OP_MODIFY_NIC_VPORT_CONTEXT, 0);
    if (!bytes) return 0;
    realmlx5_command_vport(in, vport, 1);
    in[14] = 0x02; /* field_select.node_guid */
    realmlx5_field_set(in + 256, 256, 0x1c0, 64, guid);
    return bytes;
}
/* Ask to be told (REALMLX5_EVENT_NIC_VPORT_CHANGE) when a port's function
 * changes its addresses or receive mode. One event disarms it; it is armed
 * again after the change is read. `events` 0 stops them. */
enum { REALMLX5_VPORT_EVENT_UNICAST = 1, REALMLX5_VPORT_EVENT_MULTICAST = 2, REALMLX5_VPORT_EVENT_PROMISC = 4 };
static inline size_t realmlx5_sriov_arm_vport_events(uint8_t *in, size_t room, uint16_t vport, unsigned events) {
    if (vport == REALMLX5_VPORT_UPLINK || events > 7) return 0;
    const size_t bytes =
        realmlx5_command_begin(in, room, REALMLX5_MODIFY_NIC_VPORT_BYTES, REALMLX5_OP_MODIFY_NIC_VPORT_CONTEXT, 0);
    if (!bytes) return 0;
    realmlx5_command_vport(in, vport, vport != 0);
    in[15] = 0x20;      /* field_select.change_event */
    in[256 + 4] = 0x80; /* arm_change_event */
    in[256 + 7] = (uint8_t)((events & REALMLX5_VPORT_EVENT_UNICAST ? 0x01 : 0) |
                            (events & REALMLX5_VPORT_EVENT_MULTICAST ? 0x02 : 0) |
                            (events & REALMLX5_VPORT_EVENT_PROMISC ? 0x08 : 0));
    return bytes;
}
/* MODIFY_ESW_VPORT_CONTEXT: a VLAN the switch puts on everything a virtual
 * function sends and takes off what it receives, so the guest sees no tag
 * (0 for none). `priority` is the tag's, 0 to 7. */
#define REALMLX5_MODIFY_ESW_VPORT_BYTES 272u
static inline size_t realmlx5_sriov_set_vf_vlan(uint8_t *in, size_t room, uint16_t vport, uint16_t vlan,
                                                unsigned priority) {
    if (!vport || vport == REALMLX5_VPORT_UPLINK || vlan > 4095 || priority > 7) return 0;
    const size_t bytes =
        realmlx5_command_begin(in, room, REALMLX5_MODIFY_ESW_VPORT_BYTES, REALMLX5_OP_MODIFY_ESW_VPORT_CONTEXT, 0);
    if (!bytes) return 0;
    realmlx5_command_vport(in, vport, 1);
    in[15] = 0x0a; /* field_select: vport_cvlan_strip and vport_cvlan_insert */
    if (vlan || priority) {
        in[16] = 0x08 | 0x01; /* strip; insert when the frame has none (1 of the two-bit field) */
        realmlx5_field_set(in + 16, 256, 0x51, 3, priority);
        realmlx5_field_set(in + 16, 256, 0x54, 12, vlan);
    }
    return bytes;
}

/* The address table of the multi-function switch below the embedded one:
 * an address a virtual function uses is entered here as well, as Linux
 * does (mpfs.c). `index` is the driver's to choose, below 1 << log_max_l2_table. */
static inline size_t realmlx5_sriov_l2_entry(uint8_t *in, size_t room, uint32_t index, const uint8_t mac[6]) {
    if (index >> 24) return 0;
    const size_t bytes = realmlx5_command_begin(
        in, room, 64, mac ? REALMLX5_OP_SET_L2_TABLE_ENTRY : REALMLX5_OP_DELETE_L2_TABLE_ENTRY, 0);
    if (!bytes) return 0;
    in[21] = (uint8_t)(index >> 16);
    in[22] = (uint8_t)(index >> 8);
    in[23] = (uint8_t)index;
    if (mac) memcpy(in + 34, mac, 6);
    return bytes;
}

/* The switch's forwarding table in legacy mode, as Linux lays it out
 * (esw/legacy.c): one table of 1 << log_size entries in three groups.
 *   addresses  entries 0 .. size-3   the whole destination address
 *   multicast  entry size-2          the group bit of the destination only
 *   everything entry size-1          the port a frame came from only
 * An address entry forwards to one port, or for a group address to every
 * port that listens. */
enum realmlx5_fdb_group { REALMLX5_FDB_ADDRESSES, REALMLX5_FDB_MULTICAST, REALMLX5_FDB_EVERYTHING };
static inline size_t realmlx5_fdb_table_create(uint8_t *in, size_t room, unsigned level, unsigned log_size) {
    if (level > 255 || log_size < 2 || log_size > 31) return 0;
    const size_t bytes = realmlx5_command_begin(in, room, 64, REALMLX5_OP_CREATE_FLOW_TABLE, 0);
    if (!bytes) return 0;
    in[16] = REALMLX5_FLOW_TABLE_FDB;
    in[24 + 1] = (uint8_t)level;
    in[24 + 3] = (uint8_t)log_size;
    return bytes;
}
/* The table's number, from the reply to its creation. */
static inline uint32_t realmlx5_fdb_created(const uint8_t *out) {
    return (uint32_t)out[9] << 16 | (uint32_t)out[10] << 8 | out[11];
}
/* SET_FLOW_TABLE_ROOT: frames in the switch start at this table. */
static inline size_t realmlx5_fdb_table_root(uint8_t *in, size_t room, uint32_t table) {
    if (table >> 24) return 0;
    const size_t bytes = realmlx5_command_begin(in, room, 64, REALMLX5_OP_SET_FLOW_TABLE_ROOT, 0);
    if (!bytes) return 0;
    in[16] = REALMLX5_FLOW_TABLE_FDB;
    in[21] = (uint8_t)(table >> 16);
    in[22] = (uint8_t)(table >> 8);
    in[23] = (uint8_t)table;
    return bytes;
}
static inline size_t realmlx5_fdb_table_destroy(uint8_t *in, size_t room, uint32_t table) {
    if (table >> 24) return 0;
    const size_t bytes = realmlx5_command_begin(in, room, 64, REALMLX5_OP_DESTROY_FLOW_TABLE, 0);
    if (!bytes) return 0;
    in[16] = REALMLX5_FLOW_TABLE_FDB;
    in[21] = (uint8_t)(table >> 16);
    in[22] = (uint8_t)(table >> 8);
    in[23] = (uint8_t)table;
    return bytes;
}
#define REALMLX5_FLOW_GROUP_BYTES 1024u
static inline size_t realmlx5_fdb_group_create(uint8_t *in, size_t room, uint32_t table, unsigned log_size,
                                               enum realmlx5_fdb_group group) {
    if (table >> 24 || log_size < 2 || log_size > 31) return 0;
    const size_t bytes = realmlx5_command_begin(in, room, REALMLX5_FLOW_GROUP_BYTES, REALMLX5_OP_CREATE_FLOW_GROUP, 0);
    if (!bytes) return 0;
    const uint32_t size = (uint32_t)1 << log_size;
    uint32_t first = 0, last = 0;
    in[16] = REALMLX5_FLOW_TABLE_FDB;
    in[21] = (uint8_t)(table >> 16);
    in[22] = (uint8_t)(table >> 8);
    in[23] = (uint8_t)table;
    switch (group) {
    case REALMLX5_FDB_ADDRESSES:
        last = size - 3;
        in[63] = 1;                   /* match_criteria_enable: outer headers */
        memset(in + 64 + 8, 0xff, 6); /* the destination address, all of it */
        break;
    case REALMLX5_FDB_MULTICAST:
        first = last = size - 2;
        in[63] = 1;
        in[64 + 8] = 0x01; /* its group bit */
        break;
    case REALMLX5_FDB_EVERYTHING:
        first = last = size - 1;
        in[63] = 2; /* miscellaneous parameters */
        in[64 + 64 + 6] = 0xff;
        in[64 + 64 + 7] = 0xff; /* source_port */
        break;
    default: return 0;
    }
    realmlx5_field_set(in, bytes, 0xe0, 32, first);
    realmlx5_field_set(in, bytes, 0x120, 32, last);
    return bytes;
}
static inline uint32_t realmlx5_fdb_group_created(const uint8_t *out) {
    return (uint32_t)out[9] << 16 | (uint32_t)out[10] << 8 | out[11];
}
static inline size_t realmlx5_fdb_group_destroy(uint8_t *in, size_t room, uint32_t table, uint32_t group) {
    if (table >> 24) return 0;
    const size_t bytes = realmlx5_command_begin(in, room, 64, REALMLX5_OP_DESTROY_FLOW_GROUP, 0);
    if (!bytes) return 0;
    in[16] = REALMLX5_FLOW_TABLE_FDB;
    in[21] = (uint8_t)(table >> 16);
    in[22] = (uint8_t)(table >> 8);
    in[23] = (uint8_t)table;
    realmlx5_field_set(in, bytes, 0xc0, 32, group);
    return bytes;
}
/* One entry: frames that match go to these ports of the switch (1 to 64).
 *   ADDRESSES   destination `mac`
 *   MULTICAST   any group destination (`mac` unused)
 *   EVERYTHING  whatever arrived from the wire and matched nothing above
 * `from_uplink` narrows an ADDRESSES or MULTICAST entry to frames that came
 * from the wire, which Linux does for the copies given to a port that asked
 * for every group address. The entry's place in the table is `index`. */
/* 64 of command and 768 of flow context (mlx5_ifc flow_context_bits: the
 * destinations follow at 0x1800 bits), as the receive tables' entries have it. */
#define REALMLX5_FDB_ENTRY_BYTES 832u
#define REALMLX5_FDB_ENTRY_PORTS 64u
static inline size_t realmlx5_fdb_entry_set(uint8_t *in, size_t room, uint32_t table, uint32_t group_id, uint32_t index,
                                            enum realmlx5_fdb_group group, const uint8_t mac[6], int from_uplink,
                                            const uint16_t *vports, unsigned count) {
    if (table >> 24 || !vports || !count || count > REALMLX5_FDB_ENTRY_PORTS) return 0;
    if (group == REALMLX5_FDB_ADDRESSES && !mac) return 0;
    const size_t total = REALMLX5_FDB_ENTRY_BYTES + (size_t)count * 8;
    const size_t bytes = realmlx5_command_begin(in, room, total, REALMLX5_OP_SET_FLOW_TABLE_ENTRY, 0);
    if (!bytes) return 0;
    uint8_t *context = in + 64, *match = context + 64;
    in[16] = REALMLX5_FLOW_TABLE_FDB;
    in[21] = (uint8_t)(table >> 16);
    in[22] = (uint8_t)(table >> 8);
    in[23] = (uint8_t)table;
    realmlx5_field_set(in, bytes, 0x100, 32, index);
    realmlx5_field_set(context, 768, 0x20, 32, group_id);
    context[15] = 0x04; /* action: forward to the destinations */
    realmlx5_field_set(context, 768, 0x88, 24, count);
    if (group == REALMLX5_FDB_ADDRESSES)
        memcpy(match + 8, mac, 6);
    else if (group == REALMLX5_FDB_MULTICAST)
        match[8] = 0x01;
    if (from_uplink || group == REALMLX5_FDB_EVERYTHING) {
        match[64 + 6] = 0xff;
        match[64 + 7] = 0xff; /* source_port: the uplink */
    }
    for (unsigned i = 0; i < count; ++i) {
        uint8_t *destination = in + REALMLX5_FDB_ENTRY_BYTES + (size_t)i * 8;
        destination[0] = 0; /* destination_type: a port of the switch */
        destination[2] = (uint8_t)(vports[i] >> 8);
        destination[3] = (uint8_t)vports[i];
    }
    return bytes;
}
static inline size_t realmlx5_fdb_entry_delete(uint8_t *in, size_t room, uint32_t table, uint32_t index) {
    if (table >> 24) return 0;
    const size_t bytes = realmlx5_command_begin(in, room, 64, REALMLX5_OP_DELETE_FLOW_TABLE_ENTRY, 0);
    if (!bytes) return 0;
    in[16] = REALMLX5_FLOW_TABLE_FDB;
    in[21] = (uint8_t)(table >> 16);
    in[22] = (uint8_t)(table >> 8);
    in[23] = (uint8_t)table;
    realmlx5_field_set(in, bytes, 0x100, 32, index);
    return bytes;
}

/* A function's own filters in the switch, as Linux's legacy mode lays them
 * out (esw/acl): a table of four entries on what the function sends
 * ("ingress", into the switch) and one on what it is given ("egress"),
 * each entry in a group of its own. The last entry of each drops whatever
 * the ones before it did not pass.
 *   ingress 0  no tag and the function's address   (a VLAN and the address check)
 *   ingress 1  no tag                              (a VLAN alone)
 *   ingress 2  the function's address              (the address check alone)
 *   egress  0  the function's VLAN, tagged
 *   3          everything: dropped
 * The commands are the forwarding table's with the table type and the
 * function's port named, which realmlx5_acl_place does to one already written. */
enum { REALMLX5_FLOW_TABLE_EGRESS_ACL = 2, REALMLX5_FLOW_TABLE_INGRESS_ACL = 3 };
enum { REALMLX5_ACL_LOG_SIZE = 2, REALMLX5_ACL_DROP_INDEX = 3 };
enum { REALMLX5_ACL_MATCH_SOURCE = 1, REALMLX5_ACL_MATCH_UNTAGGED = 2, REALMLX5_ACL_MATCH_VLAN = 4 };
static inline size_t realmlx5_acl_place(uint8_t *in, size_t bytes, uint16_t vport, int egress) {
    if (!bytes || !vport || vport == REALMLX5_VPORT_UPLINK) return 0;
    realmlx5_command_vport(in, vport, 1);
    in[16] = egress ? REALMLX5_FLOW_TABLE_EGRESS_ACL : REALMLX5_FLOW_TABLE_INGRESS_ACL;
    return bytes;
}
static inline size_t realmlx5_acl_table_create(uint8_t *in, size_t room, uint16_t vport, int egress) {
    return realmlx5_acl_place(in, realmlx5_fdb_table_create(in, room, 0, REALMLX5_ACL_LOG_SIZE), vport, egress);
}
/* What an entry looks at, written as a group's mask (`value` 0) or an
 * entry's values: `match` is of REALMLX5_ACL_MATCH_*. */
static inline void realmlx5_acl_fields(uint8_t *fields, unsigned match, int value, const uint8_t mac[6],
                                       uint16_t vlan) {
    if (match & REALMLX5_ACL_MATCH_SOURCE) {
        if (value)
            memcpy(fields, mac, 6);
        else
            memset(fields, 0xff, 6);
    }
    /* cvlan_tag: looked at by both, set only where a tag is wanted. */
    if (match & (REALMLX5_ACL_MATCH_UNTAGGED | REALMLX5_ACL_MATCH_VLAN))
        fields[18] = (uint8_t)((!value || (match & REALMLX5_ACL_MATCH_VLAN)) ? 0x80 : 0);
    if (match & REALMLX5_ACL_MATCH_VLAN) {
        const uint16_t vid = value ? vlan : 0x0fff;
        fields[14] = (uint8_t)(vid >> 8);
        fields[15] = (uint8_t)vid;
    }
}
static inline size_t realmlx5_acl_group_create(uint8_t *in, size_t room, uint16_t vport, int egress, uint32_t table,
                                               uint32_t index, unsigned match) {
    if (table >> 24 || index > REALMLX5_ACL_DROP_INDEX) return 0;
    const size_t bytes = realmlx5_command_begin(in, room, REALMLX5_FLOW_GROUP_BYTES, REALMLX5_OP_CREATE_FLOW_GROUP, 0);
    if (!realmlx5_acl_place(in, bytes, vport, egress)) return 0;
    in[21] = (uint8_t)(table >> 16);
    in[22] = (uint8_t)(table >> 8);
    in[23] = (uint8_t)table;
    if (match) {
        in[63] = 1; /* match_criteria_enable: outer headers */
        realmlx5_acl_fields(in + 64, match, 0, NULL, 0);
    }
    realmlx5_field_set(in, bytes, 0xe0, 32, index);
    realmlx5_field_set(in, bytes, 0x120, 32, index);
    return bytes;
}
/* An entry: frames that match are passed (`allow`) or dropped. */
static inline size_t realmlx5_acl_entry_set(uint8_t *in, size_t room, uint16_t vport, int egress, uint32_t table,
                                            uint32_t group_id, uint32_t index, int allow, unsigned match,
                                            const uint8_t mac[6], uint16_t vlan) {
    if (table >> 24 || index > REALMLX5_ACL_DROP_INDEX || vlan > 4095) return 0;
    if ((match & REALMLX5_ACL_MATCH_SOURCE) && !mac) return 0;
    const size_t bytes =
        realmlx5_command_begin(in, room, REALMLX5_FDB_ENTRY_BYTES, REALMLX5_OP_SET_FLOW_TABLE_ENTRY, 0);
    if (!realmlx5_acl_place(in, bytes, vport, egress)) return 0;
    uint8_t *context = in + 64;
    in[21] = (uint8_t)(table >> 16);
    in[22] = (uint8_t)(table >> 8);
    in[23] = (uint8_t)table;
    realmlx5_field_set(in, bytes, 0x100, 32, index);
    realmlx5_field_set(context, 768, 0x20, 32, group_id);
    context[15] = allow ? 0x01 : 0x02; /* action: allow, or drop */
    realmlx5_acl_fields(context + 64, match, 1, mac, vlan);
    return bytes;
}

/* The switch's scheduler (mlx5_ifc scheduling_context_bits, hierarchy 2):
 * one element that arbitrates, and under it one for each function held to
 * a rate, as Linux's legacy mode makes them. `most` is in Mbit/s (0: no
 * ceiling); `share` is the element's weight among its siblings when they
 * contend (0: none asked for). */
enum {
    REALMLX5_OP_CREATE_SCHEDULING_ELEMENT = 0x782,
    REALMLX5_OP_DESTROY_SCHEDULING_ELEMENT = 0x783,
    REALMLX5_OP_MODIFY_SCHEDULING_ELEMENT = 0x785
};
#define REALMLX5_SCHEDULING_BYTES 128u
#define REALMLX5_SCHEDULING_REPLY_BYTES 64u
static inline void realmlx5_be32_put(uint8_t *at, uint32_t value) {
    at[0] = (uint8_t)(value >> 24);
    at[1] = (uint8_t)(value >> 16);
    at[2] = (uint8_t)(value >> 8);
    at[3] = (uint8_t)value;
}
/* The arbitrating element, with no parent. */
static inline size_t realmlx5_scheduling_root(uint8_t *in, size_t room) {
    const size_t bytes =
        realmlx5_command_begin(in, room, REALMLX5_SCHEDULING_BYTES, REALMLX5_OP_CREATE_SCHEDULING_ELEMENT, 0);
    if (!bytes) return 0;
    in[8] = 2;    /* scheduling_hierarchy: the switch's */
    return bytes; /* element_type 0 with tsar_type 0: an arbiter that shares by weight */
}
/* A function's element under `parent`. */
static inline size_t realmlx5_scheduling_vport(uint8_t *in, size_t room, uint16_t vport, uint32_t parent, uint32_t most,
                                               uint32_t share) {
    if (!vport || vport == REALMLX5_VPORT_UPLINK) return 0;
    const size_t bytes =
        realmlx5_command_begin(in, room, REALMLX5_SCHEDULING_BYTES, REALMLX5_OP_CREATE_SCHEDULING_ELEMENT, 0);
    if (!bytes) return 0;
    uint8_t *context = in + 32;
    in[8] = 2;
    context[0] = 1; /* element_type: a port of the switch */
    context[6] = (uint8_t)(vport >> 8);
    context[7] = (uint8_t)vport;
    realmlx5_be32_put(context + 8, parent);
    realmlx5_be32_put(context + 20, share);
    realmlx5_be32_put(context + 24, most);
    return bytes;
}
/* The element's number, from the reply (REALMLX5_SCHEDULING_REPLY_BYTES) to its creation. */
static inline uint32_t realmlx5_scheduling_created(const uint8_t *out) {
    return (uint32_t)out[16] << 24 | (uint32_t)out[17] << 16 | (uint32_t)out[18] << 8 | out[19];
}
static inline size_t realmlx5_scheduling_modify(uint8_t *in, size_t room, uint32_t element, uint32_t most,
                                                uint32_t share) {
    const size_t bytes =
        realmlx5_command_begin(in, room, REALMLX5_SCHEDULING_BYTES, REALMLX5_OP_MODIFY_SCHEDULING_ELEMENT, 0);
    if (!bytes) return 0;
    in[8] = 2;
    realmlx5_be32_put(in + 12, element);
    in[23] = 3; /* modify_bitmask: the share and the ceiling */
    realmlx5_be32_put(in + 32 + 20, share);
    realmlx5_be32_put(in + 32 + 24, most);
    return bytes;
}
static inline size_t realmlx5_scheduling_destroy(uint8_t *in, size_t room, uint32_t element) {
    const size_t bytes = realmlx5_command_begin(in, room, 64, REALMLX5_OP_DESTROY_SCHEDULING_ELEMENT, 0);
    if (!bytes) return 0;
    in[8] = 2;
    realmlx5_be32_put(in + 12, element);
    return bytes;
}
