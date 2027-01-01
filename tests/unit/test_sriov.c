/* Virtual functions: what is read from the card and from PCI configuration
 * space, and the commands laid out for making them. No card is involved;
 * the expected bytes are the offsets Linux's mlx5_ifc.h gives. */
#include "realmlx5_sriov.h"
#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <string.h>

static uint32_t be32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}
static int all_zero(const uint8_t *p, size_t from, size_t to) {
    for (size_t i = from; i < to; ++i)
        if (p[i]) return 0;
    return 1;
}
static void le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}
static void le32(uint8_t *p, uint32_t v) {
    le16(p, (uint16_t)v);
    le16(p + 2, (uint16_t)(v >> 16));
}

/* A configuration space of three extended capabilities, SR-IOV last. */
static uint8_t space[4096];
static int unreadable_at;
static int read_space(void *context, uint16_t offset, uint32_t *word) {
    (void)context;
    if (unreadable_at && offset == unreadable_at) return 0;
    *word = realmlx5_le32(space + offset);
    return 1;
}

static void fields(void) {
    uint8_t wire[8] = {0};
    assert(realmlx5_field_set(wire, sizeof(wire), 0x0c, 12, 0xabc));
    assert(wire[1] == 0x0a && wire[2] == 0xbc && realmlx5_field(wire, sizeof(wire), 0x0c, 12) == 0xabc);
    assert(realmlx5_field_set(wire, sizeof(wire), 0x0c, 12, 0x001) && wire[1] == 0x00 && wire[2] == 0x01);
    assert(!realmlx5_field_set(wire, sizeof(wire), 0x0c, 12, 0x1000)); // too wide a value
    assert(!realmlx5_field_set(wire, sizeof(wire), 60, 8, 1));         // past the end
    assert(realmlx5_field_set(wire, sizeof(wire), 0, 64, 0x0123456789abcdefull));
    assert(realmlx5_field(wire, sizeof(wire), 0, 64) == 0x0123456789abcdefull);
    // Beyond the bytes there are, zero: a page stored without its trailing zeros.
    assert(realmlx5_field(wire, 2, 8, 16) == 0x2300);
    assert(realmlx5_field(wire, 0, 0, 8) == 0 && realmlx5_field(NULL, 8, 0, 8) == 0);
}

static void capabilities(void) {
    uint8_t general[4096] = {0}, eswitch[256] = {0}, tables[4096] = {0};
    struct realmlx5_sriov_caps caps;
    // Nothing read: everything is missing.
    realmlx5_sriov_caps_decode(NULL, 0, NULL, 0, NULL, 0, &caps);
    assert(realmlx5_sriov_caps_missing(&caps) ==
           (REALMLX5_SRIOV_NOT_ETHERNET | REALMLX5_SRIOV_NOT_MANAGER | REALMLX5_SRIOV_NO_FDB |
            REALMLX5_SRIOV_NO_GROUP_MANAGER | REALMLX5_SRIOV_NO_L2_TABLE));
    general[6] = 0x12;
    general[7] = 0x34;   // vhca_id
    general[48] = 0x40;  // vport_counters
    general[52] = 0x83;  // vport_group_manager, nic_flow_table, eswitch_manager
    general[54] = 0x01;  // port_type: Ethernet
    general[125] = 0x0a; // log_max_vlan_list
    general[126] = 0x0e; // log_max_current_mc_list
    general[127] = 0x0a; // log_max_current_uc_list
    general[144] = 0x0c; // log_max_l2_table
    eswitch[0] = 0x58;   // strip, insert when absent, insert over
    eswitch[3] = 0x06;   // merged_eswitch, node GUID may be set
    eswitch[12] = 0x80;  // the manager's port number is given
    eswitch[15] = 0x00;
    tables[64] = 0x80;     // forwarding table offered
    tables[64 + 4] = 0x14; // 1 << 20 entries at most
    tables[64 + 7] = 0x40; // 64 levels
    tables[128] = 0x80;    // ingress filters
    tables[192] = 0x80;    // egress filters
    realmlx5_sriov_caps_decode(general, sizeof(general), eswitch, sizeof(eswitch), tables, sizeof(tables), &caps);
    assert(caps.vhca_id == 0x1234 && caps.vport_counters && caps.vport_group_manager && caps.nic_flow_table &&
           caps.eswitch_manager && caps.ethernet);
    assert(caps.log_max_vlan_list == 10 && caps.log_max_current_mc_list == 14 && caps.log_max_current_uc_list == 10 &&
           caps.log_max_l2_table == 12);
    assert(caps.vlan_strip && caps.vlan_insert_if_absent && caps.vlan_insert_overwrite && caps.merged_eswitch &&
           caps.node_guid_modify && caps.manager_vport_valid && caps.manager_vport == 0);
    assert(caps.fdb && caps.fdb_log_max_size == 20 && caps.fdb_max_level == 64 && caps.ingress_acl && caps.egress_acl);
    assert(realmlx5_sriov_caps_missing(&caps) == 0);
    // Each requirement on its own.
    general[52] = 0x82; // not the switch's manager
    realmlx5_sriov_caps_decode(general, sizeof(general), eswitch, sizeof(eswitch), tables, sizeof(tables), &caps);
    assert(realmlx5_sriov_caps_missing(&caps) == REALMLX5_SRIOV_NOT_MANAGER);
    general[52] = 0x03; // cannot act for other functions
    realmlx5_sriov_caps_decode(general, sizeof(general), eswitch, sizeof(eswitch), tables, sizeof(tables), &caps);
    assert(realmlx5_sriov_caps_missing(&caps) == REALMLX5_SRIOV_NO_GROUP_MANAGER);
    general[52] = 0x83;
    general[54] = 0x00; // an InfiniBand port
    realmlx5_sriov_caps_decode(general, sizeof(general), eswitch, sizeof(eswitch), tables, sizeof(tables), &caps);
    assert(realmlx5_sriov_caps_missing(&caps) == REALMLX5_SRIOV_NOT_ETHERNET);
    general[54] = 0x01;
    // The switch's pages were not read (a function that is no manager is not shown them).
    realmlx5_sriov_caps_decode(general, sizeof(general), NULL, 0, NULL, 0, &caps);
    assert(realmlx5_sriov_caps_missing(&caps) == REALMLX5_SRIOV_NO_FDB);
    // The general page as the registry keeps it, cut after its last byte that is not zero.
    realmlx5_sriov_caps_decode(general, 128, eswitch, 4, tables, 65, &caps);
    assert(caps.eswitch_manager && caps.log_max_l2_table == 0 && caps.fdb && caps.fdb_log_max_size == 0);
    assert(realmlx5_sriov_caps_missing(&caps) == REALMLX5_SRIOV_NO_L2_TABLE);
}

static void pci_capability(void) {
    memset(space, 0, sizeof(space));
    le32(space + 0x100, 0x15010001); // AER, next 0x150
    le32(space + 0x150, 0x1801000e); // ARI, next 0x180
    le32(space + 0x180, 0x00010010); // SR-IOV, the last
    uint8_t *cap = space + 0x180;
    le32(cap + 0x04, 0x00000002); // ARI kept in the hierarchy
    le16(cap + 0x08, 0x0000);     // nothing enabled
    le16(cap + 0x0c, 8);          // InitialVFs
    le16(cap + 0x0e, 8);          // TotalVFs
    le16(cap + 0x10, 0);          // NumVFs
    cap[0x12] = 0;
    le16(cap + 0x14, 2);          // first VF offset
    le16(cap + 0x16, 1);          // stride
    le16(cap + 0x1a, 0x101a);     // ConnectX-5 Ex virtual function
    le32(cap + 0x1c, 0x000007ff); // page sizes offered
    le32(cap + 0x20, 0x00000001); // 4 KiB set
    le32(cap + 0x24, 0x0000000c); // VF BAR0: 64-bit, prefetchable, not placed
    assert(realmlx5_sriov_pci_find(read_space, NULL) == 0x180);
    struct realmlx5_sriov_pci pci;
    assert(realmlx5_sriov_pci_decode(cap, REALMLX5_SRIOV_PCI_BYTES, &pci));
    assert(pci.version == 1 && pci.next == 0 && pci.capabilities == 2 && pci.control == 0 && pci.status == 0);
    assert(pci.initial_vfs == 8 && pci.total_vfs == 8 && pci.num_vfs == 0 && pci.first_vf_offset == 2 &&
           pci.vf_stride == 1 && pci.vf_device_id == 0x101a);
    assert(pci.supported_page_sizes == 0x7ff && pci.system_page_size == 1 && pci.vf_bar[0] == 0xc &&
           pci.vf_bar[1] == 0);
    assert(!(pci.control & REALMLX5_SRIOV_PCI_VF_ENABLE));
    // Not that capability, too short, or a device that is gone.
    assert(!realmlx5_sriov_pci_decode(space + 0x100, REALMLX5_SRIOV_PCI_BYTES, &pci));
    assert(!realmlx5_sriov_pci_decode(cap, REALMLX5_SRIOV_PCI_BYTES - 1, &pci));
    uint8_t gone[REALMLX5_SRIOV_PCI_BYTES];
    memset(gone, 0xff, sizeof(gone));
    assert(!realmlx5_sriov_pci_decode(gone, sizeof(gone), &pci));
    assert(realmlx5_sriov_pci_decode(cap, REALMLX5_SRIOV_PCI_BYTES, &pci));
    // A word that cannot be read, a list without the capability, one that loops, one that points outside.
    unreadable_at = 0x150;
    assert(realmlx5_sriov_pci_find(read_space, NULL) == 0);
    unreadable_at = 0;
    le32(space + 0x150, 0x0001000e);
    assert(realmlx5_sriov_pci_find(read_space, NULL) == 0);
    le32(space + 0x150, 0x1001000e);
    assert(realmlx5_sriov_pci_find(read_space, NULL) == 0);
    le32(space + 0x150, 0x0801000e);
    assert(realmlx5_sriov_pci_find(read_space, NULL) == 0);
    le32(space + 0x150, 0x1821000e); // not on a word boundary
    assert(realmlx5_sriov_pci_find(read_space, NULL) == 0);
    le32(space + 0x100, 0);
    assert(realmlx5_sriov_pci_find(read_space, NULL) == 0);
    // A capability whose 64 bytes would run past the end is not one.
    memset(space, 0, sizeof(space));
    le32(space + 0x100, 0xfe010001);
    le32(space + 0xfe0, 0x00010010);
    assert(realmlx5_sriov_pci_find(read_space, NULL) == 0);
    le32(space + 0x100, 0xfc010001);
    le32(space + 0xfc0, 0x00010010);
    assert(realmlx5_sriov_pci_find(read_space, NULL) == 0xfc0);

    // Routing ids. The first function of bus 5; its virtual functions follow the two physical ones.
    const uint16_t pf0 = 0x0500, pf1 = 0x0501;
    assert(realmlx5_sriov_vf_rid(pf0, 2, 1, 0) == 0x0502 && realmlx5_sriov_vf_rid(pf0, 2, 1, 5) == 0x0507);
    assert(realmlx5_sriov_vf_rid(pf0, 2, 1, 6) == 0x0508); // device 1 without ARI, function 8 with it
    assert(realmlx5_sriov_vf_reachable(pf0, 0x0507, 0) && !realmlx5_sriov_vf_reachable(pf0, 0x0508, 0) &&
           realmlx5_sriov_vf_reachable(pf0, 0x0508, 1));
    assert(!realmlx5_sriov_vf_reachable(pf0, 0x0600, 1));                                    // the next bus
    assert(!realmlx5_sriov_vf_reachable(0xffff, realmlx5_sriov_vf_rid(0xffff, 2, 1, 0), 1)); // past the last id
    assert(realmlx5_sriov_vfs_reachable(pf0, &pci, 8, 0) == 6 && realmlx5_sriov_vfs_reachable(pf0, &pci, 8, 1) == 8);
    assert(realmlx5_sriov_vfs_reachable(pf0, &pci, 4, 0) == 4 && realmlx5_sriov_vfs_reachable(pf0, &pci, 100, 1) == 8);
    assert(realmlx5_sriov_vfs_reachable(pf1, &pci, 8, 0) == 5);
    pci.first_vf_offset = 0x100; // on the next bus: none can be reached as the bridge is
    assert(realmlx5_sriov_vfs_reachable(pf0, &pci, 8, 1) == 0);
}

static void stored_configuration(void) {
    uint8_t reg[REALMLX5_MNVDA_BYTES];
    assert(!realmlx5_sriov_nv_request(reg, sizeof(reg) - 1, REALMLX5_NV_GLOBAL_PCI_CONF));
    assert(realmlx5_sriov_nv_request(reg, sizeof(reg), REALMLX5_NV_GLOBAL_PCI_CONF));
    assert(be32(reg) == 12 && be32(reg + 4) == 0x00000080 && all_zero(reg, 8, sizeof(reg)));
    assert(realmlx5_sriov_nv_request(reg, sizeof(reg), REALMLX5_NV_GLOBAL_PCI_CAP));
    assert(be32(reg) == 20 && be32(reg + 4) == 0x00000081 && all_zero(reg, 8, sizeof(reg)));
    assert(realmlx5_sriov_nv_request(reg, sizeof(reg), REALMLX5_NV_PF_PCI_CONF));
    assert(be32(reg) == 16 && be32(reg + 4) == 0x03000080 && all_zero(reg, 8, sizeof(reg)));

    struct realmlx5_sriov_nv nv;
    memset(&nv, 0, sizeof(nv));
    assert(realmlx5_sriov_nv_vfs(&nv) == 0);
    // The card can: up to 127 for each function, and each may have its own count.
    memset(reg, 0, sizeof(reg));
    reg[12] = 0x80;
    reg[14] = 0x08;
    reg[16] = 0x80;
    reg[19] = 127;
    realmlx5_sriov_nv_decode(reg, sizeof(reg), REALMLX5_NV_GLOBAL_PCI_CAP, &nv);
    assert(nv.supported && nv.max_vfs_per_pf_valid && nv.per_pf_supported && nv.max_vfs_per_pf == 127);
    assert(realmlx5_sriov_nv_vfs(&nv) == 0); // offered, not switched on
    // Switched on for every function alike: 8.
    memset(reg, 0, sizeof(reg));
    reg[16] = 0x80;
    reg[19] = 8;
    realmlx5_sriov_nv_decode(reg, sizeof(reg), REALMLX5_NV_GLOBAL_PCI_CONF, &nv);
    assert(nv.enabled && !nv.per_pf && nv.total_vfs == 8 && realmlx5_sriov_nv_vfs(&nv) == 8);
    // Each function its own: this one's setting decides.
    reg[14] = 0x40;
    realmlx5_sriov_nv_decode(reg, sizeof(reg), REALMLX5_NV_GLOBAL_PCI_CONF, &nv);
    assert(nv.per_pf && realmlx5_sriov_nv_vfs(&nv) == 0);
    memset(reg, 0, sizeof(reg));
    reg[13] = 0x40;
    reg[23] = 4;
    realmlx5_sriov_nv_decode(reg, sizeof(reg), REALMLX5_NV_PF_PCI_CONF, &nv);
    assert(nv.pf_enabled && nv.pf_total_vfs == 4 && realmlx5_sriov_nv_vfs(&nv) == 4);
    nv.enabled = 0;
    assert(realmlx5_sriov_nv_vfs(&nv) == 0);
    nv.enabled = 1;
    nv.supported = 0;
    assert(realmlx5_sriov_nv_vfs(&nv) == 0);
}

static void function_commands(void) {
    uint8_t in[1024], out[16 + 256 + 64];
    memset(in, 0xee, sizeof(in));
    // ENABLE_HCA for the third virtual function: function 3.
    assert(realmlx5_sriov_enable_hca(in, sizeof(in), 3, 1) == 16);
    assert(be32(in) == 0x01040000 && be32(in + 4) == 0 && be32(in + 8) == 3 && be32(in + 12) == 0);
    assert(realmlx5_sriov_enable_hca(in, sizeof(in), 0x0102, 0) == 16);
    assert(be32(in) == 0x01050000 && be32(in + 8) == 0x0102);
    // Never this function itself, and never into a buffer too small.
    assert(!realmlx5_sriov_enable_hca(in, sizeof(in), 0, 1) && !realmlx5_sriov_enable_hca(in, sizeof(in), 0, 0));
    assert(!realmlx5_sriov_enable_hca(in, 15, 1, 1) && !realmlx5_sriov_enable_hca(NULL, 16, 1, 1));
    assert(realmlx5_sriov_vf_vport(0) == 1 && realmlx5_sriov_vf_vport(7) == 8);

    assert(realmlx5_sriov_query_functions(in, sizeof(in)) == 16 && be32(in) == 0x07400000 && all_zero(in, 4, 16));
    struct realmlx5_sriov_functions functions;
    memset(out, 0, sizeof(out));
    out[16 + 1] = 0x01; // the host's function is disabled
    out[16 + 3] = 4;
    out[16 + 5] = 8;
    assert(realmlx5_sriov_functions_decode(out, 128, &functions));
    assert(!functions.pf_absent && functions.pf_disabled && functions.num_vfs == 4 && functions.total_vfs == 8);
    assert(!realmlx5_sriov_functions_decode(out, 16, &functions));

    // The state of a virtual function's port.
    assert(realmlx5_sriov_query_vport_state(in, sizeof(in), 2) == 16);
    assert(be32(in) == 0x07500000 && be32(in + 4) == 1 && be32(in + 8) == 0x80000002 && be32(in + 12) == 0);
    assert(realmlx5_sriov_query_vport_state(in, sizeof(in), 0) == 16 && be32(in + 8) == 0);
    uint8_t admin = 0, state = 0;
    out[15] = 0x21;
    realmlx5_sriov_vport_state_decode(out, &admin, &state);
    assert(admin == REALMLX5_VPORT_FOLLOW && state == REALMLX5_VPORT_UP);
    assert(realmlx5_sriov_modify_vport_state(in, sizeof(in), 2, REALMLX5_VPORT_FOLLOW) == 20);
    assert(be32(in) == 0x07510000 && be32(in + 4) == 1 && be32(in + 8) == 0x80000002 && be32(in + 12) == 0x20 &&
           be32(in + 16) == 0);
    assert(realmlx5_sriov_modify_vport_state(in, sizeof(in), 1, REALMLX5_VPORT_DOWN) == 20 && be32(in + 12) == 0);
    assert(!realmlx5_sriov_modify_vport_state(in, sizeof(in), 0, REALMLX5_VPORT_UP));
    assert(!realmlx5_sriov_modify_vport_state(in, sizeof(in), REALMLX5_VPORT_UPLINK, REALMLX5_VPORT_UP));
    assert(!realmlx5_sriov_modify_vport_state(in, sizeof(in), 1, 3) &&
           !realmlx5_sriov_modify_vport_state(in, 19, 1, 1));

    // What the switch counted for a virtual function's port.
    {
        uint8_t ask[32], reply[REALMLX5_VPORT_COUNTER_BYTES];
        struct realmlx5_sriov_vport_counters counters;
        assert(realmlx5_sriov_query_vport_counter(ask, sizeof(ask), 3) == 32);
        assert(be32(ask) == 0x07700000 && be32(ask + 4) == 0 && be32(ask + 8) == 0x80000003 && be32(ask + 24) == 0);
        assert(!realmlx5_sriov_query_vport_counter(ask, 31, 3));
        // Pair n holds n + 1 packets and 100 * (n + 1) bytes.
        memset(reply, 0, sizeof(reply));
        for (unsigned pair = 0; pair < 13; ++pair) {
            reply[16 + 16 * pair + 7] = (uint8_t)(pair + 1);
            reply[16 + 16 * pair + 14] = (uint8_t)((100 * (pair + 1)) >> 8);
            reply[16 + 16 * pair + 15] = (uint8_t)(100 * (pair + 1));
        }
        assert(realmlx5_sriov_vport_counters_decode(reply, sizeof(reply), &counters));
        // Received: pairs 2, 4, 6, 8 and 10; sent: 3, 5, 7, 9 and 11. The
        // thirteenth, what the port sent to itself, is in neither.
        assert(counters.rx_errors == 1 && counters.tx_errors == 2);
        assert(counters.rx_packets == 3 + 5 + 7 + 9 + 11 && counters.rx_bytes == 100 * (3 + 5 + 7 + 9 + 11));
        assert(counters.tx_packets == 4 + 6 + 8 + 10 + 12 && counters.tx_bytes == 100 * (4 + 6 + 8 + 10 + 12));
        // RDMA's are the first four of those: pairs 2 and 4 received, 3 and 5 sent.
        assert(counters.rdma_rx_packets == 3 + 5 && counters.rdma_rx_bytes == 100 * (3 + 5));
        assert(counters.rdma_tx_packets == 4 + 6 && counters.rdma_tx_bytes == 100 * (4 + 6));
        // Asked for itself: no other port named.
        assert(realmlx5_sriov_query_vport_counter(ask, sizeof(ask), 0) == 32 && be32(ask + 8) == 0);
        assert(!realmlx5_sriov_vport_counters_decode(reply, sizeof(reply) - 1, &counters));
    }

    // The switch's scheduler, from the quality-of-service page.
    {
        uint8_t page[64] = {0};
        struct realmlx5_sriov_qos qos;
        page[0] = 0x86; /* as the card in the lab reads: packet pacing, none of the switch's three */
        realmlx5_sriov_qos_decode(page, sizeof(page), &qos);
        assert(!qos.esw_scheduling && !qos.esw_bw_share && !qos.esw_rate_limit);
        page[0] = 0x70;
        realmlx5_sriov_qos_decode(page, sizeof(page), &qos);
        assert(qos.esw_scheduling && qos.esw_bw_share && qos.esw_rate_limit);
    }

    // The scheduler's elements.
    {
        uint8_t ask[REALMLX5_SCHEDULING_BYTES], reply[REALMLX5_SCHEDULING_REPLY_BYTES] = {0};
        struct realmlx5_sriov_qos qos;
        uint8_t page[64] = {0};
        page[0x1f] = 100;
        realmlx5_sriov_qos_decode(page, sizeof(page), &qos);
        assert(qos.max_share == 100);
        assert(realmlx5_scheduling_root(ask, sizeof(ask)) == 128);
        assert(be32(ask) == 0x07820000 && ask[8] == 2 && be32(ask + 32) == 0 && be32(ask + 36) == 0);
        assert(realmlx5_scheduling_vport(ask, sizeof(ask), 3, 0x11, 1000, 7) == 128);
        assert(be32(ask) == 0x07820000 && ask[8] == 2 && ask[32] == 1 && be32(ask + 36) == 3);
        assert(be32(ask + 40) == 0x11 && be32(ask + 52) == 7 && be32(ask + 56) == 1000);
        assert(!realmlx5_scheduling_vport(ask, sizeof(ask), 0, 0x11, 1000, 7));
        assert(!realmlx5_scheduling_vport(ask, 127, 3, 0x11, 1000, 7));
        reply[19] = 0x2a;
        assert(realmlx5_scheduling_created(reply) == 0x2a);
        assert(realmlx5_scheduling_modify(ask, sizeof(ask), 0x2a, 500, 0) == 128);
        assert(be32(ask) == 0x07850000 && ask[8] == 2 && be32(ask + 12) == 0x2a && be32(ask + 20) == 3);
        assert(be32(ask + 52) == 0 && be32(ask + 56) == 500);
        assert(realmlx5_scheduling_destroy(ask, sizeof(ask), 0x2a) == 64);
        assert(be32(ask) == 0x07830000 && ask[8] == 2 && be32(ask + 12) == 0x2a);
    }

    // A function's own filters in the switch.
    {
        static uint8_t big[2048];
        const uint8_t mac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
        // The table: the forwarding table's command, with the type and the port.
        assert(realmlx5_acl_table_create(big, sizeof(big), 2, 0) == 64);
        assert(be32(big) == 0x09300000 && be32(big + 8) == 0x80000002 && big[16] == 3 && big[27] == 2);
        assert(realmlx5_acl_table_create(big, sizeof(big), 2, 1) == 64 && big[16] == 2);
        assert(!realmlx5_acl_table_create(big, sizeof(big), 0, 0));
        assert(!realmlx5_acl_table_create(big, sizeof(big), REALMLX5_VPORT_UPLINK, 0));
        // A group of one entry: untagged frames from the function's address.
        assert(realmlx5_acl_group_create(big, sizeof(big), 2, 0, 7, 0,
                                         REALMLX5_ACL_MATCH_SOURCE | REALMLX5_ACL_MATCH_UNTAGGED) == 1024);
        assert(be32(big) == 0x09330000 && be32(big + 8) == 0x80000002 && big[16] == 3 && be32(big + 20) == 7);
        assert(big[63] == 1 && be32(big + 28) == 0 && be32(big + 36) == 0);
        assert(be32(big + 64) == 0xffffffff && big[64 + 4] == 0xff && big[64 + 5] == 0xff && big[64 + 6] == 0);
        assert(big[64 + 18] == 0x80 && big[64 + 14] == 0 && big[64 + 15] == 0);
        // The last group matches nothing in particular.
        assert(realmlx5_acl_group_create(big, sizeof(big), 2, 0, 7, 3, 0) == 1024);
        assert(big[63] == 0 && be32(big + 28) == 3 && be32(big + 36) == 3 && big[64] == 0);
        assert(!realmlx5_acl_group_create(big, sizeof(big), 2, 0, 7, 4, 0));
        // The VLAN's group, on what the function is given: a tag, and all of its number.
        assert(realmlx5_acl_group_create(big, sizeof(big), 3, 1, 9, 0, REALMLX5_ACL_MATCH_VLAN) == 1024);
        assert(big[16] == 2 && big[64 + 18] == 0x80 && big[64 + 14] == 0x0f && big[64 + 15] == 0xff && big[64] == 0);
        // Entries. Passed: no tag, this address.
        assert(realmlx5_acl_entry_set(big, sizeof(big), 2, 0, 7, 5, 0, 1,
                                      REALMLX5_ACL_MATCH_SOURCE | REALMLX5_ACL_MATCH_UNTAGGED, mac, 0) == 832);
        assert(be32(big) == 0x09360000 && be32(big + 8) == 0x80000002 && big[16] == 3 && be32(big + 20) == 7);
        assert(be32(big + 32) == 0 && be32(big + 64 + 4) == 5 && big[64 + 15] == 0x01);
        assert(!memcmp(big + 128, mac, 6) && big[128 + 18] == 0);
        // Passed: tagged with VLAN 100.
        assert(realmlx5_acl_entry_set(big, sizeof(big), 3, 1, 9, 6, 0, 1, REALMLX5_ACL_MATCH_VLAN, NULL, 100) == 832);
        assert(big[16] == 2 && big[128 + 18] == 0x80 && big[128 + 14] == 0 && big[128 + 15] == 100 && big[128] == 0);
        // Dropped: the rest.
        assert(realmlx5_acl_entry_set(big, sizeof(big), 3, 1, 9, 8, 3, 0, 0, NULL, 0) == 832);
        assert(be32(big + 32) == 3 && big[64 + 15] == 0x02 && big[128 + 18] == 0);
        assert(!realmlx5_acl_entry_set(big, sizeof(big), 3, 0, 9, 8, 0, 1, REALMLX5_ACL_MATCH_SOURCE, NULL, 0));
        assert(!realmlx5_acl_entry_set(big, sizeof(big), 3, 1, 9, 8, 0, 1, REALMLX5_ACL_MATCH_VLAN, NULL, 4096));
        // Taking them away: the forwarding table's commands, placed.
        assert(realmlx5_acl_place(big, realmlx5_fdb_entry_delete(big, sizeof(big), 9, 3), 3, 1) == 64);
        assert(be32(big) == 0x09380000 && be32(big + 8) == 0x80000003 && big[16] == 2 && be32(big + 32) == 3);
        assert(!realmlx5_acl_place(big, 0, 3, 1));
        // The commands that say which function and what.
        assert(realmlx5_sriov_command_operation(realmlx5_sriov_command(REALMLX5_SRIOV_VLAN, 2, 100 | 5 << 12)) ==
               REALMLX5_SRIOV_VLAN);
        assert(realmlx5_sriov_command_given(realmlx5_sriov_command(REALMLX5_SRIOV_VLAN, 2, 100 | 5 << 12)) ==
               (100 | 5 << 12));
    }

    // A function's own context, and the multicast addresses it listed.
    assert(realmlx5_sriov_query_nic_vport(in, sizeof(in), 3, REALMLX5_VPORT_LIST_MULTICAST) == 16);
    assert(be32(in) == 0x07540000 && be32(in + 4) == 0 && be32(in + 8) == 0x80000003 && be32(in + 12) == 0x01000000);
    assert(realmlx5_sriov_query_nic_vport(in, sizeof(in), 0, REALMLX5_VPORT_LIST_UNICAST) == 16 && be32(in + 8) == 0);
    assert(!realmlx5_sriov_query_nic_vport(in, sizeof(in), 3, 3));
    memset(out, 0, sizeof(out));
    out[16 + 38] = 0x05;
    out[16 + 39] = 0xf4; // mtu 1524
    out[16 + 56] = 0x02;
    out[16 + 63] = 0x99;  // node GUID
    out[16 + 240] = 0x41; // promisc_mc, list type 1
    out[16 + 243] = 2;    // two addresses
    const uint8_t mac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55}, group[6] = {0x01, 0x00, 0x5e, 0x00, 0x00, 0x01},
                  second[6] = {0x33, 0x33, 0x00, 0x00, 0x00, 0x01};
    memcpy(out + 16 + 246, mac, 6);
    memcpy(out + 16 + 256 + 2, group, 6);
    memcpy(out + 16 + 256 + 8 + 2, second, 6);
    struct realmlx5_sriov_nic_vport vport;
    assert(realmlx5_sriov_nic_vport_decode(out, 16 + 256 + 16, &vport));
    assert(vport.mtu == 1524 && vport.node_guid == 0x0200000000000099ull && !vport.promisc_uc && vport.promisc_mc &&
           !vport.promisc_all && vport.list_type == 1 && vport.list_size == 2 && !memcmp(vport.mac, mac, 6));
    uint8_t listed[6];
    assert(realmlx5_sriov_nic_vport_address(out, 16 + 256 + 16, 0, listed) && !memcmp(listed, group, 6));
    assert(realmlx5_sriov_nic_vport_address(out, 16 + 256 + 16, 1, listed) && !memcmp(listed, second, 6));
    assert(!realmlx5_sriov_nic_vport_address(out, 16 + 256 + 16, 2, listed)); // the reply holds two
    assert(!realmlx5_sriov_nic_vport_decode(out, 16 + 255, &vport));

    // The address a virtual function starts with.
    memset(in, 0xee, sizeof(in));
    assert(realmlx5_sriov_set_vf_mac(in, sizeof(in), 1, mac) == 512);
    assert(be32(in) == 0x07550000 && be32(in + 4) == 0 && be32(in + 8) == 0x80000001 && be32(in + 12) == 0x08);
    assert(all_zero(in, 16, 256 + 246) && !memcmp(in + 256 + 246, mac, 6) && all_zero(in, 256 + 252, 512));
    assert(in[512] == 0xee);                                      // nothing written past the command
    assert(!realmlx5_sriov_set_vf_mac(in, sizeof(in), 1, group)); // a group address
    assert(!realmlx5_sriov_set_vf_mac(in, sizeof(in), 0, mac));   // this function's own is not set here
    assert(!realmlx5_sriov_set_vf_mac(in, sizeof(in), REALMLX5_VPORT_UPLINK, mac));
    assert(!realmlx5_sriov_set_vf_mac(in, 511, 1, mac) && !realmlx5_sriov_set_vf_mac(in, sizeof(in), 1, NULL));
    assert(realmlx5_sriov_guid_from_mac(mac) == 0x021122fffe334455ull);
    assert(realmlx5_sriov_set_vf_guid(in, sizeof(in), 1, 0x021122fffe334455ull) == 512);
    assert(be32(in + 8) == 0x80000001 && be32(in + 12) == 0x0200 && be32(in + 256 + 56) == 0x021122ff &&
           be32(in + 256 + 60) == 0xfe334455 && all_zero(in, 16, 256 + 56) && all_zero(in, 256 + 64, 512));
    assert(!realmlx5_sriov_set_vf_guid(in, sizeof(in), 0, 1));

    // Told of changes: this function's own port, and a virtual function's.
    assert(realmlx5_sriov_arm_vport_events(in, sizeof(in), 0, 7) == 512);
    assert(be32(in + 8) == 0 && be32(in + 12) == 0x20 && be32(in + 256) == 0 && be32(in + 256 + 4) == 0x8000000b &&
           all_zero(in, 16, 256) && all_zero(in, 256 + 8, 512));
    assert(realmlx5_sriov_arm_vport_events(in, sizeof(in), 4, REALMLX5_VPORT_EVENT_UNICAST) == 512);
    assert(be32(in + 8) == 0x80000004 && be32(in + 256 + 4) == 0x80000001);
    assert(realmlx5_sriov_arm_vport_events(in, sizeof(in), 4, 0) == 512 && be32(in + 256 + 4) == 0x80000000);
    assert(!realmlx5_sriov_arm_vport_events(in, sizeof(in), 4, 8));
    assert(!realmlx5_sriov_arm_vport_events(in, sizeof(in), REALMLX5_VPORT_UPLINK, 1));

    // VLAN 100, priority 3, put on and taken off by the switch; and none.
    assert(realmlx5_sriov_set_vf_vlan(in, sizeof(in), 2, 100, 3) == 272);
    assert(be32(in) == 0x07530000 && be32(in + 8) == 0x80000002 && be32(in + 12) == 0x0a);
    assert(be32(in + 16) == 0x09000000 && be32(in + 20) == 0 && be32(in + 24) == 0x00003064 && all_zero(in, 28, 272));
    assert(realmlx5_sriov_set_vf_vlan(in, sizeof(in), 2, 0, 0) == 272);
    assert(be32(in + 12) == 0x0a && all_zero(in, 16, 272));
    assert(!realmlx5_sriov_set_vf_vlan(in, sizeof(in), 2, 4096, 0) &&
           !realmlx5_sriov_set_vf_vlan(in, sizeof(in), 2, 1, 8));
    assert(!realmlx5_sriov_set_vf_vlan(in, sizeof(in), 0, 1, 0));

    // The address table below the switch.
    assert(realmlx5_sriov_l2_entry(in, sizeof(in), 0x000102, mac) == 64);
    assert(be32(in) == 0x08290000 && be32(in + 20) == 0x00000102 && !memcmp(in + 34, mac, 6) && all_zero(in, 4, 20) &&
           all_zero(in, 24, 34) && all_zero(in, 40, 64));
    assert(realmlx5_sriov_l2_entry(in, sizeof(in), 0x000102, NULL) == 64);
    assert(be32(in) == 0x082b0000 && be32(in + 20) == 0x00000102 && all_zero(in, 24, 64));
    assert(!realmlx5_sriov_l2_entry(in, sizeof(in), 0x1000000, mac));
}

static void forwarding_table(void) {
    static uint8_t in[2048];
    const uint8_t mac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
    memset(in, 0xee, sizeof(in));
    assert(realmlx5_fdb_table_create(in, sizeof(in), 1, 10) == 64);
    assert(be32(in) == 0x09300000 && be32(in + 8) == 0 && be32(in + 16) == 0x04000000 && be32(in + 24) == 0x0001000a &&
           all_zero(in, 28, 64) && in[64] == 0xee);
    assert(!realmlx5_fdb_table_create(in, sizeof(in), 1, 1)); // no room for the three groups
    assert(!realmlx5_fdb_table_create(in, 63, 1, 10));
    const uint8_t made[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x12, 0x34};
    assert(realmlx5_fdb_created(made) == 0x1234 && realmlx5_fdb_group_created(made) == 0x1234);
    assert(realmlx5_fdb_table_root(in, sizeof(in), 0x1234) == 64);
    assert(be32(in) == 0x092f0000 && be32(in + 4) == 0 && be32(in + 16) == 0x04000000 && be32(in + 20) == 0x1234 &&
           all_zero(in, 24, 64));
    assert(realmlx5_fdb_table_destroy(in, sizeof(in), 0x1234) == 64);
    assert(be32(in) == 0x09310000 && be32(in + 16) == 0x04000000 && be32(in + 20) == 0x1234 && all_zero(in, 24, 64));
    assert(!realmlx5_fdb_table_destroy(in, sizeof(in), 0x1000000));

    // The three groups of a table of 1024 entries.
    assert(realmlx5_fdb_group_create(in, sizeof(in), 0x1234, 10, REALMLX5_FDB_ADDRESSES) == 1024);
    assert(be32(in) == 0x09330000 && be32(in + 16) == 0x04000000 && be32(in + 20) == 0x1234 && be32(in + 28) == 0 &&
           be32(in + 36) == 1021 && be32(in + 60) == 1);
    assert(all_zero(in, 64, 72) && be32(in + 72) == 0xffffffff && be32(in + 76) == 0xffff0000 &&
           all_zero(in, 80, 1024));
    assert(realmlx5_fdb_group_create(in, sizeof(in), 0x1234, 10, REALMLX5_FDB_MULTICAST) == 1024);
    assert(be32(in + 28) == 1022 && be32(in + 36) == 1022 && be32(in + 60) == 1 && be32(in + 72) == 0x01000000 &&
           all_zero(in, 76, 1024));
    assert(realmlx5_fdb_group_create(in, sizeof(in), 0x1234, 10, REALMLX5_FDB_EVERYTHING) == 1024);
    assert(be32(in + 28) == 1023 && be32(in + 36) == 1023 && be32(in + 60) == 2 && all_zero(in, 64, 128 + 4) &&
           be32(in + 128 + 4) == 0x0000ffff && all_zero(in, 128 + 8, 1024));
    assert(!realmlx5_fdb_group_create(in, 1023, 0x1234, 10, REALMLX5_FDB_ADDRESSES));
    assert(realmlx5_fdb_group_destroy(in, sizeof(in), 0x1234, 7) == 64);
    assert(be32(in) == 0x09340000 && be32(in + 16) == 0x04000000 && be32(in + 20) == 0x1234 && be32(in + 24) == 7 &&
           all_zero(in, 28, 64));

    // An address forwarded to the second virtual function's port.
    const uint16_t one[1] = {2};
    memset(in, 0xee, sizeof(in));
    assert(realmlx5_fdb_entry_set(in, sizeof(in), 0x1234, 7, 5, REALMLX5_FDB_ADDRESSES, mac, 0, one, 1) == 840);
    assert(be32(in) == 0x09360000 && be32(in + 16) == 0x04000000 && be32(in + 20) == 0x1234 && be32(in + 32) == 5);
    assert(be32(in + 64 + 4) == 7 && be32(in + 64 + 12) == 0x0004 && be32(in + 64 + 16) == 1);
    assert(all_zero(in, 128, 136) && !memcmp(in + 136, mac, 6) && all_zero(in, 142, 832));
    assert(be32(in + 832) == 0x00000002 && be32(in + 836) == 0 && in[840] == 0xee);
    // A group address from the wire, to this function, two virtual functions and nowhere else.
    const uint8_t group[6] = {0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb};
    const uint16_t three[3] = {REALMLX5_VPORT_PF, 1, 2};
    assert(realmlx5_fdb_entry_set(in, sizeof(in), 0x1234, 7, 6, REALMLX5_FDB_ADDRESSES, group, 1, three, 3) == 856);
    assert(be32(in + 64 + 16) == 3 && !memcmp(in + 136, group, 6) && be32(in + 128 + 64 + 4) == 0x0000ffff);
    assert(be32(in + 832) == 0 && be32(in + 840) == 1 && be32(in + 848) == 2);
    // A port that takes every group address, and one that takes everything from the wire.
    assert(realmlx5_fdb_entry_set(in, sizeof(in), 0x1234, 8, 1022, REALMLX5_FDB_MULTICAST, NULL, 0, one, 1) == 840);
    assert(be32(in + 32) == 1022 && be32(in + 136) == 0x01000000 && all_zero(in, 140, 832));
    assert(realmlx5_fdb_entry_set(in, sizeof(in), 0x1234, 9, 1023, REALMLX5_FDB_EVERYTHING, NULL, 0, one, 1) == 840);
    assert(all_zero(in, 128, 196) && be32(in + 196) == 0x0000ffff && all_zero(in, 200, 832));
    // To the wire.
    const uint16_t wire[1] = {REALMLX5_VPORT_UPLINK};
    assert(realmlx5_fdb_entry_set(in, sizeof(in), 0x1234, 7, 0, REALMLX5_FDB_ADDRESSES, mac, 0, wire, 1) == 840);
    assert(be32(in + 832) == 0x0000ffff);
    // Refused: no port, too many, no address for an address entry, no room.
    assert(!realmlx5_fdb_entry_set(in, sizeof(in), 0x1234, 7, 5, REALMLX5_FDB_ADDRESSES, mac, 0, one, 0));
    assert(!realmlx5_fdb_entry_set(in, sizeof(in), 0x1234, 7, 5, REALMLX5_FDB_ADDRESSES, mac, 0, one, 65));
    assert(!realmlx5_fdb_entry_set(in, sizeof(in), 0x1234, 7, 5, REALMLX5_FDB_ADDRESSES, NULL, 0, one, 1));
    assert(!realmlx5_fdb_entry_set(in, 839, 0x1234, 7, 5, REALMLX5_FDB_ADDRESSES, mac, 0, one, 1));
    assert(realmlx5_fdb_entry_delete(in, sizeof(in), 0x1234, 5) == 64);
    assert(be32(in) == 0x09380000 && be32(in + 16) == 0x04000000 && be32(in + 20) == 0x1234 && be32(in + 32) == 5 &&
           all_zero(in, 36, 64));
}

static void at_start(void) {
    uint64_t c = 0;
    /* How many, then the owners; the last one given stands for the rest. */
    assert(realmlx5_sriov_at_start("6 kext", 6, &c));
    assert(c == realmlx5_sriov_command(REALMLX5_SRIOV_CREATE, 6, 0x555));
    assert(realmlx5_sriov_at_start("4 self self kext held", 21, &c));
    assert(c == realmlx5_sriov_command(REALMLX5_SRIOV_CREATE, 4, 3 | 3 << 2 | 1 << 4 | 0 << 6));
    /* The words: host, guest, reserved; and the first builds' still. */
    assert(realmlx5_sriov_at_start("6 guest", 7, &c) && c == realmlx5_sriov_command(REALMLX5_SRIOV_CREATE, 6, 0x555));
    assert(realmlx5_sriov_at_start("3 host guest reserved", 21, &c));
    assert(c == realmlx5_sriov_command(REALMLX5_SRIOV_CREATE, 3, 3 | 1 << 2 | 0 << 4));
    assert(realmlx5_sriov_owner_named("host", 4) == REALMLX5_SRIOV_OWNER_SELF);
    assert(realmlx5_sriov_owner_named("dext", 4) == REALMLX5_SRIOV_OWNER_DEXT);
    assert(realmlx5_sriov_owner_named("hosts", 5) < 0 && realmlx5_sriov_owner_named("gues", 4) < 0);
    assert(!strcmp(realmlx5_sriov_owner_word(REALMLX5_SRIOV_OWNER_KEXT), "guest"));
    /* None given: this Mac's own, as the command has it. */
    assert(realmlx5_sriov_at_start("2", 1, &c) && c == realmlx5_sriov_command(REALMLX5_SRIOV_CREATE, 2, 0xf));
    assert(realmlx5_sriov_at_start(" 3  dext ", 9, &c) && c == realmlx5_sriov_command(REALMLX5_SRIOV_CREATE, 3, 0x2a));
    /* A zero byte ends it, as a variable kept as a C string has one. */
    assert(realmlx5_sriov_at_start("1 held\0x", 8, &c) && c == realmlx5_sriov_command(REALMLX5_SRIOV_CREATE, 1, 0));
    /* Not the arguments of the command. */
    c = 77;
    assert(!realmlx5_sriov_at_start("", 0, &c) && !realmlx5_sriov_at_start("0 kext", 6, &c));
    assert(!realmlx5_sriov_at_start("7 kext", 6, &c) && !realmlx5_sriov_at_start("6kext", 5, &c));
    assert(!realmlx5_sriov_at_start("2 kext kext kext", 16, &c) && !realmlx5_sriov_at_start("2 kex", 5, &c));
    assert(!realmlx5_sriov_at_start("2 kexts", 7, &c) && !realmlx5_sriov_at_start("kext", 4, &c));
    assert(!realmlx5_sriov_at_start("66", 2, &c) && c == 77);
}
int main(void) {
    fields();
    capabilities();
    pci_capability();
    stored_configuration();
    function_commands();
    forwarding_table();
    at_start();
    puts("sriov: ok");
    {
        /* The command word `realmlx5 sriov` sends. */
        const uint64_t c = realmlx5_sriov_command(REALMLX5_SRIOV_MAC, 5, 0xee0d9a8a27fbull);
        assert(c == 0x0305ee0d9a8a27fbull);
        assert(realmlx5_sriov_command_operation(c) == REALMLX5_SRIOV_MAC);
        assert(realmlx5_sriov_command_number(c) == 5);
        assert(realmlx5_sriov_command_given(c) == 0xee0d9a8a27fbull);
        assert(realmlx5_sriov_command(REALMLX5_SRIOV_CREATE, 3, 0x3f) == 0x010300000000003full);
        assert(realmlx5_sriov_mac_usable(0xee0d9a8a27fbull));
        assert(!realmlx5_sriov_mac_usable(0));
        assert(!realmlx5_sriov_mac_usable(0x010000000001ull));  /* group address */
        assert(!realmlx5_sriov_mac_usable(0x1ee0d9a8a27fbull)); /* more than 48 bits */
    }
    return 0;
}
