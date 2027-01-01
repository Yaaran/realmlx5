/* SPDX-License-Identifier: Apache-2.0 */
/* realmlx5 sriov: whether a port's function could have virtual functions,
 * from what the driver and the card report. It reads; it enables nothing. */
#include "realmlx5_sriov_report.h"

static const char *yes(int value) {
    return value ? "yes" : "no";
}
static void routing(char *text, size_t bytes, uint32_t rid, int ari) {
    if (ari)
        snprintf(text, bytes, "%02x:%02x", rid >> 8 & 0xff, rid & 0xff);
    else
        snprintf(text, bytes, "%02x:%02x.%x", rid >> 8 & 0xff, rid >> 3 & 0x1f, rid & 7);
}

int realmlx5_sriov_report(FILE *out, const char *name, const struct realmlx5_sriov_reading *r) {
    struct realmlx5_sriov_caps caps;
    struct realmlx5_sriov_pci pci;
    fprintf(out, "%s: virtual functions (SR-IOV)\n", name);
    if (!r->general || !r->general_bytes) {
        fprintf(out, "  this driver does not publish what is needed (RealMLX5CapGeneral): nothing to report\n");
        return REALMLX5_SRIOV_NO_DRIVER;
    }
    realmlx5_sriov_caps_decode(r->general, r->general_bytes, r->eswitch, r->eswitch_bytes, r->tables, r->tables_bytes,
                               &caps);
    const unsigned missing = realmlx5_sriov_caps_missing(&caps);
    fprintf(out, "  firmware: manages the embedded switch %s, acts for other functions %s, Ethernet %s\n",
            yes(caps.eswitch_manager), yes(caps.vport_group_manager), yes(caps.ethernet));
    if (caps.eswitch_manager && !r->tables)
        fprintf(out, "    the switch's capability pages are not published by this driver (an older one?)\n");
    else if (caps.eswitch_manager)
        fprintf(out,
                "    forwarding table %s (up to 2^%u entries, %u levels); per-function filters in %s, out %s\n"
                "    per-function VLAN: strip %s, insert %s; node GUID of a function may be set %s\n",
                yes(caps.fdb), caps.fdb_log_max_size, caps.fdb_max_level, yes(caps.ingress_acl), yes(caps.egress_acl),
                yes(caps.vlan_strip), yes(caps.vlan_insert_if_absent), yes(caps.node_guid_modify));
    if (caps.eswitch_manager && r->qos && r->qos_bytes) {
        /* The switch's scheduler is what would hold a function to a rate. */
        struct realmlx5_sriov_qos qos;
        realmlx5_sriov_qos_decode(r->qos, r->qos_bytes, &qos);
        fprintf(
            out,
            "    a rate limit for each function's sending: %s (the switch's scheduler %s, a ceiling %s, a share %s)\n",
            qos.esw_scheduling && qos.esw_rate_limit ? "yes" : "not offered by this firmware", yes(qos.esw_scheduling),
            yes(qos.esw_rate_limit), yes(qos.esw_bw_share));
    }
    fprintf(out,
            "    address table 2^%u (0: a function's address changes are not reported); a function may list 2^%u "
            "unicast and 2^%u group addresses\n",
            caps.log_max_l2_table, caps.log_max_current_uc_list, caps.log_max_current_mc_list);

    if (r->nv_read > 0) {
        const struct realmlx5_sriov_nv *nv = &r->nv;
        if (!nv->supported)
            fprintf(out, "  stored configuration: the card says it cannot be set to offer virtual functions\n");
        else {
            fprintf(out, "  stored configuration (for the card's next start): SRIOV_EN %u, ", nv->enabled);
            if (nv->per_pf)
                fprintf(out, "each function its own count: this one %s, %u", nv->pf_enabled ? "on" : "off",
                        nv->pf_total_vfs);
            else
                fprintf(out, "NUM_OF_VFS %u for each function", nv->total_vfs);
            if (nv->max_vfs_per_pf_valid) fprintf(out, " (the card allows up to %u)", nv->max_vfs_per_pf);
            fputc('\n', out);
        }
    } else
        fprintf(out, "  stored configuration: %s\n",
                r->nv_read < 0 ? "not read (the card or the driver refused the MNVDA register)"
                               : "not read (an administrator's account is needed)");

    const int have_pci = r->pci && realmlx5_sriov_pci_decode(r->pci, r->pci_bytes, &pci);
    unsigned reachable = 0;
    if (!have_pci)
        fprintf(out, "  PCI: no SR-IOV capability in this function's configuration space\n");
    else {
        const int enabled = (pci.control & REALMLX5_SRIOV_PCI_VF_ENABLE) != 0;
        fprintf(out,
                "  PCI: capability at 0x%03x: %u offered (TotalVFs), %u at first (InitialVFs), NumVFs %u, %s\n"
                "    virtual function device id 0x%04x, first at +%u, then every %u; page sizes offered 0x%x, set "
                "0x%x\n",
                r->pci_offset, pci.total_vfs, pci.initial_vfs, pci.num_vfs, enabled ? "ENABLED" : "not enabled",
                pci.vf_device_id, pci.first_vf_offset, pci.vf_stride, pci.supported_page_sizes, pci.system_page_size);
        fprintf(out, "    VF BARs as they are:");
        for (unsigned i = 0; i < 6; ++i)
            fprintf(out, " %08x", pci.vf_bar[i]);
        fprintf(out, "\n    (a 64-bit BAR is two words; one whose address part is zero has been given no place)\n");
        if (r->rid_known) {
            const int ari = r->ari_enabled > 0;
            char own[16], first[16] = "none", last[16] = "none";
            routing(own, sizeof(own), r->rid, 0);
            reachable = realmlx5_sriov_vfs_reachable(r->rid, &pci, pci.total_vfs, ari);
            if (pci.total_vfs) {
                const uint32_t a = realmlx5_sriov_vf_rid(r->rid, pci.first_vf_offset, pci.vf_stride, 0);
                const uint32_t b =
                    realmlx5_sriov_vf_rid(r->rid, pci.first_vf_offset, pci.vf_stride, pci.total_vfs - 1u);
                if (a <= 0xffff) routing(first, sizeof(first), a, ari);
                if (b <= 0xffff) routing(last, sizeof(last), b, ari);
            }
            fprintf(out, "    this function is %s; its virtual functions would be %s to %s\n", own, first, last);
            fprintf(out, "    the bridge above forwards eight-bit function numbers (ARI): %s, switched on: %s\n",
                    r->ari_supported < 0 ? "not known" : yes(r->ari_supported),
                    r->ari_enabled < 0 ? "not known" : yes(r->ari_enabled));
            fprintf(out, "    of %u, %u can be addressed below that bridge as it is\n", pci.total_vfs, reachable);
        } else
            fprintf(out, "    this driver does not publish the function's routing id\n");
    }

    if (missing) {
        fprintf(out, "  result: not possible on this function:%s%s%s%s%s\n",
                missing & REALMLX5_SRIOV_NOT_ETHERNET ? " the port is not Ethernet;" : "",
                missing & REALMLX5_SRIOV_NOT_MANAGER ? " firmware does not make it the switch's manager;" : "",
                missing & REALMLX5_SRIOV_NO_GROUP_MANAGER ? " it may not act for other functions;" : "",
                missing & REALMLX5_SRIOV_NO_FDB ? " the switch has no forwarding table (or its page was not read);"
                                                : "",
                missing & REALMLX5_SRIOV_NO_L2_TABLE ? " a function's address changes are not reported;" : "");
        return REALMLX5_SRIOV_NO_FIRMWARE;
    }
    if (!have_pci || !pci.total_vfs) {
        fprintf(out, "  result: firmware could, but the card as it is configured offers no virtual function.\n"
                     "    SRIOV_EN and NUM_OF_VFS in its stored configuration decide that, and take effect when the\n"
                     "    card next starts. This driver reads that configuration and does not write it.\n");
        return REALMLX5_SRIOV_NOT_CONFIGURED;
    }
    if (r->rid_known && !reachable) {
        fprintf(out, "  result: %u offered, none of which can be addressed below the bridge as it is\n", pci.total_vfs);
        return REALMLX5_SRIOV_UNREACHABLE;
    }
    fprintf(out,
            "  result: up to %u virtual functions could be asked for. None is enabled by this command,\n"
            "    and whether macOS then shows them as PCI devices is not something it can tell.\n",
            r->rid_known ? reachable : pci.total_vfs);
    return REALMLX5_SRIOV_READY;
}
