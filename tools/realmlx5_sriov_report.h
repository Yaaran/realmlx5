/* SPDX-License-Identifier: Apache-2.0 */
#pragma once
/* What `realmlx5 sriov` prints for one port, apart from how it is read:
 * realmlx5.c reads the registry and the card, this decides and words it,
 * and the offline tests call it with made-up readings. */
#include "../driver/abi/realmlx5_sriov.h"
#include <stdio.h>

struct realmlx5_sriov_reading {
    /* Capability pages as the driver published them; NULL and 0 when it did not. */
    const uint8_t *general, *eswitch, *tables, *qos;
    size_t general_bytes, eswitch_bytes, tables_bytes, qos_bytes;
    /* The PCI capability's 64 bytes, where it is, and the function's routing id. */
    const uint8_t *pci;
    size_t pci_bytes;
    unsigned pci_offset;
    int rid_known;
    uint16_t rid;
    /* ARI forwarding in the bridge above: -1 not known, else 0 or 1. */
    int ari_supported, ari_enabled;
    /* The stored configuration: 1 read, 0 not attempted, -1 the card or the driver refused. */
    int nv_read;
    struct realmlx5_sriov_nv nv;
};
enum {
    REALMLX5_SRIOV_READY = 0,          /* firmware, the stored configuration and PCI all offer them */
    REALMLX5_SRIOV_NO_DRIVER = 1,      /* the driver published nothing to judge by */
    REALMLX5_SRIOV_NO_FIRMWARE = 2,    /* this function cannot run the switch */
    REALMLX5_SRIOV_NOT_CONFIGURED = 3, /* the card as configured offers none */
    REALMLX5_SRIOV_UNREACHABLE = 4     /* offered, but none can be addressed below the bridge as it is */
};
/* Prints the report and returns one of the above. */
int realmlx5_sriov_report(FILE *out, const char *name, const struct realmlx5_sriov_reading *reading);
