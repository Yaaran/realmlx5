/* realmlx5 sriov: what it concludes from readings like a card's, and that it
 * says so. The readings are made up; the tool itself reads a real port. */
#include "realmlx5_sriov_report.h"
#undef NDEBUG
#include <assert.h>
#include <stdlib.h>
#include <string.h>

static char text[8192];
static int report(const struct realmlx5_sriov_reading *reading) {
    char *printed = NULL;
    size_t length = 0;
    FILE *out = open_memstream(&printed, &length);
    assert(out);
    const int result = realmlx5_sriov_report(out, "en9", reading);
    fclose(out);
    assert(printed && length > 0 && length < sizeof(text));
    memcpy(text, printed, length + 1);
    free(printed);
    return result;
}
static int says(const char *what) {
    return strstr(text, what) != NULL;
}
static void le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

int main(void) {
    static uint8_t general[4096], eswitch[256], tables[4096];
    uint8_t pci[REALMLX5_SRIOV_PCI_BYTES] = {0};
    struct realmlx5_sriov_reading reading;
    memset(&reading, 0, sizeof(reading));
    reading.ari_supported = reading.ari_enabled = -1;

    // A driver that publishes nothing.
    assert(report(&reading) == REALMLX5_SRIOV_NO_DRIVER && says("en9: virtual functions"));

    // A function that manages the switch, on a card whose configuration has virtual functions off.
    general[52] = 0x83;
    general[54] = 0x01;
    general[127] = 0x0a;
    general[144] = 0x0c;
    eswitch[0] = 0x50;
    tables[64] = 0x80;
    tables[64 + 4] = 0x14;
    reading.general = general;
    reading.general_bytes = sizeof(general);
    reading.eswitch = eswitch;
    reading.eswitch_bytes = sizeof(eswitch);
    reading.tables = tables;
    reading.tables_bytes = sizeof(tables);
    assert(report(&reading) == REALMLX5_SRIOV_NOT_CONFIGURED);
    assert(says("manages the embedded switch yes") && says("no SR-IOV capability") &&
           says("an administrator's account is needed") && says("does not write it"));
    reading.nv_read = -1;
    assert(report(&reading) == REALMLX5_SRIOV_NOT_CONFIGURED && says("refused the MNVDA register"));
    reading.nv_read = 1;
    reading.nv.supported = 1;
    reading.nv.max_vfs_per_pf_valid = 1;
    reading.nv.max_vfs_per_pf = 127;
    assert(report(&reading) == REALMLX5_SRIOV_NOT_CONFIGURED);
    assert(says("SRIOV_EN 0, NUM_OF_VFS 0 for each function (the card allows up to 127)"));

    // The capability is there but offers none.
    pci[0] = 0x10;
    pci[2] = 0x01;
    le16(pci + 0x14, 2);
    le16(pci + 0x16, 1);
    le16(pci + 0x1a, 0x101a);
    reading.pci = pci;
    reading.pci_bytes = sizeof(pci);
    reading.pci_offset = 0x180;
    assert(report(&reading) == REALMLX5_SRIOV_NOT_CONFIGURED && says("capability at 0x180: 0 offered"));

    // Eight offered. Below a bridge without ARI six of them can be addressed.
    le16(pci + 0x0c, 8);
    le16(pci + 0x0e, 8);
    reading.nv.enabled = 1;
    reading.nv.total_vfs = 8;
    reading.rid_known = 1;
    reading.rid = 0x0500;
    reading.ari_supported = 1;
    reading.ari_enabled = 0;
    assert(report(&reading) == REALMLX5_SRIOV_READY);
    assert(says("SRIOV_EN 1, NUM_OF_VFS 8") && says("8 offered (TotalVFs)") && says("not enabled") &&
           says("device id 0x101a") && says("this function is 05:00.0") && says("05:00.2 to 05:01.1") &&
           says("of 8, 6 can be addressed") && says("up to 6 virtual functions") && says("None is enabled"));
    reading.ari_enabled = 1;
    assert(report(&reading) == REALMLX5_SRIOV_READY && says("05:02 to 05:09") && says("of 8, 8 can be addressed"));
    // Their ids on another bus: none can be addressed.
    le16(pci + 0x14, 0x100);
    assert(report(&reading) == REALMLX5_SRIOV_UNREACHABLE);
    le16(pci + 0x14, 2);
    // Enabled already (by something else): said plainly.
    le16(pci + 0x08, 0x0009);
    le16(pci + 0x10, 4);
    assert(report(&reading) == REALMLX5_SRIOV_READY && says("NumVFs 4, ENABLED"));
    le16(pci + 0x08, 0);
    // Each function its own count.
    reading.nv.per_pf = 1;
    reading.nv.pf_enabled = 1;
    reading.nv.pf_total_vfs = 4;
    assert(report(&reading) == REALMLX5_SRIOV_READY && says("each function its own count: this one on, 4"));
    // An older driver: no routing id, no bridge reading.
    reading.rid_known = 0;
    assert(report(&reading) == REALMLX5_SRIOV_READY && says("does not publish the function's routing id") &&
           says("up to 8 virtual functions"));

    // Firmware that does not make this function the manager: whatever PCI says, no.
    general[52] = 0x82;
    assert(report(&reading) == REALMLX5_SRIOV_NO_FIRMWARE && says("does not make it the switch's manager"));
    general[52] = 0x83;
    // A manager whose switch pages an older driver did not publish.
    reading.tables = NULL;
    reading.tables_bytes = 0;
    assert(report(&reading) == REALMLX5_SRIOV_NO_FIRMWARE && says("not published by this driver"));
    return 0;
}
