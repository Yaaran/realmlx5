/* SPDX-License-Identifier: Apache-2.0 */
/* realmlx5: the one tool for the card's ports. Its commands are listed in tools/realmlx5-help.txt, which
 * `realmlx5 help` prints and the manual page realmlx5(8) is made from: a new command is described there. */
#include "../driver/abi/realmlx5_devx.h"
#include "realmlx5_sriov_report.h"
#include "../driver/abi/realmlx5_qp_report.h"
#include "realmlx5_help.h"
#include "source-revision.txt.h"
#include <IOKit/kext/KextManager.h>
#include <mach-o/loader.h>
#include <mach-o/fat.h>
#include <libkern/OSByteOrder.h>
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <time.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* A big-endian 32-bit field, as the device lays its registers out. */
static uint32_t be32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

/* ACCESS_REG read. The register's bytes land in reg[]; 0 on success. */
static int reg_read(struct realmlx5_devx *devx, unsigned id, uint8_t *reg, size_t bytes, const uint8_t *select,
                    int quiet) {
    uint8_t in[REALMLX5_DEVX_PORT_ADMIN_BYTES] = {0}, out[REALMLX5_DEVX_PORT_ADMIN_BYTES] = {0};
    size_t out_bytes = 16 + bytes;
    uint32_t status = 0, device = 0, syndrome = 0;
    if (bytes % 4 || 16 + bytes > sizeof(in)) return -1;
    in[0] = 0x08;
    in[1] = 0x05;
    in[7] = 1;
    in[10] = (uint8_t)(id >> 8);
    in[11] = (uint8_t)id;
    if (select) memcpy(in + 16, select, bytes);
    const kern_return_t result =
        realmlx5_devx_port_admin(devx, in, 16 + bytes, out, &out_bytes, &status, &device, &syndrome);
    if (result || status) {
        if (!quiet)
            fprintf(stderr, "register 0x%04x: %s (call 0x%x, status %u, device status 0x%x, syndrome 0x%x)\n", id,
                    result                             ? "the driver has no such call or refused it"
                    : status == REALMLX5_DEVX_FIRMWARE ? "the device refused it"
                                                       : "refused",
                    result, status, device, syndrome);
        return -1;
    }
    memcpy(reg, out + 16, bytes);
    return 0;
}
/* ACCESS_REG write of the whole register. */
static int reg_write(struct realmlx5_devx *devx, unsigned id, const uint8_t *reg, size_t bytes) {
    uint8_t in[REALMLX5_DEVX_PORT_ADMIN_BYTES] = {0}, out[REALMLX5_DEVX_PORT_ADMIN_BYTES] = {0};
    size_t out_bytes = 16 + bytes;
    uint32_t status = 0, device = 0, syndrome = 0;
    in[0] = 0x08;
    in[1] = 0x05;
    in[10] = (uint8_t)(id >> 8);
    in[11] = (uint8_t)id;
    memcpy(in + 16, reg, bytes);
    const kern_return_t result =
        realmlx5_devx_port_admin(devx, in, 16 + bytes, out, &out_bytes, &status, &device, &syndrome);
    if (!result && !status) return 0;
    fprintf(stderr, "register 0x%04x not written: %s (call 0x%x, status %u, device status 0x%x, syndrome 0x%x)\n", id,
            status == REALMLX5_DEVX_REFUSED    ? "root is needed, and the port is not a virtual function's to change"
            : status == REALMLX5_DEVX_FIRMWARE ? "the device refused it"
                                               : "failed",
            result, status, device, syndrome);
    return -1;
}
/* The port's administrative state (register PAOS): up or down. */
static int link_state(struct realmlx5_devx *devx, int up) {
    uint8_t r[16] = {0};
    r[2] = up ? 1 : 2;
    r[4] = 0x80; /* admin state, and that it is being set */
    return reg_write(devx, 0x5006, r, 16);
}
/* Down, a pause, and up again: how a new speed, negotiation or error-correction setting takes effect. */
static int bounce(struct realmlx5_devx *devx) {
    if (link_state(devx, 0)) return -1;
    usleep(300000);
    return link_state(devx, 1);
}
/* One of the setting commands (link, pause, pfc, prio, ets, speed, autoneg, fec, cc): read the register it lives
 * in, change the asked fields and write it back. 0 done, 1 the device or the driver refused, 2 the words were
 * not understood (the caller prints the usage). */
static int change(struct realmlx5_devx *devx, const char *what, int count, char **words) {
    uint8_t r[256], zero[256] = {0};
    const char *w = count ? words[0] : "";
    if (!strcmp(what, "link") && (!strcmp(w, "up") || !strcmp(w, "down"))) return link_state(devx, w[0] == 'u') ? 1 : 0;
    if (!strcmp(what, "pause") || !strcmp(what, "pfc")) {
        unsigned send = 0, obey = 0, mask = 0;
        memset(r, 0, 32);
        if (what[1] == 'a') {
            if (!strcmp(w, "on"))
                send = obey = 1;
            else if (!strcmp(w, "send"))
                send = 1;
            else if (!strcmp(w, "obey"))
                obey = 1;
            else if (strcmp(w, "off"))
                return 2;
            r[8] = send ? 0x80 : 0;
            r[12] = obey ? 0x80 : 0;
        } else {
            if (strcmp(w, "off"))
                for (const char *c = w; *c; ++c) {
                    if (*c >= '0' && *c <= '7')
                        mask |= 1u << (*c - '0');
                    else if (*c != ',')
                        return 2;
                }
            r[5] = r[7] = 0xff;
            r[9] = r[13] = (uint8_t)mask; /* every priority's bit is written, both ways */
        }
        return reg_write(devx, 0x5007, r, 32) ? 1 : 0;
    }
    if (!strcmp(what, "prio")) {
        for (int i = 0; i < count; ++i) {
            unsigned p, tc;
            if (sscanf(words[i], "%u=%u", &p, &tc) != 2 || p > 7 || tc > 7) return 2;
            memset(r, 0, 8);
            r[3] = (uint8_t)p;
            r[7] = (uint8_t)tc;
            if (reg_write(devx, 0x400a, r, 8)) return 1;
        }
        return count ? 0 : 2;
    }
    if (!strcmp(what, "ets")) {
        unsigned tc = 0, total = 0, shared = 0, strict = 0;
        char *copy = strdup(w), *save = NULL;
        memset(r, 0, 80);
        if (!strcmp(w, "default")) { /* as the card starts: one group, no shares enforced */
            for (tc = 0; tc < 8; ++tc) {
                r[8 + 8 * tc] = 0xc0;
                r[8 + 8 * tc + 3] = 100;
            }
            free(copy);
            return reg_write(devx, 0x4005, r, 80) ? 1 : 0;
        }
        for (char *s = strtok_r(copy, ",", &save); s && tc < 8; s = strtok_r(NULL, ",", &save), ++tc) {
            uint8_t *e = r + 8 + 8 * tc;
            e[0] = 0xc0; /* the group and the share are both set */
            if (!strcmp(s, "s")) {
                e[1] = (uint8_t)(++strict);
                e[3] = 100;
            } else {
                const unsigned share = (unsigned)atoi(s);
                if (!share || share > 100) {
                    tc = 99;
                    break;
                }
                e[3] = (uint8_t)share;
                total += share;
                ++shared;
            }
        }
        free(copy);
        if (tc != 8 || (shared && total != 100)) {
            fprintf(stderr, "ets: eight entries, shares 1 to 100 summing to 100, or s\n");
            return 2;
        }
        return reg_write(devx, 0x4005, r, 80) ? 1 : 0;
    }
    if (!strcmp(what, "speed") || !strcmp(what, "autoneg")) {
        static const struct {
            const char *name;
            uint32_t bits;
        } table[] = {{"100G", 0x00f00000}, {"50G", 0xc0040000}, {"40G", 0x000180c0},
                     {"25G", 0x38000000},  {"10G", 0x0000701c}, {"1G", 0x00000003}};
        uint8_t select[64] = {0};
        select[3] = 4;
        if (reg_read(devx, 0x5004, r, 64, select, 0)) return 1;
        /* A card with extended modes (a ConnectX-6 or later) is told through
         * the extended fields alone, as Linux does; one without, the legacy. */
        static const struct {
            const char *name;
            uint32_t bits;
        } wide[] = {{"800G", 0x00180000}, {"400G", 0x00038000}, {"200G", 0x00007000}, {"100G", 0x00000e00},
                    {"50G", 0x00000180},  {"40G", 0x00000020},  {"25G", 0x00000040},  {"10G", 0x00000010},
                    {"5G", 0x00000008},   {"2.5G", 0x00000004}, {"1G", 0x00000002}};
        const int extended = be32(r + 0x08) != 0;
        const unsigned at = extended ? 0x14 : 0x18;
        const uint32_t can = be32(r + (extended ? 0x08 : 0x0c));
        uint32_t offer = be32(r + at);
        uint8_t first = r[0] & 0x40;
        if (what[0] == 's') {
            offer = !strcmp(w, "auto") ? can : 0;
            if (extended) {
                for (size_t i = 0; i < sizeof(wide) / sizeof(wide[0]); ++i)
                    if (!strcasecmp(w, wide[i].name)) offer = can & wide[i].bits;
            } else
                for (size_t i = 0; i < sizeof(table) / sizeof(table[0]); ++i)
                    if (!strcasecmp(w, table[i].name)) offer = can & table[i].bits;
            if (!offer) {
                fprintf(stderr, "speed: %s is not a speed this port can run\n", w);
                return 2;
            }
        } else if (!strcmp(w, "off"))
            first = 0x40;
        else if (!strcmp(w, "on"))
            first = 0;
        else
            return 2;
        memset(r, 0, 64);
        r[0] = first;
        r[3] = 4;
        r[at] = (uint8_t)(offer >> 24);
        r[at + 1] = (uint8_t)(offer >> 16);
        r[at + 2] = (uint8_t)(offer >> 8);
        r[at + 3] = (uint8_t)offer;
        return reg_write(devx, 0x5004, r, 64) || bounce(devx) ? 1 : 0;
    }
    if (!strcmp(what, "fec")) {
        const unsigned mode = !strcmp(w, "auto")  ? 0
                              : !strcmp(w, "rs")  ? 4
                              : !strcmp(w, "fc")  ? 2
                              : !strcmp(w, "off") ? 1
                                                  : 99;
        if (mode == 99 || reg_read(devx, 0x5023, r, 80, zero, 0)) return mode == 99 ? 2 : 1;
        const uint32_t can = be32(r + 0x10);
        uint32_t ask = 0;
        /* One nibble for each speed family; each is asked for where the port can. */
        for (unsigned shift = 0; shift < 20; shift += 4)
            if (mode && (can >> shift & mode)) ask |= mode << shift;
        /* The modes of 50G a lane and up have sixteen bits a family, further
         * on in the register; of those only RS(544,514), bit 7, is asked for
         * by name. {capability, request} offsets of each pair of families. */
        static const uint8_t wide[][2] = {{0x18, 0x20}, {0x1c, 0x24}, {0x28, 0x44}, {0x2c, 0x48}};
        uint32_t wide_ask[4] = {0};
        int any_wide = 0;
        for (unsigned i = 0; i < 4 && mode == 4; ++i) {
            wide_ask[i] = be32(r + wide[i][0]) & 0x00800080u;
            any_wide |= wide_ask[i] != 0;
        }
        if (mode && !ask && !any_wide) {
            fprintf(stderr, "fec: this port cannot do that at any speed\n");
            return 2;
        }
        memset(r, 0, 80);
        for (unsigned i = 0; i < 4; ++i) {
            r[wide[i][1]] = (uint8_t)(wide_ask[i] >> 24);
            r[wide[i][1] + 1] = (uint8_t)(wide_ask[i] >> 16);
            r[wide[i][1] + 2] = (uint8_t)(wide_ask[i] >> 8);
            r[wide[i][1] + 3] = (uint8_t)wide_ask[i];
        }
        r[0x14] = (uint8_t)(ask >> 24);
        r[0x15] = (uint8_t)(ask >> 16);
        r[0x16] = (uint8_t)(ask >> 8);
        r[0x17] = (uint8_t)ask;
        return reg_write(devx, 0x5023, r, 80) || bounce(devx) ? 1 : 0;
    }
    if (!strcmp(what, "cc") && count == 3) {
        uint8_t in[16] = {0}, out[16] = {0};
        size_t out_bytes = 16;
        uint32_t status = 0, device = 0, syndrome = 0;
        const unsigned protocol = !strcmp(w, "rp") ? 1 : !strcmp(w, "np") ? 2 : 0, priority = (unsigned)atoi(words[1]);
        const int on = !strcmp(words[2], "on");
        if (!protocol || priority > 7 || (!on && strcmp(words[2], "off"))) return 2;
        in[0] = 0x08;
        in[1] = 0x23;
        in[11] = (uint8_t)(priority << 4 | protocol);
        in[12] = on ? 0x80 : 0;
        const kern_return_t result =
            realmlx5_devx_port_admin(devx, in, 16, out, &out_bytes, &status, &device, &syndrome);
        if (!result && !status) return 0;
        fprintf(stderr, "cc: not set (call 0x%x, status %u, device status 0x%x, syndrome 0x%x)%s\n", result, status,
                device, syndrome,
                status == REALMLX5_DEVX_REFUSED ? ": root is needed, and the port is not a virtual function's to change"
                                                : "");
        return 1;
    }
    return 2;
}
/* A register as the device returned it: offset and four big-endian words a line. */
static void hex(const uint8_t *p, size_t bytes) {
    for (size_t i = 0; i < bytes; i += 4)
        printf("%s%02zx: %08x", i % 16 ? "  " : i ? "\n  " : "  ", i, be32(p + i));
    putchar('\n');
}
/* QUERY_HCA_CAP: one page of what the card can do (`type` as the card
 * numbers them: 0 general, 1 Ethernet offloads, 4 RoCE, 7 NIC flow tables
 * and so on), as it is set now or, with `maximum`, as far as it could be
 * set. Rows that are all zero are left out. */
static int caps(struct realmlx5_devx *devx, unsigned type, int maximum) {
    uint8_t in[16] = {0}, out[16 + 4096] = {0};
    uint32_t status = 0;
    in[0] = 0x01;
    in[6] = (uint8_t)(type >> 7);
    in[7] = (uint8_t)(type << 1 | (maximum ? 0 : 1));
    const kern_return_t result = realmlx5_devx_command(devx, in, sizeof(in), out, sizeof(out), &status, NULL);
    if (result || status) {
        fprintf(stderr, "capabilities of type %u: %s (call 0x%x, status %u, device syndrome 0x%x)\n", type,
                result ? "the driver refused the call" : "the device refused it", result, status, be32(out + 4));
        return 1;
    }
    printf("type %u %s\n", type, maximum ? "maximum" : "current");
    for (size_t row = 0; row < 4096; row += 16) {
        const uint8_t *p = out + 16 + row;
        if (!(be32(p) | be32(p + 4) | be32(p + 8) | be32(p + 12))) continue;
        printf("  %03zx: %08x  %08x  %08x  %08x\n", row, be32(p), be32(p + 4), be32(p + 8), be32(p + 12));
    }
    return 0;
}
/* A mask of Ethernet protocols (the legacy bits of PTYS) by name. */
static void speeds(const char *label, uint32_t legacy) {
    static const struct {
        unsigned bit;
        const char *name;
    } names[] = {{0, "1G-SGMII"},  {1, "1G-KX"},     {2, "10G-CX4"},  {3, "10G-KX4"},   {4, "10G-KR"},
                 {6, "40G-CR4"},   {7, "40G-KR4"},   {12, "10G-CR"},  {13, "10G-SR"},   {14, "10G-LR"},
                 {15, "40G-SR4"},  {16, "40G-LR4"},  {18, "50G-SR2"}, {20, "100G-CR4"}, {21, "100G-SR4"},
                 {22, "100G-KR4"}, {23, "100G-LR4"}, {27, "25G-CR"},  {28, "25G-KR"},   {29, "25G-SR"},
                 {30, "50G-CR2"},  {31, "50G-KR2"}};
    printf("  %-12s 0x%08x", label, legacy);
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i)
        if (legacy >> names[i].bit & 1) printf(" %s", names[i].name);
    putchar('\n');
}
/* A mask of the extended Ethernet protocols of PTYS by name: a rate and a lane count. */
static void wide_speeds(const char *label, uint32_t mask) {
    static const struct {
        unsigned bit;
        const char *name;
    } names[] = {{0, "100M"},    {1, "1G"},      {2, "2.5G"},    {3, "5G"},      {4, "10G"},
                 {5, "40G-4"},   {6, "25G"},     {7, "50G-2"},   {8, "50G-1"},   {9, "100G-4"},
                 {10, "100G-2"}, {11, "100G-1"}, {12, "200G-4"}, {13, "200G-2"}, {14, "200G-1"},
                 {15, "400G-8"}, {16, "400G-4"}, {17, "400G-2"}, {19, "800G-8"}, {20, "800G-4"}};
    printf("  %-12s 0x%08x", label, mask);
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i)
        if (mask >> names[i].bit & 1) printf(" %s", names[i].name);
    putchar('\n');
}
/* realmlx5 show: the port's registers read and printed in words. Changes nothing. */
static int show(struct realmlx5_devx *devx) {
    uint8_t r[256], select[256];
    memset(select, 0, sizeof(select));
    select[3] = 4; /* PTYS: Ethernet protocols */
    if (reg_read(devx, 0x5004, r, 64, select, 0)) return 1;
    printf("link (PTYS)\n");
    printf("  autonegotiation %s\n", r[0] & 0x40 ? "off (asked)" : "on");
    speeds("can", be32(r + 0x0c));
    speeds("offers", be32(r + 0x18));
    speeds("running", be32(r + 0x24));
    speeds("peer offers", be32(r + 0x30));
    if (be32(r + 0x08) | be32(r + 0x20)) {
        printf("  extended modes\n");
        wide_speeds("can", be32(r + 0x08));
        wide_speeds("offers", be32(r + 0x14));
        wide_speeds("running", be32(r + 0x20));
    }
    memset(select, 0, sizeof(select));
    if (!reg_read(devx, 0x5023, r, 80, select, 0)) {
        const uint32_t active = be32(r + 0x0c) & 0xffffff;
        printf("error correction (PPLM)\n  active 0x%x%s\n  can   0x%08x\n  asked 0x%08x\n", active,
               active & 0x80    ? " RS(544,514)"
               : active & 0x200 ? " RS(272,257)"
               : active & 4     ? " RS(528,514)"
               : active & 2     ? " Firecode"
               : active & 1     ? " none"
                                : "",
               be32(r + 0x10), be32(r + 0x14));
    }
    if (!reg_read(devx, 0x5007, r, 32, select, 0))
        printf("flow control (PFCC)\n  pause: send %s, obey %s\n  per priority: send 0x%02x, obey 0x%02x\n",
               r[8] & 0x80 ? "on" : "off", r[12] & 0x80 ? "on" : "off", r[9], r[13]);
    /* This firmware has no choice of what a priority is taken from (QPTS): it is the VLAN tag's. */
    if (!reg_read(devx, 0x4011, r, 8, select, 1))
        printf("priority taken from (QPTS)\n  %s (%u)\n",
               (r[7] & 7) == 1   ? "the VLAN tag"
               : (r[7] & 7) == 2 ? "DSCP"
                                 : "?",
               r[7] & 7);
    printf("priority to traffic class (QTCT)\n ");
    for (unsigned p = 0; p < 8; ++p) {
        select[3] = (uint8_t)p;
        if (!reg_read(devx, 0x400a, r, 8, select, 1)) printf(" %u=%u", p, r[7] & 7);
    }
    putchar('\n');
    select[3] = 0;
    if (!reg_read(devx, 0x4005, r, 80, select, 0)) {
        printf("traffic classes (QETCR)\n");
        for (unsigned tc = 0; tc < 8; ++tc)
            printf("  tc %u: group %u, share %u%%\n", tc, r[8 + 8 * tc + 1] & 0xf, r[8 + 8 * tc + 3] & 0x7f);
    }
    if (!reg_read(devx, 0x900a, r, 16, select, 1))
        printf("temperature (MTMP)\n  %.1f C now, %.1f C highest, warning at %.1f C\n",
               (int16_t)(r[6] << 8 | r[7]) / 8.0, (int16_t)(r[10] << 8 | r[11]) / 8.0,
               (int16_t)(r[14] << 8 | r[15]) / 8.0);
    for (unsigned protocol = 1; protocol < 3; ++protocol) {
        uint8_t in[16] = {0}, out[16] = {0};
        size_t out_bytes = 16;
        uint32_t status = 0;
        in[0] = 0x08;
        in[1] = 0x22;
        in[11] = (uint8_t)(3 << 4 | protocol); /* priority 3, as a sample */
        if (!realmlx5_devx_port_admin(devx, in, 16, out, &out_bytes, &status, NULL, NULL) && !status)
            printf("RoCE congestion, %s, priority 3\n  %s%s\n", protocol == 2 ? "notification point" : "reaction point",
                   out[12] & 0x80 ? "on" : "off", out[12] & 0x40 ? ", tagged" : "");
    }
    return 0;
}
/* Recovery goes through the registry, not a channel: a quarantined port opens none. */
static long long number_of(io_registry_entry_t entry, const char *key, int *found) {
    long long value = 0;
    if (found) *found = 0;
    CFStringRef name = CFStringCreateWithCString(NULL, key, kCFStringEncodingUTF8);
    CFTypeRef cf = IORegistryEntryCreateCFProperty(entry, name, NULL, 0);
    CFRelease(name);
    if (!cf) return 0;
    if (CFGetTypeID(cf) == CFNumberGetTypeID()) {
        CFNumberGetValue(cf, kCFNumberLongLongType, &value);
        if (found) *found = 1;
    } else if (CFGetTypeID(cf) == CFBooleanGetTypeID()) {
        value = CFBooleanGetValue(cf);
        if (found) *found = 1;
    }
    CFRelease(cf);
    return value;
}
/* The enN name of a port's registry entry, or "(unnamed)" before macOS has given it one. */
static void name_of(io_registry_entry_t entry, char *name, size_t bytes) {
    name[0] = 0;
    CFTypeRef cf = IORegistryEntryCreateCFProperty(entry, CFSTR("RealMLX5AddressInterface"), NULL, 0);
    if (cf && CFGetTypeID(cf) == CFStringGetTypeID())
        CFStringGetCString(cf, name, (CFIndex)bytes, kCFStringEncodingUTF8);
    if (cf) CFRelease(cf);
    if (!name[0]) snprintf(name, bytes, "(unnamed)");
}
/* Calls each(port, its PCI function, name) for every port; stops when it returns nonzero. */
static int ports(int (*each)(io_service_t, io_registry_entry_t, const char *, void *), void *context) {
    io_iterator_t iterator = 0;
    io_service_t port;
    int result = 0, any = 0;
    if (IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceMatching("RealMLX5CX5Native"), &iterator)) return -1;
    while ((port = IOIteratorNext(iterator))) {
        char name[40];
        io_registry_entry_t nub = 0;
        name_of(port, name, sizeof(name));
        IORegistryEntryGetParentEntry(port, kIOServicePlane, &nub);
        any = 1;
        if (!result) result = each(port, nub, name, context);
        if (nub) IOObjectRelease(nub);
        IOObjectRelease(port);
    }
    IOObjectRelease(iterator);
    return any ? result : -1;
}
/* realmlx5 recover with no port: for each port, whether it runs or is quarantined, and the command that faulted. */
static int recover_show(io_service_t port, io_registry_entry_t nub, const char *name, void *context) {
    (void)context;
    int found = 0;
    const long long quarantined = number_of(port, "RealMLX5Quarantined", NULL),
                    command = number_of(port, "RealMLX5FaultCommand", NULL);
    printf("%s: %s", name, quarantined ? "QUARANTINED" : "running");
    if (command) {
        const time_t when = (time_t)number_of(port, "RealMLX5FaultTime", NULL);
        char text[40] = "time not recorded";
        if (when) strftime(text, sizeof(text), "%Y-%m-%d %H:%M:%S UTC", gmtime(&when));
        printf(", fault: command 0x%llx, error %lld, %s", command, number_of(port, "RealMLX5FaultError", NULL), text);
    }
    const long long auto_on = number_of(port, "RealMLX5AutoRecover", &found);
    printf("\n  automatic recovery %s", !found ? "not offered by this driver" : auto_on ? "on" : "off");
    if (nub) {
        printf(", recovered %lld time(s), %lld of them automatic", number_of(nub, "RealMLX5Recoveries", NULL),
               number_of(nub, "RealMLX5AutoRecoveries", NULL));
        const long long stage = number_of(nub, "RealMLX5ResetStage", &found);
        if (found)
            printf("\n  last reset: stage %lld of 8, result 0x%llx", stage,
                   number_of(nub, "RealMLX5ResetResult", NULL));
        const long long before = number_of(nub, "RealMLX5RecoveredFaultCommand", &found);
        if (found && before)
            printf("\n  fault before the last recovery: command 0x%llx, error %lld", before,
                   number_of(nub, "RealMLX5RecoveredFaultError", NULL));
    }
    putchar('\n');
    return 0;
}
/* The card's congestion settings, published by the driver as it read them. Field places are the card's. */
struct cc_field {
    const char *name;
    unsigned offset, bit;
    const char *unit;
};
static const struct cc_field cc_np[] = {{"min_time_between_cnps", 0x14, 2, "us"}};
static const struct cc_field cc_rp[] = {{"time_reset", 0x14, 3, "us"},
                                        {"byte_reset", 0x18, 4, ""},
                                        {"threshold", 0x1c, 5, "steps"},
                                        {"max_rate", 0x20, 6, "Mbit/s, 0 none"},
                                        {"ai_rate", 0x24, 7, "Mbit/s"},
                                        {"hai_rate", 0x28, 8, "Mbit/s"},
                                        {"gd", 0x2c, 16, ""},
                                        {"min_dec_fac", 0x30, 9, "percent"},
                                        {"min_rate", 0x34, 10, "Mbit/s"},
                                        {"rate_to_set_on_first_cnp", 0x54, 11, "Mbit/s, 0 none"},
                                        {"dce_tcp_g", 0x58, 12, ""},
                                        {"dce_tcp_rtt", 0x5c, 13, "us"},
                                        {"rate_reduce_monitor_period", 0x60, 14, "us"},
                                        {"initial_alpha_value", 0x68, 15, ""}};
/* A 256-byte congestion-control parameter block the driver publishes in the registry; 0 if it is not there. */
static int cc_block(io_service_t port, const char *key, uint8_t block[256]) {
    CFStringRef name = CFStringCreateWithCString(NULL, key, kCFStringEncodingUTF8);
    CFTypeRef cf = IORegistryEntryCreateCFProperty(port, name, NULL, 0);
    int found = 0;
    CFRelease(name);
    if (cf && CFGetTypeID(cf) == CFDataGetTypeID() && CFDataGetLength(cf) == 256) {
        CFDataGetBytes(cf, CFRangeMake(0, 256), block);
        found = 1;
    }
    if (cf) CFRelease(cf);
    return found;
}
/* A big-endian word of such a block. */
static unsigned cc_word(const uint8_t *p) {
    return (unsigned)p[0] << 24 | (unsigned)p[1] << 16 | (unsigned)p[2] << 8 | p[3];
}
struct cc_ask {
    const char *name;
    int protocol, count, done;
    char **settings;
    kern_return_t result;
};
/* realmlx5 dcqcn [enN]: the reaction-point and notification-point parameters of one port, or of each. */
static int cc_show(io_service_t port, io_registry_entry_t nub, const char *name, void *context) {
    (void)nub;
    struct cc_ask *ask = context;
    uint8_t block[256];
    if (ask->name && strcmp(ask->name, name)) return 0;
    ask->done = 1;
    printf("%s\n", name);
    if (!cc_block(port, "RealMLX5CongestionNotification", block))
        printf("  notification point: not published (a driver without this, or the card refused)\n");
    else
        printf("  notification point (np): min_time_between_cnps=%u us, CNP DSCP %u, CNP priority %u%s\n",
               cc_word(block + 0x14), block[0x1a] & 0x3f, block[0x1b] & 7,
               block[0x1b] & 8 ? " (taken from the packet)" : "");
    if (!cc_block(port, "RealMLX5CongestionReaction", block)) {
        printf("  reaction point: not published\n");
        return 0;
    }
    printf("  reaction point (rp):");
    for (unsigned i = 0; i < sizeof(cc_rp) / sizeof(cc_rp[0]); ++i)
        printf("%s%s=%u%s%s%s", i % 3 ? "  " : "\n    ", cc_rp[i].name, cc_word(block + cc_rp[i].offset),
               cc_rp[i].unit[0] ? " (" : "", cc_rp[i].unit, cc_rp[i].unit[0] ? ")" : "");
    printf("\n    clamp_tgt_rate=%u  clamp_tgt_rate_after_time_inc=%u\n", (block[0xc] >> 3) & 1, (block[0xd] >> 7) & 1);
    return 0;
}
/* realmlx5 dcqcn enN rp|np NAME=VALUE ...: set the named parameters on that port. */
static int cc_set(io_service_t port, io_registry_entry_t nub, const char *name, void *context) {
    (void)nub;
    struct cc_ask *ask = context;
    if (strcmp(ask->name, name)) return 0;
    const struct cc_field *table = ask->protocol == 2 ? cc_np : cc_rp;
    const unsigned fields = ask->protocol == 2 ? sizeof(cc_np) / sizeof(cc_np[0]) : sizeof(cc_rp) / sizeof(cc_rp[0]);
    ask->done = 1;
    for (int a = 0; a < ask->count; ++a) {
        char *equals = strchr(ask->settings[a], '='), *end = NULL;
        int at = -1;
        if (equals)
            for (unsigned i = 0; i < fields; ++i)
                if (strlen(table[i].name) == (size_t)(equals - ask->settings[a]) &&
                    !strncmp(table[i].name, ask->settings[a], (size_t)(equals - ask->settings[a])))
                    at = (int)i;
        const unsigned long value = equals ? strtoul(equals + 1, &end, 0) : 0;
        if (at < 0 || !equals[1] || *end || value > 0xfffffffful) {
            fprintf(stderr, "realmlx5: not a setting of the %s point: %s\n",
                    ask->protocol == 2 ? "notification" : "reaction", ask->settings[a]);
            ask->result = 1;
            return 1;
        }
        int64_t raw = (int64_t)((uint64_t)ask->protocol << 56 | (uint64_t)table[at].bit << 48 |
                                (uint64_t)table[at].offset << 32 | value);
        CFNumberRef number = CFNumberCreate(NULL, kCFNumberSInt64Type, &raw);
        const void *keys[1] = {CFSTR("RealMLX5Congestion")}, *values[1] = {number};
        CFDictionaryRef set =
            CFDictionaryCreate(NULL, keys, values, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
        ask->result = IORegistryEntrySetCFProperties(port, set);
        CFRelease(set);
        CFRelease(number);
        if (ask->result) {
            fprintf(stderr, "realmlx5: %s not changed (0x%x): root is needed; the card may refuse the value\n",
                    ask->settings[a], ask->result);
            return 1;
        }
    }
    return 1;
}
// What the card says about memory it would fault on rather than have pinned.
static void odp_scheme(const uint8_t *s, const char *title) {
    static const char *const transports[] = {"rc", "uc", "ud", "xrc", "dc"}, *const rights[] = {
                                                                                 "send", "receive", "write",
                                                                                 "read", "atomic",  "srq-receive"};
    printf("  %s:%s%s\n", title, s[8] & 0x80 ? " signature" : "", s[8] & 0x04 ? " prefetch" : "");
    for (int t = 0; t < 5; ++t) {
        const uint8_t bits = s[16 + 4 * t];
        printf("    %-3s", transports[t]);
        if (!(bits & 0xfc)) printf(" none");
        for (int r = 0; r < 6; ++r)
            if (bits & (0x80 >> r)) printf(" %s", rights[r]);
        printf("\n");
    }
}
/* realmlx5 odp log: the last chunks of paged registrations the driver mapped, and how often addresses repeated. */
static int odp_log(io_service_t port, io_registry_entry_t nub, const char *name, void *context) {
    (void)nub;
    (void)context;
    int has = 0;
    const long long logged = number_of(port, "RealMLX5PagedLogged", &has);
    if (!has) return 0;
    printf("%s: chunks logged %lld (all ports share the log), same device address %lld, same physical page %lld, "
           "key-update answers out of step %lld\n",
           name, logged, number_of(port, "RealMLX5PagedSameDevice", &has),
           number_of(port, "RealMLX5PagedSamePhysical", &has), number_of(port, "RealMLX5UmrOutOfStep", &has));
    CFTypeRef cf = IORegistryEntryCreateCFProperty(port, CFSTR("RealMLX5PagedLog"), NULL, 0);
    if (cf && CFGetTypeID(cf) == CFDataGetTypeID()) {
        uint64_t rows[64][6];
        memset(rows, 0, sizeof(rows));
        CFIndex bytes = CFDataGetLength(cf);
        if (bytes > (CFIndex)sizeof(rows)) bytes = sizeof(rows);
        CFDataGetBytes(cf, CFRangeMake(0, bytes), (uint8_t *)rows);
        const long long count = logged < 64 ? logged : 64;
        for (long long i = 0; i < count; ++i) {
            const uint64_t *r = rows[(logged - count + i) % 64];
            printf("  key %08llx chunk %4llu device %010llx..%010llx physical %011llx middle %011llx pieces %llu\n",
                   (unsigned long long)(r[0] >> 32), (unsigned long long)(r[0] & 0xffffffffu), (unsigned long long)r[1],
                   (unsigned long long)r[2], (unsigned long long)r[3], (unsigned long long)r[4],
                   (unsigned long long)r[5]);
        }
    }
    if (cf) CFRelease(cf);
    return 1;
}
/* realmlx5 odp [enN]: what the card offers for paged memory, whether paging is on, its settings and its counters. */
static int odp_show(io_service_t port, io_registry_entry_t nub, const char *name, void *context) {
    (void)nub;
    const char *wanted = context;
    if (wanted && strcmp(wanted, name)) return 0;
    uint8_t page[256] = {0};
    CFIndex bytes = -1;
    CFTypeRef cf = IORegistryEntryCreateCFProperty(port, CFSTR("RealMLX5CapOdp"), NULL, 0);
    if (cf && CFGetTypeID(cf) == CFDataGetTypeID()) {
        bytes = CFDataGetLength(cf);
        CFDataGetBytes(cf, CFRangeMake(0, bytes < 256 ? bytes : 256), page);
    }
    if (cf) CFRelease(cf);
    {
        // What the driver is doing with it.
        int has = 0;
        CFTypeRef on = IORegistryEntryCreateCFProperty(port, CFSTR("RealMLX5PagingUmr"), NULL, 0);
        const int working = on == kCFBooleanTrue;
        if (on) CFRelease(on);
        const long long regions = number_of(port, "RealMLX5PagedRegions", &has);
        if (has) {
            printf("%s on-demand paging in the driver: %s\n", name,
                   working ? "on" : "off (realmlx5 odp on, then realmlx5 recover enN)");
            printf("  paged by size from %lld MiB (0: only when asked); at most %lld MiB mapped at once\n",
                   number_of(port, "RealMLX5PagedAboveBytes", &has) >> 20,
                   number_of(port, "RealMLX5PagedBudgetBytes", &has) >> 20);
            printf("  paged registrations %lld, mapped now %lld MiB; chunks mapped %lld, given up %lld\n", regions,
                   number_of(port, "RealMLX5PagedMappedBytes", &has) >> 20,
                   number_of(port, "RealMLX5PagedChunksIn", &has), number_of(port, "RealMLX5PagedChunksOut", &has));
            {
                int knobs = 0;
                const long long chunk = number_of(port, "RealMLX5PagedChunkBytes", &knobs);
                {
                    int has_table = 0;
                    const long long table = number_of(port, "RealMLX5PagedTableBytes", &has_table);
                    if (has_table)
                        printf("  paged registrations may total %lld GiB on a port (%lld MiB of the card's tables)\n",
                               table >> 19, table >> 20);
                }
                if (knobs)
                    printf("  chunks of %lld MiB for new registrations; up to %lld MiB read ahead; chunks read ahead "
                           "%lld, given up after an answer %lld\n",
                           chunk >> 20, number_of(port, "RealMLX5PagedAheadBytes", &knobs) >> 20,
                           number_of(port, "RealMLX5PagedChunksAhead", &knobs),
                           number_of(port, "RealMLX5PagedChunksTrimmed", &knobs));
                uint64_t t[8] = {0};
                CFTypeRef times = IORegistryEntryCreateCFProperty(port, CFSTR("RealMLX5PagedTimes"), NULL, 0);
                if (times && CFGetTypeID(times) == CFDataGetTypeID() && CFDataGetLength(times) == (CFIndex)sizeof(t)) {
                    CFDataGetBytes(times, CFRangeMake(0, sizeof(t)), (uint8_t *)t);
                    const double faults = (double)(number_of(port, "RealMLX5PageFaultsResolved", &knobs) +
                                                   number_of(port, "RealMLX5PageFaultsFailed", &knobs));
                    if (faults > 0)
                        printf("  per fault on this port, microseconds: mapping %.0f, telling the card %.0f, "
                               "afterwards %.0f\n",
                               t[0] / faults / 1e3, t[1] / faults / 1e3, t[2] / faults / 1e3);
                    printf("  all ports, milliseconds in total: wiring %.1f, addresses %.1f, writing in %.1f, writing "
                           "out %.1f, letting go %.1f\n",
                           t[3] / 1e6, t[4] / 1e6, t[5] / 1e6, t[6] / 1e6, t[7] / 1e6);
                }
                if (times) CFRelease(times);
            }
            printf("  faults reported %lld, resolved %lld, failed %lld (last failure 0x%llx)\n",
                   number_of(port, "RealMLX5PageFaults", &has), number_of(port, "RealMLX5PageFaultsResolved", &has),
                   number_of(port, "RealMLX5PageFaultsFailed", &has),
                   number_of(port, "RealMLX5PageFaultFailure", &has));
        }
    }
    printf("%s on-demand paging, as the card reports it\n", name);
    if (bytes < 0) {
        printf("  not published: a driver without this, or the card refused the question\n");
        return 0;
    }
    odp_scheme(page, "faults on a transfer");
    odp_scheme(page + 64, "faults on a memory key");
    printf("  memory-key fault scheme offered: %s\n", page[192] & 0x80 ? "yes" : "no");
    return 0;
}
static const char *pin_key = "RealMLX5ApplePin";
/* Sets who pins registrations; the setting is the driver's, not one port's, so the first port is enough. */
static int pin_set(io_service_t port, io_registry_entry_t nub, const char *name, void *context) {
    (void)nub;
    (void)name;
    int64_t *ask = context;
    CFNumberRef number = CFNumberCreate(NULL, kCFNumberSInt64Type, &ask[0]);
    CFStringRef key = CFStringCreateWithCString(NULL, pin_key, kCFStringEncodingUTF8);
    const void *keys[1] = {key}, *values[1] = {number};
    CFDictionaryRef set =
        CFDictionaryCreate(NULL, keys, values, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    ask[1] = IORegistryEntrySetCFProperties(port, set);
    CFRelease(set);
    CFRelease(number);
    CFRelease(key);
    return 1;
}
// One port's wake on LAN: what the card offers and what is set.
static int wol_show(io_service_t port, io_registry_entry_t nub, const char *name, void *context) {
    (void)nub;
    (void)context;
    static const char *const keys[] = {"RealMLX5WakeSupported", "RealMLX5WakeModes"};
    int64_t values[2] = {-1, -1};
    for (int i = 0; i < 2; ++i) {
        CFStringRef key = CFStringCreateWithCString(NULL, keys[i], kCFStringEncodingUTF8);
        CFTypeRef cf = IORegistryEntryCreateCFProperty(port, key, NULL, 0);
        if (cf && CFGetTypeID(cf) == CFNumberGetTypeID()) CFNumberGetValue(cf, kCFNumberSInt64Type, &values[i]);
        if (cf) CFRelease(cf);
        CFRelease(key);
    }
    if (values[0] < 0)
        printf("%s: this driver does not report wake on LAN\n", name);
    else if (!values[0])
        printf("%s: the card offers no wake on LAN (its capabilities name no wake mode)\n", name);
    else
        printf("%s: the card offers modes 0x%02x (0x04 is the magic packet); set now: 0x%02x\n", name,
               (unsigned)values[0], (unsigned)(values[1] < 0 ? 0 : values[1]));
    return 0;
}
// Wake on LAN for every port: off, the magic packet, or the mode bits.
static int wol(int argc, char **argv) {
    if (argc == 2) return ports(wol_show, NULL) < 0;
    int64_t ask[2] = {0, -1};
    if (argc != 3) {
        fprintf(stderr, "usage: realmlx5 wol [off|magic|0xNN]\n");
        return 2;
    }
    ask[0] = !strcmp(argv[2], "magic") ? 4 : !strcmp(argv[2], "off") ? 0 : (int64_t)(strtoul(argv[2], NULL, 0) & 0xfe);
    pin_key = "RealMLX5WakeOnLan";
    if (ports(pin_set, ask) < 0 || ask[1]) {
        fprintf(stderr,
                "realmlx5: not changed (0x%x): root is needed, a driver that has this, and a card that offers the "
                "mode (realmlx5 wol)\n",
                (unsigned)ask[1]);
        return 1;
    }
    return ports(wol_show, NULL) < 0;
}
// Who wires and maps a registration made with ibv_reg_mr from now on.
static int pin(int argc, char **argv) {
    int64_t ask[2] = {0, -1};
    if (argc != 3 || (strcmp(argv[2], "driver") && strcmp(argv[2], "apple"))) {
        fprintf(stderr, "usage: realmlx5 pin driver|apple\n");
        return 2;
    }
    ask[0] = !strcmp(argv[2], "apple");
    if (ports(pin_set, ask) < 0 || ask[1]) {
        fprintf(stderr, "realmlx5: not changed (0x%x): root is needed, and a driver that has this\n", (unsigned)ask[1]);
        return 1;
    }
    printf("registrations are pinned by %s from now on\n", ask[0] ? "Apple's RDMA family" : "the driver");
    return 0;
}
/* realmlx5 dcqcn: show or set the RoCE congestion-control parameters. */
static int dcqcn(int argc, char **argv) {
    struct cc_ask ask = {argc >= 3 ? argv[2] : NULL, 0, 0, 0, NULL, 0};
    if (argc >= 5 && (!strcmp(argv[3], "np") || !strcmp(argv[3], "rp"))) {
        ask.protocol = !strcmp(argv[3], "np") ? 2 : 1;
        ask.count = argc - 4;
        ask.settings = argv + 4;
        if (ports(cc_set, &ask) < 0 || !ask.done) {
            fprintf(stderr, "realmlx5: no port %s of the realmlx5 driver found\n", argv[2]);
            return 1;
        }
        if (ask.result) return 1;
        ask.done = 0;
    } else if (argc > 3) {
        fprintf(stderr, "usage: realmlx5 dcqcn [enN [np|rp NAME=VALUE ...]]\n");
        return 2;
    }
    if (ports(cc_show, &ask) < 0 || !ask.done) {
        fprintf(stderr, "realmlx5: no such port of the realmlx5 driver found\n");
        return 1;
    }
    return 0;
}
struct recover_ask {
    const char *name, *key;
    int done;
    kern_return_t result;
    uint64_t id;
};
/* Sets one boolean property (ask->key) on the named port, or on the first port if none is named, and remembers
 * which registry entry it was set on. */
static int recover_set(io_service_t port, io_registry_entry_t nub, const char *name, void *context) {
    (void)nub;
    struct recover_ask *ask = context;
    if (ask->name && strcmp(ask->name, name)) return 0;
    CFStringRef key = CFStringCreateWithCString(NULL, ask->key, kCFStringEncodingUTF8);
    const void *keys[1] = {key}, *values[1] = {ask->done ? kCFBooleanTrue : kCFBooleanFalse};
    CFDictionaryRef set =
        CFDictionaryCreate(NULL, keys, values, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    IORegistryEntryGetRegistryEntryID(port, &ask->id);
    ask->result = IORegistryEntrySetCFProperties(port, set);
    CFRelease(set);
    CFRelease(key);
    ask->done = -1;
    return 1;
}
/* Where a recovery stands for the named port: 3 while the registry entry it was asked of is still there (with how
 * many holders keep it), otherwise 2 if the port is quarantined and 1 if it runs. */
static int recover_state(io_service_t port, io_registry_entry_t nub, const char *name, void *context) {
    (void)nub;
    struct recover_ask *ask = context;
    uint64_t id = 0;
    if (strcmp(ask->name, name)) return 0;
    IORegistryEntryGetRegistryEntryID(port, &id);
    if (id == ask->id) {
        ask->done = (int)number_of(port, "RealMLX5RecoverHolders", NULL);
        return 3;
    }
    return number_of(port, "RealMLX5Quarantined", NULL) ? 2 : 1;
}
/* realmlx5 recover: show each port's state, switch automatic recovery on or off, or restart one port without
 * restarting the Mac and wait for it to come back. */
static int recover(int argc, char **argv) {
    if (argc == 2) {
        if (ports(recover_show, NULL) < 0) {
            fprintf(stderr, "realmlx5: no port of the realmlx5 driver found\n");
            return 1;
        }
        return 0;
    }
    if (argc == 4 && !strcmp(argv[2], "auto") && (!strcmp(argv[3], "on") || !strcmp(argv[3], "off"))) {
        struct recover_ask ask = {NULL, "RealMLX5AutoRecover", !strcmp(argv[3], "on"), 0, 0};
        if (ports(recover_set, &ask) < 0 || ask.done != -1) {
            fprintf(stderr, "realmlx5: no port of the realmlx5 driver found\n");
            return 1;
        }
        if (ask.result) {
            fprintf(stderr, "realmlx5: not changed (0x%x): root is needed, and a driver that has recovery\n",
                    ask.result);
            return 1;
        }
        printf("automatic recovery %s, for every port, until the driver next starts from a restart\n", argv[3]);
        return 0;
    }
    if (argc != 3) {
        fprintf(stderr, "usage: realmlx5 recover [enN | auto on|off]\n");
        return 2;
    }
    struct recover_ask ask = {argv[2], "RealMLX5Recover", 1, 0, 0};
    if (ports(recover_set, &ask) < 0 || ask.done != -1) {
        fprintf(stderr, "realmlx5: no port named %s; try realmlx5 recover\n", argv[2]);
        return 1;
    }
    if (ask.result) {
        fprintf(stderr,
                "realmlx5: %s not recovered (0x%x): root is needed; the port may be busy stopping, or its function may "
                "not have\n"
                "come back from the reset (see realmlx5 recover for the stage)\n",
                argv[2], ask.result);
        return 1;
    }
    printf("%s: function reset; waiting for the port to start again", argv[2]);
    fflush(stdout);
    /* The old port goes away and a new one appears under the same name. */
    int holders = 0;
    for (unsigned i = 0; i < 90; ++i) {
        sleep(1);
        putchar('.');
        fflush(stdout);
        struct recover_ask look = {argv[2], NULL, 0, 0, ask.id};
        const int state = ports(recover_state, &look);
        if (state == 1) {
            printf("\n%s: running again\n", argv[2]);
            return 0;
        }
        if (state == 2) {
            printf("\n%s: started again but is quarantined; see realmlx5 recover\n", argv[2]);
            return 1;
        }
        if (state == 3 && look.done > 0 && look.done != holders) {
            holders = look.done;
            printf("\n%s: %d process(es) still have the port open; it starts again when they close it or exit", argv[2],
                   holders);
            fflush(stdout);
        }
    }
    if (holders) {
        printf("\n%s: reset, and waiting for %d process(es) to close the port; nothing more is needed from this tool\n",
               argv[2], holders);
        return 0;
    }
    printf("\n%s: did not come back within 90 seconds; see realmlx5 recover and the system log\n", argv[2]);
    return 1;
}
/* The other parts of this program, each a file of its own with its own command line. */
int realmlx5_set_main(int argc, char **argv);
int realmlx5_bond_main(int argc, char **argv);
int realmlx5_hairpin_main(int argc, char **argv);
int realmlx5_check_main(int argc, char **argv);
/* One per-queue count read from a port's registry entry: RealMLX5Eth(Rx|Tx)Q<number><field>. */
struct queue_count {
    int tx, queue;
    char field[48];
    long long value;
};
static const char *const stats_brief[2][8] = {
    {"Packets", "Bytes", "Drops", "Errors", "Interrupts", "LroAggregates", "LroSegments", NULL},
    {"Packets", "Bytes", "Errors", "LsoPosted", "LsoSegments", NULL}};
/* Place of a field in the short listing, or -1 when only --all shows it. */
static int stats_rank(const struct queue_count *c) {
    for (int i = 0; stats_brief[c->tx][i]; ++i)
        if (!strcmp(stats_brief[c->tx][i], c->field)) return i;
    return -1;
}
static int stats_all;
/* Receive before send, then by queue, then the short listing's order (by name with --all). */
static int stats_order(const void *a, const void *b) {
    const struct queue_count *x = a, *y = b;
    if (x->tx != y->tx) return x->tx - y->tx;
    if (x->queue != y->queue) return x->queue - y->queue;
    return stats_all ? strcmp(x->field, y->field) : stats_rank(x) - stats_rank(y);
}
struct stats_ask {
    const char *only;
    int shown;
};
/* realmlx5 stats: one port's counts, read from the registry; needs no privilege and changes nothing. */
static int stats_show(io_service_t port, io_registry_entry_t nub, const char *name, void *context) {
    (void)nub;
    struct stats_ask *ask = context;
    if (ask->only && strcmp(ask->only, name)) return 0;
    ask->shown++;
    printf("%s:\n", name);
    char state[96] = "not in this driver";
    CFTypeRef cf = IORegistryEntryCreateCFProperty(port, CFSTR("RealMLX5WireCreditState"), NULL, 0);
    if (cf && CFGetTypeID(cf) == CFStringGetTypeID())
        CFStringGetCString(cf, state, sizeof(state), kCFStringEncodingUTF8);
    if (cf) CFRelease(cf);
    printf("  interface counters credited from the wire: %s\n", state);
    int found = 0;
    const long long rx_packets = number_of(port, "RealMLX5WireCreditRxPackets", &found);
    if (found)
        printf("    rx %lld packets %lld bytes, tx %lld packets %lld bytes\n", rx_packets,
               number_of(port, "RealMLX5WireCreditRxBytes", NULL), number_of(port, "RealMLX5WireCreditTxPackets", NULL),
               number_of(port, "RealMLX5WireCreditTxBytes", NULL));
    /* A virtual function: its own port in the card's switch, RDMA's share. */
    const long long rdma_rx = number_of(port, "RealMLX5VportRdmaRxPackets", &found);
    if (found)
        printf("  of this function's traffic, RDMA: rx %lld packets %lld bytes, tx %lld packets %lld bytes\n", rdma_rx,
               number_of(port, "RealMLX5VportRdmaRxBytes", NULL), number_of(port, "RealMLX5VportRdmaTxPackets", NULL),
               number_of(port, "RealMLX5VportRdmaTxBytes", NULL));
    CFMutableDictionaryRef all = NULL;
    if (IORegistryEntryCreateCFProperties(port, &all, NULL, 0) || !all) return 0;
    const CFIndex total = CFDictionaryGetCount(all);
    const void **keys = calloc((size_t)total + 1, sizeof(*keys)), **values = calloc((size_t)total + 1, sizeof(*values));
    struct queue_count *counts = calloc((size_t)total + 1, sizeof(*counts));
    size_t n = 0;
    if (keys && values && counts) {
        CFDictionaryGetKeysAndValues(all, keys, values);
        for (CFIndex i = 0; i < total; ++i) {
            char key[128], direction[3];
            struct queue_count c;
            int used = 0;
            if (CFGetTypeID(values[i]) != CFNumberGetTypeID() ||
                !CFStringGetCString(keys[i], key, sizeof(key), kCFStringEncodingUTF8))
                continue;
            if (sscanf(key, "RealMLX5Eth%2[RTx]Q%d%n", direction, &c.queue, &used) != 2 || !key[used] ||
                strlen(key + used) >= sizeof(c.field))
                continue;
            if (strcmp(direction, "Rx") && strcmp(direction, "Tx")) continue;
            c.tx = direction[0] == 'T';
            strcpy(c.field, key + used);
            CFNumberGetValue(values[i], kCFNumberLongLongType, &c.value);
            if (stats_all || stats_rank(&c) >= 0) counts[n++] = c;
        }
        qsort(counts, n, sizeof(*counts), stats_order);
        for (size_t i = 0; i < n;) {
            size_t end = i;
            int busy = stats_all;
            while (end < n && counts[end].tx == counts[i].tx && counts[end].queue == counts[i].queue)
                busy |= counts[end++].value != 0;
            // An idle queue is left out of the short listing.
            if (busy) {
                printf("  %s queue %d:", counts[i].tx ? "tx" : "rx", counts[i].queue);
                for (size_t k = i; k < end; ++k)
                    printf(" %s=%lld", counts[k].field, counts[k].value);
                printf("\n");
            }
            i = end;
        }
    }
    free(keys);
    free(values);
    free(counts);
    CFRelease(all);
    return 0;
}
static int stats(int argc, char **argv) {
    struct stats_ask ask = {NULL, 0};
    for (int i = 2; i < argc; ++i) {
        if (!strcmp(argv[i], "--all"))
            stats_all = 1;
        else if (argv[i][0] == '-') {
            fprintf(stderr, "usage: realmlx5 stats [enN] [--all]\n");
            return 2;
        } else
            ask.only = argv[i];
    }
    ports(stats_show, &ask);
    if (!ask.shown) {
        fprintf(stderr, "no realmlx5 port%s%s\n", ask.only ? " named " : "", ask.only ? ask.only : "");
        return 1;
    }
    return 0;
}
/* A data property of a port's registry entry, at most `room` bytes of it; how many there were, 0 for none. */
static size_t data_of(io_registry_entry_t entry, const char *key, uint8_t *bytes, size_t room) {
    CFStringRef name = CFStringCreateWithCString(NULL, key, kCFStringEncodingUTF8);
    CFTypeRef cf = IORegistryEntryCreateCFProperty(entry, name, NULL, 0);
    size_t length = 0;
    CFRelease(name);
    if (cf && CFGetTypeID(cf) == CFDataGetTypeID()) {
        length = (size_t)CFDataGetLength(cf);
        if (length > room) length = room;
        CFDataGetBytes(cf, CFRangeMake(0, (CFIndex)length), bytes);
    }
    if (cf) CFRelease(cf);
    return length;
}
/* realmlx5 sriov: one port. The capabilities and the PCI capability are the
 * driver's readings in the registry; the stored configuration is read from
 * the card now (three reads of the MNVDA register, which the driver lets
 * through for reading only). */
static int sriov_show(io_service_t port, io_registry_entry_t nub, const char *name, void *context) {
    (void)nub;
    const char *only = context;
    if (only && strcmp(only, name)) return 0;
    static uint8_t general[4096], eswitch[4096], tables[4096], qos[4096];
    uint8_t pci[REALMLX5_SRIOV_PCI_BYTES];
    struct realmlx5_sriov_reading reading;
    int found = 0;
    memset(&reading, 0, sizeof(reading));
    reading.general_bytes = data_of(port, "RealMLX5CapGeneral", general, sizeof(general));
    reading.eswitch_bytes = data_of(port, "RealMLX5CapEswitch", eswitch, sizeof(eswitch));
    reading.tables_bytes = data_of(port, "RealMLX5CapEswitchFlowTable", tables, sizeof(tables));
    reading.pci_bytes = data_of(port, "RealMLX5SriovCapability", pci, sizeof(pci));
    reading.general = reading.general_bytes ? general : NULL;
    reading.eswitch = reading.eswitch_bytes ? eswitch : NULL;
    reading.tables = reading.tables_bytes ? tables : NULL;
    reading.qos_bytes = data_of(port, "RealMLX5CapQos", qos, sizeof(qos));
    reading.qos = reading.qos_bytes ? qos : NULL;
    reading.pci = reading.pci_bytes ? pci : NULL;
    reading.pci_offset = (unsigned)number_of(port, "RealMLX5SriovCapabilityOffset", NULL);
    reading.rid = (uint16_t)number_of(port, "RealMLX5PciRoutingId", &found);
    reading.rid_known = found;
    reading.ari_supported = (int)number_of(port, "RealMLX5BridgeAriSupported", &found);
    if (!found) reading.ari_supported = -1;
    reading.ari_enabled = (int)number_of(port, "RealMLX5BridgeAriEnabled", &found);
    if (!found) reading.ari_enabled = -1;
    struct realmlx5_devx devx;
    if (!realmlx5_devx_open(name, &devx)) {
        static const enum realmlx5_sriov_nv_item items[] = {REALMLX5_NV_GLOBAL_PCI_CAP, REALMLX5_NV_GLOBAL_PCI_CONF,
                                                            REALMLX5_NV_PF_PCI_CONF};
        reading.nv_read = 1;
        for (unsigned i = 0; i < 3 && reading.nv_read > 0; ++i) {
            uint8_t ask[REALMLX5_MNVDA_BYTES], reg[REALMLX5_MNVDA_BYTES];
            // Each function's own setting is asked for only when the card keeps one.
            if (items[i] == REALMLX5_NV_PF_PCI_CONF && !reading.nv.per_pf) break;
            realmlx5_sriov_nv_request(ask, sizeof(ask), items[i]);
            if (reg_read(&devx, REALMLX5_MNVDA_REGISTER, reg, sizeof(reg), ask, 1))
                reading.nv_read = -1;
            else
                realmlx5_sriov_nv_decode(reg, sizeof(reg), items[i], &reading.nv);
        }
        realmlx5_devx_close(&devx);
    }
    realmlx5_sriov_report(stdout, name, &reading);
    return 0;
}
/* realmlx5 sriov create, remove, mac, link: one number to the named port's driver, and what it answers. */
struct sriov_ask {
    const char *port;
    uint64_t command;
    int sent;
    kern_return_t result;
    char status[1280];
};
static int sriov_send(io_service_t port, io_registry_entry_t nub, const char *name, void *context) {
    (void)nub;
    struct sriov_ask *ask = context;
    if (strcmp(ask->port, name)) return 0;
    const int64_t value = (int64_t)ask->command;
    CFNumberRef number = CFNumberCreate(NULL, kCFNumberSInt64Type, &value);
    const void *keys[1] = {CFSTR("RealMLX5SriovCommand")}, *values[1] = {number};
    CFDictionaryRef set =
        CFDictionaryCreate(NULL, keys, values, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    ask->result = IORegistryEntrySetCFProperties(port, set);
    ask->sent = 1;
    CFRelease(set);
    CFRelease(number);
    CFTypeRef cf = IORegistryEntryCreateCFProperty(port, CFSTR("RealMLX5SriovStatus"), NULL, 0);
    if (cf && CFGetTypeID(cf) == CFStringGetTypeID())
        CFStringGetCString(cf, ask->status, (CFIndex)sizeof(ask->status), kCFStringEncodingUTF8);
    if (cf) CFRelease(cf);
    return 1;
}
#if REALMLX5_DEBUG
/* A debug build's only: realmlx5 sriov raw enN REPLYBYTES HEX, one command to the card as the driver. */
struct sriov_raw {
    const char *port;
    uint8_t bytes[1028];
    size_t count;
    int sent;
    kern_return_t result;
};
static int sriov_raw_send(io_service_t port, io_registry_entry_t nub, const char *name, void *context) {
    (void)nub;
    struct sriov_raw *raw = context;
    if (strcmp(raw->port, name)) return 0;
    CFDataRef data = CFDataCreate(NULL, raw->bytes, (CFIndex)raw->count);
    const void *keys[1] = {CFSTR("RealMLX5SriovRaw")}, *values[1] = {data};
    CFDictionaryRef set =
        CFDictionaryCreate(NULL, keys, values, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    raw->result = IORegistryEntrySetCFProperties(port, set);
    raw->sent = 1;
    CFRelease(set);
    CFRelease(data);
    CFTypeRef cf = IORegistryEntryCreateCFProperty(port, CFSTR("RealMLX5SriovRawReply"), NULL, 0);
    if (cf && CFGetTypeID(cf) == CFDataGetTypeID()) {
        const uint8_t *reply = CFDataGetBytePtr(cf);
        const CFIndex length = CFDataGetLength(cf);
        printf("%s:", raw->result ? "refused" : "done");
        for (CFIndex i = 0; i < length; ++i)
            printf("%s%02x", i % 4 ? "" : " ", reply[i]);
        printf("\n");
    }
    if (cf) CFRelease(cf);
    return 1;
}
static int sriov_raw(const char *port, const char *reply, const char *hex) {
    struct sriov_raw raw;
    memset(&raw, 0, sizeof(raw));
    raw.port = port;
    const unsigned long ask = strtoul(reply, NULL, 10);
    raw.bytes[0] = (uint8_t)(ask >> 8);
    raw.bytes[1] = (uint8_t)ask;
    raw.count = 4;
    for (const char *at = hex; at[0] && at[1] && raw.count < sizeof(raw.bytes); at += 2) {
        unsigned value = 0;
        if (sscanf(at, "%2x", &value) != 1) return 2;
        raw.bytes[raw.count++] = (uint8_t)value;
    }
    while (raw.count & 3)
        ++raw.count;
    if (raw.count < 20) raw.count = 20;
    (void)ports(sriov_raw_send, &raw);
    if (!raw.sent) fprintf(stderr, "realmlx5: no realmlx5 port named %s\n", port);
    return raw.sent && !raw.result ? 0 : 1;
}
#endif
static int sriov_ask_port(const char *port, uint64_t command, const char *what) {
    struct sriov_ask ask;
    memset(&ask, 0, sizeof(ask));
    ask.port = port;
    ask.command = command;
    (void)ports(sriov_send, &ask);
    if (!ask.sent) {
        fprintf(stderr, "realmlx5: no realmlx5 port named %s\n", port);
        return 1;
    }
    if (ask.result) {
        fprintf(stderr, "realmlx5: %s not done (0x%x)%s%s\n", what, (unsigned)ask.result, ask.status[0] ? ": " : "",
                ask.status[0] ? ask.status : ": root is needed, and the SR-IOV build of the driver");
        return 1;
    }
    printf("%s: %s\n", what, ask.status);
    return 0;
}
/* realmlx5 sriov list: every device made for a virtual function, from what the driver left on it. */
static int sriov_list(void) {
    static const char *const links[] = {"down", "up", "auto"};
    io_iterator_t iterator = 0;
    io_service_t device;
    int any = 0;
    if (IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceMatching("IOPCIDevice"), &iterator)) return 1;
    while ((device = IOIteratorNext(iterator))) {
        CFTypeRef owner = IORegistryEntryCreateCFProperty(device, CFSTR("RealMLX5VfOwner"), NULL, 0);
        if (owner && CFGetTypeID(owner) == CFStringGetTypeID()) {
            char who[64] = "", where[64] = "", interface[40] = "";
            uint8_t mac[6];
            int linked = 0;
            CFStringGetCString(owner, who, (CFIndex)sizeof(who), kCFStringEncodingUTF8);
            /* The device's name says who drives it; shown as the word the command takes. */
            const char *shown = !strcmp(who, "realmlx5-vf-self")   ? "host"
                                : !strcmp(who, "realmlx5-vf-kext") ? "guest"
                                : !strcmp(who, "realmlx5-vf-dext") ? "guest-dext"
                                : !strcmp(who, "realmlx5-vf")      ? "reserved"
                                                                   : who;
            IORegistryEntryGetLocationInPlane(device, kIOServicePlane, where);
            CFTypeRef named = IORegistryEntrySearchCFProperty(
                device, kIOServicePlane, CFSTR("RealMLX5AddressInterface"), NULL, kIORegistryIterateRecursively);
            if (named && CFGetTypeID(named) == CFStringGetTypeID())
                CFStringGetCString(named, interface, (CFIndex)sizeof(interface), kCFStringEncodingUTF8);
            if (named) CFRelease(named);
            const long long link = number_of(device, "RealMLX5VfLink", &linked);
            if (!any)
                printf("VF  function  for         address            port  interface  %14s %16s %14s %16s\n",
                       "rx packets", "rx bytes", "tx packets", "tx bytes");
            any = 1;
            printf("%-3lld %-9s %-11s ", number_of(device, "RealMLX5VfIndex", NULL), where, shown);
            if (data_of(device, "RealMLX5VfMac", mac, sizeof(mac)) == 6)
                printf("%02x:%02x:%02x:%02x:%02x:%02x  ", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
            else
                printf("%-19s", "-");
            printf("%-5s %-10s", linked && link >= 0 && link <= 2 ? links[link] : "-", interface[0] ? interface : "-");
            /* What the card's switch counted for the function's port, as the
             * function saw it: read by the physical function's driver. */
            struct realmlx5_sriov_vport_counters counters;
            if (data_of(device, "RealMLX5VfCounters", (uint8_t *)&counters, sizeof(counters)) == sizeof(counters)) {
                printf(" %14llu %16llu %14llu %16llu\n", (unsigned long long)counters.rx_packets,
                       (unsigned long long)counters.rx_bytes, (unsigned long long)counters.tx_packets,
                       (unsigned long long)counters.tx_bytes);
                printf("%-68s %14llu %16llu %14llu %16llu\n", "    of which RDMA",
                       (unsigned long long)counters.rdma_rx_packets, (unsigned long long)counters.rdma_rx_bytes,
                       (unsigned long long)counters.rdma_tx_packets, (unsigned long long)counters.rdma_tx_bytes);
            } else
                printf(" %14s %16s %14s %16s\n", "-", "-", "-", "-");
            /* What the switch holds it to, when anything. */
            int has_vlan = 0;
            const long long tag = number_of(device, "RealMLX5VfVlan", &has_vlan);
            CFTypeRef check = IORegistryEntryCreateCFProperty(device, CFSTR("RealMLX5VfSpoofCheck"), NULL, 0);
            const int checked = check == kCFBooleanTrue;
            if (check) CFRelease(check);
            int has_rate = 0;
            const unsigned long long rate = (unsigned long long)number_of(device, "RealMLX5VfRate", &has_rate);
            if (has_rate && rate)
                printf("    sends at most %llu Mbit/s%s, share %llu\n", rate & 0xffffffffULL,
                       rate & 0xffffffffULL ? "" : " (no ceiling)", rate >> 32);
            if ((has_vlan && (tag & 0xfff)) || checked) {
                printf("    held to:");
                if (has_vlan && (tag & 0xfff)) printf(" VLAN %lld priority %lld", tag & 0xfff, (tag >> 12) & 7);
                if (checked) printf("%s its own address as the sender", has_vlan && (tag & 0xfff) ? "," : "");
                printf("\n");
            }
        }
        if (owner) CFRelease(owner);
        IOObjectRelease(device);
    }
    IOObjectRelease(iterator);
    if (!any) printf("no virtual functions\n");
    return 0;
}
/* realmlx5 rdma: how fast each function is moving RDMA and everything else, from two readings of the counters
 * the card's switch keeps for each function's port. A virtual function is shown where the physical function's
 * driver reads it (the host), and a function that reads its own (a virtual function, as in a guest) as itself. */
struct rdma_row {
    char vf[8], who[12], interface[24];
    uint64_t at[4]; /* RDMA bytes in, out; all bytes in, out */
};
static int rdma_own(io_service_t port, io_registry_entry_t nub, const char *name, void *context) {
    struct rdma_row *rows = context;
    int found = 0;
    (void)nub;
    const uint64_t in = (uint64_t)number_of(port, "RealMLX5VportRdmaRxBytes", &found);
    if (!found) return 0;
    for (unsigned i = 0; i < 16; ++i) {
        if (rows[i].who[0]) continue;
        snprintf(rows[i].vf, sizeof(rows[i].vf), "-");
        snprintf(rows[i].who, sizeof(rows[i].who), "this one");
        snprintf(rows[i].interface, sizeof(rows[i].interface), "%s", name);
        rows[i].at[0] = in;
        rows[i].at[1] = (uint64_t)number_of(port, "RealMLX5VportRdmaTxBytes", NULL);
        rows[i].at[2] = (uint64_t)number_of(port, "RealMLX5WireCreditRxBytes", NULL);
        rows[i].at[3] = (uint64_t)number_of(port, "RealMLX5WireCreditTxBytes", NULL);
        break;
    }
    return 0;
}
static void rdma_read(struct rdma_row *rows) {
    io_iterator_t iterator = 0;
    io_service_t device;
    unsigned count = 0;
    memset(rows, 0, 16 * sizeof(*rows));
    if (!IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceMatching("IOPCIDevice"), &iterator)) {
        while ((device = IOIteratorNext(iterator))) {
            struct realmlx5_sriov_vport_counters counters;
            CFTypeRef owner = IORegistryEntryCreateCFProperty(device, CFSTR("RealMLX5VfOwner"), NULL, 0);
            if (owner && CFGetTypeID(owner) == CFStringGetTypeID() && count < 16 &&
                data_of(device, "RealMLX5VfCounters", (uint8_t *)&counters, sizeof(counters)) == sizeof(counters)) {
                struct rdma_row *row = &rows[count++];
                char who[64] = "";
                CFStringGetCString(owner, who, (CFIndex)sizeof(who), kCFStringEncodingUTF8);
                snprintf(row->vf, sizeof(row->vf), "%lld", number_of(device, "RealMLX5VfIndex", NULL));
                snprintf(row->who, sizeof(row->who), "%s",
                         !strcmp(who, "realmlx5-vf-self")   ? "host"
                         : !strcmp(who, "realmlx5-vf-kext") ? "guest"
                         : !strcmp(who, "realmlx5-vf-dext") ? "guest-dext"
                                                            : "reserved");
                CFTypeRef named = IORegistryEntrySearchCFProperty(
                    device, kIOServicePlane, CFSTR("RealMLX5AddressInterface"), NULL, kIORegistryIterateRecursively);
                if (named && CFGetTypeID(named) == CFStringGetTypeID())
                    CFStringGetCString(named, row->interface, (CFIndex)sizeof(row->interface), kCFStringEncodingUTF8);
                if (named) CFRelease(named);
                if (!row->interface[0]) snprintf(row->interface, sizeof(row->interface), "-");
                row->at[0] = counters.rdma_rx_bytes;
                row->at[1] = counters.rdma_tx_bytes;
                row->at[2] = counters.rx_bytes;
                row->at[3] = counters.tx_bytes;
            }
            if (owner) CFRelease(owner);
            IOObjectRelease(device);
        }
        IOObjectRelease(iterator);
    }
    (void)ports(rdma_own, rows);
}
/* realmlx5 ports: the names of the ports this driver runs. */
static int ports_name(io_service_t port, io_registry_entry_t nub, const char *name, void *context) {
    (void)port;
    (void)nub;
    (void)context;
    if (name[0] && name[0] != '(') printf("%s\n", name);
    return 0;
}
/* A string of a dictionary, copied out; empty when it has none. */
static void dictionary_string(CFDictionaryRef from, CFStringRef key, char *out, size_t room) {
    out[0] = 0;
    CFTypeRef value = from ? CFDictionaryGetValue(from, key) : NULL;
    if (value && CFGetTypeID(value) == CFStringGetTypeID())
        CFStringGetCString(value, out, (CFIndex)room, kCFStringEncodingUTF8);
}
/* The UUID the linker gave a program file, as text; empty when it cannot be read. */
static void file_uuid(const char *path, char *out, size_t room) {
    out[0] = 0;
    FILE *f = fopen(path, "rb");
    if (!f) return;
    uint8_t head[4096];
    long at = 0;
    size_t got = fread(head, 1, sizeof(head), f);
    /* A file for several machines: this one's part is the first that is 64-bit ARM. */
    if (got >= sizeof(struct fat_header) &&
        OSSwapBigToHostInt32(((struct fat_header *)(void *)head)->magic) == FAT_MAGIC) {
        const uint32_t count = OSSwapBigToHostInt32(((struct fat_header *)(void *)head)->nfat_arch);
        for (uint32_t i = 0; i < count && sizeof(struct fat_header) + (i + 1) * sizeof(struct fat_arch) <= got; ++i) {
            const struct fat_arch *arch =
                (const struct fat_arch *)(const void *)(head + sizeof(struct fat_header) + i * sizeof(*arch));
            if (OSSwapBigToHostInt32((uint32_t)arch->cputype) == (uint32_t)CPU_TYPE_ARM64) {
                at = (long)OSSwapBigToHostInt32(arch->offset);
                break;
            }
        }
        got = !fseek(f, at, SEEK_SET) ? fread(head, 1, sizeof(head), f) : 0;
    }
    const struct mach_header_64 *mh = (const struct mach_header_64 *)(const void *)head;
    if (got >= sizeof(*mh) && mh->magic == MH_MAGIC_64) {
        size_t offset = sizeof(*mh);
        for (uint32_t i = 0; i < mh->ncmds && offset + sizeof(struct load_command) <= got; ++i) {
            const struct load_command *lc = (const struct load_command *)(const void *)(head + offset);
            if (lc->cmd == LC_UUID && offset + sizeof(struct uuid_command) <= got) {
                const uint8_t *u = ((const struct uuid_command *)(const void *)lc)->uuid;
                snprintf(out, room, "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X", u[0], u[1],
                         u[2], u[3], u[4], u[5], u[6], u[7], u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
                break;
            }
            if (!lc->cmdsize) break;
            offset += lc->cmdsize;
        }
    }
    fclose(f);
}
/* realmlx5 version: this tool, the driver installed and the driver loaded, and whether they are one build. */
static int version(void) {
    static const char bundle[] = "/Library/Extensions/RealMLX5CX5Native.kext";
    char installed_version[64], installed_revision[64], installed_uuid[40], loaded_version[64] = "",
                                                                            loaded_uuid[40] = "";
    printf("tool       %s (source %s)\n", REALMLX5_VERSION, REALMLX5_SOURCE_REVISION);
    /* Installed: what the bundle on disk says of itself. */
    CFURLRef url = CFURLCreateFromFileSystemRepresentation(NULL, (const UInt8 *)bundle, (CFIndex)strlen(bundle), true);
    CFDictionaryRef info = url ? CFBundleCopyInfoDictionaryInDirectory(url) : NULL;
    dictionary_string(info, CFSTR("RealMLX5Version"), installed_version, sizeof(installed_version));
    dictionary_string(info, CFSTR("RealMLX5SourceRevision"), installed_revision, sizeof(installed_revision));
    file_uuid("/Library/Extensions/RealMLX5CX5Native.kext/Contents/MacOS/RealMLX5CX5Native", installed_uuid,
              sizeof(installed_uuid));
    if (info)
        printf("installed  %s (source %s) %s\n", installed_version[0] ? installed_version : "?",
               installed_revision[0] ? installed_revision : "?", installed_uuid[0] ? installed_uuid : "");
    else
        printf("installed  no driver in /Library/Extensions\n");
    /* Loaded: what the kernel says it is running. */
    const void *names[] = {CFSTR("org.pancakes.realmlx5")};
    const void *wanted[] = {CFSTR("CFBundleVersion"), CFSTR("OSBundleUUID")};
    CFArrayRef ids = CFArrayCreate(NULL, names, 1, &kCFTypeArrayCallBacks);
    CFArrayRef keys = CFArrayCreate(NULL, wanted, 2, &kCFTypeArrayCallBacks);
    CFDictionaryRef all = ids && keys ? KextManagerCopyLoadedKextInfo(ids, keys) : NULL;
    CFDictionaryRef one = all ? CFDictionaryGetValue(all, names[0]) : NULL;
    const int loaded = one && CFGetTypeID(one) == CFDictionaryGetTypeID();
    if (loaded) {
        dictionary_string(one, CFSTR("CFBundleVersion"), loaded_version, sizeof(loaded_version));
        CFTypeRef uuid = CFDictionaryGetValue(one, CFSTR("OSBundleUUID"));
        if (uuid && CFGetTypeID(uuid) == CFDataGetTypeID() && CFDataGetLength(uuid) == 16) {
            const uint8_t *u = CFDataGetBytePtr(uuid);
            snprintf(loaded_uuid, sizeof(loaded_uuid),
                     "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X", u[0], u[1], u[2], u[3],
                     u[4], u[5], u[6], u[7], u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
        }
        printf("loaded     kernel extension %s %s\n", loaded_version, loaded_uuid);
    } else
        printf("loaded     no realmlx5 driver is loaded\n");
    /* What differs, said plainly. */
    int differs = 0;
    if (info && loaded && installed_uuid[0] && loaded_uuid[0] && strcmp(installed_uuid, loaded_uuid)) {
        printf("The driver installed is not the one loaded: it takes over at the next restart, once macOS has been\n"
               "allowed to load it (System Settings > Privacy & Security).\n");
        differs = 1;
    }
    if (info && (strcmp(installed_version, REALMLX5_VERSION) ||
                 (installed_revision[0] && strcmp(installed_revision, REALMLX5_SOURCE_REVISION)))) {
        printf("This tool and the driver installed are from different builds: a command one has the other may not.\n");
        differs = 1;
    }
    if (info) CFRelease(info);
    if (url) CFRelease(url);
    if (all) CFRelease(all);
    if (ids) CFRelease(ids);
    if (keys) CFRelease(keys);
    return differs || !info || !loaded ? 1 : 0;
}
/* realmlx5 rdma procs: every holder of each port's RDMA device and what it has made, from the table the
 * driver leaves once a second. */
static int holders_show(io_service_t port, io_registry_entry_t nub, const char *name, void *context) {
    int *state = context; /* [0] rows shown, [1] a driver that has the table was seen */
    int found = 0;
    (void)nub;
    const long long total = number_of(port, "RealMLX5RdmaHolderCount", &found);
    struct realmlx5_holder_report *rows = calloc(REALMLX5_HOLDER_REPORT_MAX, sizeof(*rows));
    if (!rows) return 1;
    const size_t count =
        data_of(port, "RealMLX5RdmaHolders", (uint8_t *)rows, REALMLX5_HOLDER_REPORT_MAX * sizeof(*rows)) /
        sizeof(*rows);
    if (found) state[1] = 1;
    for (size_t i = 0; i < count; ++i) {
        const struct realmlx5_holder_report *r = &rows[i];
        char owner[40], who[17];
        memcpy(who, r->name, 16);
        who[16] = 0;
        if (r->pid)
            snprintf(owner, sizeof(owner), "%d %s", r->pid, who);
        else
            snprintf(owner, sizeof(owner), "kernel");
        if (!state[0]++)
            printf("%-6s %-28s %-8s %5s %5s %5s %5s %6s %14s %14s\n", "port", "process", "through", "PDs", "CQs", "QPs",
                   "SRQs", "MRs", "registered MiB", "wired MiB");
        printf("%-6s %-28s %-8s %5u %5u %5u %5u %6u", name, owner, r->channel ? "channel" : "verbs", r->pds, r->cqs,
               r->qps, r->srqs, r->mrs);
        if (r->channel)
            printf(" %14s %14s\n", "-", "-");
        else
            printf(" %14.1f %14.1f\n", (double)r->registered_bytes / 1048576.0, (double)r->pinned_bytes / 1048576.0);
    }
    if (found && total > (long long)count)
        printf("%-6s and %lld more holders than the table holds\n", name, total - (long long)count);
    free(rows);
    return 0;
}
static int rdma_procs(void) {
    int state[2] = {0, 0};
    if (ports(holders_show, state) < 0) {
        fprintf(stderr, "no realmlx5 port\n");
        return 1;
    }
    if (!state[0])
        printf("%s\n", state[1] ? "no process holds an RDMA device"
                                : "no process holds an RDMA device, or the driver loaded is from before this table");
    return 0;
}
/* realmlx5 rdma qp: every RDMA queue pair each port's driver holds, from the table it leaves once a second:
 * who made it, where it is connected, and how fast its owner is moving data through it, between two tables. */
struct qp_table {
    char port[24];
    unsigned count;
    long long total;
    struct realmlx5_qp_report qp[REALMLX5_QP_REPORT_MAX];
};
struct qp_tables {
    struct qp_table *table;
    unsigned ports;
    int reported;
};
static int qp_collect(io_service_t port, io_registry_entry_t nub, const char *name, void *context) {
    struct qp_tables *all = context;
    int found = 0;
    (void)nub;
    const long long total = number_of(port, "RealMLX5RdmaQpCount", &found);
    if (all->ports >= 16) return 0;
    struct qp_table *t = &all->table[all->ports++];
    snprintf(t->port, sizeof(t->port), "%s", name);
    t->total = found ? total : 0;
    t->count = (unsigned)(data_of(port, "RealMLX5RdmaQps", (uint8_t *)t->qp, sizeof(t->qp)) / sizeof(t->qp[0]));
    /* A driver that says its version is one that leaves the table, when it holds a queue pair. */
    CFTypeRef says = IORegistryEntryCreateCFProperty(port, CFSTR("RealMLX5Version"), NULL, 0);
    if (found || says) all->reported = 1;
    if (says) CFRelease(says);
    return 0;
}
static int rdma_qp(long seconds, long count) {
    static const char *const types[] = {"RC", "UC", "UD", "XRC-ini", "XRC-tgt", "DC-ini", "DC-tgt"};
    static const char *const states[] = {"reset", "init", "rtr", "rts", "sqd", "sqe", "error"};
    /* The driver leaves a port's table once a second, so a rate is taken between two of its tables, each timed
     * when it was first seen here: the property is looked at ten times a second for that. `from` is the table
     * the last shown rates ended on. */
    struct qp_track {
        struct qp_table from, last;
        double from_at, last_at;
        int used, timed, reported;
    } *track = calloc(16, sizeof(*track));
    struct qp_tables seen = {calloc(16, sizeof(struct qp_table)), 0, 0};
    struct timespec t;
    if (!track || !seen.table) return 1;
    if (ports(qp_collect, &seen) < 0) {
        fprintf(stderr, "no realmlx5 port\n");
        return 1;
    }
    clock_gettime(CLOCK_MONOTONIC, &t);
    double due = (double)t.tv_sec + (double)t.tv_nsec / 1e9 + (double)seconds;
    /* A table every SECONDS, each with the rates since the one before, until interrupted or COUNT are shown. */
    for (long tables = 0; !count || tables < count;) {
        clock_gettime(CLOCK_MONOTONIC, &t);
        const double at = (double)t.tv_sec + (double)t.tv_nsec / 1e9;
        for (unsigned p = 0; p < seen.ports; ++p) {
            const struct qp_table *now = &seen.table[p];
            struct qp_track *one = NULL;
            for (unsigned k = 0; k < 16 && !one; ++k)
                if (!track[k].used || !strcmp(track[k].last.port, now->port)) one = &track[k];
            if (!one) continue;
            const int first = !one->used;
            one->reported = seen.reported;
            if (!first && one->last.count == now->count && one->last.total == now->total &&
                !memcmp(one->last.qp, now->qp, now->count * sizeof(now->qp[0])))
                continue;
            one->last = *now;
            one->last_at = at;
            one->used = 1;
            /* The first table was there already: when it was left is not known, so rates start from the next. */
            if (first || !one->timed) {
                one->from = *now;
                one->from_at = at;
                one->timed = !first;
            }
        }
        if (at < due) {
            usleep(100000);
            seen.ports = 0;
            seen.reported = 0;
            (void)ports(qp_collect, &seen);
            continue;
        }
        due += (double)seconds;
        unsigned shown = 0;
        int reported = 0;
        for (unsigned p = 0; p < 16 && track[p].used; ++p) {
            struct qp_track *one = &track[p];
            const struct qp_table *table = &one->last, *old = &one->from;
            const double passed = one->last_at - one->from_at;
            reported |= one->reported;
            for (unsigned i = 0; i < table->count; ++i) {
                const struct realmlx5_qp_report *q = &table->qp[i], *was_q = NULL;
                for (unsigned j = 0; j < old->count; ++j)
                    if (old->qp[j].qpn == q->qpn && old->qp[j].pid == q->pid) was_q = &old->qp[j];
                if (!shown++)
                    printf("%-6s %-8s %-8s %-7s %-6s %-7s %-24s %10s %10s %14s\n", "port", "qp", "peer qp", "type",
                           "state", "posts", "owner", "out Gbit/s", "in Gbit/s", "requests");
                char owner[40], qpn[16], peer[16];
                char name[17];
                memcpy(name, q->name, 16);
                name[16] = 0;
                if (q->pid)
                    snprintf(owner, sizeof(owner), "%d %s", q->pid, name);
                else
                    snprintf(owner, sizeof(owner), "kernel");
                snprintf(qpn, sizeof(qpn), q->qpn ? "0x%x" : "-", q->qpn);
                snprintf(peer, sizeof(peer), q->remote_qpn ? "0x%x" : "-", q->remote_qpn);
                const double out = was_q && q->out_bytes >= was_q->out_bytes && passed > 0
                                       ? (double)(q->out_bytes - was_q->out_bytes) * 8 / passed / 1e9
                                       : 0;
                const double in = was_q && q->in_bytes >= was_q->in_bytes && passed > 0
                                      ? (double)(q->in_bytes - was_q->in_bytes) * 8 / passed / 1e9
                                      : 0;
                printf("%-6s %-8s %-8s %-7s %-6s %-7s %-24s %10.2f %10.2f %14llu\n", table->port, qpn, peer,
                       q->type < 7 ? types[q->type] : "?", q->state < 7 ? states[q->state] : "?",
                       q->direct ? "direct" : "kernel", owner, out, in, (unsigned long long)q->requests);
            }
            if (table->total > (long long)table->count)
                printf("%-6s and %lld more queue pairs than the table holds\n", table->port,
                       table->total - (long long)table->count);
            /* This table is the next one's starting point. */
            if (one->timed && one->last_at > one->from_at) {
                one->from = one->last;
                one->from_at = one->last_at;
            }
        }
        /* None now, or a driver from before the table, which never leaves one. */
        if (!shown)
            printf("no RDMA queue pairs%s\n", reported ? "" : " (or the driver loaded is from before this table)");
        printf("\n");
        fflush(stdout);
        ++tables;
    }
    printf("out: sends and writes its owner asked for; in: reads it asked for. What a peer writes into or reads\n"
           "from the owner's memory is counted for the whole function by `realmlx5 rdma`, not for a queue pair.\n");
    free(track);
    free(seen.table);
    return 0;
}
static int rdma(int argc, char **argv) {
    static const char usage[] =
        "usage: realmlx5 rdma [SECONDS [COUNT]] | realmlx5 rdma qp [SECONDS [COUNT]] | realmlx5 rdma procs\n"
        "  qp: every RDMA queue pair, the process that made it and its rate over SECONDS (2)\n"
        "  the rate of RDMA, and of everything, in and out of each function, every SECONDS\n"
        "  (2 when not given, 1 to 3600) until interrupted or COUNT readings are shown\n";
    long seconds = 2, count = 0;
    char *end = NULL;
    if (argc == 3 && !strcmp(argv[2], "procs")) return rdma_procs();
    if (argc >= 3 && !strcmp(argv[2], "qp")) {
        if (argc > 5 || (argc >= 4 && ((seconds = strtol(argv[3], &end, 10)) < 1 || seconds > 3600 || *end)) ||
            (argc == 5 && ((count = strtol(argv[4], &end, 10)) < 1 || *end))) {
            fputs(usage, stderr);
            return 2;
        }
        return rdma_qp(seconds, count);
    }
    if (argc > 4 || (argc >= 3 && ((seconds = strtol(argv[2], &end, 10)) < 1 || seconds > 3600 || *end)) ||
        (argc == 4 && ((count = strtol(argv[3], &end, 10)) < 1 || *end))) {
        fputs(usage, stderr);
        return 2;
    }
    /* The driver refreshes a function's counters every few seconds and not all at once, so a rate is taken
     * between two refreshes of that function, timed when each was first seen: the readings are looked at
     * ten times a second for that. `from` is the refresh the last shown rate ended on. */
    struct rdma_track {
        struct rdma_row last;
        /* Each count by itself: a function's own counts are separate properties, not refreshed together. */
        uint64_t from[4];
        double from_at[4], last_at[4], rate[4];
        int changed[4];
    } track[16];
    struct rdma_row now[16];
    struct timespec t;
    memset(track, 0, sizeof(track));
    rdma_read(now);
    if (!now[0].who[0]) {
        fprintf(stderr, "realmlx5: no function here has its RDMA counted: a virtual function counts its own, and a\n"
                        "physical function's driver counts its virtual functions'\n");
        return 1;
    }
    clock_gettime(CLOCK_MONOTONIC, &t);
    double due = (double)t.tv_sec + (double)t.tv_nsec / 1e9 + (double)seconds;
    for (long shown = 0; !count || shown < count;) {
        usleep(100000);
        rdma_read(now);
        clock_gettime(CLOCK_MONOTONIC, &t);
        const double at = (double)t.tv_sec + (double)t.tv_nsec / 1e9;
        for (unsigned i = 0; i < 16 && now[i].who[0]; ++i) {
            /* The same function as before: functions come and go between readings. */
            struct rdma_track *one = NULL;
            for (unsigned j = 0; j < 16 && !one; ++j)
                if (!track[j].last.who[0] ||
                    (!strcmp(track[j].last.vf, now[i].vf) && !strcmp(track[j].last.interface, now[i].interface)))
                    one = &track[j];
            if (!one) continue;
            if (!one->last.who[0]) {
                one->last = now[i];
                continue; /* first sight: when these were refreshed is not known */
            }
            for (unsigned k = 0; k < 4; ++k) {
                if (one->last.at[k] == now[i].at[k]) continue;
                one->last.at[k] = now[i].at[k];
                one->last_at[k] = at;
                if (!one->changed[k]) {
                    one->from[k] = now[i].at[k];
                    one->from_at[k] = at;
                }
                one->changed[k] = 1;
            }
        }
        if (at < due) continue;
        due += (double)seconds;
        double sum[4] = {0, 0, 0, 0};
        unsigned rows = 0;
        printf("%-4s %-10s %-10s %12s %12s %12s %12s   Gbit/s\n", "VF", "for", "interface", "RDMA in", "RDMA out",
               "all in", "all out");
        for (unsigned i = 0; i < 16 && track[i].last.who[0]; ++i) {
            struct rdma_track *one = &track[i];
            for (unsigned k = 0; k < 4; ++k) {
                if (one->changed[k] && one->last_at[k] > one->from_at[k]) {
                    one->rate[k] = one->last.at[k] >= one->from[k] ? (double)(one->last.at[k] - one->from[k]) * 8 /
                                                                         (one->last_at[k] - one->from_at[k]) / 1e9
                                                                   : 0;
                    one->from[k] = one->last.at[k];
                    one->from_at[k] = one->last_at[k];
                } else if (at - one->last_at[k] > 4 + (double)seconds)
                    one->rate[k] = 0; /* nothing moved for a while: idle, not a rate still to come */
            }
            printf("%-4s %-10s %-10s", one->last.vf, one->last.who, one->last.interface);
            for (unsigned k = 0; k < 4; ++k) {
                sum[k] += one->rate[k];
                printf(" %12.2f", one->rate[k]);
            }
            printf("\n");
            ++rows;
        }
        if (rows > 1) printf("%-26s %12.2f %12.2f %12.2f %12.2f\n", "together", sum[0], sum[1], sum[2], sum[3]);
        printf("\n");
        fflush(stdout);
        ++shown;
    }
    return 0;
}
static int sriov(int argc, char **argv) {
    static const char usage[] =
        "usage: realmlx5 sriov [enN] | list | create enN COUNT [host|guest|reserved ...] [vectors=N] | "
        "remove enN | mac enN VF ADDRESS | link enN VF up|down|auto | vlan enN VF ID|off [PRIORITY] | "
        "spoofcheck enN VF on|off | rate enN VF MBIT|off [SHARE]\n";
    if (argc == 3 && !strcmp(argv[2], "list")) return sriov_list();
    if (argc >= 5 && !strcmp(argv[2], "create")) {
        char *end = NULL;
        const unsigned long count = strtoul(argv[4], &end, 10);
        uint64_t owners = 0;
        unsigned last = REALMLX5_SRIOV_OWNER_SELF;
        if (argc > 5 && !strncmp(argv[argc - 1], "vectors=", 8)) {
            char *rest = NULL;
            const unsigned long vectors = strtoul(argv[argc - 1] + 8, &rest, 10);
            if (!rest || *rest || !argv[argc - 1][8] || vectors == 1 || vectors > 8) {
                fputs(usage, stderr);
                return 2;
            }
            owners |= (uint64_t)(vectors + 1) << 16;
            --argc;
        }
        if (!end || *end || count < 1 || count > REALMLX5_SRIOV_MAX_VFS || (unsigned long)argc > 5 + count) {
            fputs(usage, stderr);
            return 2;
        }
        for (unsigned i = 0; i < count; ++i) {
            if (5 + i < (unsigned)argc) {
                const int named = realmlx5_sriov_owner_named(argv[5 + i], strlen(argv[5 + i]));
                if (named < 0) {
                    fputs(usage, stderr);
                    return 2;
                }
                last = (unsigned)named;
            }
            owners |= (uint64_t)last << (2 * i);
        }
        return sriov_ask_port(argv[3], realmlx5_sriov_command(REALMLX5_SRIOV_CREATE, (unsigned)count, owners),
                              "create");
    }
    if (argc == 4 && !strcmp(argv[2], "remove"))
        return sriov_ask_port(argv[3], realmlx5_sriov_command(REALMLX5_SRIOV_REMOVE, 0, 0), "remove");
#if REALMLX5_DEBUG
    if (argc == 6 && !strcmp(argv[2], "raw")) return sriov_raw(argv[3], argv[4], argv[5]);
#endif
    if ((argc == 6 || argc == 7) && !strcmp(argv[2], "rate")) {
        char *end = NULL;
        const unsigned long vf = strtoul(argv[4], &end, 10);
        if (!end || *end || vf >= REALMLX5_SRIOV_MAX_VFS) {
            fputs(usage, stderr);
            return 2;
        }
        unsigned long most = 0, share = 0;
        if (strcmp(argv[5], "off")) {
            most = strtoul(argv[5], &end, 10);
            if (!end || *end || most > 0xffffffffUL) {
                fprintf(stderr, "realmlx5: a rate is in Mbit/s (0 for no ceiling), or off\n");
                return 2;
            }
        }
        if (argc == 7) {
            share = strtoul(argv[6], &end, 10);
            if (!end || *end || share > 0xffff) {
                fprintf(stderr, "realmlx5: a share is a small whole number\n");
                return 2;
            }
        }
        return sriov_ask_port(
            argv[3], realmlx5_sriov_command(REALMLX5_SRIOV_RATE, (unsigned)vf, (uint64_t)share << 32 | most), "rate");
    }
    if ((argc == 6 || argc == 7) && (!strcmp(argv[2], "vlan") || !strcmp(argv[2], "spoofcheck"))) {
        char *end = NULL;
        const unsigned long vf = strtoul(argv[4], &end, 10);
        if (!end || *end || vf >= REALMLX5_SRIOV_MAX_VFS) {
            fputs(usage, stderr);
            return 2;
        }
        if (!strcmp(argv[2], "spoofcheck")) {
            const int on = !strcmp(argv[5], "on") ? 1 : !strcmp(argv[5], "off") ? 0 : -1;
            if (on < 0 || argc != 6) {
                fputs(usage, stderr);
                return 2;
            }
            return sriov_ask_port(argv[3], realmlx5_sriov_command(REALMLX5_SRIOV_SPOOF, (unsigned)vf, (uint64_t)on),
                                  "spoofcheck");
        }
        unsigned long vlan = 0, priority = 0;
        if (strcmp(argv[5], "off")) {
            vlan = strtoul(argv[5], &end, 10);
            if (!end || *end || vlan < 1 || vlan > 4094) {
                fprintf(stderr, "realmlx5: a VLAN is 1 to 4094, or off\n");
                return 2;
            }
            if (argc == 7) {
                priority = strtoul(argv[6], &end, 10);
                if (!end || *end || priority > 7) {
                    fprintf(stderr, "realmlx5: a priority is 0 to 7\n");
                    return 2;
                }
            }
        } else if (argc == 7) {
            fputs(usage, stderr);
            return 2;
        }
        return sriov_ask_port(argv[3], realmlx5_sriov_command(REALMLX5_SRIOV_VLAN, (unsigned)vf, vlan | priority << 12),
                              "vlan");
    }
    if (argc == 6 && (!strcmp(argv[2], "mac") || !strcmp(argv[2], "link"))) {
        char *end = NULL;
        const unsigned long vf = strtoul(argv[4], &end, 10);
        if (!end || *end || vf >= REALMLX5_SRIOV_MAX_VFS) {
            fputs(usage, stderr);
            return 2;
        }
        if (!strcmp(argv[2], "link")) {
            const unsigned admin = !strcmp(argv[5], "down")   ? REALMLX5_VPORT_DOWN
                                   : !strcmp(argv[5], "up")   ? REALMLX5_VPORT_UP
                                   : !strcmp(argv[5], "auto") ? REALMLX5_VPORT_FOLLOW
                                                              : 3;
            if (admin == 3) {
                fputs(usage, stderr);
                return 2;
            }
            return sriov_ask_port(argv[3], realmlx5_sriov_command(REALMLX5_SRIOV_LINK, (unsigned)vf, admin), "link");
        }
        unsigned b[6];
        char extra;
        uint64_t mac = 0;
        if (sscanf(argv[5], "%2x:%2x:%2x:%2x:%2x:%2x%c", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5], &extra) != 6) {
            fputs(usage, stderr);
            return 2;
        }
        for (unsigned i = 0; i < 6; ++i)
            mac = mac << 8 | (b[i] & 0xff);
        if (!realmlx5_sriov_mac_usable(mac)) {
            fprintf(stderr, "realmlx5: %s is a group address or zero\n", argv[5]);
            return 2;
        }
        return sriov_ask_port(argv[3], realmlx5_sriov_command(REALMLX5_SRIOV_MAC, (unsigned)vf, mac), "mac");
    }
    if (argc > 3 || (argc == 3 && argv[2][0] == '-')) {
        fputs(usage, stderr);
        return 2;
    }
    if (ports(sriov_show, argc == 3 ? argv[2] : NULL) < 0) {
        fprintf(stderr, "no realmlx5 port\n");
        return 1;
    }
    return 0;
}
/* The first word chooses the command; tools/realmlx5-help.txt lists them. */
int main(int argc, char **argv) {
    if (argc < 2) {
        fputs(realmlx5_help_text, stderr);
        return 2;
    }
    if (!strcmp(argv[1], "help") || !strcmp(argv[1], "--help") || !strcmp(argv[1], "-h")) {
        fputs(realmlx5_help_text, stdout);
        return 0;
    }
    if (!strcmp(argv[1], "version") || !strcmp(argv[1], "--version")) return version();
    if (!strcmp(argv[1], "ports")) return ports(ports_name, NULL) < 0 ? 1 : 0;
    if (argc >= 2 && !strcmp(argv[1], "set")) return realmlx5_set_main(argc - 1, argv + 1);
    if (argc >= 2 && !strcmp(argv[1], "bond")) return realmlx5_bond_main(argc - 1, argv + 1);
    if (argc >= 2 && !strcmp(argv[1], "hairpin")) return realmlx5_hairpin_main(argc - 1, argv + 1);
    if (argc >= 2 && !strcmp(argv[1], "stats")) return stats(argc, argv);
    if (argc >= 2 && !strcmp(argv[1], "sriov")) return sriov(argc, argv);
    if (argc >= 2 && !strcmp(argv[1], "rdma")) return rdma(argc, argv);
    if (argc >= 2 && !strcmp(argv[1], "check")) {
        argv[1] = "realmlx5 check"; // the name its usage line prints
        return realmlx5_check_main(argc - 1, argv + 1);
    }
    if (argc >= 2 && !strcmp(argv[1], "recover")) return recover(argc, argv);
    if (argc >= 2 && !strcmp(argv[1], "dcqcn")) return dcqcn(argc, argv);
    if (argc >= 2 && !strcmp(argv[1], "pin")) return pin(argc, argv);
    if (argc >= 2 && !strcmp(argv[1], "wol")) return wol(argc, argv);
    if (argc == 3 && !strcmp(argv[1], "odp") && (!strcmp(argv[2], "on") || !strcmp(argv[2], "off"))) {
        int64_t ask[2] = {!strcmp(argv[2], "on"), -1};
        pin_key = "RealMLX5OnDemandPaging";
        if (ports(pin_set, ask) < 0 || ask[1]) {
            fprintf(stderr, "realmlx5: not changed (0x%x): root is needed, and a driver that has this\n",
                    (unsigned)ask[1]);
            return 1;
        }
        printf("on-demand paging %s for each port from its next start: realmlx5 recover enN, or a restart\n",
               ask[0] ? "on" : "off");
        return 0;
    }
    // Map a paged registration when it is made rather than at its first faults.
    if (argc == 4 && !strcmp(argv[1], "odp") && !strcmp(argv[2], "prefault") &&
        (!strcmp(argv[3], "on") || !strcmp(argv[3], "off"))) {
        int64_t ask[2] = {!strcmp(argv[3], "on"), -1};
        pin_key = "RealMLX5PagedPrefault";
        if (ports(pin_set, ask) < 0 || ask[1]) {
            fprintf(stderr, "realmlx5: not changed (0x%x): root is needed, and a driver that has this\n",
                    (unsigned)ask[1]);
            return 1;
        }
        printf("paged registrations are mapped %s\n",
               ask[0] ? "when they are made, up to the budget" : "as the card reports faults");
        return 0;
    }
    // For diagnosis: the last chunks the driver mapped for paged registrations.
    if (argc == 3 && !strcmp(argv[1], "odp") && !strcmp(argv[2], "log")) return ports(odp_log, NULL) < 0;
    // Which registrations are paged by size, and how much of them stays mapped.
    // The chunk size of paged registrations made from now on, and how far ahead of faults chunks are mapped.
    // How much host memory the card's tables for paged registrations may take: it bounds their total size.
    if (argc == 4 && !strcmp(argv[1], "odp") && !strcmp(argv[2], "table")) {
        char *end = NULL;
        const unsigned long long mib = strtoull(argv[3], &end, 0);
        if (!end || *end || mib < 1 || mib > 1536) {
            fprintf(stderr, "realmlx5: odp table MiB (1 to 1536; each MiB is 2 GiB of paged registrations)\n");
            return 1;
        }
        int64_t ask[2] = {(int64_t)(mib << 20), -1};
        pin_key = "RealMLX5PagedTableBytes";
        if (ports(pin_set, ask) < 0 || ask[1]) {
            fprintf(stderr, "realmlx5: not changed (0x%x): root is needed, and a driver that has this\n",
                    (unsigned)ask[1]);
            return 1;
        }
        printf("a port's paged registrations may total %llu GiB (%llu MiB of the card's tables, from the mapping "
               "window)\n",
               mib * 2, mib);
        return 0;
    }
    if (argc == 4 && !strcmp(argv[1], "odp") && (!strcmp(argv[2], "chunk") || !strcmp(argv[2], "ahead"))) {
        const int chunk = !strcmp(argv[2], "chunk");
        char *end = NULL;
        const unsigned long long mib = strtoull(argv[3], &end, 0);
        if (!end || *end || (chunk ? mib < 1 || mib > 256 || (mib & (mib - 1)) : mib > (1ull << 20))) {
            fprintf(stderr,
                    "realmlx5: odp chunk MiB (a power of two from 1 to 256) | odp ahead MiB (0: no reading ahead)\n");
            return 1;
        }
        int64_t ask[2] = {(int64_t)(mib << 20), -1};
        pin_key = chunk ? "RealMLX5PagedChunkBytes" : "RealMLX5PagedAheadBytes";
        if (ports(pin_set, ask) < 0 || ask[1]) {
            fprintf(stderr, "realmlx5: not changed (0x%x): root is needed, and a driver that has this\n",
                    (unsigned)ask[1]);
            return 1;
        }
        if (chunk)
            printf("paged registrations made from now on are mapped in chunks of %llu MiB\n", mib);
        else if (!mib)
            printf("nothing is mapped ahead of faults, and chunks are given up only when room is needed\n");
        else
            printf("up to %llu MiB (and a quarter of the budget at most) is mapped ahead of faults that walk forward\n",
                   mib);
        return 0;
    }
    if (argc == 4 && !strcmp(argv[1], "odp") && (!strcmp(argv[2], "above") || !strcmp(argv[2], "budget"))) {
        const int above = !strcmp(argv[2], "above"), all = above && !strcmp(argv[3], "all");
        char *end = NULL;
        const unsigned long long mib = all ? 0 : strtoull(argv[3], &end, 0);
        if (!all && (!end || *end || mib > (1ull << 30) || (!above && mib < 64))) {
            fprintf(stderr, "realmlx5: odp above MiB|all (0: only when asked) | odp budget MiB (64 or more)\n");
            return 1;
        }
        int64_t ask[2] = {all ? 1 : (int64_t)(mib << 20), -1};
        pin_key = above ? "RealMLX5PagedAboveBytes" : "RealMLX5PagedBudgetBytes";
        if (ports(pin_set, ask) < 0 || ask[1]) {
            fprintf(stderr, "realmlx5: not changed (0x%x): root is needed, and a driver that has this\n",
                    (unsigned)ask[1]);
            return 1;
        }
        if (all)
            printf("every registration is paged from now on, on ports with paging on (for testing)\n");
        else if (above && !mib)
            printf("registrations are paged only when their process asks (IBV_ACCESS_ON_DEMAND)\n");
        else if (above)
            printf("registrations of %llu MiB or more are paged from now on, on ports with paging on\n", mib);
        else
            printf("at most %llu MiB of paged registrations stay mapped at once\n", mib);
        return 0;
    }
    if (argc >= 2 && !strcmp(argv[1], "odp")) return ports(odp_show, argc >= 3 ? argv[2] : NULL) < 0;
    static const char *const changes[] = {"pause", "pfc", "prio", "ets", "speed", "autoneg", "fec", "link", "cc"};
    const int reg = argc >= 4 && !strcmp(argv[1], "reg");
    const int cap = argc >= 4 && !strcmp(argv[1], "caps");
    int changing = 0;
    if (argc >= 4)
        for (size_t i = 0; i < sizeof(changes) / sizeof(changes[0]); ++i)
            changing |= !strcmp(argv[1], changes[i]);
    if (!(argc == 3 && !strcmp(argv[1], "show")) && !reg && !cap && !changing) {
        fprintf(stderr,
                "usage: realmlx5 show enN | recover [enN | auto on|off] | dcqcn [enN [np|rp NAME=VALUE ...]] | reg enN "
                "ID [BYTES [HEX]] | caps enN TYPE [max] [steering] | pause|pfc|prio|ets|speed|autoneg|fec|link|cc enN "
                "... | "
                "set|stats|rdma|sriov|bond|hairpin|check|version|ports ...\n"
                "realmlx5 help lists every command\n");
        return 2;
    }
    struct realmlx5_devx devx;
    const kern_return_t opened = realmlx5_devx_open(argv[2], &devx);
    if (opened) {
        fprintf(stderr,
                "realmlx5: cannot open %s (0x%x): an administrator's account and the realmlx5 driver are needed\n",
                argv[2], opened);
        return 1;
    }
    int result;
    if (changing) {
        result = change(&devx, argv[1], argc - 3, argv + 3);
        if (result == 2) fprintf(stderr, "realmlx5 %s: not understood; see realmlx5 help\n", argv[1]);
    } else if (cap) {
        /* The card shows software-owned flow tables and steering memory
         * only to a connection that asked for steering. */
        int maximum = 0, failed = 0;
        for (int i = 4; i < argc; ++i) {
            uint32_t status = 0;
            if (!strcmp(argv[i], "max")) maximum = 1;
            if (!strcmp(argv[i], "steering") && (realmlx5_devx_steering(&devx, &status) || status)) {
                fprintf(stderr, "realmlx5 caps: the driver refused steering (status %u)\n", status);
                failed = 1;
            }
        }
        result = failed ? 1 : caps(&devx, (unsigned)strtoul(argv[3], NULL, 0), maximum);
    } else if (reg) {
        uint8_t r[256], select[256];
        const unsigned id = (unsigned)strtoul(argv[3], NULL, 0);
        const size_t bytes = argc > 4 ? strtoul(argv[4], NULL, 0) : 64;
        memset(select, 0, sizeof(select));
        if (id == 0x5004) select[3] = 4;
        /* What the register is asked about, when it needs more than the
         * port: the leading bytes of the register, in hex. */
        if (argc > 5)
            for (size_t i = 0; i < sizeof(select) && argv[5][2 * i] && argv[5][2 * i + 1]; ++i) {
                const char pair[3] = {argv[5][2 * i], argv[5][2 * i + 1], 0};
                select[i] = (uint8_t)strtoul(pair, NULL, 16);
            }
        result = bytes && bytes <= sizeof(r) && !reg_read(&devx, id, r, bytes, select, 0) ? (hex(r, bytes), 0) : 1;
    } else
        result = show(&devx);
    realmlx5_devx_close(&devx);
    return result;
}
