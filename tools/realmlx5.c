/* realmlx5: the one tool for the card's ports.
 *
 *   realmlx5 show enN             link, error correction, flow control, priorities, temperature, RoCE congestion
 *   realmlx5 wol [off|magic|0xNN]  wake on LAN for every port: what the card offers and has set, or set it (root)
 *   realmlx5 reg enN ID [BYTES [HEX]]  one register as the device returns it (hex; ID like 0x5004); HEX is
 *                                 what it is asked about, the leading bytes of the register
 *   realmlx5 pause enN on|off|send|obey       pause frames for the whole link (ends per-priority flow control)
 *   realmlx5 pfc enN off|P[,P...]             flow control for these priorities, 0 to 7 (ends whole-link pause)
 *   realmlx5 prio enN P=TC [P=TC...]          which traffic class a priority uses
 *   realmlx5 ets enN S0,S1,...,S7             default, or each traffic class's share in percent (summing to 100) or s for strict
 *   realmlx5 speed enN auto|100G|50G|40G|25G|10G|1G   the speeds offered; the link is taken down and up
 *   realmlx5 autoneg enN on|off               the link is taken down and up
 *   realmlx5 fec enN auto|rs|fc|off           error correction for the speed running; the link is taken down and up
 *   realmlx5 link enN down|up                 the port's administrative state
 *   realmlx5 cc enN rp|np P on|off            RoCE congestion control for a priority: reaction or notification point
 *   realmlx5 pin driver|apple                 who wires and maps memory registered with ibv_reg_mr from now on
 *   realmlx5 odp [enN]                        what the card says it could do with memory that is not pinned
 *   realmlx5 odp above MiB|all | budget MiB   page registrations of that size or more (0: only when asked); how
 *                                             much of paged registrations stays mapped at once (root; both now)
 *   realmlx5 odp table MiB                    host memory for the card's tables of paged registrations: 2 GiB of them a MiB (root)
 *   realmlx5 odp chunk MiB | odp ahead MiB    chunk size of paged registrations made from now on (1 to 256, a power of two);
 *                                             how far ahead of faults walking forward chunks are mapped, 0 for never (root)
 *   realmlx5 odp prefault on|off | odp log    map a paged registration when it is made (root); the last chunks mapped
 *   realmlx5 odp on|off                       switch the card's paging capabilities on at each port's next start (root);
 *                                             nothing is paged yet
 *   realmlx5 dcqcn [enN]                      the card's RoCE congestion settings (DCQCN): how it notifies a sender
 *                                             (np) and how it slows and recovers when notified (rp)
 *   realmlx5 dcqcn enN np|rp NAME=VALUE ...   change them, for queue pairs made from then on at least; forgotten when the
 *                                             driver next starts or the port is recovered (the personality value
 *                                             RealMLX5CnpIntervalMicroseconds sets np's interval at every start)
 *   realmlx5 recover                          each port: quarantined or not, what faulted and when, recoveries so far
 *   realmlx5 recover enN                      reset that port's function and start it again (its open queue pairs and
 *                                             channels die; the other port keeps running). For a quarantined port.
 *   realmlx5 recover auto on|off              have the driver do that by itself when a port is quarantined (at most
 *                                             three times between restarts); off when the driver starts
 *   realmlx5 set [--interface enN] [KEY VALUE | --queues | --rx-prep]
 *                                             the driver's registry settings (realmlx5_set.c has the list)
 *   realmlx5 stats [enN] [--all]              per-queue counts of the system's own traffic, and what the driver
 *                                             credited to the interface for traffic that bypasses the system
 *   realmlx5 bond [-n] up SAVEFILE NAME MTU ADDR/MASK[,ADDR/MASK] enA enB | down SAVEFILE
 *                                             a link aggregate in the system's network configuration (bondcfg.c)
 *   realmlx5 check [--require-gid] [--provider PATH]
 *                                             what Apple's RDMA library sees of the card: devices, port states,
 *                                             addresses; with --require-gid, fails unless a port is active with a
 *                                             RoCE v2 address (validation/mac/cx5_native_check.c)
 *   realmlx5 hairpin IN OUT MATCH... [ACTION...]   forwarding inside the card (lib/dr/tools/hairpin.c)
 *
 * Reading needs an administrator's account; changing needs root. The
 * changes last until the driver next starts: nothing is stored on the card.
 * The driver lets through only the registers on its list. */
#include "../driver/abi/realmlx5_devx.h"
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
            status == REALMLX5_DEVX_REFUSED    ? "root is needed"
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
        const uint32_t can = be32(r + 0x0c);
        uint32_t offer = be32(r + 0x18);
        uint8_t first = r[0] & 0x40;
        if (what[0] == 's') {
            offer = !strcmp(w, "auto") ? can : 0;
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
        r[0x18] = (uint8_t)(offer >> 24);
        r[0x19] = (uint8_t)(offer >> 16);
        r[0x1a] = (uint8_t)(offer >> 8);
        r[0x1b] = (uint8_t)offer;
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
        if (mode && !ask) {
            fprintf(stderr, "fec: this port cannot do that at any speed\n");
            return 2;
        }
        memset(r, 0, 80);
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
                device, syndrome, status == REALMLX5_DEVX_REFUSED ? ": root is needed" : "");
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
    memset(select, 0, sizeof(select));
    if (!reg_read(devx, 0x5023, r, 80, select, 0)) {
        const uint32_t active = be32(r + 0x0c) & 0xffffff;
        printf("error correction (PPLM)\n  active 0x%x%s\n  can   0x%08x\n  asked 0x%08x\n", active,
               active & 4   ? " RS(528,514)"
               : active & 2 ? " Firecode"
               : active & 1 ? " none"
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
/* The first word chooses the command; the usage at the top of this file lists them. */
int main(int argc, char **argv) {
    if (argc >= 2 && !strcmp(argv[1], "set")) return realmlx5_set_main(argc - 1, argv + 1);
    if (argc >= 2 && !strcmp(argv[1], "bond")) return realmlx5_bond_main(argc - 1, argv + 1);
    if (argc >= 2 && !strcmp(argv[1], "hairpin")) return realmlx5_hairpin_main(argc - 1, argv + 1);
    if (argc >= 2 && !strcmp(argv[1], "stats")) return stats(argc, argv);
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
    int changing = 0;
    if (argc >= 4)
        for (size_t i = 0; i < sizeof(changes) / sizeof(changes[0]); ++i)
            changing |= !strcmp(argv[1], changes[i]);
    if (!(argc == 3 && !strcmp(argv[1], "show")) && !reg && !changing) {
        fprintf(stderr,
                "usage: realmlx5 show enN | recover [enN | auto on|off] | dcqcn [enN [np|rp NAME=VALUE ...]] | reg enN "
                "ID [BYTES [HEX]] | pause|pfc|prio|ets|speed|autoneg|fec|link|cc enN ... | "
                "set|stats|bond|hairpin|check ...\n");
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
        if (result == 2) fprintf(stderr, "realmlx5 %s: not understood; see the top of tools/realmlx5.c\n", argv[1]);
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
