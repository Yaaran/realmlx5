/* SPDX-License-Identifier: Apache-2.0 */
// realmlx5 bond: make or remove a link aggregate in the system's network configuration, as System Settings does.
// macOS refuses a bond member that has a network service (kSCStatusKeyExists) and networksetup cannot remove a
// port's last service, so `networksetup -createBond` leaves a bond without members. This removes the members'
// services, makes the bond and one service on it, and on `down` puts the members' services back from a saved file.
//   realmlx5 bond [-n] up   SAVEFILE NAME MTU ADDR/MASK[,ADDR/MASK] enA enB
//   realmlx5 bond [-n] down SAVEFILE
// -n: do everything in memory and save nothing.
#include <SystemConfiguration/SystemConfiguration.h>
extern Boolean _SCBondInterfaceUpdateConfiguration(SCPreferencesRef prefs); // private; what networksetup calls
static int dry;
static CFStringRef S(const char *s) {
    return CFStringCreateWithCString(NULL, s, kCFStringEncodingUTF8);
}
static const char *C(CFStringRef s, char *b, size_t n) {
    b[0] = 0;
    if (s) CFStringGetCString(s, b, n, kCFStringEncodingUTF8);
    return b;
}
static int fail(const char *what) {
    fprintf(stderr, "realmlx5 bond: %s: %s\n", what, SCErrorString(SCError()));
    return 1;
}
static int finish(SCPreferencesRef p) {
    if (dry) {
        printf("dry run: nothing saved\n");
        return 0;
    }
    if (!SCPreferencesCommitChanges(p)) return fail("commit");
    if (!_SCBondInterfaceUpdateConfiguration(p)) return fail("bond update");
    if (!SCPreferencesApplyChanges(p)) return fail("apply");
    printf("saved and applied\n");
    return 0;
}
static int set_ipv4(SCNetworkServiceRef sv, CFArrayRef addrs, CFArrayRef masks) {
    SCNetworkProtocolRef pr = SCNetworkServiceCopyProtocol(sv, kSCNetworkProtocolTypeIPv4);
    if (!pr) return 0;
    CFMutableDictionaryRef d =
        CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(d, kSCPropNetIPv4ConfigMethod, kSCValNetIPv4ConfigMethodManual);
    CFDictionarySetValue(d, kSCPropNetIPv4Addresses, addrs);
    CFDictionarySetValue(d, kSCPropNetIPv4SubnetMasks, masks);
    return SCNetworkProtocolSetConfiguration(pr, d);
}
static SCNetworkServiceRef add_service(SCPreferencesRef p, SCNetworkInterfaceRef i, CFStringRef name) {
    SCNetworkServiceRef sv = SCNetworkServiceCreate(p, i);
    if (!sv) return NULL;
    if (!SCNetworkServiceEstablishDefaultConfiguration(sv)) return NULL;
    if (name) SCNetworkServiceSetName(sv, name);
    SCNetworkSetRef set = SCNetworkSetCopyCurrent(p);
    if (!set || !SCNetworkSetAddService(set, sv)) return NULL;
    return sv;
}
static int up(int n, char **a) {
    if (n < 6) return 2;
    char b[256];
    SCPreferencesRef p = SCPreferencesCreate(NULL, CFSTR("bondcfg"), NULL);
    if (!dry && !SCPreferencesLock(p, true)) return fail("lock");
    CFMutableArrayRef members = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
    CFArrayRef av = SCBondInterfaceCopyAvailableMemberInterfaces(p);
    for (int k = 4; k < n; k++) {
        int found = 0;
        for (CFIndex j = 0; j < CFArrayGetCount(av); j++) {
            SCNetworkInterfaceRef i = CFArrayGetValueAtIndex(av, j);
            if (!strcmp(C(SCNetworkInterfaceGetBSDName(i), b, sizeof b), a[k])) {
                CFArrayAppendValue(members, i);
                found = 1;
            }
        }
        if (!found) {
            fprintf(stderr, "realmlx5 bond: %s is not available as a member\n", a[k]);
            return 1;
        }
    }
    // The members' services: kept in a file, then removed.
    CFMutableArrayRef saved = CFArrayCreateMutable(NULL, 0, &kCFTypeArrayCallBacks);
    CFArrayRef all = SCNetworkServiceCopyAll(p);
    for (CFIndex j = 0; j < CFArrayGetCount(all); j++) {
        SCNetworkServiceRef sv = CFArrayGetValueAtIndex(all, j);
        SCNetworkInterfaceRef i = SCNetworkServiceGetInterface(sv);
        if (!i || !CFArrayContainsValue(members, CFRangeMake(0, CFArrayGetCount(members)), i)) continue;
        CFMutableDictionaryRef d =
            CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
        CFDictionarySetValue(d, CFSTR("Interface"), SCNetworkInterfaceGetBSDName(i));
        if (SCNetworkServiceGetName(sv)) CFDictionarySetValue(d, CFSTR("Name"), SCNetworkServiceGetName(sv));
        SCNetworkProtocolRef pr = SCNetworkServiceCopyProtocol(sv, kSCNetworkProtocolTypeIPv4);
        CFDictionaryRef cfg = pr ? SCNetworkProtocolGetConfiguration(pr) : NULL;
        if (cfg) CFDictionarySetValue(d, CFSTR("IPv4"), cfg);
        CFDictionaryRef ic = SCNetworkInterfaceGetConfiguration(i);
        if (ic) CFDictionarySetValue(d, CFSTR("InterfaceConfiguration"), ic);
        CFArrayAppendValue(saved, d);
        if (!SCNetworkServiceRemove(sv)) return fail("remove member service");
        printf("removed service \"%s\" on %s\n", C(SCNetworkServiceGetName(sv), b, sizeof b),
               (char *)CFDictionaryGetValue(d, CFSTR("Interface")) ? "its port" : "");
    }
    if (!dry) {
        CFURLRef u = CFURLCreateFromFileSystemRepresentation(NULL, (const UInt8 *)a[0], strlen(a[0]), false);
        CFDataRef x = CFPropertyListCreateData(NULL, saved, kCFPropertyListXMLFormat_v1_0, 0, NULL);
        FILE *f = fopen(a[0], "w");
        if (!f || fwrite(CFDataGetBytePtr(x), 1, CFDataGetLength(x), f) != (size_t)CFDataGetLength(x)) {
            fprintf(stderr, "realmlx5 bond: cannot write %s\n", a[0]);
            return 1;
        }
        fclose(f);
        (void)u;
    }
    SCBondInterfaceRef bond = SCBondInterfaceCreate(p);
    if (!bond) return fail("create bond");
    if (!SCBondInterfaceSetMemberInterfaces(bond, members)) return fail("set members");
    SCBondInterfaceSetLocalizedDisplayName(bond, S(a[1]));
    // One service an address: the system configures only the first address of a service (seen 2026-12-24).
    char *list = strdup(a[3]);
    int count = 0;
    for (char *t = strtok(list, ","); t; t = strtok(NULL, ",")) {
        char *s = strchr(t, '/');
        if (!s) return 2;
        *s = 0;
        char nm[200];
        if (count)
            snprintf(nm, sizeof nm, "%s %d", a[1], count + 1);
        else
            snprintf(nm, sizeof nm, "%s", a[1]);
        count++;
        SCNetworkServiceRef sv = add_service(p, bond, S(nm));
        if (!sv) return fail("bond service");
        CFStringRef av1 = S(t), mv1 = S(s + 1);
        CFArrayRef ad = CFArrayCreate(NULL, (const void **)&av1, 1, &kCFTypeArrayCallBacks),
                   ma = CFArrayCreate(NULL, (const void **)&mv1, 1, &kCFTypeArrayCallBacks);
        if (!set_ipv4(sv, ad, ma)) return fail("bond address");
    }
    printf("bond %s with %ld members, service \"%s\"\n", C(SCNetworkInterfaceGetBSDName(bond), b, sizeof b),
           CFArrayGetCount(members), a[1]);
    int r = finish(p);
    int mtu = atoi(a[2]);
    if (r || dry || !mtu) return r;
    // The MTU is recorded once the bond exists in the kernel and its members have joined.
    CFStringRef name = SCNetworkInterfaceGetBSDName(bond);
    SCPreferencesUnlock(p);
    for (int tries = 0; tries < 6; tries++) {
        sleep(5);
        // Through a service's interface: the bond object itself refuses an MTU (seen 2026-12-24).
        SCPreferencesRef q = SCPreferencesCreate(NULL, CFSTR("bondcfg"), NULL);
        CFArrayRef svs = SCNetworkServiceCopyAll(q);
        Boolean ok = false;
        for (CFIndex j = 0; svs && j < CFArrayGetCount(svs); j++) {
            SCNetworkInterfaceRef x = SCNetworkServiceGetInterface(CFArrayGetValueAtIndex(svs, j));
            CFStringRef xn = x ? SCNetworkInterfaceGetBSDName(x) : NULL;
            if (xn && CFEqual(xn, name) && SCNetworkInterfaceSetMTU(x, mtu)) ok = true;
        }
        if (ok && SCPreferencesCommitChanges(q) && SCPreferencesApplyChanges(q)) {
            printf("MTU %d recorded (try %d)\n", mtu, tries + 1);
            return 0;
        }
        fprintf(stderr, "realmlx5 bond: MTU %d not yet taken: %s\n", mtu, SCErrorString(SCError()));
    }
    return 1;
}
static int down(int n, char **a) {
    if (n < 1) return 2;
    char b[256];
    SCPreferencesRef p = SCPreferencesCreate(NULL, CFSTR("bondcfg"), NULL);
    if (!dry && !SCPreferencesLock(p, true)) return fail("lock");
    CFArrayRef bonds = SCBondInterfaceCopyAll(p);
    for (CFIndex j = 0; j < CFArrayGetCount(bonds); j++) {
        SCBondInterfaceRef bond = CFArrayGetValueAtIndex(bonds, j);
        CFArrayRef all = SCNetworkServiceCopyAll(p);
        for (CFIndex k = 0; k < CFArrayGetCount(all); k++) {
            SCNetworkServiceRef sv = CFArrayGetValueAtIndex(all, k);
            SCNetworkInterfaceRef i = SCNetworkServiceGetInterface(sv);
            if (i && CFEqual(i, bond) && !SCNetworkServiceRemove(sv)) return fail("remove bond service");
        }
        printf("removing %s\n", C(SCNetworkInterfaceGetBSDName(bond), b, sizeof b));
        if (!SCBondInterfaceRemove(bond)) return fail("remove bond");
    }
    FILE *f = fopen(a[0], "r");
    if (!f) {
        fprintf(stderr, "realmlx5 bond: no %s: members' services not restored\n", a[0]);
        return finish(p) || 1;
    }
    static UInt8 buf[1 << 16];
    size_t len = fread(buf, 1, sizeof buf, f);
    fclose(f);
    CFDataRef x = CFDataCreate(NULL, buf, len);
    CFArrayRef saved = CFPropertyListCreateWithData(NULL, x, 0, NULL, NULL);
    if (!saved || CFGetTypeID(saved) != CFArrayGetTypeID()) {
        fprintf(stderr, "realmlx5 bond: %s is not a saved list\n", a[0]);
        return 1;
    }
    CFArrayRef ifs = SCNetworkInterfaceCopyAll();
    for (CFIndex j = 0; j < CFArrayGetCount(saved); j++) {
        CFDictionaryRef d = CFArrayGetValueAtIndex(saved, j);
        CFStringRef want = CFDictionaryGetValue(d, CFSTR("Interface"));
        SCNetworkInterfaceRef i = NULL;
        for (CFIndex k = 0; k < CFArrayGetCount(ifs); k++) {
            SCNetworkInterfaceRef c = CFArrayGetValueAtIndex(ifs, k);
            CFStringRef nm = SCNetworkInterfaceGetBSDName(c);
            if (nm && want && CFEqual(nm, want)) i = c;
        }
        if (!i) {
            fprintf(stderr, "realmlx5 bond: %s is not present\n", C(want, b, sizeof b));
            continue;
        }
        SCNetworkServiceRef sv = add_service(p, i, CFDictionaryGetValue(d, CFSTR("Name")));
        if (!sv) return fail("member service");
        CFDictionaryRef cfg = CFDictionaryGetValue(d, CFSTR("IPv4"));
        if (cfg) {
            SCNetworkProtocolRef pr = SCNetworkServiceCopyProtocol(sv, kSCNetworkProtocolTypeIPv4);
            if (!pr || !SCNetworkProtocolSetConfiguration(pr, cfg)) return fail("member address");
        }
        CFDictionaryRef ic = CFDictionaryGetValue(d, CFSTR("InterfaceConfiguration"));
        if (ic) {
            SCNetworkInterfaceRef si = SCNetworkServiceGetInterface(sv);
            if (!SCNetworkInterfaceSetConfiguration(si, ic))
                fprintf(stderr, "realmlx5 bond: interface settings of %s not restored\n", C(want, b, sizeof b));
        }
        printf("restored service on %s\n", C(want, b, sizeof b));
    }
    return finish(p);
}
int main(int n, char **a) {
    if (n > 1 && !strcmp(a[1], "-n")) {
        dry = 1;
        n--;
        a++;
    }
    int r = 2;
    if (n > 2 && !strcmp(a[1], "up"))
        r = up(n - 2, a + 2);
    else if (n > 2 && !strcmp(a[1], "down"))
        r = down(n - 2, a + 2);
    if (r == 2)
        fprintf(stderr, "usage: realmlx5 bond [-n] up SAVEFILE NAME MTU ADDR/MASK[,ADDR/MASK] enA enB | realmlx5 bond "
                        "[-n] down SAVEFILE\n");
    return r;
}
