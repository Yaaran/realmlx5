/* Offline fake of the few IOKit registry entry points realmlx5_set.c calls.
 * Linked INSTEAD of the IOKit framework for tests/unit/test_startup_profile_cli.c.
 * Scripted entirely by environment variables; no ports, no driver, no I/O.
 * mach_port_t is a 32-bit integer here, so services and iterators are small
 * integer handles into static tables (services 1..MAX_FAKES, iterators >= 1000).
 *   REALMLX5_FAKE_SERVICES = name[,name...]      enumeration order
 *   REALMLX5_FAKE_PROPS    = name~K=V,K=V;name~K=V   values prefixed s:/n:/b:
 *   REALMLX5_FAKE_SET_RESULT = kern_return (strtoul base 0)
 *   REALMLX5_FAKE_SET_APPLY  = K=V,K=V  appended to the service whether or not
 *                       the write succeeds: a real driver publishes its
 *                       RealMLX5EthernetRefusal before it returns a refusal.
 *   REALMLX5_FAKE_DRIFT    = name~K=V@N   identity-drift seam: from the Nth read
 *                       of key K on service name onward, IORegistryEntryCreateCFProperty
 *                       returns V (same s:/n:/b: prefixes; the literal void makes
 *                       the property disappear, like a function torn down between
 *                       enumeration and re-read). Read counters reset at every
 *                       enumeration, so each scenario starts un-drifted.
 * A later list entry shadows an earlier one, so APPLY overrides PROPS.
 * Misuse (bad handle, >8-key dictionary, malformed drift spec) records a test
 * failure in flags checked by the test; g_fake_error is sticky across the whole
 * run so no scenario can mask another's misuse. Nothing here aborts. */
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const mach_port_t kIOMainPortDefault = 0; /* provided here, not linked */

#define MAX_FAKES 4
#define ITER_BASE 1000u
#define MAX_ITERS 8
typedef struct {
    char name[40];
    char raw[4096];
} Fake;
static Fake g[MAX_FAKES];
static int g_count;
static int g_iter_next[MAX_ITERS] = {-1, -1, -1, -1, -1, -1, -1, -1};

unsigned g_set_calls;
int g_set_dict_count;
int g_set_overflow, g_fake_error;
char g_set_key[64], g_set_kind[8], g_set_text[64];
long long g_set_number;

static Fake *fake_of(io_service_t s) {
    if (s < 1 || s > (io_service_t)g_count) { /* unsigned: huge handles cannot pass */
        g_fake_error = 1;
        fprintf(stderr, "fake: bad service handle %u\n", s);
        return NULL;
    }
    return &g[s - 1];
}

/* Per-(service,key) read counts for the drift seam; cleared at every
 * enumeration so handles never carry counts between scenarios. */
#define MAX_SEEN 128
static struct {
    io_service_t svc;
    char key[64];
    int reads;
} g_seen[MAX_SEEN];

static int bump_reads(io_service_t svc, const char *key) {
    for (int i = 0; i < MAX_SEEN; ++i) {
        if (g_seen[i].svc == svc && g_seen[i].reads && !strcmp(g_seen[i].key, key)) return ++g_seen[i].reads;
        if (!g_seen[i].svc) {
            g_seen[i].svc = svc;
            strncpy(g_seen[i].key, key, sizeof g_seen[i].key - 1);
            return ++g_seen[i].reads;
        }
    }
    g_fake_error = 1; /* tracker exhausted: a scripted scenario grew beyond the fake */
    return 0;
}

/* Returns the drifted value string when reads >= N for (service,key), else NULL.
 * Malformed specs set g_fake_error: a silently ignored drift script must never
 * turn an identity-drift test into a no-op. */
static const char *drift_for(const char *svc, const char *key, int reads) {
    const char *d = getenv("REALMLX5_FAKE_DRIFT");
    if (!d || !d[0]) return NULL;
    while (d && *d) {
        const char *semi = strchr(d, ';');
        size_t segment = semi ? (size_t)(semi - d) : strlen(d);
        const char *tilde = memchr(d, '~', segment), *eq = memchr(d, '=', segment), *at = memchr(d, '@', segment);
        if (!tilde || !eq || !at || eq < tilde || at < eq) {
            g_fake_error = 1;
            return NULL;
        }
        size_t slen = (size_t)(tilde - d), klen = (size_t)(eq - tilde - 1);
        if (strlen(svc) == slen && !strncmp(svc, d, slen) && strlen(key) == klen && !strncmp(key, tilde + 1, klen)) {
            char from[16];
            size_t flen = (size_t)((d + segment) - (at + 1));
            if (flen >= sizeof from) flen = sizeof from - 1;
            memcpy(from, at + 1, flen);
            from[flen] = 0;
            static char value[512];
            size_t vlen = (size_t)(at - eq - 1);
            if (vlen >= sizeof value) {
                g_fake_error = 1;
                return NULL;
            }
            memcpy(value, eq + 1, vlen);
            value[vlen] = 0;
            return reads >= atoi(from) ? value : NULL;
        }
        d = semi ? semi + 1 : NULL;
    }
    return NULL;
}

static const char *find_value(const Fake *f, const char *key) {
    static char out[512];
    int found = 0;
    size_t klen = strlen(key);
    const char *p = f->raw;
    while (p && *p) {
        const char *comma = strchr(p, ',');
        const char *eq = strchr(p, '=');
        if (eq && (!comma || eq < comma) && (size_t)(eq - p) == klen && !strncmp(p, key, klen)) {
            size_t n = comma ? (size_t)(comma - eq - 1) : strlen(eq + 1);
            if (n >= sizeof out) n = sizeof out - 1;
            memcpy(out, eq + 1, n);
            out[n] = 0;
            found = 1; /* keep scanning: a later entry overrides */
        }
        p = comma ? comma + 1 : NULL;
    }
    return found ? out : NULL;
}

static CFTypeRef decode(const char *value) {
    if (!value) return NULL;
    if (!strncmp(value, "b:", 2)) return CFRetain(value[2] == '1' ? kCFBooleanTrue : kCFBooleanFalse);
    if (!strncmp(value, "n:", 2)) {
        int number = (int)strtol(value + 2, NULL, 10);
        return CFNumberCreate(kCFAllocatorDefault, kCFNumberIntType, &number);
    }
    if (!strncmp(value, "s:", 2)) value += 2;
    return CFStringCreateWithCString(kCFAllocatorDefault, value, kCFStringEncodingUTF8);
}

CFMutableDictionaryRef IOServiceMatching(const char *name) {
    CFMutableDictionaryRef dict = CFDictionaryCreateMutable(kCFAllocatorDefault, 1, &kCFTypeDictionaryKeyCallBacks,
                                                            &kCFTypeDictionaryValueCallBacks);
    if (!dict) return NULL;
    CFStringRef key = CFStringCreateWithCString(kCFAllocatorDefault, "IOProviderClass", kCFStringEncodingUTF8);
    CFStringRef value = CFStringCreateWithCString(kCFAllocatorDefault, name, kCFStringEncodingUTF8);
    if (key && value) CFDictionarySetValue(dict, key, value);
    if (key) CFRelease(key);
    if (value) CFRelease(value);
    return dict;
}

kern_return_t IOServiceGetMatchingServices(mach_port_t port, CFDictionaryRef matching, io_iterator_t *iterator) {
    (void)port;
    if (matching) CFRelease(matching); /* the real call consumes the dictionary */
    const char *names = getenv("REALMLX5_FAKE_SERVICES");
    const char *props = getenv("REALMLX5_FAKE_PROPS");
    memset(g_seen, 0, sizeof g_seen); /* drift counts are per enumeration */
    g_count = 0;
    if (names) {
        char copy[512];
        strncpy(copy, names, sizeof copy - 1);
        copy[sizeof copy - 1] = 0;
        for (char *name = strtok(copy, ","); name && g_count < MAX_FAKES; name = strtok(NULL, ",")) {
            strncpy(g[g_count].name, name, sizeof g[g_count].name - 1);
            g[g_count].raw[0] = 0;
            if (props) { /* name~pairs segments joined by ';' */
                const char *p = props;
                size_t nlen = strlen(name);
                while (p && *p) {
                    const char *semi = strchr(p, ';');
                    if (!strncmp(p, name, nlen) && p[nlen] == '~') {
                        const char *pairs = p + nlen + 1;
                        size_t plen = semi ? (size_t)(semi - pairs) : strlen(pairs);
                        if (plen >= sizeof g[g_count].raw) plen = sizeof g[g_count].raw - 1;
                        memcpy(g[g_count].raw, pairs, plen);
                        g[g_count].raw[plen] = 0;
                    }
                    p = semi ? semi + 1 : NULL;
                }
            }
            ++g_count;
        }
    }
    int slot = 0;
    while (slot < MAX_ITERS && g_iter_next[slot] != -1)
        ++slot;
    if (slot == MAX_ITERS) return KERN_FAILURE;
    g_iter_next[slot] = 0;
    *iterator = (io_iterator_t)(ITER_BASE + (unsigned)slot);
    return KERN_SUCCESS;
}

io_object_t IOIteratorNext(io_iterator_t iterator) {
    if (iterator < ITER_BASE) return 0;
    unsigned slot = iterator - ITER_BASE; /* unsigned: a huge handle cannot wrap in */
    if (slot >= MAX_ITERS || g_iter_next[(int)slot] == -1) return 0;
    if (g_iter_next[(int)slot] >= g_count) return 0;
    return (io_object_t)(unsigned)(++g_iter_next[(int)slot]); /* handles are 1..count */
}

kern_return_t IOObjectRelease(io_object_t object) {
    if (object >= ITER_BASE && object - ITER_BASE < MAX_ITERS) g_iter_next[object - ITER_BASE] = -1;
    return KERN_SUCCESS; /* fake services own nothing */
}

/* The machine's non-volatile variables, for `set --boot`: one entry, found by
 * its path, holding a few named values as the real one returns them (data). */
#define OPTIONS_ENTRY 0x7f000001u
static struct {
    char name[48], value[24];
} g_options[4];

static int option_slot(CFStringRef key, int make) {
    char name[48];
    if (!CFStringGetCString(key, name, sizeof name, kCFStringEncodingUTF8)) return -1;
    int spare = -1;
    for (int i = 0; i < 4; ++i) {
        if (!strcmp(g_options[i].name, name)) return i;
        if (!g_options[i].name[0] && spare < 0) spare = i;
    }
    if (!make || spare < 0) return -1;
    strcpy(g_options[spare].name, name);
    return spare;
}

io_registry_entry_t IORegistryEntryFromPath(mach_port_t port, const io_string_t path) {
    (void)port;
    return !strcmp(path, "IODeviceTree:/options") ? OPTIONS_ENTRY : 0;
}

kern_return_t IORegistryEntrySetCFProperty(io_registry_entry_t entry, CFStringRef name, CFTypeRef value) {
    if (entry != OPTIONS_ENTRY || CFGetTypeID(value) != CFStringGetTypeID()) return kIOReturnBadArgument;
    if (CFEqual(name, CFSTR("IONVRAM-FORCESYNCNOW-PROPERTY"))) return KERN_SUCCESS;
    if (CFEqual(name, CFSTR("IONVRAM-DELETE-PROPERTY"))) {
        const int slot = option_slot((CFStringRef)value, 0);
        if (slot < 0) return kIOReturnNotFound;
        g_options[slot].name[0] = 0;
        return KERN_SUCCESS;
    }
    const int slot = option_slot(name, 1);
    if (slot < 0) return kIOReturnNoSpace;
    return CFStringGetCString((CFStringRef)value, g_options[slot].value, sizeof g_options[slot].value,
                              kCFStringEncodingUTF8)
               ? KERN_SUCCESS
               : kIOReturnBadArgument;
}

CFTypeRef IORegistryEntryCreateCFProperty(io_service_t entry, CFStringRef key, CFAllocatorRef allocator,
                                          IOOptionBits options) {
    (void)allocator;
    (void)options;
    if (entry == OPTIONS_ENTRY) {
        const int slot = option_slot(key, 0);
        return slot < 0 ? NULL
                        : CFDataCreate(kCFAllocatorDefault, (const UInt8 *)g_options[slot].value,
                                       (CFIndex)strlen(g_options[slot].value));
    }
    Fake *f = fake_of(entry);
    char name[128];
    if (!f || !CFStringGetCString(key, name, sizeof name, kCFStringEncodingUTF8)) return NULL;
    const char *spec = getenv("REALMLX5_FAKE_DRIFT");
    if (spec && spec[0]) { /* read counters only exist for scripted drift */
        const char *drift = drift_for(f->name, name, bump_reads(entry, name));
        if (drift) return strcmp(drift, "void") == 0 ? NULL : decode(drift);
    }
    return decode(find_value(f, name));
}

kern_return_t IORegistryEntryCreateCFProperties(io_service_t entry, CFMutableDictionaryRef *properties,
                                                CFAllocatorRef allocator, IOOptionBits options) {
    (void)allocator;
    (void)options;
    const Fake *f = fake_of(entry);
    if (!f) return KERN_FAILURE;
    CFMutableDictionaryRef out = CFDictionaryCreateMutable(kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks,
                                                           &kCFTypeDictionaryValueCallBacks);
    const char *p = f->raw;
    while (p && *p) {
        const char *comma = strchr(p, ',');
        const char *eq = strchr(p, '=');
        if (eq && (!comma || eq < comma)) {
            CFStringRef key = CFStringCreateWithBytes(kCFAllocatorDefault, (const UInt8 *)p, (CFIndex)(eq - p),
                                                      kCFStringEncodingUTF8, false);
            char value[512];
            size_t n = comma ? (size_t)(comma - eq - 1) : strlen(eq + 1);
            if (n >= sizeof value) n = sizeof value - 1;
            memcpy(value, eq + 1, n);
            value[n] = 0;
            CFTypeRef decoded = decode(value);
            if (key && decoded) CFDictionarySetValue(out, key, decoded);
            if (key) CFRelease(key);
            if (decoded) CFRelease(decoded);
        }
        p = comma ? comma + 1 : NULL;
    }
    *properties = out;
    return KERN_SUCCESS;
}

kern_return_t IORegistryEntrySetCFProperties(io_service_t entry, CFTypeRef properties) {
    ++g_set_calls;
    g_set_dict_count = 0;
    g_set_key[0] = 0;
    g_set_kind[0] = 0;
    g_set_text[0] = 0;
    g_set_number = 0;
    if (CFGetTypeID(properties) == CFDictionaryGetTypeID()) {
        CFDictionaryRef dict = (CFDictionaryRef)properties;
        CFIndex count = CFDictionaryGetCount(dict);
        g_set_dict_count = (int)count;
        if (count > 8) {
            g_set_overflow = 1; /* reject before the fixed arrays; the real CLI never does this */
        } else if (count >= 1) {
            const void *keys[8], *values[8];
            CFDictionaryGetKeysAndValues(dict, keys, values);
            CFStringGetCString((CFStringRef)keys[0], g_set_key, sizeof g_set_key, kCFStringEncodingUTF8);
            const char *kind = "other";
            CFTypeRef value = values[0];
            if (CFGetTypeID(value) == CFStringGetTypeID()) {
                kind = "s";
                CFStringGetCString((CFStringRef)value, g_set_text, sizeof g_set_text, kCFStringEncodingUTF8);
            } else if (CFGetTypeID(value) == CFNumberGetTypeID()) {
                kind = "n";
                CFNumberGetValue((CFNumberRef)value, kCFNumberLongLongType, &g_set_number);
            } else if (value == kCFBooleanTrue || value == kCFBooleanFalse) {
                kind = "b";
                g_set_number = value == kCFBooleanTrue;
            }
            strncpy(g_set_kind, kind, sizeof g_set_kind - 1);
        }
    }
    unsigned long result =
        strtoul(getenv("REALMLX5_FAKE_SET_RESULT") ? getenv("REALMLX5_FAKE_SET_RESULT") : "0", NULL, 0);
    const char *apply = getenv("REALMLX5_FAKE_SET_APPLY");
    if (apply && apply[0]) { /* published whether accepted or refused, like the real driver */
        Fake *f = fake_of(entry);
        if (f) {
            size_t used = strlen(f->raw);
            if (used && used + 2 < sizeof f->raw) {
                f->raw[used++] = ',';
                f->raw[used] = 0;
            }
            strncat(f->raw + used, apply, sizeof f->raw - used - 1);
        }
    }
    return (kern_return_t)result;
}
