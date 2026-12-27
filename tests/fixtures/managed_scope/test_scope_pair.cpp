/* Host evidence for a managed MTU change: which pairs of functions may be
 * treated as one host's card. Pure decision code, no hardware. */
#include "managed_scope_pair.hpp"
#include <stdio.h>

using namespace cx5_native::managed_scope;
static unsigned failures = 0;
static void check(bool ok, const char *what) {
    printf("%s %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok) ++failures;
}

static int owners[2];
/* One function whose firmware has no multi-host inventory register. */
static ScopeAcquisitionOutput plain(unsigned index) {
    ScopeAcquisitionOutput o{};
    o.owner = &owners[index];
    o.epoch.attachment_epoch = 100 + index;
    o.mcam.observed = true;
    return o;
}
static void inventory(ScopeAcquisitionOutput &o, uint8_t host, uint16_t mask) {
    o.mcam.mmhi = true;
    o.mmhi.advertised = o.mmhi.observed = true;
    o.mmhi.host_number = host;
    o.mmhi.host_en = mask;
}

int main() {
    ScopeAcquisitionOutput a = plain(0), b = plain(1);
    check(common_host(a, b), "no inventory register on either function: one host");

    a = plain(0);
    b = plain(1);
    a.mcam.observed = false;
    check(!common_host(a, b), "capability mask not read: refused");

    a = plain(0);
    b = plain(1);
    inventory(a, 0, 1);
    check(common_host(a, b), "inventory on one function names this host: accepted");
    inventory(b, 0, 1);
    check(common_host(a, b), "inventory on both functions agrees: accepted");

    a = plain(0);
    b = plain(1);
    inventory(a, 0, 0);
    check(!common_host(a, b), "inventory advertised but its host bitmap is empty: refused");
    a = plain(0);
    b = plain(1);
    inventory(b, 2, 0);
    check(!common_host(a, b), "empty bitmap on the second function: refused");

    a = plain(0);
    b = plain(1);
    a.mcam.mmhi = true;
    check(!common_host(a, b), "inventory advertised but never read: refused");

    a = plain(0);
    b = plain(1);
    a.mmhi.observed = true;
    a.mmhi.host_en = 1;
    check(!common_host(a, b), "inventory read without being advertised: refused");

    a = plain(0);
    b = plain(1);
    inventory(a, 0, 1);
    inventory(b, 1, 2);
    check(!common_host(a, b), "functions report different hosts: refused");

    a = plain(0);
    b = plain(1);
    a.mpir.observed = b.mpir.observed = true;
    a.mpir.host_id_supported = b.mpir.host_id_supported = true;
    a.mpir.host_index = 0;
    b.mpir.host_index = 1;
    check(!common_host(a, b), "PCIe records name different hosts: refused");
    b.mpir.host_index = 0;
    check(common_host(a, b), "PCIe records name the same host: accepted");

    a = plain(0);
    b = plain(1);
    b.owner = a.owner;
    check(!common_host(a, b), "one function presented twice: refused");
    a = plain(0);
    b = plain(1);
    b.epoch.attachment_epoch = a.epoch.attachment_epoch;
    check(!common_host(a, b), "same attachment presented twice: refused");

    a = plain(0);
    b = plain(1);
    a.mpein.observed = b.mpein.observed = true;
    a.mpein.num_of_vfs = 0;
    b.mpein.num_of_vfs = 4;
    check(!common_host(a, b), "functions disagree on virtual functions: refused");

    printf("%u failures\n", failures);
    return failures != 0;
}
