/* Offline behaviour tests for `realmlx5 set`'s startup profile surface.
 * tools/realmlx5_set.c is compiled with -Dmain=realmlx5_set_main and linked with
 * tests/fakes/fake_iokit_registry.c (no IOKit framework, no registry, no driver).
 * Contract under test (policy <--> CLI): exactly one key per request, the
 * profile value is performance|none only, and a successful set echoes
 * result=0x0, interface=..., RealMLX5EthernetProfile=..., RealMLX5EthernetStage=...
 * and RealMLX5EthernetRefusal=... from the post-write registry readback. A
 * refused set exits 1 and prints only result= plus, for the three codes the
 * CLI special-cases, the refusal the driver published in the registry.
 * Ownership contract (system Ethernet): a function whose published
 * RealMLX5EthernetMode is exactly "system" accepts only the three device-wide
 * knobs, and a KEY VALUE request to anything else is refused with no registry
 * write at all; reads (--queues, --rx-prep, status) bypass the gate; a shared
 * personality RealMLX5SystemEthernetMAC on two synthetic ports never promotes the
 * legacy port, and ambiguity between two managed ports fails closed. The
 * selected function's interface name is re-read after enumeration and must
 * match (explicit and implicit choice alike) or the CLI refuses before writing.
 * Build and run under -fsanitize=address,undefined, -Wall -Wextra -Werror. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>

int realmlx5_set_main(int argc, char **argv);

extern unsigned g_set_calls;
extern int g_set_dict_count, g_set_overflow, g_fake_error;
extern char g_set_key[64], g_set_kind[8], g_set_text[64];
extern long long g_set_number;

static char out[131072];
static int failures;

static void check(int ok, const char *what) {
    printf("%s %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok) {
        ++failures;
        if (getenv("TEST_DUMP")) fprintf(stderr, "---- captured ----\n%s\n", out);
    }
}

/* Capture the CLI's stdout and stderr into out via a private temporary file
 * (TMPDIR-respecting, removed on fclose) so nothing touches a fixed /tmp path. */
static int run_cli(int argc, char **argv) {
    FILE *cap = tmpfile();
    if (!cap) {
        perror("tmpfile");
        exit(2);
    }
    fflush(NULL);
    int fd = fileno(cap);
    if (fd < 0) {
        perror("fileno");
        exit(2);
    }
    int save_out = dup(1), save_err = dup(2);
    if (save_out < 0 || save_err < 0) {
        perror("dup");
        exit(2);
    }
    if (dup2(fd, 1) < 0 || dup2(fd, 2) < 0) {
        perror("dup2");
        exit(2);
    }
    int rc = realmlx5_set_main(argc, argv);
    fflush(stdout);
    fflush(stderr);
    if (dup2(save_out, 1) < 0 || dup2(save_err, 2) < 0) {
        perror("dup2 restore");
        exit(2);
    }
    close(save_out);
    close(save_err);
    rewind(cap);
    size_t got = fread(out, 1, sizeof out - 1, cap);
    out[got] = 0;
    fclose(cap);
    return rc;
}

static void script_full(const char *services, const char *props, const char *result, const char *apply,
                        const char *drift) {
    setenv("REALMLX5_FAKE_SERVICES", services, 1);
    setenv("REALMLX5_FAKE_PROPS", props, 1);
    if (result)
        setenv("REALMLX5_FAKE_SET_RESULT", result, 1);
    else
        unsetenv("REALMLX5_FAKE_SET_RESULT");
    if (apply)
        setenv("REALMLX5_FAKE_SET_APPLY", apply, 1);
    else
        unsetenv("REALMLX5_FAKE_SET_APPLY");
    if (drift)
        setenv("REALMLX5_FAKE_DRIFT", drift, 1);
    else
        unsetenv("REALMLX5_FAKE_DRIFT");
    g_set_calls = 0;
    g_set_dict_count = 0;
    g_set_overflow = 0; /* g_fake_error is sticky */
    g_set_key[0] = 0;
    g_set_kind[0] = 0;
    g_set_text[0] = 0;
    g_set_number = 0;
}

static void script(const char *props, const char *result, const char *apply) {
    script_full("mcrdma0,mcrdma1", props, result, apply, NULL);
}

static int has(const char *needle) {
    return strstr(out, needle) != NULL;
}

#define COLD0                                                                                                          \
    "mcrdma0~RealMLX5AddressInterface=s:mcrdma0,RealMLX5EthernetStage=s:off,"                                          \
    "RealMLX5EthernetRefusal=s:none,RealMLX5EthernetProfile=s:none,"                                                   \
    "RealMLX5EthernetProfileActive=s:none"
#define COLD1                                                                                                          \
    ";mcrdma1~RealMLX5AddressInterface=s:mcrdma1,"                                                                     \
    "RealMLX5EthernetStage=s:off,RealMLX5EthernetRefusal=s:none,RealMLX5EthernetProfile=s:none,"                       \
    "RealMLX5EthernetProfileActive=s:none"
#define COLD COLD0 COLD1
#define SELECTED                                                                                                       \
    ",RealMLX5EthernetProfile=s:performance,RealMLX5EthRssQueues=n:8,"                                                 \
    "RealMLX5EthTssQueues=n:8,RealMLX5EthRxWorkers=n:8,RealMLX5EthRxPrepareMode=n:2,"                                  \
    "RealMLX5EthIPv6=b:1,RealMLX5EthRss=b:1,RealMLX5EthTss=b:1,RealMLX5EthLro=b:1,"                                    \
    "RealMLX5EthLroSoftware=b:1,RealMLX5EthLroGeneral=b:1,RealMLX5EthLroKpi=b:1,"                                      \
    "RealMLX5EthLroRawKpi=b:1,RealMLX5EthLroRawGuard=b:1"

/* Shared system-Ethernet identity: the personality property is visible on
 * both synthetic ports, but only the managed function publishes mode=system. */
#define SHARED "02:aa:bb:00:01:02"
#define EN5_MANAGED                                                                                                    \
    "en5~RealMLX5AddressInterface=s:en5,RealMLX5EthernetMode=s:system,"                                                \
    "RealMLX5SystemEthernetMAC=s:" SHARED ",RealMLX5EthernetStage=s:off,RealMLX5EthernetRefusal=s:none"
#define EN6_MANAGED                                                                                                    \
    "en6~RealMLX5AddressInterface=s:en6,RealMLX5EthernetMode=s:system,"                                                \
    "RealMLX5SystemEthernetMAC=s:" SHARED ",RealMLX5EthernetStage=s:off,RealMLX5EthernetRefusal=s:none"
#define MC0_SHARED                                                                                                     \
    ";mcrdma0~RealMLX5AddressInterface=s:mcrdma0,"                                                                     \
    "RealMLX5SystemEthernetMAC=s:" SHARED ",RealMLX5EthernetStage=s:off,RealMLX5EthernetRefusal=s:none"
/* One complete IP layout sample (generation even, 1x1 queues, 1 worker) plus
 * every field --queues and --rx-prep demand, so a managed-port bypass reads a
 * real sample instead of failing for missing data. */
#define EN5_IP                                                                                                         \
    EN5_MANAGED ",RealMLX5EthernetStage=s:ip,RealMLX5EthIP=b:1,RealMLX5EthRxFault=b:0,"                                \
                "RealMLX5EthLroRawFault=b:0,RealMLX5EthRxGen=n:8,RealMLX5EthRssQueuesActive=n:1,"                      \
                "RealMLX5EthTssQueuesActive=n:1,RealMLX5EthRxWorkersActive=n:1,RealMLX5EthRqtEntries=n:16,"            \
                "RealMLX5EthRxPollOverlaps=n:0,RealMLX5EthRxPrepareMode=n:0,RealMLX5EthRxPrepareModeActive=n:0,"       \
                "RealMLX5EthRxQ0RQN=n:0,RealMLX5EthRxQ0Slots=n:64,RealMLX5EthRxQ0Credits=n:64,"                        \
                "RealMLX5EthRxQ0Completions=n:0,RealMLX5EthRxQ0Bytes=n:0,RealMLX5EthRxQ0LroAggregates=n:0,"            \
                "RealMLX5EthRxQ0Drops=n:0,RealMLX5EthRxQ0Errors=n:0,RealMLX5EthTxQ0SQN=n:1,RealMLX5EthTxQ0Sent=n:0,"   \
                "RealMLX5EthTxQ0Completed=n:0,RealMLX5EthTxQ0Packets=n:0,RealMLX5EthTxQ0Bytes=n:0,"                    \
                "RealMLX5EthTxQ0OffloadPosted=n:0,RealMLX5EthTxQ0LsoPosted=n:0,RealMLX5EthTxQ0Errors=n:0,"             \
                "RealMLX5EthRxWorker0Tid=n:0,RealMLX5EthRxWorker0Cqes=n:0,RealMLX5EthRxWorker0HelperCqes=n:0,"         \
                "RealMLX5EthRxWorker0TakeoverCqes=n:0,RealMLX5EthRxDelivered=n:0,"                                     \
                "RealMLX5EthRxPrepParentDispatchNs=n:0,RealMLX5EthRxPrepParentPollNs=n:0,RealMLX5EthRxPrepJoinNs=n:0," \
                "RealMLX5EthRxPrepParentCopyNs=n:0,RealMLX5EthRxPrepParentCopyUnits=n:0,"                              \
                "RealMLX5EthRxPrepParentCopyBytes=n:0,RealMLX5EthRxPrepCopyFailures=n:0,"                              \
                "RealMLX5EthRxPrepHelperCopyNs=n:0,RealMLX5EthRxPrepHelperCopyUnits=n:0,"                              \
                "RealMLX5EthRxPrepHelperCopyBytes=n:0,RealMLX5EthRxPrepHelperCopyFailures=n:0,"                        \
                "RealMLX5EthRxPrepTakeoverCopyNs=n:0,RealMLX5EthRxPrepTakeoverCopyUnits=n:0,"                          \
                "RealMLX5EthRxPrepTakeoverCopyBytes=n:0,RealMLX5EthRxPrepTakeoverCopyFailures=n:0,"                    \
                "RealMLX5EthRxPrepCacheDiscards=n:0,RealMLX5EthRxPrepDeliveryNs=n:0,"                                  \
                "RealMLX5EthRxPrepPreparedUnits=n:0,RealMLX5EthRxPrepPreparedBytes=n:0,RealMLX5EthRxPrepFailures=n:0," \
                "RealMLX5EthRxPrepSubmitNs=n:0,RealMLX5EthRxPrepSubmitLists=n:0,RealMLX5EthRxPrepSubmitUnits=n:0,"     \
                "RealMLX5EthRxPrepSubmitFailures=n:0"

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);

    char *ok[] = {"realmlx5-set", "--interface", "mcrdma0", "RealMLX5EthernetProfile", "performance"};
    script(COLD, NULL, "RealMLX5EthernetProfile=s:performance" SELECTED);
    check(run_cli(5, ok) == 0, "profile performance exits 0");
    check(g_set_calls == 1 && g_set_dict_count == 1, "profile write is a one-key dictionary");
    check(!strcmp(g_set_key, "RealMLX5EthernetProfile") && !strcmp(g_set_kind, "s") &&
              !strcmp(g_set_text, "performance"),
          "dictionary carries performance as a string");
    check(has("REALMLX5_SET result=0x0") && has("REALMLX5_SET interface=mcrdma0"), "success echo shape");
    check(has("REALMLX5_SET RealMLX5EthernetProfile=performance") && has("REALMLX5_SET RealMLX5EthernetStage=off") &&
              has("REALMLX5_SET RealMLX5EthernetRefusal=none") &&
              has("REALMLX5_SET RealMLX5EthernetProfileActive=none"),
          "fresh readback shows selectors requested, still inactive");

    char *bogus[] = {"realmlx5-set", "--interface", "mcrdma0", "RealMLX5EthernetProfile", "turbo"};
    script(COLD, NULL, NULL);
    check(run_cli(5, bogus) == 2 && g_set_calls == 0, "profile value outside performance|none rejected");
    check(has("Profile must be performance or none"), "rejection is explained");

    /* none on the port whose request is pending: mcrdma0 carries a published
     * performance request with its selectors, mcrdma1 stays untouched cold. */
    char *none[] = {"realmlx5-set", "--interface", "mcrdma0", "RealMLX5EthernetProfile", "none"};
    script(COLD0 ",RealMLX5EthernetProfile=s:performance" SELECTED COLD1, NULL,
           "RealMLX5EthernetProfile=s:none,RealMLX5EthRssQueues=n:2,RealMLX5EthTssQueues=n:2,"
           "RealMLX5EthRxWorkers=n:1,RealMLX5EthRxPrepareMode=n:0,RealMLX5EthIPv6=b:0,RealMLX5EthRss=b:0,"
           "RealMLX5EthTss=b:0,RealMLX5EthLro=b:0,RealMLX5EthLroSoftware=b:0,RealMLX5EthLroGeneral=b:0,"
           "RealMLX5EthLroKpi=b:0,RealMLX5EthLroRawKpi=b:0,RealMLX5EthLroRawGuard=b:0");
    check(run_cli(5, none) == 0 && g_set_calls == 1 && g_set_dict_count == 1 && !strcmp(g_set_text, "none"),
          "explicit none accepted as its own request");
    check(has("REALMLX5_SET interface=mcrdma0") && has("REALMLX5_SET RealMLX5EthernetProfile=none") &&
              !has("RealMLX5EthernetProfile=performance"),
          "pending request cleared on mcrdma0, mcrdma1 untouched");

    char *mixed[] = {"realmlx5-set", "--interface",          "mcrdma0", "RealMLX5EthernetProfile",
                     "performance",  "RealMLX5EthernetStage"};
    script(COLD, NULL, NULL);
    check(run_cli(6, mixed) == 2 && g_set_calls == 0, "two keys in one request never reach the driver");

    /* A real refusal: the driver publishes profile-requires-clean-off and
     * returns kIOReturnBadArgument (0xe00002c2), a code the CLI special-cases. */
    char *refused[] = {"realmlx5-set", "--interface", "mcrdma0", "RealMLX5EthernetProfile", "performance"};
    script(COLD0 ",RealMLX5EthernetStage=s:probe" COLD1, "0xe00002c2",
           "RealMLX5EthernetRefusal=s:profile-requires-clean-off");
    check(run_cli(5, refused) == 1, "refused profile write exits non-zero");
    check(has("REALMLX5_SET result=0xe00002c2") &&
              has("REALMLX5_SET RealMLX5EthernetRefusal=profile-requires-clean-off"),
          "failure echoes the kernel result and the published non-none refusal");
    check(!has("REALMLX5_SET interface="), "failed write prints no success readback block");

    char *denied[] = {"realmlx5-set", "--interface", "mcrdma0", "RealMLX5EthernetProfile", "performance"};
    script(COLD, "0xe00002c1", NULL); /* kIOReturnNotPrivileged: outside the three echoed codes */
    check(run_cli(5, denied) == 1 && has("REALMLX5_SET result=0xe00002c1") &&
              !has("REALMLX5_SET RealMLX5EthernetRefusal"),
          "a refused code outside the three special-cases prints result only");

    char *ambiguous[] = {"realmlx5-set", "RealMLX5EthernetProfile", "performance"};
    script(COLD, NULL, NULL);
    check(run_cli(3, ambiguous) == 1 && g_set_calls == 0 && has("More than one native function"),
          "two functions without --interface fail closed");
    char *unknown[] = {"realmlx5-set", "--interface", "mcrdma9", "RealMLX5EthernetProfile", "performance"};
    script(COLD, NULL, NULL);
    check(run_cli(5, unknown) == 1 && g_set_calls == 0 && has("No native function named mcrdma9"),
          "unknown interface names fail closed");

    char *status[] = {"realmlx5-set", "--interface", "mcrdma0"};
    script(COLD0 ",RealMLX5EthernetProfile=s:performance" COLD1, NULL, NULL);
    check(run_cli(3, status) == 0 && has("REALMLX5_SET RealMLX5EthernetProfile=performance") &&
              has("REALMLX5_SET RealMLX5EthernetProfileActive=none"),
          "status prints both profile keys so the policy sees request vs actual");

    char *probe[] = {"realmlx5-set", "--interface", "mcrdma0", "RealMLX5EthernetStage", "probe"};
    script(COLD0 ",RealMLX5EthernetProfile=s:performance" COLD1, NULL,
           "RealMLX5EthernetStage=s:probe,RealMLX5EthNicFlowTable=n:1,RealMLX5EthLogMaxRQ=n:6,"
           "RealMLX5EthLogMaxSQ=n:6,RealMLX5EthLogMaxRQTSize=n:5");
    check(run_cli(5, probe) == 0 && g_set_calls == 1 && !strcmp(g_set_key, "RealMLX5EthernetStage") &&
              !strcmp(g_set_text, "probe"),
          "probe stage write is its own single-key request");
    check(has("REALMLX5_SET RealMLX5EthernetStage=probe") && has("REALMLX5_SET RealMLX5EthernetProfile=performance") &&
              has("REALMLX5_SET RealMLX5EthNicFlowTable=1"),
          "probe readback keeps the selector request visible");

    char *bad_stage[] = {"realmlx5-set", "--interface", "mcrdma0", "RealMLX5EthernetStage", "warp"};
    script(COLD, NULL, NULL);
    check(run_cli(5, bad_stage) == 2 && g_set_calls == 0 && has("Bad stage"), "bad stage rejected");

    char *ip[] = {"realmlx5-set", "--interface", "mcrdma0", "RealMLX5EthernetStage", "ip"};
    script(COLD0 ",RealMLX5EthernetStage=s:probe,RealMLX5EthernetProfile=s:performance" COLD1, NULL,
           "RealMLX5EthernetStage=s:ip");
    check(run_cli(5, ip) == 0 && has("REALMLX5_SET RealMLX5EthernetStage=ip"), "ip stage write echoes ip");

    /* ---- ownership v3 (client side): only RealMLX5EthernetMode "system" gates ---- */
    const char *svc_managed_legacy = "en5,mcrdma0";
    const char *managed_legacy = EN5_MANAGED MC0_SHARED;

    char *mrrs[] = {"realmlx5-set", "--interface", "en5", "RealMLX5MaxReadRequestBytes", "512"};
    script_full(svc_managed_legacy, managed_legacy, NULL, NULL, NULL);
    check(run_cli(5, mrrs) == 0 && g_set_calls == 1 && g_set_dict_count == 1 &&
              !strcmp(g_set_key, "RealMLX5MaxReadRequestBytes") && !strcmp(g_set_kind, "n") && g_set_number == 512 &&
              has("REALMLX5_SET result=0x0") && has("REALMLX5_SET interface=en5"),
          "managed port takes MRRS as a full-width number");

    char *relaxed[] = {"realmlx5-set", "--interface", "en5", "RealMLX5RelaxedOrdering", "1"};
    script_full(svc_managed_legacy, managed_legacy, NULL, NULL, NULL);
    check(run_cli(5, relaxed) == 0 && g_set_calls == 1 && !strcmp(g_set_key, "RealMLX5RelaxedOrdering") &&
              !strcmp(g_set_kind, "b") && g_set_number == 1,
          "relaxed ordering reaches the managed setter as a real OSBoolean");

    char *ackoff[] = {"realmlx5-set", "--interface", "en5", "RealMLX5AckRequestEveryPacket", "0"};
    script_full(svc_managed_legacy, managed_legacy, NULL, NULL, NULL);
    check(run_cli(5, ackoff) == 0 && g_set_calls == 1 && !strcmp(g_set_key, "RealMLX5AckRequestEveryPacket") &&
              !strcmp(g_set_kind, "b") && g_set_number == 0,
          "ack request false is also a real OSBoolean");

    char *partial[] = {"realmlx5-set", "--interface", "en5", "RealMLX5MaxReadRequestBytes", "192"};
    script_full(svc_managed_legacy, managed_legacy, NULL, NULL, NULL);
    check(run_cli(5, partial) == 2 && g_set_calls == 0 && has("Bad value"),
          "a non-width MRRS never reaches the managed setter");

    char *prof_managed[] = {"realmlx5-set", "--interface", "en5", "RealMLX5EthernetProfile", "performance"};
    script_full(svc_managed_legacy, managed_legacy, NULL, NULL, NULL);
    check(run_cli(5, prof_managed) == 2 && g_set_calls == 0 && has("Managed enN: only RealMLX5MaxReadRequestBytes"),
          "profile group selector on the managed port is refused without a registry write");

    char *stage_managed[] = {"realmlx5-set", "--interface", "en5", "RealMLX5EthernetStage", "ip"};
    script_full(svc_managed_legacy, managed_legacy, NULL, NULL, NULL);
    check(run_cli(5, stage_managed) == 2 && g_set_calls == 0 && !has("Bad stage") && has("Managed enN"),
          "stage walk on the managed port is refused by the gate, not syntax");

    char *queues_managed[] = {"realmlx5-set", "--interface", "en5", "RealMLX5EthRssQueues", "8"};
    script_full(svc_managed_legacy, managed_legacy, NULL, NULL, NULL);
    check(run_cli(5, queues_managed) == 2 && g_set_calls == 0 && has("Managed enN"),
          "queue sizing on the managed port is refused without a registry write");

    char *legacy_knob_managed[] = {"realmlx5-set", "--interface", "en5", "RealMLX5EthRun", "1"};
    script_full(svc_managed_legacy, managed_legacy, NULL, NULL, NULL);
    check(run_cli(5, legacy_knob_managed) == 2 && g_set_calls == 0 && has("Managed enN"),
          "even an ordinary legacy key is refused on the managed port");

    /* The shared RealMLX5SystemEthernetMAC alone must not gate the legacy port:
     * mode, not the personality property, decides. Both runs see the same
     * enumeration, so the contrast is exactly the RealMLX5EthernetMode line. */
    char *prof_legacy[] = {"realmlx5-set", "--interface", "mcrdma0", "RealMLX5EthernetProfile", "performance"};
    script_full(svc_managed_legacy, managed_legacy, NULL, "RealMLX5EthernetProfile=s:performance", NULL);
    check(run_cli(5, prof_legacy) == 0 && g_set_calls == 1 && !strcmp(g_set_key, "RealMLX5EthernetProfile") &&
              !strcmp(g_set_text, "performance") && has("REALMLX5_SET interface=mcrdma0"),
          "the legacy port sharing the system MAC still takes the profile");

    char *stage_legacy[] = {"realmlx5-set", "--interface", "mcrdma0", "RealMLX5EthernetStage", "probe"};
    script_full(svc_managed_legacy, managed_legacy, NULL, "RealMLX5EthernetStage=s:probe", NULL);
    check(run_cli(5, stage_legacy) == 0 && g_set_calls == 1 && !strcmp(g_set_text, "probe"),
          "the unused legacy port stays stage-walkable beside a managed one");

    char *implicit[] = {"realmlx5-set", "RealMLX5MaxReadRequestBytes", "1024"};
    script_full("en5", EN5_MANAGED, NULL, NULL, NULL);
    check(run_cli(3, implicit) == 0 && g_set_calls == 1 && g_set_number == 1024 && has("REALMLX5_SET interface=en5"),
          "a lone managed port is selected implicitly and takes a device-wide knob");

    char *knob[] = {"realmlx5-set", "RealMLX5MaxReadRequestBytes", "512"};
    script_full("en5,en6", EN5_MANAGED ";" EN6_MANAGED, NULL, NULL, NULL);
    check(run_cli(3, knob) == 1 && g_set_calls == 0 && has("More than one native function"),
          "two managed ports without --interface stay ambiguous even for allowed knobs");
    char *pick[] = {"realmlx5-set", "--interface", "en6", "RealMLX5MaxReadRequestBytes", "512"};
    script_full("en5,en6", EN5_MANAGED ";" EN6_MANAGED, NULL, NULL, NULL);
    check(run_cli(5, pick) == 0 && g_set_calls == 1 && has("REALMLX5_SET interface=en6"),
          "explicit --interface resolves the managed pair to exactly one function");

    /* Reads bypass the write gate on the managed port itself. */
    char *status_managed[] = {"realmlx5-set", "--interface", "en5"};
    script_full("en5", EN5_IP, NULL, NULL, NULL);
    check(run_cli(3, status_managed) == 0 && g_set_calls == 0 && has("REALMLX5_SET interface=en5") &&
              !has("Managed enN"),
          "plain status read works on the managed port");

    char *queues_read[] = {"realmlx5-set", "--interface", "en5", "--queues"};
    script_full("en5", EN5_IP, NULL, NULL, NULL);
    check(run_cli(4, queues_read) == 0 && g_set_calls == 0 && has("en5 generation=8 RQs=1 SQs=1 workers=1") &&
              !has("Managed enN"),
          "--queues bypasses the write gate and reads a managed-port sample");

    char *prep_read[] = {"realmlx5-set", "--interface", "en5", "--rx-prep"};
    script_full("en5", EN5_IP, NULL, NULL, NULL);
    check(run_cli(4, prep_read) == 0 && g_set_calls == 0 && has("REALMLX5_SET RealMLX5EthRxGen=8") &&
              has("REALMLX5_SET RealMLX5EthRxPrepareMode=0"),
          "--rx-prep reads a managed-port sample");

    char *prep_short[] = {"realmlx5-set", "--interface", "en5", "--rx-prep"};
    script_full("en5", EN5_MANAGED, NULL, NULL, NULL);
    check(run_cli(4, prep_short) == 1 && g_set_calls == 0 && has("No complete RX preparation sample") &&
              !has("Managed enN"),
          "an incomplete managed sample fails as missing data, not as a gate refusal");

    /* Identity drift between enumeration and the pre-write re-read. @2 is the
     * re-read: enumeration consumed read 1, selection consumes read 2. */
    char *drift_explicit[] = {"realmlx5-set", "--interface", "en5", "RealMLX5MaxReadRequestBytes", "512"};
    script_full(svc_managed_legacy, managed_legacy, NULL, NULL, "en5~RealMLX5AddressInterface=s:en9@2");
    check(run_cli(5, drift_explicit) == 1 && g_set_calls == 0 && has("name changed or is unavailable"),
          "explicit choice: identity drift at the pre-write re-read stops the CLI");

    char *drift_implicit[] = {"realmlx5-set", "RealMLX5MaxReadRequestBytes", "512"};
    script_full("en5", EN5_MANAGED, NULL, NULL, "en5~RealMLX5AddressInterface=s:en9@2");
    check(run_cli(3, drift_implicit) == 1 && g_set_calls == 0 && has("name changed or is unavailable"),
          "implicit choice: the same drift stops the CLI before any write");

    char *drift_gone[] = {"realmlx5-set", "--interface", "en5", "RealMLX5MaxReadRequestBytes", "512"};
    script_full(svc_managed_legacy, managed_legacy, NULL, NULL, "en5~RealMLX5AddressInterface=void@2");
    check(run_cli(5, drift_gone) == 1 && g_set_calls == 0 && has("name changed or is unavailable"),
          "a name that disappears between enumeration and re-read is not selected");

    char *drift_late[] = {"realmlx5-set", "--interface", "en5", "RealMLX5MaxReadRequestBytes", "512"};
    script_full(svc_managed_legacy, managed_legacy, NULL, NULL, "en5~RealMLX5AddressInterface=s:en9@3");
    check(run_cli(5, drift_late) == 0 && g_set_calls == 1 && has("REALMLX5_SET interface=en9"),
          "drift only after the pre-write re-read proves the boundary is exactly that re-read");

    /* The oversized-dictionary guard: drive the fake directly, because a
     * nine-key write could only come from a caller other than this CLI. */
    script(COLD, NULL, NULL);
    io_iterator_t it = 0;
    check(IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceMatching("RealMLX5CX5Native"), &it) == KERN_SUCCESS,
          "matching dictionary is a real dictionary");
    io_service_t service = IOIteratorNext(it);
    CFStringRef keys[9];
    CFTypeRef values[9];
    char kn[9][16];
    for (int i = 0; i < 9; ++i) {
        snprintf(kn[i], sizeof kn[i], "Key%d", i);
        keys[i] = CFStringCreateWithCString(kCFAllocatorDefault, kn[i], kCFStringEncodingUTF8);
        values[i] = CFStringCreateWithCString(kCFAllocatorDefault, "v", kCFStringEncodingUTF8);
    }
    CFDictionaryRef big = CFDictionaryCreate(kCFAllocatorDefault, (const void **)keys, (const void **)values, 9,
                                             &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    g_set_overflow = 0;
    IORegistryEntrySetCFProperties(service, big);
    check(g_set_overflow == 1 && g_set_dict_count == 9 && g_set_key[0] == 0,
          "over-capacity dictionary is rejected before key extraction");
    for (int i = 0; i < 9; ++i) {
        CFRelease(keys[i]);
        CFRelease(values[i]);
    }
    CFRelease(big);
    IOObjectRelease(service);
    IOObjectRelease(it);

    /* set --boot: start settings kept in the non-volatile variables. */
    {
        char *show[] = {"realmlx5-set", "--boot"};
        char *set[] = {"realmlx5-set", "--boot", "RealMLX5SriovVfs", "2"};
        char *much[] = {"realmlx5-set", "--boot", "RealMLX5SriovVfs", "7"};
        char *word[] = {"realmlx5-set", "--boot", "RealMLX5SriovVfVectors", "3x"};
        char *other[] = {"realmlx5-set", "--boot", "RealMLX5EthChannels", "2"};
        char *one[] = {"realmlx5-set", "--boot", "RealMLX5SriovVfs"};
        char *clear[] = {"realmlx5-set", "--boot", "RealMLX5SriovVfs", "default"};
        check(run_cli(2, show) == 0 && strstr(out, "RealMLX5SriovVfs: not set") &&
                  strstr(out, "RealMLX5SriovPfVectors: not set"),
              "boot settings start unset");
        check(run_cli(4, much) == 2 && run_cli(4, word) == 2 && run_cli(4, other) == 2,
              "boot settings refuse a value out of range, not a number, or another key");
        check(run_cli(2, show) == 0 && strstr(out, "RealMLX5SriovVfs: not set"), "a refused value is not kept");
        check(run_cli(4, set) == 0 && strstr(out, "RealMLX5SriovVfs: 2 from the next restart"), "boot setting kept");
        check(run_cli(3, one) == 0 && strstr(out, "RealMLX5SriovVfs: 2") && !strstr(out, "VfVectors"),
              "one boot setting shown");
        check(run_cli(4, clear) == 0 && run_cli(4, clear) == 0 && run_cli(3, one) == 0 && strstr(out, "not set"),
              "boot setting cleared, twice without complaint");
        /* The one that is text: the arguments of `realmlx5 sriov create`. */
        char *make[] = {"realmlx5-set", "--boot", "RealMLX5SriovAtStart", "6", "guest"};
        char *quoted[] = {"realmlx5-set", "--boot", "RealMLX5SriovAtStart", "4 host guest"};
        char *many[] = {"realmlx5-set", "--boot", "RealMLX5SriovAtStart", "7", "kext"};
        char *what[] = {"realmlx5-set", "--boot", "RealMLX5SriovAtStart", "2", "vm"};
        char *shown[] = {"realmlx5-set", "--boot", "RealMLX5SriovAtStart"};
        char *gone[] = {"realmlx5-set", "--boot", "RealMLX5SriovAtStart", "default"};
        char *long_number[] = {"realmlx5-set", "--boot", "RealMLX5SriovVfs", "2", "3"};
        check(run_cli(5, many) == 2 && run_cli(5, what) == 2 && run_cli(5, long_number) == 2,
              "virtual functions at start: a count or an owner that is none is refused");
        check(run_cli(3, shown) == 0 && strstr(out, "RealMLX5SriovAtStart: not set"), "and nothing is kept of it");
        check(run_cli(5, make) == 0 && strstr(out, "RealMLX5SriovAtStart: 6 guest from the next restart"),
              "virtual functions at start kept from separate words");
        check(run_cli(4, quoted) == 0 && run_cli(3, shown) == 0 && strstr(out, "RealMLX5SriovAtStart: 4 host guest"),
              "and from one quoted argument");
        check(run_cli(4, gone) == 0 && run_cli(3, shown) == 0 && strstr(out, "not set"),
              "virtual functions at start cleared");
    }

    check(!g_fake_error, "fake registry saw no handle misuse");
    printf(failures == 0 ? "ALL PASS\n" : "%d FAILURES\n", failures);
    return failures == 0 ? 0 : 1;
}
