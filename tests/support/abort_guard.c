#include <stdlib.h>
#include <unistd.h>
#include <stdio.h>
/* Inserted into the offline tests so that a failed check ends the process
 * with a plain exit: no signal, no crash report, no dialog. abort() called
 * by the test itself is replaced, and so is __assert_rtn, which assert()
 * calls and which would otherwise reach abort() inside the C library, where
 * a replacement is not seen. */
extern void __assert_rtn(const char *, const char *, int, const char *);
static void quiet_abort(void) {
    fflush(stdout);
    fputs("ABORT (turned into exit 134)\n", stderr);
    _exit(134);
}
static void quiet_assert(const char *function, const char *file, int line, const char *expression) {
    fprintf(stderr, "Assertion failed: (%s), function %s, file %s, line %d.\n", expression, function ? function : "?",
            file, line);
    fflush(stdout);
    fflush(stderr);
    _exit(134);
}
__attribute__((used)) static struct {
    const void *n, *o;
} interpose_abort __attribute__((section("__DATA,__interpose"))) = {(const void *)quiet_abort, (const void *)abort};
__attribute__((used)) static struct {
    const void *n, *o;
} interpose_assert
    __attribute__((section("__DATA,__interpose"))) = {(const void *)quiet_assert, (const void *)__assert_rtn};
