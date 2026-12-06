/*
 * Stubs for the two signing-side entry points in the vendored reference code.
 *
 * We link only the verify path, but sign.c defines keypair/sign in the same
 * translation unit and they reference randombytes. Linking a stub that aborts
 * keeps the verifier self-contained without pulling an RNG into a device that
 * only ever checks signatures.
 *
 * If anything on the verify path ever reaches these, the run traps and the
 * measurement fails loudly rather than returning a plausible number.
 */

#include <stddef.h>
#include <stdint.h>

void randombytes(unsigned char *out, unsigned long long outlen) {
    (void) out;
    (void) outlen;
    /* Deliberate trap: reading or writing address 0 is a fault on this target. */
    *(volatile uint32_t *) 0 = 0xdeadbeefu;
}
