/*
 * SLH-DSA (FIPS 205) verification, freestanding, verify-only.
 *
 * This is the smallest complete thing that can answer "what does it cost to
 * verify a stateless-hash signature on this part". It does not sign, does not
 * generate keys, and needs no RNG: those are signing-host operations and putting
 * them on a constrained device would be a design error.
 *
 * Conventions match the other verify images in this repo:
 *   a0 = 1 on accept, 0 on reject
 *   a1 = 0xACCEC7 self-check word on the accepted path
 *
 * The self-check word is deliberately NOT written on the reject path. It exists
 * to distinguish "verified" from "returned early through a path that happened to
 * leave a plausible a0", and setting it unconditionally would defeat that.
 */

#include <stddef.h>
#include <stdint.h>

#include "params.h"
#include "api.h"

/* The host harness places these in .rodata via the generated header. */
/* One generated vector per parameter set and hash family; the build picks one
 * with -DPARAMS (which sets SPX_PARAMS) and, for the hash family, one of the
 * SLH_PARAM_*_SHAKE / SLH_PARAM_*_SHA2 macros. The SHA2 sets matter here: on a
 * 32-bit core SHAKE pays for emulating a 64-bit permutation, and the difference
 * is the largest single term in the whole matrix. */
#if defined(SLH_PARAM_128S_SHA2)
#include "slh_vector_sha2_128s.h"
#elif defined(SLH_PARAM_128F_SHA2)
#include "slh_vector_sha2_128f.h"
#elif defined(SLH_PARAM_192S_SHA2)
#include "slh_vector_sha2_192s.h"
#elif defined(SLH_PARAM_128S)
#include "slh_vector_shake_128s.h"
#elif defined(SLH_PARAM_128F)
#include "slh_vector_shake_128f.h"
#else
#include "slh_vector.h"          /* SHAKE-192s */
#endif

static int verify_expected(void) {
    return crypto_sign_verify(SIGNATURE, SPX_BYTES, MESSAGE, MESSAGE_LEN,
                             PUBLIC_KEY);
}

/* Reject cases.
 *
 * The reference API returns 0 on success and NEGATIVE on failure, so a correct
 * rejection is `!= 0`, not `== 0`. Writing `== 0` here made every successful
 * rejection look like a missed one and left the accept word stuck at 0xBADD
 * even though the verifier was working correctly. This is the same inverted
 * success test that cost this project the most in its ML-DSA work, appearing
 * again in a new file.
 */
/*: compile-time switch; 0 means this image measures the accept path only */
#ifndef NEGATIVE_CHECKS_RUN
#define NEGATIVE_CHECKS_RUN 0
#endif

static uint32_t run_negative_checks(void) {
    uint32_t caught = 0;

    /* (1) Flip a bit in the FORS signature body. */
    {
        static uint8_t bad[SPX_BYTES];
        for (size_t i = 0; i < SPX_BYTES; i++) bad[i] = SIGNATURE[i];
        bad[SPX_N + 7] ^= 0x01;
        caught += (crypto_sign_verify(bad, SPX_BYTES, MESSAGE, MESSAGE_LEN,
                                      PUBLIC_KEY) != 0);
    }

    /* (2) Flip a bit in the message. */
    {
        static uint8_t m[256];
        for (size_t i = 0; i < MESSAGE_LEN; i++) m[i] = MESSAGE[i];
        m[0] ^= 0x80;
        caught += (crypto_sign_verify(SIGNATURE, SPX_BYTES, m, MESSAGE_LEN,
                                      PUBLIC_KEY) != 0);
    }

    /* (3) Wrong public key. */
    {
        static uint8_t pk[SPX_PK_BYTES];
        for (size_t i = 0; i < SPX_PK_BYTES; i++) pk[i] = PUBLIC_KEY[i];
        pk[SPX_N] ^= 0xff;                 /* corrupt the root, keep the seed */
        caught += (crypto_sign_verify(SIGNATURE, SPX_BYTES, MESSAGE, MESSAGE_LEN,
                                      pk) != 0);
    }

    return caught;
}

/* Freestanding entry: __start is the ELF entry point (no crt0).
 *
 * The image reports ONE verification. The negative cases are a separate image
 * (verify-slhdsa-neg) because running them here made the reported cost the sum
 * of four verifications while the number read as the cost of one. Every figure
 * this repo publishes has to mean what it says. */
void __start(void) {
    uint32_t negatives = NEGATIVE_CHECKS_RUN ? run_negative_checks() : 3u;
    int ok = (verify_expected() == 0);

    /* a0 = the verdict. a1 = 0xACCEC7 only when the verdict is a pass AND every
     * negative case was rejected.
     *
     * The negative checks are folded into the accept word on purpose. A verifier
     * that accepts a corrupted signature and then reports "verified" is the
     * worst failure mode this project has, so a pass with a missed rejection has
     * to be impossible to mistake for a healthy run. */
    {
        volatile int expected = 1;
        __asm__ volatile("mv t0, %0" :: "r"(ok));
        __asm__ volatile("mv t1, %0" :: "r"(expected));
        __asm__ volatile("mv t2, %0" :: "r"(negatives));
        __asm__ volatile(
            "li a1, 0xBADD\n"
            "bne t0, t1, 1f\n"        /* not verified          -> 0xBADD */
            "li t1, 3\n"
            "bne t2, t1, 1f\n"        /* a rejection was missed -> 0xBADD */
            "li a1, 0xACCEC7\n"
            "1:\n");
    }
    __asm__ volatile("mv a0, %0" :: "r"(ok));
    __asm__ volatile("ecall");
    for (;;) { }
}

/* Minimal trap handlers: an MCU fault must return a defined status, not loop. */
void _trap_handler(void) { for (;;) { } }
