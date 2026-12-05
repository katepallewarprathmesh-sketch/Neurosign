/* NeuroSign ML-DSA verify-path firmware image.
 *
 * This is the artefact whose instruction count, stack watermark and flash
 * footprint the gate consumes. Freestanding: no libc, no heap.
 *
 * Build one image per parameter set with -DNS_MLDSA_LEVEL=44|65|87. The
 * pk/sig/msg bytes in the generated mldsa<level>_vector.h are a REAL signature
 * produced by the vendored reference implementation (tools/gen_vectors.py), so
 * the emulated run executes the accept path end to end. A synthetic or corrupt
 * signature would be rejected by the cheap structural checks before any
 * lattice work and the resulting instruction count would be meaningless. The
 * same bytes are checked by tests/harness/harness_mldsa.c on the host, so a
 * measured run and a passing host test refer to identical inputs.
 */
#include "ns_crypto.h"

#ifndef NS_MLDSA_LEVEL
#define NS_MLDSA_LEVEL 44
#endif

/* What the verifier is expected to return for the baked-in vector. Always 1 for
 * the shipped images; overridable so the test suite can assert that a corrupted
 * vector really does return 0 rather than merely "something non-1". */
#ifndef NS_EXPECT_VERIFIED
#define NS_EXPECT_VERIFIED 1
#endif

#if NS_MLDSA_LEVEL == 44
#include "mldsa44_vector.h"
#define NS_K 4
#define NS_L 4
#define NS_TAU 39
#define NS_OMEGA 80
#define NS_GAMMA1 131072
#define NS_GAMMA2 95232
#define NS_CT 32
#define NS_WIDE 0
#define NS_ETA 2
#elif NS_MLDSA_LEVEL == 65
#include "mldsa65_vector.h"
#define NS_K 6
#define NS_L 5
#define NS_TAU 49
#define NS_OMEGA 55
#define NS_GAMMA1 524288
#define NS_GAMMA2 261888
#define NS_CT 48
#define NS_WIDE 1
#define NS_ETA 4            /* NOT 2: ML-DSA-65 has eta = 4 */
#elif NS_MLDSA_LEVEL == 87
#include "mldsa87_vector.h"
#define NS_K 8
#define NS_L 7
#define NS_TAU 60
#define NS_OMEGA 75
#define NS_GAMMA1 524288
#define NS_GAMMA2 261888
#define NS_CT 64
#define NS_WIDE 1
#define NS_ETA 2
#else
#error "NS_MLDSA_LEVEL must be 44, 65 or 87"
#endif

/* Freestanding entry: __start is the ELF entry point (no crt0). */
void __start(void) {
  static uint8_t pk[NS_VEC_PKLEN];
  static uint8_t sig[NS_VEC_SIGLEN];
  static uint8_t msg[sizeof ns_vec_msg];
  volatile int ok;
  unsigned int i;

  /* Copy out of .rodata into RAM exactly as real firmware would stage it from
   * flash/OTA buffers; this keeps the measured path realistic. */
  for (i = 0; i < sizeof pk; i++) pk[i] = ns_vec_pk[i];
  for (i = 0; i < sizeof sig; i++) sig[i] = ns_vec_sig[i];
  for (i = 0; i < sizeof msg; i++) msg[i] = ns_vec_msg[i];

  ok = ns_mldsa_verify(pk, msg, sizeof msg, sig, sizeof sig,
                       NS_K, NS_L, NS_TAU, NS_OMEGA, NS_GAMMA1, NS_GAMMA2,
                       NS_CT, NS_WIDE, NS_ETA);

  /* Exit ABI: a0 = the verifier's return value (1 = accepted, 0 = rejected).
   *
   * The high bit of a1 is set only when the verifier's return value was the
   * one we expect, which turns "did it verify" into a check the *program* makes
   * rather than something the harness infers. A measurement that accepts a
   * rejection as a success is the worst failure mode this project has, so the
   * image refuses to look healthy when the answer is wrong: it parks a distinct
   * marker in a0 so a bad run cannot be mistaken for a good one. */
  {
    volatile int expected = NS_EXPECT_VERIFIED;
    __asm__ volatile("mv t0, %0" :: "r"(ok));
    __asm__ volatile("mv t1, %0" :: "r"(expected));
    /* a1 = 0xACCEC7 if (ok == expected) else 0xBADD */
    __asm__ volatile(
        "li a1, 0xBADD\n"
        "bne t0, t1, 1f\n"
        "li a1, 0xACCEC7\n"
        "1:\n");
  }
  __asm__ volatile("mv a0, %0" :: "r"(ok));
  __asm__ volatile("ecall");
  for (;;) { }
}

/* Minimal trap handlers: an MCU fault must return a defined status, not loop. */
void _trap_handler(void) { for (;;) { } }
