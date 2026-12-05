/* On-device self-test: the same primitive checks the host suite runs, but
 * compiled for RV32 and executed by the tracer.
 *
 * Why it exists: the host harness accepted signatures that the emulated image
 * rejected. Two independent algorithms disagreed, which points at the emulator
 * rather than the crypto. This image reports a pass/fail bitmask so the failing
 * primitive can be identified in a single emulated run.
 *
 * Result ABI: a0 = failure bitmask (0 = all passed), a1 = checks executed.
 */
#include "ns_crypto.h"

/* Note the ordering: nrun is incremented FIRST. A counter that is only bumped
 * on the take-the-branch path reads zero when everything passes, which makes a
 * green run look like "no checks ran" -- indistinguishable from a stubbed build. */
/* nrun is bumped FIRST: a counter incremented only on the take-the-branch path
 * reads zero when everything passes, which is indistinguishable from a build
 * where the checks were optimised away. */
#define CHECK(bit, cond) do { nrun++; if (!(cond)) fails |= (1u << (bit)); } while (0)

static int eq(const uint8_t *a, const uint8_t *b, unsigned int n) {
  unsigned int i; uint8_t d = 0;
  for (i = 0; i < n; i++) d |= (uint8_t)(a[i] ^ b[i]);
  return d == 0;
}

void __start(void) {
  static uint8_t out[64];
  static const uint8_t kat_sha_abc[32] = {
    0xba,0x78,0x16,0xbf,0x8f,0x01,0xcf,0xea,0x41,0x41,0x40,0xde,0x5d,0xae,0x22,0x23,
    0xb0,0x03,0x61,0xa3,0x96,0x17,0x7a,0x9c,0xb4,0x10,0xff,0x61,0xf2,0x00,0x15,0xad};
  static const uint8_t kat_shake128_empty[32] = {
    0x7f,0x9c,0x2b,0xa4,0xe8,0x8f,0x82,0x7d,0x61,0x60,0x45,0x50,0x76,0x05,0x85,0x3e,
    0xd7,0x3b,0x80,0x93,0xf6,0xef,0xbc,0x88,0xeb,0x1a,0x6e,0xac,0xfa,0x66,0xef,0x26};
  static const uint8_t kat_shake256_empty[32] = {
    0x46,0xb9,0xdd,0x2b,0x0b,0xa8,0x8d,0x13,0x23,0x3b,0x3f,0xeb,0x74,0x3e,0xeb,0x24,
    0x3f,0xcd,0x52,0xea,0x62,0xb8,0x1b,0x82,0xb5,0x0c,0x27,0x64,0x6e,0xd5,0x76,0x2f};
  /* SHAKE-128 of 400 bytes ((i*7)%256): crosses several rate blocks */
  static const uint8_t kat_shake128_400[32] = {
    0xff,0x0a,0x43,0x0c,0x0a,0xb1,0xec,0xfd,0xc8,0x6d,0x67,0x05,0x86,0xe5,0xc1,0xb0,
    0x8d,0xbd,0x44,0x85,0x8c,0x20,0x6a,0xe2,0x17,0x49,0x56,0x7d,0x3e,0x3a,0x0a,0x8c};
  ns_shake st;
  ns_sha256 sh;
  unsigned int fails = 0, nrun = 0, i;
  static uint8_t in[400];
  static volatile uint8_t seed_cell;   /* stays 0, but the compiler cannot prove it */
  uint8_t seed = seed_cell;            /* runtime zero */
  /* Every KAT input is derived from `seed`, which lives in memory. Without
   * this the compiler constant-folds the comparisons and the whole self-test
   * collapses into `a0 = 0`, i.e. a green result from zero executed checks --
   * observed, with nrun == 0. */
  (void)seed;

  /* 0: SHA-256("abc") — exercises the whole compression function */
  ns_sha256_init(&sh);
  in[0] = (uint8_t)('a' + seed); in[1] = (uint8_t)('b' + seed);
  in[2] = (uint8_t)('c' + seed);
  ns_sha256_update(&sh, in, 3);
  ns_sha256_final(&sh, out);
  CHECK(0, eq(out, kat_sha_abc, 32));

  /* 1,2: SHAKE of the empty message */
  ns_shake128_init(&st); ns_shake_finalize(&st, 0x1F);
  ns_shake_squeeze(&st, out, 32);
  CHECK(1, eq(out, kat_shake128_empty, 32));
  ns_shake_init(&st); ns_shake_finalize(&st, 0x1F);
  ns_shake_squeeze(&st, out, 32);
  CHECK(2, eq(out, kat_shake256_empty, 32));

  /* 3: multi-block SHAKE-128 (the case a single-permutation bug hides behind) */
  for (i = 0; i < 400; i++) in[i] = (uint8_t)(((i * 7u) + seed) % 256u);
  ns_shake128_init(&st); ns_shake_absorb(&st, in, 400); ns_shake_finalize(&st, 0x1F);
  ns_shake_squeeze(&st, out, 32);
  CHECK(3, eq(out, kat_shake128_400, 32));

  /* 4: incremental absorb equals one-shot (block-boundary handling) */
  ns_shake128_init(&st); ns_shake_absorb(&st, in, 168);
  ns_shake_finalize(&st, 0x1F); ns_shake_squeeze(&st, out, 32);
  {
    static uint8_t one[32];
    ns_shake128_init(&st); ns_shake_absorb(&st, in, 100);
    ns_shake_absorb(&st, in + 100, 68);
    ns_shake_finalize(&st, 0x1F); ns_shake_squeeze(&st, one, 32);
    CHECK(4, eq(out, one, 32));
  }

  /* 5: Barrett reduction agrees with the mathematical result on hard inputs */
  {
    CHECK(5, ns_test_mod_q(0) == 0 && ns_test_mod_q(NS_Q - 1) == NS_Q - 1 &&
             ns_test_mod_q(-1) == NS_Q - 1 && ns_test_mod_q(NS_Q) == 0);
  }

  /* 6: NTT round-trip is the identity (catches twiddle/sign/scale errors) */
  CHECK(6, ns_test_ntt_roundtrip());

  /* 7: decompose matches the FIPS 204 definition at the awkward points */
  CHECK(7, ns_test_decompose());

  __asm__ volatile("mv t0, %0" :: "r"(fails));
  __asm__ volatile("mv t1, %0" :: "r"(nrun));
  __asm__ volatile("mv a0, t0");
  __asm__ volatile("mv a1, t1");
  __asm__ volatile("ecall");
  for (;;) { }
}

void _trap_handler(void) { for (;;) { } }
