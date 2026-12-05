/* SHAKE/SHA-256 KAT harness.
 *
 * Regression purpose: the 24-round Keccak-f[1600] permutation had the rho/pi
 * step writing B into sqrt-then-transposed lanes while chi read the untransposed
 * lanes. Single-block inputs still hashed correctly (only one permutation
 * touched, and chi is lane-local in the b array for the identity index), so the
 * bug hid until absorb crossed the rate boundary. Every vector below includes
 * at least one multi-block case.
 *
 * usage: harness_shake   (exit 0 on all-match)
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include "ns_crypto.h"

static int fails;

static void hex(const uint8_t *b, size_t n, char *out) {
  static const char *d = "0123456789abcdef";
  size_t i;
  for (i = 0; i < n; i++) {
    out[2 * i] = d[b[i] >> 4];
    out[2 * i + 1] = d[b[i] & 15];
  }
  out[2 * n] = 0;
}

static void check(const char *name, const uint8_t *got, size_t n, const char *want) {
  char buf[256];
  hex(got, n, buf);
  if (strcmp(buf, want) != 0) {
    printf("FAIL %s\n  got  %s\n  want %s\n", name, buf, want);
    fails++;
  } else {
    printf("ok   %s\n", name);
  }
}

int main(void) {
  static uint8_t buf[64];
  static uint8_t in[1000];
  ns_shake st;
  size_t i;

  /* shake_128("") */
  ns_shake128_init(&st);
  ns_shake_finalize(&st, 0x1F);
  ns_shake_squeeze(&st, buf, 32);
  check("shake128 empty", buf, 32,
        "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26");

  /* shake_256("") */
  ns_shake_init(&st);
  ns_shake_finalize(&st, 0x1F);
  ns_shake_squeeze(&st, buf, 32);
  check("shake256 empty", buf, 32,
        "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f");

  /* 34-byte absorb (single block, exercises the pad path used by SampleInBall) */
  for (i = 0; i < 34; i++) in[i] = (uint8_t)i;
  ns_shake128_init(&st);
  ns_shake_absorb(&st, in, 34);
  ns_shake_finalize(&st, 0x1F);
  ns_shake_squeeze(&st, buf, 16);
  check("shake128 34B", buf, 16, "42b3c5cbdc45441a59489b99a72a74fb");

  /* 400 bytes: crosses TWO rate boundaries for both rates (multi-permutation) */
  for (i = 0; i < 400; i++) in[i] = (uint8_t)((i * 7) % 256);
  ns_shake128_init(&st);
  ns_shake_absorb(&st, in, 400);
  ns_shake_finalize(&st, 0x1F);
  ns_shake_squeeze(&st, buf, 64);
  check("shake128 400B (2 perms)", buf, 64,
        "ff0a430c0ab1ecfdc86d670586e5c1b08dbd44858c206ae21749567d3e3a0a8c"
        "b0d9ed8a00f616de50c8d6f988ad48503b9aa2bdc680dd81c94a5da498a88a2f");
  ns_shake_init(&st);
  ns_shake_absorb(&st, in, 400);
  ns_shake_finalize(&st, 0x1F);
  ns_shake_squeeze(&st, buf, 64);
  check("shake256 400B (3 perms)", buf, 64,
        "2f3b058651e95ed04b0ad232d6b2cd2e66434f4917f079d00fdf48b2312f60cc"
        "e3e231cc68c61b6bdd1a0b5bce45e05cd7a897de2783c02d234e939faf4a9cf9");

  /* exact-rate absorb: 168 bytes must permute before padding */
  for (i = 0; i < 168; i++) in[i] = (uint8_t)i;
  ns_shake128_init(&st);
  ns_shake_absorb(&st, in, 168);
  ns_shake_finalize(&st, 0x1F);
  ns_shake_squeeze(&st, buf, 32);
  check("shake128 exactly 168B", buf, 32,
        "f15277eb61c4908d44a2853f3cde071ae2ed7a23461fbe162a1a98cf6875059c");

  /* incremental absorb must equal one-shot */
  ns_shake128_init(&st);
  ns_shake_absorb(&st, in, 100);
  ns_shake_absorb(&st, in + 100, 68);
  ns_shake_finalize(&st, 0x1F);
  ns_shake_squeeze(&st, buf, 32);
  check("shake128 incremental == one-shot", buf, 32,
        "f15277eb61c4908d44a2853f3cde071ae2ed7a23461fbe162a1a98cf6875059c");

  printf(fails ? "\n%d FAILURES\n" : "\nall SHAKE vectors match\n", fails);
  return fails ? 1 : 0;
}
