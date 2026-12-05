/* Native host harness: exercises the SAME C verify code the tracer runs, so a
 * PASS here proves the RV32-measured code is a real verifier, not dead code.
 *
 * usage: harness_mldsa <pk> <sig> <msg> <k> <l> <tau> <omega> <gamma1> <gamma2>
 *                      <ct_bytes> <wide_z> <eta>
 *
 * eta is passed (2 or 4) and beta = tau*eta is derived inside the verifier.
 * Deriving it there is deliberate: eta is 4 for ML-DSA-65, and a caller that
 * computed beta = tau*2 would silently accept coefficients FIPS 204 rejects.
 */
#include <stdio.h>
#include <stdlib.h>
#include "ns_crypto.h"

static unsigned char *slurp(const char *path, size_t *len) {
  FILE *f = fopen(path, "rb");
  if (!f) { perror(path); exit(2); }
  fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
  unsigned char *b = malloc((size_t)n ? (size_t)n : 1);
  if (fread(b, 1, (size_t)n, f) != (size_t)n) { perror("read"); exit(2); }
  fclose(f); *len = (size_t)n; return b;
}

int main(int argc, char **argv) {
  size_t pklen, siglen, mlen;
  if (argc < 13) {
    fprintf(stderr,
            "usage: %s pk sig msg k l tau omega gamma1 gamma2 ct_bytes wide_z eta\n",
            argv[0]);
    return 2;
  }
  unsigned char *pk = slurp(argv[1], &pklen);
  unsigned char *sig = slurp(argv[2], &siglen);
  unsigned char *msg = slurp(argv[3], &mlen);

  int ok = ns_mldsa_verify(pk, msg, mlen, sig, siglen,
                           atoi(argv[4]), atoi(argv[5]), atoi(argv[6]),
                           atoi(argv[7]), (int32_t)atol(argv[8]),
                           (int32_t)atol(argv[9]), atoi(argv[10]),
                           atoi(argv[11]), (int32_t)atol(argv[12]));
  printf("%d\n", ok);
  return ok ? 0 : 1;
}
