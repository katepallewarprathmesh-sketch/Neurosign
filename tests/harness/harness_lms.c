/* LMS (RFC 8554) known-answer harness.
 *
 * usage: harness_lms <pk.hex> <sig.hex> <msg.hex> <h> [kc_hex root_hex]
 *
 *   h = tree height, which also fixes the signature length:
 *       4 + 4 + 32*35 + 4 + 32*h.
 *
 *   The optional kc/root arguments assert the *published intermediates* from
 *   RFC 8554 Appendix F rather than a bare accept. That form is required for
 *   the Appendix F test cases: those signatures are LMS level 0 of an HSS L=2
 *   key, so the tree walk terminates at the level-1 key, which is deliberately
 *   NOT the HSS public key. Comparing ns_lms_verify_ex()'s intermediates
 *   against the RFC's printed Kc / root is the correct invariant there.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "ns_crypto.h"

static size_t unhex(const char *s, uint8_t *out, size_t cap) {
  size_t n = strlen(s), i;
  if (n % 2 || n / 2 > cap) return 0;
  for (i = 0; i < n / 2; i++) {
    unsigned v;
    if (sscanf(s + 2 * i, "%2x", &v) != 1) return 0;
    out[i] = (uint8_t)v;
  }
  return n / 2;
}

int main(int argc, char **argv) {
  static uint8_t pk[64], sig[2048], msg[256];
  size_t pklen, siglen, mlen;
  if (argc < 5) { fprintf(stderr, "usage: %s pk sig msg h (hex)\n", argv[0]); return 2; }
  pklen = unhex(argv[1], pk, sizeof pk);
  siglen = unhex(argv[2], sig, sizeof sig);
  mlen = unhex(argv[3], msg, sizeof msg);
  if (!pklen || !siglen) { fprintf(stderr, "bad hex\n"); return 2; }
  unsigned int h = (unsigned int)atoi(argv[4]);

  if (argc >= 7) {
    static uint8_t kc[32], root[32], want_kc[32], want_root[32];
    int rc = ns_lms_verify_ex(pk, msg, mlen, sig, siglen, h, root, kc);
    if (unhex(argv[5], want_kc, sizeof want_kc) != 32 ||
        unhex(argv[6], want_root, sizeof want_root) != 32) {
      fprintf(stderr, "bad kc/root hex\n");
      return 2;
    }
    int kc_ok = memcmp(kc, want_kc, 32) == 0;
    int root_ok = memcmp(root, want_root, 32) == 0;
    printf("kc=%s root=%s verify=%d\n",
           kc_ok ? "MATCH" : "MISMATCH", root_ok ? "MATCH" : "MISMATCH", rc);
    return (kc_ok && root_ok) ? 0 : 1;
  }

  {
    int ok = ns_lms_verify(pk, msg, mlen, sig, siglen, h);
    printf("%d\n", ok);
    return ok ? 0 : 1;
  }
}
