/* ML-DSA verification (FIPS 204 Algorithms 3 & 8), verify path only.
 *
 * Device-side code whose instruction count NeuroSign measures. It mirrors the
 * structure of a production verify path (static buffers, no malloc, no secret
 * data, cheap structural rejects before the lattice work) so measured counts
 * transfer. Parameter-set agnostic: k/l/tau/omega/gamma1/gamma2/ct_bytes are
 * arguments, so one binary covers ML-DSA-44/65/87.
 *
 * Validated natively against dilithium-py in tests/test_mldsa_c.py.
 */
#include "ns_crypto.h"
#include "zetas.h"

#define NS_T1_BITS 10   /* FIPS 204: t1 packed at 10 bits (2^10 > q-1)/2^13 */
#define NS_BETA(tau) (2 * (tau))       /* tau * eta, eta<=2 for 44/87; see note */

/* Barrett reduction: return a mod Q in [0, Q) for |a| < 2^45.
 *
 * The straightforward form of every lattice step below is `x % Q` on an int64.
 * On RV32IMAC (no 64-bit divide instruction) that lowers to a call to
 * __moddi3, which would both inflate the measured instruction count by an
 * order of magnitude and misrepresent what real firmware does: production
 * ML-DSA verifiers reduce with Barrett/Montgomery arithmetic precisely to
 * avoid that libcall. Using the same class of arithmetic here keeps the
 * measured cost transferable.
 *
 * MU = floor(2^46 / Q); the initial estimate is within +/-1 so the two fixups
 * are a bounded loop, not a division.
 */
#define NS_BARRETT_MU 8396807
static int32_t ns_mod_q(int64_t a) {
  int64_t q = (a >> 23) * NS_BARRETT_MU >> 23;
  int32_t r = (int32_t)(a - q * NS_Q);
  while (r < 0) r += NS_Q;
  while (r >= NS_Q) r -= NS_Q;
  return r;
}

/* exact remainder into the symmetric range, used where a cheap squash is
 * enough (values already bounded well below 2^45) */
static int32_t ns_mod_q_small(int32_t a) {
  int32_t t = (a + (1 << 22)) >> 23;
  return a - t * NS_Q;
}

/* ---- NTT (arithmetic domain, FIPS 204 reference Algorithm 41) ------ */
static void ns_ntt(int32_t a[NS_N]) {
  unsigned int len = 128, start, j, k = 0;
  int32_t zeta, t;
  while (len > 0) {
    for (start = 0; start < NS_N; start = j + len) {
      zeta = NS_ZETAS[++k];
      for (j = start; j < start + len; j++) {
        t = ns_mod_q((int64_t)zeta * a[j + len]);
        a[j + len] = ns_mod_q((int64_t)a[j] - t);
        a[j] = ns_mod_q((int64_t)a[j] + (int64_t)t);
      }
    }
    len >>= 1;
  }
  for (j = 0; j < NS_N; j++) if (a[j] < 0) a[j] += NS_Q;
}

static void ns_invntt(int32_t a[NS_N]) {
  unsigned int start, len = 1, j, k = 256;
  int32_t t, zeta;
  const int32_t f = 8347681;              /* 256^-1 mod Q */
  while (len < NS_N) {
    for (start = 0; start < NS_N; start = j + len) {
      zeta = (int32_t)(NS_Q - NS_ZETAS[--k]);   /* inverse twiddle: -zeta (FIPS Alg 42) */
      for (j = start; j < start + len; j++) {
        t = a[j];
        a[j] = ns_mod_q((int64_t)t + a[j + len]);
        a[j + len] = ns_mod_q((int64_t)zeta * (t - a[j + len]));
      }
    }
    len <<= 1;
  }
  for (j = 0; j < NS_N; j++) a[j] = ns_mod_q((int64_t)a[j] * f);
}

static void ns_reduce_all(int32_t a[NS_N]) {
  unsigned int i;
  for (i = 0; i < NS_N; i++) a[i] = ns_mod_q_small(a[i]);
}

/* pointwise product in the arithmetic domain */
static void ns_pointwise(int32_t r[NS_N], const int32_t a[NS_N], const int32_t b[NS_N]) {
  unsigned int i;
  for (i = 0; i < NS_N; i++) r[i] = ns_mod_q((int64_t)a[i] * b[i]);
}

/* RejNTTPoly: uniform sample in NTT domain (SHAKE-128) */
static void ns_expand_a_row(int32_t out[NS_N], const uint8_t rho[32],
                            unsigned int row, unsigned int col) {
  ns_shake st;
  uint8_t seed[34], buf[168];
  unsigned int ctr = 0, pos = 0, i;
  for (i = 0; i < 32; i++) seed[i] = rho[i];
  seed[32] = (uint8_t)col;
  seed[33] = (uint8_t)row;
  ns_shake128_init(&st);
  ns_shake_absorb(&st, seed, 34);
  ns_shake_finalize(&st, 0x1F);
  ns_shake_squeeze(&st, buf, sizeof(buf));   /* prime the first block */
  while (ctr < NS_N) {
    if (pos + 3 > sizeof(buf)) {
      ns_shake_squeeze(&st, buf, sizeof(buf));
      pos = 0;
    }
    {
      uint32_t v = (uint32_t)buf[pos] | ((uint32_t)buf[pos + 1] << 8) |
                   ((uint32_t)buf[pos + 2] << 16);
      pos += 3;
      v &= 0x7FFFFF;
      if (v < (uint32_t)NS_Q) out[ctr++] = (int32_t)v;
    }
  }
}

/* SampleInBall: c has tau coefficients in {-1,+1} */
static void ns_sample_in_ball(int32_t c[NS_N], const uint8_t *seed,
                             size_t seedlen, int tau) {
  /* FIPS 204 Algorithm 29: stream from SHAKE-256(c_tilde), first 8 bytes are
   * signs (bit i), the rest rejection-sample the index j in [0, i]. */
  ns_shake st;
  uint8_t buf[8 + 168];
  uint64_t signs = 0;
  unsigned int i, j, p = 8;
  for (i = 0; i < NS_N; i++) c[i] = 0;
  ns_shake_init(&st);
  ns_shake_absorb(&st, seed, seedlen);   /* 32 B for ML-DSA-44, 48/64 B for -65/-87 */
  ns_shake_finalize(&st, 0x1F);
  ns_shake_squeeze(&st, buf, sizeof buf);
  for (i = 0; i < 8; i++) signs |= (uint64_t)buf[i] << (8 * i);
  for (i = (unsigned int)(NS_N - tau); i < NS_N; i++) {
    do { j = buf[p++]; } while (j > i);
    c[i] = c[j];
    c[j] = (int32_t)(1 - 2 * (int32_t)(signs & 1));
    signs >>= 1;
  }
}

/* ---- decompose / use_hint (FIPS 204 Algorithm 36/37 reference) ------ */
/* FIPS 204 Algorithm 36 (Decompose): a = a1*alpha + a0 with alpha = 2*gamma2,
 * -gamma2 < a0 <= gamma2, and a1 in [0, (q-1)/(2*gamma2)).
 *
 * Implemented as the spec's integer definition rather than the reference
 * implementation's shifted-multiply form, which bakes in a >> 7 that is only
 * valid for gamma2 = (q-1)/32.
 *
 * The `r+ - r0 == q - 1` special case is NOT cosmetic. Skipping it:
 *   - leaves a1 == 44 (or 16) for r = q-1, which overflows the w1 bit width;
 *   - shifts a0 by +1 across the whole top band (r close to q), which changes
 *     HighBits for ~gamma2 coefficients.
 * Both were observed. See docs/measurements.md for the failing signature.
 */
static int32_t ns_decompose(int32_t a, int32_t gamma2, int32_t *a0_out) {
  const int32_t two_g2 = 2 * gamma2;
  int32_t rp, r0, r1;

  rp = a % NS_Q;
  if (rp < 0) rp += NS_Q;                   /* r+ = r mod+ q */
  r0 = rp % two_g2;                          /* mod+- (2*gamma2) */
  if (r0 > gamma2) r0 -= two_g2;
  if (rp - r0 == NS_Q - 1) {                 /* r+ - r0 == q - 1 */
    r1 = 0;
    r0 -= 1;
  } else {
    r1 = (rp - r0) / two_g2;
  }
  *a0_out = r0;
  return r1;
}

/* FIPS 204 Algorithm 37 (HighBits). */
static int32_t ns_high_bits(int32_t a, int32_t gamma2) {
  int32_t a0;
  return ns_decompose(a, gamma2, &a0);
}

/* FIPS 204 Algorithm 39 (UseHint).
 *
 * The `m` modulus below is NOT a cosmetic wrap: HighBits returns 44 for
 * gamma2=(q-1)/88 and 16 for gamma2=(q-1)/32, and the +/-1 step must wrap
 * within that range. Writing `& 15` for the (q-1)/32 case is only correct
 * because 16 is a power of two; the (q-1)/88 case needs an explicit 44.
 */
static int32_t ns_use_hint(int32_t a, unsigned int hint, int32_t gamma2) {
  const int32_t two_g2 = 2 * gamma2;
  const int32_t m = (NS_Q - 1) / two_g2;
  int32_t a0;
  int32_t a1 = ns_decompose(a, gamma2, &a0);
  if (!hint) return a1;
  if (a0 > 0) return (a1 + 1) % m;
  return (a1 - 1 + m) % m;
}

/* Bit-pack w1 (FIPS 204 Algorithm 20 / 22). gamma2 selects the width:
 *   (q-1)/88 -> w1 in [0,43] -> 6 bits -> 192 B per polynomial
 *   (q-1)/32 -> w1 in [0,15] -> 4 bits -> 128 B per polynomial
 * Returns 0 on a non-conforming gamma2 or an out-of-range coefficient, so a
 * malformed parameter set cannot silently produce a short pack.
 */
#define NS_W1_BYTES 192
static int ns_pack_w1(uint8_t *out, const int32_t w1[NS_N], int32_t gamma2,
                      size_t *olen) {
  unsigned int i, b, nbits;
  size_t bitpos = 0;

  if (gamma2 == (NS_Q - 1) / 88)      nbits = 6;
  else if (gamma2 == (NS_Q - 1) / 32) nbits = 4;
  else return 0;

  for (i = 0; i < (size_t)NS_N * nbits / 8; i++) out[i] = 0;
  for (i = 0; i < NS_N; i++) {
    uint32_t v = (uint32_t)w1[i];
    if (v >= (1u << nbits)) return 0;         /* cannot happen for a valid hint */
    for (b = 0; b < nbits; b++) {
      if ((v >> b) & 1u) out[bitpos >> 3] |= (uint8_t)(1u << (bitpos & 7));
      bitpos++;
    }
  }
  *olen = (size_t)NS_N * nbits / 8;
  return 1;
}

/* Unpack t1 (10 bits per coefficient). pk_t1 points at the t1 field. */
static void ns_unpack_t1(int32_t t1[NS_N], const uint8_t *pk_t1,
                         unsigned int pol) {
  unsigned int i, b;
  size_t bitpos = (size_t)pol * NS_N * NS_T1_BITS;
  for (i = 0; i < NS_N; i++) {
    uint32_t v = 0;
    for (b = 0; b < NS_T1_BITS; b++) {
      size_t p = bitpos + b;
      if ((pk_t1[p >> 3] >> (p & 7)) & 1u) v |= (1u << b);
    }
    t1[i] = (int32_t)v;
    bitpos += NS_T1_BITS;
  }
}

/* Unpack the whole z vector with the FIPS 204 Algorithm 8 line 6 norm gate
 * ||z||_inf < gamma1 - beta applied to every coefficient.
 *
 * The caller passes beta explicitly. It must NOT be recomputed as tau*2:
 * ML-DSA-65 has eta = 4, so beta = tau*eta = 196 rather than 98, and using the
 * smaller value accepts a window of coefficients the standard forbids.
 */
static int ns_unpack_z(int32_t *z, const uint8_t *sig_z, unsigned int nl,
                       int32_t gamma1, int32_t bound, int wide) {
  unsigned int p, i, b, nbits = wide ? 20 : 18;
  size_t bitpos = 0;

  for (p = 0; p < nl; p++) {
    for (i = 0; i < NS_N; i++) {
      uint32_t v = 0;
      for (b = 0; b < nbits; b++) {
        if ((sig_z[bitpos >> 3] >> (bitpos & 7)) & 1u) v |= (1u << b);
        bitpos++;
      }
      if (v > (uint32_t)(2 * gamma1 - 1)) return 0;
      z[p * NS_N + i] = (int32_t)((int32_t)gamma1 - (int32_t)v);
      if (z[p * NS_N + i] <= -bound || z[p * NS_N + i] >= bound) return 0;
    }
  }
  return 1;
}

/* Unpack the hint as a k-vector of 256-bit indicator sets.
 *
 * The encoding is one concatenated index list plus k cumulative end offsets, so
 * each row must be materialised separately; a single shared flat array silently
 * merges every row into the last one.
 *
 * Canonicality is enforced here because it is part of the standard and because
 * without it signature malleability opens up: FIPS 204 Algorithm 8 line 4 calls
 * this routine and expects a *strict* decode.
 *   - indices within a row must be strictly increasing
 *   - offset[h_i] must equal the number of set coefficients in row i
 *   - offset[k-1] must equal omega exactly
 */
static int ns_unpack_hint(unsigned int hint[NS_MAX_K][NS_N], const uint8_t *h,
                          int k, int omega) {
  unsigned int i, j, idx = 0;

  if (k <= 0 || k > NS_MAX_K) return 0;
  if (omega <= 0 || omega > NS_N) return 0;

  for (i = 0; i < (unsigned int)k; i++)
    for (j = 0; j < NS_N; j++) hint[i][j] = 0;

  for (i = 0; i < (unsigned int)k; i++) {
    unsigned int end = h[omega + i];
    if (end > (unsigned int)omega) return 0;
    if (end < idx) return 0;                  /* offsets must be non-decreasing */
    if ((end - idx) > NS_N) return 0;         /* more indices than coefficients */
    for (j = idx; j < end; j++) {
      unsigned int pos = h[j];
      if (pos >= NS_N) return 0;
      if (j > idx && h[j] <= h[j - 1]) return 0;   /* strictly increasing */
      hint[i][pos] = 1;
    }
    idx = end;
  }
  /* Trailing indices must be zero for strong unforgeability (FIPS 204 Alg 8
   * line 4 / reference unpack_sig). Note the last offset is the number of hints
   * actually set, which may be less than omega -- so the check is that the
   * remaining payload bytes are zero, not that the count reaches omega. */
  for (j = idx; j < (unsigned int)omega; j++)
    if (h[j] != 0) return 0;
  return 1;
}

/* Verify a single ML-DSA signature (FIPS 204 Algorithm 8).
 *
 * Every parameter that the standard lets you derive is taken explicitly where
 * the value differs between parameter sets, and rejected if impossible, so a
 * wrong call site fails closed instead of verifying against a weaker bound.
 *
 * Returns 1 iff the signature is valid; 0 for every rejection. There is no
 * distinguishable error channel on purpose: a verifier that says *why* it
 * rejected leaks information and invites oracle attacks.
 */
/* The three FIPS 204 parameter sets. Verification accepts *only* these unless
 * NS_ALLOW_NONSTANDARD_PARAMS is defined at build time.
 *
 * This is stronger than validating each field in isolation, and it is the only
 * way to catch a mis-derived security bound: beta = tau*eta depends on eta,
 * which is 4 for ML-DSA-65 and 2 for the others. A caller that computed
 * beta = tau*2 for the -65 set produces a verifier that accepts a window of
 * coefficients FIPS 204 forbids, and no amount of per-field range checking can
 * spot that -- but "the tuple is not a standard set" can. */
typedef struct {
  int k, l, tau, omega, ct_bytes, wide_z, eta;
  int32_t gamma1, gamma2;
} ns_param_set;

static const ns_param_set NS_PARAM_SETS[] = {
    /* k  l  tau omega ct wide eta  gamma1   gamma2   */
    {  4, 4,  39,   80, 32,   0,  2, 131072,   95232 },   /* ML-DSA-44 */
    {  6, 5,  49,   55, 48,   1,  4, 524288,  261888 },   /* ML-DSA-65 */
    {  8, 7,  60,   75, 64,   1,  2, 524288,  261888 },   /* ML-DSA-87 */
};

static int ns_param_set_ok(int k, int l, int tau, int omega, int32_t gamma1,
                           int32_t gamma2, int ct_bytes, int wide_z, int eta) {
  unsigned int i;
  for (i = 0; i < sizeof NS_PARAM_SETS / sizeof NS_PARAM_SETS[0]; i++) {
    const ns_param_set *p = &NS_PARAM_SETS[i];
    if (p->k == k && p->l == l && p->tau == tau && p->omega == omega &&
        p->gamma1 == gamma1 && p->gamma2 == gamma2 &&
        p->ct_bytes == ct_bytes && p->wide_z == wide_z && p->eta == eta)
      return 1;
  }
  return 0;
}

/* eta is a genuine parameter of the scheme (it sets the z bound), so it is
 * passed explicitly and beta = tau*eta is derived here rather than supplied by
 * the caller. Supplying beta invited exactly one class of bug: tau*2 looks
 * right for ML-DSA-44/87 and is wrong by a factor of two for ML-DSA-65. */
int ns_mldsa_verify(const uint8_t *pk, const uint8_t *msg, size_t mlen,
                    const uint8_t *sig, size_t siglen, int k, int l, int tau,
                    int omega, int32_t gamma1, int32_t gamma2, int ct_bytes,
                    int wide_z, int eta) {
  static int32_t c[NS_N], z[NS_MAX_L][NS_N];
  static int32_t t1[NS_N], w[NS_N], acc[NS_N], p[NS_N];
  static unsigned int hint[NS_MAX_K][NS_N];
  static uint8_t w1pack[NS_MAX_K * NS_W1_BYTES];
  uint8_t tr[64], mu[64], c2[64];
  const uint8_t *rho = pk;
  size_t z_bytes, expected, w1len;
  unsigned int i, j, b, nbits_ok;
  ns_shake st;
  int zr;
  int32_t beta;

  /* ---- parameter validation: fail closed, before touching any input ---- */
  if (k <= 0 || k > NS_MAX_K || l <= 0 || l > NS_MAX_L) return 0;
  if (tau <= 0 || tau > NS_N || omega <= 0 || omega > NS_N) return 0;
  if (ct_bytes <= 0 || ct_bytes > 64) return 0;
  if (eta != 2 && eta != 4) return 0;
  beta = tau * eta;
  if (2 * gamma1 <= 0 || beta <= 0 || beta >= gamma1) return 0;
  /* gamma2 must be exactly one of the two standard values; a near-miss would
   * otherwise select the wrong bit width in ns_pack_w1 and still "work". */
  if (gamma2 != (NS_Q - 1) / 88 && gamma2 != (NS_Q - 1) / 32) return 0;
#ifndef NS_ALLOW_NONSTANDARD_PARAMS
  if (!ns_param_set_ok(k, l, tau, omega, gamma1, gamma2, ct_bytes, wide_z, eta))
    return 0;
#endif

  z_bytes = (size_t)l * (wide_z ? 640 : 576);
  expected = (size_t)ct_bytes + z_bytes + (size_t)omega + (size_t)k;
  if (siglen != expected) return 0;

  /* ---- mu = H(H(pk, 64) || 0x00 || 0x00 || msg) ---------------------- */
  ns_shake_init(&st);
  ns_shake_absorb(&st, pk, 32 + (size_t)k * 320);
  ns_shake_finalize(&st, 0x1F);
  ns_shake_squeeze(&st, tr, 64);

  ns_shake_init(&st);
  ns_shake_absorb(&st, tr, 64);
  { uint8_t dom[2] = {0x00, 0x00}; ns_shake_absorb(&st, dom, 2); }
  ns_shake_absorb(&st, msg, mlen);
  ns_shake_finalize(&st, 0x1F);
  ns_shake_squeeze(&st, mu, 64);

  /* ---- unpack, with the norm gate on z (Alg 8 line 6) ----------------
   * gamma1 - beta, i.e. the smallest legal |z_coefficient| boundary. */
  zr = ns_unpack_z(&z[0][0], sig + ct_bytes, (unsigned int)l, gamma1,
                   gamma1 - beta, wide_z);
  if (!zr) return 0;
  if (!ns_unpack_hint(hint, sig + ct_bytes + z_bytes, k, omega)) return 0;

  /* ---- z_hat: NTT of each of the l polynomials ----------------------- */
  for (j = 0; j < (unsigned int)l; j++) ns_ntt(z[j]);

  /* ---- c_hat = NTT(SampleInBall(c_tilde)) --------------------------- */
  ns_sample_in_ball(c, sig, (size_t)ct_bytes, tau);
  ns_ntt(c);

  w1len = (size_t)k * (gamma2 == (NS_Q - 1) / 88 ? 192u : 128u);

  for (i = 0; i < (unsigned int)k; i++) {
    size_t olen = 0;

    /* t1_hat = NTT(t1 * 2^d) */
    ns_unpack_t1(t1, pk + 32, i);
    for (j = 0; j < NS_N; j++) t1[j] = ns_mod_q((int64_t)t1[j] << NS_D);
    ns_ntt(t1);

    /* acc = sum_j A_hat[i][j] o z_hat[j]
     * A_hat[i][j] is expanded with seed rho || j || i: the column index comes
     * first in the seed, which is the opposite of the (row, col) order a reader
     * expects. Getting this backwards still produces a self-consistent matrix
     * (it is the transpose) and fails only at the final hash. */
    for (b = 0; b < NS_N; b++) acc[b] = 0;
    for (j = 0; j < (unsigned int)l; j++) {
      ns_expand_a_row(p, rho, i, j);
      ns_pointwise(p, p, z[j]);          /* z[j], not z[0]: z is a vector */
      for (b = 0; b < NS_N; b++) acc[b] = ns_mod_q((int64_t)acc[b] + p[b]);
    }

    /* w = acc - c_hat o t1_hat, back to the coefficient domain */
    ns_pointwise(p, c, t1);
    for (b = 0; b < NS_N; b++) w[b] = ns_mod_q((int64_t)acc[b] - p[b]);
    ns_reduce_all(w);
    ns_invntt(w);

    /* w1 = UseHint(hint[i], w). hint is indexed by i: one row per polynomial. */
    for (b = 0; b < NS_N; b++) w[b] = ns_use_hint(w[b], hint[i][b], gamma2);

    /* w1 per-polynomial stride is fixed by gamma2, never by the measured
     * output length, so a packing failure cannot desynchronise the buffer. */
    nbits_ok = (unsigned int)ns_pack_w1(
        w1pack + (size_t)i * (gamma2 == (NS_Q - 1) / 88 ? NS_W1_BYTES : 128u),
        w, gamma2, &olen);
    if (!nbits_ok) return 0;
    if (olen != (gamma2 == (NS_Q - 1) / 88 ? NS_W1_BYTES : 128u)) return 0;
  }

  /* c2 = H(mu || w1pack) — must equal c_tilde */
  ns_shake_init(&st);
  ns_shake_absorb(&st, mu, 64);
  ns_shake_absorb(&st, w1pack, w1len);
  ns_shake_finalize(&st, 0x1F);
  ns_shake_squeeze(&st, c2, (size_t)ct_bytes);

  {
    unsigned int diff = 0;
    /* constant-time compare: never early-exit on the first differing byte */
    for (i = 0; i < (unsigned int)ct_bytes; i++) diff |= (unsigned int)(c2[i] ^ sig[i]);
    return (int)((diff - 1u) >> 31);   /* 1 iff diff == 0 */
  }
}

/* ---------------------------------------------------------------------------
 * Self-test hooks
 *
 * These exist so firmware/selftest can check the reduction, transform and
 * decomposition *on the target* rather than only on the host. They are thin
 * wrappers over the same static functions the verifier uses; nothing here adds
 * a code path to the shipped verify logic, and NS_NO_SELFTEST removes them.
 * ------------------------------------------------------------------------ */
#ifndef NS_NO_SELFTEST
int32_t ns_test_mod_q(int64_t a) { return ns_mod_q(a); }

int ns_test_ntt_roundtrip(void) {
  static int32_t a[NS_N], b[NS_N];
  /* deterministic pseudo-random coefficients, including the extremes */
  unsigned int i;
  uint32_t x = 12345u;
  for (i = 0; i < NS_N; i++) {
    x = x * 1103515245u + 12345u;
    if (i == 0) a[i] = 0;
    else if (i == 1) a[i] = NS_Q - 1;
    else if (i == 2) a[i] = NS_Q / 2;
    else a[i] = (int32_t)(x % (uint32_t)NS_Q);
    b[i] = a[i];
  }
  ns_ntt(b);
  ns_invntt(b);
  for (i = 0; i < NS_N; i++) if (b[i] != a[i]) return 0;
  return 1;
}

int ns_test_decompose(void) {
  /* analytic checks at the boundaries Algorithm 36 treats specially */
  int32_t a0, a1;
  /* a = q-1 must give a1 = 0 (the r+ - r0 == q-1 case) */
  a1 = ns_decompose(NS_Q - 1, (NS_Q - 1) / 88, &a0);
  if (a1 != 0) return 0;
  /* a = 0 -> (0, 0) */
  a1 = ns_decompose(0, (NS_Q - 1) / 88, &a0);
  if (a1 != 0 || a0 != 0) return 0;
  /* a1 and a0 must stay in range at both gamma2 values, including at the
   * boundaries where the q-1 special case and the a0>gamma2 correction fire.
   * Sampling rather than sweeping: the exhaustive check lives in the host suite
   * (tests/test_mldsa.c), and a full sweep on a 16 MHz part would take minutes
   * of emulated time for no extra coverage. */
  {
    int32_t g2[2];
    unsigned int k, i;
    g2[0] = (NS_Q - 1) / 88;
    g2[1] = (NS_Q - 1) / 32;
    for (k = 0; k < 2; k++) {
      int32_t m = (NS_Q - 1) / (2 * g2[k]);
      int32_t g = g2[k];
      int32_t probes[14];
      probes[0] = 0;
      probes[1] = 1;
      probes[2] = g - 1;
      probes[3] = g;
      probes[4] = g + 1;
      probes[5] = 2 * g - 1;
      probes[6] = 2 * g;
      probes[7] = 2 * g + 1;
      probes[8] = (NS_Q - 1) / 2;
      probes[9] = (NS_Q - 1) / 2 + 1;
      probes[10] = NS_Q - 2;
      probes[11] = NS_Q - 1;
      probes[12] = NS_Q - g - 1;
      probes[13] = NS_Q - g;
      for (i = 0; i < 14; i++) {
        a1 = ns_decompose(probes[i], g, &a0);
        if (a1 < 0 || a1 >= m) return 0;
        if (a0 < -g || a0 > g) return 0;
      }
      /* plus a strided pass over the whole domain */
      for (i = 0; i < (unsigned int)NS_Q; i += 65521) {
        a1 = ns_decompose((int32_t)i, g, &a0);
        if (a1 < 0 || a1 >= m) return 0;
        if (a0 < -g || a0 > g) return 0;
      }
    }
  }
  return 1;
}
#endif
