/* SHA-256 (FIPS 180-4) + LMS signature verification (SP 800-208).
 *
 * LMS verify is a pure hash-tree walk: ~h SHA-256 compressions for the auth
 * path plus one leaf computation. That is precisely why it is interesting on a
 * 400 uW part — the cost is *tunable* and independently measurable, unlike a
 * lattice verify whose cost is fixed by the parameter set.
 */
#include "ns_crypto.h"

static const uint32_t NS_K[64] = {
  0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,
  0x923f82a4u,0xab1c5ed5u,0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,
  0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,0xe49b69c1u,0xefbe4786u,
  0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
  0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,
  0x06ca6351u,0x14292967u,0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,
  0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,0xa2bfe8a1u,0xa81a664bu,
  0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
  0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,
  0x5b9cca4fu,0x682e6ff3u,0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,
  0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

#define NS_ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

void ns_sha256_init(ns_sha256 *s) {
  s->h[0] = 0x6a09e667u; s->h[1] = 0xbb67ae85u; s->h[2] = 0x3c6ef372u;
  s->h[3] = 0xa54ff53au; s->h[4] = 0x510e527fu; s->h[5] = 0x9b05688cu;
  s->h[6] = 0x1f83d9abu; s->h[7] = 0x5be0cd19u;
  s->bits = 0;
  s->n = 0;
}

static void ns_sha256_block(ns_sha256 *s, const uint8_t *p) {
  uint32_t w[64], a, b, c, d, e, f, g, h;
  int i;
  for (i = 0; i < 16; i++)
    w[i] = ((uint32_t)p[4*i] << 24) | ((uint32_t)p[4*i+1] << 16) |
           ((uint32_t)p[4*i+2] << 8) | (uint32_t)p[4*i+3];
  for (i = 16; i < 64; i++) {
    uint32_t s0 = NS_ROR(w[i-15], 7) ^ NS_ROR(w[i-15], 18) ^ (w[i-15] >> 3);
    uint32_t s1 = NS_ROR(w[i-2], 17) ^ NS_ROR(w[i-2], 19) ^ (w[i-2] >> 10);
    w[i] = w[i-16] + s0 + w[i-7] + s1;
  }
  a = s->h[0]; b = s->h[1]; c = s->h[2]; d = s->h[3];
  e = s->h[4]; f = s->h[5]; g = s->h[6]; h = s->h[7];
  for (i = 0; i < 64; i++) {
    uint32_t S1 = NS_ROR(e, 6) ^ NS_ROR(e, 11) ^ NS_ROR(e, 25);
    uint32_t ch = (e & f) ^ ((~e) & g);
    uint32_t t1 = h + S1 + ch + NS_K[i] + w[i];
    uint32_t S0 = NS_ROR(a, 2) ^ NS_ROR(a, 13) ^ NS_ROR(a, 22);
    uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
    uint32_t t2 = S0 + mj;
    h = g; g = f; f = e; e = d + t1;
    d = c; c = b; b = a; a = t1 + t2;
  }
  s->h[0] += a; s->h[1] += b; s->h[2] += c; s->h[3] += d;
  s->h[4] += e; s->h[5] += f; s->h[6] += g; s->h[7] += h;
}

void ns_sha256_update(ns_sha256 *s, const uint8_t *in, size_t len) {
  s->bits += (uint64_t)len << 3;
  while (len > 0) {
    unsigned take = 64 - s->n;
    unsigned i;
    if (take > len) take = (unsigned)len;
    for (i = 0; i < take; i++) s->buf[s->n + i] = in[i];
    s->n += take;
    in += take;
    len -= take;
    if (s->n == 64) { ns_sha256_block(s, s->buf); s->n = 0; }
  }
}

void ns_sha256_final(ns_sha256 *s, uint8_t out[32]) {
  uint64_t bits = s->bits;
  uint8_t pad = 0x80;
  uint8_t len8[8];
  int i;
  ns_sha256_update(s, &pad, 1);
  s->bits = bits; /* pad byte must not count toward length */
  {
    uint8_t zero = 0;
    while (s->n != 56) ns_sha256_update(s, &zero, 1);
  }
  for (i = 0; i < 8; i++) len8[i] = (uint8_t)(bits >> (56 - 8 * i));
  ns_sha256_update(s, len8, 8);
  for (i = 0; i < 8; i++) {
    out[4*i]   = (uint8_t)(s->h[i] >> 24);
    out[4*i+1] = (uint8_t)(s->h[i] >> 16);
    out[4*i+2] = (uint8_t)(s->h[i] >> 8);
    out[4*i+3] = (uint8_t)(s->h[i]);
  }
}


/* ---- LMS verify: RFC 8554 Algorithm 4b ------------------------------ */
static void ns_H_into(ns_sha256 *h, const uint8_t *I, uint32_t q) {
  uint8_t b[4];
  ns_sha256_init(h);
  ns_sha256_update(h, I, 16);
  b[0] = (uint8_t)(q >> 24); b[1] = (uint8_t)(q >> 16);
  b[2] = (uint8_t)(q >> 8);  b[3] = (uint8_t)q;
  ns_sha256_update(h, b, 4);
}

int ns_lms_verify_ex(const uint8_t *pk, const uint8_t *msg, size_t mlen,
                     const uint8_t *sig, size_t siglen, unsigned int h,
                     uint8_t *root_out, uint8_t *kc_out) {
  /* PK: u32 lms_type || u32 ots_type || I[16] || K[32] */
  static uint8_t Kc[32], tmp[32], path_i[32];
  const uint8_t *I = pk + 8;
  const uint8_t *K = pk + 24;
  uint32_t q;
  uint8_t coefs[35];
  unsigned int i, j, level;
  uint32_t node_num;
  ns_sha256 s;

  /* ---- typecode + shape validation (RFC 8554 Section 3.1, Algorithm 4b) ----
   * The typecodes decide h, w, n and the hash function. Skipping these checks
   * means a signature could be verified under a parameter set the verifier was
   * not built for, so they are validated before anything is hashed.
   *
   *   LMS_SHA256_M32_H5   = 5
   *   LMS_SHA256_M32_H10  = 6      <-- 6, not 10
   *   LMS_SHA256_M32_H15  = 7
   *   LMS_SHA256_M32_H20  = 8
   *   LMS_SHA256_M32_H25  = 9
   *   LMOTS_SHA256_N32_W8 = 4
   *
   * RFC 8554 Section 5.1: the typecodes are contiguous from 5 upward and bear
   * no arithmetic relation to the height. Assuming H10 == 10 rejects every
   * H10 signature, which is the most common firmware-signing parameter set.
   * Both are fixed for this build: n = 32, w = 8, so the OTS signature is
   * exactly 4 + 32*(p+1) bytes with p = 34, and the auth path is h*32 bytes.
   */
  if (h < 1 || h > 25) return 0;              /* LMS_MAX_H */
  if (siglen != 4u + 4u + 32u * 35u + 4u + 32u * h) return 0;

  {
    uint32_t pk_lms_type = ((uint32_t)pk[0] << 24) | ((uint32_t)pk[1] << 16) |
                           ((uint32_t)pk[2] << 8) | (uint32_t)pk[3];
    uint32_t pk_ots_type = ((uint32_t)pk[4] << 24) | ((uint32_t)pk[5] << 16) |
                           ((uint32_t)pk[6] << 8) | (uint32_t)pk[7];
    /* Accept only the H5/H10 SHA-256/M32 LMS types and the W8 LM-OTS type. */
    if (pk_lms_type < 5u || pk_lms_type > 9u) return 0;
    if (pk_ots_type != 4u) return 0;
    /* Typecode -> height: type 5 is H5, and each subsequent type adds 5 levels.
     * Only H5 and H10 are compiled in here (larger trees need a matching
     * signature buffer), so the mapping is checked explicitly rather than
     * extrapolated. */
    {
      unsigned int type_h;
      if (pk_lms_type == 5u) type_h = 5;
      else if (pk_lms_type == 6u) type_h = 10;
      else return 0;
      if (type_h != h) return 0;
      /* and the LMS typecode repeated inside the signature must agree */
      {
        uint32_t sig_lms_type = ((uint32_t)sig[4 + 4 + 32 * 35] << 24) |
                                ((uint32_t)sig[4 + 4 + 32 * 35 + 1] << 16) |
                                ((uint32_t)sig[4 + 4 + 32 * 35 + 2] << 8) |
                                ((uint32_t)sig[4 + 4 + 32 * 35 + 3]);
        if (sig_lms_type != pk_lms_type) return 0;
      }
    }
  }

  /* signature[4..8] = LM-OTS typecode, signature[1136..1140] = LMS typecode */
  if (((uint32_t)sig[4] << 24 | (uint32_t)sig[5] << 16 | (uint32_t)sig[6] << 8 |
       (uint32_t)sig[7]) != 4u) return 0;
  {
    (void)path_i;
  }

  q = ((uint32_t)sig[0] << 24) | ((uint32_t)sig[1] << 16) |
      ((uint32_t)sig[2] << 8) | (uint32_t)sig[3];
  if (q >= (1u << h)) return 0;

  /* Q = H(I || u32(q) || u16(D_MESG) || C || msg) */
  ns_H_into(&s, I, q);
  { uint8_t d[2] = {0x81, 0x81}; ns_sha256_update(&s, d, 2); }
  ns_sha256_update(&s, sig + 8, 32);          /* C */
  ns_sha256_update(&s, msg, mlen);
  { uint8_t Q[32]; ns_sha256_final(&s, Q);
    /* Qa = Q || Cksm(Q): 32 coefficients + 2 checksum bytes */
    /* Cksm (RFC 8554 Section 4.4): sum of the per-coefficient complements,
     * left-shifted by ls. Table 6 gives ls = 0 for w = 8 (the only Winternitz
     * parameter used by LMOTS_SHA256_N32_W8), so the shift is a no-op here.
     * The shift is written out anyway so the code stays correct if a different
     * w is ever wired in -- hard-coding ls = 1 silently corrupts the two
     * checksum coefficients and the whole signature then fails to verify. */
    uint32_t sum = 0;
    const unsigned int ls = 0;              /* w = 8 -> ls = 0 (Table 6) */
    for (i = 0; i < 32; i++) { coefs[i] = Q[i]; sum += 255u - Q[i]; }
    sum <<= ls;
    coefs[32] = (uint8_t)(sum >> 8);
    coefs[33] = (uint8_t)(sum & 0xFF);
    coefs[34] = 0;
  }

  /* chains: z[i] = H^255-a(y[i]) */
  { uint8_t zs;
    (void)zs;
    /* accumulate Kc = H(I || u32(q) || D_PBLC || z[0]..z[33]) */
    ns_H_into(&s, I, q);
    { uint8_t d[2] = {0x80, 0x80}; ns_sha256_update(&s, d, 2); }
  }
  for (i = 0; i < 34; i++) {
    unsigned int a = coefs[i];
    const uint8_t *y = sig + 40 + i * 32;
    for (j = 0; j < 32; j++) tmp[j] = y[j];
    for (j = a; j < 255; j++) {
      ns_sha256 hh;
      uint8_t ib[2], jb = (uint8_t)j;
      ns_H_into(&hh, I, q);
      ib[0] = (uint8_t)(i >> 8); ib[1] = (uint8_t)i;
      ns_sha256_update(&hh, ib, 2);
      ns_sha256_update(&hh, &jb, 1);
      ns_sha256_update(&hh, tmp, 32);
      ns_sha256_final(&hh, tmp);
    }
    ns_sha256_update(&s, tmp, 32);
  }
  ns_sha256_final(&s, Kc);

  /* tree walk from leaf q to root */
  node_num = (1u << h) + q;
  ns_H_into(&s, I, node_num);
  { uint8_t d[2] = {0x82, 0x82}; ns_sha256_update(&s, d, 2); }
  ns_sha256_update(&s, Kc, 32);
  ns_sha256_final(&s, tmp);

  for (level = 0; level < h; level++) {
    const uint8_t *sib = sig + 4 + 4 + 32 * 35 + 4 + level * 32;
    uint32_t parent = node_num >> 1;
    ns_H_into(&s, I, parent);
    { uint8_t d[2] = {0x83, 0x83}; ns_sha256_update(&s, d, 2); }
    if (node_num & 1u) {
      ns_sha256_update(&s, sib, 32);
      ns_sha256_update(&s, tmp, 32);
    } else {
      ns_sha256_update(&s, tmp, 32);
      ns_sha256_update(&s, sib, 32);
    }
    ns_sha256_final(&s, tmp);
    node_num = parent;
  }

  if (root_out) for (i = 0; i < 32; i++) root_out[i] = tmp[i];
  if (kc_out) for (i = 0; i < 32; i++) kc_out[i] = Kc[i];

  {
    unsigned int diff = 0;
    for (i = 0; i < 32; i++) diff |= tmp[i] ^ K[i];
    return diff == 0;
  }
  (void)path_i;
}

/* Convenience wrapper used by the firmware image. */
int ns_lms_verify(const uint8_t *pk, const uint8_t *msg, size_t mlen,
                  const uint8_t *sig, size_t siglen, unsigned int h) {
  return ns_lms_verify_ex(pk, msg, mlen, sig, siglen, h, 0, 0);
}
