/* Keccak-f[1600] + SHAKE-256, freestanding (FIPS 202).
 *
 * Written as portable C with 64-bit lanes — exactly what a CV32E40P-class
 * part runs (32-bit registers, so each lane costs 2 register ops). We
 * deliberately do NOT hand-optimise: the instruction count this produces is
 * representative of a portable implementation, which keeps the energy model
 * honest rather than flattering.
 */
#include "ns_crypto.h"

/* Rotate left; n must be in [0,63]. The n==0 case needs its own arm because
 * `x >> 64` is undefined behaviour (and LLVM, unlike GCC on x86, is entitled
 * to miscompile it -- the rho offset table contains a genuine 0 at [0][0]). */
#define ROTL64(x, n) ((n) == 0 ? (x) : (((x) << (n)) | ((x) >> (64 - (n)))))

static const uint64_t NS_RC[24] = {
  0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
  0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
  0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
  0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
  0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
  0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
  0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
  0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL
};

/* rho rotation offsets indexed [x][y] */
static const unsigned NS_RHO[5][5] = {
  { 0, 36,  3, 41, 18},
  { 1, 44, 10, 45,  2},
  {62,  6, 43, 15, 61},
  {28, 55, 25, 21, 56},
  {27, 20, 39,  8, 14}
};

static void ns_keccakf(uint64_t a[25]) {
  uint64_t b[25], c[5], d;
  int r, x, y;

  for (r = 0; r < 24; r++) {
    /* theta */
    for (x = 0; x < 5; x++)
      c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
    for (x = 0; x < 5; x++) {
      d = c[(x + 4) % 5] ^ ROTL64(c[(x + 1) % 5], 1);
      for (y = 0; y < 25; y += 5) a[y + x] ^= d;
    }
    /* rho + pi: B[newx][newy] = rot(A[x][y], r) with newx = y, newy = 2x+3y */
    for (x = 0; x < 5; x++)
      for (y = 0; y < 5; y++)
        b[y + 5 * ((2 * x + 3 * y) % 5)] = ROTL64(a[x + 5 * y], NS_RHO[x][y]);
    /* chi */
    for (y = 0; y < 25; y += 5)
      for (x = 0; x < 5; x++)
        a[y + x] = b[y + x] ^ ((~b[y + ((x + 1) % 5)]) & b[y + ((x + 2) % 5)]);
    /* iota */
    a[0] ^= NS_RC[r];
  }
}

void ns_shake_init(ns_shake *c) {
  unsigned i;
  for (i = 0; i < 25; i++) c->s[i] = 0;
  c->pos = 0;
  c->rate = 136;            /* SHAKE-256 */
}

void ns_shake128_init(ns_shake *c) {
  unsigned i;
  for (i = 0; i < 25; i++) c->s[i] = 0;
  c->pos = 0;
  c->rate = 168;            /* SHAKE-128 */
}

void ns_shake_absorb(ns_shake *c, const uint8_t *in, size_t len) {
  while (len > 0) {
    unsigned take = c->rate - c->pos;
    unsigned i;
    if (take > len) take = (unsigned)len;
    for (i = 0; i < take; i++) {
      unsigned p = c->pos + i;
      c->s[p >> 3] ^= ((uint64_t)in[i]) << (8 * (p & 7));
    }
    c->pos += take;
    in += take;
    len -= take;
    /* NOTE: permute only when *more* data follows or at finalize(). The rate
     * (136 or 168) is a multiple of 8, so a naive `if (pos == rate)` placed
     * after a partial copy still works, but permuting here on the *last* block
     * would consume the block before padding. We therefore only permute when
     * the caller has more bytes to absorb. */
    if (c->pos == c->rate && len > 0) {
      ns_keccakf(c->s);
      c->pos = 0;
    }
  }
}

void ns_shake_finalize(ns_shake *c, uint8_t suffix) {
  /* pad10*1 with the domain-separation suffix; if the last absorbed block is
   * already full, permute it first so padding lands in a fresh block. */
  if (c->pos == c->rate) {
    ns_keccakf(c->s);
    c->pos = 0;
  }
  c->s[c->pos >> 3] ^= ((uint64_t)suffix) << (8 * (c->pos & 7));
  c->s[(c->rate - 1) >> 3] ^= ((uint64_t)0x80) << (8 * ((c->rate - 1) & 7));
  ns_keccakf(c->s);
  c->pos = 0;
}

void ns_shake_squeeze(ns_shake *c, uint8_t *out, size_t len) {
  while (len > 0) {
    unsigned i, take = c->rate - c->pos;
    if (take > len) take = (unsigned)len;
    for (i = 0; i < take; i++) {
      unsigned p = c->pos + i;
      out[i] = (uint8_t)(c->s[p >> 3] >> (8 * (p & 7)));
    }
    c->pos += take;
    out += take;
    len -= take;
    if (c->pos == c->rate && len > 0) {
      ns_keccakf(c->s);
      c->pos = 0;
    }
  }
}

uint32_t ns_crc32(const uint8_t *buf, size_t len) {
  uint32_t c = 0xFFFFFFFFu;
  size_t i;
  int b;
  for (i = 0; i < len; i++) {
    c ^= buf[i];
    for (b = 0; b < 8; b++)
      c = (c >> 1) ^ (0xEDB88320u & (0u - (c & 1u)));
  }
  return ~c;
}
