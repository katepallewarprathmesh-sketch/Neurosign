/* NeuroSign device-side verify shim: freestanding, no libc, no heap, no malloc.
 * All buffers are static and sized from the compiled parameter set. */
#ifndef NS_CRYPTO_H
#define NS_CRYPTO_H
#include <stdint.h>
#include <stddef.h>

#define NS_Q 8380417
#define NS_D 13
#define NS_N 256
#define NS_MAX_K 8   /* ML-DSA-87 needs k = 8 */
#define NS_MAX_L 8   /* ML-DSA-87 needs l = 7; round up for headroom */

typedef struct { int32_t c[NS_N]; } ns_poly;

/* --- SHAKE-256 (FIPS 202) based on Keccak-f[1600], 64-bit lanes --- */
typedef struct {
  uint64_t s[25];
  unsigned int pos;      /* absorbed byte position in current block */
  unsigned int rate;     /* 136 bytes for SHAKE-256 */
} ns_shake;

void ns_shake_init(ns_shake *c);       /* rate 136: SHAKE-256 */
void ns_shake128_init(ns_shake *c);    /* rate 168: SHAKE-128 */
void ns_shake_absorb(ns_shake *c, const uint8_t *in, size_t len);
void ns_shake_finalize(ns_shake *c, uint8_t suffix);  /* 0x1F=256, 0x1F=128 */
void ns_shake_squeeze(ns_shake *c, uint8_t *out, size_t len);

/* --- ML-DSA (FIPS 204) verify primitive --- */
int ns_mldsa_verify(const uint8_t *pk, const uint8_t *msg, size_t mlen,
                    const uint8_t *sig, size_t siglen, int k, int l, int tau,
                    int omega, int32_t gamma1, int32_t gamma2, int ct_bytes,
                    int wide_z, int eta);

/* CRC32 (IEEE, reflected) — cheap integrity pre-check before the lattice work */
uint32_t ns_crc32(const uint8_t *buf, size_t len);

/* SHA-256 (FIPS 180-4) — LMS leaf/internal node hash */
typedef struct { uint32_t h[8]; uint64_t bits; uint8_t buf[64]; unsigned int n; } ns_sha256;
void ns_sha256_init(ns_sha256 *s);
void ns_sha256_update(ns_sha256 *s, const uint8_t *in, size_t len);
void ns_sha256_final(ns_sha256 *s, uint8_t out[32]);
int ns_lms_verify(const uint8_t *pk, const uint8_t *msg, size_t mlen,
                  const uint8_t *sig, size_t siglen, unsigned int h);

/* Same check, but also hands back the recomputed OTS Kc and tree root so a test
 * can assert RFC 8554 published intermediates (needed for the HSS level-0 KAT,
 * whose root is an intermediate key rather than the HSS public key). */
int ns_lms_verify_ex(const uint8_t *pk, const uint8_t *msg, size_t mlen,
                     const uint8_t *sig, size_t siglen, unsigned int h,
                     uint8_t *root_out, uint8_t *kc_out);
/* Self-test hooks used by firmware/selftest (compiled out with NS_NO_SELFTEST). */
#ifndef NS_NO_SELFTEST
int32_t ns_test_mod_q(int64_t a);
int ns_test_ntt_roundtrip(void);
int ns_test_decompose(void);
#endif

#endif
