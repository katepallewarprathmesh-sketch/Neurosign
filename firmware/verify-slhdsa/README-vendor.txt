ref/ is the portable reference implementation from SPHINCS+ / FIPS 205, taken
unmodified from PySPX 0.5.0 (src/sphincsplus/ref). See ref/LICENSE.

Files removed after copying, because this image verifies only and never signs or
generates keys on-device:
  PQCgenKAT_sign.c  (KAT driver)
  haraka.c, hash_haraka.c, thash_haraka_{robust,simple}.c  (Haraka variant)
  rng.c, randombytes.c

Both hash families are kept: fips202.c + hash_shake.c + thash_shake_robust.c for
the SHAKE parameter sets, and sha2.c + hash_sha2.c + thash_sha2_robust.c for the
SHA-2 sets. Only one family is linked into any given image, selected by the
PARAMS macro and the source list in neurosign/toolchain.py, so the two never
collide on a symbol.

The SHA-2 sources were restored after the first measurements: Keccak lanes are 64
bits and RV32 has no 64-bit rotate, so SLH-DSA-SHAKE costs about 3x what
SLH-DSA-SHA2 costs at the same parameter set. Measuring only the SHAKE sets would
have overstated the cost of every SLH-DSA option by that factor. hash_sha2.c,
sha2.c and thash_sha2_robust.c are byte-identical across the sha2_128s,
sha2_128f and sha2_192s instances in PySPX, so one copy serves all three.

stdlib.h and string.h at the top of this directory are freestanding shims:
they point at firmware/common/ns_mem.h and are otherwise empty. Do not add
declarations to them.
