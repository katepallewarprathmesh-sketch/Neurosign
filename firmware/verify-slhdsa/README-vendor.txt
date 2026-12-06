ref/ is the portable reference implementation from SPHINCS+ / FIPS 205, taken
unmodified from PySPX 0.5.0 (src/sphincsplus/ref). See ref/LICENSE.

Files removed after copying, because this image verifies only and never signs or
generates keys on-device:
  PQCgenKAT_sign.c  (KAT driver)
  haraka.c, hash_haraka.c, thash_haraka_{robust,simple}.c  (Haraka variant)
  sha2.c, hash_sha2.c, thash_sha2_{robust,simple}.c        (SHA2 variant)
  rng.c, randombytes.c

Kept: the SHAKE hash variant, which is what the FIPS 205 SLH-DSA-SHAKE parameter
sets use. Adding the SHA2 variant later is a matter of restoring those files and
selecting thash_sha2_robust.c instead.

stdlib.h and string.h at the top of this directory are freestanding shims:
they point at firmware/common/ns_mem.h and are otherwise empty. Do not add
declarations to them.
