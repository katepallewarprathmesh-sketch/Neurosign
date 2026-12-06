# SLH-DSA on RV32: all three parameter sets, measured

**Result: SLH-DSA-192s verification costs 122,044,672 instructions and 5,000
bytes of peak stack on RV32IMC. That is 23.5x ML-DSA-44. The cheapest set,
128s, costs 15.3x.**

Measured on the tracer, `emulated`. Nothing here ran on silicon.

## The numbers

| Parameter set | Instructions | Peak stack | Sig bytes | pk B | vs ML-DSA-44 | @16 MHz |
|---|---:|---:|---:|---:|---:|---:|
| SLH-DSA-SHAKE-128s | 79,600,560 | 2,952 B | 7,856 | 32 | 15.30x | 4,975 ms |
| SLH-DSA-SHAKE-128f | 226,788,944 | 3,672 B | 17,088 | 32 | 43.58x | 14,174 ms |
| SLH-DSA-SHAKE-192s | 122,044,672 | 5,000 B | 16,224 | 48 | 23.45x | 7,628 ms |

All three are in `docs/verify-cost-matrix.md`. All three pass the accept case
and all three negative cases.

For scale, the full measured matrix:

| Scheme | Instructions | vs ML-DSA-44 | Peak stack | Sig bytes |
|---|---:|---:|---:|---:|
| ML-DSA-44 | 5,203,683 | 1.00x | 1,676 B | 2,420 |
| ML-DSA-65 | 8,306,367 | 1.60x | 1,676 B | 3,309 |
| ML-DSA-87 | 13,442,454 | 2.58x | 1,676 B | 4,627 |
| LMS-SHA256-M32-H5 | 23,866,032 | 4.59x | 820 B | 1,292 |
| LMS-SHA256-M32-H10 | 29,850,010 | 5.74x | 820 B | 1,452 |
| SLH-DSA-SHAKE-128s | 79,600,560 | 15.30x | 2,952 B | 7,856 |
| SLH-DSA-SHAKE-128f | 226,788,944 | 43.58x | 3,672 B | 17,088 |
| SLH-DSA-SHAKE-192s | 122,044,672 | 23.45x | 5,000 B | 16,224 |

## 128f is slower than 128s, and that is correct

The "fast" variant is the slower one to verify, by 2.85x. This looks wrong and is
not. The `f` in 128f makes *signing* fast, by shortening the WOTS chains from 15
steps to 3. Verification walks the same chains forward to the same endpoint, and
128f compensates for its weaker chains with more of them: d=22 hypertree layers
against 128s's d=7. Per verify that is roughly 1,034 hash compressions against
476.

The measured hash-call count confirms it. One 128s verify executes **2,117**
`thash` calls against a hand-computed 2,076 for 35 chains x 7 layers x 7.5
average steps, plus Merkle and FORS. The implementation matches the arithmetic;
the variant ordering is a property of the scheme, not a defect in the port.

## The cost is Keccak, and the comparison is fair

89.6% of a 128s verify is `KeccakF1600_StatePermute`. At 18,750 instructions per
permutation that is 781 instructions per round, which is what an unoptimised
64-bit-lane Keccak costs on a core with no 64-bit rotate: every lane operation
decomposes into shift-and-or pairs on 32-bit registers.

The obvious objection is that the ML-DSA rows might be measured against a
different, faster Keccak, making the ratios meaningless. They are not. Measured
head to head on the same tracer:

| Implementation | shake256(32 B) | Relative |
|---|---:|---:|
| Reference `fips202.c` (SLH-DSA rows) | 18,327 instr | 1.00x |
| Repo `ns_shake.c` (ML-DSA rows) | 21,134 instr | 1.15x |

Same algorithm, same code shape, and the repo's own Keccak is the *slower* of the
two. The ratios are therefore apples to apples, and if anything conservative:
matching the Keccak implementations would make SLH-DSA look worse.

Optimisation level barely moves it. `-O1`, `-O2` and `-O3` all produce 18,327
instructions for the same call. `-Os` is 13% worse at 20,788. There is no flag
that makes a 64-bit bitwise permutation cheap on RV32; that needs a bitsliced
32-bit implementation.

## Percentages against the existing rows

Verify instructions, relative to the two anchors organisations actually compare
against:

| Set | vs ML-DSA-44 | vs LMS-SHA256-M32-H10 |
|---|---:|---:|
| SLH-DSA-SHAKE-128s | +1,430% | +167% |
| SLH-DSA-SHAKE-192s | +2,245% | +309% |
| SLH-DSA-SHAKE-128f | +4,258% | +660% |

Signature size:

| Set | Bytes | vs ML-DSA-44 (2,420 B) | vs LMS-H10 (1,452 B) |
|---|---:|---:|---:|
| SLH-DSA-SHAKE-128s | 7,856 | +225% | +441% |
| SLH-DSA-SHAKE-192s | 16,224 | +570% | +1,017% |
| SLH-DSA-SHAKE-128f | 17,088 | +606% | +1,077% |

SLH-DSA loses on both axes against everything already in the matrix. Nothing about
that is hidden here: it is a scheme with enormous signatures and hash-only
assumptions, priced honestly.

Where it wins is public key size. At 32 bytes for 128s and 48 for 192s it is 97.6%
and 96.3% smaller than ML-DSA-44's 1,312, and 42.9% and 14.3% smaller than LMS's
56. A root anchor is a key that lives in ROM for the life of the device, and
32 bytes is a rounding error against a firmware image.

## Why this matters more than the number

The reason the policy names 192s is the assumption: hash-only security, no lattice
assumption to re-examine after a cryptanalytic advance, and a signature standard
that NIST has already finalised. That is the correct property for a root of trust
that has to stay valid for a decade.

Until this measurement, the line in `neurosign.yaml` was an assumption the gate
could not check. The gate skipped `verify_at: provisioning` artifacts entirely, so
a policy-named algorithm sat outside the matrix and nothing failed:

```yaml
  root_anchor:
    alg: [SLH-DSA-192s]
    verify_at: provisioning
```

That skip is now gone. The gate evaluates the anchor with the device-resident
dimensions marked `n/a` rather than failing it for consuming a radio budget it
never uses, so the profile is complete and the gate can prove it. Two latent bugs
surfaced the moment the anchor was actually evaluated:

- `require_hash_based` kept only names starting with `LMS`, which deleted SLH-DSA
  from a policy whose only named algorithm was SLH-DSA.
- Policies say `SLH-DSA-192s`; the matrix says `SLH-DSA-SHAKE-192s`. The gate
  reported "no cost-matrix row" for a row that was present.

Both are covered by tests now. Each was a silent denial of a passing algorithm,
which is the same class of failure as the skip itself.

## What was actually hard

The port was three hours, and almost none of it was cryptography. The reference
code compiled for RV32 almost unchanged. The work was in the seams:

- **No libc.** The reference needs `memcpy`, `memset`, `memmove` and `memcmp`.
  `firmware/common/ns_mem.h` provides them freestanding, and `-fno-builtin` still
  did not stop clang emitting an external `memset`, so `ns_mem_impl.c` exists.
- **Signing-side symbols.** `sign.c` defines keypair and sign in the same
  translation unit as verify, and they reference `randombytes`. A stub that traps
  satisfies the linker without an RNG on a device that only checks signatures.
- **The exit convention.** Results belong in registers via `ecall`. An invented
  memory-mapped convention produced a store fault after the verifier had already
  completed 470 million instructions correctly.

## Two measurement errors worth recording

**The inverted success test.** The first working build reported `a1 = 0xBADD`,
meaning a negative case had been accepted. The verifier was fine and the test was
inverted: the FIPS 205 reference returns `0` on success and negative on failure,
and the check had been written as `rejected == 0`. This is the same error the
ML-DSA work already carries a warning about, in a new file. The rule it argues for
is now enforced: every verifier states its success convention beside the check and
the conformance test asserts both directions.

**Four verifications reported as one.** The harness ran the accept case and three
negative cases in a single image and reported the total as the cost of a
verification. That inflated every SLH-DSA figure by 4x. The harness now measures
one verify, and the negatives live behind `NEGATIVE_CHECKS_RUN` for the image that
needs them. The corrected 192s figure is 122,044,672, not 470,744,596.

The second error was caught only because 17,174 Keccak permutations for a verify
that needs about 2,100 is a 9x mismatch that could not be explained away. Counting
was the thing that found it.

## Reproducing

```bash
neurosign benchmark          # includes all three SLH-DSA rows
```

Vectors are generated with `pyspx.shake_{128s,128f,192s}.generate_keypair` and
checked into `firmware/verify-slhdsa/`. The host build of the same reference code
verifies them correctly, which is how tracer results are isolated from bad vectors.

## What this does not show

- No silicon. This is instruction counting on a tracer.
- The reference implementation is unoptimised by design. A bitsliced 32-bit Keccak
  would cut the dominant term substantially; the scheme would still be well above
  the lattice rows.
- Verify only. Signing SLH-DSA is far more expensive and irrelevant on a device
  that never signs.
- Energy figures in the matrix for these rows are `modeled` from per-class
  instruction counts, like every other row.
