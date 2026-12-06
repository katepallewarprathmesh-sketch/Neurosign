# SLH-DSA on RV32: the hash family decides everything

**Result: SLH-DSA-SHA2-128s verifies in 26,780,376 instructions on RV32IMC. That is
3.0x faster than the same parameter set over SHAKE, and 10% faster than
LMS-SHA256-M32-H10, the hash-based algorithm the policy currently names.**

Measured on the tracer, `emulated`. Nothing here ran on silicon.

## The headline is the hash family, not the parameter set

FIPS 205 defines every parameter set twice: once over SHA-2, once over SHAKE.
That looks like a cosmetic choice. On RV32 it is the dominant term.

| Parameter set | SHAKE instructions | SHA-2 instructions | SHA-2 advantage |
|---|---:|---:|---:|
| 128s | 79,600,560 | 26,780,376 | 2.97x (66% fewer) |
| 128f | 226,788,944 | 71,663,534 | 3.16x (68% fewer) |
| 192s | 122,044,672 | 45,921,854 | 2.66x (62% fewer) |

The reason is the same one that made Keccak the bottleneck in the SHAKE rows:
Keccak lanes are 64 bits and RV32 has no 64-bit rotate, so every lane operation
decomposes into shift-and-or pairs. A Keccak permutation costs 18,750
instructions here. SHA-256 and SHA-512 are built from 32-bit words, so the
compiler can use the core's native rotate, shift and add.

The published literature on small RISC-V cores reaches the same conclusion, which
is worth stating plainly: this is a confirmation on a different core, not a
discovery.

## The full matrix

| Set | Instructions | vs ML-DSA-44 | vs LMS-H10 | Peak stack | Code | Sig B |
|---|---:|---:|---:|---:|---:|---:|
| ML-DSA-44 | 5,203,683 | 1.00x | 0.17x | 1,676 | 9,362 | 2,420 |
| ML-DSA-65 | 8,306,367 | 1.60x | 0.28x | 1,676 | 9,372 | 3,309 |
| ML-DSA-87 | 13,442,454 | 2.58x | 0.45x | 1,676 | 9,384 | 4,627 |
| LMS-SHA256-M32-H5 | 23,866,032 | 4.59x | 0.80x | 820 | 3,274 | 1,292 |
| LMS-SHA256-M32-H10 | 29,850,010 | 5.74x | 1.00x | 820 | 3,274 | 1,452 |
| **SLH-DSA-SHA2-128s** | **26,780,376** | **5.15x** | **0.90x** | 3,032 | 84,270 | 7,856 |
| SLH-DSA-SHA2-192s | 45,921,854 | 8.82x | 1.54x | 6,240 | 87,374 | 16,224 |
| SLH-DSA-SHA2-128f | 71,663,534 | 13.77x | 2.40x | 3,768 | 84,114 | 17,088 |
| SLH-DSA-SHAKE-128s | 79,600,560 | 15.30x | 2.67x | 2,952 | 20,274 | 7,856 |
| SLH-DSA-SHAKE-192s | 122,044,672 | 23.45x | 4.09x | 5,000 | 22,160 | 16,224 |
| SLH-DSA-SHAKE-128f | 226,788,944 | 43.58x | 7.60x | 3,672 | 20,118 | 17,088 |

All six SLH-DSA rows pass the accept case and all three negative cases.

Percentages against the existing rows:

| Set | vs ML-DSA-44 | vs LMS-SHA256-M32-H10 |
|---|---:|---:|
| SLH-DSA-SHA2-128s | +415% | **-10%** |
| SLH-DSA-SHA2-192s | +782% | +54% |
| SLH-DSA-SHA2-128f | +1,277% | +140% |

## What the gate says, and why it is more interesting than a speed ranking

Being faster than LMS is not the same as being shippable, and the gate is where
that distinction becomes visible. These are real gate runs, not illustrations:

```
PASS ota_firmware / LMS-SHA256-M32-H10
  ok   verify_latency_ms        1,865.6 <= 2,000.0
  ok   radio_bytes_per_update_extra  1,508 <= 4,096

FAIL ota_firmware / SLH-DSA-SHA2-128s
  ok   verify_latency_ms        1,673.8 <= 2,000.0   (faster)
  FAIL signature_bytes          7,856 > 2,420
  FAIL radio_bytes_per_update_extra  7,888 > 4,096
  FAIL policy_allowlist         SLH-DSA-SHA2-128s not permitted
```

SLH-DSA-SHA2-128s wins on latency and loses on bandwidth. A firmware image update
already costs tens of kilobytes, so a 7.9 KB signature is a rounding error
against it, and where the link is wired the radio budget does not apply at all.
That is why the gate can be run per artifact with a different budget rather than
as one global verdict.

The reverse case is just as informative. LMS-H10 passes at 1,865.6 ms against a
2,000 ms ceiling. It has 7% of headroom, which means a slower link, a busier
boot path or one more verification would breach it. An organisation reading only
"PASS" would not know it is one small change from "FAIL". Reading the headroom
is the point.

## Why this matters more than the ranking

The repo named SLH-DSA-192s as the root anchor and had never measured it. The
gate skipped `verify_at: provisioning` artifacts outright, so a policy-referenced
algorithm sat outside the matrix and nothing failed.

Measuring it, and then completing the matrix with the SHA-2 variants, turned that
into a decision with numbers behind it. Evaluating the anchor is now part of the
gate, with device-resident dimensions marked `n/a` because a bench-provisioned
key never consumes the device's radio or latency budget.

Three latent bugs surfaced the moment the anchor was actually evaluated, all of
the same class, all silently denying an algorithm that passes:

- `require_hash_based` kept only names starting with `LMS`, which deleted
  SLH-DSA from a policy whose only named algorithm was SLH-DSA.
- Policies say `SLH-DSA-192s`; the matrix says `SLH-DSA-SHAKE-192s`. A present
  row read as missing.
- The provisioned artifact was skipped rather than evaluated.

All three have tests now.

## What was actually hard

The port was not the cryptography. The reference code compiled for RV32 almost
unchanged. The work was in the seams:

- **No libc.** The reference needs `memcpy`, `memset`, `memmove` and `memcmp`.
  `firmware/common/ns_mem.h` provides them freestanding, and `-fno-builtin` still
  did not stop clang emitting an external `memset`, so `ns_mem_impl.c` exists.
- **Signing-side symbols.** `sign.c` defines keypair and sign in the same
  translation unit as verify, and they reference `randombytes`. A stub that traps
  satisfies the linker without an RNG on a device that only checks signatures.
- **The exit convention.** Results belong in registers via `ecall`. An invented
  memory-mapped convention produced a store fault after the verifier had already
  completed millions of instructions correctly.

## Two measurement errors worth recording

**The inverted success test.** The first working build reported `a1 = 0xBADD`,
meaning a negative case had been accepted. The verifier was fine and the test was
inverted: the FIPS 205 reference returns `0` on success and negative on failure,
and the check had been written as `rejected == 0`. The rule it argues for is now
enforced: every verifier states its success convention beside the check and the
conformance test asserts both directions.

**Four verifications reported as one.** The harness ran the accept case and three
negative cases in a single image and reported the total as the cost of a
verification, inflating every SHAKE figure by 4x. Counting Keccak permutations is
what caught it: 17,174 for a verify that needs about 2,100. The harness now
measures one verify, and the negatives live behind `NEGATIVE_CHECKS_RUN` for the
image that needs them.

## A correction against the published record

`rvpqc` reports SLH-DSA-SHA2-128f verification at **32,711,903** instructions on
RV32IM (GCC 13.2, `-O2`) and SLH-DSA-SHAKE-128f at **151,970,634**. This work
measures 71,663,534 and 226,788,944 on the same parameter sets, which is 2.2x and
1.5x higher.

Part of that is engine: `rvpqc` counts `instret` under QEMU, this counts
instructions on a Python tracer, and the two agree by construction on
architectural instruction count. Part is toolchain and library: `rvpqc` uses
`slhdsa-c`, this uses the PySPX 0.5.0 portable reference, and `rvpqc` records
that its counts move 1-3% between compilers. Neither factor obviously covers a
2.2x gap, and the honest statement is that the difference is unexplained. The
ratios *within* this matrix are internally consistent and measured on one
toolchain; the absolute numbers should not be compared across the two projects
until that gap is understood.

## Reproducing

```bash
neurosign benchmark          # all eleven rows
```

Vectors are generated with `pyspx.{shake,sha2}_{128s,128f,192s}.generate_keypair`
and checked into `firmware/verify-slhdsa/`. The host build of the same reference
code verifies them, which is how tracer results are isolated from bad vectors.

## What this does not show

- No silicon. This is instruction counting on a tracer.
- The reference implementation is unoptimised by design. A bitsliced 32-bit
  Keccak would cut the SHAKE rows substantially, and an assembly SHA-256 would
  cut the SHA-2 rows. The ordering between families would not change.
- Verify only. Signing SLH-DSA is far more expensive and irrelevant on a device
  that never signs. The `f` variants are faster to sign, which is why they are in
  the matrix at all, but a device that only verifies gains nothing from them.
- Energy figures are `modeled` from per-class instruction counts, like every
  other row.
