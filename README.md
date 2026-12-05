# NeuroSign

Post-quantum signature verification for constrained RISC-V edge devices — and a
gate that refuses to let a profile ship when it does not fit.

The device side is a freestanding C verifier for **ML-DSA (FIPS 204)** and
**LMS (RFC 8554)**. The developer side is a budget gate, a signed attestation, a
tamper-evident ledger, and a dashboard.

---

## What is actually true here

Read this before quoting any number in this repository.

* **Nothing has run on silicon.** Every cost figure in `docs/` is tagged
  `emulated` (instruction counts from a tracer) or `modeled` (energy from a
  spreadsheet model). There is no `measured` row, and the test suite fails the
  build if one appears without justification.
* **The tracer is gated, not trusted.** `tests/harness/tracer_conformance.py`
  runs an eight-check self-test on the target image before the benchmark will
  emit a single number. It exists because the tracer had four defects that
  produced plausible-looking wrong answers — see `docs/measurements.md`.
* **The budget in `neurosign.yaml` is derived from measurement, not aspiration.**
  v1 budgeted a 50 ms verify. The real accept-path cost of ML-DSA-44 at 16 MHz is
  325 ms. v1 would have shipped a profile no algorithm can satisfy.

## Verified results

Host test suite — **38 passed, 0 failed**:

```bash
python3 tests/run_tests.py
```

On-target self-test (`firmware/selftest/main.c`, 8 checks, run under the tracer):

```
fails mask = 0x00, checks = 8, 483,335 instructions
  sha256(abc) · shake128 empty · shake256 empty · shake128 400B ·
  shake incremental · barrett mod q · ntt roundtrip · decompose
```

Accept-path verification (`a0 = returns 1`, `a1 = 0xACCEC7` self-check word):

| algorithm | instructions | peak stack | verdict |
|---|---:|---:|---|
| ML-DSA-44 | 5,203,683 | 1,676 B | accept |
| ML-DSA-65 | 8,306,367 | 1,676 B | accept |
| ML-DSA-87 | 13,442,454 | 1,676 B | accept |
| LMS-SHA256-M32-H5 | 23,866,032 | 820 B | accept |
| LMS-SHA256-M32-H10 | 29,850,010 | 820 B | accept |

Host-side crypto is bit-exact against the reference implementations: RFC 8032
Ed25519 vector 1, RFC 8554 Appendix F TC1 (Kc + root), FIPS 204 parameter
whitelisting, and an exhaustive `decompose` sweep.

Database schema — **13/13 checks** against real PostgreSQL 17
(`tests/db_verify.sh`), plus applied live to Supabase.

## Layout

```
firmware/common/        freestanding C: ML-DSA verify, SHAKE/SHA-256, LMS verify
firmware/verify-mldsa/  -44/-65/-87 verify images
firmware/verify-lms/    -h5/-h10 verify images + bundled vectors
firmware/selftest/      on-target self-test (the tracer's gate)
neurosign/crypto/       Python reference implementations + vendored dilithium-py
neurosign/emulate/      RV32IMAC instruction tracer
neurosign/bench.py      measurement + cost matrix
neurosign/gate.py       the budget gate
neurosign/dsse.py       signed attestations (DSSE / Ed25519)
neurosign/ledger.py     append-only hash chain
neurosign/sarif.py      SARIF 2.1.0 output
neurosign/cli.py        command line
action/                 GitHub Action wrapping the gate
db/                     Supabase schema, RLS, chain verifier, audit notes
web/                    ledger dashboard (static, no dependencies)
docs/                   measurements, cost matrix, state
```

## Usage

```bash
# 1. Is the tracer trustworthy?
python3 -m neurosign.cli conformance

# 2. Measure (takes ~1 min; refuses to run if step 1 fails)
python3 -m neurosign.cli benchmark

# 3. Gate a device profile
python3 -m neurosign.cli gate

# 4. Sign the result
python3 -m neurosign.cli attest --artifact ota_firmware --alg ML-DSA-44 \
    --key key.pem --out att.json
python3 -m neurosign.cli verify-attest att.json --pubkey key.pub.pem
```

`gate` exits `0` pass, `1` budget breach, `3` could not measure (never a pass).
`--sarif out.sarif` produces annotations for a pull request; `action/action.yml`
wires that into CI.

Sample gate output (`neurosign gate --artifact ota_firmware`):

```
PASS ota_firmware / LMS-SHA256-M32-H10
  ok   verify_peak_ram                                   820 <=     40,960  [emulated]
  ok   verify_working_ram_total                         2,419 <=     40,960  [emulated]
  ok   signature_bytes                                  1,452 <=      2,420  [emulated]
  ok   code_bytes_emitted                               3,274 <=  2,097,152  [emulated]
  ok   radio_bytes_per_update_extra                     1,508 <=      4,096  [emulated]
  ok   verify_latency_ms                              1,865.6 <=    2,000.0  [emulated]
  ok   battery_life_impact_pct                    1.251e-06 <=        0.5  [modeled]
  ok   policy_allowlist                                 yes    permitted  [vendor]

FAIL ota_firmware / ML-DSA-44
  ... every resource budget ok ...
  FAIL policy_allowlist                                   no       denied  [vendor]
         ML-DSA-44 not permitted for ota_firmware; allowed: LMS-SHA256-M32-H10
```

## The gate

The point of the product. Three properties it holds deliberately:

1. **Every dimension carries its own evidence tag**, so a reviewer can tell an
   emulated number from a modeled one without opening another document.
2. **A missing measurement fails closed.** No matrix row for an algorithm means
   the gate fails with `measurement_present`, because "we could not measure it"
   is not "it fits".
3. **No budget is documentation.** `test_gate_enforces_every_budget` asserts that
   every key under `budgets:` in `neurosign.yaml` is actually checked. A budget
   nobody reads is worse than no budget, because it implies coverage.

Energy is multiplied by the configured `events_per_day`, because a 100 µJ verify
is irrelevant at 0.01 events/day and decisive at 1000/day. v1's
`wake_energy_uj`-per-inference framing hid that.

## Cryptography

No custom primitives. ML-DSA follows FIPS 204 with a parameter whitelist
(`NS_PARAM_SETS`) that rejects non-standard `(k, l, τ, ω, γ1, γ2, η)` tuples
unless explicitly overridden; the Python side vendors `dilithium-py`. LMS follows
RFC 8554 with the correct tree-height typecodes (5, 6, 7, 8, 9 — **not** 5, 10,
15, 20, 25), verified against Appendix F TC1.

The verifier is freestanding: no libc, no heap, no libcalls (64-bit reduction
uses Barrett arithmetic rather than pulling in `__moddi3`).

## Known limitations

* `verify_working_ram_total` compares stack + static against one budget. A real
  linker script may place static arrays in a memory the verifier cannot use.
* The verifier is **not re-entrant** — working polynomials are `static`.
  Deliberate for a single-shot boot/OTA check; wrong for concurrent use.
* The energy model (`energy/generic-rv32.yaml`) is a spreadsheet, not a
  measurement. Treat the µJ figures as order-of-magnitude.
* LMS is stateful on the signing side; this project only verifies.
* The Vercel deployment is behind Vercel Authentication (project
  `ssoProtection`), so the public URL prompts for a Vercel login. The page
  itself is static and dependency-free and works when served from `web/`.

## Licence

Vendored `dilithium_py/` retains its original licence. Everything else: see
`LICENSE`.
