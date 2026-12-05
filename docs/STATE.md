# State

Last updated: 2026-12-05. **37 host tests pass. Database schema verified 13/13
against real PostgreSQL 17 and applied live to Supabase.**

## What changed, and why it matters

### The tracer was silently wrong, four ways

Every previously published cost figure in this project was invalid. The tracer
had defects that produced *plausible* output rather than crashes, so nothing
looked broken:

| # | defect | effect |
|---|---|---|
| 1 | writes to `x0` honoured | LLVM emits `lw zero, -12(s0)` to fault-probe a stack slot; afterwards every `li rd, K` read garbage |
| 2 | OP decoder reused `f3` as the internal opcode, then remapped SUB→1 and SRA→7, colliding with SLL and OR | every ALU op from XOR upward ran as the one below it; **Keccak is almost all XOR**, so every hash was wrong |
| 3 | compressed (RVC) register-group table used the same stale numbering | `C.OR` dispatched as a branch opcode |
| 4 | OR and AND swapped (`f3=6` is OR, not AND) | rotate-xor chains wrong |

Fixed. The permanent defence is `tests/harness/tracer_conformance.py`, which
runs an eight-check on-target self-test before the benchmark will emit a number
(`bench.TracerNotConformant`). It runs first in the suite.

### The accept/reject ABI was inverted

`a0` is the verifier's return value; **1 = accept, 0 = reject**. The harness
asserted `exit_code == 0` and called it success, so every *rejecting* image was
recorded as passing and "measured" the cost of bailing out early. Real costs are
19-26x higher. Now asserted as `a0 == 1` **and** `a1 == 0xACCEC7` (the
firmware's own self-check word), so a path that skips verification cannot pass.

### A self-test that could not fail

`firmware/selftest/main.c` compared digests against compile-time constants; at
`-O2` GCC folded the comparisons away, ran zero checks and left `a0 = 0`, which
reads as "everything passed". Every input now derives from a `volatile` seed, and
`a1` reports how many checks actually ran. Fewer than eight is a failure.

### The v1 budget was unachievable

v1 budgeted `verify_latency_ms: 50`, derived from the bogus 274,611-instruction
figure. ML-DSA-44's real accept path is 325 ms at 16 MHz. v2 budgets 2000 ms and
documents every algorithm's latency so the number can be re-litigated if
verification moves onto the boot path.

### LMS typecodes

`LMS_SHA256_M32_H10` is typecode **6**, not 10. RFC 8554 §5.1 numbers them
contiguously 5,6,7,8,9 for heights 5,10,15,20,25. The old check rejected every
H10 signature — the most common firmware-signing parameter set.

## Current verified numbers

On-target self-test under the tracer: `fails mask = 0x00, checks = 8,
483,335 instructions`.

| algorithm | instructions | peak stack | static RAM | code | verdict |
|---|---:|---:|---:|---:|---|
| ML-DSA-44 | 5,203,683 | 1,676 B | 28,848 B | 9,362 B | accept |
| ML-DSA-65 | 8,306,367 | 1,676 B | 30,376 B | 9,372 B | accept |
| ML-DSA-87 | 13,442,454 | 1,676 B | 32,336 B | 9,384 B | accept |
| LMS-SHA256-M32-H5 | 23,866,032 | 820 B | 1,439 B | 3,274 B | accept |
| LMS-SHA256-M32-H10 | 29,850,010 | 820 B | 1,599 B | 3,274 B | accept |

All tagged `emulated`; energy `modeled`. **No `measured` figures exist.**

## Open decision, deliberately not resolved in code

`policies/ota-firmware.yaml` follows SP 800-208 / CNSA 2.0 and requires a
hash-based scheme for firmware. Under that policy the gate **denies ML-DSA-44**
even though it fits every resource budget, and **accepts LMS-H10**:

```
FAIL ota_firmware / ML-DSA-44         policy_allowlist: no (denied)
PASS ota_firmware / LMS-SHA256-M32-H10
```

That is a real trade-off, not a bug:

* LMS-H10 is policy-compliant but takes **1,866 ms** to verify and is
  **stateful on the signing side** — a signing host that loses its leaf counter
  can reuse a one-time key and fail catastrophically.
* ML-DSA-44 is **325 ms** and stateless, but is not hash-based.

Whoever owns the policy has to pick. The mechanism to express either choice
exists and is tested (`test_policy_layer`).

## Done

* crypto: ML-DSA (FIPS 204, param whitelist), LMS (RFC 8554, TC1 Kc+root),
  Ed25519 (RFC 8032), SHA-256/SHAKE — host-verified, `-fsanitize=undefined` clean
* freestanding RV32 firmware for all five parameter sets
* RV32IMAC tracer + conformance gate + `probe_*` ISA harness
* `bench.py` measurement → `docs/verify-cost-matrix.{csv,json,md}`
* `gate.py` with per-dimension evidence tags, fail-closed on missing
  measurement, event-rate-weighted energy, policy layer
* `dsse.py` signed attestations (PAE-correct, tamper-tested)
* `ledger.py` hash chain (edit- and truncation-detecting)
* `sarif.py` + `action/action.yml` for CI annotations
* `cli.py` with stable exit codes (0 pass / 1 breach / 3 no measurement)
* `db/schema.sql` — RLS, append-only trigger, `ns_verify_chain()`, audited grants
* `web/` — dependency-free dashboard, deployed to Vercel
* 37 host tests, 13 database checks

## Not done

* **No silicon measurement.** `measured` tags remain unused; the energy model is
  a spreadsheet.
* The Vercel deployment sits behind Vercel Authentication (`ssoProtection` is
  `all_except_custom_domains`), so the public URL prompts for a Vercel login.
  Add a custom domain or relax the setting to make it genuinely public.
* SLH-DSA is listed in the root-anchor policy but has no verifier here.
* The verifier is not re-entrant (static working polynomials).
* No DSSE signature is stored in the ledger yet: entries carry the *hash* of the
  gate result, not the signed envelope. Wiring `attest` output into
  `ledger append` is the natural next step.
