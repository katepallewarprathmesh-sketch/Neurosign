# NeuroSign

Check whether a post-quantum signature scheme actually fits on a small
RISC-V chip — before you ship it.

Small devices have very little flash, RAM and battery. Post-quantum signatures
are much bigger and slower than the ones we use today, and it is easy to pick
one that does not fit. NeuroSign measures what each scheme really costs, then
compares that against the limits of your device and tells you pass or fail.

It supports two schemes:

| Scheme | Standard | Used for |
|---|---|---|
| ML-DSA | FIPS 204 | firmware and model signatures, the general-purpose choice |
| LMS | RFC 8554 / SP 800-208 | firmware signing where a hash-based scheme is required |

---

## Contents

- [How it works](#how-it-works)
- [Requirements](#requirements)
- [Install](#install)
- [Quick start](#quick-start)
- [Reading the output](#reading-the-output)
- [What the numbers mean](#what-the-numbers-mean)
- [Using it as a library](#using-it-as-a-library)
- [Using it in CI](#using-it-in-ci)
- [The ledger and dashboard](#the-ledger-and-dashboard)
- [Real results](#real-results)
- [Project layout](#project-layout)
- [Limitations](#limitations)
- [Licence](#licence)

---

## How it works

```
        ┌──────────────┐     ┌──────────────┐     ┌──────────────┐
        │  firmware    │────▶│   measure    │────▶│   compare    │
        │  (RV32)      │     │  cost matrix │     │   vs budgets │
        └──────────────┘     └──────────────┘     └──────┬───────┘
              real C code          instructions,          │
              for each scheme      RAM, flash, time     pass / fail
                                                          │
                                              ┌───────────┴───────────┐
                                              │ sign it, log it, show │
                                              └───────────────────────┘
```

1. **Build real firmware.** There is a small freestanding C verifier for each
   scheme. It is compiled to RISC-V and contains no libc, no heap and no
   secret keys — verification only.
2. **Run it.** A RISC-V instruction tracer executes the image and counts what it
   does: instructions, peak stack, static RAM, code size.
3. **Compare.** Your device budgets live in `neurosign.yaml`. Anything over
   budget is a failure. An organisation policy file can add rules such as "firmware
   must use a hash-based scheme".
4. **Record.** Results can be signed, written to an append-only ledger, emitted
   as SARIF for pull requests, and shown on a static dashboard.

## Requirements

| Need | Why |
|---|---|
| Python 3.11 or newer | runs the tooling |
| `pip` packages | see [Install](#install) |
| Roughly 60 seconds | a full measurement run |
| No hardware | everything runs on the host |

You do **not** need a RISC-V toolchain, a board, or QEMU. The compiler ships as a
pip package.

## Install

```bash
git clone https://github.com/katepallewarprathmesh-sketch/Neurosign.git
cd Neurosign

python3 -m pip install pyyaml pyelftools ziglang cryptography xoflib
```

`ziglang` provides the RISC-V C compiler. `xoflib` is needed by the vendored
ML-DSA reference code. For the database checks you also need PostgreSQL
(`initdb`, `pg_ctl`, `psql`) on your PATH.

## Quick start

Three commands, about a minute:

```bash
# 1. Check that the tracer is trustworthy (must pass before anything else)
python3 -m neurosign.cli conformance

# 2. Measure every scheme
python3 -m neurosign.cli benchmark

# 3. Compare against your device budgets
python3 -m neurosign.cli gate
```

Step 3 exits with `0` if everything fits, `1` if a budget is breached, and `3`
if it could not measure. **There is no exit code for "probably fine".**

Check one artefact at a time, and write SARIF for a pull request:

```bash
python3 -m neurosign.cli gate --artifact model_graph
python3 -m neurosign.cli gate --artifact ota_firmware \
    --policy policies/ota-firmware.yaml --sarif out.sarif
```

## Reading the output

```
PASS ota_firmware / LMS-SHA256-M32-H10
  ok   verify_peak_ram                                   820 <=     40,960  [emulated]
  ok   verify_latency_ms                              1,865.6 <=    2,000.0  [emulated]
  ok   policy_allowlist                                 yes    permitted  [vendor]

FAIL ota_firmware / ML-DSA-44
  ... every resource budget ok ...
  FAIL policy_allowlist                                   no       denied  [vendor]
         ML-DSA-44 not permitted for ota_firmware; allowed: LMS-SHA256-M32-H10
```

Read each line as **`name  measured <= budget  [evidence]`**. The word in
brackets is the honest provenance of the number:

| Tag | Means |
|---|---|
| `emulated` | counted by running real firmware on the tracer |
| `modeled` | calculated from a published energy figure, not measured |
| `vendor` | taken from a datasheet or standard |
| `measured` | from real silicon — **not used anywhere in this repository yet** |

## What the numbers mean

There are seven checks per artefact:

| Check | Question it answers |
|---|---|
| `verify_peak_ram` | how much stack does one verification need? |
| `verify_working_ram_total` | stack plus static RAM together |
| `signature_bytes` | how big is the signature on the wire? |
| `code_bytes_emitted` | how much flash does the verifier occupy? |
| `radio_bytes_per_update_extra` | how much extra data does an OTA update carry? |
| `verify_latency_ms` | how long does verification take? |
| `battery_life_impact_pct` | what does that do to battery life, at your event rate? |

Energy is scaled by `events_per_day` from your config, because the same
verification cost is irrelevant at one event a day and decisive at a thousand.

Two rules the tool follows, both deliberate:

- **A missing measurement is a failure, not a pass.** If a scheme was never
  measured, the gate fails with `measurement_present`. "We could not measure it"
  is not "it fits".
- **Every budget must be enforced.** A test asserts that every key under
  `budgets:` is actually checked. A budget nobody reads is worse than none,
  because it implies coverage that does not exist.

## Using it as a library

```python
import neurosign as ns

r = ns.verify("44")          # build and run the ML-DSA-44 verifier
print(r.describe())          # accept, 5,203,683 instructions, 1,676 B peak stack

matrix = ns.measure("sim-rv32")   # every scheme; refuses if the tracer is untrusted
verdict = ns.gate()               # compare against neurosign.yaml
print(verdict.ok, [f.dimension for f in verdict.failures])
```

Only the top-level package is public API: `verify`, `measure`, `benchmark`,
`gate`, `Ledger`. Everything below it is internal and may move.

## Using it in CI

`action/action.yml` wraps the gate for GitHub Actions. It runs the measurement,
evaluates the policy, and uploads SARIF so failures appear as annotations on the
pull request instead of as a red X with no explanation.

## The ledger and dashboard

Each result can be signed (DSSE / Ed25519) and appended to a hash-chained
ledger. Editing or deleting any entry breaks the chain, and a verifier reports
the first entry where it breaks.

- `db/schema.sql` — tables, row-level security, append-only triggers, chain verifier
- `neurosign/cli.py attest`, `verify-attest`, `ledger` — sign and check locally
- `web/` — a static, dependency-free dashboard for reading the ledger

The dashboard is built, not committed: `web/tools/build.py` injects the project
URL and publishable key from environment variables. Committing build output would
let the deployed page drift from its template.

## Real results

Measured accept path, 16 MHz RV32IMAC, all `emulated`:

| Scheme | Instructions | Peak stack | Static RAM | Code | Latency |
|---|---:|---:|---:|---:|---:|
| ML-DSA-44 | 5,203,683 | 1,676 B | 28,848 B | 9,362 B | 325 ms |
| ML-DSA-65 | 8,306,367 | 1,676 B | 30,376 B | 9,372 B | 519 ms |
| ML-DSA-87 | 13,442,454 | 1,676 B | 32,336 B | 9,384 B | 840 ms |
| LMS-SHA256-M32-H5 | 23,866,032 | 820 B | 1,439 B | 3,274 B | 1,492 ms |
| LMS-SHA256-M32-H10 | 29,850,010 | 820 B | 1,599 B | 3,274 B | 1,866 ms |

The interesting part is the trade-off, which is a decision rather than a
finding:

- **ML-DSA-44** fits every resource budget comfortably and takes 325 ms — but
  it is not hash-based.
- **LMS-SHA256-M32-H10** satisfies a hash-based firmware policy — but costs
  1,866 ms, needs 29.9 million instructions, and is stateful on the signing side.

Under `policies/ota-firmware.yaml`, ML-DSA-44 is denied for OTA firmware for that
reason alone. Both results are reported; neither is recommended by the tool.

Test status: **38 passed, 0 failed** (`python3 tests/run_tests.py`), and
**13 of 13** database checks (`bash tests/db_verify.sh`).

The test suite counts only checks it actually enforces. Four of these once
returned a `(passed, detail)` tuple to a `main()` that ignored it, so they printed
nothing and could never fail the run. Wiring them up immediately exposed a real
bug: the gate rejected an unmeasured algorithm but recorded the rejection in
`findings` while leaving `failures` empty, so anything reading the failure list
saw "no problems" on the one path where the gate refuses to proceed.

## Project layout

```
firmware/          freestanding C verifiers and the on-target self-test
neurosign/         Python: measurement, gate, signing, ledger, CLI
neurosign/toolchain.py   the only place the RISC-V build command lives
neurosign/emulate/       RV32 tracer, behind a small facade
action/            GitHub Action
db/                PostgreSQL / Supabase schema and checks
web/               ledger dashboard
docs/              measurements, cost matrix, current state
energy/            energy model inputs
neurosign.yaml     device budgets
policies/          organisation policy files
tests/             test suite and database checks
```

## Limitations

Read these before trusting a number:

- **Nothing has run on silicon.** Every figure is `emulated` or `modeled`. The
  test suite fails if a `measured` tag appears without justification.
- **The energy model is a spreadsheet**, not a measurement. Treat microjoule
  figures as order-of-magnitude.
- **The tracer is gated, not trusted.** It had four defects that produced
  plausible-looking wrong answers, which is why the conformance test runs before
  every measurement and why no number is emitted without it.
- **`verify_working_ram_total`** compares stack plus static against one budget.
  A real linker script may put those arrays somewhere the verifier cannot use.
- **The verifier is not re-entrant.** Working polynomials are `static`. Fine for
  a single boot or OTA check, wrong for concurrent use.
- **LMS is stateful** on the signing side. This project only verifies.
- **The old 50 ms budget was wrong.** It came from an unmeasured assumption; the
  real ML-DSA-44 cost is 325 ms. Budgets in `neurosign.yaml` now come from
  measurement.

## Licence

Apache-2.0, see `LICENSE`. The vendored `dilithium_py/` keeps its original
licence.
