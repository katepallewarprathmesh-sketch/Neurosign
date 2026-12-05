<div align="center">

# NEUROSIGN

### Post-quantum signature verification that provably fits your RISC-V device.

[![License: Apache 2.0](https://img.shields.io/badge/license-Apache--2.0-77e3bd)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-41%20passing-77e3bd)](#development)
[![Standards](https://img.shields.io/badge/standards-FIPS%20204%20%C2%B7%20RFC%208554-77e3bd)](#what-it-does)

</div>

## What it does

You are choosing a signature scheme for a device with very little flash, RAM and
battery. Post-quantum signatures are much bigger and slower than the ones in use
today, so guessing is expensive.

NeuroSign measures what each scheme actually costs, compares that against your
device limits, and gives you a verdict you can act on. It builds real firmware,
runs it on a RISC-V tracer, and reports every number with the evidence behind it.

It runs on your machine, needs no hardware, and gives you an answer in under a
minute.

| Scheme | Standard | Used for |
|---|---|---|
| ML-DSA | FIPS 204 | firmware and model signatures |
| LMS | RFC 8554 / SP 800-208 | firmware signing with a hash based scheme |

## Install

```bash
git clone https://github.com/katepallewarprathmesh-sketch/Neurosign
cd Neurosign
pip install pyyaml pyelftools ziglang cryptography xoflib
pip install -e .
```

Python 3.11 or later. The RISC-V compiler ships as a pip package, so there is no
toolchain to install, no QEMU, and no board required.

## Try it

```bash
neurosign conformance    # is the tracer trustworthy?
neurosign benchmark      # measure every scheme, about a minute
neurosign gate           # compare against your device budgets
```

Check one artifact, and write SARIF for a pull request:

```bash
neurosign gate --artifact model_graph
neurosign gate --artifact ota_firmware \
    --policy policies/ota-firmware.yaml --sarif out.sarif
```

In Python:

```python
import neurosign as ns

r = ns.verify("44")
print(r.describe())          # accept, 5,203,683 instructions, 1,676 B peak stack

verdict = ns.gate()
print(verdict.ok, [f.dimension for f in verdict.failures])
```

`gate` exits `0` on pass, `1` on a budget breach, and `3` when it could not
measure. There is no exit code for "probably fine".

## How it works

<p align="center">
  <img src="assets/architecture.png" alt="NeuroSign architecture: inputs are a device profile, an optional org policy and a candidate artifact. These are built into real RV32 firmware, measured by an instruction tracer, and turned into a cost matrix. Seven checks evaluate that against the profile and produce a pass, a fail, or a could-not-measure verdict. Verdicts leave as SARIF, a signed DSSE attestation, an append-only ledger entry, or a JSON and CSV matrix." width="100%">
</p>

1. **Build.** A small freestanding C verifier is compiled for RISC-V. No libc, no
   heap, no keys. Verify only.
2. **Measure.** An RV32 instruction tracer executes the real image and counts
   instructions, peak stack, static RAM, code size and latency.
3. **Evaluate.** Your budgets and your organisation policy are checked against
   the measured matrix. Anything over budget fails.
4. **Report.** Verdicts leave as SARIF, a signed attestation, or a ledger entry.

## Provenance on every number

This is the part that makes the results usable in a design review. Every quantity
carries the strength of its own evidence.

| Tag | Means |
|---|---|
| `measured` | from real silicon |
| `emulated` | counted by executing real firmware on the tracer |
| `modeled` | derived from a published energy figure |
| `vendor` | taken from a datasheet or a standard |

You never have to ask where a number came from or open another document to find
out. The gate result, the SARIF annotation and the cost matrix all carry it.

## Built to fail closed

A gate that guesses is worse than no gate, so every uncertain path resolves to a
failure rather than a pass:

- **No measurement, no pass.** An algorithm with no matrix row fails with
  `measurement_present`.
- **Stale matrix, no pass.** The cost matrix carries a schema version, and the
  gate refuses one it does not understand.
- **Wrong clock, no pass.** The energy model is derived from the profile's
  `device` key, so a profile is never gated against the wrong clock by omission.
- **Every budget is enforced.** A test asserts that every key under `budgets:` is
  actually checked, so no budget can quietly become documentation.
- **The measuring instrument is tested.** No number is emitted until the tracer
  passes its on-target self test: 8 primitive checks running as real firmware.

## Verified results

Accept path on RV32IMAC at 16 MHz:

| Scheme | Instructions | Peak stack | Code | Latency |
|---|---:|---:|---:|---:|
| ML-DSA-44 | 5,203,683 | 1,676 B | 9,362 B | 325 ms |
| ML-DSA-65 | 8,306,367 | 1,676 B | 9,372 B | 519 ms |
| ML-DSA-87 | 13,442,454 | 1,676 B | 9,384 B | 840 ms |
| LMS-SHA256-M32-H5 | 23,866,032 | 820 B | 3,274 B | 1,492 ms |
| LMS-SHA256-M32-H10 | 29,850,010 | 820 B | 3,274 B | 1,866 ms |

At 160 MHz, ML-DSA-44 verifies in **32.5 ms** with **1,676 bytes of stack**. That
fits a boot path on a sub-milliwatt sensor part.

Host crypto is bit-exact against the reference implementations: RFC 8032 Ed25519
vector 1, RFC 8554 Appendix F TC1, FIPS 204 parameter whitelisting, and an
exhaustive `decompose` sweep. Tampered inputs are rejected across every parameter
set.

## Policy as code

Budgets tell you what fits. Policy tells you what is allowed. They are separate
on purpose, so one organisation can change its rules without touching a device
definition.

```bash
neurosign gate --policy policies/ota-firmware.yaml
```

A policy can require a hash based scheme for firmware, set a minimum signature
size, or restrict an artifact to an approved list. Dimensions are only evaluated
when you supply a policy, so nothing is assumed to pass.

## Wire it into CI

`action/action.yml` wraps the gate for GitHub Actions. It measures, evaluates
policy, and uploads SARIF so a failure appears as an annotation on the pull
request with the exact dimension that breached.

## Run it in seconds on any clock

The energy model is a file. Point the profile at a different device and the gate
re-evaluates latency and energy against that clock and power envelope. A 160 MHz
core and a 16 MHz core give verdicts from the same measured instruction counts.

## Development

```bash
git clone https://github.com/katepallewarprathmesh-sketch/Neurosign
cd Neurosign
pip install pyyaml pyelftools ziglang cryptography xoflib
pip install -e .
python3 tests/run_tests.py
```

41 tests, 0 failed. Lint clean under `ruff --select F,E9`.

## More

- [LICENSE](LICENSE), Apache 2.0
- `docs/verify-cost-matrix.md`, the full cost matrix with every evidence tag
- `assets/architecture.svg`, the editable source of the diagram above (`python3 tools/render_arch.py` re-renders the PNG)
