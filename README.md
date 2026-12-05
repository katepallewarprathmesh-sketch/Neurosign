<div align="center">

# NEUROSIGN

### Check whether a post-quantum signature fits on a small RISC-V chip, before you ship it.

[![License: Apache 2.0](https://img.shields.io/badge/license-Apache--2.0-77e3bd)](LICENSE)

</div>

## What it does

You are choosing a signature scheme for a device with very little flash, RAM and
battery. Post-quantum signatures are much bigger and slower than the ones we use
today, and it is easy to pick one that does not fit.

NeuroSign measures what each scheme actually costs, then compares that against
your device limits and tells you pass or fail.

It reads your device profile, runs real firmware on a RISC-V tracer, and gives
you a verdict you can act on. It runs on your own machine.

Two schemes are supported.

| Scheme | Standard | Used for |
|---|---|---|
| ML-DSA | FIPS 204 | firmware and model signatures, the general purpose choice |
| LMS | RFC 8554 / SP 800-208 | firmware signing where a hash based scheme is required |

## Install

```bash
git clone https://github.com/katepallewarprathmesh-sketch/Neurosign
cd Neurosign
pip install pyyaml pyelftools ziglang cryptography xoflib
```

`ziglang` provides the RISC-V compiler. `xoflib` is used by the vendored ML-DSA
reference code. Python 3.11 or later.

You do not need a RISC-V toolchain, a board, or QEMU.

## Try it

```bash
neurosign conformance                 # is the tracer trustworthy?
neurosign benchmark                   # measure every scheme, about a minute
neurosign gate                        # compare against your device budgets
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

```
     inputs                  checks                  output
 ┌──────────────┐      ┌──────────────────┐      ┌──────────────┐
 │ firmware     │─────▶│  measure cost    │─────▶│   verdict    │
 │ (real RV32)  │      │  matrix          │      │  pass / fail │
 └──────────────┘      └──────────────────┘      └──────────────┘
                              │
                       instructions, stack,
                       flash, latency, energy
```

1. Build real firmware. There is a small freestanding C verifier for each scheme.
   It is compiled to RISC-V and contains no libc, no heap and no keys. Verify
   only.
2. Run it. A RISC-V instruction tracer executes the image and counts what it
   does.
3. Compare. Your budgets live in `neurosign.yaml`. Over budget is a failure.

## Reading the output

```
PASS ota_firmware / LMS-SHA256-M32-H10
  ok   verify_peak_ram                                   820 <=     40,960  [emulated]
  ok   verify_latency_ms                              1,865.6 <=    2,000.0  [emulated]
  ok   policy_allowlist                                 yes    permitted  [vendor]
```

Each line reads **name, measured, budget, evidence**. The word in brackets is
where the number came from.

| Tag | Means |
|---|---|
| `emulated` | counted by running real firmware on the tracer |
| `modeled` | calculated from a published energy figure |
| `vendor` | taken from a datasheet or a standard |
| `measured` | from real silicon, not used anywhere in this repository yet |

## The one check that needs extra setup

Most checks work from the measured matrix. One does not.

**Policy checks need a policy.** A resource budget tells you whether a scheme
fits. It does not tell you whether your organisation is allowed to ship it.
ML-DSA-44 fits every budget here in 325 ms and is still denied for firmware if
policy requires a hash based scheme.

So policy is a separate file, and it is optional. If you do not point the gate at
a policy, those dimensions are not evaluated rather than assumed to pass.

```bash
neurosign gate --policy policies/ota-firmware.yaml
```

## Real results

Measured accept path, 16 MHz RV32IMAC. All `emulated`.

| Scheme | Instructions | Peak stack | Code | Latency |
|---|---:|---:|---:|---:|
| ML-DSA-44 | 5,203,683 | 1,676 B | 9,362 B | 325 ms |
| ML-DSA-65 | 8,306,367 | 1,676 B | 9,372 B | 519 ms |
| ML-DSA-87 | 13,442,454 | 1,676 B | 9,384 B | 840 ms |
| LMS-SHA256-M32-H5 | 23,866,032 | 820 B | 3,274 B | 1,492 ms |
| LMS-SHA256-M32-H10 | 29,850,010 | 820 B | 3,274 B | 1,866 ms |

The trade-off is a decision, not a finding. ML-DSA-44 fits every resource budget
comfortably and is much faster, but it is not hash based. LMS-H10 satisfies a
hash based firmware policy, but costs six times the instructions and is stateful
on the signing side. Both are reported. Neither is recommended by the tool.

## Not measured on hardware

Nothing here has run on silicon. Every figure is `emulated` from a tracer or
`modeled` from a spreadsheet, and the tags say so. The test suite fails if a
`measured` tag appears without justification.

The energy model is a spreadsheet, not a measurement. Treat microjoule figures as
order of magnitude.

## Development

```bash
git clone https://github.com/katepallewarprathmesh-sketch/Neurosign
cd Neurosign
pip install pyyaml pyelftools ziglang cryptography xoflib
python3 tests/run_tests.py
```

38 tests, 0 failed.

## More

- [LICENSE](LICENSE), Apache 2.0
- `docs/verify-cost-matrix.md`, the full cost matrix with every evidence tag
