"""NeuroSign: post-quantum signature verification for constrained RISC-V devices.

This module is the public API. Everything a user of the package should need is
exported from here; the modules below it are implementation detail and may be
reorganised.

The two things this package exists to do:

1. **Verify a PQC signature on a small device.** `verify` and `measure` build and
   run real freestanding firmware for RV32 and report what it costs.

2. **Refuse to guess.** `gate` decides whether an algorithm choice fits a
   device's flash, RAM, latency and energy budgets, and it fails closed: an
   algorithm nobody has measured does not pass. Costs are `emulated`
   (instruction counts) or `modeled` (energy estimates) and say so.

Typical use::

    from neurosign import gate, measure

    result = measure("sim-rv32")                 # refuses if the tracer is
    verdict = gate("neurosign.yaml", result)     # not conformance-tested

The command line (`python -m neurosign.cli`) is a thin wrapper over these.

A note on the numbers, because it is easy to get this wrong: every cost in this
project is **emulated**, not measured on silicon. The `evidence` module tags each
quantity and the test suite fails the build if a `measured` tag appears without
justification.
"""
from __future__ import annotations

from pathlib import Path

__version__ = "2.0.0"

from .emulate import RunResult, run_elf          # noqa: E402  (registers packages)
from .evidence import Quantity, Range, Tag       # noqa: E402
from .formatting import format_quantity          # noqa: E402

__all__ = [
    "__version__",
    # emulation
    "RunResult", "run_elf",
    # measurement
    "measure", "benchmark", "verify",
    # gate
    "gate", "GateResult", "Finding",
    # evidence
    "Tag", "Quantity", "Range",
    # presentation
    "format_quantity",
    # signed records
    "attest", "verify_attestation", "Ledger",
]


def measure(target: str = "sim-rv32", **kwargs):
    """Measure every supported algorithm on the RV32 tracer.

    Refuses to run at all unless the tracer passes its on-target conformance
    test -- a number from an unverified tracer is worse than no number, because
    it looks authoritative.
    """
    from .bench import measure as _measure

    return _measure(target, **kwargs)


def benchmark(target: str = "sim-rv32", out_dir="docs", **kwargs):
    """Measure and write the cost matrix. Returns the report paths."""
    from .bench import measure as _measure, write_reports

    return write_reports(_measure(target, **kwargs), Path(out_dir))


def gate(config="neurosign.yaml", matrix="docs/verify-cost-matrix.json",
         *, energy=None, policy=None, artifact=None):
    """Check a device profile against measured costs.

    Returns a `GateResult` whose `.ok` is the verdict. Fails closed: an
    algorithm with no measurement does not pass.
    """
    # Import the *module* explicitly: the public function below is also called
    # `gate`, so `from . import gate` would resolve to this function and recurse.
    import importlib

    _gate = importlib.import_module("neurosign.budget")

    matrix_d = _gate.load_matrix(Path(matrix))
    config_d = _gate.load_config(Path(config))
    energy_d = (_gate.load_config(Path(energy)) if energy
                else _gate.load_config(Path("energy") / "generic-rv32.yaml"))
    policy_d = _gate.load_config(Path(policy)) if policy else None

    algs = ([artifact] if artifact else list(config_d.get("artifacts", {})))
    results = []
    skipped = []
    for name in algs:
        spec = config_d["artifacts"].get(name, {})
        # An artifact verified at provisioning never runs on the device, so it
        # has no on-device cost to gate. Including it would fail the whole run on
        # a dimension that does not apply -- the same bug the CLI had, where
        # `root_anchor` (SLH-DSA, provisioned) failed the gate for a missing
        # matrix row that it should never have been asked for.
        if spec.get("verify_at") == "provisioning":
            skipped.append(name)
            continue
        for alg in spec.get("alg", []):
            results.append((name, alg, _gate.evaluate(
                matrix_d, config_d, alg=alg, artifact=name,
                energy_model=energy_d, policy=policy_d)))

    ok = all(r.ok for _, _, r in results) if results else False
    result = _gate.GateResult(
        ok=ok,
        findings=[f for _, _, r in results for f in r.findings],
        failures=[f for _, _, r in results for f in r.failures])
    #: artifacts excluded because they are provisioned, not verified on-device
    result.skipped = skipped
    return result


def verify(level: str = "44") -> RunResult:
    """Build and run the ML-DSA verifier for one FIPS 204 level."""
    import tempfile

    from .emulate import run_elf as _run
    from .toolchain import mldsa_image

    with tempfile.TemporaryDirectory() as td:
        return _run(mldsa_image(str(level)).compile(Path(td) / "verify.elf"))


def attest(subject: dict, key_path) -> dict:
    """Wrap a subject in a signed DSSE envelope."""
    from . import dsse

    return dsse.wrap(subject, key_path=key_path)


def verify_attestation(envelope: dict, pubkey_path) -> tuple[bool, str]:
    """Verify a DSSE envelope. Returns (ok, reason)."""
    from . import dsse

    return dsse.verify(envelope, pubkey_path=pubkey_path)


def __getattr__(name):
    # `Ledger` is a small wrapper so callers do not need to know that the chain
    # lives in a JSONL file and the hash is over canonical JSON.
    if name == "Ledger":
        from .ledger import Ledger

        return Ledger
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
