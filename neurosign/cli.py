#!/usr/bin/env python3
"""neurosign -- decide whether a PQC signature scheme fits a constrained device.

Commands
--------
  benchmark   Measure every algorithm on the RV32 tracer and write the cost
              matrix. Refuses to run if the tracer fails conformance.
  gate        Check a `neurosign.yaml` profile against the cost matrix.
  conformance Verify that the tracer itself is trustworthy.
  attest      Emit a DSSE-wrapped, signed attestation for a gate result.
  verify-attest  Re-verify an attestation bundle offline.
  ledger      Inspect or verify the append-only signing ledger.

Exit codes (stable; the CI action depends on them):
  0  pass
  1  gate failed -- at least one budget dimension breached
  2  usage or input error
  3  could not measure (e.g. tracer not conformant) -- NOT a pass
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from neurosign import bench, budget as gate  # noqa: E402

EXIT_OK, EXIT_GATE_FAIL, EXIT_USAGE, EXIT_NO_MEASUREMENT = 0, 1, 2, 3


def cmd_benchmark(args: argparse.Namespace) -> int:
    try:
        result = bench.measure("sim-rv32", log=lambda m: print(m, file=sys.stderr))
    except bench.TracerNotConformant as exc:
        print(f"error: {exc}", file=sys.stderr)
        return EXIT_NO_MEASUREMENT
    csv_path, md_path = bench.write_reports(result, ROOT / "docs")
    print(f"wrote {csv_path}")
    print(f"wrote {md_path}")
    if args.quiet:
        return EXIT_OK
    for row in result.rows:
        instr = int(row.verify_instructions.value.typ) if row.verify_instructions else 0
        stack = int(row.peak_stack_bytes.value.typ) if row.peak_stack_bytes else 0
        e = row.verify_energy_uj.value if row.verify_energy_uj else None
        energy = f"{e.min:.1f}-{e.max:.1f}" if e else "-"
        print(f"  {row.algorithm:<22} {instr:>12,} instr  {stack:>6,} B stack  "
              f"{energy:>13} uJ  [emulated / modeled]")
    return EXIT_OK


def cmd_conformance(args: argparse.Namespace) -> int:
    sys.path.insert(0, str(ROOT / "tests" / "harness"))
    import tracer_conformance
    return tracer_conformance.main()


def _resolve_energy(args: argparse.Namespace) -> Path | None:
    """Pick the energy model that matches the device profile.

    Passing --config used to silently leave the model unset, which made the gate
    skip latency and energy entirely and report a pass on the dimensions it had
    not checked. Deriving it from the profile's `device:` key means a profile can
    never be gated against the wrong clock by omission.
    """
    if args.energy:
        return Path(args.energy)
    config = gate.load_config(Path(args.config))
    device = config.get("device")
    if not device:
        return None
    candidate = Path(args.config).parent / "energy" / f"{device}.yaml"
    return candidate if candidate.is_file() else None


def _load(args: argparse.Namespace):
    matrix = gate.load_matrix(Path(args.matrix))
    config = gate.load_config(Path(args.config))
    em = None
    energy_path = _resolve_energy(args)
    if energy_path is not None:
        em = gate.load_config(energy_path)
    pol = None
    if getattr(args, "policy", None):
        pol = gate.load_config(Path(args.policy))
    return matrix, config, em, pol


def cmd_gate(args: argparse.Namespace) -> int:
    matrix, config, em, pol = _load(args)
    artifacts = config.get("artifacts", {})
    if args.artifact:
        if args.artifact not in artifacts:
            print(f"error: no artifact {args.artifact!r} in {args.config}",
                  file=sys.stderr)
            return EXIT_USAGE
        targets = {args.artifact: artifacts[args.artifact]}
    else:
        targets = artifacts

    failed = 0
    rendered: list[str] = []
    gate_results: list[tuple[str, str, object]] = []
    for name, spec in targets.items():
        prov = spec.get("verify_at") == "provisioning"
        algs = spec.get("alg") or []
        if not algs:
            rendered.append(f"SKIP {name}: no algorithms pinned")
            continue
        for alg in algs:
            res = gate.evaluate(matrix, config, alg=alg, artifact=name,
                                energy_model=em, policy=pol, provisioning=prov)
            gate_results.append((name, alg, res))
            if not res.ok:
                failed += 1
                res.alternatives[name] = gate.alternatives(
                    matrix, config, artifact=name,
                    allowed=[a for a in algs if a != alg],
                    energy_model=em)
            label = f"{name} / {alg}"
            if prov:
                label += " (provisioning: device budgets advisory)"
            rendered.append(res.render(label))
            rendered.append("")

    out = "\n".join(rendered)
    print(out)
    if args.out:
        Path(args.out).write_text(out + "\n")
    if getattr(args, "sarif", None):
        from neurosign import sarif as sarif_mod
        log = sarif_mod.render(gate_results, config_path=Path(args.config),
                               policy=config.get("policy", "strict"))
        sarif_mod.write(log, Path(args.sarif))
        print(f"wrote {args.sarif} ({len(log['runs'][0]['results'])} findings)",
              file=sys.stderr)

    policy = config.get("policy", "strict")
    if failed and policy == "strict":
        print(f"gate: FAIL ({failed} artifact/algorithm pair(s) over budget)",
              file=sys.stderr)
        return EXIT_GATE_FAIL
    if failed:
        print(f"gate: {failed} breach(es), policy={policy} -> not blocking",
              file=sys.stderr)
    else:
        print("gate: PASS", file=sys.stderr)
    return EXIT_OK


def cmd_attest(args: argparse.Namespace) -> int:
    from neurosign import dsse
    matrix, config, em, pol = _load(args)
    res = gate.evaluate(matrix, config, alg=args.alg, artifact=args.artifact,
                        energy_model=em, policy=pol)
    subject = {
        "artifact": args.artifact,
        "algorithm": args.alg,
        "verdict": "pass" if res.ok else "fail",
        "dimensions": [{"name": f.dimension, "value": f.value, "unit": f.unit,
                        "budget": f.budget, "tag": str(f.tag), "ok": f.ok}
                       for f in res.findings],
        "config_digest": dsse.sha256_file(Path(args.config)),
        "matrix_digest": dsse.sha256_file(Path(args.matrix)),
    }
    env = dsse.wrap(subject, key_path=args.key, payload_type=dsse.PAYLOAD_TYPE)
    out = Path(args.out)
    out.write_text(json.dumps(env, indent=2, sort_keys=True) + "\n")
    print(f"wrote {out}  (config {subject['config_digest'][:16]}..., matrix {subject['matrix_digest'][:16]}...)")
    if args.print:
        print(json.dumps(env, indent=2, sort_keys=True))
    return EXIT_OK


def cmd_verify_attest(args: argparse.Namespace) -> int:
    from neurosign import dsse
    env = json.loads(Path(args.bundle).read_text())
    ok, why = dsse.verify(env, pubkey_path=args.pubkey)
    print(f"{'PASS' if ok else 'FAIL'} {args.bundle}: {why}")
    return EXIT_OK if ok else EXIT_GATE_FAIL


def cmd_ledger(args: argparse.Namespace) -> int:
    from neurosign import ledger
    if args.action == "verify":
        ok, why = ledger.verify_file(Path(args.path))
        print(f"{'PASS' if ok else 'FAIL'} {args.path}: {why}")
        return EXIT_OK if ok else EXIT_GATE_FAIL
    if args.action == "append":
        entry = ledger.append(Path(args.path), json.loads(Path(args.entry).read_text()))
        print(f"appended seq={entry['seq']} hash={entry['hash'][:16]}...")
        return EXIT_OK
    if args.action == "show":
        for e in ledger.read(Path(args.path)):
            print(f"{e['seq']:>4}  {e['hash'][:16]}  {e['payload'].get('artifact','?'):<16} "
                  f"{e['payload'].get('verdict','?')}")
        return EXIT_OK
    return EXIT_USAGE


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="neurosign", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp):
        sp.add_argument("--config", default=str(ROOT / "neurosign.yaml"))
        sp.add_argument("--policy", default=str(ROOT / "policies" / "ota-firmware.yaml"),
                        help="org policy layer (allowed algorithms, sig floors)")
        sp.add_argument("--matrix", default=str(ROOT / "docs" / "verify-cost-matrix.json"))
        sp.add_argument("--energy", default=str(ROOT / "energy" / "generic-rv32.yaml"))

    b = sub.add_parser("benchmark", help="measure algorithms and write the cost matrix")
    b.add_argument("--quiet", action="store_true")
    b.set_defaults(func=cmd_benchmark)

    c = sub.add_parser("conformance", help="verify the tracer against the firmware self-test")
    c.set_defaults(func=cmd_conformance)

    g = sub.add_parser("gate", help="check a device profile against the cost matrix")
    common(g)
    g.add_argument("--artifact", help="check one artifact only")
    g.add_argument("--out", help="write a rendered report here")
    g.add_argument("--sarif", help="write a SARIF 2.1.0 report here")
    g.set_defaults(func=cmd_gate)

    a = sub.add_parser("attest", help="produce a signed DSSE attestation")
    common(a)
    a.add_argument("--artifact", required=True)
    a.add_argument("--alg", required=True)
    a.add_argument("--key", required=True, help="Ed25519 private key (PEM)")
    a.add_argument("--out", required=True)
    a.add_argument("--print", action="store_true")
    a.set_defaults(func=cmd_attest)

    v = sub.add_parser("verify-attest", help="verify a DSSE attestation offline")
    v.add_argument("bundle")
    v.add_argument("--pubkey", required=True)
    v.set_defaults(func=cmd_verify_attest)

    l = sub.add_parser("ledger", help="inspect or verify the signing ledger")
    l.add_argument("action", choices=["verify", "append", "show"])
    l.add_argument("--path", default=str(ROOT / "ledger.jsonl"))
    l.add_argument("--entry")
    l.set_defaults(func=cmd_ledger)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
