"""SARIF 2.1.0 output, so gate failures appear inline on the pull request.

Two details that make the difference between a useful annotation and noise:

* **One rule per budget dimension**, not one catch-all rule. Reviewers filter by
  rule, and "verify_peak_ram" tells them what to fix while "budget" does not.
* **`level` reflects the policy.** Under `policy: warn` a breach is a `warning`,
  not an `error`, so a pilot branch does not paint every PR red.

The `properties` block carries the evidence tag, because a reviewer scrolling a
SARIF annotation cannot otherwise tell an emulated number from a silicon one.
"""
from __future__ import annotations

from pathlib import Path

from .formatting import format_quantity as _fmt

RULES = {
    "verify_peak_ram": (
        "Peak stack RAM during verification exceeds budget",
        "The verifier's stack high-water mark is over `verify_peak_ram_bytes`. "
        "Reduce parameter set, or raise the budget."),
    "verify_working_ram_total": (
        "Total working RAM during verification exceeds budget",
        "Stack plus static working memory over `verify_peak_ram_bytes`."),
    "signature_bytes": (
        "Signature over the artifact's size cap",
        "Signature is larger than `max_sig_bytes` for this artifact."),
    "code_bytes_emitted": (
        "Verifier code size over flash budget",
        "The verify image's .text exceeds `flash_bytes`."),
    "radio_bytes_per_update_extra": (
        "On-air overhead over budget",
        "Signature plus public key exceed `radio_bytes_per_update_extra`."),
    "verify_latency_ms": (
        "Verification latency over budget",
        "At the target clock the trace takes longer than `verify_latency_ms`."),
    "battery_life_impact_pct": (
        "Modeled battery impact over budget",
        "Energy per verify times the configured event rate exceeds "
        "`battery_life_impact_pct_max`. Modeled, not measured."),
    "measurement_present": (
        "No measurement for the requested algorithm",
        "The cost matrix has no row for this algorithm, so nothing has been "
        "verified. Run `neurosign benchmark` first."),
}


def _rule_id(dimension: str) -> str:
    return "NEUROSIGN_" + dimension.upper()


def render(results: list[tuple[str, str, object]], *,
           config_path: Path, policy: str = "strict") -> dict:
    """Build a SARIF log from (artifact, algorithm, GateResult) triples."""
    level = "error" if policy == "strict" else "warning"
    rules, findings = [], []
    seen_rules = set()

    for artifact, alg, res in results:
        for f in res.findings:
            if f.ok:
                continue
            rid = _rule_id(f.dimension)
            if rid not in seen_rules:
                seen_rules.add(rid)
                desc, help_txt = RULES.get(
                    f.dimension, ("Budget breach", "A budget dimension was exceeded."))
                rules.append({
                    "id": rid,
                    "name": f.dimension,
                    "shortDescription": {"text": desc},
                    "fullDescription": {"text": help_txt},
                    "help": {"text": help_txt,
                             "markdown": f"**{desc}**\n\n{help_txt}"},
                    "defaultConfiguration": {"level": level},
                    "properties": {"tags": ["neurosign", "budget", f.tag.value
                                            if hasattr(f.tag, "value") else str(f.tag)]},
                })
            findings.append({
                "ruleId": rid,
                "level": level,
                "message": {"text": (
                    f"{artifact}: {alg} {f.dimension} = "
                    f"{_fmt(f.value, f.unit)} {f.unit.strip()} "
                    f"(budget {_fmt(f.budget, f.unit)} {f.unit.strip()})"
                    + (f" [{f.tag}]" if hasattr(f.tag, "value") else ""))},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": str(config_path.name)},
                    },
                }],
                "properties": {
                    "artifact": artifact,
                    "algorithm": alg,
                    "dimension": f.dimension,
                    # the evidence tag travels with the finding: an `emulated`
                    # breach and a `measured` breach deserve different urgency
                    "evidence_tag": getattr(f.tag, "value", str(f.tag)),
                    "value": f.value,
                    "budget": f.budget,
                },
            })

    return {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "neurosign",
                "informationUri": "https://github.com/neurosign/neurosign",
                "rules": rules,
                "version": "2.0.0",
            }},
            "results": findings,
            "invocations": [{
                "executionSuccessful": True,
                "properties": {"policy": policy},
            }],
        }],
    }


def write(sarif: dict, path: Path) -> Path:
    import json
    Path(path).write_text(json.dumps(sarif, indent=2) + "\n")
    return Path(path)
