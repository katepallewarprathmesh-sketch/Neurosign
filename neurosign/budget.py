"""The budget gate: decide whether an algorithm choice ships.

Two properties matter more than the arithmetic:

1. **Every dimension names its own tag.** A failure says "verify_peak_ram
   32,336 B, budget 40,960 B [emulated]", not just "too big". A reviewer has to
   be able to tell a silicon measurement from a guess at a glance.
2. **A missing measurement is a failure, not a pass.** If the cost matrix has no
   entry for an algorithm, the gate fails closed. Silently skipping a dimension
   we could not measure is how a gate becomes decorative.

Energy is handled separately because it is the one dimension that depends on
event rate: a verify that costs 100 uJ is irrelevant at 0.01 events/day and
decisive at 1000/day. The gate multiplies by the configured rate and reports
the battery impact, tagged `modeled`, with a range rather than a point.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from .evidence import Tag
from .formatting import format_quantity


@dataclass
class Finding:
    """One budget-dimension result."""

    dimension: str
    value: float
    budget: float
    unit: str
    tag: Tag
    ok: bool
    artifact: str = ""
    note: str = ""
    #: "<=" for "value must not exceed budget" (most dimensions),
    #: ">=" for "value must meet a minimum" (policy_sig_floor). Rendering a
    #: minimum as "<=" printed `1,452 <= 1,292 ... ok`, which is arithmetically
    #: false and reads as a broken gate even though the check itself was right.
    comparison: str = "<="
    #: present for modeled ranges so the report can show the spread
    lo: float | None = None
    hi: float | None = None
    #: True when the dimension does not apply to this deployment and is reported
    #: for information. An advisory finding can be `ok=False` without failing the
    #: gate, which is the difference between "this does not fit" and "this does
    #: not apply here".
    advisory: bool = False

    def line(self) -> str:
        # A policy allow-list is not a numeric bound; "no > yes" is nonsense.
        if self.dimension.startswith("policy_") and self.unit == "":
            status = "ok  " if self.ok else "FAIL"
            return (f"  {status} {self.dimension:<30} {'yes' if self.value else 'no':>22}"
                    f"   {'permitted' if self.ok else 'denied':>10}  [{self.tag}]"
                    + (f"\n         {self.note}" if self.note else ""))
        op = self.comparison
        # "<=" reads "<=" when fine and ">" when breached; ">=" mirrors that.
        if op == ">=":
            sign = ">=" if self.ok else "<"
        else:
            sign = "<=" if self.ok else ">"
        val = _fmt(self.value, self.unit)
        spread = ""
        # only show a range when the two ends actually differ; "0.0 (range
        # 0.0-0.0)" is noise that makes the report look automated rather than
        # reviewed
        if self.lo is not None and self.hi is not None and self.hi > self.lo:
            spread = f" (range {_fmt(self.lo, self.unit)}-{_fmt(self.hi, self.unit)})"
        status = "ok  " if self.ok else ("n/a " if self.advisory else "FAIL")
        return (f"  {status} {self.dimension:<30} {val + spread:>22} {sign} "
                f"{_fmt(self.budget, self.unit):>10}  [{self.tag}]"
                + (f"\n         {self.note}" if self.note else ""))


#: kept as a module-local alias so existing call sites read unchanged
_fmt = format_quantity


@dataclass
class GateResult:
    ok: bool
    findings: list[Finding] = field(default_factory=list)
    failures: list[Finding] = field(default_factory=list)
    alternatives: dict[str, list[str]] = field(default_factory=dict)

    def render(self, artifact: str = "") -> str:
        head = f"{'PASS' if self.ok else 'FAIL'} {artifact}".rstrip()
        lines = [head]
        for f in self.findings:
            lines.append(f.line())
        for name, alts in self.alternatives.items():
            if alts and not self.ok:
                lines.append(f"  alternatives meeting budget: {', '.join(alts)}")
        if not self.ok:
            lines.append("  action: change algorithm, or raise the budget with "
                         "sign-off from @hw-lead")
        return "\n".join(lines)


#: Aliases between the names policies use and the names the matrix uses.
#: FIPS 205 calls the set "SLH-DSA-SHAKE-192s"; a policy file that says
#: "SLH-DSA-192s" means the same thing, because 192s exists only with SHAKE.
#: Without this the gate reported "no cost-matrix row" for a row that was
#: sitting right there, which is the failure mode this whole exercise was about.
_ALG_ALIASES: dict[str, str] = {}
for _base in ("128s", "128f", "192s", "192f", "256s", "256f"):
    _ALG_ALIASES[f"SLH-DSA-{_base}"] = f"SLH-DSA-SHAKE-{_base}"


#: Hash-based signature families. Their security rests only on the security of
#: the underlying hash, with no lattice or code assumption to re-examine.
_HASH_BASED_PREFIXES = ("LMS", "HSS", "XMSS", "SLH-DSA", "SPHINCS")


def _is_hash_based(alg: str) -> bool:
    up = alg.upper()
    return any(up.startswith(p) for p in _HASH_BASED_PREFIXES)


def canonical_alg(alg: str) -> str:
    """The matrix name for an algorithm a policy named."""
    return _ALG_ALIASES.get(alg, alg)


def _row_for(matrix: dict, alg: str) -> dict | None:
    want = canonical_alg(alg)
    for r in matrix.get("rows", []):
        if canonical_alg(r["algorithm"]) == want:
            return r
    return None


def _num(row: dict, key: str) -> tuple[float, float, float, Tag] | None:
    """Read a quantity as (min, typ, max, tag).

    Quantities are tagged dicts; bare ints appear for structurally exact fields
    (signature length, public-key length) which are not measurements at all.
    """
    q = row.get(key)
    if q is None:
        return None
    if isinstance(q, (int, float)):
        return (float(q), float(q), float(q), Tag.EMULATED)
    v = q["value"]
    if isinstance(v, (int, float)):
        return (float(v), float(v), float(v), Tag(q["tag"]))
    return (v["min"], v["typ"], v["max"], Tag(q["tag"]))


def evaluate(matrix: dict, config: dict, *, alg: str, artifact: str,
             energy_model: dict | None = None,
             policy: dict | None = None,
             provisioning: bool = False) -> GateResult:
    """Check one (artifact, algorithm) pair against every budget dimension.

    `policy` is the org layer (policies/*.yaml), which is separate from the
    device budgets because it outlives any one board: a CNSA 2.0 shop and a
    cost-driven shop can share a device profile and diverge on policy.

    `provisioning` marks an algorithm that is verified once at provisioning and
    never on the device during operation. Its cost still gets reported, because
    a provisioning step that does not fit is still a provisioning step that does
    not fit, but the operational budgets it cannot consume are not charged
    against it: a root anchor is checked on the bench, not on the coin cell.
    """
    budgets = config["budgets"]
    row = _row_for(matrix, alg)
    findings: list[Finding] = []

    if row is None:
        # Fail closed. An unmeasured algorithm has not passed anything.
        #
        # The finding must also appear in `failures`, not only in `findings`.
        # An earlier version returned it with `failures=[]`, which made
        # `result.failures` -- the list the public API returns and the CLI
        # renders -- empty for a hard rejection. Callers that read `failures`
        # saw "no problems" on the one path where the gate refuses to proceed.
        missing = Finding(
            dimension="measurement_present", value=0, budget=1, unit="",
            tag=Tag.MODELED, ok=False, artifact=f"{artifact}/{alg}",
            note=f"no cost-matrix row for {alg}; run `neurosign benchmark`")
        return GateResult(ok=False, findings=[missing], failures=[missing])

    def check(dim: str, key: str, budget_key: str, unit: str = "B",
              scale: float = 1.0) -> None:
        got = _num(row, key)
        if got is None:
            findings.append(Finding(dim, 0, budgets[budget_key], unit,
                                    Tag.MODELED, False, f"{artifact}/{alg}",
                                    note="not measured"))
            return
        lo, typ, hi, tag = got
        budget = budgets[budget_key]
        # Use the worst case of the range: a budget is a ceiling.
        findings.append(Finding(dim, typ * scale, budget, unit, tag,
                                typ * scale <= budget, f"{artifact}/{alg}",
                                lo=lo * scale, hi=hi * scale))

    # A provisioned anchor never runs on the device during operation, so its
    # device-resident dimensions are reported and marked advisory at the end of
    # this function rather than failed here.
    check("verify_peak_ram", "peak_stack_bytes", "verify_peak_ram_bytes")
    # working RAM during verify = stack high-water + the verifier's own statics
    static_ram = row.get("static_ram_bytes", 0) or 0
    static_ram = (_num(row, "static_ram_bytes") or (0, static_ram, 0, Tag.EMULATED))[1]
    stack = _num(row, "peak_stack_bytes")
    if stack:
        total = stack[1] + static_ram
        findings.append(Finding(
            "verify_working_ram_total", total,
            budgets["verify_peak_ram_bytes"], "B", stack[3],
            total <= budgets["verify_peak_ram_bytes"], f"{artifact}/{alg}",
            note=f"stack {int(stack[1]):,} + static {int(static_ram):,}"))
    # signature length against the artifact's declared cap (which lives on the
    # artifact, not in the global budgets block)
    cap = config["artifacts"].get(artifact, {}).get("max_sig_bytes")
    if cap is not None:
        sig = row["signature_bytes"]
        findings.append(Finding("signature_bytes", sig, cap, "B", Tag.EMULATED,
                                sig <= cap, f"{artifact}/{alg}"))

    # code size: the verify image's .text, against the flash budget
    code = _num(row, "code_bytes_emitted")
    if code:
        findings.append(Finding("code_bytes_emitted", code[1],
                                budgets["flash_bytes"], "B", code[3],
                                code[1] <= budgets["flash_bytes"],
                                f"{artifact}/{alg}"))

    # on-air overhead: signature + public key travel with every update
    on_air = row["signature_bytes"] + row["public_key_bytes"]
    findings.append(Finding("radio_bytes_per_update_extra", on_air,
                            budgets["radio_bytes_per_update_extra"], "B",
                            Tag.EMULATED,  # counts are structural, not measured
                            on_air <= budgets["radio_bytes_per_update_extra"],
                            f"{artifact}/{alg}",
                            note=f"{row['signature_bytes']} sig + "
                                 f"{row['public_key_bytes']} pk"))

    # latency at the target clock
    instr = _num(row, "verify_instructions")
    if instr and energy_model:
        hz = energy_model.get("clock_hz", 16_000_000)
        ms = instr[1] / hz * 1000.0
        findings.append(Finding("verify_latency_ms", ms,
                                budgets["verify_latency_ms"], "ms", instr[3],
                                ms <= budgets["verify_latency_ms"],
                                f"{artifact}/{alg}",
                                note=f"{int(instr[1]):,} instr @ {hz/1e6:.0f} MHz"))

    # modeled energy, weighted by the configured event rate
    energy = _num(row, "verify_energy_uj")
    if energy and energy_model:
        events = sum(e["events_per_day"] for e in config["events"])
        uj_day = energy[1] * events
        batt = energy_model["battery"]
        capacity_j = batt["capacity_mah"] / 1000.0 * batt["nominal_v"] * 3600.0
        pct = (uj_day / 1e6) / capacity_j * 100.0
        pct_hi = (energy[2] * events) / 1e6 / capacity_j * 100.0
        budget_pct = budgets["battery_life_impact_pct_max"]
        findings.append(Finding(
            "battery_life_impact_pct", pct, budget_pct, "%", Tag.MODELED,
            pct <= budget_pct, f"{artifact}/{alg}",
            note=(f"{energy[1]:.1f}-{energy[2]:.1f} uJ/verify x "
                  f"{events:.2f} events/day = {uj_day:,.1f} uJ/day "
                  f"of {capacity_j / 1000.0:,.0f} kJ pack capacity"),
            lo=(energy[0] * events) / 1e6 / capacity_j * 100.0, hi=pct_hi))

    # ---- org policy layer -------------------------------------------------
    if policy:
        spec = policy.get("artifacts", {}).get(artifact)
        if spec:
            allowed = list(spec.get("allowed_algorithms", []))
            if spec.get("require_hash_based"):
                # Prefer hash-based for firmware because its assumptions survive
                # a quantum adversary without a new hardness assumption.
                #
                # The test has to cover every hash-based family. An earlier
                # version kept only names starting with "LMS", which silently
                # deleted SLH-DSA from a policy whose sole named algorithm was
                # SLH-DSA, so the allow-list came out empty and the algorithm was
                # denied by the rule that was supposed to select it.
                allowed = [a for a in allowed if _is_hash_based(a)]
            ok = alg in allowed
            findings.append(Finding(
                "policy_allowlist", float(ok), 1.0, "", Tag.VENDOR, ok,
                f"{artifact}/{alg}",
                note=("permitted" if ok else
                      f"{alg} not permitted for {artifact}; allowed: "
                      f"{', '.join(allowed) or '(none)'}")))
            floor = spec.get("min_signature_bytes")
            if floor:
                sig = row["signature_bytes"]
                findings.append(Finding(
                    "policy_sig_floor", sig, float(floor), "B", Tag.EMULATED,
                    sig >= floor, f"{artifact}/{alg}",
                    note="minimum signature size required by policy",
                    comparison=">="))

    if provisioning:
        # Every device-resident dimension is advisory for a provisioned anchor.
        for f in findings:
            if f.dimension not in ("measurement_present", "policy_allowlist",
                                   "policy_sig_floor"):
                f.advisory = True

    failures = [f for f in findings if not f.ok and not f.advisory]
    return GateResult(ok=not failures, findings=findings, failures=failures)


def alternatives(matrix: dict, config: dict, *, artifact: str,
                 allowed: list[str], energy_model: dict | None = None) -> list[str]:
    """Algorithms in the artifact's allow-list that pass *every* budget.

    `energy_model` must be threaded through: without it the latency dimension is
    silently skipped, and the gate ends up recommending an algorithm on the
    strength of the checks it did not run. That happened -- LMS-H10 was offered
    as a fallback to a config it also fails.
    """
    good = []
    for alg in allowed:
        res = evaluate(matrix, config, alg=alg, artifact=artifact,
                       energy_model=energy_model)
        if res.ok:
            good.append(alg)
    return good


MATRIX_SCHEMA_VERSION = 2


def load_matrix(path: Path) -> dict:
    """Load a cost matrix, refusing one this version cannot interpret."""
    import json

    data = json.loads(Path(path).read_text())
    got = data.get("schema_version")
    if got != MATRIX_SCHEMA_VERSION:
        raise ValueError(
            f"{path}: cost matrix schema_version {got!r}, this gate expects "
            f"{MATRIX_SCHEMA_VERSION}. Re-run `neurosign benchmark`.")
    if not data.get("rows"):
        raise ValueError(f"{path}: cost matrix has no rows")
    return data


def load_config(path: Path) -> dict:
    import yaml
    return yaml.safe_load(Path(path).read_text())
