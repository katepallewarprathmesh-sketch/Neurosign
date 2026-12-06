"""Verify-cost measurement: build each algorithm, count instructions, model energy.

The instruction counts come from `neurosign.emulate.rv32`, which executes the
real firmware image and reports architectural instruction counts. Those are
tagged `emulated`: they are not silicon measurements, and they exclude pipeline
stalls, flash wait states and cache effects.

The energy figures are tagged `modeled` because they multiply those counts by
per-instruction constants that are published averages, not bench data.

A measurement is only recorded if the run *verified a valid signature*
(`exit_code == 0`). Without that check it is trivially easy to publish the cost
of a rejection path as if it were a verification -- that exact mistake is
recorded in docs/measurements.md.
"""
from __future__ import annotations

import json
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path

from .budget import MATRIX_SCHEMA_VERSION
from .evidence import Quantity, Range, Tag

ROOT = Path(__file__).resolve().parent.parent
COMMON = ROOT / "firmware" / "common"


#: FIPS 204 / SP 800-208 parameter sets this build can measure.
#: sig_bytes / pk_bytes are from the standards, not from our build.
CRYPTO_PARAMS: dict[str, dict] = {
    "ML-DSA-44": dict(k=4, l=4, tau=39, omega=80, gamma1=131072, gamma2=95232,
                      ct=32, wide=0, eta=2, sig_bytes=2420, pk_bytes=1312,
                      flash_src="mldsa"),
    "ML-DSA-65": dict(k=6, l=5, tau=49, omega=55, gamma1=524288, gamma2=261888,
                      ct=48, wide=1, eta=4, sig_bytes=3309, pk_bytes=1952,
                      flash_src="mldsa"),
    "ML-DSA-87": dict(k=8, l=7, tau=60, omega=75, gamma1=524288, gamma2=261888,
                      ct=64, wide=1, eta=2, sig_bytes=4627, pk_bytes=2592,
                      flash_src="mldsa"),
    "LMS-SHA256-M32-H5": dict(h=5, sig_bytes=4 + 4 + 32 * 35 + 4 + 32 * 5,
                              pk_bytes=56, flash_src="lms"),
    "LMS-SHA256-M32-H10": dict(h=10, sig_bytes=4 + 4 + 32 * 35 + 4 + 32 * 10,
                               pk_bytes=56, flash_src="lms"),
    # FIPS 205. Sizes are the standard's; the cost is the vendored PySPX
    # reference built for rv32imc, which is why these rows are the most
    # expensive in the table. FLASH_SRC selects the parameter set by name.
    "SLH-DSA-SHAKE-128s": dict(sig_bytes=7856, pk_bytes=32,
                               flash_src="slhdsa", slh_param="shake-128s"),
    "SLH-DSA-SHAKE-128f": dict(sig_bytes=17088, pk_bytes=32,
                               flash_src="slhdsa", slh_param="shake-128f"),
    "SLH-DSA-SHAKE-192s": dict(sig_bytes=16224, pk_bytes=48,
                               flash_src="slhdsa", slh_param="shake-192s"),
    # Same parameter sets, SHA-2 instead of SHAKE. Cheaper on RV32 because
    # SHA-256/512 are 32-bit-native while Keccak lanes are 64-bit.
    "SLH-DSA-SHA2-128s": dict(sig_bytes=7856, pk_bytes=32,
                              flash_src="slhdsa", slh_param="sha2-128s"),
    "SLH-DSA-SHA2-128f": dict(sig_bytes=17088, pk_bytes=32,
                              flash_src="slhdsa", slh_param="sha2-128f"),
    "SLH-DSA-SHA2-192s": dict(sig_bytes=16224, pk_bytes=48,
                              flash_src="slhdsa", slh_param="sha2-192s"),
}


@dataclass
class CostRow:
    """One row of the algorithm matrix. Tags differ per column on purpose."""

    algorithm: str
    signature_bytes: int
    public_key_bytes: int
    verify_instructions: Quantity | None = None
    peak_stack_bytes: Quantity | None = None
    code_bytes_emitted: Quantity | None = None
    verify_energy_uj: Quantity | None = None
    signer_stateful: bool = False
    standard: str = "FIPS 204"
    nist_status: str = ""
    notes: str = ""

    #: static working RAM, i.e. the verifier's own buffers
    static_ram_bytes: int = 0

    def to_dict(self) -> dict:
        def q(x: Quantity | None) -> dict | None:
            if x is None:
                return None
            return {"value": asdict(x.value), "tag": str(x.tag), "unit": x.unit,
                    "source": x.source}
        return {
            "algorithm": self.algorithm,
            "signature_bytes": self.signature_bytes,
            "public_key_bytes": self.public_key_bytes,
            "verify_instructions": q(self.verify_instructions),
            "peak_stack_bytes": q(self.peak_stack_bytes),
            "code_bytes_emitted": q(self.code_bytes_emitted),
            "verify_energy_uj": q(self.verify_energy_uj),
            "static_ram_bytes": self.static_ram_bytes,
            "signer_stateful": self.signer_stateful,
            "standard": self.standard,
            "nist_status": self.nist_status,
            "notes": self.notes,
        }


# --------------------------------------------------------------------------- #
# energy model
# --------------------------------------------------------------------------- #
def load_energy_model(target: str) -> dict:
    import yaml
    path = ROOT / "energy" / f"{target}.yaml"
    if not path.exists():
        raise FileNotFoundError(
            f"no energy model for target {target!r} (looked for {path})")
    return yaml.safe_load(path.read_text())


def model_energy(classes: dict[str, int], model: dict, *,
                 sram_bytes: int = 0, flash_bytes: int = 0) -> Quantity:
    """uJ = sum(instructions_class * E_class) + bytes * E_byte.

    Reported as a range because the per-instruction constants are ranges. The
    tag is `modeled`: the instruction counts are `emulated`, and multiplying
    them by estimated constants cannot produce anything better than an estimate.
    """
    pj = model["instruction_pj"]
    total = Range.point(0.0)
    for cls, count in classes.items():
        key = {"muldiv": "muldiv"}.get(cls, cls)
        if key not in pj:
            continue
        c = pj[key]
        total = total + Range(c["min"], c["typ"], c["max"]).scaled(count)
    total = total + Range(pj["sram_pj_per_byte"]["min"],
                          pj["sram_pj_per_byte"]["typ"],
                          pj["sram_pj_per_byte"]["max"]).scaled(sram_bytes)
    total = total + Range(pj["flash_pj_per_byte"]["min"],
                          pj["flash_pj_per_byte"]["typ"],
                          pj["flash_pj_per_byte"]["max"]).scaled(flash_bytes)
    return Quantity(value=Range(total.min / 1e6, total.typ / 1e6, total.max / 1e6),
                    tag=Tag.MODELED, unit=" uJ",
                    source=f"energy/{model['target']}.yaml (modeled)")


# --------------------------------------------------------------------------- #
# builds
# --------------------------------------------------------------------------- #
def build_mldsa_image(level, out) -> None:
    """Build the ML-DSA verify image at one FIPS 204 level."""
    from .toolchain import mldsa_image
    mldsa_image(str(level)).compile(Path(out))


def build_lms_image(h: int, out) -> None:
    """Build the LMS verify image at tree height `h`.

    firmware/verify-lms/main.c asserts at compile time that the bundled vector's
    signature length matches 1132 + 32*h, so a mismatched vector is a build error
    rather than a measurement of a rejected signature.
    """
    from .toolchain import lms_image
    try:
        lms_image(h).compile(Path(out))
    except Exception as exc:
        raise ValueError(
            f"could not build the h={h} LMS image ({exc}). A vector for this "
            f"height must exist in firmware/verify-lms/; generate it with "
            f"`python3 tools/gen_lms_vector.py --h {h} --out firmware/verify-lms`."
        ) from exc


def _section_bytes(elf: Path, section: str) -> int:
    """Size of an ELF section, parsed here so the benchmark needs no binutils.

    ELF32 and ELF64 differ only in field width and header offsets. Both are
    handled: the image is ELF32, but a host-side analysis tool may not be.
    """
    import struct

    data = elf.read_bytes()
    if data[:4] != b"\x7fELF":
        return 0
    is64 = data[4] == 2
    end = "<" if data[5] == 1 else ">"

    if is64:
        shoff, = struct.unpack_from(end + "Q", data, 0x28)
        shentsize, shnum, shstrndx = struct.unpack_from(end + "HHH", data, 0x3A)
        w = "Q"
    else:
        shoff, = struct.unpack_from(end + "I", data, 0x20)
        shentsize, shnum, shstrndx = struct.unpack_from(end + "HHH", data, 0x2E)
        w = "I"

    # section header: name(4) type(4) flags(w) addr(w) offset(w) size(w)
    flags_off = 8
    off_off = flags_off + struct.calcsize(end + w) * 2
    size_off = off_off + struct.calcsize(end + w)

    base = shoff + shstrndx * shentsize
    strtab_off, = struct.unpack_from(end + w, data, base + off_off)

    for i in range(shnum):
        b = shoff + i * shentsize
        name_off, = struct.unpack_from(end + "I", data, b)
        size, = struct.unpack_from(end + w, data, b + size_off)
        name = data[strtab_off + name_off:data.index(b"\0", strtab_off + name_off)]
        if name.decode(errors="replace") == section:
            return int(size)
    return 0


def _static_ram_bytes(elf: Path) -> int:
    """.bss + .data: the verifier's own static working buffers."""
    return _section_bytes(elf, ".bss") + _section_bytes(elf, ".data")


# --------------------------------------------------------------------------- #
# results
# --------------------------------------------------------------------------- #
@dataclass
class MeasurementResult:
    """A completed benchmark run: the rows plus the raw tracer data behind them."""

    rows: list[CostRow]
    raw: dict = None

    def __post_init__(self):
        if self.raw is None:
            self.raw = {}


class TracerNotConformant(RuntimeError):
    """The tracer failed its own conformance gate.

    Instruction counts from an unverified tracer are not merely imprecise, they
    can be silently *wrong*: four decoder defects produced plausible output for
    a whole session of work before being found (see docs/measurements.md).
    Refusing to produce a number is the only honest response.
    """


def assert_tracer_conformant() -> None:
    """Run the tracer conformance gate and raise if it fails.

    The gate is the on-target self-test built for RV32: if any hardware-level
    primitive (shifts, signed compares, the Keccak permutation) is mis-executed,
    every number below it is fiction.
    """
    from .emulate import run_elf
    from .toolchain import selftest_image

    with tempfile.TemporaryDirectory() as td:
        elf = selftest_image().compile(Path(td) / "selftest.elf")
        res = run_elf(elf)

    expected_checks = 8
    if not res.accepted and res.return_code != 0:
        raise TracerNotConformant(
            f"self-test did not reach the exit ecall (reason={res.reason})")
    if res.return_code != 0:
        raise TracerNotConformant(
            f"on-target self-test failed with mask 0x{res.return_code:02x}")
    if res.self_check_word != expected_checks:
        # A short count means the compiler folded the checks away, and a "pass"
        # from zero executed checks is indistinguishable from a stubbed build.
        raise TracerNotConformant(
            f"self-test reported {res.self_check_word} of {expected_checks} "
            f"checks executed; a green result from fewer checks is meaningless")


# --------------------------------------------------------------------------- #
# measurement
# --------------------------------------------------------------------------- #
def measure(target: str = "sim-rv32", *, max_instr: int = 2_000_000_000,
            log=print, skip_conformance: bool = False) -> MeasurementResult:
    """Build, trace and model every supported algorithm."""
    from .emulate import run_elf

    if not skip_conformance:
        log("  verifying tracer conformance ...")
        assert_tracer_conformant()
        log("  tracer CONFORMANT")

    model = load_energy_model(target)
    rows: list[CostRow] = []
    raw: dict = {}

    with tempfile.TemporaryDirectory() as td:
        for name, params in CRYPTO_PARAMS.items():
            log(f"  tracing {name} ...")
            elf = Path(td) / f"{name}.elf"
            if params["flash_src"] == "mldsa":
                level = name.split("-")[-1]
                build_mldsa_image(level, elf)
            elif params["flash_src"] == "slhdsa":
                from .toolchain import slhdsa_image
                slhdsa_image(params["slh_param"]).compile(elf)
            else:
                build_lms_image(params["h"], elf)

            res = run_elf(elf, max_instr=max_instr)
            if not res.accepted:
                # Never record a rejection-path cost as a verification cost.
                raise RuntimeError(
                    f"{name} did not verify its bundled signature "
                    f"({res.describe()}). A cost measured on the reject path is "
                    f"not a verification cost.")

            tr = _trace_detail(elf, res)
            raw[name] = tr
            rows.append(CostRow(
                algorithm=name,
                signature_bytes=params["sig_bytes"],
                public_key_bytes=params["pk_bytes"],
                verify_instructions=Quantity(
                    value=Range.point(float(res.instructions)),
                    tag=Tag.EMULATED, unit=" instr",
                    source="neurosign.emulate (RV32IMAC instruction tracer)"),
                peak_stack_bytes=Quantity(
                    value=Range.point(float(res.peak_stack_bytes)),
                    tag=Tag.EMULATED, unit=" B",
                    source="stack high-water mark, tracer"),
                code_bytes_emitted=Quantity(
                    value=Range.point(float(_section_bytes(elf, ".text"))),
                    tag=Tag.EMULATED, unit=" B",
                    source="ELF .text of the verify image"),
                verify_energy_uj=model_energy(tr["classes"], model,
                                              sram_bytes=_static_ram_bytes(elf),
                                              flash_bytes=_section_bytes(elf, ".text")),
                static_ram_bytes=_static_ram_bytes(elf),
                signer_stateful=params["flash_src"] in ("lms", "slhdsa"),
                standard="FIPS 204" if params["flash_src"] == "mldsa" else "RFC 8554",
                nist_status=("FIPS 204 final" if params["flash_src"] == "mldsa"
                             else "SP 800-208 / CNSA 2.0 firmware signing"),
            ))
    return MeasurementResult(rows=rows, raw=raw)


def _trace_detail(elf: Path, res) -> dict:
    """Per-instruction-class counts behind a run, for the energy model.

    These come from the *same* run that produced the instruction count. An
    earlier version traced the image a second time through a freshly constructed
    CPU, which skipped stack initialisation: the image faulted on its first store
    and the energy model silently received all-zero class counts (0.0 uJ for
    every algorithm). The guard below is the permanent fix -- a trace with no
    classified instructions cannot produce a measurement.
    """
    classes = dict(res.classes or {})
    if not classes or sum(classes.values()) == 0:
        raise RuntimeError(
            f"no instruction classes recorded for {elf.name}: the energy model "
            f"would produce a meaningless 0 uJ. This means the run crashed or "
            f"was not started through neurosign.emulate.run_elf.")
    return {
        "instructions": res.instructions,
        "classes": classes,
        "verified": res.accepted,
    }


def write_reports(result: MeasurementResult, outdir: "Path | str") -> tuple[Path, Path]:
    """Write CSV + Markdown. Same input -> byte-identical output."""
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    csv_path = outdir / "verify-cost-matrix.csv"
    md_path = outdir / "verify-cost-matrix.md"

    cols = ["algorithm", "signature_bytes", "public_key_bytes",
            "verify_instructions", "peak_stack_bytes", "static_ram_bytes",
            "code_bytes_emitted", "verify_energy_uj", "signer_stateful",
            "standard", "nist_status"]

    def cell(q: Quantity | None) -> tuple[str, str]:
        if q is None:
            return "", ""
        return q.value.format("", 1).replace(" (typ", " (typ"), str(q.tag)

    lines = [",".join(cols + ["tag_verify_instructions", "tag_verify_energy"])]
    for r in result.rows:
        d = r.to_dict()
        vals = []
        for c in cols:
            if c in ("verify_instructions", "peak_stack_bytes",
                     "code_bytes_emitted", "verify_energy_uj"):
                q = d[c]
                if q is None:
                    vals.append("")
                elif c == "verify_instructions":
                    vals.append(str(int(q["value"]["typ"])))
                elif c in ("peak_stack_bytes", "static_ram_bytes",
                           "code_bytes_emitted"):
                    vals.append(str(int(q["value"]["typ"])))
                else:
                    vals.append(f'{q["value"]["min"]:.1f}-{q["value"]["max"]:.1f}')
            elif c == "static_ram_bytes":
                vals.append(str(r.static_ram_bytes))
            elif c == "signer_stateful":
                vals.append("yes" if r.signer_stateful else "no")
            elif c == "nist_status":
                vals.append('"' + r.nist_status.replace('"', "'") + '"')
            else:
                vals.append(str(d[c]))
        ti = d["verify_instructions"]
        te = d["verify_energy_uj"]
        lines.append(",".join(vals + [ti["tag"] if ti else "", te["tag"] if te else ""]))
    csv_path.write_text("\n".join(lines) + "\n")

    md = ["# Verify cost matrix", "",
          "Generated by `neurosign benchmark`. Every cell is tagged; a cell with no",
          "tag is a bug. `emulated` means an architectural instruction count from the",
          "RV32 tracer, not a silicon measurement. `modeled` means an estimate derived",
          "from `energy/<target>.yaml` constants that are themselves estimates.", "",
          "| Algorithm | sig B | pk B | verify instr | peak stack B | static RAM B | code B | energy uJ | stateful | tag |",
          "|---|---:|---:|---:|---:|---:|---:|---|---|---|"]
    for r in result.rows:
        d = r.to_dict()
        def num(c, unit=""):
            q = d[c]
            return f'{int(q["value"]["typ"]):,}{unit}' if q else "-"
        q_i = d["verify_instructions"]
        q_e = d["verify_energy_uj"]
        energy = (f'{q_e["value"]["min"]:.1f}-{q_e["value"]["max"]:.1f}'
                  if q_e else "-")
        tags = []
        if q_i: tags.append(f'instr {q_i["tag"]}')
        if q_e: tags.append(f'energy {q_e["tag"]}')
        md.append(f'| {r.algorithm} | {r.signature_bytes} | {r.public_key_bytes} '
                  f'| {num("verify_instructions", "")} '
                  f'| {num("peak_stack_bytes")} | {r.static_ram_bytes:,} '
                  f'| {num("code_bytes_emitted")} | {energy} '
                  f'| {"yes" if r.signer_stateful else "no"} '
                  f'| {", ".join(tags)} |')
    md += ["", "## Raw tracer output", "",
           "| Algorithm | instructions | alu | muldiv | load | store | branch | jump | verified |",
           "|---|---:|---:|---:|---:|---:|---:|---:|---|"]
    for name, r in result.raw.items():
        c = r["classes"]
        md.append(f'| {name} | {r["instructions"]:,} | {c.get("alu",0):,} '
                  f'| {c.get("muldiv",0):,} | {c.get("load",0):,} '
                  f'| {c.get("store",0):,} | {c.get("branch",0):,} '
                  f'| {c.get("jump",0):,} | {"yes" if r["verified"] else "NO"} |')
    md_path.write_text("\n".join(md) + "\n")

    (outdir / "verify-cost-matrix.json").write_text(json.dumps({
        # A matrix written by an older or newer bench must not be trusted by a
        # gate that expects this shape. Without a stamp, a stale file silently
        # yields a verdict on dimensions that were never measured.
        "schema_version": MATRIX_SCHEMA_VERSION,
        "target": "see energy/<target>.yaml",
        "rows": [r.to_dict() for r in result.rows],
        "raw": result.raw,
    }, indent=2, sort_keys=True) + "\n")

    return csv_path, md_path
