#!/usr/bin/env python3
"""Tracer conformance gate.

The RV32 tracer was found to have four decoder defects that made it *silently*
produce wrong results -- it never trapped, it just computed the wrong answer:

  1. writes to x0 were honoured, so `li rd, K` (== `addi rd, x0, K`) produced
     garbage after LLVM's `lw zero, ...` fault-probe;
  2. the OP decoder used f3 directly as the internal opcode and then remapped
     SUB/SRA onto codes already taken by SLL/OR, so every base-ALU op from XOR
     upward executed as the one below it. Keccak is almost all XOR, so every
     hash came out wrong;
  3. the compressed register-group table used the same stale numbering;
  4. OR and AND were swapped (f3=6 is OR in RISC-V, not AND).

The lesson: a tracer needs a conformance gate, not just a plausible-looking
trace. This file is that gate. It runs an on-target self-test that exercises
every category of instruction the firmware depends on, and refuses to certify
the tracer if any check fails.

    python3 tests/harness/tracer_conformance.py
"""
from __future__ import annotations

import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT))

ZIG = "/usr/local/lib/python3.13/site-packages/ziglang/zig"
COMMON = ROOT / "firmware" / "common"

#: bit -> description, must match firmware/selftest/main.c
CHECKS = {
    0: "SHA-256(\"abc\")",
    1: "SHAKE-128 empty",
    2: "SHAKE-256 empty",
    3: "SHAKE-128 400 B (multi-block)",
    4: "SHAKE incremental == one-shot",
    5: "Barrett reduction",
    6: "NTT round-trip",
    7: "decompose (Algorithm 36)",
}


def build_selftest(out: Path) -> None:
    cmd = [ZIG, "cc", "-target", "riscv32-freestanding-none",
           "-mcpu=baseline_rv32+m+a+c", "-O2", "-nostdlib", "-ffreestanding",
           "-fno-builtin", "-Wl,-e,__start", "-I", str(COMMON),
           "-o", str(out),
           str(ROOT / "firmware" / "selftest" / "main.c"),
           str(COMMON / "ns_shake.c"), str(COMMON / "ns_mldsa.c"),
           str(COMMON / "ns_lms.c")]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise SystemExit(f"build failed:\n{r.stderr[:3000]}")


def main() -> int:
    from neurosign.emulate import run_elf

    with tempfile.TemporaryDirectory() as td:
        elf = Path(td) / "selftest.elf"
        build_selftest(elf)
        res = run_elf(str(elf), max_instr=500_000_000)

    if res.crashed:
        print(f"FAIL tracer did not reach ecall (reason={res.reason}, "
              f"traps={res.traps})")
        return 1

    # exit_code is `a0`, the fail mask: zero means every check passed. The
    # self-check word is `a1`; it proves the checks actually ran rather than
    # being folded away by the optimiser.
    fails, nrun = res.return_code, res.self_check_word
    print(f"on-target self-test: {nrun} checks, fails mask 0x{fails:02x}, "
          f"{res.instructions:,} instructions")
    ok = True
    if nrun != len(CHECKS):
        # A zero or short count means the compiler folded the checks away and a
        # "pass" would be meaningless.
        print(f"FAIL expected {len(CHECKS)} checks to execute, saw {nrun}")
        ok = False
    for bit, name in CHECKS.items():
        bad = bool(fails >> bit & 1)
        print(f"  {'FAIL' if bad else 'ok  '} {name}")
        ok &= not bad

    if ok:
        print("\ntracer CONFORMANT: every on-target primitive check passed")
        return 0
    print("\ntracer NOT CONFORMANT: emulated numbers must not be reported")
    return 1


if __name__ == "__main__":
    sys.exit(main())
