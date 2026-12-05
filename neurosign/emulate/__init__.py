"""Emulation: run a RISC-V firmware image and report what it did.

The only supported entry point is `run_elf`. The `RV32` class beneath it is an
implementation detail -- its register file, decode cache and memory layout are
private, and nothing outside this package should touch them.

That boundary is not cosmetic. The tracer was found to have four decoder defects
that produced plausible-looking wrong answers (see `docs/measurements.md`), and
every one of them would have been caught sooner if callers had been dealing in
`RunResult` objects -- "did it accept, how many instructions, how much stack" --
rather than poking at registers.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class RunResult:
    """What a firmware image did, with no tracer internals exposed.

    `return_code` is the verifier's return value from the exit ecall: **1 means
    the signature was accepted, 0 means it was rejected.** Treating 0 as success
    is the single most expensive mistake made in this project -- it turned every
    rejection into a reported pass and understated costs by ~20x.

    `self_check_word` is the firmware's own a1 value, which distinguishes "ran
    the accepted path" from "returned early through a handler that happened to
    leave the right value in a0".
    """

    return_code: int
    self_check_word: int = 0
    instructions: int = 0
    peak_stack_bytes: int = 0
    reason: str = "unknown"
    traps: str = ""
    #: instructions per class (alu/muldiv/load/store/branch/jump), which is what
    #: the energy model multiplies by per-class constants
    classes: dict = None

    def __post_init__(self):
        if self.classes is None:
            object.__setattr__(self, "classes", {})

    #: value the verify firmware places in a1 on the accepted path
    ACCEPT_SELF_CHECK = 0xACCEC7

    @property
    def accepted(self) -> bool:
        """The signature verified. This is the only correct way to ask."""
        return self.reason == "ecall" and self.return_code == 1

    @property
    def accepted_with_self_check(self) -> bool:
        """Verified *and* the firmware confirms it ran the full path."""
        return self.accepted and self.self_check_word == self.ACCEPT_SELF_CHECK

    @property
    def crashed(self) -> bool:
        """True if the run stopped for any reason other than a clean `ecall`.

        A crash and a rejection are easy to confuse: both leave `return_code` at
        a non-success value. Only the `ecall` reason means the firmware actually
        finished and reported a verdict.
        """
        return self.reason != "ecall"

    def describe(self) -> str:
        verdict = "accept" if self.accepted else "REJECT"
        return (f"{verdict}, {self.instructions:,} instructions, "
                f"{self.peak_stack_bytes:,} B peak stack, "
                f"a0={self.return_code} a1=0x{self.self_check_word:x}")


def run_elf(path: str | Path, *, max_instr: int = 500_000_000) -> RunResult:
    """Execute a statically-linked RV32 ELF and return what it did."""
    from .rv32 import run_elf as _run_elf

    raw = _run_elf(str(path), max_instr=max_instr)
    return RunResult(
        return_code=raw.exit_code,
        self_check_word=getattr(raw, "aux", 0),
        instructions=raw.instructions,
        peak_stack_bytes=raw.peak_stack_bytes,
        reason=raw.reason,
        traps=getattr(raw, "traps", ""),
        classes=dict(getattr(raw, "classes", {}) or {}),
    )


__all__ = ["RunResult", "run_elf"]
