"""Evidence tagging.

Every number NeuroSign reports carries exactly one tag, and the tag travels with
the number all the way into the gate, the CSV and the SARIF output. The rule the
whole project turns on:

    `measured`  -> came off a physical device, with a recorded procedure
    `emulated`  -> architectural instruction count from the RV32 tracer
    `modeled`   -> derived from an energy model whose constants are estimates
    `vendor`    -> quoted from a datasheet or third-party benchmark

Nothing may be silently promoted. `Energy` and `Cost` refuse to be combined
across tags, and every report renders the tag next to the value.
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class Tag(str, Enum):
    MEASURED = "measured"
    EMULATED = "emulated"
    MODELED = "modeled"
    VENDOR = "vendor"

    def __str__(self) -> str:
        return self.value


#: Confidence ordering, lowest first. A derived value can only be as good as its
#: weakest input, so combining tags takes the minimum.
_ORDER = [Tag.MODELED, Tag.VENDOR, Tag.EMULATED, Tag.MEASURED]


def weakest(*tags: Tag) -> Tag:
    """The least-confident of the given tags."""
    return min(tags, key=_ORDER.index)


@dataclass(frozen=True)
class Range:
    """A value with a spread. Point estimates are a special case (min==max)."""

    min: float
    typ: float
    max: float

    def __post_init__(self) -> None:
        if not (self.min <= self.typ <= self.max):
            raise ValueError(f"range not ordered: {self.min} {self.typ} {self.max}")

    @classmethod
    def point(cls, v: float) -> "Range":
        return cls(v, v, v)

    def scaled(self, k: float) -> "Range":
        return Range(self.min * k, self.typ * k, self.max * k)

    def __add__(self, other: "Range") -> "Range":
        return Range(self.min + other.min, self.typ + other.typ, self.max + other.max)

    def format(self, unit: str = "", digits: int = 1) -> str:
        """Render as a range unless it is genuinely a point value."""
        if self.min == self.max:
            return f"{self.typ:.{digits}f}{unit}"
        return (f"{self.min:.{digits}f}-{self.max:.{digits}f}{unit} "
                f"(typ {self.typ:.{digits}f})")


@dataclass(frozen=True)
class Quantity:
    """A value plus the tag that says how much to trust it."""

    value: Range
    tag: Tag
    unit: str = ""
    source: str = ""

    def __str__(self) -> str:
        return f"{self.value.format(self.unit)} [{self.tag}]"
