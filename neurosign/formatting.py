"""Presentation of quantities: one place that decides how a number looks.

Before this module existed the same formatting rules were written three times
(`gate._fmt`, a private import of it from `sarif`, and `fmtVal` in the dashboard
JavaScript), and they had already drifted: the SARIF report printed
`3.052e+04 B` where the terminal report printed `30,524 B`, for the same value
in the same run.

Rules encoded here:
  * bytes are exact counts, never shown as floats or in scientific notation;
  * a unitless quantity is a boolean predicate, shown as yes/no;
  * very small modelled fractions use scientific notation because 0.0000003 is
    unreadable and "3e-07" is not;
  * nothing is rounded to imply precision it does not have.
"""
from __future__ import annotations

#: Units whose values are exact integer counts of bytes.
BYTE_UNITS = frozenset({"B", "bytes", "byte"})


def format_quantity(value: float, unit: str = "") -> str:
    """Render `value` in `unit` for a human reader."""
    if unit == "":
        return "yes" if value else "no"
    if unit.strip() in BYTE_UNITS:
        return f"{int(round(value)):,}"
    if value != 0 and abs(value) < 1e-3:
        return f"{value:.3g}"
    if abs(value) >= 100:
        return f"{value:,.1f}"
    if abs(value) >= 1:
        return f"{value:.2f}"
    return f"{value:.3g}"


def format_with_unit(value: float, unit: str = "") -> str:
    """`format_quantity` followed by the unit, without a stray space."""
    return f"{format_quantity(value, unit)} {unit.strip()}".strip()
