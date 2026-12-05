#!/usr/bin/env python3
"""Render assets/architecture.svg to assets/architecture.png.

Use this rather than ImageMagick. `magick architecture.svg out.png` goes through
ImageMagick's own SVG engine, which drops <marker> arrowheads and filters and
draws strokes in one place and not another, so the PNG ends up with black or
missing connector lines that look fine in the SVG. cairosvg renders the SVG as
written.

    python3 -m pip install cairosvg
    python3 tools/render_arch.py

cairosvg is a documentation-only dependency. It is not needed to run NeuroSign.
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SVG = ROOT / "assets" / "architecture.svg"
PNG = ROOT / "assets" / "architecture.png"

#: the page background, so the PNG has a surface instead of transparency
BACKGROUND = "#0d1117"
WIDTH = 1600


def main() -> int:
    try:
        import cairosvg
    except ImportError:
        print("cairosvg is not installed:\n    python3 -m pip install cairosvg",
              file=sys.stderr)
        return 2

    if not SVG.is_file():
        print(f"missing {SVG}", file=sys.stderr)
        return 2

    cairosvg.svg2png(url=str(SVG), write_to=str(PNG),
                     output_width=WIDTH, background_color=BACKGROUND)
    print(f"wrote {PNG.relative_to(ROOT)} ({PNG.stat().st_size:,} bytes)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
