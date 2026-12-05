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

    # Render to an in-memory PNG, then flatten onto an opaque background. Passing
    # background_color to cairosvg is not enough: it leaves a semi-transparent
    # row at the bottom edge and a transparent column at the left, which show up
    # as a pale seam when the image sits on a white page such as GitHub.
    import io

    from PIL import Image

    raw = cairosvg.svg2png(url=str(SVG), output_width=WIDTH)
    img = Image.open(io.BytesIO(raw)).convert("RGBA")
    flat = Image.new("RGB", img.size, BACKGROUND)
    flat.paste(img, mask=img.split()[-1])
    flat.save(PNG, "PNG", optimize=True)

    assert flat.size == img.size
    print(f"wrote {PNG.relative_to(ROOT)} ({PNG.stat().st_size:,} bytes, "
          f"{flat.size[0]}x{flat.size[1]}, fully opaque)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
