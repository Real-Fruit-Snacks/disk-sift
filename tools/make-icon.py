"""Generates the disk-sift logo: SVG for the UI and docs, PNG and ICO for the exe.

Emblem: a mitered drive treemap with one Beacon Orange block lifted out of its
slot (the space disk-sift helps you reclaim), centered inside the full 44x44u
[dwg] rfs-06 Cyclorama Dawn matte tile with rising Steel -> Beacon wash (no
bottom bar so 16x16px favicons maximize clarity).

    python tools/make-icon.py

Writes:
    ui/assets/mark.svg          app header logo
    docs/assets/icon.svg        logo for docs & SVG tab favicon
    docs/assets/icon-192.png    192 px web manifest icon
    docs/assets/icon-512.png    512 px web manifest icon
    docs/apple-touch-icon.png   180 px full-bleed square touch icon (rx=0)
    docs/favicon.ico            16, 32, 48 px favicon
    app/icons/icon.ico          16, 24, 32, 48, 64, 128, 256 px
    app/icons/icon.png          256 px native icon
"""

import io
from pathlib import Path

from PIL import Image
import resvg_py

ROOT = Path(__file__).resolve().parent.parent


def emblem_svg(small: bool = False, square: bool = False) -> str:
    wash_op = "0.86" if small else "0.78"
    frame_stroke = "#3B3E4A" if small else "rgba(255,255,255,0.22)"
    orange = "#FF9254" if small else "#F06E2B"
    rx = "0" if square else "14"
    frame = (
        ""
        if square
        else f'  <rect x="0.75" y="0.75" width="62.5" height="62.5" rx="13.25" fill="none" stroke="{frame_stroke}" stroke-width="1.25"/>\n'
    )

    if small:
        # Simplified solid geometry for 16-32 px so treemap tiles stay razor-sharp.
        blocks = f"""  <rect x="10.5" y="14.5" width="20.0" height="37.5" fill="#F4F5F8"/>
  <rect x="35.0" y="33.5" width="17.5" height="18.5" fill="#F4F5F8"/>
  <rect x="37.5" y="10.5" width="16.5" height="16.5" fill="{orange}"/>"""
    else:
        # Full centered 44x44u mitered treemap + dashed Steel vacated slot + lifted Beacon block.
        blocks = f"""  <g fill="rgba(116,184,232,0.14)" stroke="#F4F5F8" stroke-width="3.2" stroke-linejoin="miter">
    <rect x="11.5" y="15.0" width="19.5" height="36.5"/>
    <rect x="35.5" y="34.5" width="16.5" height="17.0"/>
  </g>
  <rect x="35.0" y="14.5" width="17.0" height="15.0" fill="none" stroke="#74B8E8" stroke-width="2.0" stroke-linecap="square" stroke-linejoin="miter" stroke-dasharray="3.5 3.5" opacity="0.80"/>
  <rect x="38.5" y="10.5" width="15.5" height="14.5" fill="{orange}"/>"""

    if square:
        blocks = f'  <g transform="translate(32 32) scale(0.92) translate(-32 -32)">\n{blocks}\n  </g>'

    return f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="64" height="64" role="img" aria-label="disk-sift">
  <defs>
    <linearGradient id="cyc-h" x1="0%" y1="0%" x2="100%" y2="0%">
      <stop offset="0%" stop-color="#133954"/>
      <stop offset="44%" stop-color="#1F547A"/>
      <stop offset="76%" stop-color="#CC5016"/>
      <stop offset="100%" stop-color="#F06E2B"/>
    </linearGradient>
    <linearGradient id="cyc-f" x1="0%" y1="0%" x2="0%" y2="100%">
      <stop offset="0%" stop-color="#FFFFFF" stop-opacity="0"/>
      <stop offset="42%" stop-color="#FFFFFF" stop-opacity="0.07"/>
      <stop offset="76%" stop-color="#FFFFFF" stop-opacity="0.54"/>
      <stop offset="100%" stop-color="#FFFFFF" stop-opacity="0.96"/>
    </linearGradient>
    <mask id="cyc-m" maskContentUnits="objectBoundingBox">
      <rect width="1" height="1" fill="url(#cyc-f)"/>
    </mask>
  </defs>
  <rect width="64" height="64" rx="{rx}" fill="#050507"/>
  <rect width="64" height="64" rx="{rx}" fill="url(#cyc-h)" opacity="{wash_op}" mask="url(#cyc-m)"/>
{frame}{blocks}
</svg>
"""


def render_png(size: int, *, square: bool = False) -> Image.Image:
    svg = emblem_svg(small=(size <= 32 and not square), square=square)
    scale = 4 if size <= 128 else 2
    raw = bytes(
        resvg_py.svg_to_bytes(
            svg_string=svg, width=size * scale, height=size * scale, skip_system_fonts=True
        )
    )
    im = Image.open(io.BytesIO(raw)).convert("RGBA")
    return im.resize((size, size), Image.Resampling.LANCZOS) if scale > 1 else im


def main() -> None:
    mark = emblem_svg(small=False)
    (ROOT / "ui/assets/mark.svg").write_text(mark, encoding="utf-8", newline="\n")
    (ROOT / "docs/assets/icon.svg").write_text(mark, encoding="utf-8", newline="\n")

    icons = ROOT / "app/icons"
    render_png(256).save(icons / "icon.png", optimize=True)
    render_png(180, square=True).save(ROOT / "docs/apple-touch-icon.png", optimize=True)
    render_png(192).save(ROOT / "docs/assets/icon-192.png", optimize=True)
    render_png(512).save(ROOT / "docs/assets/icon-512.png", optimize=True)

    fav_sizes = [48, 32, 16]
    fav_frames = [render_png(s) for s in fav_sizes]
    fav_frames[0].save(
        ROOT / "docs/favicon.ico",
        format="ICO",
        sizes=[(s, s) for s in fav_sizes],
        append_images=fav_frames[1:],
    )

    sizes = [256, 128, 64, 48, 32, 24, 16]
    frames = [render_png(s) for s in sizes]
    frames[0].save(
        icons / "icon.ico",
        format="ICO",
        sizes=[(s, s) for s in sizes],
        append_images=frames[1:],
    )
    print("[ok] wrote mark.svg, favicons, icon.ico and PNG icons")


if __name__ == "__main__":
    main()
