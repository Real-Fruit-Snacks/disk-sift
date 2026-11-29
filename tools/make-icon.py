"""Generates the disk-sift logo: SVG for the UI and docs, PNG and ICO for the exe.

Emblem: a mitered drive treemap with one Beacon Orange block lifted out of its
slot (the space disk-sift helps you reclaim), set on the Cyclorama Dawn matte
tile with rising Steel -> Beacon horizon wash and rule.

    python tools/make-icon.py

Writes:
    ui/assets/mark.svg          app header logo
    docs/assets/icon.svg        logo for docs
    docs/assets/icon-192.png    192 px web manifest icon
    docs/assets/icon-512.png    512 px web manifest icon
    docs/apple-touch-icon.png   180 px touch icon
    docs/favicon.ico            16, 32, 48 px favicon
    app/icons/icon.ico          16, 24, 32, 48, 64, 128, 256 px
    app/icons/{32x32,128x128,icon}.png
"""

import io
from pathlib import Path

from PIL import Image
import resvg_py

ROOT = Path(__file__).resolve().parent.parent


def emblem_svg(small: bool = False) -> str:
    wash_op = "0.86" if small else "0.74"
    frame_stroke = "#3B3E4A" if small else "rgba(255,255,255,0.16)"
    orange = "#FF9254" if small else "#F06E2B"
    bar_h = 4.2 if small else 3.6
    bar_y = 50.2 if small else 50.5
    bar_r = bar_h / 2.0

    if small:
        # Simplified solid geometry for 16-32 px so tiles stay legible.
        blocks = f"""  <rect x="11.5" y="13.5" width="17.5" height="29.5" fill="#F4F5F8"/>
  <rect x="33.0" y="29.0" width="15.0" height="14.0" fill="#F4F5F8"/>
  <rect x="36.0" y="10.0" width="16.5" height="14.5" fill="{orange}"/>"""
    else:
        # Mitered treemap frames + dashed vacated slot + lifted Beacon Orange block.
        blocks = f"""  <g fill="rgba(116,184,232,0.12)" stroke="#F4F5F8" stroke-width="2.6" stroke-linejoin="miter">
    <rect x="12.3" y="14.0" width="17.2" height="28.5"/>
    <rect x="33.5" y="30.0" width="14.5" height="12.5"/>
  </g>
  <rect x="33.0" y="13.5" width="15.0" height="12.5" fill="none" stroke="#74B8E8" stroke-width="1.6" stroke-linecap="square" stroke-linejoin="miter" stroke-dasharray="3.0 3.0" opacity="0.72"/>
  <rect x="37.5" y="10.0" width="15.5" height="13.0" fill="{orange}"/>"""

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
      <stop offset="42%" stop-color="#FFFFFF" stop-opacity="0.08"/>
      <stop offset="74%" stop-color="#FFFFFF" stop-opacity="0.58"/>
      <stop offset="100%" stop-color="#FFFFFF" stop-opacity="1"/>
    </linearGradient>
    <mask id="cyc-m" maskContentUnits="objectBoundingBox">
      <rect width="1" height="1" fill="url(#cyc-f)"/>
    </mask>
    <linearGradient id="rule-d" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="#74B8E8"/>
      <stop offset="52%" stop-color="#3B85B8"/>
      <stop offset="100%" stop-color="#F06E2B"/>
    </linearGradient>
  </defs>
  <rect width="64" height="64" rx="14" fill="#050507"/>
  <rect width="64" height="64" rx="14" fill="url(#cyc-h)" opacity="{wash_op}" mask="url(#cyc-m)"/>
  <rect x="0.75" y="0.75" width="62.5" height="62.5" rx="13.25" fill="none" stroke="{frame_stroke}" stroke-width="1.5"/>
{blocks}
  <rect x="11.0" y="{bar_y}" width="42.0" height="{bar_h}" rx="{bar_r:.2f}" fill="url(#rule-d)"/>
</svg>
"""


def render_png(size: int) -> Image.Image:
    svg = emblem_svg(small=size <= 32)
    raw = resvg_py.svg_to_bytes(svg_string=svg, width=size, height=size)
    return Image.open(io.BytesIO(raw)).convert("RGBA")


def main() -> None:
    mark = emblem_svg(small=False)
    (ROOT / "ui/assets/mark.svg").write_text(mark, encoding="utf-8")
    (ROOT / "docs/assets/icon.svg").write_text(mark, encoding="utf-8")

    icons = ROOT / "app/icons"
    render_png(32).save(icons / "32x32.png")
    render_png(128).save(icons / "128x128.png")
    render_png(256).save(icons / "icon.png")
    render_png(180).save(ROOT / "docs/apple-touch-icon.png")
    render_png(192).save(ROOT / "docs/assets/icon-192.png")
    render_png(512).save(ROOT / "docs/assets/icon-512.png")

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
