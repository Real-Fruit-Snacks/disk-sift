"""Pair the product illustration with both RFS landscape variants."""
import os
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
BRAND = Path(os.environ.get("RFS_BRAND_DIR", REPO.parent / "rfs-brand"))
ASSETS = REPO / "docs" / "assets"


def main():
    scene = (ASSETS / "lift.svg").read_text(encoding="utf-8")
    foreground = scene.split("</title>", 1)[1].rsplit("</svg>", 1)[0]
    for mode, suffix in (("dark", ""), ("light", "-light")):
        source = BRAND / "docs" / "assets" / f"cover-art{suffix}.svg"
        target = ASSETS / f"landscape-{mode}.svg"
        sky = source.read_text(encoding="utf-8").rstrip()
        # The folder rises through the leftmost goose at the default position.
        # Move the flock as one group, keeping the original poses and spacing.
        group = '<g class="birds"'
        if sky.count(group) != 1:
            raise ValueError(f"Check the flock placement in {source.name}")
        sky = sky.replace(group, group + ' transform="translate(40 -4)"')
        target.write_text(
            sky + "\n" + foreground,
            encoding="utf-8", newline="\n",
        )
        print(f"[ok] Wrote {target.name}")


if __name__ == "__main__":
    main()
