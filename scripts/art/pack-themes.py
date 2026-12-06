#!/usr/bin/env python3
"""Packs the runestone paintings into the small files the apps carry.

The apps hold EVERY look and layer (the relay only says which one to show, see
assets/runestone/README.md), so the nine 624 x 1254 tiles of each look are stored as WebP
(quality 90: no visible difference at phone size, about a ninth of the PNG) instead of PNG.

Reads   assets/runestone/*.png                       the default look
        assets/runestone/themes/<look>/*.png         the other looks (painted by winter-theme.py)
Writes  assets/runestone/packed/look/<look>/<name>.webp        nine per look
        assets/runestone/packed/layer/<layer>/<look>/<name>.webp   see LAYERS
        assets/runestone/packed/SOURCES              sha256 of every PNG that went in

A LAYER is what one painted set adds to a look: the pixels where `themes/<with>/` differs from
`themes/<look>/`, kept exactly (lossless, see-through everywhere else) and drawn over the look
by the app. One file per tile, because what a layer adds is lit by the tile under it.

The results are committed; no build runs this script. scripts/sync-runestone-assets.sh copies
them into both apps and refuses to run when SOURCES no longer matches the PNGs (= a painting
changed and this script was not run again):

    python3 -m venv /tmp/art && /tmp/art/bin/pip install pillow numpy
    /tmp/art/bin/python scripts/art/pack-themes.py

Adding a look or a layer: add it here, to RunestoneThemes (shared/src/commonMain) and to the
relay tool's lists (scripts/notice/publish-theme.mjs); RunestoneThemeAssetsTest holds the three
together.
"""
import hashlib
import shutil
import sys
from pathlib import Path

import numpy as np
from PIL import Image

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "assets" / "runestone"
OUT = SRC / "packed"

# <painting's file name>: <the name the apps load it by>  (the PAIRS of the sync script)
TILES = {
    "01_dark_ring_dark_r": "runestone_dim",
    "02_dark_ring_dark_r_blue_base_ring": "runestone_dim_ring",
    "03_dark_ring_dark_r_full_blue_forcefield": "runestone_dim_forcefield",
    "04_red_runes_dark_r": "runestone_bright",
    "05_red_runes_dark_r_blue_base_ring": "runestone_bright_ring",
    "06_red_runes_dark_r_full_blue_forcefield": "runestone_bright_forcefield",
    "07_red_runes_white_r": "runestone_bright_and_lit",
    "08_red_runes_white_r_blue_base_ring": "runestone_bright_and_lit_ring",
    "09_red_runes_white_r_full_blue_forcefield": "runestone_bright_and_lit_forcefield",
}
# look: the folder its nine paintings are in
LOOKS = {
    "default": SRC,
    "winter": SRC / "themes" / "winter",
    "deep-winter": SRC / "themes" / "deep-winter",
}
# layer: (the look it is painted on, the folder that holds that look WITH the layer painted in)
LAYERS = {
    "lantern": ("deep-winter", SRC / "themes" / "christmas"),      # painted by winter-theme.py --theme christmas
    "presents": ("deep-winter", SRC / "themes" / "presents"),      # painted by presents-layer.py
    "lucia": ("deep-winter", SRC / "themes" / "lucia"),            # painted by lucia-layer.py
}
SIZE = (624, 1254)
QUALITY = 90


def load(path: Path) -> np.ndarray:
    im = Image.open(path).convert("RGB")
    if im.size != SIZE:
        sys.exit(f"{path}: {im.size}, expected {SIZE}")
    return np.asarray(im)


def main() -> None:
    sources = []
    if OUT.exists():
        shutil.rmtree(OUT)
    total = 0
    for look, folder in LOOKS.items():
        for tile, name in TILES.items():
            src = folder / f"{tile}.png"
            sources.append(src)
            dst = OUT / "look" / look / f"{name}.webp"
            dst.parent.mkdir(parents=True, exist_ok=True)
            Image.fromarray(load(src)).save(dst, "WEBP", quality=QUALITY, method=6)
            total += dst.stat().st_size
    for layer, (look, folder) in LAYERS.items():
        for tile, name in TILES.items():
            base, withit = LOOKS[look] / f"{tile}.png", folder / f"{tile}.png"
            sources.append(withit)
            a, b = load(base), load(withit)
            changed = (a != b).any(axis=2)
            if not changed.any():
                sys.exit(f"layer {layer}: {withit} does not differ from {base}")
            rgba = np.zeros((SIZE[1], SIZE[0], 4), dtype=np.uint8)
            rgba[changed, :3] = b[changed]
            rgba[changed, 3] = 255
            dst = OUT / "layer" / layer / look / f"{name}.webp"
            dst.parent.mkdir(parents=True, exist_ok=True)
            Image.fromarray(rgba, "RGBA").save(dst, "WEBP", lossless=True, quality=100, method=6)
            total += dst.stat().st_size
    lines = []
    for src in sorted(set(sources)):
        digest = hashlib.sha256(src.read_bytes()).hexdigest()
        lines.append(f"{digest}  {src.relative_to(SRC).as_posix()}")
    (OUT / "SOURCES").write_text("\n".join(lines) + "\n")
    print(f"packed {len(LOOKS)} looks and {len(LAYERS)} layers: {total / 1e6:.1f} MB in {OUT.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
