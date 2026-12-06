#!/usr/bin/env python3
"""Paints the `lucia` layer: a Lucia crown on the runestone, a wreath of lingonberry twigs
with seven white candles, resting on the snow on top of the stone.

Reads   assets/runestone/themes/deep-winter/*.png      the look the layer is painted for
Writes  assets/runestone/themes/lucia/*.png            the same nine pictures WITH the crown

scripts/art/pack-themes.py then keeps only what differs from deep-winter as the layer the apps
draw over the look (LAYERS there). The FLAMES are not painted: the apps draw them, moving, at
the wicks (`WICKS` below; LuciaCandles in androidApp/.../RunestoneEffects.kt and
iosApp/iosApp/RunestoneEffects.swift hold the same numbers, LuciaCandlesTest fails when the
three disagree). The picture has the candles, a bright spot at each wick and the candles'
steady light on the wax, the wreath and the snow.

The crown is built as FORMS, not drawn flat (owner rule for anything added to the scene: it
must be painted INTO it): the wreath is a lumpy tube lit by the scene's own light, dark green
at the night level, with snow lying on it and sunk a little into the snow it rests on; the
candles are round, cool where the night lights them and warm near their flames; the two far
candles stand behind the top of the snow.

    python3 -m venv /tmp/art && /tmp/art/bin/pip install pillow numpy
    /tmp/art/bin/python scripts/art/lucia-layer.py [tile file ...]
    RUNESTONE_ART_OUT=<folder>  paints somewhere else than the repository (to look before keeping)

Run it again after winter-theme.py has repainted deep-winter, then pack-themes.py.
"""
import importlib.util
import math
import os
import sys

import numpy as np
from PIL import Image, ImageDraw

sys.dont_write_bytecode = True          # no __pycache__ next to the scripts
HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location('presents_layer', os.path.join(HERE, 'presents-layer.py'))
pl = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pl)            # the shared helpers (forms, light, snow) and the painter's noise
ROOT, LOOK, W, H, SS, G = pl.ROOT, pl.LOOK, pl.W, pl.H, pl.SS, pl.G
xx, yy, sstep, fblur, fblur3, FINE, NIGHT = pl.xx, pl.yy, pl.sstep, pl.fblur, pl.fblur3, pl.FINE, pl.NIGHT
L4, m4, P4, put, lit, snowed, lay_snow, soften, line = pl.L4, pl.m4, pl.P4, pl.put, pl.lit, pl.snowed, pl.lay_snow, pl.soften, pl.line

# The ring the crown lies in, seen almost from the side: middle, half width, half depth.
CX, CY, RA, RB = 307.0, 262.0, 84.0, 19.0
# The candles: where on the ring (degrees, 0 = nearest the viewer), how tall, and how far the
# top leans sideways (pixels): no two alike. The two at +-158 stand BEHIND the top of the snow;
# only what rises above the snow's edge shows.
CANDLES = ((158.0, 39.0, 0.7), (-158.0, 42.0, -0.6), (-74.0, 29.0, -0.8), (74.0, 32.0, 0.6),
           (-38.0, 35.0, 0.5), (38.0, 31.0, -0.7), (0.0, 34.0, 0.3))
CANDLE_W = 7.0
WARM = np.array([1.00, 0.66, 0.30], np.float32)        # candle light


def spot(theta):
    t = math.radians(theta)
    return CX + RA * math.sin(t), CY + RB * math.cos(t), math.cos(t)       # x, y, 1 = nearest


def size(depth):
    return 0.86 + 0.14 * (depth + 1) / 2                                    # the far ones are a little smaller


# Where each flame stands (its foot, picture pixels) and its size against the nearest one.
# The apps hold the same list.
WICKS = tuple((round(spot(th)[0] + lean, 1), round(spot(th)[1] + 2.0 - h * size(spot(th)[2]) - 2.0, 1), round(size(spot(th)[2]), 2))
              for th, h, lean in CANDLES)
# The same list written out, which LuciaCandlesTest compares with the two apps' lists. Changing
# the crown's shape changes WICKS: write the new numbers here and in both apps.
WICKS_FOR_THE_APPS = ((339.2, 210.6, 0.87), (274.9, 208.0, 0.87), (225.5, 239.7, 0.95), (388.3, 236.9, 0.95), (255.8, 242.5, 0.99), (358.0, 246.4, 0.99), (307.3, 247.0, 1.0))
if WICKS != WICKS_FOR_THE_APPS:
    sys.exit('lucia-layer.py: the crown moved; WICKS is now %r: update WICKS_FOR_THE_APPS and LuciaCandles in both apps' % (WICKS,))


def snow_top():
    """The top edge of the snow on the stone, per column (the same on all nine tiles)."""
    ref = np.asarray(Image.open(os.path.join(LOOK, '07_red_runes_white_r.png')).convert('RGB'), np.float32) / 255.0
    lum = fblur(ref.mean(axis=2), 1.0)[:400]
    top = np.full(W, 400.0, np.float32)
    for x in range(W):
        y = 264                           # from inside the snow upwards (a star above it is not its edge)
        if lum[y, x] <= 0.30:
            continue
        while y > 0 and lum[y - 1, x] > 0.30:
            y -= 1
        top[x] = y
    return top


TOP = snow_top()


def candle(theta, height, lean):
    """(mask, shade across, share of the height above the foot, x of the top, top y, size) of one candle."""
    x, y, depth = spot(theta)
    k = size(depth)
    w, h = CANDLE_W * k, height * k
    y0 = y + 2.0                      # its foot stands in the wreath
    up = np.clip((y0 - yy) / h, 0, 1)
    mid = x + lean * up               # it leans a little
    body = sstep(w / 2 + 0.6, w / 2 - 0.6, np.abs(xx - mid)) * sstep(y0 + 2.5, y0 + 1.0, yy) * sstep(y0 - h - 0.8, y0 - h + 0.8, yy)
    shoulder = 1 - sstep(1.2, 0.0, yy - (y0 - h)) * sstep(w / 2 - 2.0, w / 2 - 0.4, np.abs(xx - mid))     # rounded at the top
    across = np.clip((xx - mid) / (w / 2), -1, 1)
    return fblur(body * shoulder, 0.45), across, up, x + lean, y0 - h, k


def paint(base):
    out = base.copy()
    snowc = base[236:262, 270:345].reshape(-1, 3).mean(axis=0)              # the snow the crown rests on
    E = float(snowc.mean()) / 0.9
    behind = sstep(0.5, -1.0, yy - TOP[None, :])                             # 1 above the snow's top edge (the far candles show only there)

    def wax(out, theta, height, lean, clip=None, far=False):
        m, across, up, x, ytop, k = candle(theta, height, lean)
        if clip is not None:
            m = m * clip
        round_ = 0.62 + 0.38 * np.sqrt(np.clip(1 - across ** 2, 0, 1)) + 0.10 * np.clip(-across, 0, 1)   # a cylinder, the left side takes the sky
        cool = np.array([0.80, 0.74, 0.64], np.float32) * NIGHT * E * 0.90   # wax, a little warm also where only the night lights it
        glow = sstep(0.40, 1.0, up) ** 1.4 * (0.75 if far else 1.0)          # the wax is lit through near its flame
        foot = 0.55 + 0.45 * sstep(0.0, 0.30, up)                            # darker down in the twigs
        cool = cool * 1.0
        colour = cool[None, None, :] * (round_ * foot)[..., None] * (1 - 0.55 * glow[..., None]) + \
            (WARM * np.array([1.0, 1.12, 1.35], np.float32))[None, None, :] * (0.50 + 0.50 * round_[..., None]) * glow[..., None] * 0.95
        out = put(out, m, colour * (0.97 + 0.06 * FINE)[..., None])
        # the wick, and a bright spot where the flame sits (so a still picture reads as lit)
        wick = sstep(0.9 * k, 0.4 * k, np.abs(xx - x)) * sstep(ytop - 3.0 * k, ytop - 2.2 * k, yy) * sstep(ytop + 0.8, ytop - 0.2, yy)
        out = put(out, wick * (clip if clip is not None else 1.0), np.array([0.10, 0.07, 0.05], np.float32))
        sp = np.exp(-(np.hypot(xx - x, (yy - (ytop - 3.2 * k)) / 1.5) / (2.0 * k)) ** 2)
        return out + (sp * (clip if clip is not None else 1.0))[..., None] * np.array([1.0, 0.86, 0.50], np.float32) * 0.9

    # ---- the two far candles, behind the top of the snow
    for th, h, lean in CANDLES[:2]:
        out = wax(out, th, h, lean, clip=behind, far=True)

    # ---- the wreath: the near half of the ring, a lumpy tube of twigs
    arc = [spot(th)[:2] for th in np.linspace(-100, 100, 60)]
    core = line(arc, 15.0)
    lumps = 0.55 * G['n_fine'] + 0.45 * FINE
    # leaves and twig ends stick out of it all round: a ragged outline, not a band
    rng = np.random.RandomState(1213)
    img = L4()
    dr = ImageDraw.Draw(img)
    for _ in range(230):
        th = rng.uniform(-100, 100)
        lx, ly, _d = spot(th)
        off = rng.normal(0, 5.6)
        lx, ly = lx + rng.uniform(-2.5, 2.5), ly + off
        a, b_, rot = rng.uniform(2.6, 4.4), rng.uniform(1.2, 1.9), rng.uniform(0, math.pi)
        pts = [(lx + a * math.cos(t) * math.cos(rot) - b_ * math.sin(t) * math.sin(rot),
                ly + a * math.cos(t) * math.sin(rot) + b_ * math.sin(t) * math.cos(rot)) for t in np.linspace(0, 2 * math.pi, 14)]
        dr.polygon(P4(pts), fill=255)
    leaves = m4(img)
    twig = sstep(0.36, 0.60, fblur(core, 1.3) * (0.66 + 0.70 * lumps))
    twig = np.maximum(twig, sstep(0.5, 0.8, fblur(core, 1.0)))                # never thinner than its stem
    twig = fblur(np.maximum(twig, leaves * sstep(0.25, 0.55, lumps + 0.25)), 0.5)
    # what it does to the snow under it: it presses into the snow and shades it, most just below
    dark = 0.50 * fblur(np.roll(np.roll(twig, 4, 0), 2, 1), 3.2) + 0.25 * fblur(np.roll(twig, 2, 0), 1.4)
    out = out * (1 - (dark * (1 - twig))[..., None] * np.array([1.0, 0.96, 0.86], np.float32))

    # ---- the near candles stand in the wreath (it is painted over their feet)
    for th, h, lean in CANDLES[2:]:
        out = wax(out, th, h, lean)

    hw = 8.0 * fblur(core, 3.2) + 3.4 * fblur(twig, 1.0) + 3.0 * (lumps - 0.5) * twig + 2.0 * fblur(leaves, 0.6)
    s, n = lit(hw, 0.10, 2.5)
    leaf = np.array([0.105, 0.235, 0.125], np.float32) * (0.62 + 0.75 * fblur(FINE, 0.5))[..., None]   # small leaves, some catching more light
    leaf = leaf * (0.70 + 0.45 * sstep(0.30, 0.70, G['n_fine']))[..., None]                            # darker clumps among them
    leaf = leaf + np.array([0.05, 0.07, 0.02], np.float32) * sstep(0.72, 0.9, G['n_fine'])[..., None]
    out = put(out, twig, leaf * (s * E * 1.05)[..., None] * NIGHT)
    # lingonberries: a few small dull red beads among the leaves
    berries = np.zeros((H, W), np.float32)
    for _ in range(34):
        th = rng.uniform(-95, 95)
        bx, by, _d = spot(th)
        bx, by = bx + rng.uniform(-1.5, 1.5), by + rng.uniform(-6.0, 6.0)
        berries = np.maximum(berries, sstep(1.9, 0.9, np.hypot(xx - bx, yy - by)))
    berries = berries * twig
    out = put(out, berries, np.array([0.50, 0.075, 0.07], np.float32) * (0.75 + 0.5 * s[..., None]) * E * NIGHT)
    # snow has fallen on it, and it has sunk a little into the snow it lies on
    dust = snowed(hw, twig, 1.7, -0.22)
    feet = np.zeros((H, W), np.float32)                  # no snow where a candle stands in the twigs: the green shows round its foot
    for th, _h, _lean in CANDLES[2:]:
        feet = np.maximum(feet, sstep(8.0, 4.5, np.abs(xx - spot(th)[0])))
    dust = dust * (1 - 0.92 * feet)
    out = lay_snow(out, hw + 2, dust, 1.7, snowc)
    wave = 0.55 * G['n_mid'] + 0.45 * G['n_fine']
    under = line([(x, y + 9.5) for x, y in arc], 7.0)
    drift = fblur(sstep(0.38, 0.64, fblur(under, 1.6) * (0.55 + 0.85 * wave)), 0.9) * sstep(0.0, 3.0, yy - TOP[None, :])
    out = put(out, drift, fblur3(base, 1.2) * 0.985)                       # soft mounds of the snow lie up against its lower edge

    # ---- the candles' steady light: on the snow, the wreath and the stone near them, and a
    # faint glow in the air round each flame (the apps add the moving part)
    surface = np.maximum(sstep(-1.0, 2.0, yy - TOP[None, :]), np.maximum(twig, 0))
    light = np.zeros((H, W), np.float32)
    air = np.zeros((H, W), np.float32)
    for (fx, fy, k), (th, _h, _lean) in zip(WICKS, CANDLES):
        dist = np.hypot(xx - fx, yy - (fy - 4.0))
        near = 1.0 if math.cos(math.radians(th)) > 0 else 0.75
        light += near * np.exp(-(dist / 30.0) ** 2)
        air += near * np.exp(-(dist / 7.5) ** 2)
    out = out + (surface * np.clip(light, 0, 1.4) * 0.17)[..., None] * WARM
    out = out + (np.clip(air, 0, 1) * 0.16)[..., None] * WARM
    return np.clip(soften(out, CX - RA - 16, 190, CX + RA + 16, CY + RB + 18, 0.9), 0, 1)


if __name__ == '__main__':
    names = sys.argv[1:] or sorted(n for n in os.listdir(LOOK) if n[:2].isdigit() and n.endswith('.png'))
    for n in names:
        if not os.path.isfile(os.path.join(LOOK, n)):
            sys.exit('not a deep-winter tile: %s' % n)
    out_dir = os.environ.get('RUNESTONE_ART_OUT') or os.path.join(ROOT, 'assets', 'runestone', 'themes', 'lucia')
    os.makedirs(out_dir, exist_ok=True)
    for n in names:
        base = np.asarray(Image.open(os.path.join(LOOK, n)).convert('RGB'), np.float32) / 255.0
        Image.fromarray((paint(base) * 255 + 0.5).astype(np.uint8)).save(os.path.join(out_dir, n), optimize=True)
        print('wrote', n)
    print('WICKS =', WICKS)
