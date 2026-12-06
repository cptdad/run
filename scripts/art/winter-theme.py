#!/usr/bin/env python3
"""Paints the WINTER themes of the runestone art from the default paintings.

Reads the nine default tiles in assets/runestone/ and writes a winter set to
assets/runestone/themes/<theme>/ (same file names), plus its app icons under
themes/<theme>/icon/. Three looks, same painter, different amounts (the THEMES table):
`winter` (a light cover), `deep-winter` (a lot more snow everywhere) and `christmas`
(deep-winter with a snow lantern in front of the stone). The results are
committed; no build runs this script. Run it again only to change a look:

    python3 -m venv /tmp/art && /tmp/art/bin/pip install pillow numpy
    /tmp/art/bin/python scripts/art/winter-theme.py                       # winter
    /tmp/art/bin/python scripts/art/winter-theme.py --theme deep-winter
    /tmp/art/bin/python scripts/art/winter-theme.py --theme christmas
    scripts/set-theme.sh winter          # copies the chosen theme to both platforms

What it paints: snow on the top of the stone, snow stuck to its face (on the upper side
of the rock's own bumps, gathered in wind-blown patches, never in the carved lines), snow
on the banks and the spruces, a frozen stream (the painted pebbles and the reflection
stay), light snowfall. The lit rune, the red runes and the blue ring / force field are
put back on top untouched.

Every shape is derived ONCE (hand-traced outline of the stone, the dark tile's surface
relief, a fixed seed), so the nine tiles stay pixel-aligned and the dim/bright/lit
crossfades in the app do not make the snow move. Per tile only the light level differs.
"""
import math
import os
import sys

import numpy as np
from PIL import Image, ImageDraw, ImageFilter

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SRC = os.path.join(ROOT, 'assets', 'runestone') + os.sep
REF = '07_red_runes_white_r.png'
W, H = 624, 1254
SEED = 20261224
# The app icon is a full-width square of the lit tile. The default icon starts at y = 278;
# the winter ones start higher (icon_y0) so the snow on the top of the stone is inside the picture.
ICON_TILE = '07_red_runes_white_r.png'
ICON_SIZES = {'app_icon_1024': 1024, 'ic_launcher_foreground_mdpi': 108, 'ic_launcher_foreground_hdpi': 162,
              'ic_launcher_foreground_xhdpi': 216, 'ic_launcher_foreground_xxhdpi': 324,
              'ic_launcher_foreground_xxxhdpi': 432}


# How much of everything each look gets. `winter` holds the numbers the first winter set was
# painted with (its output must not change); `deep-winter` turns every one of them up.
THEMES = {
    'winter': dict(
        icon_y0=238,
        app_snowfall=False,
        cap_rise=19.0, cap_drop=(6.0, 11.0), cap_flat=1.15, cap_taper=0,   # snow on the top: height, lap down the face, reach down the shoulders
        flakes=(300, 34, 7), flake_alpha=0.8,
        dust=(0.46, 0.66, 0.80, 0.50),                        # snow on the ice: noise threshold lo/hi, cover far, loss near the viewer
        shore=(13.0, 1.0),                                    # drift along the far shore: width, strength
        bank=(0.018, 0.07, 0.65, 0.5, 0.85, 0.3, 0.7), floor=None, ground=None,
        tree_w=(1.0, 0.8, 0.5), tree=(0.40, 0.7, 0.9, 0.25), tree_y0=60, boughs=0.0, lantern=None,
        patch=(0.40, 0.56), face=(0.10, 0.14, 0.86, 1.2, 0.93), solid=None, soft=None, sprinkle=(200.0, 0.30),
    ),
    'deep-winter': dict(
        icon_y0=222,
        app_snowfall=True,      # the app draws falling snow over this look (the snowfall layer): none is painted into the tiles
        cap_rise=31.0, cap_drop=(11.0, 19.0), cap_flat=2.3, cap_taper=34,
        flakes=(720, 95, 16), flake_alpha=0.9,
        dust=(0.40, 0.62, 0.70, 0.45),
        shore=(24.0, 1.1),
        bank=(0.004, 0.03, 0.88, 0.24, 0.97, 0.2, 0.8), floor=(0.72, 0.5),      # floor: cover of the unlit ground, its snow share
        # The whole stream under snow (see winterize): strength of the drift shading, the even
        # light level of the cover (starlight), how much glow it takes from the ring next to it.
        ground=dict(relief=2.4, level=0.47, glow=0.55), lantern=None,
        tree_w=(1.0, 1.0, 0.95, 0.85, 0.7, 0.5, 0.3), tree=(0.20, 0.95, 0.65, 0.55), tree_y0=114, boughs=0.55,
        patch=(0.30, 0.48), face=(0.16, 0.22, 0.78, 1.5, 0.96), solid=None, sprinkle=(320.0, 0.50),
        # The face snow is painted as a layer with thickness instead (see winterize): how much of the
        # noise field is covered, width of the thin halo round each patch, pull of the rock's ledges,
        # more low down, less on the lee (right) side, strength of the dusting, relief shading, rune glow.
        soft=dict(cover=0.47, halo=0.10, ledge=0.05, low=0.14, lee=0.13, dust=0.34, ledge_dust=0.15, relief=1.6, glow=0.45),
    ),
}
# `christmas` is deep-winter plus a snow lantern (a closed dome of snowballs with a candle in it)
# on the snow in front of the stone. scripts/art/pack-themes.py turns the difference from
# deep-winter into the `lantern` layer, and the app makes the candle light flicker: FLAME_X /
# FLAME_Y below are where the flame's base is, and the app holds the same two numbers
# (LanternFlame in androidApp/.../RunestoneEffects.kt and iosApp/iosApp/RunestoneEffects.swift).
FLAME_X, FLAME_Y = 150, 1137
# The blue ring on deep snow (see "ON the snow" in winterize): how strong the glow in the snow is
# and its colour, where and how much drifted snow hides the ring, the light between its lines,
# how bright a painted pixel must be to count as a line, the lit near edge and shaded far edge
# of the bed it has melted.
RING_ON_SNOW = dict(halo=0.30, tint=(0.62, 0.86, 1.0), cover=(0.50, 0.70), bury=0.6, body=0.32,
                    core=(0.42, 0.70), rim=0.5, lip=0.35)
THEMES['christmas'] = dict(
    THEMES['deep-winter'],
    # centre, where the lowest balls rest, ball radius, rings from the ground up as (ring radius,
    # balls), how much the rings are seen from above, light on the snow round it (reach, strength)
    # A CLOSED, tall, round dome (owner's pick 2026-12-06, "hög kupa"): no ball is left out, the
    # candle is seen only as light between the balls. `heights`: how far above the lowest ring
    # each ring sits (a half circle of radius 50, drawn out 1.55 times in height).
    lantern=dict(x=FLAME_X, base=1160, ball=13.0,
                 rings=((50.0, 13), (47.8, 12), (41.5, 11), (32.1, 8), (21.1, 5), (9.5, 3), (0, 1)),
                 heights=(0.0, 22.7, 43.3, 59.4, 70.2, 76.1, 77.5), tilt=0.20, pool=(135.0, 0.60)),
)
P = THEMES['winter']


def load(name):
    return np.asarray(Image.open(SRC + name).convert('RGB'), np.float32) / 255.0


def lum(a):
    return 0.299 * a[..., 0] + 0.587 * a[..., 1] + 0.114 * a[..., 2]


def blur(a, r):
    return np.asarray(Image.fromarray((np.clip(a, 0, 1) * 255).astype(np.uint8)).filter(ImageFilter.GaussianBlur(r)), np.float32) / 255.0


def blur3(a, r):
    return np.stack([blur(a[..., i], r) for i in range(3)], axis=-1)


def sstep(lo, hi, x):
    t = np.clip((x - lo) / (hi - lo), 0, 1)
    return t * t * (3 - 2 * t)


def noise(scale, seed, octaves=3):
    r = np.random.default_rng(seed)
    acc = np.zeros((H, W), np.float32); amp = 1.0; tot = 0.0
    for o in range(octaves):
        s = max(2, int(scale / (2 ** o)))
        small = r.random((H // s + 3, W // s + 3)).astype(np.float32)
        im = Image.fromarray((small * 255).astype(np.uint8)).resize((W, H), Image.BICUBIC)
        acc += np.asarray(im, np.float32) / 255.0 * amp; tot += amp; amp *= 0.5
    return acc / tot


def stretched(seed, sx, sy):
    """Smooth noise whose blobs are about sx wide and sy tall."""
    r = np.random.default_rng(seed)
    small = r.random((H // sy + 3, W // sx + 3)).astype(np.float32)
    return np.asarray(Image.fromarray((small * 255).astype(np.uint8)).resize((W, H), Image.BICUBIC), np.float32) / 255.0


def moved(a, dx, dy):
    """The picture moved dx to the right and dy down; the edge pixels are repeated (no wrap-around)."""
    return np.pad(a, ((dy, 0), (dx, 0)), mode='edge')[:H, :W]


# The tile without the blue ring / force field that each blue tile was painted from.
PLAIN_OF = {'02': '01', '03': '01', '05': '04', '06': '04', '08': '07', '09': '07'}


def shift_down(a, n):
    out = np.zeros_like(a)
    if n > 0:
        out[n:] = a[:-n]
    elif n < 0:
        out[:n] = a[-n:]
    else:
        out = a.copy()
    return out


# The stone's outline, traced by hand on gridded zooms of the lit tile.
TOP_PTS = [(191, 355), (197, 333), (205, 313), (215, 297), (230, 283), (250, 273), (270, 268), (290, 266), (310, 265),
           (330, 265), (350, 268), (370, 274), (390, 284), (410, 305), (425, 335)]
LEFT_PTS = [(188, 400), (170, 450), (153, 500), (145, 550), (137, 600), (129, 650), (122, 700), (115, 750), (110, 800),
            (105, 850), (103, 900), (104, 918)]
RIGHT_PTS = [(433, 360), (445, 400), (455, 450), (463, 500), (472, 550), (480, 600), (489, 650), (497, 700), (503, 750),
             (507, 800), (510, 850), (512, 900), (510, 918)]


def build_geometry():
    """The stone's outline, traced by hand on gridded zooms of the reference tile (the right
    flank is in shadow and reads as sky, so colour alone does not find it)."""
    ref = load(REF)
    yy, xx = np.mgrid[0:H, 0:W]
    poly = TOP_PTS + RIGHT_PTS + LEFT_PTS[::-1]
    pm = Image.new('L', (W * 2, H * 2), 0)
    ImageDraw.Draw(pm).polygon([(x * 2, y * 2) for x, y in poly], fill=255)
    stone_f = np.asarray(pm.resize((W, H), Image.LANCZOS), np.float32) / 255.0
    stone_f = blur(stone_f, 1.2)
    stone = stone_f > 0.5
    x0, x1 = 103, 512
    top = np.full(W, -1, np.int32); bot = np.full(W, -1, np.int32)
    tx = [p[0] for p in TOP_PTS]; ty = [p[1] for p in TOP_PTS]
    for x in range(tx[0], tx[-1] + 1):
        top[x] = int(round(np.interp(x, tx, ty)))
    for x in range(x0, x1 + 1):
        ys = np.where(stone[:, x])[0]
        if len(ys):
            bot[x] = ys.max()
            if top[x] < 0:
                top[x] = ys.min()
    return dict(ref=ref, stone=stone, stone_f=stone_f, top=top, bot=bot, x0=x0, x1=x1, cap_x0=tx[0], cap_x1=tx[-1], yy=yy, xx=xx)


def snow_cap(G):
    """Alpha of the snow lying on the stone's top and shoulders + a 0..1 'height' for shading."""
    top, x0, x1 = G['top'], G['cap_x0'], G['cap_x1']
    n1 = noise(38, SEED + 2)[300]       # 1-D wobble, taken from one noise row
    n2 = noise(11, SEED + 3)[500]
    cap = np.zeros((H, W), np.float32)
    hmap = np.zeros((H, W), np.float32)
    ts = top.astype(np.float32).copy()
    xs = np.arange(x0, x1 + 1)
    # smooth the contour for the slope estimate
    k = 9
    sm = np.convolve(np.pad(ts[x0:x1 + 1], k, mode='edge'), np.ones(2 * k + 1) / (2 * k + 1), mode='valid')
    slope = np.gradient(sm)
    for i, x in enumerate(xs):
        s = abs(slope[i])
        flat = 1.0 / (1.0 + (s / P['cap_flat']) ** 2)            # 1 on a flat top, -> 0 on a steep flank
        if flat < 0.05:
            continue
        rise = P['cap_rise'] * flat * (0.75 + 0.5 * n1[x])       # snow piled above the rock
        if P['cap_taper']:
            # a deep cap thins out towards its two ends instead of stopping like a lid
            rise *= 0.25 + 0.75 * float(sstep(0, P['cap_taper'], min(x - x0, x1 - x)))
        drop = (P['cap_drop'][0] + P['cap_drop'][1] * n2[x]) * flat + 2.0        # how far it laps down the face
        ya = int(round(top[x] - rise)); yb = int(round(top[x] + drop))
        ya = max(ya, 0)
        cap[ya:yb + 1, x] = 1.0
        hmap[ya:yb + 1, x] = np.linspace(1.0, 0.0, yb - ya + 1)
    soft = blur(cap, 2.2)
    alpha = sstep(0.36, 0.62, soft)                     # rounded, slightly swollen outline
    hmap = blur(hmap, 2.5)
    return alpha, hmap


def cracks(G):
    """Crack lines in the ice, drawn on the ground plane (vertical foreshortening)."""
    rng = np.random.default_rng(SEED + 7)
    img = Image.new('L', (W, H), 0); d = ImageDraw.Draw(img)

    def walk(x, y, ang, length, depth):
        steps = int(length / 16)
        for _ in range(steps):
            seg = rng.uniform(10, 26)
            ang += rng.uniform(-0.55, 0.55)
            nx = x + math.cos(ang) * seg
            ny = y + math.sin(ang) * seg * 0.28
            if not (0 <= nx < W and 930 <= ny < H):
                break
            d.line([x, y, nx, ny], fill=int(255 * (0.55 + 0.45 * rng.random())), width=1)
            if depth < 2 and rng.random() < 0.22:
                walk(nx, ny, ang + rng.choice([-1, 1]) * rng.uniform(0.6, 1.2), length * 0.45, depth + 1)
            x, y = nx, ny

    for _ in range(5):
        walk(rng.uniform(20, W - 20), rng.uniform(960, H - 30), rng.uniform(0, 2 * math.pi), rng.uniform(140, 360), 0)
    c = np.asarray(img, np.float32) / 255.0
    return blur(c, 0.6), blur(c, 2.6)


def flakes():
    rng = np.random.default_rng(SEED + 9)
    small = Image.new('L', (W * 2, H * 2), 0); d = ImageDraw.Draw(small)
    for _ in range(P['flakes'][0]):
        x, y = rng.uniform(0, W * 2), rng.uniform(0, H * 2)
        r = rng.uniform(1.0, 2.6); a = int(255 * rng.uniform(0.28, 0.8))
        d.ellipse([x - r, y - r, x + r, y + r], fill=a)
    for _ in range(P['flakes'][1]):
        x, y = rng.uniform(0, W * 2), rng.uniform(0, H * 2)
        r = rng.uniform(3.2, 5.0); a = int(255 * rng.uniform(0.3, 0.55))
        d.ellipse([x - r, y - r, x + r, y + r], fill=a)
    f = np.asarray(small.resize((W, H), Image.LANCZOS), np.float32) / 255.0
    big = Image.new('L', (W, H), 0); d = ImageDraw.Draw(big)
    for _ in range(P['flakes'][2]):
        x, y = rng.uniform(0, W), rng.uniform(0, H)
        r = rng.uniform(5, 9)
        d.ellipse([x - r, y - r, x + r, y + r], fill=int(255 * rng.uniform(0.10, 0.2)))
    f = np.maximum(blur(f, 0.5), blur(np.asarray(big, np.float32) / 255.0, 2.4))
    return f


def build_layers():
    G = build_geometry()
    G['cap'], G['cap_h'] = snow_cap(G)
    G['crack'], G['crack_halo'] = cracks(G)
    G['flakes'] = flakes()
    G['n_big'] = noise(90, SEED + 11)
    G['n_mid'] = noise(30, SEED + 12)
    G['n_fine'] = noise(7, SEED + 13, 2)
    G['ref_stone_lum'] = float(lum(G['ref'])[G['stone']].mean())
    # Where snow can lodge on the face: the upper side of every bump and carved line of the
    # rock, read from the evenly lit dark tile (bright surface with shadow right below it).
    t = lum(load('01_dark_ring_dark_r.png'))
    e = blur(np.clip(t - shift_down(t, -3), 0, 1), 0.8)
    ledge = sstep(0.008, 0.04, e)
    G['clump'] = sstep(0.20, 0.48, blur(ledge, 2.2))               # ledges grown into connected lumps
    G['groove'] = blur(sstep(0.015, 0.05, blur(t, 5) - t), 1.4)     # carved lines: snow stays out of them
    if P['boughs']:
        # Where the spruces and the sky are, read ONCE from the reference tile: read per tile,
        # the darker tiles give other outlines and the tree snow would come and go in a crossfade.
        lr = blur(lum(G['ref']), 1.2)
        G['sky_ref'] = lr > 0.013
        G['tree_ref'] = lr < 0.009
        # snow on the spruce boughs: short flat streaks, wider than tall
        G['bough'] = stretched(SEED + 17, 13, 5)
    if P['ground']:
        # drifts on the ice: seen at a low angle, so much wider than tall
        G['drift'] = 0.6 * stretched(SEED + 21, 150, 46) + 0.4 * stretched(SEED + 22, 60, 18)
    return G


SNOW_TINT = np.array([0.90, 0.97, 1.12], np.float32)   # snow under a night sky: slightly blue
SHADE_TINT = np.array([0.72, 0.84, 1.12], np.float32)
ICE = np.array([0.17, 0.24, 0.35], np.float32)


WARM = np.array([1.00, 0.62, 0.24], np.float32)        # candle light on snow


def lantern(out, G, amb):
    """A snow lantern: rings of snowballs stacked into a closed, round dome, a candle inside. The
    far balls are seen from their lit inner side through the gaps between the near ones; no ball
    is left out, so the candle shows only as light between the balls. That light is painted
    still; the app makes it flicker (LanternFlame on both platforms)."""
    s = P['lantern']
    cx, base, r0 = float(s['x']), float(s['base']), float(s['ball'])
    yy, xx = np.mgrid[0:H, 0:W].astype(np.float32)
    rng = np.random.RandomState(SEED + 77)
    fx, fy = float(FLAME_X), float(FLAME_Y) - 9.0       # the middle of the flame: where the light comes from
    dflame = np.hypot(xx - fx, yy - fy)

    # light on the snow round the lantern, flattened because the ground is seen at a low angle;
    # snow that already is light takes more of it
    reach, strength = s['pool']
    d = np.hypot(xx - cx, (yy - (base - 4)) / 0.36)
    # The light leaves through the gaps between the lowest balls, so close to the lantern it lies
    # on the snow in rays with the balls' shadows between them; farther out they run together.
    ang = np.arctan2((yy - (base - 4)) / 0.36, xx - cx)
    gaps = s['rings'][0][1]
    ray = (0.5 + 0.5 * np.cos(gaps * ang + 2.2 * np.sin(3 * ang + 1.0) + 1.1 * np.sin(7 * ang))) ** 1.5
    lanes = 1 - 0.38 * np.exp(-d / 60.0) * (1 - ray)
    pool = (np.exp(-(d / reach) ** 2) * strength * blur(np.clip(lanes, 0, 1), 1.5))[..., None]
    out = out * (1 + pool * np.array([1.25, 0.60, 0.10], np.float32)) + WARM * pool * 0.05
    # where the lowest balls meet the snow it is darkest: they stand in their own shadow
    reachx = max(r for r, _ in s['rings']) + r0
    out = out * (1 - 0.26 * np.exp(-((yy - (base - 3)) / 5.0) ** 2) * sstep(reachx + 8, reachx - 8, np.abs(xx - cx)))[..., None]
    ground = out.copy()
    snowc = out[int(base) - 150:int(base) + 40, int(cx) - 120:int(cx) + 120].reshape(-1, 3).mean(axis=0) / (1 + 0.2 * strength)

    rows = [base - r0 - 1.0 - h for h in s['heights']]
    balls = []
    for k, (ring, n) in enumerate(s['rings']):
        for j in range(n):
            th = 2 * math.pi * (j + (0.5 if k % 2 == 0 else 0.0)) / n + rng.uniform(-0.04, 0.04)
            depth = math.cos(th)                        # 1 = nearest the viewer
            bx = cx + ring * math.sin(th) + rng.uniform(-1.6, 1.6)
            by = rows[k] + ring * s['tilt'] * depth + rng.uniform(-1.8, 1.8)
            balls.append((ring * depth if n > 1 else 0.5, bx, by, r0 * rng.uniform(0.84, 1.10), rng.uniform(0.84, 1.10)))   # sorted far to near
    balls.sort()

    def disc(bx, by, r):
        dx, dy = (xx - bx) / r, (yy - by) / r
        q = dx * dx + dy * dy
        # hand-rolled balls: no outline is a true circle
        edge = np.sqrt(q) + 0.13 * (G['n_fine'] - 0.5) + 0.10 * (G['n_mid'] - 0.5)
        return sstep(1.08, 0.92, edge), dx, dy, np.sqrt(np.clip(1 - q, 0, 1))

    grain = (0.90 + 0.20 * G['n_fine'])[..., None]

    def snowball(out, bx, by, r, glow, tone):
        """Night-lit snow, with the candle's light coming through the ball and round its edge."""
        m, dx, dy, nz = disc(bx, by, r)
        # light from above, a little from the left; the surface is lumpy, packed snow
        up = np.clip(0.5 - 0.5 * dy - 0.12 * dx + 0.35 * (G['n_fine'] - 0.5) + 0.20 * (G['n_mid'] - 0.5), 0, 1)[..., None]
        col = (SHADE_TINT * 0.50 * (1 - up) + SNOW_TINT * 1.02 * up) * float(snowc.mean()) / 0.95 * tone * grain
        through = glow * math.exp(-(math.hypot(bx - fx, by - fy) / 50.0) ** 2)      # the ball as a whole: warmer the nearer the candle
        # light leaking round the edge, most on the side of the ball that faces the candle
        toward = np.clip(0.55 + 0.45 * (dx * (fx - bx) + dy * (fy - by)) / (math.hypot(fx - bx, fy - by) + 1e-6), 0, 1)
        rim = glow * (1 - nz) ** 1.4 * np.exp(-(dflame / 62.0) ** 2) * toward
        col = col * (1 + through * np.array([0.25, 0.0, -0.25], np.float32)) \
            + WARM * (through * (0.20 + 0.20 * nz) + 0.95 * rim)[..., None]
        return out * (1 - m[..., None]) + col * m[..., None]

    # the far balls from outside (what shows of them is the lantern's outline)
    for depth, bx, by, r, tone in balls:
        if depth < 0:
            out = snowball(out, bx, by, r, 0.35, tone)

    # the inside, seen between the near balls: the far balls' inner sides, lit by the candle
    half = np.interp(yy[:, 0], rows[::-1], [ring for ring, _ in s['rings']][::-1], left=0.0)
    inside = sstep(half[:, None] + 1.5, half[:, None] - 1.5, np.abs(xx - cx)) * sstep(rows[-1] - 1.0, rows[-1] + 3.0, yy) \
        * sstep(base - 2.0, base - 6.0, yy)
    near = np.exp(-(dflame / 42.0) ** 2)[..., None]
    lit = np.array([0.42, 0.15, 0.03], np.float32) + np.array([0.58, 0.55, 0.32], np.float32) * near
    bumps = np.zeros((H, W), np.float32)
    for depth, bx, by, r, tone in balls:
        if depth < 0:
            m, _, _, nz = disc(bx, by, r * 1.15)
            bumps = np.maximum(bumps, m * (0.55 + 0.45 * nz))
    out = out * (1 - inside[..., None]) + lit * (0.55 + 0.45 * bumps)[..., None] * inside[..., None]

    # the candle: a short stub; a bright spot where the flame sits, so a small still picture reads as lit
    stub = sstep(4.4, 3.2, np.abs(xx - fx)) * sstep(FLAME_Y - 0.5, FLAME_Y + 1.5, yy) * sstep(FLAME_Y + 24, FLAME_Y + 20, yy)
    wax = np.array([0.95, 0.84, 0.60], np.float32) * (0.70 + 0.30 * sstep(3.6, 0.0, np.abs(xx - fx)))[..., None]
    out = out * (1 - stub[..., None]) + wax * stub[..., None]
    spot = np.exp(-(np.hypot(xx - fx, (yy - (FLAME_Y - 5.0)) / 1.6) / 3.2) ** 2)[..., None]
    out = out * (1 - spot) + np.array([1.0, 0.88, 0.55], np.float32) * spot

    # the near balls, the farthest of them first
    for depth, bx, by, r, tone in balls:
        if depth >= 0:
            out = snowball(out, bx, by, r, 1.0, tone)

    # a painting, not a drawing: the balls' edges as soft as the rest of the picture
    box = sstep(110.0, 90.0, np.abs(xx - cx))[..., None] * sstep(rows[-1] - 40.0, rows[-1] - 25.0, yy)[..., None]
    out = out * (1 - box) + blur3(out, 1.0) * box

    # the lowest balls sit a little way down in the snow
    # uneven, and banked up a little on one side, as drifted snow lies against anything standing in it
    edge = yy + 14.0 * (G['n_mid'] - 0.5) + 7.0 * (G['n_fine'] - 0.5) + 0.0012 * (xx - cx) ** 2 + 5.0 * np.exp(-((xx - cx - 34) / 24.0) ** 2)
    lip = sstep(base - 9.0, base - 2.0, edge) * sstep(100.0, 80.0, np.abs(xx - cx))
    return out * (1 - lip[..., None]) + ground * lip[..., None]


def winterize(name, G, flakes=True):
    a = load(name)
    L = lum(a)
    r, g, b = a[..., 0], a[..., 1], a[..., 2]
    yy, xx = G['yy'], G['xx']
    yf = yy.astype(np.float32)
    # feathered at the base, so the ice meets the stone without a ruled line
    stone = G['stone_f'] * (1 - sstep(904, 926, yf))
    amb = float(L[G['stone']].mean()) / G['ref_stone_lum']
    amb = 0.55 + 0.45 * min(1.25, amb)                  # dim tiles get dimmer snow, never black
    # Snow takes part of its brightness from the light that already falls where it lies,
    # on top of a floor (starlight), so it reads as snow but never glows on its own.
    light = (np.clip(0.27 + 1.3 * blur(np.minimum(L, 0.45), 26), 0.28, 0.72) * amb)[..., None]
    snow = SNOW_TINT * light
    shade = SHADE_TINT * light * 0.52
    grain = 1.0 + (G['n_fine'] - 0.5)[..., None] * 0.16
    out = a.copy()

    def put(alpha, colour):
        nonlocal out
        al = np.clip(alpha, 0, 1)[..., None]
        out = out * (1 - al) + colour * al

    # ---- ice: the painting stays (pebbles, reflection); it is cooled, lifted a little and
    #      gets snow lying on it, thicker towards the far shore
    water_top = np.full((H, W), 772.0, np.float32)     # the stone itself is masked out below
    ice_a = sstep(-10, 20, yf - water_top) * (1 - stone)
    peb = np.clip((L - blur(L, 12)) * 9.0, 0, 1) * sstep(0.02, 0.09, L)
    peb = blur(peb, 0.8)
    grey = L[..., None] * np.array([0.92, 1.0, 1.12], np.float32)
    ice = (a * 0.55 + grey * 0.45) * 0.90 + ICE * amb * 0.24 + ((G['n_mid'] - 0.5) * 0.03)[..., None]
    far = sstep(930, 1120, yf)                           # 0 at the far shore, 1 near the viewer
    ice = ice + (G['crack'] * 0.15 * far)[..., None] * np.array([0.75, 0.86, 1.0]) * amb
    ice = ice + (G['crack_halo'] * 0.05 * far)[..., None] * np.array([0.6, 0.75, 1.0]) * amb
    put(ice_a, ice)
    d0, d1, d2, d3 = P['dust']
    dust = sstep(d0, d1, G['n_big'] * 0.55 + G['n_mid'] * 0.45) * (d2 - d3 * far)
    dust = dust * (0.75 + 0.9 * (G['n_fine'] - 0.5)) * (1 - 0.7 * peb) * ice_a
    put(dust, (shade * 0.35 + snow * 0.65) * grain)
    rim = np.clip(peb - shift_down(peb, 4), 0, 1) * ice_a          # snow caps on the pebbles
    put(blur(rim, 0.7) * 0.9, snow * 0.95)
    shore = np.exp(-((yf - water_top - 4) / P['shore'][0]) ** 2) * (1 - stone) * (0.65 + 0.5 * G['n_mid'])
    put(shore * 0.9 * P['shore'][1], snow * 0.9 * grain)
    glow = None
    if P['ground'] or P['soft']:
        glow = np.clip(blur3(a, 5) - blur3(a, 28), 0, 1)     # light the runes and the ring throw on what lies next to them
    if P['ground']:
        # Deep snow covers the whole stream: an unbroken cover with soft drifts, and nothing of the
        # water's mirror images left (no bare ice, no light or glow taken from the painting there).
        gp = P['ground']
        # The stone stands IN the snow: the cover climbs a few pixels up its base along a wavy
        # line, so there is no ruled edge where they meet.
        xs = np.arange(W, dtype=np.float32)
        climb = (2.0 + 14.0 * G['n_mid'][700] + 9.0 * G['n_big'][400]
                 + 13.0 * np.exp(-((xs - 112) / 42.0) ** 2) + 10.0 * np.exp(-((xs - 503) / 42.0) ** 2))   # higher at the corners
        foot_y = 906.0 - climb[None, :]
        column = np.maximum(sstep(98, 106, xx) * (1 - sstep(508, 516, xx)), sstep(0.03, 0.25, blur(G['stone_f'], 3)))
        foot = sstep(-9, 9, yf - foot_y) * column * (1 - sstep(916, 944, yf))
        ground = np.maximum(ice_a, foot)
        # Where the painting shows mirror images (below the stone's base). The blue ring lies on
        # the ground itself, so its ellipse is not part of it on the tiles that have the ring.
        refl = sstep(930, 950, yf)
        if name[:2] in PLAIN_OF:
            refl = refl * sstep(0.92, 1.08, ((xx - 306) / 272.0) ** 2 + ((yf - 915) / 66.0) ** 2)
        drift = blur(G['drift'], 3.0)
        relief = (drift - moved(drift, 6, 0)) + (drift - moved(drift, 0, 4))    # > 0 on the side that faces the upper left
        glit = np.clip(1.0 + gp['relief'] * relief, 0.72, 1.14) * (0.93 + 0.14 * G['n_mid'])
        even = gp['level'] * amb * (0.92 + 0.16 * G['n_big'])
        painted = sstep(790, 850, yf)            # the painting's own light is used only up at the far shore
        glight = light[..., 0] * (1 - painted) + even * painted
        put(ground, (SNOW_TINT * (glight * glit)[..., None] + glow * gp['glow'] * (1 - refl)[..., None]) * grain)

    # ---- banks: snow wherever the ground catches any light; the forest floor stays dark
    bank_zone = sstep(600, 650, yf) * (1 - sstep(770, 800, yf)) * (1 - stone)
    b0, b1, b2, b3, b4, b5, b6 = P['bank']
    if P['floor']:
        # deep snow also lies where no light reaches: a dim cover over the whole ground
        fa, fs = P['floor']
        put(blur(bank_zone, 3.0) * sstep(612, 700, yf) * fa * (0.7 + 0.6 * G['n_mid']), (shade * (1 - fs) + snow * fs) * grain)
    bank = bank_zone * sstep(b0, b1, blur(L, 1.5)) * (b2 + b3 * G['n_mid'])
    put(blur(bank, 1.2) * b4, (shade * b5 + snow * b6) * grain)

    # ---- trees: snow on the upper edges of the spruce silhouettes
    Ls = blur(L, 1.2)
    sky = Ls > 0.013
    tree = Ls < 0.009
    if 'tree_ref' in G:
        sky, tree = G['sky_ref'], G['tree_ref']
    edge = tree & np.roll(sky, 3, axis=0) & (yy < 640) & (yy > P['tree_y0'])
    t0, t1, t2, t3 = P['tree']
    edge = edge.astype(np.float32) * (G['n_fine'] > t0) * (1 - stone)
    dab = np.maximum.reduce([shift_down(edge, i) * w if i else edge for i, w in enumerate(P['tree_w'])])
    if P['boughs']:
        inside = blur((tree & (yy < 640) & (yy > P['tree_y0'])).astype(np.float32), 2.0) * (1 - stone)
        bough = sstep(0.60, 0.74, G['bough']) * sstep(0.75, 1.0, inside) * (0.5 + 0.5 * sstep(60, 420, yf))
        put(blur(bough, 0.8) * P['boughs'], shade * 0.85 + snow * 0.2)
    put(blur(dab, 0.7) * t1, shade * t2 + snow * t3)

    # ---- snow stuck to the face of the stone: it lodges on the upper side of bumps and
    #      carved lines everywhere, and in wind-plastered patches it covers more of the rock
    top2d = np.where(G['top'] >= 0, G['top'], 10 ** 6)[None, :].astype(np.float32)
    depth = yy - top2d
    patch = sstep(P['patch'][0], P['patch'][1], G['n_big'] * 0.62 + G['n_mid'] * 0.38)
    belly = 0.55 + 0.45 * sstep(430, 760, yf)                       # the face leans back: more lower down
    windward = 1.0 - 0.35 * np.clip((xx - 150) / 330.0, 0, 1)       # blown in from the left
    clump = G['clump']
    f0, f1, f2, f3, f4 = P['face']
    face = stone * belly * windward * (f0 * clump + patch * (f1 + f2 * clump))
    if P['solid']:
        # deep snow: in the middle of each wind patch the rock is covered outright
        c0, c1, c2 = P['solid']
        face = face + stone * belly * windward * sstep(c0, c1, G['n_big'] * 0.62 + G['n_mid'] * 0.38) * c2
    face = face * (1 - 0.9 * np.clip(G['groove'] * 1.6, 0, 1))
    face = face * (0.80 + 0.9 * (G['n_fine'] - 0.5))
    face = face + stone * np.clip(1 - depth / P['sprinkle'][0], 0, 1) ** 1.5 * sstep(0.46, 0.70, G['n_mid'] * 0.5 + G['n_fine'] * 0.5) * P['sprinkle'][1]
    face = blur(np.clip(face * f3, 0, f4), 0.6)
    facec = snow * 0.92 * grain
    if P['soft']:
        # Deep snow has thickness: a soft layer that is opaque where it is thick and a see-through
        # dusting where it is thin, lit from the upper left along its own relief, darker where the
        # stone itself is in shadow, and picking up the glow of the runes next to it.
        s = P['soft']
        base = G['n_big'] * 0.62 + G['n_mid'] * 0.38
        # one field decides where the snow holds: wind patches, pushed up on the rock's ledges,
        # lower down on the leaning face and on the windward (left) side
        field = (base + s['ledge'] * (clump - 0.4) + 0.05 * (G['n_fine'] - 0.5)
                 + s['low'] * (sstep(430, 760, yf) - 0.5) - s['lee'] * np.clip((xx - 150) / 330.0, 0, 1))
        free = (1 - 0.92 * np.clip(G['groove'] * 1.6, 0, 1)) * stone
        # the right flank is a dark side turned away from the viewer: bright snow there reads as a lump
        free = free * (0.25 + 0.75 * sstep(0.2, 0.8, blur(np.roll(G['stone_f'], -36, axis=1), 6)))
        thick = blur(sstep(s['cover'], s['cover'] + 0.07, field) * free, 1.5)
        thin = sstep(s['cover'] - s['halo'], s['cover'], field) * s['dust'] * (0.5 + G['n_fine'])
        thin = thin + clump * s['ledge_dust'] * (0.6 + 0.8 * G['n_fine'])
        thin = thin + np.clip(1 - depth / P['sprinkle'][0], 0, 1) ** 1.5 * sstep(0.40, 0.70, G['n_mid']) * P['sprinkle'][1]
        face = np.clip(np.maximum(thick * 0.96, blur(thin * free, 0.7)), 0, 0.96)
        hm = blur(thick, 3.5)
        relief = (hm - moved(hm, 4, 0)) + (hm - moved(hm, 0, 4))    # > 0 on the side that faces the upper left
        lit = np.clip(1.0 + s['relief'] * relief, 0.70, 1.14) * (0.93 + 0.14 * G['n_mid'])
        near = np.clip(0.34 + 1.3 * blur(np.minimum(L, 0.45), 14), 0.30, 0.80) * amb
        facec = (SNOW_TINT * (near * lit)[..., None] + glow * s['glow']) * grain
    under = np.clip(blur(shift_down(face, 2), 1.2) - face, 0, 1) * stone
    out = out * (1 - 0.30 * under[..., None])
    put(face * 0.95, facec)

    # ---- shadow under the cap, then the cap
    cap = G['cap']; h = G['cap_h']
    sh = np.clip(blur(shift_down(cap, 7), 4.0) - cap, 0, 1) * stone
    out = out * (1 - 0.5 * sh[..., None])
    body = sstep(0.0, 0.5, h)[..., None]
    side = (1.10 - 0.22 * np.clip((xx - 190) / 240.0, 0, 1))[..., None]      # a little more light from the left
    capc = (shade * 1.3 * (1 - body) + snow * 1.08 * body) * grain * side
    put(cap, capc)

    # (No snow is drawn along the foot of the stone: a band there, or separate heaps, read
    #  as a painted stripe. The ice simply runs in under the feathered base.)

    # ---- falling snow
    if flakes:
        put(G['flakes'] * P['flake_alpha'], np.array([0.62, 0.68, 0.80], np.float32) * (0.6 + 0.4 * amb))

    # ---- emissive parts stay on top: the lit rune, the red runes, the blue ring / force field
    mx = a.max(axis=2)
    white = sstep(0.62, 0.86, mx) * sstep(0.45, 0.7, a.min(axis=2))
    red = sstep(0.22, 0.42, r - np.maximum(g, b))
    blue = sstep(0.16, 0.34, b - r) * sstep(0.38, 0.58, b)
    em = np.clip(np.maximum.reduce([white, red, blue * 0.8]), 0, 1)
    em = blur(em, 0.8)
    if P['ground']:
        em = em * (1 - refl)      # the glowing parts' mirror images lie under the snow
    if P['ground'] and name[:2] in PLAIN_OF:
        # On a snow-covered ground the blue ring and field would pale against the light snow.
        # Only the painted effect itself counts (what this tile has and its plain twin has not),
        # and not its mirror image in the water, which lies under the snow.
        twin = next(n for n in sorted(os.listdir(SRC)) if n.startswith(PLAIN_OF[name[:2]] + '_'))
        effect = sstep(0.04, 0.14, np.abs(a - load(twin)).max(axis=2))
        # ABOVE the snow (the force field): the original blue is put back as painted.
        zone = sstep(835, 860, yf) * blur(ground, 1.5)          # the snow the ring lies in
        bl = (blur(blue * effect, 0.8) * (1 - refl) * (1 - zone))[..., None]
        out = out * (1 - bl) + a * bl
        # ON the snow the ring is LIGHT LYING IN THE SNOW, not paint on it (owner 2026-12-06: the
        # ring put back as painted looked stuck on). The painting's ring is taken as the light
        # itself, and the snow does to it what snow does:
        rp = RING_ON_SNOW
        e = blur(effect * sstep(0.10, 0.30, np.maximum(b - r, lum(a) - 0.5)), 1.0) * (1 - refl) * zone
        src = a * e[..., None]
        # - it takes the light in and spreads it: strongest close by, a faint blue far out,
        #   brighter on the sides of the drifts that face it;
        halo = (0.55 * blur3(src, 3.0) + 0.95 * blur3(src, 9.0) + 0.90 * blur3(src, 24.0)) * np.array(rp['tint'], np.float32)
        out = out + halo * (np.clip(glit, 0.72, 1.14) * (0.90 + 0.20 * G['n_fine']) * rp['halo'])[..., None]
        # - it has drifted over the ring in places: there only the glow comes through;
        cover = sstep(rp['cover'][0], rp['cover'][1], 0.55 * G['n_mid'] + 0.45 * G['n_fine'] + 0.35 * (blur(G['drift'], 2.0) - 0.5))
        vis = 1 - rp['bury'] * cover
        out = out + a * (e * vis * rp['body'])[..., None]        # the band of light between the lines
        core = (sstep(rp['core'][0], rp['core'][1], lum(a)) * e * vis)[..., None]   # the bright lines and runes
        out = out * (1 - core) + np.maximum(out, a) * core
        # - the ring has melted itself a shallow bed: the snow's edge on the near side is lit from
        #   below, the edge on the far side throws a thin shadow into the bed.
        band = blur(e, 2.0)
        near_edge = np.clip(moved(band, 0, 3) - band, 0, 1) * zone
        out = out * (1 + rp['rim'] * near_edge[..., None] * np.array([0.7, 0.9, 1.2], np.float32))
        far_edge = np.clip(band - moved(band, 0, 3), 0, 1) * zone
        out = out * (1 - rp['lip'] * far_edge[..., None])
        em = em * (1 - blur(effect, 1.0) * zone)                 # on the snow the ring is done above
    out = out * (1 - em[..., None]) + np.maximum(out, a) * em[..., None]

    if P['lantern']:
        out = lantern(out, G, amb)
    return np.clip(out, 0, 1)


def save(arr_or_img, path):
    im = arr_or_img if isinstance(arr_or_img, Image.Image) else Image.fromarray((arr_or_img * 255 + 0.5).astype(np.uint8))
    im.save(path, optimize=True)


if __name__ == '__main__':
    # Everything is checked before the first picture is written.
    args = sys.argv[1:]
    theme = 'winter'
    if '--theme' in args:
        i = args.index('--theme')
        if i + 1 >= len(args):
            sys.exit('--theme needs a name (known: %s)' % ', '.join(THEMES))
        theme = args[i + 1]
        args = args[:i] + args[i + 2:]
    if theme not in THEMES:
        sys.exit('unknown theme: %s (known: %s)' % (theme, ', '.join(THEMES)))
    for n in args:
        if n.startswith('-') or not os.path.isfile(SRC + n):
            sys.exit('not a default tile in assets/runestone/: %s' % n)
    P = THEMES[theme]
    # RUNESTONE_ART_OUT: paint somewhere else than the repository (to look before keeping)
    OUT = os.environ.get('RUNESTONE_ART_OUT') or os.path.join(SRC, 'themes', theme)
    os.makedirs(os.path.join(OUT, 'icon'), exist_ok=True)
    G = build_layers()
    names = args or sorted(n for n in os.listdir(SRC) if n[:2].isdigit() and n.endswith('.png'))
    for n in names:
        save(winterize(n, G, flakes=not P['app_snowfall']), os.path.join(OUT, n))
        print('wrote', n)
    if ICON_TILE in names:
        # The icon is a still picture: it keeps its painted flakes also where the app draws the snowfall.
        lit = Image.fromarray((winterize(ICON_TILE, G) * 255 + 0.5).astype(np.uint8))
        square = lit.crop((0, P['icon_y0'], W, P['icon_y0'] + W))
        for name, size in ICON_SIZES.items():
            save(square.resize((size, size), Image.LANCZOS), os.path.join(OUT, 'icon', name + '.png'))
        print('wrote', len(ICON_SIZES), 'icons')
