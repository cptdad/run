#!/usr/bin/env python3
"""Paints the WINTER theme of the runestone art from the default paintings.

Reads the nine default tiles in assets/runestone/ and writes the winter set to
assets/runestone/themes/winter/ (same file names), plus the winter app icons under
themes/winter/icon/. The results are committed; no build runs this script. Run it again
only to change the winter look:

    python3 -m venv /tmp/art && /tmp/art/bin/pip install pillow numpy
    /tmp/art/bin/python scripts/art/winter-theme.py
    scripts/set-theme.sh winter          # copies the active theme to both platforms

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
OUT = os.path.join(SRC, 'themes', 'winter')
REF = '07_red_runes_white_r.png'
W, H = 624, 1254
SEED = 20261224
# The app icon is a full-width square of the lit tile. The default icon starts at y = 278;
# the winter one starts higher so the snow on the top of the stone is inside the picture.
ICON_TILE = '07_red_runes_white_r.png'
ICON_Y0 = 238
ICON_SIZES = {'app_icon_1024': 1024, 'ic_launcher_foreground_mdpi': 108, 'ic_launcher_foreground_hdpi': 162,
              'ic_launcher_foreground_xhdpi': 216, 'ic_launcher_foreground_xxhdpi': 324,
              'ic_launcher_foreground_xxxhdpi': 432}


def load(name):
    return np.asarray(Image.open(SRC + name).convert('RGB'), np.float32) / 255.0


def lum(a):
    return 0.299 * a[..., 0] + 0.587 * a[..., 1] + 0.114 * a[..., 2]


def blur(a, r):
    return np.asarray(Image.fromarray((np.clip(a, 0, 1) * 255).astype(np.uint8)).filter(ImageFilter.GaussianBlur(r)), np.float32) / 255.0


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
        flat = 1.0 / (1.0 + (s / 1.15) ** 2)            # 1 on a flat top, -> 0 on a steep flank
        if flat < 0.05:
            continue
        rise = 19.0 * flat * (0.75 + 0.5 * n1[x])       # snow piled above the rock
        drop = (6.0 + 11.0 * n2[x]) * flat + 2.0        # how far it laps down the face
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
    for _ in range(300):
        x, y = rng.uniform(0, W * 2), rng.uniform(0, H * 2)
        r = rng.uniform(1.0, 2.6); a = int(255 * rng.uniform(0.28, 0.8))
        d.ellipse([x - r, y - r, x + r, y + r], fill=a)
    for _ in range(34):
        x, y = rng.uniform(0, W * 2), rng.uniform(0, H * 2)
        r = rng.uniform(3.2, 5.0); a = int(255 * rng.uniform(0.3, 0.55))
        d.ellipse([x - r, y - r, x + r, y + r], fill=a)
    f = np.asarray(small.resize((W, H), Image.LANCZOS), np.float32) / 255.0
    big = Image.new('L', (W, H), 0); d = ImageDraw.Draw(big)
    for _ in range(7):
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
    return G


SNOW_TINT = np.array([0.90, 0.97, 1.12], np.float32)   # snow under a night sky: slightly blue
SHADE_TINT = np.array([0.72, 0.84, 1.12], np.float32)
ICE = np.array([0.17, 0.24, 0.35], np.float32)


def winterize(name, G):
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
    dust = sstep(0.46, 0.66, G['n_big'] * 0.55 + G['n_mid'] * 0.45) * (0.80 - 0.50 * far)
    dust = dust * (0.75 + 0.9 * (G['n_fine'] - 0.5)) * (1 - 0.7 * peb) * ice_a
    put(dust, (shade * 0.35 + snow * 0.65) * grain)
    rim = np.clip(peb - shift_down(peb, 4), 0, 1) * ice_a          # snow caps on the pebbles
    put(blur(rim, 0.7) * 0.9, snow * 0.95)
    shore = np.exp(-((yf - water_top - 4) / 13.0) ** 2) * (1 - stone) * (0.65 + 0.5 * G['n_mid'])
    put(shore * 0.9, snow * 0.9 * grain)

    # ---- banks: snow wherever the ground catches any light; the forest floor stays dark
    bank_zone = sstep(600, 650, yf) * (1 - sstep(770, 800, yf)) * (1 - stone)
    bank = bank_zone * sstep(0.018, 0.07, blur(L, 1.5)) * (0.65 + 0.5 * G['n_mid'])
    put(blur(bank, 1.2) * 0.85, (shade * 0.3 + snow * 0.7) * grain)

    # ---- trees: snow on the upper edges of the spruce silhouettes
    Ls = blur(L, 1.2)
    sky = Ls > 0.013
    tree = Ls < 0.009
    edge = tree & np.roll(sky, 3, axis=0) & (yy < 640) & (yy > 60)
    edge = edge.astype(np.float32) * (G['n_fine'] > 0.40) * (1 - stone)
    dab = np.maximum.reduce([edge, shift_down(edge, 1) * 0.8, shift_down(edge, 2) * 0.5])
    put(blur(dab, 0.7) * 0.7, shade * 0.9 + snow * 0.25)

    # ---- snow stuck to the face of the stone: it lodges on the upper side of bumps and
    #      carved lines everywhere, and in wind-plastered patches it covers more of the rock
    top2d = np.where(G['top'] >= 0, G['top'], 10 ** 6)[None, :].astype(np.float32)
    depth = yy - top2d
    patch = sstep(0.40, 0.56, G['n_big'] * 0.62 + G['n_mid'] * 0.38)
    belly = 0.55 + 0.45 * sstep(430, 760, yf)                       # the face leans back: more lower down
    windward = 1.0 - 0.35 * np.clip((xx - 150) / 330.0, 0, 1)       # blown in from the left
    clump = G['clump']
    face = stone * belly * windward * (0.10 * clump + patch * (0.14 + 0.86 * clump))
    face = face * (1 - 0.9 * np.clip(G['groove'] * 1.6, 0, 1))
    face = face * (0.80 + 0.9 * (G['n_fine'] - 0.5))
    face = face + stone * np.clip(1 - depth / 200.0, 0, 1) ** 1.5 * sstep(0.46, 0.70, G['n_mid'] * 0.5 + G['n_fine'] * 0.5) * 0.30
    face = blur(np.clip(face * 1.2, 0, 0.93), 0.6)
    under = np.clip(blur(shift_down(face, 2), 1.2) - face, 0, 1) * stone
    out = out * (1 - 0.30 * under[..., None])
    put(face * 0.95, snow * 0.92 * grain)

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
    put(G['flakes'] * 0.8, np.array([0.62, 0.68, 0.80], np.float32) * (0.6 + 0.4 * amb))

    # ---- emissive parts stay on top: the lit rune, the red runes, the blue ring / force field
    mx = a.max(axis=2)
    white = sstep(0.62, 0.86, mx) * sstep(0.45, 0.7, a.min(axis=2))
    red = sstep(0.22, 0.42, r - np.maximum(g, b))
    blue = sstep(0.16, 0.34, b - r) * sstep(0.38, 0.58, b)
    em = np.clip(np.maximum.reduce([white, red, blue * 0.8]), 0, 1)
    em = blur(em, 0.8)
    out = out * (1 - em[..., None]) + np.maximum(out, a) * em[..., None]

    return np.clip(out, 0, 1)


def save(arr_or_img, path):
    im = arr_or_img if isinstance(arr_or_img, Image.Image) else Image.fromarray((arr_or_img * 255 + 0.5).astype(np.uint8))
    im.save(path, optimize=True)


if __name__ == '__main__':
    os.makedirs(os.path.join(OUT, 'icon'), exist_ok=True)
    G = build_layers()
    names = sys.argv[1:] or sorted(n for n in os.listdir(SRC) if n[:2].isdigit() and n.endswith('.png'))
    for n in names:
        save(winterize(n, G), os.path.join(OUT, n))
        print('wrote', n)
    if ICON_TILE in names:
        square = Image.open(os.path.join(OUT, ICON_TILE)).convert('RGB').crop((0, ICON_Y0, W, ICON_Y0 + W))
        for name, size in ICON_SIZES.items():
            save(square.resize((size, size), Image.LANCZOS), os.path.join(OUT, 'icon', name + '.png'))
        print('wrote', len(ICON_SIZES), 'icons')
