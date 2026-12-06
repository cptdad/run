#!/usr/bin/env python3
"""Paints the `presents` layer: Christmas presents stacked round the foot of the runestone.

Reads   assets/runestone/themes/deep-winter/*.png      the look the layer is painted for
Writes  assets/runestone/themes/presents/*.png         the same nine pictures WITH the presents

scripts/art/pack-themes.py then keeps only what differs from deep-winter as the layer the apps
draw over the look (LAYERS there). One picture per tile, because the presents take the light of
the tile under them (the blue ring and the force field shine on them).

Every parcel is built as a FORM, not drawn flat (owner rule for anything added to the scene: it
must be painted INTO it): a box seen a little from above, its sides shaded by the scene's own
light (sky above, a little from the left), colours pulled down to the night level, wind-blown
snow on the sides, a snow cap on the top, a soft shadow, the snow drifted up against its foot,
and at the end softened to the sharpness of the painting round it. No reflections in the snow.

    python3 -m venv /tmp/art && /tmp/art/bin/pip install pillow numpy
    /tmp/art/bin/python scripts/art/presents-layer.py [tile file ...]
    RUNESTONE_ART_OUT=<folder>  paints somewhere else than the repository (to look before keeping)

Run it again after winter-theme.py has repainted deep-winter, then pack-themes.py.
"""
import importlib.util
import math
import os
import sys

import numpy as np
from PIL import Image, ImageDraw

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LOOK = os.path.join(ROOT, 'assets', 'runestone', 'themes', 'deep-winter')
sys.dont_write_bytecode = True          # no __pycache__ next to the scripts
_spec = importlib.util.spec_from_file_location('painter', os.path.join(ROOT, 'scripts', 'art', 'winter-theme.py'))
wt = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(wt)
W, H, SS = wt.W, wt.H, 4          # shapes are drawn at four times the size and reduced
wt.P = wt.THEMES['deep-winter']
G = wt.build_layers()             # the painter's own noise fields: the snow here lies in the same clumps
yy, xx = np.mgrid[0:H, 0:W].astype(np.float32)
sstep = wt.sstep
rng = np.random.RandomState(1224)


def fblur(a, r):
    """Gaussian blur that keeps floats (heights are not 0..1)."""
    a = np.asarray(a, np.float32)
    if r <= 0:
        return a
    k = int(math.ceil(3 * r))
    w = np.exp(-0.5 * (np.arange(-k, k + 1) / r) ** 2).astype(np.float32)
    w /= w.sum()
    for axis in (0, 1):
        pad = [(k, k) if i == axis else (0, 0) for i in range(2)]
        p = np.pad(a, pad, mode='edge')
        n = a.shape[axis]
        a = sum(w[i] * (p[i:i + n] if axis == 0 else p[:, i:i + n]) for i in range(2 * k + 1))
    return a


def fblur3(a, r):
    return np.stack([fblur(a[..., i], r) for i in range(3)], axis=-1)


FINE = np.clip((fblur(rng.uniform(0, 1, (H, W)), 0.7) - 0.5) * 3.0 + 0.5, 0, 1)      # per-pixel grain, 0..1
NIGHT = np.array([0.88, 0.96, 1.16], np.float32)                                   # what the night sky does to every colour
LIGHT = np.array([-0.40, -0.62, 0.67], np.float32)
LIGHT /= np.linalg.norm(LIGHT)


def L4():
    return Image.new('L', (W * SS, H * SS), 0)


def m4(img):
    return np.asarray(img.resize((W, H), Image.LANCZOS), np.float32) / 255.0


def P4(pts):
    return [(x * SS, y * SS) for x, y in pts]


def put(out, mask, colour):
    return out * (1 - mask[..., None]) + colour * mask[..., None]


def normals(h):
    gy, gx = np.gradient(h)
    n = np.stack([-gx, -gy, np.ones_like(h)], axis=-1)
    return n / np.linalg.norm(n, axis=-1, keepdims=True)


def lit(h, occl=0.06, occl_r=5.0):
    """How much of the scene's light a form takes: about 1 on a face turned to the sky, 0.3 underneath.
    Hollows between higher parts get less (they see less sky)."""
    n = normals(h)
    lam = np.clip(n @ LIGHT, 0, 1)
    hemi = 0.5 - 0.5 * n[..., 1]
    hollow = np.clip(1 - occl * np.clip(fblur(h, occl_r) - h, 0, None), 0.45, 1)
    return (0.30 + 0.48 * hemi + 0.42 * lam) * hollow, n


def snowed(h, mask, thick, bias=0.0):
    """Snow settles where a form faces upwards: its depth (in pixels) on the form `h`."""
    up = -normals(fblur(h, 1.2))[..., 1]
    lumps = 0.50 * G['n_fine'] + 0.25 * G['n_mid'] + 0.25 * FINE     # it lies in clumps, with bare places between
    lumps = (lumps - lumps.mean()) / (lumps.std() + 1e-6)
    amt = sstep(0.30, 0.62, up + 0.30 * lumps + bias) * np.clip(mask * 1.5, 0, 1)
    amt = np.maximum(amt, 0.8 * np.roll(amt, -1, 0))                 # it stands a little proud of the edge
    return fblur(amt, 0.9) * thick * (0.75 + 0.25 * np.clip(1 + 0.5 * lumps, 0, 2))


def lay_snow(out, h, depth, thick, snowc):
    """Paint the snow lying on a form: shaded as part of the form, a thin shadow under its lower edge."""
    a = sstep(0.12, 0.55, depth / thick)
    s, _ = lit(h + depth * 1.4, 0.04, 3.0)
    under = np.clip(fblur(np.roll(a, 2, 0), 1.0) - a, 0, 1)[..., None]
    c = snowc / 0.98 * (s * (0.95 + 0.10 * FINE))[..., None]
    return put(out * (1 - 0.30 * under), a, c)


def soften(out, x0, y0, x1, y1, r=0.8):
    """The thing takes the sharpness of the painting round it."""
    box = (sstep(x0 - 6, x0 + 6, xx) * sstep(x1 + 6, x1 - 6, xx) * sstep(y0 - 6, y0 + 6, yy) * sstep(y1 + 6, y1 - 6, yy))[..., None]
    return out * (1 - box) + fblur3(out, r) * box


PITCH = 0.26          # how much of the ground's depth is seen (the blue ring on the ground is this flat)


def poly(pts):
    img = L4()
    ImageDraw.Draw(img).polygon(P4(pts), fill=255)
    return m4(img)


def line(pts, width):
    img = L4()
    ImageDraw.Draw(img).line(P4(pts), fill=255, width=int(width * SS), joint='curve')
    return m4(img)


def present(out, x, y, w, d, h, yaw, paper, ribbon, pattern='plain', cap=5.0, bow=True, seed=0, ground=None, lean=0.0, sink=4.0, lift=0.0):
    """A wrapped box standing in the snow. (x, y): where the middle of its footprint is on the
    picture; w, d, h: width, depth, height in picture pixels; yaw: how it is turned (degrees)."""
    r = np.random.RandomState(1000 + seed)
    snowc = ground[int(y) + 4:int(y) + 20, int(x - w / 2):int(x + w / 2)].reshape(-1, 3).mean(axis=0)
    y = y - lift
    E = float(snowc.mean()) / 0.9
    c, s_ = math.cos(math.radians(yaw)), math.sin(math.radians(yaw))
    corners = [(sx * w / 2 * c - sz * d / 2 * s_, sx * w / 2 * s_ + sz * d / 2 * c) for sx, sz in ((-1, -1), (1, -1), (1, 1), (-1, 1))]

    def scr(X, Z, Y=0.0):
        return (x + X + lean * Y / h, y - PITCH * Z - Y)

    foot = poly([scr(X, Z) for X, Z in corners])
    # what it does to the snow: a soft dark place round its foot, and a faint shadow to the right
    k_sh = 0.5 if lift else 1.0
    out = out * (1 - 0.40 * k_sh * fblur(np.roll(foot, 2, 0), 5.0)[..., None])
    out = out * (1 - 0.34 * k_sh * fblur(np.roll(np.roll(foot, int(8 + 0.12 * h), 1), 2, 0), 8.0)[..., None])

    shaded = out.copy()

    def night(c, tone):
        c = np.array(c, np.float32)
        return (c * 0.80 + c.mean() * 0.20) * tone       # colours lose strength in this light
    paper = night(paper, 0.80)
    ribbon = night(ribbon, 0.86)
    whole = np.zeros((H, W), np.float32)
    edges = []
    for i in range(4):
        (X0, Z0), (X1, Z1) = corners[i], corners[(i + 1) % 4]
        nx, nz = (Z1 - Z0), -(X1 - X0)                    # outward normal of this side on the ground
        ln = math.hypot(nx, nz)
        nx, nz = nx / ln, nz / ln
        if nz >= -0.05:
            continue                                      # turned away from the viewer
        p0, p1 = scr(X0, Z0), scr(X1, Z1)
        m = poly([p0, p1, (p1[0] + lean, p1[1] - h), (p0[0] + lean, p0[1] - h)])
        lam = max(0.0, nx * LIGHT[0] + (-nz) * LIGHT[2])
        s = 0.30 + 0.24 + 0.42 * lam
        ex, ey = p1[0] - p0[0], p1[1] - p0[1]
        det = ex * (-h) - lean * ey
        u = ((xx - p0[0]) * (-h) - lean * (yy - p0[1])) / det
        v = (ex * (yy - p0[1]) - ey * (xx - p0[0])) / det
        tex = 0.94 + 0.12 * FINE
        if pattern == 'stripes':
            tex = tex * (1 + 0.07 * np.sin((u * math.hypot(ex, ey) + v * h) / 6.5 * math.pi))
        elif pattern == 'dots':
            du, dv = (u * math.hypot(ex, ey)) % 10.0 - 5.0, (v * h) % 10.0 - 5.0
            tex = tex * (1 + 0.30 * sstep(2.4, 1.0, np.hypot(du, dv)))
        elif pattern == 'kraft':
            tex = tex * (0.94 + 0.12 * fblur(G['n_fine'], 1.5))
        # darker toward the snow it stands in, a touch lighter where the top edge catches the sky
        tex = tex * (0.80 + 0.20 * sstep(0.0, 0.35, v)) * (1 + 0.10 * sstep(0.90, 1.0, v))
        colour = paper * (tex * s * E)[..., None] * NIGHT
        out = put(out, m, colour)
        # the ribbon up this side
        rw = max(2.0, 0.10 * math.hypot(ex, ey)) / math.hypot(ex, ey)
        band = m * sstep(rw / 2 + 0.02, rw / 2 - 0.02, np.abs(u - 0.5))
        sheen = 0.90 + 0.30 * sstep(rw / 2, 0.0, np.abs(u - 0.5))
        out = put(out, band, ribbon * (sheen * s * E * (0.94 + 0.12 * FINE))[..., None] * NIGHT)
        speck = sstep(0.66, 0.84, 0.55 * G['n_fine'] + 0.45 * FINE + 0.22 * sstep(0.45, 1.0, v) + 0.10 * sstep(0.6, 0.0, u) - 0.12) * m
        out = put(out, fblur(speck, 0.6) * 0.85, snowc / 0.98 * (0.80 + 0.2 * s))
        whole = np.maximum(whole, m)
        edges.append((p0, p1))
    # the top, with the ribbon crossing on it
    top_pts = [scr(X, Z, h) for X, Z in corners]
    top = poly(top_pts)
    out = put(out, top, paper * ((0.94 + 0.12 * FINE) * 0.98 * E)[..., None] * NIGHT)
    mids = [((top_pts[i][0] + top_pts[(i + 1) % 4][0]) / 2, (top_pts[i][1] + top_pts[(i + 1) % 4][1]) / 2) for i in range(4)]
    cross = np.maximum(line([mids[0], mids[2]], max(2.0, 0.10 * w)), line([mids[1], mids[3]], max(2.0, 0.10 * d) * 0.6)) * top
    out = put(out, cross, ribbon * (1.02 * E) * NIGHT)
    whole = np.maximum(whole, top)

    # snow has fallen on it: a cap on the top, thicker in the middle, hanging a little over the edges
    tcx, tcy = sum(p[0] for p in top_pts) / 4, sum(p[1] for p in top_pts) / 4
    grown = [(tcx + (px - tcx) * 1.06, tcy + (py - tcy) * 1.10 + 0.6) for px, py in top_pts]
    capm = np.maximum(poly(grown), np.roll(poly(grown), -int(round(cap * 0.75)), 0))
    lumps = 0.6 * G['n_fine'] + 0.4 * FINE
    capm = sstep(0.34, 0.62, fblur(capm, 1.3) + 0.30 * (lumps - 0.5))
    hcap = cap * (1.6 * fblur(capm, 1.5) + 1.4 * fblur(capm, 3.5)) + 1.2 * (G['n_fine'] - 0.5) * capm
    cs, _ = lit(hcap, 0.05, 3.0)
    under = np.clip(fblur(np.roll(capm, 2, 0), 1.1) - capm, 0, 1) * whole            # its thin shadow on the paper below
    out = out * (1 - 0.45 * under[..., None])
    out = put(out, capm, snowc / 0.98 * (cs * (0.96 + 0.08 * FINE))[..., None])

    # the bow: two soft loops and a knot, standing up out of the snow on the top
    if bow:
        bx, by = tcx + r.uniform(-1.5, 1.5), tcy - cap * 0.9
        k = max(0.55, min(0.95, w / 56.0))
        img = L4()
        dr = ImageDraw.Draw(img)
        for side in (-1, 1):
            ang = math.radians(r.uniform(14, 30))
            lx, ly = bx + side * 6.4 * k * math.cos(ang), by - 6.4 * k * math.sin(ang) * 0.8
            rot = Image.new('L', (int(17 * k * SS), int(12 * k * SS)), 0)
            ImageDraw.Draw(rot).ellipse([1, 1, rot.width - 2, rot.height - 2], fill=255)
            rot = rot.rotate(side * math.degrees(ang), expand=True, resample=Image.BICUBIC)
            img.paste(255, (int(lx * SS - rot.width / 2), int(ly * SS - rot.height / 2)), rot)
        dr.ellipse(P4([(bx - 2.6 * k, by - 2.8 * k), (bx + 2.6 * k, by + 2.2 * k)]), fill=255)
        for side in (-1, 1):                              # the two ends lying on the snow
            dr.line(P4([(bx, by), (bx + side * 5 * k, by + 4.5 * k), (bx + side * 8.5 * k, by + 5.5 * k)]), fill=255, width=int(2.6 * k * SS))
        bm = m4(img)
        bmask = sstep(0.30, 0.62, fblur(bm, 0.7))
        hb = 2.4 * fblur(bm, 1.0) + 3.0 * fblur(bm, 2.2) - 2.2 * fblur(np.clip(bm - fblur(bm, 1.6), 0, 1), 0.8)
        bs, bn = lit(hb, 0.10, 2.5)
        satin = (1 - bn[..., 2]) ** 2 * 0.10
        out = out * (1 - 0.35 * fblur(np.roll(bmask, 2, 0), 1.5)[..., None] * (1 - bmask)[..., None])
        out = put(out, bmask, ribbon * ((bs * 1.08 + satin) * E * (0.94 + 0.12 * FINE))[..., None] * NIGHT)
        dust = snowed(hb, bmask, 1.5, -0.05)
        out = lay_snow(out, hb + 3, dust, 1.3, snowc)

    # it has sunk into the snow: the snow lies up against its foot, deeper on the left (where
    # it drifted), with an uneven edge, and is the same snow as the ground round it
    if not lift:
        band = np.zeros((H, W), np.float32)
        for p0, p1 in edges:
            ux, uy = (p1[0] - p0[0]) / math.hypot(p1[0] - p0[0], p1[1] - p0[1]), (p1[1] - p0[1]) / math.hypot(p1[0] - p0[0], p1[1] - p0[1])
            band = np.maximum(band, line([(p0[0] - 5 * ux, p0[1] - 5 * uy - 0.2 * sink), (p1[0] + 5 * ux, p1[1] + 5 * uy - 0.2 * sink)], 2.0 * sink + 7.0))
        wave = 0.55 * G['n_mid'] + 0.45 * G['n_fine']
        deeper = 1.15 + 0.45 * sstep(x + w / 3, x - w / 2, xx)
        drift = sstep(0.34, 0.62, fblur(band, 1.8) * deeper * (0.70 + 0.55 * wave))
        drift = fblur(drift, 0.9)
        bank = 1.0 + 0.05 * np.clip(fblur(drift, 2.5) - fblur(np.roll(drift, 3, 0), 2.5), -1, 1)      # its top edge catches a little light
        out = put(out, drift, fblur3(shaded, 1.2) * bank[..., None])
    x0, x1 = x - (w + d) / 2 - 10, x + (w + d) / 2 + 14
    return soften(out, x0, y - h - PITCH * d - 22, x1, y + 12, 1.05)


RED = (0.46, 0.075, 0.085)
GREEN = (0.085, 0.27, 0.15)
KRAFT = (0.50, 0.37, 0.25)
CREAM = (0.72, 0.68, 0.60)
BLUE = (0.10, 0.17, 0.38)
GOLD = (0.74, 0.57, 0.24)
WHITE = (0.80, 0.79, 0.76)
TWINE = (0.60, 0.20, 0.16)

# x, y (foot), w, d, h, yaw, paper, ribbon, pattern, snow cap, bow, then: lean, sink, lift
PRESENTS = [
    # left of the middle: a big one in brown paper with a small red one on top, a green one and a little blue one in front
    (152, 917, 54, 40, 44, 22, KRAFT, TWINE, 'kraft', 6.0, False, 0, 5.0, 0),
    (148, 917, 28, 24, 20, -28, RED, GOLD, 'plain', 4.0, True, 0, 0, 44),
    (200, 930, 36, 30, 30, -24, GREEN, GOLD, 'plain', 5.0, True, -1.5, 5.0, 0),
    (236, 937, 24, 22, 18, 36, BLUE, GOLD, 'dots', 3.5, True, 1.5, 4.5, 0),
    # in the middle: a wide flat one, a green one on it, a tiny one on top of that; a red one beside
    (298, 925, 62, 40, 26, 10, CREAM, RED, 'dots', 4.5, False, 0, 4.0, 0),
    (292, 925, 34, 28, 26, -22, GREEN, RED, 'stripes', 4.5, False, 0, 0, 26),
    (293, 925, 18, 16, 13, 30, GOLD, RED, 'plain', 3.0, True, 0, 0, 52),
    (350, 936, 30, 26, 22, 32, RED, WHITE, 'plain', 4.0, True, 2.0, 5.0, 0),
    # right: a tall one against the stone, a big red one with a blue one on it, a small one in brown paper
    (466, 916, 38, 32, 56, -30, GREEN, RED, 'stripes', 5.5, True, 1.5, 5.0, 0),
    (416, 928, 56, 44, 40, 26, RED, WHITE, 'plain', 6.0, False, 0, 6.0, 0),
    (412, 928, 30, 26, 22, -18, BLUE, GOLD, 'dots', 4.0, True, 0, 0, 40),
    (490, 938, 28, 24, 20, 40, KRAFT, TWINE, 'kraft', 4.0, True, 2.0, 5.5, 0),
]


def paint(base):
    out = base.copy()
    order = sorted(PRESENTS, key=lambda p: (p[1] + (0.5 if p[13] else 0), p[13]))
    for i, (x, y, w, d, h, yaw, paper, ribbon, pattern, cap, bow, lean, sink, lift) in enumerate(order):
        out = present(out, x, y, w, d, h, yaw, paper, ribbon, pattern, cap, bow, seed=i, ground=base, lean=lean, sink=sink, lift=lift)
    # the blue ring's light falls on what stands next to it (nothing on a picture without the ring)
    changed = fblur(sstep(0.02, 0.08, np.abs(out - base).max(axis=2)), 1.0)
    blue = fblur(np.clip(base[..., 2] - base[..., 0] - 0.12, 0, 1), 14.0) * sstep(880, 930, yy)
    out = out + (changed * blue * 1.6)[..., None] * np.array([0.22, 0.50, 1.0], np.float32)
    return np.clip(out, 0, 1)


if __name__ == '__main__':
    names = sys.argv[1:] or sorted(n for n in os.listdir(LOOK) if n[:2].isdigit() and n.endswith('.png'))
    for n in names:
        if not os.path.isfile(os.path.join(LOOK, n)):
            sys.exit('not a deep-winter tile: %s' % n)
    out_dir = os.environ.get('RUNESTONE_ART_OUT') or os.path.join(ROOT, 'assets', 'runestone', 'themes', 'presents')
    os.makedirs(out_dir, exist_ok=True)
    for n in names:
        base = np.asarray(Image.open(os.path.join(LOOK, n)).convert('RGB'), np.float32) / 255.0
        Image.fromarray((paint(base) * 255 + 0.5).astype(np.uint8)).save(os.path.join(out_dir, n), optimize=True)
        print('wrote', n)
