# Runestone assets — single source of truth

These PNGs are the ONE canonical copy of the main-screen runestone background,
all **624 × 1254**, a 3 × 3 matrix: three connection states — `dark_ring_dark_r`
(dim) → `red_runes_dark_r` (Tor up) → `red_runes_white_r` (relay up) — each in
three protection tiers matching the threat-level slider: plain (Casual),
`blue_base_ring` (Private), `full_blue_forcefield` (Maximum). The forcefield
tiers replaced the old Ægishjálmr-projection max-level variants. The dim tier
images double as the protection-level chooser's card art. **Edit them here,
keeping these numbered names** — the sync script maps each one onto the stable
`runestone_*` resource name the code references (Android resource names cannot
start with a digit; see the PAIRS table in the script). The dim/bright/lit
tiers map to `runestone_dim` / `runestone_bright` / `runestone_bright_and_lit`
(+ `_ring` / `_forcefield` suffixes).

They can't be shared as one native asset (Compose reads `res/drawable` via
`R.drawable.*`; SwiftUI reads `Assets.xcassets` from the app bundle), so
`scripts/sync-runestone-assets.sh` fans this canonical copy out to both:

- `androidApp/src/main/res/drawable/<name>.png` — auto-synced by the Android build
  (`syncRunestoneAssets` runs before `preBuild`).
- `iosApp/iosApp/Assets.xcassets/<name>.imageset/<name>.png` — synced by the
  pre-push hook (before the iOS build, which `xcodebuild` runs).

The sync is **idempotent** (a no-op when already in sync). After changing an
asset for a **local Xcode** build, run it by hand:

    ./scripts/sync-runestone-assets.sh

The two platform copies are kept committed so fresh checkouts and the IDE work
without a sync step; the build keeps them matching this canonical source. (If you
prefer a leaner git tree, the platform copies can be `.gitignore`d — but then a
local Xcode build needs a sync run first.)

## Themes (seasonal looks)

`THEME` in this folder holds one word: `default`, or the name of a folder under
`themes/`. A theme folder holds replacement pictures with the **same file names**
as the default set: the nine runestone tiles, and `icon/` for the app icon
(`app_icon_1024.png` for iOS, `ic_launcher_foreground_<density>.png` for Android;
the default ones are in `icon/` here). A file a theme does not hold falls back to
the default one. A theme may also replace the three pairing pictures (app
screenshots); the winter theme does not.

Switch with one command, then commit what it changed:

    scripts/set-theme.sh            # list themes, the active one is starred
    scripts/set-theme.sh winter
    scripts/set-theme.sh default

The theme is picked at build time: the sync script copies the active theme into
both platforms' asset stores, and the app always loads the same resource names.
A switch therefore reaches users with the next release, and going back takes
another one. Store pictures (screenshots, the Play listing icon) are not themed.

`themes/winter/` is painted from the default tiles by `scripts/art/winter-theme.py`
(snow on the stone, frozen stream, snowfall; the glowing parts untouched), and
`themes/deep-winter/` by the same script with `--theme deep-winter` (the same
picture with a lot more snow: a thick cap, most of the face covered, snowy
spruces and banks, heavier snowfall), and `themes/christmas/` with `--theme christmas`
(deep-winter plus a snow lantern, a little tower of snowballs with a candle in it, on the
snow in front of the stone). The output is committed; no build runs the script. A new theme needs all nine tiles
pixel-aligned with each other, because the app crossfades between them.

### Effects drawn by the app

A theme folder may hold a file `EFFECT` naming what the app draws between the
background picture and the screen's content, one word per line (`RunestoneEffects`
in `androidApp/.../RunestoneEffects.kt` and `iosApp/iosApp/RunestoneEffects.swift`,
the same arithmetic on both; the PIN screens, the contact list and the conversations):

- `snowfall`: gently falling snow. `deep-winter` and `christmas` have it, so their
  tiles hold no painted flakes (their icons, still pictures, do).
- `flame`: the fluttering flame of the candle in the snow lantern, and its light on
  the lantern. Only for pictures that hold the lantern (`christmas`): the flame is
  drawn at a fixed point of the picture, `FLAME_X`, `FLAME_Y` in the painter, and
  the app holds the same two numbers (`LanternFlame`; `LanternFlameTest` fails when
  painter, Android and iOS disagree). The picture itself has only the candle and a
  bright spot at the wick.

The sync script writes the words to `androidApp/src/main/res/values/runestone_theme.xml`
(one bool each) and to the iOS asset catalog (`runestone_effect` data set); both are
committed copies like the pictures. With animations switched off in the phone's
settings (Android "Remove animations", iOS "Reduce Motion") everything stands still.
