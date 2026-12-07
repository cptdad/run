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

The apps do not load these PNGs. `scripts/art/pack-themes.py` packs every look's nine tiles
into small WebP files under `packed/` (committed), and `scripts/sync-runestone-assets.sh`
copies that tree, byte for byte, into both apps:

- `androidApp/src/main/assets/runestone/` (read with `AssetManager`; the Android build runs
  the sync before `preBuild`),
- `iosApp/iosApp/Runestone/` (a folder in the app bundle; synced by the pre-push hook).

The sync is **idempotent** (a no-op when already in sync) and refuses to run when a
painting changed after the pack (`packed/SOURCES` holds the hash of every PNG that went in).
After changing a picture:

    /tmp/art/bin/python scripts/art/pack-themes.py     # see the script's header for the venv
    ./scripts/sync-runestone-assets.sh

and commit the paintings, `packed/` and the two platform copies together. The three pairing
pictures (app screenshots) and the app icon are still copied as PNG into `res/drawable` /
`Assets.xcassets`.

## Looks and layers: the relay decides what is shown

The apps carry **every look and layer**; which one is shown is decided at run time
(`RunestoneThemes.kt` in `shared/src/commonMain`, the single description of the rules):

- A **look** is a full set of the nine tiles: `default` (the paintings in this folder),
  `winter` and `deep-winter` (`themes/<look>/`).
- A **layer** is put on top of a look. `snowfall` is drawn by the app and fits every look.
  `lantern` is a snow lantern painted for `deep-winter` (one see-through picture per tile,
  `packed/layer/lantern/deep-winter/`, the pixels where `themes/christmas/` differs from
  `themes/deep-winter/`), whose candle light the app makes flicker. `presents` is Christmas
  presents stacked round the foot of the stone, also painted for `deep-winter`
  (`themes/presents/`). `lucia` is a Lucia crown on the stone (a wreath of lingonberry
  twigs with seven candles, `themes/lucia/`), painted for `deep-winter`, with candle flames
  drawn by the app; it is a layer of ONE DAY: the apps show it on 13 December only, by the
  phone's own calendar, however long the theme that names it holds (a debug build shows it
  every day). A layer with pictures is left out on a look it is not painted for; layers with
  pictures can be shown together.
- **The relay's theme**: `node scripts/notice/publish-theme.mjs --look deep-winter --layers
  snowfall,lantern --days 30` signs a small document (same key as the notice) and prints the
  command that puts it on a relay; the relay sends it in the `theme` header of its answer to `GET /` (no request of its
  own), and the app verifies it, keeps
  it in plain app storage (the passphrase screen shows the runestone before unlock) and shows
  it from then on. Removing the file on the relay brings the built-in theme back; so does
  the document's end date, on every phone, also one that never connects again.
- **The built-in theme** is what a phone shows without word from the relay: the file `THEME`
  here, one look optionally followed by layers (`winter`, or `deep-winter snowfall lantern`).
  The sync copies it into both apps. Its look also picks the **app icon**
  (`themes/<look>/icon/`, else `icon/` here): the icon ships with the build and the relay
  cannot change it.

      scripts/set-theme.sh                      # looks, layers and the built-in theme
      scripts/set-theme.sh winter
      scripts/set-theme.sh deep-winter snowfall lantern

  Commit what it changed; it ships with the next release. Store pictures (screenshots, the
  Play listing icon) are not themed.

Adding a look or a layer touches `pack-themes.py` (LOOKS / LAYERS), `RunestoneThemes`
(LOOKS / LAYER_LOOKS), `publish-theme.mjs` (the same two lists) and, for a drawn-only layer,
`DRAWN_LAYERS` in the sync script; `RunestoneThemeAssetsTest` fails when they disagree. An app
that is older than a look shows its built-in theme when the relay names that look, and leaves
out a layer it does not know.

`themes/winter/` is painted from the default tiles by `scripts/art/winter-theme.py`
(snow on the stone, frozen stream, snowfall; the glowing parts untouched), and
`themes/deep-winter/` by the same script with `--theme deep-winter` (the same
picture with a lot more snow: a thick cap, most of the face covered, snowy
spruces and banks, heavier snowfall; the blue ring lies in the snow as light: a glow
spread in the snow, drifted over in places, in a shallow melted bed), and
`themes/christmas/` with `--theme christmas` (deep-winter plus a snow lantern, a closed
dome of snowballs with a candle in it, on the snow in front of the stone).
`themes/presents/` is deep-winter plus the presents, painted by
`scripts/art/presents-layer.py` from the deep-winter tiles, and `themes/lucia/` is
deep-winter plus the Lucia crown, painted by `scripts/art/lucia-layer.py`: after repainting
deep-winter, run both again, then `pack-themes.py`, then the sync. The output is committed; no build runs
the scripts. A new theme needs all nine tiles pixel-aligned with each other, because the
app crossfades between them.

### What the app draws

`RunestoneEffects` (`androidApp/.../RunestoneEffects.kt` and `iosApp/iosApp/RunestoneEffects.swift`,
the same arithmetic on both; the PIN screens, the contact list and the conversations) draws
between the background picture and the screen's content:

- `snowfall` layer: gently falling snow. The `deep-winter` tiles hold no painted flakes
  (the icons, still pictures, do).
- `lantern` layer: the flicker of the candle in the snow lantern. The lantern is closed, so
  no flame is seen: the picture has the candle's light between the snowballs painted still,
  and the app lays a little more warm light over it that grows, fades and wanders. It is
  drawn round a fixed point of the picture, `FLAME_X`, `FLAME_Y` in the painter, and the app
  holds the same two numbers (`LanternFlame`; `LanternFlameTest` fails when painter, Android
  and iOS disagree).

- `lucia` layer: the seven candle flames of the Lucia crown, each fluttering on its own beat,
  with the light round it. They stand at the wicks the painter put there
  (`WICKS_FOR_THE_APPS` in `scripts/art/lucia-layer.py`; `LuciaCandles` in both apps;
  `LuciaCandlesTest` fails when the three disagree).

With animations switched off in the phone's settings (Android "Remove animations", iOS
"Reduce Motion") everything stands still.

### Plain mode draws none of this

Plain mode (settings menu, the row right under Language, id `settings_plain_mode`; Swedish
"Avskalat läge") is one Boolean, default off, kept in plain app storage (`PlainModeStore`:
`plain_mode` preferences on Android, the `plain_mode_on` UserDefaults key on iOS, on
`IosUserDefaultsKeys.all`; a wipe resets it). It is not vault state, never travels with a device
move and is never sent anywhere. On, it stops the DRAWING only: no runestone picture is decoded
or drawn (every call goes through `runestonePainter` / `RunestonePictures.image`) and
`RunestoneEffects` draws nothing, while the relay's theme is still read and kept as before. The
system font replaces Metamorphous (`runeFamily` in `ui/theme/Type.kt`, `RuneFace` in
`UIComponents.swift`). The connection text carries the state; in a chat, while the relay cannot
be reached, a small "Connecting to Relay" line (`plain_mode_relay_line`) stands where the
stone's dim state was the signal. `PlainModeWiringParitySourceTest` holds both platforms together.
