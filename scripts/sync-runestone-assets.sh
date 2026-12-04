#!/bin/sh
# ---------------------------------------------------------------------------
# Fan the canonical runestone PNGs (assets/runestone/) out to BOTH platforms'
# native asset stores. This is the single-source-of-truth pipeline: edit the
# file ONCE under assets/runestone/ and every build re-syncs the two platform
# copies, so the Android drawable and the iOS imageset can never drift.
#
# Why not one shared asset? The UIs are native (Compose reads res/drawable via
# R.drawable.*; SwiftUI reads Assets.xcassets from the app bundle) — a KMP
# module can't hand a raw PNG to both, so we keep one source + copy.
#
# Idempotent: only copies when the target differs (compared by SHA-256), so a
# steady-state build produces NO working-tree churn. Run automatically by the
# Android build (preBuild) and the pre-push hook; run by hand for local Xcode:
#     ./scripts/sync-runestone-assets.sh
# Usage: no arguments. Exit 0 = in sync (or synced); non-zero = a source PNG is
# missing, the theme is unknown, or a copy failed (set -eu). Not a release gate.
#
# THEMES. assets/runestone/THEME holds one word: "default" or the name of a
# folder under assets/runestone/themes/. A theme folder holds replacements with
# the SAME file names as the default set (the nine runestone tiles, and icon/
# for the app icon); a file it does not hold falls back to the default one. To
# switch: scripts/set-theme.sh <name>, then commit what it changed. The app
# itself knows nothing about themes: it always loads the same resource names.
# ---------------------------------------------------------------------------
set -eu

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$REPO_ROOT/assets/runestone"
ANDROID_DIR="$REPO_ROOT/androidApp/src/main/res/drawable"
IOS_XCASSETS="$REPO_ROOT/iosApp/iosApp/Assets.xcassets"

# The runestone matrix shared by both platforms (all 624x1254): three
# connection states (dim / bright / bright_and_lit) x three protection tiers
# (plain / _ring / _forcefield — Casual / Private / Maximum). The blue-forcefield
# tiers replaced the old Ægishjálmr-projection max-level variants.
#
# Each entry is <canonical source name>:<platform resource name>. The canonical
# PNGs keep the artist's numbered names; Android resource names cannot start
# with a digit, so the fan-out maps them onto the stable runestone_* names the
# code references (same name on iOS so the platforms can't drift).
#
# Also the three "Adding contacts" carousel panels (720x767) — real app
# screenshots of the pairing flow (Choice / Show-secret QR / connected chat),
# shipped identically to both platforms so the onboarding art can't drift.
PAIRS="01_dark_ring_dark_r:runestone_dim
02_dark_ring_dark_r_blue_base_ring:runestone_dim_ring
03_dark_ring_dark_r_full_blue_forcefield:runestone_dim_forcefield
04_red_runes_dark_r:runestone_bright
05_red_runes_dark_r_blue_base_ring:runestone_bright_ring
06_red_runes_dark_r_full_blue_forcefield:runestone_bright_forcefield
07_red_runes_white_r:runestone_bright_and_lit
08_red_runes_white_r_blue_base_ring:runestone_bright_and_lit_ring
09_red_runes_white_r_full_blue_forcefield:runestone_bright_and_lit_forcefield
pairing_choice:pairing_choice
pairing_secret:pairing_secret
pairing_chat:pairing_chat"

# The app icon, per theme like the tiles: <source under icon/>:<platform file>.
ICON_PAIRS="app_icon_1024:iosApp/iosApp/Assets.xcassets/AppIcon.appiconset/app_icon_1024.png
ic_launcher_foreground_mdpi:androidApp/src/main/res/mipmap-mdpi/ic_launcher_foreground.png
ic_launcher_foreground_hdpi:androidApp/src/main/res/mipmap-hdpi/ic_launcher_foreground.png
ic_launcher_foreground_xhdpi:androidApp/src/main/res/mipmap-xhdpi/ic_launcher_foreground.png
ic_launcher_foreground_xxhdpi:androidApp/src/main/res/mipmap-xxhdpi/ic_launcher_foreground.png
ic_launcher_foreground_xxxhdpi:androidApp/src/main/res/mipmap-xxxhdpi/ic_launcher_foreground.png"

THEME=default
if [ -f "$SRC/THEME" ]; then THEME="$(tr -d '[:space:]' < "$SRC/THEME")"; fi
[ -n "$THEME" ] || THEME=default
THEME_DIR="$SRC/themes/$THEME"
if [ "$THEME" != default ]; then
    # Exact entry name, not just "the directory exists": on a Mac "Winter" opens
    # the folder "winter", on the Linux build machines it does not.
    if ! ls "$SRC/themes" 2>/dev/null | grep -qxF -- "$THEME"; then
        echo "  ERROR: assets/runestone/THEME names '$THEME' but there is no assets/runestone/themes/$THEME/" >&2
        exit 1
    fi
    # A misspelt file name in a theme would silently fall back to the default
    # picture, so every PNG in the theme must be one this script knows.
    # (read line by line: the checkout's path may hold spaces)
    unknown="$(find "$THEME_DIR" -name '*.png' | while IFS= read -r f; do
        rel="${f#"$THEME_DIR"/}"; rel="${rel%.png}"
        known=0
        for pair in $PAIRS; do [ "${pair%%:*}" = "$rel" ] && known=1; done
        for pair in $ICON_PAIRS; do [ "icon/${pair%%:*}" = "$rel" ] && known=1; done
        [ "$known" -eq 1 ] || echo "$rel.png"
    done)"
    if [ -n "$unknown" ]; then
        echo "  ERROR: theme '$THEME' holds a file that is not a name of the default set:" >&2
        echo "$unknown" | sed 's/^/    /' >&2
        exit 1
    fi
fi

# The active theme's copy of $1 (path under assets/runestone, no extension)
# when the theme has one, else the default file.
resolve() {
    if [ "$THEME" != default ] && [ -f "$THEME_DIR/$1.png" ]; then
        echo "$THEME_DIR/$1.png"
    else
        echo "$SRC/$1.png"
    fi
}

sha() { shasum -a 256 "$1" 2>/dev/null | cut -d' ' -f1; }

# Copy $1 -> $2 only if they differ (or $2 is missing). Echoes on change.
copy_if_changed() {
    src="$1"; dst="$2"
    if [ ! -f "$src" ]; then
        echo "  ERROR: canonical asset missing: $src" >&2
        return 1
    fi
    if [ ! -f "$dst" ] || [ "$(sha "$src")" != "$(sha "$dst")" ]; then
        mkdir -p "$(dirname "$dst")"
        cp "$src" "$dst"
        echo "  synced -> ${dst#"$REPO_ROOT"/}"
    fi
}

# Every source must be there BEFORE anything is copied, so a missing file can
# never leave the platforms with half of one theme and half of another.
for pair in $PAIRS; do
    picked="$(resolve "${pair%%:*}")"
    [ -f "$picked" ] || { echo "  ERROR: canonical asset missing: $picked" >&2; exit 1; }
done
for pair in $ICON_PAIRS; do
    picked="$(resolve "icon/${pair%%:*}")"
    [ -f "$picked" ] || { echo "  ERROR: canonical asset missing: $picked" >&2; exit 1; }
done

changed=0
for pair in $PAIRS; do
    # NB: copy_if_changed assigns src/dst globally (no locals in sh) — keep
    # these loop names distinct.
    from="${pair%%:*}"; to="${pair##*:}"
    picked="$(resolve "$from")"
    before_a=$(sha "$ANDROID_DIR/$to.png" 2>/dev/null || echo "")
    before_i=$(sha "$IOS_XCASSETS/$to.imageset/$to.png" 2>/dev/null || echo "")
    copy_if_changed "$picked" "$ANDROID_DIR/$to.png"
    copy_if_changed "$picked" "$IOS_XCASSETS/$to.imageset/$to.png"
    if [ "$before_a" != "$(sha "$picked")" ]; then changed=1; fi
    if [ "$before_i" != "$(sha "$picked")" ]; then changed=1; fi
done
for pair in $ICON_PAIRS; do
    from="${pair%%:*}"; to="${pair#*:}"
    picked="$(resolve "icon/$from")"
    before_a=$(sha "$REPO_ROOT/$to" 2>/dev/null || echo "")
    copy_if_changed "$picked" "$REPO_ROOT/$to"
    if [ "$before_a" != "$(sha "$picked")" ]; then changed=1; fi
done

if [ "$changed" -eq 0 ]; then
    echo "runestone assets: already in sync (Android + iOS, theme: $THEME)"
else
    echo "runestone assets: sync complete (theme: $THEME)"
fi
