#!/bin/sh
# ---------------------------------------------------------------------------
# Copy the runestone pictures (assets/runestone/) into BOTH platforms' apps, so
# the Android and the iOS copy can never drift. Edit a picture ONCE under
# assets/runestone/ and every build re-syncs the two platform copies.
#
# Idempotent: only copies when the target differs (compared by SHA-256), so a
# steady-state build produces NO working-tree churn. Run automatically by the
# Android build (preBuild) and the pre-push hook; run by hand for local Xcode:
#     ./scripts/sync-runestone-assets.sh
# Usage: no arguments. Exit 0 = in sync (or synced); non-zero = a source file is
# missing, the theme is unknown, the packed pictures are stale, or a copy
# failed (set -eu). Not a release gate.
#
# THE APPS CARRY EVERY LOOK AND LAYER (assets/runestone/README.md). The nine
# runestone tiles of every look, and the pictures of every layer, are packed
# into small WebP files by scripts/art/pack-themes.py (committed under
# assets/runestone/packed/). This script copies that tree, byte for byte, to
#     androidApp/src/main/assets/runestone/      (read with AssetManager)
#     iosApp/iosApp/Runestone/                   (a folder in the app bundle)
# and removes files there that the tree no longer holds. It refuses to run when
# packed/SOURCES no longer matches the paintings (a PNG changed and the pack
# script was not run again). Which look is SHOWN is decided in the app: the
# relay's signed theme, else the built-in one below (RunestoneThemes.kt).
#
# THE BUILT-IN THEME. assets/runestone/THEME names the look the app shows when
# the relay has said nothing, optionally followed by layers (words separated by
# spaces or line breaks): "winter", or "deep-winter snowfall lantern". It is
# copied into both apps as the file THEME of the folders above. The look also
# picks the APP ICON (themes/<look>/icon/, else the default icon): the icon
# cannot be changed by the relay, it ships with the build. To switch:
# scripts/set-theme.sh <look> [layers], then commit what it changed.
# ---------------------------------------------------------------------------
set -eu

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$REPO_ROOT/assets/runestone"
ANDROID_DIR="$REPO_ROOT/androidApp/src/main/res/drawable"
IOS_XCASSETS="$REPO_ROOT/iosApp/iosApp/Assets.xcassets"
PACKED="$SRC/packed"
ANDROID_PACKED="$REPO_ROOT/androidApp/src/main/assets/runestone"
IOS_PACKED="$REPO_ROOT/iosApp/iosApp/Runestone"
# Layers the app draws itself and that have no pictures (RunestoneThemes.LAYER_LOOKS).
DRAWN_LAYERS="snowfall"

# Pictures copied as PNG into the platforms' own asset stores (res/drawable and
# Assets.xcassets): <source name>:<platform resource name>. The three "Adding
# contacts" carousel panels (720x767), real app screenshots of the pairing flow
# (Choice / Show-secret QR / connected chat). The runestone tiles are NOT here:
# they go through the packed tree (see the header).
PAIRS="pairing_choice:pairing_choice
pairing_secret:pairing_secret
pairing_chat:pairing_chat"

# The app icon, per theme like the tiles: <source under icon/>:<platform file>.
ICON_PAIRS="app_icon_1024:iosApp/iosApp/Assets.xcassets/AppIcon.appiconset/app_icon_1024.png
ic_launcher_foreground_mdpi:androidApp/src/main/res/mipmap-mdpi/ic_launcher_foreground.png
ic_launcher_foreground_hdpi:androidApp/src/main/res/mipmap-hdpi/ic_launcher_foreground.png
ic_launcher_foreground_xhdpi:androidApp/src/main/res/mipmap-xhdpi/ic_launcher_foreground.png
ic_launcher_foreground_xxhdpi:androidApp/src/main/res/mipmap-xxhdpi/ic_launcher_foreground.png
ic_launcher_foreground_xxxhdpi:androidApp/src/main/res/mipmap-xxxhdpi/ic_launcher_foreground.png"

# The built-in theme: the look, then its layers.
WORDS=default
if [ -f "$SRC/THEME" ]; then
    WORDS="$(tr -s '[:space:]' ' ' < "$SRC/THEME")" || { echo "  ERROR: cannot read $SRC/THEME" >&2; exit 1; }
fi
set -- $WORDS
THEME="${1:-default}"
[ $# -gt 0 ] && shift
LAYERS="$*"
THEME_DIR="$SRC/themes/$THEME"

[ -f "$PACKED/SOURCES" ] || { echo "  ERROR: $PACKED/SOURCES is missing: run scripts/art/pack-themes.py" >&2; exit 1; }
# Exact entry name, not just "the directory exists": on a Mac "Winter" opens
# the folder "winter", on the Linux build machines it does not.
if ! ls "$PACKED/look" 2>/dev/null | grep -qxF -- "$THEME"; then
    echo "  ERROR: assets/runestone/THEME names the look '$THEME' but there is no assets/runestone/packed/look/$THEME/" >&2
    exit 1
fi
for layer in $LAYERS; do
    drawn=0
    for d in $DRAWN_LAYERS; do [ "$d" = "$layer" ] && drawn=1; done
    if [ "$drawn" -eq 0 ]; then
        if ! ls "$PACKED/layer" 2>/dev/null | grep -qxF -- "$layer"; then
            echo "  ERROR: assets/runestone/THEME names the layer '$layer'; known: $DRAWN_LAYERS $(ls "$PACKED/layer" 2>/dev/null | tr '\n' ' ')" >&2
            exit 1
        fi
        if ! ls "$PACKED/layer/$layer" | grep -qxF -- "$THEME"; then
            echo "  ERROR: the layer '$layer' is not painted for the look '$THEME'" >&2
            exit 1
        fi
    fi
done
BUILT_IN="$THEME${LAYERS:+ $LAYERS}"

sha() { shasum -a 256 "$1" 2>/dev/null | cut -d' ' -f1; }

# The packed pictures must be made from the paintings as they are now.
while IFS= read -r line; do
    [ -n "$line" ] || continue
    want="${line%% *}"; rel="${line#*  }"
    if [ "$(sha "$SRC/$rel")" != "$want" ]; then
        echo "  ERROR: assets/runestone/$rel changed (or is missing) since the pictures were packed." >&2
        echo "         Run scripts/art/pack-themes.py and commit assets/runestone/packed/." >&2
        exit 1
    fi
done < "$PACKED/SOURCES"

# The active theme's copy of $1 (path under assets/runestone, no extension)
# when the theme has one, else the default file.
resolve() {
    if [ "$THEME" != default ] && [ -f "$THEME_DIR/$1.png" ]; then
        echo "$THEME_DIR/$1.png"
    else
        echo "$SRC/$1.png"
    fi
}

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

# Write the text $2 to the file $1 only if it differs. Echoes on change.
write_if_changed() {
    if [ ! -f "$1" ] || [ "$(cat "$1")" != "$2" ]; then
        mkdir -p "$(dirname "$1")"
        printf '%s\n' "$2" > "$1"
        echo "  synced -> ${1#"$REPO_ROOT"/}"
        changed=1
    fi
}

# The packed tree, mirrored into both apps: every file copied when it differs,
# and every file the tree no longer holds removed.
mirror() {
    to_root="$1"
    ( cd "$PACKED" && find look layer -type f -name '*.webp' | LC_ALL=C sort ) > "$to_root.list.$$"
    while IFS= read -r rel; do
        before="$(sha "$to_root/$rel" 2>/dev/null || echo "")"
        copy_if_changed "$PACKED/$rel" "$to_root/$rel"
        [ "$before" = "$(sha "$PACKED/$rel")" ] || changed=1
    done < "$to_root.list.$$"
    if [ -d "$to_root" ]; then
        ( cd "$to_root" && find . -type f ! -name THEME | sed 's|^\./||' ) | while IFS= read -r have; do
            if ! grep -qxF -- "$have" "$to_root.list.$$"; then
                rm -f "$to_root/$have"
                echo "  removed -> ${to_root#"$REPO_ROOT"/}/$have"
            fi
        done
        find "$to_root" -type d -empty -delete 2>/dev/null || true
    fi
    rm -f "$to_root.list.$$"
    write_if_changed "$to_root/THEME" "$BUILT_IN"
}
mirror "$ANDROID_PACKED"
mirror "$IOS_PACKED"

if [ "$changed" -eq 0 ]; then
    echo "runestone assets: already in sync (Android + iOS, built-in theme: $BUILT_IN)"
else
    echo "runestone assets: sync complete (built-in theme: $BUILT_IN)"
fi
