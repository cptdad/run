#!/bin/sh
# ---------------------------------------------------------------------------
# Set the BUILT-IN picture theme: the runestone look (and layers) the app shows
# when the relay has said nothing, and the app icon. Both platforms, one step.
#
#     scripts/set-theme.sh                               # list looks and layers, show the built-in theme
#     scripts/set-theme.sh winter                        # built-in look: winter
#     scripts/set-theme.sh deep-winter snowfall lantern  # a look with layers
#     scripts/set-theme.sh default                       # the original paintings
#
# The apps carry EVERY look and layer, and the relay can switch between them at
# any time without a release (scripts/notice/publish-theme.mjs). This script
# only sets what a phone shows without word from the relay, and which icon the
# build gets (the icon follows the look and cannot be changed by the relay).
# It writes assets/runestone/THEME and runs scripts/sync-runestone-assets.sh.
# Commit what changed; it ships with the next release. Store pictures
# (screenshots, the Play listing icon) are not part of a theme.
# ---------------------------------------------------------------------------
set -eu

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$REPO_ROOT/assets/runestone"

active=default
if [ -f "$SRC/THEME" ]; then active="$(tr -s '[:space:]' ' ' < "$SRC/THEME" | sed 's/ *$//')"; fi
[ -n "$active" ] || active=default

if [ $# -eq 0 ]; then
    echo "built-in theme: $active"
    echo "looks:  $(ls "$SRC/packed/look" 2>/dev/null | tr '\n' ' ')"
    echo "layers: snowfall (every look)"
    for layer in $(ls "$SRC/packed/layer" 2>/dev/null); do
        echo "        $layer (painted for: $(ls "$SRC/packed/layer/$layer" | tr '\n' ' '))"
    done
    exit 0
fi

printf '%s\n' "$*" > "$SRC/THEME"
if ! "$REPO_ROOT/scripts/sync-runestone-assets.sh"; then
    printf '%s\n' "$active" > "$SRC/THEME"
    echo "Built-in theme left at: $active" >&2
    exit 1
fi
echo "Built-in theme is now: $*. Commit the changed files (git status) to keep it."
