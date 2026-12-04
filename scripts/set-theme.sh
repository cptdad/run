#!/bin/sh
# ---------------------------------------------------------------------------
# Switch the app's picture theme (runestone background + app icon) for BOTH
# platforms in one step.
#
#     scripts/set-theme.sh            # list the themes, mark the active one
#     scripts/set-theme.sh winter     # switch to assets/runestone/themes/winter/
#     scripts/set-theme.sh default    # back to the original paintings
#
# It writes the name into assets/runestone/THEME and runs
# scripts/sync-runestone-assets.sh, which copies the active theme's pictures
# into the Android and iOS asset stores. Commit what changed; the theme then
# ships with the next release (a theme is picked at build time, not in the app).
# Store pictures (screenshots, the Play listing icon) are not part of a theme.
# ---------------------------------------------------------------------------
set -eu

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="$REPO_ROOT/assets/runestone"

active=default
if [ -f "$SRC/THEME" ]; then active="$(tr -d '[:space:]' < "$SRC/THEME")"; fi
[ -n "$active" ] || active=default

if [ $# -eq 0 ]; then
    for name in default $(ls "$SRC/themes" 2>/dev/null); do
        if [ "$name" = "$active" ]; then echo "* $name"; else echo "  $name"; fi
    done
    exit 0
fi

want="$1"
if [ "$want" != default ] && ! ls "$SRC/themes" 2>/dev/null | grep -qxF -- "$want"; then
    echo "No such theme: $want (there is no assets/runestone/themes/$want/)" >&2
    exit 1
fi

printf '%s\n' "$want" > "$SRC/THEME"
if ! "$REPO_ROOT/scripts/sync-runestone-assets.sh"; then
    printf '%s\n' "$active" > "$SRC/THEME"
    echo "Theme left at: $active" >&2
    exit 1
fi
echo "Theme is now: $want. Commit the changed files (git status) to keep it."
