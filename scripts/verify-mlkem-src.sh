#!/usr/bin/env bash
# CI checksum-pin for the vendored mlkem-native (ML-KEM-768) C sources.
#
# iOS links the portable C of mlkem-native vendored under iosApp/MlKem/ (see
# README-VENDOR.md: upstream tag + commit, the exact file list, the Rún configuration
# header). The vendored files are byte-identical to upstream except the configuration
# header, which is Rún's own. This re-hashes the checked-in sources against a recorded
# SHA-256 on every push so a silent edit to the crypto core (kem.c / indcpa.c /
# poly.c / fips202 / the config) fails closed and forces a re-review. Twin of
# scripts/verify-argon2-src.sh (same body).
#
#   scripts/verify-mlkem-src.sh            # verify (default; used by pre-push + CI)
#   scripts/verify-mlkem-src.sh --update   # regenerate the record after a genuine
#                                          # re-vendor (README-VENDOR.md, "Updating")
set -uo pipefail
cd "$(dirname "$0")/.."

NAME="mlkem-native"
DIR="iosApp/MlKem"
REC="$DIR/mlkem-src.sha256"
GLUE="SwiftMlKem.swift"
record_header() {
  echo "# mlkem-native vendored-source integrity record (CI checksum-pin)."
  echo "# SHA-256 of every compiled source under iosApp/MlKem: upstream files byte-"
  echo "# identical to the tag and commit in README-VENDOR.md, plus Rún's own"
  echo "# mlkem_native_config.h. Enumerated from the folder; update ONLY via a"
  echo "# genuine re-vendor (README-VENDOR.md, \"Updating\"):"
  echo "# scripts/verify-mlkem-src.sh --update, then re-review the diff."
}

# Paths in the folder that are NOT pinned: app glue, licence and docs (reviewed as ordinary
# code and text), the record itself, and Finder metadata. EVERYTHING ELSE in the folder,
# whatever its extension, must be pinned: the folder is a PBXFileSystemSynchronizedRootGroup
# of the Run target, so Xcode compiles any source type dropped into it (.c, .m, .mm, .cpp,
# .cxx, .S, .swift, ...), and an allowlist of "compiled extensions" would miss the next one.
is_exempt() {
  case "$1" in
    "$GLUE"|README-VENDOR.md|LICENSE|"$(basename "$REC")") return 0 ;;
    .DS_Store|*/.DS_Store) return 0 ;;
  esac
  return 1
}
# Every file under the folder except the exemptions, one repo-relative-to-DIR path per line.
# Fails (non-zero) if the folder cannot be read; never prints a partial list silently.
list_sources() {
  local all f
  all="$(cd "$DIR" && find . -type f | sed 's|^\./||')" || return 1
  [ -n "$all" ] || return 1
  printf '%s\n' "$all" | while IFS= read -r f; do
    is_exempt "$f" || printf '%s\n' "$f"
  done | LC_ALL=C sort
}
# Paths currently pinned in the record (record lines are "sha  path"; skip comments).
recorded_paths() { awk '$1 ~ /^[0-9a-f]+$/ { print $2 }' "$REC"; }

if [ "${1:-}" = "--update" ]; then
  # Write next to the record and replace it only when EVERY digest was produced: a failed
  # enumeration or shasum must never leave a truncated or empty-digest record behind.
  tmp="$REC.tmp.$$"
  trap 'rm -f "$tmp"' EXIT
  files="$(list_sources)" || { echo "✗ cannot enumerate $DIR" >&2; exit 2; }
  [ -n "$files" ] || { echo "✗ no sources found under $DIR" >&2; exit 2; }
  record_header > "$tmp" || { echo "✗ cannot write $tmp" >&2; exit 2; }
  while IFS= read -r f; do
    sha="$(shasum -a 256 "$DIR/$f" | cut -d' ' -f1)"
    if ! printf '%s' "$sha" | grep -qE '^[0-9a-f]{64}$'; then
      echo "✗ could not hash $DIR/$f — record NOT rewritten" >&2; exit 2
    fi
    printf '%s  %s\n' "$sha" "$f" >> "$tmp" || { echo "✗ cannot write $tmp" >&2; exit 2; }
  done <<< "$files"
  mv -f "$tmp" "$REC" || { echo "✗ cannot replace $REC" >&2; exit 2; }
  trap - EXIT
  echo "✓ rewrote $REC — re-review the diff before committing."
  exit 0
fi

[ -f "$REC" ] || { echo "✗ missing checksum record $REC" >&2; exit 2; }
files="$(list_sources)" || { echo "✗ cannot enumerate $DIR" >&2; exit 2; }

fail=0
# 1) Every RECORD entry must exist and match its recorded hash.
while read -r sha rel; do
  case "$sha" in \#*|"") continue ;; esac        # skip comments / blank lines
  src="$DIR/$rel"
  if [ ! -f "$src" ]; then
    echo "✗ vendored $NAME source missing: $rel" >&2; fail=1; continue
  fi
  actual="$(shasum -a 256 "$src" | cut -d' ' -f1)"
  if [ "$actual" = "$sha" ]; then
    echo "✓ $rel"
  else
    echo "✗ $rel: sha256 '$actual' != recorded $sha" >&2; fail=1
  fi
done < "$REC"

# 2) Every file in the folder (bar the exemptions above) must be pinned — so an ADDED
#    file of any type can't slip in unpinned and be compiled.
while IFS= read -r f; do
  [ -n "$f" ] || continue
  if ! recorded_paths | grep -qxF "$f"; then
    echo "✗ file in $DIR is NOT pinned: $f — Xcode may compile it. Remove it, or pin it via '$(basename "$0") --update' after review." >&2
    fail=1
  fi
done <<< "$files"

if [ "$fail" -ne 0 ]; then
  echo "✗ $NAME vendored-source integrity check FAILED — a pinned crypto source does not match its recorded hash, or an unpinned file sits in $DIR. Re-review the change; if intentional, re-vendor and run scripts/$(basename "$0") --update." >&2
  exit 1
fi
echo "✓ $NAME vendored sources ($(printf '%s\n' "$files" | grep -c .) files) match their recorded SHA-256 and all are pinned."
exit 0
