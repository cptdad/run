#!/usr/bin/env bash
# Canary self-test for the three SOURCE gates (check-logging-gated.sh,
# check-network-api-usage.sh, verify-release-clean.sh).
#
# Each gate is copied into a throw-away fixture tree whose path CONTAINS A SPACE
# (the original word-splitting bug), run once on the clean fixture (must pass),
# then once per planted violation (must fail with the expected exit code).
# A gate that stays green on a planted canary is a broken gate.
#
#   usage: scripts/test-source-gates.sh        (bash 3.2 compatible, no Gradle)
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/.." && pwd)"
BASE="$(mktemp -d)"
trap 'chmod -R u+rwx "$BASE" 2>/dev/null; rm -rf "$BASE"' EXIT
total=0; bad=0

check() {   # check <label> <want_rc> <got_rc> [log]
    total=$((total + 1))
    if [ "$2" = "$3" ]; then echo "  ok   $1 (rc=$3)"
    else echo "  FAIL $1: want rc=$2, got rc=$3" >&2; [ -n "${4:-}" ] && sed 's/^/        /' "$4" >&2; bad=$((bad + 1)); fi
}

new_fixture() {   # echoes a fresh fixture root (path with a space)
    local n; n="$(mktemp -d "$BASE/fx.XXXXXX")/with space"
    mkdir -p "$n/scripts"; echo "$n"
}

run_gate() {   # run_gate <root> <gate-basename>  -> rc, log in $BASE/last.log
    ( cd "$1" && bash "$1/scripts/$2" ) >"$BASE/last.log" 2>&1
}

# ---------------------------------------------------------------- logging gate
logging_fx() {
    local r; r="$(new_fixture)"
    cp "$HERE/check-logging-gated.sh" "$r/scripts/"
    mkdir -p "$r/shared/src/androidMain" "$r/shared/src/commonMain" "$r/shared/src/iosMain" \
             "$r/androidApp/src/main" "$r/iosApp/iosApp" "$r/iosApp/Argon2"
    for d in shared/src/androidMain shared/src/commonMain shared/src/iosMain androidApp/src/main; do
        printf 'package x\nfun ok() = 1\n' > "$r/$d/Ok.kt"
    done
    printf 'import Foundation\nlet ok = 1\n' > "$r/iosApp/iosApp/Ok.swift"
    printf 'import Foundation\nlet ok = 1\n' > "$r/iosApp/Argon2/Ok.swift"
    echo "$r"
}
lcase() {   # lcase <label> <want_rc> <relpath> <content>
    local r; r="$(logging_fx)"
    mkdir -p "$(dirname "$r/$3")"; printf '%s\n' "$4" > "$r/$3"
    run_gate "$r" check-logging-gated.sh; check "logging $1" "$2" $? "$BASE/last.log"
}
echo "== check-logging-gated.sh"
r="$(logging_fx)"; run_gate "$r" check-logging-gated.sh; check "C0 clean fixture" 0 $? "$BASE/last.log"
lcase "C1 ungated Log.d" 1 androidApp/src/main/Leak.kt 'fun f() { Log.d("t", "m") }'
lcase "C1b gated Log.d" 0 androidApp/src/main/Gated.kt 'fun f() { if (BuildConfig.DEBUG) Log.d("t", "m") }'
lcase "C2 Swift print" 1 iosApp/iosApp/Leak.swift 'print("x")'
lcase "C3 Logger without #if DEBUG" 1 iosApp/iosApp/Lg.swift 'let l = Logger(subsystem: "a", category: "b")'
mkdir -p "$BASE/none"
r="$(logging_fx)"; mkdir -p "$r/iosApp/Tor"; printf 'void f(void){ NSLog(@"x"); }\n' > "$r/iosApp/Tor/x.m"
run_gate "$r" check-logging-gated.sh; check "logging C4 NSLog in iosApp/Tor" 1 $? "$BASE/last.log"
r="$(logging_fx)"; mkdir -p "$r/iosApp/Tor"; printf 'void f(void){}\n' > "$r/iosApp/Tor/x.m"
printf 'func g() { TORInstallEventLogging(nil) }\n' > "$r/iosApp/iosApp/Arm.swift"
run_gate "$r" check-logging-gated.sh; check "logging C5 TORInstallEventLogging" 1 $? "$BASE/last.log"
lcase "C9 printf in vendored mlkem C" 1 iosApp/MlKem/src/leak.c 'void f(void) { printf("x"); }'
lcase "C9b Swift print in iosApp/MlKem" 1 iosApp/MlKem/Leak.swift 'print("x")'
lcase "C9c fputs to stderr in vendored C" 1 iosApp/MlKem/src/leak.c 'void f(void) { fputs("x", stderr); }'
lcase "C9d os_log_error in vendored Argon2" 1 iosApp/Argon2/leak.c 'void f(void) { os_log_error(l, "x"); }'
lcase "C9e write to fd 2 in vendored C" 1 iosApp/MlKem/src/leak.h 'static void f(void) { write(2, "x", 1); }'
lcase "C9f snprintf is not output" 0 iosApp/MlKem/src/ok.c 'void f(char *b) { snprintf(b, 2, "x"); }'
lcase "C6 canary in a dir with a space" 1 "androidApp/src/main/my dir/Leak.kt" 'fun f() { Log.e("t", "m") }'
r="$(new_fixture)"; cp "$HERE/check-logging-gated.sh" "$r/scripts/"
run_gate "$r" check-logging-gated.sh; check "logging C7 empty tree" 2 $? "$BASE/last.log"
if [ "$(id -u)" -ne 0 ]; then
    r="$(logging_fx)"; mkdir -p "$r/androidApp/src/main/locked"; printf 'x\n' > "$r/androidApp/src/main/locked/L.kt"
    chmod 000 "$r/androidApp/src/main/locked"
    run_gate "$r" check-logging-gated.sh; check "logging C8 unreadable dir" 2 $? "$BASE/last.log"
    chmod 755 "$r/androidApp/src/main/locked"
fi

# ------------------------------------------------------------ network-api gate
net_fx() {
    local r; r="$(new_fixture)"
    cp "$HERE/check-network-api-usage.sh" "$r/scripts/"
    mkdir -p "$r/shared/src/commonMain/kotlin/com/vg/run" "$r/androidApp/src/main" "$r/iosApp/iosApp"
    printf 'package x\nfun ok() = 1\n' > "$r/shared/src/commonMain/kotlin/com/vg/run/Ok.kt"
    echo "$r"
}
ncase() {   # ncase <label> <want_rc> <relpath> <content>
    local r; r="$(net_fx)"
    mkdir -p "$(dirname "$r/$3")"; printf '%s\n' "$4" > "$r/$3"
    run_gate "$r" check-network-api-usage.sh; check "network $1" "$2" $? "$BASE/last.log"
}
echo "== check-network-api-usage.sh"
r="$(net_fx)"; run_gate "$r" check-network-api-usage.sh; check "N0 clean fixture" 0 $? "$BASE/last.log"
ncase "N1 OkHttpClient in commonMain" 1 shared/src/commonMain/kotlin/com/vg/run/Leak.kt 'val c = OkHttpClient()'
ncase "N1b same text in allowlisted file" 0 shared/src/commonMain/kotlin/com/vg/run/PlatformHttpClient.kt 'val c = OkHttpClient()'
ncase "N2 URLSession in iosApp" 1 iosApp/iosApp/Leak.swift 'let s = URLSession.shared'
ncase "N3 InetAddress.getByName" 1 androidApp/src/main/Leak.kt 'val a = java.net.InetAddress.getByName("x")'
ncase "N3b URLConnection" 1 androidApp/src/main/Leak2.kt 'val c = url.openConnection() as URLConnection'
ncase "N4 main package named test/" 1 shared/src/commonMain/kotlin/com/vg/run/test/Leak.kt 'val c = OkHttpClient()'
ncase "N4b test source set is skipped" 0 androidApp/src/test/Leak.kt 'val c = OkHttpClient()'
ncase "N6 URLSession in iosApp/MlKem" 1 iosApp/MlKem/Leak.swift 'let s = URLSession.shared'
ncase "N7 getaddrinfo in vendored C" 1 iosApp/MlKem/src/leak.c 'int f(void) { return getaddrinfo(0, 0, 0, 0); }'
r="$(new_fixture)"; cp "$HERE/check-network-api-usage.sh" "$r/scripts/"; rm -rf "$r/shared"
run_gate "$r" check-network-api-usage.sh; check "network N5 empty tree" 2 $? "$BASE/last.log"

# ------------------------------------------------- vendored mlkem-native pin
# The checksum pin of iosApp/MlKem (verify-mlkem-src.sh) on a copy of the real folder:
# green as checked in, red on a one-byte change to a pinned file, red on an added
# (auto-compiled, unpinned) source, red on a removed pinned file.
mlkem_fx() {
    local r; r="$(new_fixture)"
    cp "$HERE/verify-mlkem-src.sh" "$r/scripts/"
    mkdir -p "$r/iosApp"; cp -R "$REPO/iosApp/MlKem" "$r/iosApp/MlKem"
    echo "$r"
}
echo "== verify-mlkem-src.sh"
r="$(mlkem_fx)"; run_gate "$r" verify-mlkem-src.sh; check "M0 checked-in copy" 0 $? "$BASE/last.log"
r="$(mlkem_fx)"; printf ' ' >> "$r/iosApp/MlKem/src/kem.c"
run_gate "$r" verify-mlkem-src.sh; check "M1 pinned source changed" 1 $? "$BASE/last.log"
r="$(mlkem_fx)"; printf 'int x;\n' > "$r/iosApp/MlKem/src/extra.c"
run_gate "$r" verify-mlkem-src.sh; check "M2 unpinned source added" 1 $? "$BASE/last.log"
r="$(mlkem_fx)"; printf '.text\n' > "$r/iosApp/MlKem/src/extra.S"
run_gate "$r" verify-mlkem-src.sh; check "M2b unpinned assembly added" 1 $? "$BASE/last.log"
for ext in cxx mm m swift; do
    r="$(mlkem_fx)"; printf 'x\n' > "$r/iosApp/MlKem/src/extra.$ext"
    run_gate "$r" verify-mlkem-src.sh; check "M2c unexpected .$ext in the folder" 1 $? "$BASE/last.log"
done
r="$(mlkem_fx)"; printf 'x\n' > "$r/iosApp/MlKem/.DS_Store"
run_gate "$r" verify-mlkem-src.sh; check "M2d Finder .DS_Store is exempt" 0 $? "$BASE/last.log"
r="$(mlkem_fx)"; chmod 000 "$r/iosApp/MlKem/src/kem.c"
( cd "$r" && bash scripts/verify-mlkem-src.sh --update ) >"$BASE/last.log" 2>&1
check "M4 --update with an unreadable source fails" 2 $? "$BASE/last.log"
cmp -s "$REPO/iosApp/MlKem/mlkem-src.sha256" "$r/iosApp/MlKem/mlkem-src.sha256"
check "M4b ...and leaves the record untouched" 0 $? "$BASE/last.log"
chmod 644 "$r/iosApp/MlKem/src/kem.c"

# Same body, Argon2 folder.
argon2_fx() {
    local r; r="$(new_fixture)"
    cp "$HERE/verify-argon2-src.sh" "$r/scripts/"
    mkdir -p "$r/iosApp"; cp -R "$REPO/iosApp/Argon2" "$r/iosApp/Argon2"
    echo "$r"
}
echo "== verify-argon2-src.sh"
r="$(argon2_fx)"; run_gate "$r" verify-argon2-src.sh; check "A0 checked-in copy" 0 $? "$BASE/last.log"
r="$(argon2_fx)"; printf ' ' >> "$r/iosApp/Argon2/core.c"
run_gate "$r" verify-argon2-src.sh; check "A1 pinned source changed" 1 $? "$BASE/last.log"
for ext in c cpp m S; do
    r="$(argon2_fx)"; printf 'x\n' > "$r/iosApp/Argon2/blake2/extra.$ext"
    run_gate "$r" verify-argon2-src.sh; check "A2 unpinned .$ext added" 1 $? "$BASE/last.log"
done
r="$(mlkem_fx)"; rm "$r/iosApp/MlKem/src/fips202/keccakf1600.c"
run_gate "$r" verify-mlkem-src.sh; check "M3 pinned source removed" 1 $? "$BASE/last.log"

# ---------------------------------------------- security-deps vendored-tag parser
echo "== security-deps-report.sh (vendored tag parser)"
bash "$HERE/security-deps-report.sh" --self-test-tag-parser >"$BASE/last.log" 2>&1
check "D1 only plain vX.Y.Z release tags parse (prerelease rejected)" 0 $? "$BASE/last.log"

# --------------------------------------------------------- release-clean gate
R_FILES="androidApp/src/main/java/com/vg/run/AddContactScreen.kt
androidApp/src/main/java/com/vg/run/MainActivity.kt
shared/src/commonMain/kotlin/com/vg/run/LoggingState.kt
shared/src/androidMain/kotlin/com/vg/run/RelayConfig.android.kt
shared/src/iosMain/kotlin/com/vg/run/RelayConfig.ios.kt
shared/src/commonMain/kotlin/com/vg/run/VaultKdf.kt
iosApp/iosApp/AppState.swift"
rel_fx() {
    local r f; r="$(new_fixture)"
    cp "$HERE/verify-release-clean.sh" "$r/scripts/"
    while IFS= read -r f; do mkdir -p "$r/$(dirname "$f")"; cp "$REPO/$f" "$r/$f"; done <<< "$R_FILES"
    for f in "$REPO"/iosApp/iosApp/*.swift; do cp "$f" "$r/iosApp/iosApp/"; done
    echo "$r"
}
rcase() {   # rcase <label> <want_rc> <file> <perl -pi expression | APPEND:text | RM>
    local r; r="$(rel_fx)"
    case "$4" in
        APPEND:*) printf '\n%s\n' "${4#APPEND:}" >> "$r/$3" ;;
        RM) rm -rf "$r/$3" ;;
        *) perl -pi -e "$4" "$r/$3" ;;
    esac
    run_gate "$r" verify-release-clean.sh; check "release $1" "$2" $? "$BASE/last.log"
    LAST_R="$r"
}
echo "== verify-release-clean.sh"
r="$(rel_fx)"; run_gate "$r" verify-release-clean.sh; check "R0 unmutated copy" 0 $? "$BASE/last.log"
A=androidApp/src/main/java/com/vg/run
rcase "R1 testTagsAsResourceId hardcoded" 1 $A/MainActivity.kt 'APPEND:val z = Modifier.semantics { testTagsAsResourceId = true }'
rcase "R2 logging defaults on" 1 shared/src/commonMain/kotlin/com/vg/run/LoggingState.kt 's/var enabled: Boolean = false/var enabled: Boolean = true/'
rcase "R3 paste reveal ungated" 1 $A/AddContactScreen.kt 's/onRevealPaste = \{ if \(BuildConfig\.DEBUG\)/onRevealPaste = { if (true)/'
rcase "R4 Argon2 cost lowered" 1 shared/src/commonMain/kotlin/com/vg/run/VaultKdf.kt 's/ARGON2_MEMORY_KIB = 65_536/ARGON2_MEMORY_KIB = 1_024/'
rcase "R5 FLAG_SECURE gate inverted" 1 $A/MainActivity.kt 's/if \(!BuildConfig\.DEBUG\) \{(\s*)$/if (BuildConfig.DEBUG) {$1/ if /setFlags|^\s*if \(!BuildConfig\.DEBUG\) \{\s*$/'
# The Swift preprocessor walk: plant the read in a fresh file.
sw() { local r; r="$(rel_fx)"; printf '%s\n' "$2" > "$r/iosApp/iosApp/ZzCanary.swift"
       run_gate "$r" verify-release-clean.sh; check "release $1" "$3" $? "$BASE/last.log"; }
sw "R6 launch-arg read outside any #if" 'let a = ProcessInfo.processInfo.arguments' 1
sw "R6b read in #else of #if DEBUG" '#if DEBUG
#else
let a = ProcessInfo.processInfo.arguments
#endif' 1
sw "R6c read inside #if DEBUG" '#if DEBUG
let a = ProcessInfo.processInfo.arguments
#endif' 0
rcase "R7 source dir missing" 1 androidApp/src/main/java/com/vg/run RM
grep -q 'check 1' "$BASE/last.log" && check "R7 message names check 1" 0 0 || check "R7 message names check 1" 0 1 "$BASE/last.log"

echo
if [ "$bad" -ne 0 ]; then echo "test-source-gates: $bad of $total case(s) FAILED" >&2; exit 1; fi
echo "test-source-gates: all $total cases passed"
