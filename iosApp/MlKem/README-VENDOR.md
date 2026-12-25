# Vendored mlkem-native (ML-KEM-768, FIPS 203)

Upstream: https://github.com/pq-code-package/mlkem-native
Tag:      v2.1.0 (released 2026-11-26; the latest tagged release when vendored, 2026-12-22)
Commit:   4d69d6b0358e678e3a694ea1bb8404a41770f68e (the tag's commit, checked against
          the GitHub tag ref)
License:  Apache-2.0 OR ISC OR MIT for everything under upstream's `mlkem/` (see LICENSE,
          upstream's licence file, unmodified). Rún uses it under the MIT option.

mlkem-native implements ML-KEM as standardised in FIPS 203 (August 2024), not the
round-3 Kyber draft. It is a fork of the public-domain Kyber reference code.

## Files

Byte-identical copies of upstream's `mlkem/` tree, the PORTABLE C subset only:

- `mlkem_native.h` — the public API header.
- `src/*.c`: `compress.c indcpa.c kem.c poly.c poly_k.c sampling.c verify.c`
- `src/*.h`: `capability.h cbmc.h common.h compress.h context.h debug.h indcpa.h kem.h
  params.h poly.h poly_k.h randombytes.h sampling.h symmetric.h sys.h verify.h`
- `src/zetas.inc` — the NTT table `poly.c` includes.
- `src/fips202/`: `fips202.c fips202.h fips202x4.c fips202x4.h keccakf1600.c keccakf1600.h`
  — upstream's own SHA3 / SHAKE (portable Keccak-f[1600]).
- `LICENSE` — upstream's licence file.

Deliberately NOT vendored:

- `src/native/**` and `src/fips202/native/**` — the AArch64 / x86-64 / ppc64le / RISC-V
  assembly backends. Portable C only: one code path on every device and simulator,
  nothing to review twice. (The configuration refuses a build that asks for a native
  backend.)
- `src/debug.c` — compiled only with `MLKEM_DEBUG`, and prints to stderr.
- `mlkem_native.c` / `mlkem_native_asm.S` — upstream's single-unit bundles of the same
  sources (and of the assembly).
- `mlkem_native_config.h` — upstream's default configuration; replaced by Rún's own
  (below).
- Everything outside `mlkem/` (tests, proofs, examples, scripts).

Local modifications to upstream files: **none.** The one Rún-authored source is
`mlkem_native_config.h`.

## Configuration (`mlkem_native_config.h`, Rún's own)

| Define | Value | Why |
|---|---|---|
| `MLK_CONFIG_PARAMETER_SET` | `768` (any other value is an `#error`) | ML-KEM-768 only |
| `MLK_CONFIG_NAMESPACE_PREFIX` | `RUN_MLKEM768` | every global symbol is `RUN_MLKEM768_<name>` |
| `MLK_CONFIG_NO_RANDOMIZED_API` | set | `keypair()` / `enc()` compiled out: no `randombytes()` |
| `MLK_CONFIG_USE_NATIVE_BACKEND_ARITH` / `_FIPS202` | must stay unset (`#error`) | portable C |
| `MLKEM_DEBUG` | must stay unset (`#error`) | no stderr output |

Everything else keeps upstream's default: no `MLK_CONFIG_NO_ASM` (upstream's inline-asm
compiler barriers stay on; they are its value barriers and the barrier after the memset
in `mlk_zeroize`, which upstream requires on non-Windows targets), no keygen PCT, no
custom allocator (buffers on the stack, zeroed by the library before return).

**Randomness.** The library is built with the deterministic API only
(`keypair_derand` with coins d ‖ z, `enc_derand` with coins m, and `dec`), so it
references no `randombytes` symbol at all; there is no fallback RNG to get wrong. The
Kotlin layer draws d ‖ z and m from the platform CSPRNG (`generateSecureRandom`:
SecRandomCopyBytes) and passes them in (`shared/src/commonMain/.../MlKem768.kt`).

**Symbol namespace.** The app also links SQLCipher's bundled libtomcrypt, which EXPORTS
unprefixed `sha3_*` / `keccak_*` symbols, and Tor's OpenSSL (its SHA3 is local). Checked
with `nm` on the built simulator app (2026-12-22): every global symbol of this library is
`RUN_MLKEM768_*` (57 in `Run.debug.dylib`), the only undefined externals are `memcpy`,
`bzero` and the stack protector, and no keccak / sha3 / shake / kyber / mlkem symbol is
exported by two images. It is the same collision family that made Argon2's blake2b
prefix necessary (`../Argon2/README-VENDOR.md`).

## Wiring

- `iosApp/iosApp.xcodeproj`: `MlKem` is a `PBXFileSystemSynchronizedRootGroup` of the Run
  target, so every `.c` here is compiled into the app. `LICENSE`, `README-VENDOR.md`,
  `mlkem-src.sha256` and `src/zetas.inc` are membership exceptions (not copied into the
  app bundle; `zetas.inc` is only `#include`d). `$(SRCROOT)/MlKem` is on
  `HEADER_SEARCH_PATHS` (the sources include `"mlkem_native_config.h"` by name).
- `Tor/Run-Bridging-Header.h` imports `../MlKem/mlkem_native.h`; `SwiftMlKem.swift`
  implements the Kotlin `MlKemBridge` over it and is registered as
  `MlKemBridgeHolder.shared.bridge` in `AppState.registerBridges()`, before
  `IosAppController` is created, like every other bridge holder.
- Android does not use this copy: it uses BouncyCastle (`MlKem768.android.kt`). The two
  are held to identical outputs by the NIST ACVP vectors and the BouncyCastle interop
  file in `shared/src/androidUnitTest/resources/mlkem/`, read by both
  `MlKem768AcvpKatTest` (JVM) and `iosApp/RunCryptoTests/MlKem768Tests.swift` (XCTest).

## Integrity

`mlkem-src.sha256` pins the SHA-256 of every compilable file in this folder (C, headers,
the `.inc` table, and any assembly or Objective-C that should never appear here);
`scripts/verify-mlkem-src.sh` checks it in the pre-push hook and in CI
(`release-gates.yml`), and fails on a changed, missing or unpinned file.

## Updating

1. Fetch the new tag into an empty directory; record tag + commit here.
2. Copy exactly the file list above from upstream's `mlkem/`; diff upstream's default
   `mlkem_native_config.h` against the previous release for new or renamed options and
   carry them into Rún's config deliberately.
3. `scripts/verify-mlkem-src.sh --update`, review the diff of `mlkem-src.sha256`.
4. Build the app, repeat the `nm` check above, run RunCryptoTests (NIST + interop
   vectors) and the JVM `MlKem768AcvpKatTest`; update `THIRD_PARTY_NOTICES.md` and
   `scripts/security-deps-report.sh` (it reads the tag above).
