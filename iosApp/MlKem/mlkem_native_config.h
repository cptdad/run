/*
 * Rún's build configuration for the vendored mlkem-native (see README-VENDOR.md).
 *
 * This file REPLACES upstream's default mlkem/mlkem_native_config.h (not vendored). The
 * vendored sources include it by name ("mlkem_native_config.h", found through the
 * Run target's HEADER_SEARCH_PATHS entry for iosApp/MlKem), and so does the
 * bridging header through mlkem_native.h. Every option not set here keeps upstream's
 * default. It is a pinned source: scripts/verify-mlkem-src.sh hashes it with the rest.
 *
 * SPDX-License-Identifier: Apache-2.0 OR ISC OR MIT (the option names and the layout
 * follow upstream's configuration file).
 */

#ifndef MLK_CONFIG_H
#define MLK_CONFIG_H

/* ML-KEM-768 only, the one parameter set the app uses. */
#ifndef MLK_CONFIG_PARAMETER_SET
#define MLK_CONFIG_PARAMETER_SET 768
#endif
#if MLK_CONFIG_PARAMETER_SET != 768
#error "Rún builds mlkem-native for ML-KEM-768 only"
#endif

/*
 * Every global symbol (public API and internal: Keccak, SHA3/SHAKE, NTT, ...) is
 * named RUN_MLKEM768_<name>. The app also links SQLCipher's bundled libtomcrypt and
 * carries Tor's OpenSSL; both have their own keccak / sha3 code, and an unprefixed
 * name in common would be a duplicate-symbol link failure or, worse, a silent
 * resolution to the wrong copy.
 */
#define MLK_CONFIG_NAMESPACE_PREFIX RUN_MLKEM768

/*
 * Deterministic API only: keypair_derand (coins = d ‖ z), enc_derand (coins = m) and
 * dec. The randomized keypair()/enc() are compiled out, so the library needs no
 * randombytes() at all: the Kotlin layer draws d ‖ z and m from SecRandomCopyBytes and
 * passes them in (shared/src/commonMain/kotlin/com/vg/run/MlKem768.kt). A link that
 * pulled in a `randombytes` symbol would fail, never fall back to a weak source.
 */
#define MLK_CONFIG_NO_RANDOMIZED_API

/*
 * Portable C only. The native backends (AArch64 / x86-64 assembly) are not vendored;
 * refuse a build that asks for them rather than fail on a missing file. The inline
 * assembly that stays on is upstream's compiler barriers only (value barriers in
 * verify.h, the barrier after the memset in mlk_zeroize), which upstream requires for
 * its zeroization on non-Windows targets; MLK_CONFIG_NO_ASM is therefore NOT set.
 */
#if defined(MLK_CONFIG_USE_NATIVE_BACKEND_ARITH) || \
    defined(MLK_CONFIG_USE_NATIVE_BACKEND_FIPS202)
#error "Rún vendors no mlkem-native native backend: portable C only"
#endif

/* No debug build of the library (debug.c, which prints to stderr, is not vendored). */
#if defined(MLKEM_DEBUG)
#error "MLKEM_DEBUG is not supported in the vendored mlkem-native"
#endif

#endif /* !MLK_CONFIG_H */
