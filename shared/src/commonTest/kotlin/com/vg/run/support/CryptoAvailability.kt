package com.vg.run

/**
 * True when the AES-GCM bridge is present. Tests open with `if (!aeadUp()) return`, which is a
 * SKIP on the bare iOS simulator runner (no Swift crypto bridge registered) and an ordinary
 * pass everywhere else (kotlin-test common has no `assume`). The single shared copy of what
 * used to be ~45 per-file private probes.
 */
internal fun aeadUp(): Boolean = try {
    aesGcmEncrypt(ByteArray(1), generateSecureRandom(32), ByteArray(0)); true
} catch (_: Exception) { false }

/** True when the X25519 bridge is present; same skip-on-bare-iOS-simulator semantics as [aeadUp]. */
internal fun x25519Up(): Boolean = try { x25519GenerateKeypair(); true } catch (_: Exception) { false }

/** Whether this platform's test runner may lack ML-KEM (only an iPhone runner with no bridge registered). */
internal expect fun mlKemMayBeAbsentHere(): Boolean

/**
 * True when ML-KEM-768 is available. False, a SKIP as with [aeadUp], only where
 * [mlKemMayBeAbsentHere] says the implementation may be missing; anywhere else a refused key
 * generation FAILS the test that asked, so a broken implementation cannot pass by skipping,
 * also when a test class runs on its own.
 */
internal fun mlKemUp(): Boolean {
    val generated = mlKem768KeyGen()
    if (generated is MlKem768KeyGenResult.Generated) {
        generated.seed.secureWipe()
        return true
    }
    if (mlKemMayBeAbsentHere()) return false
    throw AssertionError("ML-KEM-768 key generation is refused where an implementation must exist")
}
