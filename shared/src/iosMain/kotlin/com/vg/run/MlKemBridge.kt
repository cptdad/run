package com.vg.run

import platform.Foundation.NSData

// ---------------------------------------------------------------------------
// MlKemBridge — interface the Swift layer will fulfil over vendored C (mlkem-native,
// FIPS 203 final), compiled into the app and bridged like Argon2. To be registered by `AppState.registerBridges()` (called
// from `RunApp.init()`, then again at the top of `AppState.init()`), BEFORE
// `IosAppController()` is created — the same load-bearing order as the other holders.
//
// All three calls are DETERMINISTIC (FIPS 203 KeyGen_internal / Encaps_internal /
// Decaps_internal): the Kotlin side draws d ‖ z and m from SecRandomCopyBytes and passes
// them in, so the Swift side needs no randomness of its own and the same calls serve the
// known-answer and interop vectors. Every call returns null on any failure; none may trap.
// While no bridge is registered every ML-KEM operation is refused.
// ---------------------------------------------------------------------------

interface MlKemBridge {
    /** ML-KEM-768 KeyGen_internal(d, z) for the 64-byte [seed] = d ‖ z: the 1184-byte encapsulation key; null on failure. */
    fun keyGenFromSeed(seed: NSData): NSData?

    /**
     * ML-KEM-768 Encaps_internal(ek, m) for the 1184-byte [encapsulationKey] and the 32-byte
     * [randomness] m: ciphertext (1088) ‖ shared secret (32) = 1120 bytes; null on failure,
     * including an encapsulation key that fails the FIPS 203 modulus check.
     *
     * The returned object is freshly allocated per call and referenced by nothing else once
     * returned (no view into a retained buffer, no shared or empty singleton); the Kotlin side
     * zeroes it after copying (it holds the shared secret).
     */
    fun encapsulate(encapsulationKey: NSData, randomness: NSData): NSData?

    /**
     * ML-KEM-768 Decaps_internal with the decapsulation key rebuilt from the 64-byte [seed] and
     * the 1088-byte [ciphertext]: the 32-byte shared secret (with implicit rejection, so a
     * tampered ciphertext still gives 32 bytes); null on failure.
     *
     * The returned object is freshly allocated per call and referenced by nothing else once
     * returned (no view into a retained buffer, no shared or empty singleton); the Kotlin side
     * zeroes it after copying.
     */
    fun decapsulate(seed: NSData, ciphertext: NSData): NSData?
}

object MlKemBridgeHolder {
    var bridge: MlKemBridge? = null
}
