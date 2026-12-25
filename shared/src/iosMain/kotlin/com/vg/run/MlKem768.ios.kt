package com.vg.run

// ML-KEM-768 on iOS: through MlKemBridgeHolder. An unregistered bridge gives null, which the
// common layer turns into a PLATFORM_FAILURE refusal (never a null dereference).
//
// Secret copies made for the bridge (seed, m) and the secret-carrying NSData it returns are
// zeroed with secureWipeBytes once read. Those NSData objects are minted per call by
// toNSData() or returned fresh by the bridge and referenced by nothing else afterwards, so the
// memset cannot reach storage a live object still reads.

internal actual fun platformMlKem768KeyGenFromSeed(seed: ByteArray): ByteArray? {
    if (seed.size != ML_KEM_768_SEED_BYTES) return null
    val bridge = MlKemBridgeHolder.bridge ?: return null
    val seedData = seed.toNSData()
    return try {
        bridge.keyGenFromSeed(seedData)?.toByteArray()
    } catch (_: Exception) {
        null
    } finally {
        seedData.secureWipeBytes()
    }
}

internal actual fun platformMlKem768EncapsWithRandomness(encapsulationKey: ByteArray, m: ByteArray): ByteArray? {
    if (encapsulationKey.size != ML_KEM_768_ENCAPSULATION_KEY_BYTES) return null
    if (m.size != ML_KEM_768_ENCAPS_RANDOMNESS_BYTES) return null
    val bridge = MlKemBridgeHolder.bridge ?: return null
    val mData = m.toNSData()
    return try {
        // ciphertext ‖ K: the last 32 bytes are the shared secret.
        val joined = bridge.encapsulate(encapsulationKey.toNSData(), mData) ?: return null
        try {
            joined.toByteArray()
        } finally {
            // secureWipeBytes category 2 (Platform.ios.kt): uniquely owned. SwiftMlKem
            // (iosApp/MlKem/SwiftMlKem.swift:93) returns a fresh per-call
            // `Data(bytes:count:)` copy of 1120 bytes (heap, never inline) of a buffer it
            // wipes itself; it aliases no input, no cache or singleton holds it, and the
            // Swift frame is gone when we get it. Bridge contract: MlKemBridge.encapsulate.
            joined.secureWipeBytes()
        }
    } catch (_: Exception) {
        null
    } finally {
        mData.secureWipeBytes()
    }
}

internal actual fun platformMlKem768Decaps(seed: ByteArray, ciphertext: ByteArray): ByteArray? {
    if (seed.size != ML_KEM_768_SEED_BYTES || ciphertext.size != ML_KEM_768_CIPHERTEXT_BYTES) return null
    val bridge = MlKemBridgeHolder.bridge ?: return null
    val seedData = seed.toNSData()
    return try {
        val secretData = bridge.decapsulate(seedData, ciphertext.toNSData()) ?: return null
        try {
            secretData.toByteArray()
        } finally {
            // secureWipeBytes category 2 (Platform.ios.kt): uniquely owned. SwiftMlKem
            // (iosApp/MlKem/SwiftMlKem.swift:121) returns a fresh per-call
            // `Data(bytes:count:)` copy of 32 bytes (heap: above the 14-byte inline limit) of
            // a buffer it wipes itself; it aliases no input, no cache or singleton holds it,
            // and the Swift frame is gone when we get it. Bridge contract:
            // MlKemBridge.decapsulate.
            secretData.secureWipeBytes()
        }
    } catch (_: Exception) {
        null
    } finally {
        seedData.secureWipeBytes()
    }
}
