package com.vg.run

// ---------------------------------------------------------------------------
// ML-KEM-768 (FIPS 203, final standard of August 2024): key encapsulation.
//
// The private key is kept ONLY in the 64-byte seed form d ‖ z (FIPS 203 section 6.1,
// ML-KEM.KeyGen_internal(d, z)); the expanded 2400-byte decapsulation key is rebuilt
// from it inside each platform call and never leaves it. The seed holds z, the secret
// of the implicit rejection, so it is as secret as the key itself.
//
// Every refusal is a VALUE (a Refused result), never an exception: an uncaught Kotlin
// exception aborts the process on iOS. The platform layer below is deterministic
// (FIPS 203 KeyGen_internal / Encaps_internal / Decaps_internal); the randomness for a
// new key (d ‖ z) and for an encapsulation (m) is drawn here from the platform CSPRNG
// ([generateSecureRandom]: SecureRandom on Android, SecRandomCopyBytes on iOS), so both
// platforms run the same algorithm on the same inputs and can be checked against the
// same vectors.
//
// The encapsulation-key check of FIPS 203 section 7.2 (every 12-bit coefficient below
// q) runs here, in common code, before any platform call, so Android and iOS refuse
// exactly the same keys.
// ---------------------------------------------------------------------------

/** Length of an ML-KEM-768 encapsulation (public) key. */
internal const val ML_KEM_768_ENCAPSULATION_KEY_BYTES = 1184

/** Length of an ML-KEM-768 ciphertext. */
internal const val ML_KEM_768_CIPHERTEXT_BYTES = 1088

/** Length of the shared secret K. */
internal const val ML_KEM_768_SHARED_SECRET_BYTES = 32

/** Length of the private key in seed form, d ‖ z. */
internal const val ML_KEM_768_SEED_BYTES = 64

/** Length of the encapsulation randomness m. */
internal const val ML_KEM_768_ENCAPS_RANDOMNESS_BYTES = 32

/** The ML-KEM modulus q. */
internal const val ML_KEM_Q = 3329

/** The encoded vector t̂ of an ML-KEM-768 encapsulation key: k = 3 polynomials × 384 bytes. */
private const val ML_KEM_768_T_HAT_BYTES = 3 * 384

/** Why an ML-KEM operation refused. */
internal enum class MlKemRefusal {
    /** An input had the wrong length. */
    BAD_LENGTH,
    /** The encapsulation key failed the FIPS 203 section 7.2 modulus check. */
    ENCAPSULATION_KEY_CHECK_FAILED,
    /** The platform implementation failed, is missing (iOS bridge not registered) or answered malformed. */
    PLATFORM_FAILURE,
}

internal sealed class MlKem768KeyGenResult {
    /**
     * [encapsulationKey] (1184 bytes) is public. [seed] (64 bytes, d ‖ z) is SECRET: the caller
     * owns it and must wipe it with [secureWipe] when done.
     */
    class Generated(val encapsulationKey: ByteArray, val seed: ByteArray) : MlKem768KeyGenResult()
    class Refused(val reason: MlKemRefusal) : MlKem768KeyGenResult()
}

internal sealed class MlKem768EncapsResult {
    /**
     * [ciphertext] (1088 bytes) is public. [sharedSecret] (32 bytes) is SECRET: the caller owns it
     * and must wipe it once it has been fed to the key derivation.
     */
    class Encapsulated(val ciphertext: ByteArray, val sharedSecret: ByteArray) : MlKem768EncapsResult()
    class Refused(val reason: MlKemRefusal) : MlKem768EncapsResult()
}

internal sealed class MlKem768DecapsResult {
    /**
     * [sharedSecret] (32 bytes) is SECRET: the caller owns it and must wipe it. A tampered or
     * foreign ciphertext still lands here (implicit rejection, FIPS 203): the secret is then a
     * pseudorandom value that matches nothing the sender holds, so the failure shows up later
     * as an authentication failure, never as a distinguishable refusal here.
     */
    class Decapsulated(val sharedSecret: ByteArray) : MlKem768DecapsResult()
    class Refused(val reason: MlKemRefusal) : MlKem768DecapsResult()
}

// --- Platform layer (deterministic). Called ONLY from this file. ------------------------
// Contract for every actual: never throw (return null instead), never keep a reference to
// an input array, and wipe every intermediate copy it can.

/** FIPS 203 ML-KEM.KeyGen_internal(d, z) for [seed] = d ‖ z: the 1184-byte encapsulation key, or null. */
internal expect fun platformMlKem768KeyGenFromSeed(seed: ByteArray): ByteArray?

/**
 * FIPS 203 ML-KEM.Encaps_internal(ek, m): ciphertext (1088) ‖ shared secret (32) as one 1120-byte
 * array, or null. The returned array holds the SECRET in its last 32 bytes.
 */
internal expect fun platformMlKem768EncapsWithRandomness(encapsulationKey: ByteArray, m: ByteArray): ByteArray?

/** FIPS 203 ML-KEM.Decaps_internal(dk, c) with dk rebuilt from [seed]: the 32-byte secret, or null. */
internal expect fun platformMlKem768Decaps(seed: ByteArray, ciphertext: ByteArray): ByteArray?

// --- Public operations ---------------------------------------------------------------------

/** A new ML-KEM-768 key pair from fresh CSPRNG randomness. See [MlKem768KeyGenResult.Generated] for ownership. */
internal fun mlKem768KeyGen(): MlKem768KeyGenResult {
    val seed = try {
        generateSecureRandom(ML_KEM_768_SEED_BYTES)
    } catch (_: Exception) {
        return MlKem768KeyGenResult.Refused(MlKemRefusal.PLATFORM_FAILURE)
    }
    if (seed.size != ML_KEM_768_SEED_BYTES) {
        seed.secureWipe()
        return MlKem768KeyGenResult.Refused(MlKemRefusal.PLATFORM_FAILURE)
    }
    val result = keyGenFromOwnedSeed(seed)
    if (result !is MlKem768KeyGenResult.Generated) seed.secureWipe()
    return result
}

/**
 * Encapsulates to [encapsulationKey] with fresh CSPRNG randomness. Refuses a key of the wrong
 * length or one that fails the FIPS 203 modulus check. See [MlKem768EncapsResult.Encapsulated]
 * for ownership.
 */
internal fun mlKem768Encaps(encapsulationKey: ByteArray): MlKem768EncapsResult {
    // The key is judged first, so a malformed key gets its own refusal whatever the random
    // source does, and costs no randomness.
    encapsulationKeyRefusal(encapsulationKey)?.let { return MlKem768EncapsResult.Refused(it) }
    val m = try {
        generateSecureRandom(ML_KEM_768_ENCAPS_RANDOMNESS_BYTES)
    } catch (_: Exception) {
        return MlKem768EncapsResult.Refused(MlKemRefusal.PLATFORM_FAILURE)
    }
    try {
        if (m.size != ML_KEM_768_ENCAPS_RANDOMNESS_BYTES) {
            return MlKem768EncapsResult.Refused(MlKemRefusal.PLATFORM_FAILURE)
        }
        return encapsToCheckedKey(encapsulationKey, m)
    } finally {
        // m determines K; it must not outlive the call.
        m.secureWipe()
    }
}

/**
 * Decapsulates [ciphertext] with the private key in seed form [seed]. [seed] stays the caller's
 * (it is neither kept nor wiped here). See [MlKem768DecapsResult] for ownership and for what a
 * tampered ciphertext gives.
 */
internal fun mlKem768Decaps(seed: ByteArray, ciphertext: ByteArray): MlKem768DecapsResult {
    if (seed.size != ML_KEM_768_SEED_BYTES || ciphertext.size != ML_KEM_768_CIPHERTEXT_BYTES) {
        return MlKem768DecapsResult.Refused(MlKemRefusal.BAD_LENGTH)
    }
    val secret = try {
        platformMlKem768Decaps(seed, ciphertext)
    } catch (_: Exception) {
        null
    } ?: return MlKem768DecapsResult.Refused(MlKemRefusal.PLATFORM_FAILURE)
    if (secret.size != ML_KEM_768_SHARED_SECRET_BYTES) {
        secret.secureWipe()
        return MlKem768DecapsResult.Refused(MlKemRefusal.PLATFORM_FAILURE)
    }
    return MlKem768DecapsResult.Decapsulated(secret)
}

/**
 * The FIPS 203 section 7.2 encapsulation-key check: the length is 1184 bytes, and every one of
 * the 768 12-bit coefficients decoded from the first 1152 bytes (ByteDecode_12) is below q, i.e.
 * ByteEncode_12(ByteDecode_12(t̂)) == t̂. The key is public, so this need not run in constant time.
 */
internal fun mlKem768EncapsulationKeyCheck(encapsulationKey: ByteArray): Boolean {
    if (encapsulationKey.size != ML_KEM_768_ENCAPSULATION_KEY_BYTES) return false
    var i = 0
    while (i < ML_KEM_768_T_HAT_BYTES) {
        // Three bytes carry two little-endian 12-bit coefficients.
        val b0 = encapsulationKey[i].toInt() and 0xFF
        val b1 = encapsulationKey[i + 1].toInt() and 0xFF
        val b2 = encapsulationKey[i + 2].toInt() and 0xFF
        val c0 = b0 or ((b1 and 0x0F) shl 8)
        val c1 = (b1 ushr 4) or (b2 shl 4)
        if (c0 >= ML_KEM_Q || c1 >= ML_KEM_Q) return false
        i += 3
    }
    return true
}

/**
 * The encapsulation key of a STORED seed (one this side generated earlier), or null when the
 * platform cannot answer. Used to check that a loaded ratchet state's kemPk belongs to its
 * seed. It never creates key material: [seed] is read only and stays the caller's.
 * MlKem768SeamSourceGuardTest keeps its callers to the ratchet core.
 */
internal fun mlKem768EncapsulationKeyFromSeed(seed: ByteArray): ByteArray? {
    if (seed.size != ML_KEM_768_SEED_BYTES) return null
    val ek = try {
        platformMlKem768KeyGenFromSeed(seed)
    } catch (_: Exception) {
        null
    } ?: return null
    return if (ek.size == ML_KEM_768_ENCAPSULATION_KEY_BYTES) ek else null
}

// --- Seams for known-answer vectors ONLY ------------------------------------------------------
// FIPS 203 vectors fix d ‖ z and m. These two take them from the caller; production code must
// never call them (randomness must come from the CSPRNG above). MlKem768SeamSourceGuardTest
// fails the JVM suite if any main source other than this file names them.

/** KeyGen from a caller-chosen [seed] (d ‖ z). FOR TEST VECTORS ONLY. The returned seed is a copy. */
internal fun mlKem768KeyGenFromSeedForVectors(seed: ByteArray): MlKem768KeyGenResult {
    if (seed.size != ML_KEM_768_SEED_BYTES) return MlKem768KeyGenResult.Refused(MlKemRefusal.BAD_LENGTH)
    val copy = seed.copyOf()
    val result = keyGenFromOwnedSeed(copy)
    if (result !is MlKem768KeyGenResult.Generated) copy.secureWipe()
    return result
}

/** Encaps with a caller-chosen randomness [m]. FOR TEST VECTORS ONLY. */
internal fun mlKem768EncapsWithRandomnessForVectors(encapsulationKey: ByteArray, m: ByteArray): MlKem768EncapsResult {
    if (m.size != ML_KEM_768_ENCAPS_RANDOMNESS_BYTES) return MlKem768EncapsResult.Refused(MlKemRefusal.BAD_LENGTH)
    encapsulationKeyRefusal(encapsulationKey)?.let { return MlKem768EncapsResult.Refused(it) }
    return encapsToCheckedKey(encapsulationKey, m)
}

// --- Shared bodies -------------------------------------------------------------------------

/** On success the returned result carries [seed] itself; on refusal the caller wipes it. */
private fun keyGenFromOwnedSeed(seed: ByteArray): MlKem768KeyGenResult {
    val ek = try {
        platformMlKem768KeyGenFromSeed(seed)
    } catch (_: Exception) {
        null
    } ?: return MlKem768KeyGenResult.Refused(MlKemRefusal.PLATFORM_FAILURE)
    // A key this side cannot encapsulate to would be refused by the peer: never hand one out.
    if (!mlKem768EncapsulationKeyCheck(ek)) return MlKem768KeyGenResult.Refused(MlKemRefusal.PLATFORM_FAILURE)
    return MlKem768KeyGenResult.Generated(encapsulationKey = ek, seed = seed)
}

/** Why [encapsulationKey] cannot be encapsulated to, or null if it can. */
private fun encapsulationKeyRefusal(encapsulationKey: ByteArray): MlKemRefusal? = when {
    encapsulationKey.size != ML_KEM_768_ENCAPSULATION_KEY_BYTES -> MlKemRefusal.BAD_LENGTH
    !mlKem768EncapsulationKeyCheck(encapsulationKey) -> MlKemRefusal.ENCAPSULATION_KEY_CHECK_FAILED
    else -> null
}

/** [encapsulationKey] has passed [encapsulationKeyRefusal]: both callers check it first, once. */
private fun encapsToCheckedKey(encapsulationKey: ByteArray, m: ByteArray): MlKem768EncapsResult {
    val joined = try {
        platformMlKem768EncapsWithRandomness(encapsulationKey, m)
    } catch (_: Exception) {
        null
    } ?: return MlKem768EncapsResult.Refused(MlKemRefusal.PLATFORM_FAILURE)
    try {
        if (joined.size != ML_KEM_768_CIPHERTEXT_BYTES + ML_KEM_768_SHARED_SECRET_BYTES) {
            return MlKem768EncapsResult.Refused(MlKemRefusal.PLATFORM_FAILURE)
        }
        return MlKem768EncapsResult.Encapsulated(
            ciphertext = joined.copyOfRange(0, ML_KEM_768_CIPHERTEXT_BYTES),
            sharedSecret = joined.copyOfRange(ML_KEM_768_CIPHERTEXT_BYTES, joined.size),
        )
    } finally {
        // The tail of the joined array is a copy of K; the caller gets its own.
        joined.secureWipe()
    }
}
