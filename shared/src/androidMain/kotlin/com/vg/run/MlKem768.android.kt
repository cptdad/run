package com.vg.run

import org.bouncycastle.crypto.SecretWithEncapsulation
import org.bouncycastle.crypto.kems.MLKEMExtractor
import org.bouncycastle.crypto.kems.MLKEMGenerator
import org.bouncycastle.crypto.params.MLKEMParameters
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters

// ML-KEM-768 on Android: BouncyCastle's lightweight API, called directly (no JCA provider is
// registered and nothing is looked up by name, so R8 keeps exactly the classes referenced here).
//
// Seed form: MLKEMPrivateKeyParameters(params, encoding) treats a 64-byte encoding as d ‖ z and
// runs KeyGen_internal(d, z) itself; the expanded key lives only inside that object, which is
// destroy()ed (BouncyCastle zeroes s, H(ek), z, t, rho and the seed) before each call returns.
//
// What cannot be wiped: BouncyCastle's own transient arrays inside the engine (the d and z
// sub-copies made by the constructor, G(d ‖ k), the noise polynomials, and in encaps/decaps
// the m', K̄, r and the re-encrypted ciphertext) are left to the garbage collector.

private val ML_KEM_768_PARAMS: MLKEMParameters = MLKEMParameters.ml_kem_768

internal actual fun platformMlKem768KeyGenFromSeed(seed: ByteArray): ByteArray? {
    if (seed.size != ML_KEM_768_SEED_BYTES) return null
    // Our own copy, so nothing BouncyCastle does can reach the caller's array.
    val seedCopy = seed.copyOf()
    var privateKey: MLKEMPrivateKeyParameters? = null
    return try {
        privateKey = MLKEMPrivateKeyParameters(ML_KEM_768_PARAMS, seedCopy)
        privateKey.publicKey
    } catch (_: Exception) {
        null
    } finally {
        destroyQuietly(privateKey)
        seedCopy.secureWipe()
    }
}

internal actual fun platformMlKem768EncapsWithRandomness(encapsulationKey: ByteArray, m: ByteArray): ByteArray? {
    if (encapsulationKey.size != ML_KEM_768_ENCAPSULATION_KEY_BYTES) return null
    if (m.size != ML_KEM_768_ENCAPS_RANDOMNESS_BYTES) return null
    val mCopy = m.copyOf()
    var encapsulated: SecretWithEncapsulation? = null
    var secret: ByteArray? = null
    return try {
        // This constructor runs BouncyCastle's own modulus check too (it throws on failure);
        // the common layer has already refused such a key before we get here.
        val publicKey = MLKEMPublicKeyParameters(ML_KEM_768_PARAMS, encapsulationKey)
        encapsulated = MLKEMGenerator.internalGenerateEncapsulated(publicKey, mCopy)
        val ciphertext = encapsulated.encapsulation
        secret = encapsulated.secret
        if (ciphertext.size != ML_KEM_768_CIPHERTEXT_BYTES || secret.size != ML_KEM_768_SHARED_SECRET_BYTES) {
            null
        } else {
            ciphertext + secret
        }
    } catch (_: Exception) {
        null
    } finally {
        secret?.secureWipe()
        try { encapsulated?.destroy() } catch (_: Exception) {}
        mCopy.secureWipe()
    }
}

internal actual fun platformMlKem768Decaps(seed: ByteArray, ciphertext: ByteArray): ByteArray? {
    if (seed.size != ML_KEM_768_SEED_BYTES || ciphertext.size != ML_KEM_768_CIPHERTEXT_BYTES) return null
    val seedCopy = seed.copyOf()
    var privateKey: MLKEMPrivateKeyParameters? = null
    return try {
        privateKey = MLKEMPrivateKeyParameters(ML_KEM_768_PARAMS, seedCopy)
        // Decaps with implicit rejection: a ciphertext that does not re-encrypt to itself gives
        // J(z ‖ c), not an error.
        MLKEMExtractor(privateKey).extractSecret(ciphertext)
    } catch (_: Exception) {
        null
    } finally {
        destroyQuietly(privateKey)
        seedCopy.secureWipe()
    }
}

private fun destroyQuietly(privateKey: MLKEMPrivateKeyParameters?) {
    try { privateKey?.destroy() } catch (_: Exception) {}
}
