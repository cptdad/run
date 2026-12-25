package com.vg.run

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// ML-KEM-768 behaviour through the common layer (MlKem768.kt). The refusals that are
// decided before any platform call and the modulus check run everywhere; the cases that
// need the primitive are skipped where it is not available (bare iOS simulator runner,
// no Swift bridge), like the other crypto tests. The known-answer vectors are in
// androidUnitTest/MlKem768AcvpKatTest.
// ---------------------------------------------------------------------------

class MlKem768Test {

    private fun ek(r: MlKem768KeyGenResult) = (r as MlKem768KeyGenResult.Generated).encapsulationKey

    @Test
    fun sizes() {
        assertEquals(1184, ML_KEM_768_ENCAPSULATION_KEY_BYTES)
        assertEquals(1088, ML_KEM_768_CIPHERTEXT_BYTES)
        assertEquals(32, ML_KEM_768_SHARED_SECRET_BYTES)
        assertEquals(64, ML_KEM_768_SEED_BYTES)
        assertEquals(32, ML_KEM_768_ENCAPS_RANDOMNESS_BYTES)
    }

    @Test
    fun roundTrip() {
        if (!mlKemUp()) return
        val kp = mlKem768KeyGen() as MlKem768KeyGenResult.Generated
        assertEquals(ML_KEM_768_ENCAPSULATION_KEY_BYTES, kp.encapsulationKey.size)
        assertEquals(ML_KEM_768_SEED_BYTES, kp.seed.size)
        val enc = mlKem768Encaps(kp.encapsulationKey) as MlKem768EncapsResult.Encapsulated
        assertEquals(ML_KEM_768_CIPHERTEXT_BYTES, enc.ciphertext.size)
        assertEquals(ML_KEM_768_SHARED_SECRET_BYTES, enc.sharedSecret.size)
        val dec = mlKem768Decaps(kp.seed, enc.ciphertext) as MlKem768DecapsResult.Decapsulated
        assertContentEquals(enc.sharedSecret, dec.sharedSecret)
        // Fresh randomness: two keys and two encapsulations differ.
        val kp2 = mlKem768KeyGen() as MlKem768KeyGenResult.Generated
        assertFalse(kp.seed.contentEquals(kp2.seed))
        val enc2 = mlKem768Encaps(kp.encapsulationKey) as MlKem768EncapsResult.Encapsulated
        assertFalse(enc.ciphertext.contentEquals(enc2.ciphertext))
    }

    @Test
    fun seedFormIsDeterministicAndTheVectorSeamCopiesTheSeed() {
        if (!mlKemUp()) return
        val seed = ByteArray(64) { it.toByte() }
        val a = mlKem768KeyGenFromSeedForVectors(seed) as MlKem768KeyGenResult.Generated
        val b = mlKem768KeyGenFromSeedForVectors(seed) as MlKem768KeyGenResult.Generated
        assertContentEquals(a.encapsulationKey, b.encapsulationKey)
        a.seed.secureWipe()
        assertContentEquals(ByteArray(64) { it.toByte() }, seed, "the caller's seed is not the returned one")
    }

    @Test
    fun tamperedCiphertext_givesADifferentSecretAndNoRefusal() {
        if (!mlKemUp()) return
        val kp = mlKem768KeyGen() as MlKem768KeyGenResult.Generated
        val enc = mlKem768Encaps(kp.encapsulationKey) as MlKem768EncapsResult.Encapsulated
        for (pos in intArrayOf(0, 500, ML_KEM_768_CIPHERTEXT_BYTES - 1)) {
            val bad = enc.ciphertext.copyOf().also { it[pos] = (it[pos].toInt() xor 0x01).toByte() }
            val r = mlKem768Decaps(kp.seed, bad)
            assertTrue(r is MlKem768DecapsResult.Decapsulated, "implicit rejection is not a refusal")
            assertEquals(32, r.sharedSecret.size)
            assertFalse(r.sharedSecret.contentEquals(enc.sharedSecret))
            // Deterministic: the same bad ciphertext gives the same rejection secret.
            assertContentEquals(r.sharedSecret, (mlKem768Decaps(kp.seed, bad) as MlKem768DecapsResult.Decapsulated).sharedSecret)
        }
        // The wrong key gives a different secret too, again without a refusal.
        val other = mlKem768KeyGen() as MlKem768KeyGenResult.Generated
        val r = mlKem768Decaps(other.seed, enc.ciphertext) as MlKem768DecapsResult.Decapsulated
        assertFalse(r.sharedSecret.contentEquals(enc.sharedSecret))
    }

    @Test
    fun wrongLengths_areRefusedAsValues() {
        // Decided before any platform call: runs everywhere.
        for (n in intArrayOf(0, 1183, 1185, 2400)) {
            assertEquals(MlKemRefusal.BAD_LENGTH, (mlKem768Encaps(ByteArray(n)) as MlKem768EncapsResult.Refused).reason)
        }
        for (n in intArrayOf(0, 32, 63, 65, 2400)) {
            assertEquals(MlKemRefusal.BAD_LENGTH, (mlKem768Decaps(ByteArray(n), ByteArray(1088)) as MlKem768DecapsResult.Refused).reason)
            assertEquals(MlKemRefusal.BAD_LENGTH, (mlKem768KeyGenFromSeedForVectors(ByteArray(n)) as MlKem768KeyGenResult.Refused).reason)
        }
        for (n in intArrayOf(0, 1087, 1089)) {
            assertEquals(MlKemRefusal.BAD_LENGTH, (mlKem768Decaps(ByteArray(64), ByteArray(n)) as MlKem768DecapsResult.Refused).reason)
        }
        for (n in intArrayOf(0, 31, 33)) {
            assertEquals(MlKemRefusal.BAD_LENGTH, (mlKem768EncapsWithRandomnessForVectors(ByteArray(1184), ByteArray(n)) as MlKem768EncapsResult.Refused).reason)
        }
    }

    @Test
    fun modulusCheck_refusesEveryCoefficientAtOrAboveQ() {
        // Pure common code: runs everywhere. Coefficient j of t̂ sits in bytes 3(j/2)..3(j/2)+2.
        val zero = ByteArray(ML_KEM_768_ENCAPSULATION_KEY_BYTES)
        assertTrue(mlKem768EncapsulationKeyCheck(zero))
        for (value in intArrayOf(ML_KEM_Q, ML_KEM_Q + 1, 4095)) {
            for (coeff in intArrayOf(0, 1, 2, 767)) {
                val ek = zero.copyOf()
                setCoefficient(ek, coeff, value)
                assertFalse(mlKem768EncapsulationKeyCheck(ek), "coefficient $coeff = $value")
                assertEquals(
                    MlKemRefusal.ENCAPSULATION_KEY_CHECK_FAILED,
                    (mlKem768Encaps(ek) as MlKem768EncapsResult.Refused).reason,
                )
            }
        }
        val edge = zero.copyOf().also { setCoefficient(it, 767, ML_KEM_Q - 1) }
        assertTrue(mlKem768EncapsulationKeyCheck(edge))
        // rho (the last 32 bytes) is not checked: any value is valid.
        val rho = zero.copyOf().also { for (i in 1152 until 1184) it[i] = 0xFF.toByte() }
        assertTrue(mlKem768EncapsulationKeyCheck(rho))
    }

    @Test
    fun modulusCheck_acceptsGeneratedKeys() {
        if (!mlKemUp()) return
        repeat(5) { assertTrue(mlKem768EncapsulationKeyCheck(ek(mlKem768KeyGen()))) }
    }

    @Test
    fun allZeroInputs_areHandledAsTheStandardSays() {
        if (!mlKemUp()) return
        // FIPS 203 checks an encapsulation key only for its length and the modulus; an all-zero
        // key passes both, so encapsulation to it succeeds (it is a valid, if useless, key).
        val enc = mlKem768Encaps(ByteArray(ML_KEM_768_ENCAPSULATION_KEY_BYTES))
        assertTrue(enc is MlKem768EncapsResult.Encapsulated)
        // An all-zero seed is d = z = 0: an ordinary valid key pair.
        val kp = mlKem768KeyGenFromSeedForVectors(ByteArray(64)) as MlKem768KeyGenResult.Generated
        val e = mlKem768Encaps(kp.encapsulationKey) as MlKem768EncapsResult.Encapsulated
        assertContentEquals(e.sharedSecret, (mlKem768Decaps(ByteArray(64), e.ciphertext) as MlKem768DecapsResult.Decapsulated).sharedSecret)
        // An all-zero ciphertext decapsulates (to the rejection secret), never a refusal.
        assertTrue(mlKem768Decaps(ByteArray(64), ByteArray(ML_KEM_768_CIPHERTEXT_BYTES)) is MlKem768DecapsResult.Decapsulated)
    }

    private fun setCoefficient(ek: ByteArray, j: Int, value: Int) {
        val base = 3 * (j / 2)
        if (j % 2 == 0) {
            ek[base] = (value and 0xFF).toByte()
            ek[base + 1] = ((ek[base + 1].toInt() and 0xF0) or (value ushr 8)).toByte()
        } else {
            ek[base + 1] = ((ek[base + 1].toInt() and 0x0F) or ((value and 0x0F) shl 4)).toByte()
            ek[base + 2] = (value ushr 4).toByte()
        }
    }
}
