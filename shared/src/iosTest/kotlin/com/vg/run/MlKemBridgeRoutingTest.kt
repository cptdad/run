@file:OptIn(kotlinx.cinterop.ExperimentalForeignApi::class)

package com.vg.run

import platform.Foundation.NSData
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * The iOS ML-KEM actuals (MlKem768.ios.kt) reach the platform ONLY through
 * [MlKemBridgeHolder.bridge], hand it exactly the caller's bytes, split its answer the way
 * the common layer expects, and zero every bridge-boundary NSData that carried a secret
 * (seed, m, ciphertext ‖ K, K) once copied out.
 *
 * A recording fake stands in for the bridge: the Kotlin/Native test target cannot reach
 * SwiftMlKem (only the running Swift app registers it). The other half of the chain is in
 * iosApp/RunCryptoTests/MlKem768Tests.swift: `AppState.registerBridges()` installs
 * SwiftMlKem in this holder, and SwiftMlKem reproduces the NIST and BouncyCastle vectors.
 * Together: Kotlin call → holder → SwiftMlKem → vendored C, pinned at each step.
 */
class MlKemBridgeRoutingTest {

    private var saved: MlKemBridge? = null

    @BeforeTest
    fun setUp() {
        saved = MlKemBridgeHolder.bridge
    }

    @AfterTest
    fun tearDown() {
        MlKemBridgeHolder.bridge = saved
    }

    private class RecordingBridge(
        private val keyGenAnswer: ByteArray? = null,
        private val encapsAnswer: ByteArray? = null,
        private val decapsAnswer: ByteArray? = null,
    ) : MlKemBridge {
        val seen = mutableListOf<NSData>()
        val handedOut = mutableListOf<NSData>()
        var seenCopies = mutableListOf<ByteArray>()
        var calls = 0

        private fun record(vararg data: NSData) {
            calls++
            for (d in data) {
                seen += d
                seenCopies += d.toByteArray()
            }
        }

        private fun answer(bytes: ByteArray?): NSData? = bytes?.toNSData()?.also { handedOut += it }

        override fun keyGenFromSeed(seed: NSData): NSData? { record(seed); return answer(keyGenAnswer) }
        override fun encapsulate(encapsulationKey: NSData, randomness: NSData): NSData? {
            record(encapsulationKey, randomness); return answer(encapsAnswer)
        }
        override fun decapsulate(seed: NSData, ciphertext: NSData): NSData? {
            record(seed, ciphertext); return answer(decapsAnswer)
        }
    }

    private fun assertAllZero(data: NSData, what: String) {
        val bytes = data.toByteArray()
        assertTrue(bytes.isNotEmpty(), "$what: nothing to check")
        assertTrue(bytes.all { it == 0.toByte() }, "$what must be zeroed once the actual has copied it out")
    }

    private val seed = ByteArray(ML_KEM_768_SEED_BYTES) { (it + 1).toByte() }
    // All-zero coefficients are below q: passes the common modulus check.
    private val ek = ByteArray(ML_KEM_768_ENCAPSULATION_KEY_BYTES).also { it[ML_KEM_768_ENCAPSULATION_KEY_BYTES - 1] = 7 }

    @Test
    fun keyGen_handsTheSeedToTheBridge_returnsItsKey_andWipesTheSeedCopy() {
        val bridge = RecordingBridge(keyGenAnswer = ek)
        MlKemBridgeHolder.bridge = bridge
        val r = mlKem768KeyGenFromSeedForVectors(seed) as MlKem768KeyGenResult.Generated
        assertEquals(1, bridge.calls)
        assertContentEquals(seed, bridge.seenCopies[0], "the bridge gets exactly the caller's seed")
        assertContentEquals(ek, r.encapsulationKey)
        assertContentEquals(seed, r.seed)
        assertAllZero(bridge.seen[0], "seed NSData")
        assertTrue(seed.any { it != 0.toByte() }, "the caller's own seed is untouched")
    }

    @Test
    fun encaps_splitsCiphertextAndSecret_andWipesMAndTheJoinedAnswer() {
        val ct = ByteArray(ML_KEM_768_CIPHERTEXT_BYTES) { 0x11 }
        val k = ByteArray(ML_KEM_768_SHARED_SECRET_BYTES) { 0x22 }
        val m = ByteArray(ML_KEM_768_ENCAPS_RANDOMNESS_BYTES) { 0x33 }
        val bridge = RecordingBridge(encapsAnswer = ct + k)
        MlKemBridgeHolder.bridge = bridge
        val r = mlKem768EncapsWithRandomnessForVectors(ek, m) as MlKem768EncapsResult.Encapsulated
        assertContentEquals(ek, bridge.seenCopies[0])
        assertContentEquals(m, bridge.seenCopies[1], "the bridge gets exactly the caller's m")
        assertContentEquals(ct, r.ciphertext)
        assertContentEquals(k, r.sharedSecret)
        assertAllZero(bridge.seen[1], "m NSData")
        assertAllZero(bridge.handedOut[0], "ciphertext ‖ K NSData")
    }

    @Test
    fun encaps_aKeyThatFailsTheModulusCheck_neverReachesTheBridge() {
        val bridge = RecordingBridge(encapsAnswer = ByteArray(1120))
        MlKemBridgeHolder.bridge = bridge
        val bad = ek.copyOf().also { it[0] = 0xFF.toByte(); it[1] = 0x0F }  // first coefficient 4095 >= q
        val r = mlKem768EncapsWithRandomnessForVectors(bad, ByteArray(32)) as MlKem768EncapsResult.Refused
        assertEquals(MlKemRefusal.ENCAPSULATION_KEY_CHECK_FAILED, r.reason)
        assertEquals(0, bridge.calls)
    }

    @Test
    fun decaps_returnsTheBridgesSecret_andWipesSeedAndSecretCopies() {
        val k = ByteArray(ML_KEM_768_SHARED_SECRET_BYTES) { 0x44 }
        val ct = ByteArray(ML_KEM_768_CIPHERTEXT_BYTES) { 0x55 }
        val bridge = RecordingBridge(decapsAnswer = k)
        MlKemBridgeHolder.bridge = bridge
        val r = mlKem768Decaps(seed, ct) as MlKem768DecapsResult.Decapsulated
        assertContentEquals(seed, bridge.seenCopies[0])
        assertContentEquals(ct, bridge.seenCopies[1])
        assertContentEquals(k, r.sharedSecret)
        assertAllZero(bridge.seen[0], "seed NSData")
        assertAllZero(bridge.handedOut[0], "K NSData")
    }

    @Test
    fun aMalformedBridgeAnswer_isARefusal() {
        MlKemBridgeHolder.bridge = RecordingBridge(
            keyGenAnswer = ByteArray(10),
            encapsAnswer = ByteArray(1119),
            decapsAnswer = ByteArray(31),
        )
        assertEquals(MlKemRefusal.PLATFORM_FAILURE, (mlKem768KeyGenFromSeedForVectors(seed) as MlKem768KeyGenResult.Refused).reason)
        assertEquals(MlKemRefusal.PLATFORM_FAILURE, (mlKem768EncapsWithRandomnessForVectors(ek, ByteArray(32)) as MlKem768EncapsResult.Refused).reason)
        assertEquals(MlKemRefusal.PLATFORM_FAILURE, (mlKem768Decaps(seed, ByteArray(1088)) as MlKem768DecapsResult.Refused).reason)
        // A bridge that answers nothing is a refusal too.
        MlKemBridgeHolder.bridge = RecordingBridge()
        assertNull((mlKem768Decaps(seed, ByteArray(1088)) as? MlKem768DecapsResult.Decapsulated))
    }
}
