package com.vg.run

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Known-answer vectors of the one-time key exchange (RatchetBootstrapV3), which every 3.0 birth
 * (QR and introduction) still runs before the RAT2 adoption. Moved here unchanged from
 * ReferralBootstrapV3CoverageTest when the introductions without the ML-KEM keys were removed.
 */
class RatchetBootstrapV3KatTest {
    // --- B5: known-answer vectors ------------------------------------------------------------
    //
    // The expected hex below was GENERATED FROM THE CURRENT CODE (2026-11-16, phase 3) and is
    // pinned so that a change applied identically on both sides — a renamed label, a flipped
    // transcript order, a different salt — cannot pass unnoticed (two-sided tests would).
    // Inputs: private keys 01..20 and 65..84 (hex bytes, consecutive), QR salt C9..E8, referral
    // S_ref 33..52 and ss_ref 97..B6. In both vectors side B takes Bob.

    private fun seq(start: Int) = ByteArray(32) { (start + it).toByte() }
    private val basepoint = ByteArray(32).also { it[0] = 9 }
    private fun hex(b: ByteArray) = bytesToHex(b)

    private fun assertBobVector(bob: RatchetBootstrapV3.Result, root: String, seed: String, pre: String) {
        val ready = bob as RatchetBootstrapV3.Result.Ready
        assertTrue(ready.selfIsBob)
        val st = V3BootstrapOracle.parseState(ready.ratchet.serialize())
        assertNull(st.remote)
        assertEquals(root, hex(st.secrets[0]), "rk0")
        assertEquals(seed, hex(st.secrets[1]), "rB_seed")
        assertEquals(pre, hex(st.secrets[2]), "CK_pre")
    }

    @Test
    fun kat_qrBootstrap() {
        if (!x25519Up()) return
        val pubA = x25519Ecdh(seq(1), basepoint); val pubB = x25519Ecdh(seq(101), basepoint)
        assertEquals("07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c", hex(pubA))
        assertEquals("5714769d116bf76436ae74bc793d2c30ad1903c59ac5273805c7e2698b410c36", hex(pubB))
        val a = RatchetBootstrapV3.bootstrap(seq(1), pubB, seq(201), mineSortsFirst = true) as RatchetBootstrapV3.Result.Ready
        val b = RatchetBootstrapV3.bootstrap(seq(101), pubA, seq(201), mineSortsFirst = false)
        assertFalse(a.selfIsBob)
        assertBobVector(
            b,
            root = "d8cf28f1a6d37818941dd3239628de35cb124767c07e6aa5d1cefed2ef512219",
            seed = "23e2188869451922f892c3e32dd03bc371d0191b98eacf15613336eef1fd765e",
            pre = "cf2da2783c434c972f0af900c600cd68e8d6c9d47ce65d7e12d2b1b914da0300",
        )
        val ssPrime = "e57450f3df2fdc6ddd5a6757f1b251167ae1d2e6dd3a6c65cdc240b801536b8b"
        assertEquals(ssPrime, hex(a.pairingSecret), "ss'")
        assertEquals(ssPrime, hex((b as RatchetBootstrapV3.Result.Ready).pairingSecret))
        // Alice receives on the same pre-chain.
        assertTrue(V3BootstrapOracle.parseState(a.ratchet.serialize()).secrets.any { hex(it) == "cf2da2783c434c972f0af900c600cd68e8d6c9d47ce65d7e12d2b1b914da0300" })
    }

    @Test
    fun kat_referralBootstrap() {
        if (!x25519Up()) return
        val pubA = x25519Ecdh(seq(1), basepoint); val pubB = x25519Ecdh(seq(101), basepoint)
        val a = RatchetBootstrapV3.bootstrapReferral(seq(51), seq(151), pubA, pubB, mineSortsFirst = true) as RatchetBootstrapV3.Result.Ready
        val b = RatchetBootstrapV3.bootstrapReferral(seq(51), seq(151), pubB, pubA, mineSortsFirst = false)
        assertFalse(a.selfIsBob)
        assertBobVector(
            b,
            root = "8cbcf525d3017d1454e893b0919f6f4a4eaf08170a014b8ed0163bf33465e852",
            seed = "d911f18391b1cf5c21ec9d36d190682538982cef08c842460c405a54a07caa3d",
            pre = "919840b3e45de1eeeee3e29736781a1f3e2ef13e155495bfaf32470f30e26c0b",
        )
        assertContentEquals(seq(151), a.pairingSecret, "the referral keeps ss_ref")
    }

    /** Moved from RatchetRoleBindingTest: the role-order bit every birth stores as `dr-roleord`. */
    @Test
    fun roleOrderBit_isComplementary_andNullOnIdenticalInputs() {
        if (!aeadUp()) return
        val x = sha256(byteArrayOf(1))
        val y = sha256(byteArrayOf(2))
        val xy = assertNotNull(ratchetRoleOrderBit(x, y))
        val yx = assertNotNull(ratchetRoleOrderBit(y, x))
        assertNotEquals(xy, yx, "the two devices must see opposite order bits")
        // Identical inputs have NO ordering: answering on both sides would hand them the same role.
        assertNull(ratchetRoleOrderBit(x, x.copyOf()))
    }
}
