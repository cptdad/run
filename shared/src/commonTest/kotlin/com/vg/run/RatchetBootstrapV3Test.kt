package com.vg.run

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// The v3 bootstrap's derivation and state machine (docs/ratchet-bootstrap-plan.md
// §3.2, §3.3, §7 "State machine"). Pure: no relay, no vault. The forward-secrecy
// property itself is RatchetBootstrapForwardSecrecyTest.
// ---------------------------------------------------------------------------
class RatchetBootstrapV3Test {

    private fun up() = aeadUp() && x25519Up()

    private fun msg(s: String) = s.encodeToByteArray()

    private fun refusal(r: RatchetBootstrapV3.Result): RatchetBootstrapV3.Refusal =
        assertIs<RatchetBootstrapV3.Result.Refused>(r).reason

    // --- derivation ---------------------------------------------------------------------

    @Test
    fun bothSidesDeriveTheSamePairingSecret_andOppositeRoles() {
        if (!up()) return
        repeat(8) {
            val p = V3PairingFixture.pair()
            assertContentEquals(p.a.ready.pairingSecret, p.b.ready.pairingSecret)
            assertNotEquals(p.a.isBob, p.b.isBob, "role rule v2 must give exactly one Bob")
            // ss' is a new secret: neither the legacy secret nor a half.
            assertFalse(p.a.ready.pairingSecret.contentEquals(p.ssHalves))
            assertFalse(p.a.ready.pairingSecret.contentEquals(p.a.half))
            assertFalse(p.a.ready.pairingSecret.contentEquals(p.b.half))
        }
    }

    @Test
    fun theRoleIsRoleRuleV2OverTheStoredPairingSecret() {
        if (!up()) return
        val p = V3PairingFixture.pair()
        val orderA = ratchetRoleOrderBit(p.a.half, p.b.half)!!
        assertEquals(ratchetSelfIsBobFromRoleOrder(p.a.ready.pairingSecret, orderA), p.a.isBob)
    }

    @Test
    fun theOneTimePrivateKeyIsWipedOnSuccess() {
        if (!up()) return
        val p = V3PairingFixture.pair()
        assertTrue(p.a.ephemeralPrivHandedOver.all { it.toInt() == 0 })
        assertTrue(p.b.ephemeralPrivHandedOver.all { it.toInt() == 0 })
    }

    @Test
    fun aDifferentSaltGivesStatesThatDoNotInteroperate() {
        if (!up()) return
        val halfA = generateSecureRandom(32); val halfB = generateSecureRandom(32)
        val eA = x25519GenerateKeypair(); val eB = x25519GenerateKeypair()
        val ss = deriveSharedSecret(halfA, halfB)
        val order = ratchetRoleOrderBit(halfA, halfB)!!
        val ra = assertIs<RatchetBootstrapV3.Result.Ready>(RatchetBootstrapV3.bootstrap(eA.privateKey, eB.publicKey, ss, order))
        val rb = assertIs<RatchetBootstrapV3.Result.Ready>(
            RatchetBootstrapV3.bootstrap(eB.privateKey, eA.publicKey, generateSecureRandom(32), !order),
        )
        assertFalse(ra.pairingSecret.contentEquals(rb.pairingSecret))
        // Whatever roles they took (both can always send), a message from one does not
        // open at the other — the bounded key-confirmation failure phase 2 builds on.
        // (Probed with the test-side 2.0 engine: the derivation, not the message layer, is under test.)
        val m = Rat1Sim(ra.ratchet).encrypt(msg("x"))
        assertFailsWith<RatchetException> { Rat1Sim(rb.ratchet).receive(m) }
    }

    // --- refusals: typed, never thrown ----------------------------------------------------

    private fun bootstrapAgainst(peerPub: ByteArray, priv: ByteArray = x25519GenerateKeypair().privateKey) =
        RatchetBootstrapV3.bootstrap(priv, peerPub, generateSecureRandom(32), mineSortsFirst = true)

    private val lowOrderHex = listOf(
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
        "5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    )

    private fun hex(s: String) = ByteArray(32) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

    /** Each table entry, and the same point with bit 255 set (ignored by X25519). */
    private fun lowOrderPoints(): List<ByteArray> = lowOrderHex.map { hex(it) }.flatMap { p ->
        listOf(p, p.copyOf().also { it[31] = (it[31].toInt() or 0x80).toByte() })
    }

    @Test
    fun theLowOrderTableReallyIsLowOrder_andHonestKeysAreNeverInIt() {
        if (!x25519Up()) return
        for (point in lowOrderPoints()) {
            val out = try { x25519Ecdh(x25519GenerateKeypair().privateKey, point) } catch (_: Exception) { null }
            // Tink refuses such points itself; CryptoKit returns the all-zero output.
            assertTrue(out == null || out.all { it.toInt() == 0 }, "table entry is not low order")
            assertTrue(RatchetBootstrapV3.isLowOrderPublicKey(point))
        }
        repeat(64) { assertFalse(RatchetBootstrapV3.isLowOrderPublicKey(x25519GenerateKeypair().publicKey)) }
    }

    @Test
    fun aLowOrderPeerKey_isATypedRefusal_andOurKeyIsStillWiped() {
        if (!up()) return
        for (point in lowOrderPoints()) {
            val priv = x25519GenerateKeypair().privateKey
            assertEquals(RatchetBootstrapV3.Refusal.LOW_ORDER_PEER_KEY, refusal(bootstrapAgainst(point, priv)))
            assertTrue(priv.all { it.toInt() == 0 })
        }
    }

    /**
     * The `ek` equal on both sides is REJECTED, not merely documented: two honest
     * keypairs never collide, so equality is a reflected copy of our own code (or a
     * bug); the transcript's min/max has no order; and the reflecting party learns
     * nothing it could use, so there is no legitimate pairing to keep.
     */
    @Test
    fun aReflectedOneTimeKey_isRefused() {
        if (!up()) return
        val mine = x25519GenerateKeypair()
        assertEquals(
            RatchetBootstrapV3.Refusal.REFLECTED_PEER_KEY,
            refusal(bootstrapAgainst(mine.publicKey.copyOf(), mine.privateKey)),
        )
        assertTrue(mine.privateKey.all { it.toInt() == 0 })
    }

    /** X25519 ignores bit 255 of a public key, so our own key with that bit set is
     *  the same reflection in another spelling. */
    @Test
    fun aReflectedOneTimeKey_withTheIgnoredTopBitSet_isRefused() {
        if (!up()) return
        val mine = x25519GenerateKeypair()
        val respelled = mine.publicKey.copyOf().also { it[31] = (it[31].toInt() or 0x80).toByte() }
        assertEquals(
            RatchetBootstrapV3.Refusal.REFLECTED_PEER_KEY,
            refusal(bootstrapAgainst(respelled, mine.privateKey)),
        )
    }

    @Test
    fun malformedInputs_areRefused() {
        if (!up()) return
        val peer = x25519GenerateKeypair().publicKey
        fun r(priv: ByteArray, pub: ByteArray, salt: ByteArray) = refusal(RatchetBootstrapV3.bootstrap(priv, pub, salt, true))
        val malformed = RatchetBootstrapV3.Refusal.MALFORMED_INPUT
        assertEquals(malformed, r(ByteArray(31) { 1 }, peer, generateSecureRandom(32)))
        assertEquals(malformed, r(x25519GenerateKeypair().privateKey, peer.copyOf(33), generateSecureRandom(32)))
        assertEquals(malformed, r(x25519GenerateKeypair().privateKey, peer, ByteArray(0)))
        assertEquals(malformed, r(x25519GenerateKeypair().privateKey, peer, generateSecureRandom(16)))
    }

    @Test
    fun aSpentOneTimeKey_isRefused_neverUsedAsTheZeroScalar() {
        if (!up()) return
        assertEquals(
            RatchetBootstrapV3.Refusal.SPENT_EPHEMERAL_KEY,
            refusal(bootstrapAgainst(x25519GenerateKeypair().publicKey, ByteArray(32))),
        )
        // A key bootstrap already consumed is exactly that: a second use is refused.
        val e = x25519GenerateKeypair()
        val peer = x25519GenerateKeypair().publicKey
        assertIs<RatchetBootstrapV3.Result.Ready>(bootstrapAgainst(peer, e.privateKey))
        assertEquals(RatchetBootstrapV3.Refusal.SPENT_EPHEMERAL_KEY, refusal(bootstrapAgainst(peer, e.privateKey)))
    }

    // --- state machine ---------------------------------------------------------------------

    @Test
    fun bothSidesCanSendImmediately() {
        if (!up()) return
        val p = V3PairingFixture.pair()
        // Flag 0x2 of the serialized state = a sending chain exists.
        assertTrue(p.alice.ratchet.serialize()[1].toInt() and 0x2 != 0)
        assertTrue(p.bob.ratchet.serialize()[1].toInt() and 0x2 != 0, "Bob sends on the pre-chain from birth (plan G-C: no wait state)")
    }

    // --- persistence (SER_VERSION 3, unchanged) -------------------------------------------------

    @Test
    fun bothInitialStatesRoundTripThroughTheExistingSerialization() {
        if (!up()) return
        val p = V3PairingFixture.pair()
        val aliceBlob = p.alice.ratchet.serialize()
        val bobBlob = p.bob.ratchet.serialize()
        assertEquals(DoubleRatchet.SER_VERSION, aliceBlob[0])
        assertEquals(0x7, aliceBlob[1].toInt(), "Alice: remote + send + receive chain")
        assertEquals(0x2, bobBlob[1].toInt(), "Bob: send chain only, no remote")
        val alice = DoubleRatchet.deserialize(aliceBlob)
        val bob = DoubleRatchet.deserialize(bobBlob)
        assertContentEquals(aliceBlob, alice.serialize())
        assertContentEquals(bobBlob, bob.serialize())
    }

}
