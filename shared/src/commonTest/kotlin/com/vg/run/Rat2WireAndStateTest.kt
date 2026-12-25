package com.vg.run

import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

// ---------------------------------------------------------------------------
// RAT2 pieces that must agree byte for byte across platforms and builds: the header
// codec (strict), the root-key combiner (known-answer vectors computed with an
// independent HKDF), and the state serialization (v3 unchanged, v4 strict).
// ---------------------------------------------------------------------------
class Rat2WireAndStateTest {

    private fun hex(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
    private fun seq(from: Int, n: Int) = ByteArray(n) { (from + it).toByte() }

    // --- header codec ------------------------------------------------------------------------

    private fun header(withCt: Boolean, pn: Int = 7, n: Int = 9): Rat2Header {
        val pk = Rat2Fixture.kemKey().encapsulationKey
        val ct = if (withCt) (mlKem768Encaps(pk) as MlKem768EncapsResult.Encapsulated).ciphertext else null
        return Rat2Header(x25519GenerateKeypair().publicKey, pk, ct, pn, n)
    }

    @Test
    fun header_roundTrips_withTheFixedSizes() {
        if (!mlKemUp()) return
        assertEquals(1229, Rat2Sizes.HEADER_WITHOUT_CT)
        assertEquals(2317, Rat2Sizes.HEADER_WITH_CT)
        for (withCt in listOf(false, true)) {
            val h = header(withCt)
            val enc = h.encode()
            assertEquals(if (withCt) 2317 else 1229, enc.size)
            assertContentEquals("RAT2".encodeToByteArray(), enc.copyOfRange(0, 4))
            assertEquals(if (withCt) 1 else 0, enc[4].toInt())
            val back = assertNotNull(Rat2Header.decode(enc))
            assertContentEquals(h.dhPub, back.dhPub); assertContentEquals(h.kemPk, back.kemPk)
            assertEquals(withCt, back.kemCt != null); if (withCt) assertContentEquals(h.kemCt, back.kemCt)
            assertEquals(7, back.pn); assertEquals(9, back.n)
        }
    }

    @Test
    fun header_isStrict() {
        if (!mlKemUp()) return
        for (withCt in listOf(false, true)) {
            val enc = header(withCt).encode()
            // Every flag bit other than bit 0 is refused; bit 0 must match the length.
            for (bit in 1..7) assertNull(Rat2Header.decode(enc.copyOf().also { it[4] = (it[4].toInt() or (1 shl bit)).toByte() }), "bit $bit")
            assertNull(Rat2Header.decode(enc.copyOf().also { it[4] = (it[4].toInt() xor 1).toByte() }), "lying ct flag")
            // Wrong lengths and trailing bytes.
            assertNull(Rat2Header.decode(enc.copyOf(enc.size - 1)))
            assertNull(Rat2Header.decode(enc + byteArrayOf(0)))
            for (n in 0 until 5) assertNull(Rat2Header.decode(enc.copyOf(n)))
            // The magic.
            for (i in 0 until 4) assertNull(Rat2Header.decode(enc.copyOf().also { it[i] = (it[i] + 1).toByte() }))
            assertNull(Rat2Header.decode(enc.copyOf().also { it[0] = 'R'.code.toByte(); it[3] = '1'.code.toByte() }))
            // A kemPk that fails the FIPS 203 modulus check (first coefficient 4095).
            assertNull(Rat2Header.decode(enc.copyOf().also { it[37] = 0xFF.toByte(); it[38] = 0xFF.toByte() }))
            // A coefficient of exactly q fails too; q - 1 passes.
            fun withFirstCoefficient(c: Int) = enc.copyOf().also { it[37] = (c and 0xFF).toByte(); it[38] = ((it[38].toInt() and 0xF0) or (c ushr 8)).toByte() }
            assertNull(Rat2Header.decode(withFirstCoefficient(ML_KEM_Q)))
            assertNotNull(Rat2Header.decode(withFirstCoefficient(ML_KEM_Q - 1)))
            // Negative counters.
            val pnAt = enc.size - 8
            assertNull(Rat2Header.decode(enc.copyOf().also { it[pnAt] = 0x80.toByte() }))
            assertNull(Rat2Header.decode(enc.copyOf().also { it[pnAt + 4] = 0x80.toByte() }))
        }
        assertFailsWith<IllegalArgumentException> { Rat2Header(ByteArray(31), ByteArray(1184), null, 0, 0) }
        assertFailsWith<IllegalArgumentException> { Rat2Header(ByteArray(32), ByteArray(1184), ByteArray(1087), 0, 0) }
        assertFailsWith<IllegalArgumentException> { Rat2Header(ByteArray(32), ByteArray(1184), null, -1, 0) }
    }

    @Test
    fun wire_needsAWholeHeaderAndAtLeastAnIvAndATag() {
        if (!mlKemUp()) return
        for (withCt in listOf(false, true)) {
            val h = header(withCt).encode()
            assertNotNull(Rat2Message.decodeWire(h + ByteArray(28)))
            assertNull(Rat2Message.decodeWire(h + ByteArray(27)))
            assertNull(Rat2Message.decodeWire(h))
            // Flipping the ct flag moves the header boundary: the result never parses as
            // the original message (a wrong-length header or a key that fails the check).
            val flipped = (h + ByteArray(2000)).also { it[4] = (it[4].toInt() xor 1).toByte() }
            val m = Rat2Message.decodeWire(flipped)
            if (m != null) assertTrue(m.header.encode().size != h.size)
        }
        assertNull(Rat2Message.decodeWire(ByteArray(0)))
        assertNull(Rat2Message.decodeWire("RAT1".encodeToByteArray() + ByteArray(2000)))
    }

    // --- combiner ----------------------------------------------------------------------------

    // Inputs: rk = 00..1f, DH = 20..3f, K = 40..5f, sender pub = 60..7f, receiver pub = 80..9f,
    // kemPk[i] = 7i + 3, kemCt[i] = 13i + 5 (mod 256). Outputs computed once with Python's
    // hmac/hashlib HKDF (RFC 5869), not with this code.
    private val kemPk = ByteArray(1184) { (it * 7 + 3).toByte() }
    private val kemCt = ByteArray(1088) { (it * 13 + 5).toByte() }
    private val stepVector = "9165d304d570bc980e998c6926a76b02d3ee903b14b2f2d675247b31a649b09e" +
        "4c908fcc90fc5f7a47a596ab55c1297c934fbfeaf750959bcc6428f448bcf7a2"
    private val noKemVector = "f7bb04210ee5e0ed126eea542921b90a8b4e8904e46dd3c9cf64c957e68eb00f" +
        "75009afdfe44a3c0663866955c35058e2804e68ea2af9b3508c92b823a2702a7"
    private val rat1RootVector = "e5f639aa0ef13e1e354c7903a9ad2d2360669b8fdfb39ae2f2b8868eba14e71d" +
        "ee37d38f98a251814df9c86b2ec3c692083e396460c4e5af1aa2ebea7bbccc2b"

    @Test
    fun combiner_knownAnswerVectors() {
        val dh = seq(32, 32); val k = seq(64, 32)
        val (rk, ck) = Rat2Kdf.step(seq(0, 32), dh, k, seq(96, 32), seq(128, 32), kemPk, kemCt)
        assertEquals(stepVector, bytesToHex(rk + ck))
        assertTrue(dh.all { it.toInt() == 0 } && k.all { it.toInt() == 0 }, "DH and K are wiped after use")
        val dh2 = seq(32, 32)
        val (rk2, ck2) = Rat2Kdf.noKem(seq(0, 32), dh2, seq(96, 32), seq(128, 32))
        assertEquals(noKemVector, bytesToHex(rk2 + ck2))
        assertTrue(dh2.all { it.toInt() == 0 })
        val (rk3, ck3) = DoubleRatchet.kdfRk(seq(0, 32), seq(32, 32))
        assertEquals(rat1RootVector, bytesToHex(rk3 + ck3))
    }

    @Test
    fun combiner_theLabelsAndTheDirectionSeparate() {
        val step = Rat2Kdf.step(seq(0, 32), seq(32, 32), seq(64, 32), seq(96, 32), seq(128, 32), kemPk, kemCt)
        val noKem = Rat2Kdf.noKem(seq(0, 32), seq(32, 32), seq(96, 32), seq(128, 32))
        val rat1 = DoubleRatchet.kdfRk(seq(0, 32), seq(32, 32))
        val outs = listOf(step, noKem, rat1).map { bytesToHex(it.first + it.second) }
        assertEquals(3, outs.toSet().size)
        // Swapping sender and receiver (the order is by chain direction) changes the output.
        val swapped = Rat2Kdf.step(seq(0, 32), seq(32, 32), seq(64, 32), seq(128, 32), seq(96, 32), kemPk, kemCt)
        assertFalse(bytesToHex(swapped.first + swapped.second) == outs[0])
        // So does any other kemPk or kemCt.
        val otherCt = Rat2Kdf.step(seq(0, 32), seq(32, 32), seq(64, 32), seq(96, 32), seq(128, 32), kemPk, kemCt.copyOf().also { it[0] = 0 })
        assertFalse(bytesToHex(otherCt.first + otherCt.second) == outs[0])
    }

    // --- serialization -----------------------------------------------------------------------

    private val T0 = 1_700_000_000_000L

    /** A v3 state assembled by hand from the documented layout: every optional field, two skipped keys. */
    private val v3Fixture = hex(
        "030701010101010101010101010101010101010101010101010101010101010101010202020202020202020202020202" +
            "020202020202020202020202020202020202030303030303030303030303030303030303030303030303030303030303" +
            "030304040404040404040404040404040404040404040404040404040404040404040505050505050505050505050505" +
            "050505050505050505050505050505050505060606060606060606060606060606060606060606060606060606060606" +
            "0606000000050000000700000002000000020a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a" +
            "0a0a000000030b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0000018bcfe568000c0c" +
            "0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c000000090d0d0d0d0d0d0d0d0d0d0d0d0d0d" +
            "0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0000018bcfe5680100000004",
    )

    @Test
    fun aStateWithoutKemFields_isStillWrittenAsVersion3_byteForByte() {
        val restored = DoubleRatchet.deserialize(v3Fixture, nowMs = { T0 + 10 })
        assertFalse(restored.isRat2())
        assertContentEquals(v3Fixture, restored.serialize())
        // Live v3 states too: both bootstrap roles, after traffic.
        if (!(aeadUp() && x25519Up())) return
        val p = V3PairingFixture.pair()
        val sa = Rat1Sim(p.alice.ratchet); val sb = Rat1Sim(p.bob.ratchet)
        sb.receive(sa.encrypt(byteArrayOf(1)))
        for (d in listOf(sa.state, sb.state)) {
            val b = d.serialize()
            assertEquals(3, b[0].toInt())
            assertContentEquals(b, DoubleRatchet.deserialize(b).serialize())
        }
    }

    /** Every kind of RAT2 state this layer can hold, each with as many fields set as it can have. */
    private fun richStates(): List<Pair<String, DoubleRatchet>> {
        // Born, before the first peer key: expected hash; a paired state keeps no hello.
        val born = Rat2Fixture.qr()
        check(!born.bob.storeRat2Hello(byteArrayOf(1, 2, 3)))
        // Mid-conversation: peer key, pending kemCt, both bits, both ready flags, skipped keys of
        // a not-ready chain (Bob's first stepped chain) and of a ready one.
        val p = Rat2Fixture.qr()
        p.bob.decryptRat2(Rat2Fixture.seal(p.alice, Rat2MessageClass.ANNOUNCE))
        val b1 = (0 until 3).map { Rat2Fixture.seal(p.bob, if (it < 2) Rat2MessageClass.ANNOUNCE else Rat2MessageClass.KEY) }
        assertIs<Rat2DecryptResult.Opened>(p.alice.decryptRat2(b1[2]))
        assertIs<Rat2DecryptResult.Opened>(p.bob.decryptRat2(Rat2Fixture.seal(p.alice, Rat2MessageClass.KEY)))
        val c = (0 until 3).map { Rat2Fixture.seal(p.bob, Rat2MessageClass.CONTENT, "c$it") }
        assertIs<Rat2DecryptResult.Opened>(p.alice.decryptRat2(c[2]))
        // Owing a key message: Bob right after Alice's announce.
        val owing = Rat2Fixture.qr()
        owing.bob.decryptRat2(Rat2Fixture.seal(owing.alice, Rat2MessageClass.ANNOUNCE))
        check(owing.bob.rat2Status()!!.pendingKeyMessage)
        // Upgraded and unmarked, with a hello.
        val v3 = V3PairingFixture.pair().bob.ratchet
        v3.upgradeToRat2(); check(v3.storeRat2Hello(Rat2Fixture.seal(v3, Rat2MessageClass.KEY).encodeWire()))
        // Born by introduction, Alice side (holds Bob's pre-chain as its no-KEM chain).
        val intro = Rat2Fixture.introduction()
        // Upgraded and marked, mid-exchange.
        val up = V3PairingFixture.pair()
        val sua = Rat1Sim(up.alice.ratchet); val sub = Rat1Sim(up.bob.ratchet)
        sub.receive(sua.encrypt(byteArrayOf(1)))
        val ua = sua.state; val ub = sub.state
        ua.upgradeToRat2(); ub.upgradeToRat2()
        assertIs<Rat2DecryptResult.Opened>(ub.decryptRat2(Rat2Fixture.seal(ua, Rat2MessageClass.KEY)))
        return listOf(
            "born" to born.bob, "mid" to p.alice, "upgraded" to v3, "owing" to owing.bob,
            "introduction" to intro.alice, "upgradedMarked" to ub,
        )
    }

    @Test
    fun v4_roundTripsEveryField() {
        if (!mlKemUp()) return
        for ((name, d) in richStates()) {
            val b = d.serialize()
            assertEquals(4, b[0].toInt(), name)
            val again = DoubleRatchet.deserialize(b)
            assertContentEquals(b, again.serialize(), name)
            assertEquals(d.rat2Status(), again.rat2Status(), name)
        }
        val mid = Rat2StateView.parse(richStates()[1].second.serialize())
        assertTrue(mid.peerPk != null && mid.pendingCt != null && mid.expectedHash == null)
        assertTrue(mid.skipped.any { it.ready } && mid.skipped.any { !it.ready }, "both kinds of skipped key present")
        assertEquals(0x0F3, mid.kemFlags and 0x0F3, "peer key, kemCt, both bits, both ready flags")
        val born = Rat2StateView.parse(richStates()[0].second.serialize())
        assertTrue(born.expectedHash != null && born.hello == null && born.peerPk == null && born.noKemChain == null)
        val states = richStates().toMap()
        assertEquals(Rat2Birth.QR_PAIRING, states.getValue("born").rat2Status()!!.birth)
        assertEquals(Rat2Birth.INTRODUCTION, states.getValue("introduction").rat2Status()!!.birth)
        assertNotNull(Rat2StateView.parse(states.getValue("introduction").serialize()).noKemChain)
        for (n in listOf("upgraded", "upgradedMarked")) assertEquals(Rat2Birth.UPGRADE, states.getValue(n).rat2Status()!!.birth, n)
        assertTrue(states.getValue("upgraded").rat2Status()!!.unmarked)
        assertFalse(states.getValue("upgradedMarked").rat2Status()!!.unmarked)
        assertNotNull(Rat2StateView.parse(states.getValue("upgraded").serialize()).hello)
    }

    @Test
    fun v4_strictParse_rejectsEveryMalformedInput_withACleanException() {
        if (!mlKemUp()) return
        val (_, mid) = richStates()[1]
        val b = mid.serialize()
        val v = Rat2StateView.parse(b)
        fun rejects(bytes: ByteArray, what: String) =
            assertFailsWith<IllegalArgumentException>(what) { DoubleRatchet.deserialize(bytes) }
        fun patched(off: Int, value: Int) = b.copyOf().also { it[off] = value.toByte() }
        for (n in 0 until b.size) rejects(b.copyOf(n), "prefix $n")
        rejects(b + byteArrayOf(0), "trailing byte")
        rejects(patched(0, 5), "version 5")
        // Unknown RAT2 flag bits.
        for (bit in 12..15) {
            val f = v.kemFlags or (1 shl bit)
            rejects(b.copyOf().also { it[v.kemFlagsOffset] = (f ushr 8).toByte(); it[v.kemFlagsOffset + 1] = f.toByte() }, "bit $bit")
        }
        // A skipped key's ready byte other than 0 / 1.
        rejects(patched(v.skipped.first().readyOffset, 2), "ready byte")
        // Own kemPk failing the modulus check.
        rejects(b.copyOf().also { it[v.ownPkOffset] = 0xFF.toByte(); it[v.ownPkOffset + 1] = 0xFF.toByte() }, "own kemPk")
        // Flag combinations no code path writes (each tried on a state where it is the only fault).
        fun withFlags(base: ByteArray, view: Rat2StateView, f: Int) =
            base.copyOf().also { it[view.kemFlagsOffset] = (f ushr 8).toByte(); it[view.kemFlagsOffset + 1] = f.toByte() }
        val bornBytes = richStates()[0].second.serialize()
        val born = Rat2StateView.parse(bornBytes)
        DoubleRatchet.deserialize(bornBytes)
        rejects(withFlags(bornBytes, born, born.kemFlags or 0x040), "send-ready without both mixes")
        rejects(withFlags(bornBytes, born, born.kemFlags or 0x080), "receive-ready without both mixes")
        rejects(withFlags(bornBytes, born, born.kemFlags or 0x100), "unmarked with an expected hash")
        rejects(withFlags(bornBytes, born, born.kemFlags or 0x400), "encapsulated without a peer key")
        rejects(withFlags(b, v, v.kemFlags or 0x100), "unmarked with progress")
        rejects(withFlags(bornBytes, born, born.kemFlags or 0x020), "peer mixed without a peer kemPk")
        rejects(withFlags(bornBytes, born, born.kemFlags or 0x010), "self mixed without a kemCt")
        rejects(withFlags(b, v, v.kemFlags and 0x040.inv()), "send-ready flag off with both mixes")
        rejects(withFlags(bornBytes, born, born.kemFlags or 0x008), "a hello on a paired state")
        // The birth byte: unknown values, and a birth that disagrees with the fields.
        for (code in listOf(0, 4, 0xFF)) rejects(patched(v.birthOffset, code), "birth $code")
        rejects(bornBytes.copyOf().also { it[born.birthOffset] = Rat2Birth.UPGRADE.code }, "upgrade birth with an expected hash")
        val upBytes0 = richStates()[2].second.serialize()
        val up0 = Rat2StateView.parse(upBytes0)
        rejects(upBytes0.copyOf().also { it[up0.birthOffset] = Rat2Birth.QR_PAIRING.code }, "paired birth on an unmarked state")
        rejects(withFlags(upBytes0, up0, up0.kemFlags and 0x100.inv()), "marked without a peer kemPk")
        // The no-KEM chain key must be present exactly when the remote key is.
        val introBytes = richStates()[4].second.serialize()
        val intro = Rat2StateView.parse(introBytes)
        val introNoChain = introBytes.copyOfRange(0, intro.ownPkOffset + 1184 + 32) +
            introBytes.copyOfRange(intro.ownPkOffset + 1184 + 32 + 32, introBytes.size)
        rejects(withFlags(introNoChain, intro, intro.kemFlags and 0x800.inv()), "remote key without a no-KEM chain key")
        // An own kemPk that passes the modulus check but is not the seed's key.
        val other = Rat2Fixture.kemKey().encapsulationKey
        rejects(bornBytes.copyOf().also { other.copyInto(it, born.ownPkOffset) }, "own kemPk of another seed")
        // A hello length of zero or beyond the bound.
        val upBytes = upBytes0
        val up = Rat2StateView.parse(upBytes)
        rejects(upBytes.copyOf().also { for (i in 0..3) it[up.helloOffset + i] = 0 }, "hello length 0")
        rejects(upBytes.copyOf().also { it[up.helloOffset] = 0x7F }, "hello length huge")
        // Any single-byte flip either parses or fails cleanly; random input fails cleanly.
        for (i in b.indices step 3) {
            val t = b.copyOf(); t[i] = (t[i].toInt() xor 0x80).toByte()
            try { DoubleRatchet.deserialize(t) } catch (_: IllegalArgumentException) { }
        }
        repeat(200) {
            val junk = generateSecureRandom(it * 23).also { j -> if (j.isNotEmpty()) j[0] = 4 }
            assertFailsWith<IllegalArgumentException> { DoubleRatchet.deserialize(junk) }
        }
    }

    @Test
    fun aRat2StateContinuesAfterARoundTrip() {
        if (!mlKemUp()) return
        val p = Rat2Fixture.qr()
        val alice = DoubleRatchet.deserialize(p.alice.serialize())
        val bob = DoubleRatchet.deserialize(p.bob.serialize())
        val net = Rat2Net(alice, bob)
        net.deliver(bob, net.send(alice, Rat2MessageClass.ANNOUNCE))
        val afterAnnounce = DoubleRatchet.deserialize(bob.serialize())
        val net2 = Rat2Net(alice, afterAnnounce)
        net2.settle()
        assertTrue(net2.contentReadyBothWays())
        val r = afterAnnounce.decryptRat2(Rat2Fixture.seal(alice, Rat2MessageClass.CONTENT, "ok"))
        assertEquals("ok", assertIs<Rat2DecryptResult.Opened>(r).payload.decodeToString())
    }

    /**
     * A v4 load that fails wipes every secret it had copied out (root, own DH key, chain keys,
     * skipped keys, own KEM seed), whichever check fails.
     */
    @Test
    fun aFailedV4Load_wipesTheSecretsItCopied() {
        if (!mlKemUp()) return
        val states = richStates().toMap()
        val mid = states.getValue("mid").serialize()
        val v = Rat2StateView.parse(mid)
        val born = states.getValue("born").serialize()
        val bv = Rat2StateView.parse(born)
        val other = Rat2Fixture.kemKey().encapsulationKey
        val failing = listOf(
            "trailing byte" to (mid + byteArrayOf(0)),
            "truncated in the KEM block" to mid.copyOf(v.ownPkOffset + 10),
            "send-ready off" to mid.copyOf().also { val f = v.kemFlags and 0x040.inv(); it[v.kemFlagsOffset] = (f ushr 8).toByte(); it[v.kemFlagsOffset + 1] = f.toByte() },
            "own kemPk of another seed" to born.copyOf().also { other.copyInto(it, bv.ownPkOffset) },
            "bad skipped ready byte" to mid.copyOf().also { it[v.skipped.first().readyOffset] = 2 },
        )
        for ((what, bytes) in failing) {
            val seen = mutableListOf<ByteArray>()
            assertFailsWith<IllegalArgumentException>(what) { DoubleRatchet.deserialize(bytes, secretsSeen = seen) }
            assertTrue(seen.isNotEmpty(), what)
            for (secret in seen) assertTrue(secret.all { it == 0.toByte() }, "$what: a secret was left in RAM")
        }
        // The seed is among them once the parse reached it.
        val seen = mutableListOf<ByteArray>()
        assertFailsWith<IllegalArgumentException> { DoubleRatchet.deserialize(mid + byteArrayOf(0), secretsSeen = seen) }
        assertTrue(seen.any { it.size == 64 }, "the KEM seed is tracked")
    }
}
