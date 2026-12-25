package com.vg.run

import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.test.fail

// ---------------------------------------------------------------------------
// GroupV3MemberChain — the hand-off data of build spec 3.0 section 13.6 as pure
// codecs: g2hv{nonce, index, values} and g2hvack{nonce, SHA-256(values)}, a
// known-answer digest shared with the Python script, the acknowledgement match,
// the size bounds against the 64-member limit and today's control-body bound,
// strict parsing with a fuzz loop, the successor's table from the values, and
// the wipes.
// ---------------------------------------------------------------------------

class GroupV3HandoffTest {

    private val gid = GV2_GID
    private val nonce = ByteArray(16) { (0xA0 + it).toByte() }

    // From kat_group_v3_chain.py: one value (RFC 7748 Alice's key, the chain of gv3Ps() at index 3).
    private val hv3 = "5247335601a0a1a2a3a4a5a6a7a8a9aaabacadaeaf0000000301" +
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a" +
        "892c5445cd497fcf13b133e0e7b4c1ee7ad13ca8ecd23e58b885d4b20ebf2906"
    private val hvDigest = "c68068c01d74f384f0901fd5d26a4c4386a71554c82d1749c19b470f539afec9"

    private fun pub(i: Int) = ByteArray(32) { (i * 3 + it).toByte() }.also { it[0] = i.toByte() }

    private fun table(n: Int): GroupV3AdminChains {
        val t = GroupV3AdminChains.empty()
        for (i in 0 until n) {
            val c = GroupV3MemberChainValue.fromPs(gid, pub(i), ByteArray(32) { (i + it).toByte() })!!
            assertEquals(GroupV3TakeOutcome.TAKEN, t.take(gid, pub(i), c.encodeWire(), 1))
        }
        return t
    }

    @Test
    fun knownAnswer_encodingAndDigest() {
        val t = GroupV3AdminChains.empty()
        assertTrue(t.startOwn(gid, GV2_A_PUB, gv3Ps()))
        val hv = t.handoffValues(gid, nonce, 3, listOf(GV2_A_PUB)) ?: fail("no values")
        assertEquals(hv3, hv.encode().gv2ToHex())
        assertEquals(hvDigest, hv.digest().gv2ToHex())
        assertEquals(hvDigest, GroupV3HandoffAck.answer(hv).digest.gv2ToHex())
    }

    @Test
    fun values_steppedToOneIndex_andTheTableIsUnchanged() {
        val t = table(3)
        install(t, 4)                                          // everyone at 5
        val late = GroupV3MemberChainValue.fromPs(gid, pub(9), ByteArray(32) { 1 })!!
        assertEquals(GroupV3TakeOutcome.TAKEN, t.take(gid, pub(9), late.encodeWire(), 5)) // a late joiner at 0
        val pubs = listOf(pub(0), pub(1), pub(2), pub(9))
        assertEquals(5L, t.get(pub(9))!!.index)          // stored above the installed version 4
        val hv = t.handoffValues(gid, nonce, 7, pubs) ?: fail("no values")
        assertEquals(7L, hv.index)
        assertTrue(hv.values.all { it.index == 7L })
        assertEquals(5L, t.get(pub(9))!!.index)          // stepped copies only
        assertTrue(hv.values.first { it.isFor(pub(9)) }.sameAs(gv3Stepped(late.stepTo(gid, 7))))
        // Missing chain, a chain already past the index, a wrong nonce: no values.
        assertNull(t.handoffValues(gid, nonce, 5, pubs + listOf(pub(20))))
        assertNull(t.handoffValues(gid, nonce, 4, pubs))
        assertNull(t.handoffValues(gid, ByteArray(15), 5, pubs))
        assertNull(t.handoffValues(gid, nonce, 5, emptyList()))
    }

    private fun install(t: GroupV3AdminChains, v: Int) { assertNotNull(t.afterInstall(gid, v) { true }) }

    @Test
    fun theSuccessorsTable_sealsTheNextVersionForEveryMember() {
        if (!aeadUp()) return
        val t = table(3)
        install(t, 1)                                           // held 1, values at 2
        val hv = GroupV3HandoffValues.decodeField(t.handoffValues(gid, nonce, 2, listOf(pub(0), pub(1), pub(2)))!!.encodeField())!!
        val successor = GroupV3AdminChains.fromHandoff(gid, hv, 1)!!
        // The hand-off roster is version 2 (sealed by the outgoing admin); after its install the
        // successor seals 3. Both from the same handed values.
        install(successor, 2)
        val ck = generateSecureRandom(32)
        val h = GroupV2Wire.encodeRosterHeader(3, 1, pub(1))!!
        val bh = sha256("b".encodeToByteArray())
        val members = (0..2).map { GroupV2Member(it, pub(it)) }
        val kw: (ByteArray) -> ByteArray? = { sha256(it) }
        val s = successor.seal(gid, 3, h, bh, ck, members, kw) as GroupV3AdminSealResult.Sealed
        for (i in 0..2) {
            val own = gv3Stepped(t.get(pub(i))!!.afterInstall(gid, 2))  // each member's own chain after v2
            val r = GroupV3MemberSide.open(gid, own, 3, sha256(pub(i)), h, i, bh, s.wraps[i].wrap)
            assertTrue((r as GroupV3MemberOpenResult.Opened).contentKey.contentEquals(ck))
        }
    }

    @Test
    fun ack_matchesOnlyTheSameNonceAndBytes() {
        val t = table(4)
        val pubs = (0 until 4).map { pub(it) }
        val sent = t.handoffValues(gid, nonce, 1, pubs)!!
        val received = GroupV3HandoffValues.decode(sent.encode())!!
        val ack = GroupV3HandoffAck.decodeField(GroupV3HandoffAck.answer(received).encodeField())!!
        assertTrue(ack.matches(sent))
        val otherNonce = t.handoffValues(gid, ByteArray(16) { 1 }, 1, pubs)!!
        assertFalse(ack.matches(otherNonce))
        val fewer = t.handoffValues(gid, nonce, 1, pubs.drop(1))!!
        assertFalse(ack.matches(fewer))
        val laterIndex = t.handoffValues(gid, nonce, 2, pubs)!!
        assertFalse(ack.matches(laterIndex))
        val forged = GroupV3HandoffAck(nonce, ByteArray(32))
        assertFalse(forged.matches(sent))
        assertEquals(GroupV3HandoffAck.BYTES, ack.encode().size)
        assertEquals(GroupV3HandoffAck.CHARS, ack.encodeField().length)
    }

    @Test
    fun sizes_against64MembersAndTheControlBodyBound() {
        val t = table(64)
        val hv = t.handoffValues(gid, nonce, 1, (0 until 64).map { pub(it) })!!
        assertEquals(GroupV3HandoffValues.MAX_BYTES, hv.encode().size)
        assertEquals(4_122, GroupV3HandoffValues.MAX_BYTES)
        val field = hv.encodeField()
        assertEquals(GroupV3HandoffValues.MAX_CHARS, field.length)
        assertNotNull(GroupV3HandoffValues.decodeField(field))
        // Today's control bodies are bounded at 4 096 characters (GroupV2Manager.MAX_CONTROL_BODY):
        // a full g2hv does not fit, so its receiver needs its own bound (wiring).
        assertTrue(GroupV3HandoffValues.MAX_CHARS > 4_096)
        assertTrue(GroupV3HandoffValues.MAX_CHARS + 64 < MessageManager.MAX_DEFERRABLE_CTL_WIRE_BYTES)
        // 65 values cannot be made.
        val big = table(65)
        assertNull(big.handoffValues(gid, nonce, 1, (0 until 65).map { pub(it) }))
    }

    @Test
    fun values_strictParse() {
        val t = table(3)
        val enc = t.handoffValues(gid, nonce, 1, (0 until 3).map { pub(it) })!!.encode()
        assertNotNull(GroupV3HandoffValues.decode(enc))
        assertNull(GroupV3HandoffValues.decode(enc.copyOf(enc.size - 1)))
        assertNull(GroupV3HandoffValues.decode(enc + ByteArray(64)))           // count says 3
        assertNull(GroupV3HandoffValues.decode(enc.copyOf().also { it[0] = 'X'.code.toByte() }))
        assertNull(GroupV3HandoffValues.decode(enc.copyOf().also { it[4] = 2 }))
        assertNull(GroupV3HandoffValues.decode(enc.copyOf().also { it[25] = 0 }))  // count 0
        assertNull(GroupV3HandoffValues.decode(enc.copyOf().also { it[21] = 0x80.toByte(); it[24] = 9 })) // index > max
        val e1 = enc.copyOfRange(26, 90); val e2 = enc.copyOfRange(90, 154)
        assertNull(GroupV3HandoffValues.decode(enc.copyOfRange(0, 26) + e2 + e1 + enc.copyOfRange(154, enc.size)))
        assertNull(GroupV3HandoffValues.decode(enc.copyOfRange(0, 26) + e1 + e1 + enc.copyOfRange(154, enc.size)))
        assertNull(GroupV3HandoffValues.decodeField(""))
        assertNull(GroupV3HandoffValues.decodeField(encodeBase64Url(enc) + "A"))
        assertNull(GroupV3HandoffValues.decodeField(encodeBase64Url(enc) + "="))
        assertNull(GroupV3HandoffValues.decodeField("A".repeat(GroupV3HandoffValues.MAX_CHARS + 4)))
        val ack = GroupV3HandoffAck.answer(GroupV3HandoffValues.decode(enc)!!).encode()
        assertNotNull(GroupV3HandoffAck.decode(ack))
        assertNull(GroupV3HandoffAck.decode(ack.copyOf(52)))
        assertNull(GroupV3HandoffAck.decode(ack + byteArrayOf(0)))
        assertNull(GroupV3HandoffAck.decode(ack.copyOf().also { it[3] = 'Z'.code.toByte() }))
        assertNull(GroupV3HandoffAck.decode(ack.copyOf().also { it[4] = 0 }))
        // The values' magic is not an acknowledgement's, and the other way round.
        assertNull(GroupV3HandoffAck.decode(enc.copyOf(GroupV3HandoffAck.BYTES)))
        val rnd = Random(4242)
        repeat(1_500) {
            val m = enc.copyOf().also { it[rnd.nextInt(it.size)] = rnd.nextInt(256).toByte() }
            GroupV3HandoffValues.decode(m)
            GroupV3HandoffValues.decode(enc.copyOf(rnd.nextInt(enc.size + 1)))
            GroupV3HandoffAck.decode(ack.copyOf().also { it[rnd.nextInt(it.size)] = rnd.nextInt(256).toByte() })
        }
    }

    @Test
    fun wipes() {
        val t = table(2)
        val hv = t.handoffValues(gid, nonce, 1, listOf(pub(0), pub(1)))!!
        val successor = GroupV3AdminChains.fromHandoff(gid, hv, 0)!!
        hv.wipe()
        assertTrue(hv.values.all { v -> v.valueCopy().all { it == 0.toByte() } })
        assertFalse(successor.get(pub(0))!!.valueCopy().all { it == 0.toByte() })  // the successor kept copies
        assertFalse(hv.toString().contains("RG3V"))
    }
}
