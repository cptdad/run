package com.vg.run

import kotlin.random.Random
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.test.fail

// ---------------------------------------------------------------------------
// GroupV3MemberChain — the one-way member chains of format-8 groups (build spec
// 3.0, section 4 as changed by 13.6): known answers pinned as hex and recomputed
// by an independent Python script (kept with the stage-3 scratch notes), the
// chain algebra (stepping at different times agrees, never backwards, the step
// bound), forward secrecy as the API enforces it, separation by group and key,
// the label set against every existing group label, the strict codecs with a
// fuzz loop, and the wipes. Only HMAC is used here, so these run on every target.
// ---------------------------------------------------------------------------

internal fun gv3Ps(): ByteArray = ByteArray(32) { (0x50 + it).toByte() }

internal fun gv3Stepped(r: GroupV3StepResult): GroupV3MemberChainValue =
    (r as? GroupV3StepResult.Stepped)?.value ?: fail("expected a stepped value, got $r")

internal fun gv3Start(pub: ByteArray = GV2_A_PUB, gid: ByteArray = GV2_GID): GroupV3MemberChainValue =
    GroupV3MemberChainValue.fromPs(gid, pub, gv3Ps()) ?: fail("start failed")

class GroupV3MemberChainTest {

    private val gid = GV2_GID
    private val kwrap = ByteArray(32) { (0x90 + it).toByte() }

    // Recomputed by kat_group_v3_chain.py (Python standard library only, HKDF written out).
    private val t0 = "296130d415a421f2b654341d5148f84c862e789ba021dc11b1bf2e5fc473abe7"
    private val t1 = "50e1dc8fcbdc8c5e88949c11e8ada4663061e33ee60c634ed364d5b4a2e51821"
    private val t2 = "47214526445035be72870771fc400e48d3589755d5955842d7ea213b6f58a18e"
    private val t3 = "892c5445cd497fcf13b133e0e7b4c1ee7ad13ca8ecd23e58b885d4b20ebf2906"
    private val s0 = "1f2810ad64fe669f26ac4ad619bd860cd6886b2e53cccc200a3be8bd5652c71b"
    private val s3 = "2be91a9fa002a40882076ab2c050c38ddbe390b079a786a512ed8e879b91c4e3"
    private val wrapKey3 = "6c82566a4c69b357ab09754016b3863339bc8e35df1c393238c3cc001433de39"
    private val t0OtherPub = "fad7a51f95f15711e8124c4a44e0e4d0649a1726ccf996f966031d1af00648ff"
    private val t0OtherGid = "3826de0255b52fd41e3c0b6346e0871ddb4a5255e382d4eff7e0f8f2b2218c5e"
    private val stored3 = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a00000003" + t3
    private val wire3 = "AAAAA4ksVEXNSX_PE7Ez4Oe0we560Tyo7NI-WLiF1LIOvykG"

    private fun hexOf(v: GroupV3MemberChainValue) = v.valueCopy().gv2ToHex()

    private fun secret(v: GroupV3MemberChainValue, at: Long): ByteArray =
        (v.secretFor(at) as? GroupV3SecretResult.Secret)?.s ?: fail("no secret at $at")

    // ------------------------------------------------------------ known answers

    @Test
    fun knownAnswers_matchTheIndependentScript() {
        val c0 = gv3Start()
        assertEquals(0L, c0.index)
        assertEquals(t0, hexOf(c0))
        assertEquals(t1, hexOf(gv3Stepped(c0.stepTo(gid, 1))))
        assertEquals(t2, hexOf(gv3Stepped(c0.stepTo(gid, 2))))
        val c3 = gv3Stepped(c0.stepTo(gid, 3))
        assertEquals(t3, hexOf(c3))
        assertEquals(s0, secret(c0, 0).gv2ToHex())
        assertEquals(s3, secret(c3, 3).gv2ToHex())
        assertEquals(wrapKey3, GroupV3Chain.wrapKeyAt(gid, c3, 3, kwrap)!!.gv2ToHex())
        assertEquals(stored3, c3.encodeStored().gv2ToHex())
        assertEquals(wire3, c3.encodeWire())
        assertEquals(t0OtherPub, hexOf(gv3Start(pub = GV2_B_PUB)))
        assertEquals(t0OtherGid, hexOf(gv3Start(gid = ByteArray(24) { (it + 1).toByte() })))
    }

    @Test
    fun knownAnswers_followTheFormulaFromTheRawPrimitives() {
        // The spec's formulas typed out again with the bare primitives.
        val raw0 = hmacSha256(gv3Ps(), "RG3A".encodeToByteArray() + gid + GV2_A_PUB)
        var t = raw0
        for (i in 1..3) t = hmacSha256(t, "RG3T".encodeToByteArray() + GroupV2Wire.u32(i) + gid + GV2_A_PUB)
        val s = hmacSha256(t, "RG3S".encodeToByteArray())
        val k = hkdfSha256(s + kwrap, gid, "run-grp3-wrap".encodeToByteArray(), 32)
        assertEquals(t0, raw0.gv2ToHex())
        assertEquals(t3, t.gv2ToHex())
        assertEquals(s3, s.gv2ToHex())
        assertEquals(wrapKey3, k.gv2ToHex())
    }

    // ------------------------------------------------------------ chain algebra

    @Test
    fun steppingAtDifferentTimesAgrees() {
        val c0 = gv3Start()
        val direct = gv3Stepped(c0.stepTo(gid, 40))
        var oneByOne = c0.copy()
        for (i in 1L..40L) oneByOne = gv3Stepped(oneByOne.stepTo(gid, i))
        val viaInstalls = gv3Stepped(gv3Stepped(gv3Stepped(c0.afterInstall(gid, 6)).afterInstall(gid, 20)).stepTo(gid, 40))
        assertTrue(direct.sameAs(oneByOne))
        assertTrue(direct.sameAs(viaInstalls))
        assertEquals(40L, direct.index)
    }

    @Test
    fun steppingLeavesTheHolderUnchanged() {
        val c0 = gv3Start()
        val before = c0.copy()
        gv3Stepped(c0.stepTo(gid, 9))
        gv3Stepped(c0.afterInstall(gid, 4))
        GroupV3Chain.wrapKeyAt(gid, gv3Stepped(c0.stepTo(gid, 2)), 2, kwrap)
        assertTrue(c0.sameAs(before))
    }

    @Test
    fun neverBackwards() {
        val c5 = gv3Stepped(gv3Start().stepTo(gid, 5))
        assertSame(GroupV3StepResult.Backward, c5.stepTo(gid, 4))
        assertSame(GroupV3StepResult.Backward, c5.stepTo(gid, 0))
        assertSame(GroupV3SecretResult.AlreadyPast, c5.secretFor(4))
        assertSame(GroupV3SecretResult.AlreadyPast, c5.secretFor(0))
        assertSame(GroupV3SecretResult.NotStepped, c5.secretFor(6))
        assertTrue(gv3Stepped(c5.stepTo(gid, 5)).sameAs(c5))
        assertNull(GroupV3Chain.wrapKeyAt(gid, c5, 4, kwrap))
    }

    @Test
    fun theStepBound() {
        val c0 = gv3Start()
        assertSame(GroupV3StepResult.TooFar, c0.stepTo(gid, GroupV3Chain.MAX_STEPS + 1))
        val far = gv3Stepped(c0.stepTo(gid, GroupV3Chain.MAX_STEPS))
        assertEquals(GroupV3Chain.MAX_STEPS, far.index)
        // From a held value the bound counts from its own index.
        assertSame(GroupV3StepResult.TooFar, far.stepTo(gid, 2 * GroupV3Chain.MAX_STEPS + 1))
        assertSame(GroupV3StepResult.TooFar, c0.afterInstall(gid, GroupV3Chain.MAX_STEPS))
        // The top of the index range.
        val top = GroupV3MemberChainValue.of(GV2_A_PUB, GroupV3Chain.MAX_INDEX - 1, ByteArray(32) { 7 })!!
        assertEquals(GroupV3Chain.MAX_INDEX, gv3Stepped(top.afterInstall(gid, GroupV2Wire.MAX_VERSION.toLong())).index)
        assertSame(GroupV3StepResult.BadInput, top.stepTo(gid, GroupV3Chain.MAX_INDEX + 1))
        assertSame(GroupV3StepResult.BadInput, top.afterInstall(gid, 0))
        assertSame(GroupV3StepResult.BadInput, c0.stepTo(ByteArray(23), 1))
    }

    @Test
    fun afterInstall_stepsOnlyWhatIsNotPast() {
        val c2 = gv3Stepped(gv3Start().stepTo(gid, 2))
        assertEquals(6L, gv3Stepped(c2.afterInstall(gid, 5)).index)
        assertEquals(3L, gv3Stepped(c2.afterInstall(gid, 2)).index)
        val unchanged = gv3Stepped(c2.afterInstall(gid, 1))
        assertTrue(unchanged.sameAs(c2))
    }

    // ------------------------------------------------- forward secrecy (shape)

    @Test
    fun aValuePastAVersionCannotMakeItsSecret() {
        // The holder of index 4 (after installing version 3) is refused s(3) by every path...
        val c4 = gv3Stepped(gv3Start().afterInstall(gid, 3))
        assertEquals(4L, c4.index)
        assertSame(GroupV3SecretResult.AlreadyPast, c4.secretFor(3))
        assertSame(GroupV3StepResult.Backward, c4.stepTo(gid, 3))
        assertNull(GroupV3Chain.wrapKeyAt(gid, c4, 3, kwrap))
        // ...and s(3) is a function of t(3) alone, which only a preimage of t(4) would give:
        // none of the secrets the forward chain from t(4) reaches is s(3).
        val target = gv2Hex(s3)
        var cur = c4
        for (i in 4L..64L) {
            cur = gv3Stepped(cur.stepTo(gid, i))
            assertFalse(secret(cur, i).contentEquals(target))
            assertFalse(cur.valueCopy().contentEquals(gv2Hex(t3)))
        }
        assertEquals(s3, hmacSha256(gv2Hex(t3), "RG3S".encodeToByteArray()).gv2ToHex())
    }

    // ------------------------------------------------------------ separation

    @Test
    fun groupsAndKeysGetUnrelatedChains() {
        val a = gv3Stepped(gv3Start().stepTo(gid, 3))
        val otherKey = gv3Stepped(gv3Start(pub = GV2_B_PUB).stepTo(gid, 3))
        val otherGid = ByteArray(24) { (it + 1).toByte() }
        val otherGroup = gv3Stepped(gv3Start(gid = otherGid).stepTo(otherGid, 3))
        assertFalse(a.valueCopy().contentEquals(otherKey.valueCopy()))
        assertFalse(a.valueCopy().contentEquals(otherGroup.valueCopy()))
        // The same t stepped under another group id or key goes elsewhere too.
        val sameTOtherPub = GroupV3MemberChainValue.of(GV2_B_PUB, 0, gv2Hex(t0))!!
        assertFalse(gv3Stepped(sameTOtherPub.stepTo(gid, 3)).valueCopy().contentEquals(a.valueCopy()))
        val c0 = gv3Start()
        assertFalse(gv3Stepped(c0.stepTo(otherGid, 3)).valueCopy().contentEquals(a.valueCopy()))
        // And the wrap key is bound to the group id as the HKDF salt.
        val k1 = GroupV3Chain.wrapKey(gid, secret(a, 3), kwrap)!!
        val k2 = GroupV3Chain.wrapKey(otherGid, secret(a, 3), kwrap)!!
        assertFalse(k1.contentEquals(k2))
    }

    @Test
    fun labelsAreSeparateFromEveryExistingLabel() {
        val mine = listOf(
            GroupV3Chain.LABEL_START, GroupV3Chain.LABEL_STEP, GroupV3Chain.LABEL_SECRET,
            GroupV3Chain.LABEL_WRAP_AAD, GroupV3Chain.LABEL_WRAP_KEY,
            "RG3L".encodeToByteArray(), "RG3V".encodeToByteArray(), "RG3K".encodeToByteArray(),
        ).map { it.decodeToString() }
        val existing = listOf(
            GroupV2Wire.MAGIC_ROSTER, GroupV2Wire.MAGIC_MESSAGE, GroupV2Wire.LABEL_BODY, "RG2W".encodeToByteArray(),
            GroupV2Wire.LABEL_ADMIN_CAP, GroupV2Wire.LABEL_HANDOFF, GroupV2Wire.LABEL_TAG, GroupV2Wire.LABEL_CHAIN,
            GroupV2Wire.LABEL_CONTACT_TAG, GroupV2Wire.LABEL_PAIR,
        ).map { it.decodeToString() } + listOf(
            "RG2P", "RG2S", "RG2G", "RG2I", "RG2K", "RG2D", "run-grp2-wrap2", "wrap", "tag", "handoff",
            "run-rat2-step", "run-rat2-nokem", "run-dr-root-v1",
        )
        assertEquals(mine.size, mine.toSet().size, "format-8 labels must be distinct")
        for (m in mine) for (e in existing) {
            assertFalse(m == e, "$m equals an existing label")
            assertFalse(e.startsWith(m) || m.startsWith(e), "$m and $e: one is a prefix of the other")
        }
        for (a in mine) for (b in mine) if (a != b) assertFalse(a.startsWith(b), "$a starts with $b")
        assertTrue(mine.filter { it.length == 4 }.all { it.startsWith("RG3") })
    }

    // ------------------------------------------------------------------ codecs

    @Test
    fun storedForm_roundTripsAndIsStrict() {
        val c3 = gv3Stepped(gv3Start().stepTo(gid, 3))
        val enc = c3.encodeStored()
        assertEquals(GroupV3Chain.STORED_BYTES, enc.size)
        assertTrue(GroupV3MemberChainValue.decodeStored(enc)!!.sameAs(c3))
        assertNull(GroupV3MemberChainValue.decodeStored(enc.copyOf(67)))
        assertNull(GroupV3MemberChainValue.decodeStored(enc + byteArrayOf(0)))
        assertNull(GroupV3MemberChainValue.decodeStored(ByteArray(0)))
        val hi = enc.copyOf().also { it[32] = 0x80.toByte(); it[35] = 1 } // index 2^31 + 1
        assertNull(GroupV3MemberChainValue.decodeStored(hi))
        val top = enc.copyOf().also { it[32] = 0x80.toByte(); it[33] = 0; it[34] = 0; it[35] = 0 } // exactly MAX_INDEX
        assertEquals(GroupV3Chain.MAX_INDEX, GroupV3MemberChainValue.decodeStored(top)!!.index)
    }

    @Test
    fun wireForm_roundTripsAndIsStrict() {
        val c3 = gv3Stepped(gv3Start().stepTo(gid, 3))
        val s = c3.encodeWire()
        assertEquals(GroupV3Chain.WIRE_CHARS, s.length)
        assertTrue(GroupV3MemberChainValue.decodeWire(GV2_A_PUB, s)!!.sameAs(c3))
        // Bound to the key the message was for: the same field read for another key is another chain.
        assertFalse(GroupV3MemberChainValue.decodeWire(GV2_B_PUB, s)!!.sameAs(c3))
        assertNull(GroupV3MemberChainValue.decodeWire(ByteArray(31), s))
        assertNull(GroupV3MemberChainValue.decodeWire(GV2_A_PUB, s.dropLast(1)))
        assertNull(GroupV3MemberChainValue.decodeWire(GV2_A_PUB, s + "A"))
        assertNull(GroupV3MemberChainValue.decodeWire(GV2_A_PUB, "$s="))
        assertTrue(s.contains('_'))
        assertNull(GroupV3MemberChainValue.decodeWire(GV2_A_PUB, s.replace('_', '/'))) // standard alphabet refused
        // 36 bytes fill 48 characters exactly (no spare bits), so a changed character is simply another value.
        val other = s.dropLast(1) + (if (s.last() == 'G') 'H' else 'G')
        assertFalse(GroupV3MemberChainValue.decodeWire(GV2_A_PUB, other)!!.sameAs(c3))
        assertNull(GroupV3MemberChainValue.decodeWire(GV2_A_PUB, ""))
        val tooHigh = encodeBase64Url(GroupV2Wire.u32(-1) + ByteArray(32))
        assertNull(GroupV3MemberChainValue.decodeWire(GV2_A_PUB, tooHigh))
        val atTop = encodeBase64Url(byteArrayOf(0x80.toByte(), 0, 0, 0) + ByteArray(32))
        assertEquals(GroupV3Chain.MAX_INDEX, GroupV3MemberChainValue.decodeWire(GV2_A_PUB, atTop)!!.index)
    }

    @Test
    fun codecs_fuzz_neverThrow() {
        val rnd = Random(0x3A3A)
        val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_=+/ "
        val good = gv3Stepped(gv3Start().stepTo(gid, 3)).encodeStored()
        repeat(2_000) {
            val len = rnd.nextInt(0, 140)
            val b = rnd.nextBytes(len)
            val d = GroupV3MemberChainValue.decodeStored(b)
            if (len != GroupV3Chain.STORED_BYTES) assertNull(d)
            val flipped = good.copyOf().also { it[rnd.nextInt(it.size)] = rnd.nextInt(256).toByte() }
            GroupV3MemberChainValue.decodeStored(flipped)
            val s = CharArray(rnd.nextInt(0, 60)) { alphabet[rnd.nextInt(alphabet.length)] }.concatToString()
            val w = GroupV3MemberChainValue.decodeWire(GV2_A_PUB, s)
            if (s.length != GroupV3Chain.WIRE_CHARS) assertNull(w)
            GroupV3AdminChains.decode(rnd.nextBytes(len))
            GroupV3HandoffValues.decode(rnd.nextBytes(len))
            GroupV3HandoffValues.decodeField(s)
            GroupV3HandoffAck.decode(rnd.nextBytes(len))
            GroupV3HandoffAck.decodeField(s)
        }
    }

    // ------------------------------------------------------------------- wipes

    @Test
    fun theWrapSecretIsWipedOnEveryPath() {
        val ok = gv3Ps()
        assertNotNull(GroupV3MemberChainValue.fromPs(gid, GV2_A_PUB, ok))
        assertTrue(ok.all { it == 0.toByte() })
        val badPub = gv3Ps()
        assertNull(GroupV3MemberChainValue.fromPs(gid, ByteArray(31), badPub))
        assertTrue(badPub.all { it == 0.toByte() })
        val badGid = gv3Ps()
        assertNull(GroupV3MemberChainValue.fromPs(ByteArray(23), GV2_A_PUB, badGid))
        assertTrue(badGid.all { it == 0.toByte() })
        val shortPs = ByteArray(31) { 9 }
        assertNull(GroupV3MemberChainValue.fromPs(gid, GV2_A_PUB, shortPs))
        assertTrue(shortPs.all { it == 0.toByte() })
        // The admin's own start wipes too, also when it refuses (a chain for the key exists).
        val table = GroupV3AdminChains.empty()
        val first = gv3Ps()
        assertTrue(table.startOwn(gid, GV2_A_PUB, first))
        assertTrue(first.all { it == 0.toByte() })
        val again = gv3Ps()
        assertFalse(table.startOwn(gid, GV2_A_PUB, again))
        assertTrue(again.all { it == 0.toByte() })
    }

    @Test
    fun wipeZeroesTheValue_andCopiesAreIndependent() {
        val c = gv3Start()
        val copy = c.copy()
        val out = c.valueCopy()
        c.wipe()
        assertTrue(c.valueCopy().all { it == 0.toByte() })
        assertEquals(t0, copy.valueCopy().gv2ToHex())
        assertEquals(t0, out.gv2ToHex())
        assertFalse(c.toString().contains(t0.take(8)))
    }
}
